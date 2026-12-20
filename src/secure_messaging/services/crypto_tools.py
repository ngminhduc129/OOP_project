"""Offline packages and detached signatures, separate from document delivery."""

import json
import re
from base64 import b64decode, b64encode
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from hmac import compare_digest

from secure_messaging.business.signing.document_payload import MAX_DOCUMENT_BYTES
from secure_messaging.business.signing.signers import HashService
from secure_messaging.entities.cipher_type import CipherType
from secure_messaging.entities.identity import DigitalSignature
from secure_messaging.entities.keys import VerificationKey
from secure_messaging.entities.multiuser import stamp, utc_now
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.services.account_service import normalize_id
from secure_messaging.services.cipher_factory import CipherFactory
from secure_messaging.services.crypto_context_factory import CryptoContextFactory
from secure_messaging.services.exchange_audit import ExchangeAudit

MAX_PACKAGE = 4 * MAX_DOCUMENT_BYTES // 3 + 16384
_SYMMETRIC = frozenset(kind.value for kind in CipherFactory.supported_symmetric())
_ASYMMETRIC = frozenset(kind.value for kind in CipherFactory.supported_asymmetric())
_HEADER = {"format", "algorithm", "key_id", "created_at"}


def _data(data):
    if not isinstance(data, bytes) or not 0 < len(data) <= MAX_DOCUMENT_BYTES:
        raise CryptoException("Dữ liệu phải có nội dung và không vượt quá 8 MiB.")
    return data


def _unique(items):
    obj = dict(items)
    if len(items) != len(obj):
        raise ValueError("Duplicate field")
    return obj


def _parse(raw, *, signature=False):
    limit = 16384 if signature else MAX_PACKAGE
    field = "value" if signature else "ciphertext"
    extra = {"signer_id", "sha256"} if signature else {"recipient"}
    kind = "signature" if signature else "cipher"
    try:
        if not isinstance(raw, str) or len(raw) > limit:
            raise ValueError
        obj = json.loads(raw, object_pairs_hook=_unique)
        if not isinstance(obj, dict) or obj.keys() != _HEADER | extra | {field}:
            raise ValueError
        if any(not isinstance(v, str) or not v.isascii() for v in obj.values()):
            raise ValueError
        encoded = obj.pop(field)
        value = b64decode(encoded, validate=True)
        if not value or b64encode(value).decode() != encoded:
            raise ValueError
        if obj["format"] != f"CryptoLab/{kind}/1":
            raise ValueError
        at = datetime.fromisoformat(obj["created_at"])
        if at.tzinfo is None or stamp(at) != obj["created_at"]:
            raise ValueError
        if signature:
            if obj["algorithm"] not in CryptoContextFactory.legacy_names() or not re.fullmatch(
                "[0-9a-f]{64}", obj["sha256"]
            ):
                raise ValueError
            owner = obj["signer_id"]
        elif obj["algorithm"] in _SYMMETRIC:
            if obj["recipient"] or obj["key_id"]:
                raise ValueError
            return obj, value
        elif obj["algorithm"] in _ASYMMETRIC:
            owner = obj["recipient"]
        else:
            raise ValueError
        if normalize_id(owner) != owner or not re.fullmatch("[0-9a-f]{32}", obj["key_id"]):
            raise ValueError
        return obj, value
    except (ValueError, OverflowError, RecursionError) as exc:
        raise CryptoException(
            "Gói JSON không hợp lệ. Kiểm tra định dạng và dữ liệu Base64."
        ) from exc


def _bind(header):
    # Fixed-size digest inside authenticated ciphertext, or part of the signed input.
    return HashService.sha256(json.dumps(header, sort_keys=True, separators=(",", ":")).encode())


@dataclass
class _Operation:
    actor: object
    observer: object
    algorithm: str = ""
    version: object = None
    at: str = ""
    result: str = "ok"


class CryptoToolService:
    def __init__(self, database, accounts, access, keys, clock=utc_now, *, audit=None):
        self._audit = audit or ExchangeAudit(database, access, clock)
        self._crypto = CryptoContextFactory()
        self._db, self._accounts, self._access = database, accounts, access
        self._keys, self._clock = keys, clock

    def _recipient(self, conn, owner):
        row = self._accounts.find_account(conn, owner)
        if not row or not row["active"]:
            raise CryptoException("Tài khoản nhận không hoạt động hoặc không tồn tại.")

    @contextmanager
    def _operation(self, token, action):
        permission = "document_send" if action in {"sign", "encrypt"} else "document_receive"
        with self._audit.operation(token, "tool_" + action, "-") as observer:
            with self._db.transaction() as conn:
                op = _Operation(self._access.require_permission(conn, token, permission), observer)
                observer.actor = op.actor.id
            try:
                yield op
            finally:
                observer.subject = op.algorithm
            with self._db.transaction(write=True) as conn:
                self._access.require_permission(conn, token, permission)
                if op.version:
                    key = op.version
                    if action == "encrypt":
                        self._recipient(conn, key.owner)
                    self._keys.get_public_key(
                        conn, key.owner, key.id, purpose=action, sent_at=op.at
                    )
                    if not key.valid_at(op.at):
                        raise CryptoException("Khóa không hợp lệ tại thời điểm thao tác.")
                observer.complete(conn, op.result)

    def encrypt(self, token, algorithm, data, *, key=None, recipient=None):
        with self._operation(token, "encrypt") as op:
            _data(data)
            if algorithm not in (*_SYMMETRIC, *_ASYMMETRIC):
                raise CryptoException("Thuật toán không hợp lệ.")
            op.algorithm = algorithm
            messenger = self._crypto.create_context(op.observer, op.actor.id)
            if algorithm in _SYMMETRIC:
                cipher = CipherFactory.create_symmetric(CipherType(algorithm), key)
            else:
                owner = normalize_id(recipient)
                with self._db.transaction() as conn:
                    self._recipient(conn, owner)
                    op.version = self._keys.get_public_key(conn, owner, purpose="encrypt")
                if op.version.algorithm != algorithm:
                    raise CryptoException(
                        f"Khóa của {owner} dùng {op.version.algorithm}. Hãy chọn lại thuật toán."
                    )
                cipher = CipherFactory.create_asymmetric(
                    CipherType(algorithm), self._keys.public_material(op.version)
                )
            op.at = stamp(self._clock())
            header = {
                "format": "CryptoLab/cipher/1",
                "algorithm": algorithm,
                "created_at": op.at,
                "recipient": op.version.owner if op.version else "",
                "key_id": op.version.id if op.version else "",
            }
            messenger.set_cipher(cipher)
            encrypted = messenger.send(_bind(header) + data)
            return json.dumps(dict(header, ciphertext=b64encode(encrypted).decode()), indent=2)

    def decrypt(self, token, package, *, key=None, password=None):
        with self._operation(token, "decrypt") as op:
            header, encrypted = _parse(package)
            op.algorithm, op.at = header["algorithm"], header["created_at"]
            messenger = self._crypto.create_context(op.observer, op.actor.id)
            kind = CipherType(op.algorithm)
            if op.algorithm in _SYMMETRIC:
                if isinstance(key, str):
                    try:
                        key = bytes.fromhex(key)
                    except ValueError as exc:
                        raise CryptoException(
                            "Cần khóa bí mật dạng hex để giải mã gói này."
                        ) from exc
                messenger.set_cipher(CipherFactory.create_symmetric(kind, key))
                plain = messenger.receive(encrypted)
            else:
                if op.actor.id != header["recipient"]:
                    raise PermissionError("Gói này dành cho tài khoản khác.")
                with self._db.transaction() as conn:
                    op.version, pem = self._keys.private_material(
                        conn, op.actor, header["key_id"], purpose="decrypt", sent_at=op.at
                    )
                if op.algorithm != op.version.algorithm:
                    raise CryptoException("Thuật toán không khớp với phiên bản khóa.")
                pair = self._keys.unlock(op.version, pem, password)
                try:
                    messenger.set_cipher(CipherFactory.create_asymmetric(kind, pair))
                    plain = messenger.receive(encrypted)
                finally:
                    pair.private.wipe()
            if not compare_digest(plain[:32], _bind(header)):
                raise CryptoException("Thông tin gói mã đã bị thay đổi.")
            return _data(plain[32:])

    def sign(self, token, data, password):
        with self._operation(token, "sign") as op:
            _data(data)
            with self._db.transaction() as conn:
                op.version, pem = self._keys.private_material(conn, op.actor, None, purpose="sign")
            signer = self._crypto.legacy_signer(op.version.algorithm)
            op.at, op.algorithm = stamp(self._clock()), signer.algorithm
            header = {
                "format": "CryptoLab/signature/1",
                "algorithm": op.algorithm,
                "signer_id": op.actor.id,
                "key_id": op.version.id,
                "created_at": op.at,
                "sha256": HashService.sha256(data).hex(),
            }
            pair = self._keys.unlock(op.version, pem, password)
            try:
                messenger = self._crypto.create_context(op.observer, op.actor.id, pair)
                messenger.set_signer(signer)
                signature = messenger.sign(_bind(header) + data, op.actor.id)
                return json.dumps(dict(header, value=signature.to_base64()), indent=2)
            finally:
                pair.private.wipe()

    def verify(self, token, data, signature, *, public_der=None):
        with self._operation(token, "verify") as op:
            _data(data)
            header, raw = _parse(signature, signature=True)
            op.at, op.algorithm = header["created_at"], header["algorithm"]
            owner = header["signer_id"]
            if public_der is None:
                with self._db.transaction() as conn:
                    op.version = self._keys.get_public_key(
                        conn, owner, header["key_id"], purpose="verify", sent_at=op.at
                    )
                public = self._keys.public_material(op.version)
            else:
                # Explicit offline comparison only. No claim of account identity or key status.
                op.algorithm += " (external)"
                public = VerificationKey(public_der)
            messenger = self._crypto.create_context(op.observer, op.actor.id)
            messenger.set_signer(self._crypto.legacy_signer(public.algorithm))
            sig = DigitalSignature(raw, owner, header["algorithm"], datetime.fromisoformat(op.at))
            valid = compare_digest(
                HashService.sha256(data).hex(), header["sha256"]
            ) and messenger.verify(_bind(header) + data, sig, public)
            if not valid:
                op.result = "invalid"
            return valid
