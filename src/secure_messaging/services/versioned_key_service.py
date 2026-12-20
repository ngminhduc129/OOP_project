"""Lifecycle rules for a user's current and historical asymmetric keys."""

import hmac
import re
from datetime import datetime, timedelta
from uuid import uuid4

from cryptography.hazmat.primitives import serialization

from secure_messaging.business.arithmetic.elliptic_curve import EllipticCurve
from secure_messaging.entities.keys import KeyPair, PublicKey
from secure_messaging.entities.multiuser import KeyVersion, stamp, utc_now
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.infrastructure.key_errors import KeyExpiredException, KeyRevokedException
from secure_messaging.infrastructure.versioned_keys import (
    IKeyRepository,
    IKeyVersionReader,
    IPrivateKeyReader,
)
from secure_messaging.services.access_service import Permission
from secure_messaging.services.account_service import normalize_id
from secure_messaging.services.exchange_audit import AuditLogger
from secure_messaging.services.key_service import generate_key_pair

_NEW = frozenset({"sign", "encrypt"})
_HISTORICAL = frozenset({"decrypt", "verify"})


def _password(value, confirmation=None):
    if not isinstance(value, bytes) or not 1 <= len(value) <= 128:
        raise CryptoException("Cần mật khẩu bảo vệ khóa riêng (tối đa 128 byte).")
    if confirmation is not None and (
        not isinstance(confirmation, bytes) or not hmac.compare_digest(value, confirmation)
    ):
        raise CryptoException("Hai lần nhập mật khẩu bảo vệ khóa không khớp.")
    return value


class KeyService:
    def __init__(
        self, database, versions, access, clock=utc_now, *, audit=None, private_reader=None
    ):
        self._db, self._access, self._clock = database, access, clock
        self._versions: IKeyRepository = versions
        self._history: IKeyVersionReader = versions
        self._private_reader: IPrivateKeyReader = (
            versions if private_reader is None else private_reader
        )
        self._audit = audit or AuditLogger(database, access, clock)

    def generate(self, token, algorithm, password, confirmation, *, bits=None, days=365):
        return self._save(token, algorithm, password, confirmation, bits, days, replace=False)

    def replace(self, token, algorithm, password, confirmation, *, bits=None, days=365):
        return self._save(token, algorithm, password, confirmation, bits, days, replace=True)

    def _save(self, token, algorithm, password, confirmation, bits, days, *, replace):
        action = "replace_key" if replace else "create_key"
        with self._audit.operation(token, action, "own_keys") as op:
            with self._db.transaction() as conn:
                owner = self._access.require_permission(conn, token, Permission.OWN_KEYS)
                op.actor = op.subject = owner.id
                latest = self._versions.find_latest(conn, owner.id)
                if latest is None and replace:
                    raise CryptoException("Chưa có phiên bản khóa. Hãy tạo cặp khóa đầu tiên.")
                if latest is not None and not replace:
                    raise CryptoException("Đã từng có khóa. Hãy dùng chức năng thay cặp khóa.")

            if confirmation is None:
                raise CryptoException("Cần xác nhận mật khẩu bảo vệ khóa.")
            secret = _password(password, confirmation)
            # Keep key generation outside the writer lock. Both grants and latest ID
            # can change while the private key is being generated and encrypted.
            if algorithm == "ECC":
                validator = EllipticCurve.named("P-256").validate_public_key
                pair = generate_key_pair(algorithm, bits, days, validate_ecc_point=validator)
            else:
                pair = generate_key_pair(algorithm, bits, days)
            try:
                pem, der = pair.private.export_encrypted(secret), pair.public.export()
            finally:
                pair.private.wipe()

            with self._db.transaction(write=True) as conn:
                actor = self._access.require_permission(conn, token, Permission.OWN_KEYS)
                if actor.id != owner.id:
                    raise PermissionError("Chủ phiên đã thay đổi.")
                now = self._clock()
                version = KeyVersion(
                    uuid4().hex,
                    owner.id,
                    algorithm,
                    der,
                    stamp(now),
                    stamp(now + timedelta(days=days)),
                    None,
                    False,
                )
                self._versions.save(
                    conn, version, pem, expected_latest_id=latest.id if latest else None
                )
                self._audit.append(conn, owner.id, action, version.id)
        return version

    def get_public_key(self, conn, owner, key_id=None, *, purpose, sent_at=None):
        return self.resolve(conn, owner, key_id, purpose=purpose, sent_at=sent_at)

    def resolve(self, conn, owner, key_id, *, purpose, sent_at=None):
        if purpose in _NEW:
            key = self._versions.find_latest(conn, owner)
            if key is None or (key_id is not None and key.id != key_id):
                raise CryptoException("Không tìm thấy đúng khóa hiện hành.")
            now = stamp(self._clock())
        elif purpose in _HISTORICAL:
            if not key_id or not sent_at:
                raise CryptoException("Thiếu mã khóa hoặc thời điểm của tài liệu.")
            key = self._versions.find(conn, owner, key_id)
            if key is None:
                raise CryptoException("Không tìm thấy đúng phiên bản khóa lịch sử.")
            now = None
        else:
            raise ValueError("Unknown key purpose")
        if key.revoked:
            raise KeyRevokedException("Khóa đã bị thu hồi.")
        if not key.is_usable_for(purpose, sent_at, now):
            raise KeyExpiredException("Khóa không có hiệu lực tại thời điểm yêu cầu.")
        return key

    def private_material(self, conn, account, key_id, *, purpose, sent_at=None):
        if purpose not in {"sign", "decrypt"}:
            raise ValueError("Unsupported private-key operation")
        version = self.resolve(conn, account.id, key_id, purpose=purpose, sent_at=sent_at)
        return version, self._private_reader.read_private(conn, account.id, version.id)

    @staticmethod
    def unlock(version, pem, password):
        try:
            private = serialization.load_pem_private_key(pem, _password(password))
        except (ValueError, TypeError) as exc:
            raise CryptoException("Không mở được khóa riêng bằng mật khẩu bảo vệ đã nhập.") from exc
        pair = KeyPair.from_private(
            private, datetime.fromisoformat(version.starts), datetime.fromisoformat(version.expires)
        )
        if pair.public.export() != version.public_der or pair.public.algorithm != version.algorithm:
            pair.private.wipe()
            raise CryptoException("Vật liệu khóa không khớp phiên bản đã ghi.")
        return pair

    @staticmethod
    def public_material(version) -> PublicKey:
        return version.to_public_key()

    def lookup_public(self, token, owner):
        with self._audit.operation(token, "lookup_public_key", "key") as op:
            op.subject = normalize_id(owner)
            with self._db.transaction(write=True) as conn:
                actor = self._access.require_permission(conn, token, Permission.DOCUMENT_SEND)
                key = self.get_public_key(conn, op.subject, purpose="encrypt")
                self._audit.append(conn, actor.id, "lookup_public_key", op.subject)
                return key

    def list_for_revocation(self, token, owner):
        with self._audit.operation(token, "list_keys_for_revocation", "keys") as op:
            op.subject = normalize_id(owner)
            with self._db.transaction(write=True) as conn:
                actor = self._access.require_permission(conn, token, Permission.KEY_REVOKE)
                versions = self._history.list_versions(conn, op.subject)
                self._audit.append(conn, actor.id, "list_keys_for_revocation", op.subject)
                return versions

    def list_own(self, token):
        with (
            self._audit.operation(token, "list_own_keys", "own_keys"),
            self._db.transaction(write=True) as conn,
        ):
            actor = self._access.require_permission(conn, token, Permission.OWN_KEYS)
            versions = self._history.list_versions(conn, actor.id)
            self._audit.append(conn, actor.id, "list_own_keys", actor.id)
            return versions

    def revoke(self, token, owner, key_id):
        with self._audit.operation(token, "revoke_key", "key") as op:
            owner = normalize_id(owner)
            if not isinstance(key_id, str) or not re.fullmatch(r"[0-9a-f]{32}", key_id):
                raise CryptoException("Mã phiên bản khóa không hợp lệ.")
            op.subject = f"{owner}:{key_id}"
            with self._db.transaction() as conn:
                op.actor = self._access.require_permission(conn, token, Permission.KEY_REVOKE).id
            with self._db.transaction(write=True) as conn:
                actor = self._access.require_permission(conn, token, Permission.KEY_REVOKE)
                self._versions.revoke(conn, owner, key_id, revoked_at=stamp(self._clock()))
                self._audit.append(conn, actor.id, "revoke_key", op.subject)


# Preserve imports used by earlier versions of the account-backed application.
VersionedKeyService = KeyService
