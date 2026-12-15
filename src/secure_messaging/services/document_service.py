"""UC13/14/17/20: account-backed send, verify-before-release, inbox, and sent history."""

import re
from dataclasses import replace
from datetime import datetime
from uuid import uuid4

from secure_messaging.business.signing.document_payload import (
    pack,
    signed_bytes,
    unpack,
    validate_document,
)
from secure_messaging.business.signing.signers import EcdsaSigner, RsaSigner
from secure_messaging.entities.cipher_type import CipherType
from secure_messaging.entities.identity import DigitalSignature, User
from secure_messaging.entities.multiuser import Transfer, stamp, utc_now
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.infrastructure.exchange_database import record_audit
from secure_messaging.services.account_service import normalize_id
from secure_messaging.services.cipher_factory import CipherFactory
from secure_messaging.services.messenger import SecureMessenger

_CIPHERS = {"RSA": CipherType.RSA, "ECC": CipherType.ECC}
_TRANSFER_ID = re.compile(r"[0-9a-f]{32}")
_SIGNERS = {"RSA": RsaSigner, "ECC": EcdsaSigner}


class _BoundKey:
    """SecureMessenger contract adapter that permits only an already authorized private key."""

    def __init__(self, owner, pair):
        self._owner, self._pair = owner, pair

    def ensure_usable(self, owner):
        if owner != self._owner or self._pair is None:
            raise PermissionError("Không có khóa ký được phép sử dụng.")
        return self._pair


class DocumentService:
    def __init__(self, database, accounts, access, keys, documents, clock=utc_now):
        self._db, self._accounts, self._access = database, accounts, access
        self._keys, self._documents, self._clock = keys, documents, clock

    def _recipient(self, conn, recipient, expected_key=None):
        account = self._accounts.get(conn, recipient)
        if account is None or not account["active"]:
            raise CryptoException("Người nhận không tồn tại hoặc không hoạt động.")
        return self._keys.get_public_key(conn, recipient, expected_key, purpose="encrypt")

    def send(self, token, recipient_id, name, content, key_password):
        # There is no sender or owner argument; the session identifies the caller.
        with self._db.transaction() as conn:
            actor = self._access.require_permission(conn, token, "document_send")
        outcome = Transfer(uuid4().hex, actor.id, "", stamp(self._clock()), "FAILED")
        stage = "invalid_recipient"
        try:
            recipient = normalize_id(recipient_id)
            outcome = replace(outcome, recipient=recipient)
            with self._db.transaction() as conn:
                self._access.require_permission(conn, token, "document_send")
                recipient_key = self._recipient(conn, recipient)
                outcome = replace(
                    outcome,
                    recipient_key_id=recipient_key.id,
                    encryption_algorithm=_CIPHERS[recipient_key.algorithm].value,
                )
                stage = "signing_key"
                signing_key, pem = self._keys.private_material(conn, actor, None, purpose="sign")
                signer = _SIGNERS[signing_key.algorithm]()
                outcome = replace(
                    outcome,
                    signing_key_id=signing_key.id,
                    signing_algorithm=signer.algorithm,
                    sent_at=stamp(self._clock()),
                )
            stage = "invalid_document"
            document = validate_document(name, content)
            stage = "signing_failed"
            pair = self._keys.unlock(signing_key, pem, key_password)
            try:
                messenger = SecureMessenger(_BoundKey(actor.id, pair), User(actor.id))
                messenger.set_signer(signer)
                signature = messenger.sign(
                    signed_bytes(outcome, document), actor.id, signer.algorithm
                )
            finally:
                pair.private.wipe()
            stage = "encryption_failed"
            # No recipient private key is read or unlocked during send.
            public = self._keys.public_material(recipient_key)
            messenger.set_cipher(
                CipherFactory.create_asymmetric(_CIPHERS[recipient_key.algorithm], public)
            )
            envelope = messenger.send(pack(document, signature.value))
            stage = "delivery_recheck_or_write_failed"
            success = replace(outcome, status="SENT")
            with self._db.transaction(write=True) as conn:
                self._access.require_permission(conn, token, "document_send")
                self._recipient(conn, recipient, recipient_key.id)
                self._keys.get_public_key(conn, actor.id, signing_key.id, purpose="sign")
                if not recipient_key.valid_at(success.sent_at) or not signing_key.valid_at(
                    success.sent_at
                ):
                    raise CryptoException("Khóa không hợp lệ tại thời điểm ký gói.")
                self._documents.commit_outcome(conn, success, envelope)
                record_audit(conn, stamp(self._clock()), actor.id, "send_document", success.id)
            return success
        except (CryptoException, PermissionError):
            failed = replace(outcome, reason=stage)
            with self._db.transaction(write=True) as conn:
                self._documents.commit_outcome(conn, failed)
                record_audit(
                    conn, stamp(self._clock()), actor.id, "send_document", failed.id, stage
                )
            return failed

    def list_inbox(self, token):
        with self._db.transaction() as conn:
            owner = self._access.require_permission(conn, token, "document_receive").id
            return self._documents.list_inbox(conn, owner)

    def list_sent(self, token):
        with self._db.transaction() as conn:
            owner = self._access.require_permission(conn, token, "document_send").id
            return self._documents.list_sent(conn, owner)

    def _receive_snapshot(self, conn, token, transfer_id):
        actor = self._access.require_permission(conn, token, "document_receive")
        item = self._documents.find_received(conn, actor.id, transfer_id)
        if item is None:
            raise PermissionError("Không tìm thấy tài liệu trong hộp thư của phiên này.")
        tx, envelope = item
        rk, pem = self._keys.private_material(
            conn, actor, tx.recipient_key_id, purpose="decrypt", sent_at=tx.sent_at
        )
        sk = self._keys.get_public_key(
            conn, tx.sender, tx.signing_key_id, purpose="verify", sent_at=tx.sent_at
        )
        return actor, tx, envelope, rk, pem, sk

    def receive(self, token, transfer_id, key_password):
        if not isinstance(transfer_id, str) or not _TRANSFER_ID.fullmatch(transfer_id):
            raise CryptoException("Mã giao dịch không hợp lệ.")
        with self._db.transaction() as conn:
            actor = self._access.require_session(conn, token)
        try:
            return self._open_verified(token, transfer_id, key_password)
        except (CryptoException, PermissionError):
            with self._db.transaction(write=True) as conn:
                record_audit(
                    conn, stamp(self._clock()), actor.id, "receive_document", transfer_id, "denied"
                )
            raise

    def _open_verified(self, token, transfer_id, key_password):
        with self._db.transaction() as conn:
            actor, tx, envelope, rk, pem, sk = self._receive_snapshot(conn, token, transfer_id)
        signer = _SIGNERS[sk.algorithm]()
        if (
            signer.algorithm != tx.signing_algorithm
            or _CIPHERS[rk.algorithm].value != tx.encryption_algorithm
        ):
            raise CryptoException("Thuật toán trong gói không khớp phiên bản khóa.")
        pair = self._keys.unlock(rk, pem, key_password)
        raw = doc = signature_bytes = cipher = None
        try:
            messenger = SecureMessenger(_BoundKey(actor.id, None), User(actor.id))
            cipher = CipherFactory.create_asymmetric(_CIPHERS[rk.algorithm], pair)
            messenger.set_cipher(cipher)
            raw = messenger.receive(envelope)
            doc, signature_bytes = unpack(raw)
            messenger.set_signer(signer)
            signature = DigitalSignature(
                signature_bytes, tx.sender, signer.algorithm, datetime.fromisoformat(tx.sent_at)
            )
            if not messenger.verify(
                signed_bytes(tx, doc), signature, self._keys.public_material(sk)
            ):
                raise CryptoException("Chữ ký không hợp lệ; không trả bản rõ.")
            with self._db.transaction(write=True) as conn:
                latest = self._receive_snapshot(conn, token, transfer_id)
                if latest[1] != tx or latest[2] != envelope:
                    raise CryptoException("Bản ghi tài liệu đã thay đổi; không trả bản rõ.")
                record_audit(conn, stamp(self._clock()), actor.id, "receive_document", tx.id)
            return doc
        finally:
            # Drop references on every path. Python cannot guarantee secure erasure of immutable bytes.
            pair.private.wipe()
            raw = doc = signature_bytes = cipher = None
