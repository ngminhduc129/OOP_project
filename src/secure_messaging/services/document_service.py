"""UC13/14/17/20: account-backed send, verify-before-release, inbox, and sent history."""

import re
from dataclasses import replace
from datetime import datetime
from uuid import uuid4

from secure_messaging.business.signing.document_payload import DocumentPayload, validate_document
from secure_messaging.entities.cipher_type import CipherType
from secure_messaging.entities.multiuser import (
    DocumentEnvelope,
    SendTransaction,
    sent_stamp,
    stamp,
    utc_now,
)
from secure_messaging.infrastructure.document_repository import IDocumentRepository
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.infrastructure.exchange_database import SqliteUnitOfWork
from secure_messaging.infrastructure.key_errors import KeyRevokedException
from secure_messaging.services.access_service import AccessService, Permission
from secure_messaging.services.account_service import AccountService, normalize_id
from secure_messaging.services.cipher_factory import CipherFactory
from secure_messaging.services.crypto_context_factory import CryptoContextFactory, signing_profile
from secure_messaging.services.exchange_audit import AuditLogger
from secure_messaging.services.versioned_key_service import KeyService

_TRANSFER_ID = re.compile(r"[0-9a-f]{32}")


def _cipher_type(version):
    if version.algorithm not in ("RSA", "ECC"):
        raise CryptoException("Thuật toán khóa không được hỗ trợ.")
    return CipherType(version.algorithm)


class DocumentService:
    def __init__(
        self,
        database: SqliteUnitOfWork,
        accounts: AccountService,
        access: AccessService,
        keys: KeyService,
        documents: IDocumentRepository,
        clock=utc_now,
        *,
        audit: AuditLogger | None = None,
        crypto: CryptoContextFactory | None = None,
    ):
        self._db, self._accounts, self._access = database, accounts, access
        self._keys, self._documents, self._clock = keys, documents, clock
        self._audit = audit or AuditLogger(database, access, clock)
        self._crypto = crypto or CryptoContextFactory()

    def _recipient(self, conn, recipient, expected_key=None):
        status = self._accounts.get_status(conn, recipient)
        return self._recipient_key(conn, recipient, status, expected_key)

    def _recipient_key(self, conn, recipient, active, expected_key=None):
        if active is not True:
            raise CryptoException("Người nhận không tồn tại hoặc không hoạt động.")
        return self._keys.get_public_key(conn, recipient, expected_key, purpose="encrypt")

    def _check_sender(self, conn, token, expected_owner):
        if (
            self._access.require_permission(conn, token, Permission.DOCUMENT_SEND).id
            != expected_owner
        ):
            raise PermissionError("Phiên không thuộc người gửi.")

    def send(self, token, recipient_id, name, content, key_password, *, hash_algorithm="SHA256"):
        with self._audit.operation(token, "send_document", "") as op:
            # No transaction ID or history row until a sender has been authorized.
            with self._db.transaction() as conn:
                actor = self._access.require_permission(conn, token, Permission.DOCUMENT_SEND)
                op.actor = actor.id
            op.subject = uuid4().hex
            return self._deliver(
                op, token, actor, recipient_id, name, content, key_password, hash_algorithm
            )

    def _deliver(self, op, token, actor, recipient_id, name, content, key_password, hash_algorithm):
        outcome = SendTransaction(
            op.subject, actor.id, "", sent_stamp(self._clock()), "FAILED", signing_format_version=2
        )
        stage = "invalid_recipient"
        try:
            recipient = normalize_id(recipient_id)
            with self._db.transaction() as conn:
                self._check_sender(conn, token, actor.id)
                recipient_status = self._accounts.get_status(conn, recipient)
                if recipient_status is not None:
                    outcome = replace(outcome, recipient=recipient)
                recipient_key = self._recipient_key(conn, recipient, recipient_status)
                kind = _cipher_type(recipient_key)
                outcome = replace(
                    outcome, recipient_key_id=recipient_key.id, encryption_algorithm=kind.value
                )
                stage = "signing_key"
                signing_key, pem = self._keys.private_material(conn, actor, None, purpose="sign")
            stage = "invalid_document"
            document = validate_document(name, content)
            stage = "invalid_profile"
            outcome = replace(
                outcome,
                signing_key_id=signing_key.id,
                signing_algorithm=signing_profile(signing_key.algorithm, hash_algorithm),
            )
            stage = "signing_failed"
            pair = self._keys.unlock(signing_key, pem, key_password)
            try:
                messenger = self._crypto.create_context(op.observer, actor.id, pair)
                signer = self._crypto.create_signer(
                    outcome.signing_format_version, outcome.signing_algorithm
                )
                messenger.set_signer(signer)
                payload = messenger.sign_document(document, outcome)
            finally:
                pair.private.wipe()
            stage = "delivery_recheck_or_write_failed"
            # UC1 resolves the exact recipient key selected by UC13 again after signing.
            with self._db.transaction() as conn:
                current_recipient = self._recipient(conn, recipient, recipient_key.id)
                if current_recipient != recipient_key:
                    raise CryptoException("Khóa nhận đã thay đổi trước khi mã hóa.")
            stage = "encryption_failed"
            # The recipient's private key never enters the sending process.
            public = self._keys.public_material(current_recipient)
            messenger.set_cipher(CipherFactory.create_asymmetric(kind, public))
            envelope = DocumentEnvelope.seal(payload, messenger.send)
            stage = "delivery_recheck_or_write_failed"
            success = replace(outcome, status="SENT")
            with self._db.transaction(write=True) as conn:
                self._check_sender(conn, token, actor.id)
                latest_recipient = self._recipient(conn, recipient, recipient_key.id)
                latest_signer = self._keys.get_public_key(
                    conn, actor.id, signing_key.id, purpose="sign"
                )
                if (
                    latest_recipient != recipient_key
                    or latest_signer != signing_key
                    or not recipient_key.valid_at(success.sent_at)
                    or not signing_key.valid_at(success.sent_at)
                ):
                    raise CryptoException("Khóa đã thay đổi hoặc không hợp lệ tại thời điểm ký.")
                self._documents.stage_outcome(conn, success, envelope)
                op.complete(conn)
            return success
        except (CryptoException, PermissionError) as exc:
            if isinstance(exc, KeyRevokedException):
                stage = "Key revoked"
            elif isinstance(exc, PermissionError):
                stage = "denied"
            # Any SENT row and its audit events have rolled back. Record just one
            # terminal outcome. If this transaction fails too, propagate the error.
            failed = SendTransaction(
                outcome.id,
                outcome.sender,
                outcome.recipient,
                outcome.sent_at,
                "FAILED",
                reason=stage,
                signing_format_version=None,
            )
            with self._db.transaction(write=True) as conn:
                self._documents.stage_outcome(conn, failed)
                op.complete(conn, result=stage)
            return failed

    def list_inbox(self, token):
        return self._list(
            token, "list_inbox", Permission.DOCUMENT_RECEIVE, self._documents.list_inbox
        )

    def list_sent(self, token):
        return self._list(token, "list_sent", Permission.DOCUMENT_SEND, self._documents.list_sent)

    def _list(self, token, action, permission, query):
        with self._audit.operation(token, action, "") as op:
            # UC17/20 reject before entering the write transaction, then
            # authorize again on the connection used for the read and audit.
            with self._db.transaction() as conn:
                op.actor = self._access.require_permission(conn, token, permission).id
            with self._db.transaction(write=True) as conn:
                owner = self._access.require_permission(conn, token, permission).id
                if owner != op.actor:
                    raise PermissionError("Phiên không thuộc chủ danh sách.")
                op.subject = owner
                rows = query(conn, owner)
                op.complete(conn)
            return rows

    def _receive_snapshot(self, conn, token, transfer_id, op):
        actor = self._access.require_permission(conn, token, Permission.DOCUMENT_RECEIVE)
        op.actor = actor.id
        item = self._documents.get_for_recipient(conn, transfer_id, actor.id)
        if item is None:
            raise PermissionError("Không tìm thấy tài liệu trong hộp thư của phiên này.")
        tx, envelope = item
        try:
            sent_at = datetime.fromisoformat(tx.sent_at)
            convert = sent_stamp if tx.signing_format_version == 2 else stamp
            if sent_at.tzinfo is None or convert(sent_at) != tx.sent_at:
                raise ValueError
        except (TypeError, ValueError, OverflowError) as exc:
            raise CryptoException("Thời điểm gửi không hợp lệ.") from exc
        rk, pem = self._keys.private_material(
            conn, actor, tx.recipient_key_id, purpose="decrypt", sent_at=tx.sent_at
        )
        return tx, envelope, rk, pem

    def _get_signer_version(self, conn, tx):
        return self._keys.get_public_key(
            conn, tx.sender, tx.signing_key_id, purpose="verify", sent_at=tx.sent_at
        )

    def receive(self, token, transfer_id, key_password):
        with self._audit.operation(token, "receive_document", "") as op:
            if not isinstance(transfer_id, str) or not _TRANSFER_ID.fullmatch(transfer_id):
                raise CryptoException("Mã giao dịch không hợp lệ.")
            op.subject = transfer_id
            return self._open_verified(op, token, transfer_id, key_password)

    def _open_verified(self, op, token, transfer_id, key_password):
        with self._db.transaction() as conn:
            snapshot = self._receive_snapshot(conn, token, transfer_id, op)
        tx, envelope, rk, pem = snapshot
        kind = _cipher_type(rk)
        if kind.value != tx.encryption_algorithm:
            raise CryptoException("Thuật toán trong gói không khớp phiên bản khóa.")
        pair = self._keys.unlock(rk, pem, key_password)
        try:
            messenger = self._crypto.create_context(op.observer, tx.recipient)
            messenger.set_cipher(CipherFactory.create_asymmetric(kind, pair))
            try:
                payload = envelope.open(tx, messenger.receive, DocumentPayload.decode)
            except ValueError as exc:
                raise CryptoException(str(exc)) from exc
            # SD04: match the decrypted package to its transaction before UC6
            # resolves the exact historical signing key from that transaction.
            signer = self._crypto.create_signer(tx.signing_format_version, tx.signing_algorithm)
            with self._db.transaction() as conn:
                owner = self._access.require_permission(conn, token, Permission.DOCUMENT_RECEIVE)
                if owner.id != tx.recipient:
                    raise PermissionError("Phiên không thuộc người nhận.")
                sk = self._get_signer_version(conn, tx)
            if signer.key_type != sk.algorithm or signer.algorithm != tx.signing_algorithm:
                raise CryptoException("Thuật toán trong gói không khớp phiên bản khóa.")
            messenger.set_signer(signer)
            if not messenger.verify_document(payload, self._keys.public_material(sk)):
                raise CryptoException("Chữ ký không hợp lệ; không trả bản rõ.")
            # Check ownership, permission, exact envelope and both historical key
            # versions again in the write transaction immediately before release.
            with self._db.transaction(write=True) as conn:
                if (
                    self._receive_snapshot(conn, token, transfer_id, op) != snapshot
                    or self._get_signer_version(conn, tx) != sk
                ):
                    raise CryptoException("Tài liệu hoặc khóa đã thay đổi; không trả bản rõ.")
                op.complete(conn)
            return payload.document
        finally:
            # Python cannot guarantee secure erasure of immutable bytes.
            pair.private.wipe()
            payload = None
