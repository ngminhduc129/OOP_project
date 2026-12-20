"""Store one terminal outcome with its optional encrypted envelope."""

from sqlite3 import Connection
from typing import Protocol

from secure_messaging.entities.multiuser import DocumentEnvelope, InboxEntry, SendTransaction
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.infrastructure.exchange_database import SqliteUnitOfWork

_COLUMNS = (
    "id",
    "sender",
    "recipient",
    "sent_at",
    "status",
    "signing_key_id",
    "recipient_key_id",
    "signing_algorithm",
    "encryption_algorithm",
    "reason",
    "signing_format_version",
)
_FIELDS = ",".join(_COLUMNS)


def _transfer(row):
    return SendTransaction(**{name: row[name] for name in _COLUMNS})


class IDocumentRepository(Protocol):
    def stage_outcome(
        self, conn: Connection, transfer: SendTransaction, envelope: DocumentEnvelope | None = None
    ) -> None: ...
    def list_inbox(self, conn: Connection, owner: str) -> list[InboxEntry]: ...
    def list_sent(self, conn: Connection, owner: str) -> list[SendTransaction]: ...
    def get_for_recipient(
        self, conn: Connection, transfer_id: str, recipient_id: str
    ) -> tuple[SendTransaction, DocumentEnvelope] | None: ...


class SqliteDocumentRepository(IDocumentRepository):
    def __init__(self, uow: SqliteUnitOfWork):
        self._uow = uow

    def stage_outcome(self, conn, transfer, envelope=None):
        self._uow.require_connection(conn)
        # V1 is read-only after migration. A write must never fall back to V1.
        metadata = (
            transfer.signing_key_id,
            transfer.recipient_key_id,
            transfer.signing_algorithm,
            transfer.encryption_algorithm,
        )
        if transfer.status == "SENT":
            if (
                transfer.signing_format_version != 2
                or not all(metadata)
                or not transfer.recipient
                or not isinstance(envelope, DocumentEnvelope)
                or not isinstance(envelope.ciphertext, bytes)
                or not envelope.ciphertext
            ):
                raise CryptoException("Giao dịch thiếu thông tin ký hoặc gói mã hóa.")
            try:
                transfer = transfer.with_envelope(envelope)
            except ValueError as exc:
                raise CryptoException(str(exc)) from exc
        elif transfer.status == "FAILED" and any(
            value is not None
            for value in (*metadata, transfer.signing_format_version, envelope, transfer.envelope)
        ):
            raise CryptoException("Giao dịch lỗi không được chứa thông tin khóa hoặc gói mã hóa.")
        values = tuple(getattr(transfer, key) for key in _COLUMNS)
        conn.execute(
            f"INSERT INTO transfer({_FIELDS},envelope) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (*values, transfer.envelope.ciphertext if transfer.envelope is not None else None),
        )

    def list_inbox(self, conn, owner):
        self._uow.require_connection(conn)
        rows = conn.execute(
            """SELECT id,sender,sent_at FROM transfer
               WHERE recipient=? AND status='SENT' ORDER BY sent_at DESC,id""",
            (owner,),
        )
        return [InboxEntry(*row) for row in rows]

    def list_sent(self, conn, owner):
        self._uow.require_connection(conn)
        rows = conn.execute(
            f"SELECT {_FIELDS} FROM transfer WHERE sender=? ORDER BY sent_at DESC,id", (owner,)
        )
        return [_transfer(row) for row in rows]

    def get_for_recipient(self, conn, transfer_id, recipient_id):
        self._uow.require_connection(conn)
        row = conn.execute(
            f"""SELECT {_FIELDS},envelope FROM transfer
                              WHERE recipient=? AND id=? AND status='SENT'""",
            (recipient_id, transfer_id),
        ).fetchone()
        if row is None:
            return None
        if not isinstance(row["envelope"], bytes):
            raise CryptoException("Gói trong hộp thư không hợp lệ.")
        transfer = _transfer(row)
        try:
            envelope = DocumentEnvelope.for_transaction(transfer, row["envelope"])
            return transfer.with_envelope(envelope), envelope
        except ValueError as exc:
            raise CryptoException("Gói trong hộp thư thiếu thông tin định tuyến.") from exc
