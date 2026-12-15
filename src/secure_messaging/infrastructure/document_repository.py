"""Store one terminal outcome with its optional encrypted envelope."""

from sqlite3 import Connection
from typing import Protocol

from secure_messaging.entities.multiuser import Transfer
from secure_messaging.infrastructure.exceptions import CryptoException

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
)
_FIELDS = ",".join(_COLUMNS)


def _transfer(row):
    return Transfer(**{name: row[name] for name in _COLUMNS})


class IDocumentRepository(Protocol):
    def commit_outcome(
        self, conn: Connection, transfer: Transfer, envelope: bytes | None = None
    ) -> None: ...
    def list_inbox(self, conn: Connection, owner: str) -> list[Transfer]: ...
    def list_sent(self, conn: Connection, owner: str) -> list[Transfer]: ...
    def find_received(
        self, conn: Connection, owner: str, transfer_id: str
    ) -> tuple[Transfer, bytes] | None: ...


class SqliteDocumentRepository:
    def commit_outcome(self, conn, transfer, envelope=None):
        values = tuple(getattr(transfer, key) for key in _COLUMNS)
        conn.execute(
            f"INSERT INTO transfer({_FIELDS},envelope) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (*values, envelope),
        )

    def list_inbox(self, conn, owner):
        rows = conn.execute(
            f"""SELECT {_FIELDS} FROM transfer
                               WHERE recipient=? AND status='SENT' ORDER BY sent_at DESC,id""",
            (owner,),
        )
        return [_transfer(row) for row in rows]

    def list_sent(self, conn, owner):
        rows = conn.execute(
            f"SELECT {_FIELDS} FROM transfer WHERE sender=? ORDER BY sent_at DESC,id", (owner,)
        )
        return [_transfer(row) for row in rows]

    def find_received(self, conn, owner, transfer_id):
        row = conn.execute(
            f"""SELECT {_FIELDS},envelope FROM transfer
                              WHERE recipient=? AND id=? AND status='SENT'""",
            (owner, transfer_id),
        ).fetchone()
        if row is None:
            return None
        if not isinstance(row["envelope"], bytes):
            raise CryptoException("Gói trong hộp thư không hợp lệ.")
        return _transfer(row), row["envelope"]
