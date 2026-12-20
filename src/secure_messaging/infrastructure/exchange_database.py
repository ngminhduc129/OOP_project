"""Shared SQLite transaction boundary for local multi-user services."""

import sqlite3
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

from secure_messaging.infrastructure.exceptions import CryptoException

_SCHEMA = """
CREATE TABLE IF NOT EXISTS account (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, password_hash TEXT NOT NULL,
 active INTEGER NOT NULL CHECK(active IN (0,1))
);
CREATE TABLE IF NOT EXISTS account_role (
 account_id TEXT NOT NULL REFERENCES account(id), role TEXT NOT NULL,
 PRIMARY KEY(account_id, role)
);
CREATE TABLE IF NOT EXISTS session (
 token_hash TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES account(id),
 expires TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS session_account ON session(account_id);
CREATE TABLE IF NOT EXISTS session_lifecycle (
 token_hash TEXT PRIMARY KEY, expires TEXT NOT NULL, created_at TEXT, revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS session_lifecycle_expires ON session_lifecycle(expires);
CREATE TABLE IF NOT EXISTS key_version (
 id TEXT PRIMARY KEY, owner TEXT NOT NULL REFERENCES account(id), algorithm TEXT NOT NULL,
 public_der BLOB NOT NULL, encrypted_pem BLOB NOT NULL,
 starts TEXT NOT NULL, expires TEXT NOT NULL, retired_at TEXT,
 revoked_at TEXT, revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1)), CHECK(starts < expires)
);
CREATE UNIQUE INDEX IF NOT EXISTS one_current_key ON key_version(owner) WHERE retired_at IS NULL;
CREATE TABLE IF NOT EXISTS transfer (
 id TEXT PRIMARY KEY, sender TEXT NOT NULL REFERENCES account(id), recipient TEXT NOT NULL,
 sent_at TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('SENT','FAILED')),
 signing_key_id TEXT REFERENCES key_version(id),
 recipient_key_id TEXT REFERENCES key_version(id),
 signing_algorithm TEXT, encryption_algorithm TEXT, reason TEXT, envelope BLOB,
 signing_format_version INTEGER DEFAULT 1,
 CHECK ((status='SENT' AND signing_key_id IS NOT NULL AND recipient_key_id IS NOT NULL
        AND signing_algorithm IS NOT NULL AND encryption_algorithm IS NOT NULL
        AND signing_format_version IS NOT NULL AND reason IS NULL AND envelope IS NOT NULL)
    OR (status='FAILED' AND reason IS NOT NULL AND envelope IS NULL))
);
CREATE INDEX IF NOT EXISTS transfer_inbox ON transfer(recipient,status,sent_at);
CREATE INDEX IF NOT EXISTS transfer_history ON transfer(sender,sent_at);
CREATE TABLE IF NOT EXISTS exchange_audit (
 seq INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL,
 action TEXT NOT NULL, subject TEXT NOT NULL, result TEXT NOT NULL, reason TEXT
);
"""


class SqliteUnitOfWork:
    """Every invocation owns its connection until commit or rollback."""

    def __init__(self, path):
        self.path = Path(path)
        self._connections = ContextVar("exchange_uow_connections", default=())

    def require_connection(self, conn):
        """Repositories use the live transaction supplied by this UoW's caller."""
        if not any(open_conn is conn for open_conn in self._connections.get()) or not conn.in_transaction:
            raise CryptoException("Kết nối không thuộc giao dịch SQLite đang mở.")
        return conn

    @staticmethod
    def begin(conn, *, write=False):
        conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")

    @staticmethod
    def commit(conn):
        conn.commit()

    @staticmethod
    def rollback(conn):
        conn.rollback()

    @contextmanager
    def transaction(self, *, write=False):
        conn = scope = None
        try:
            conn = sqlite3.connect(self.path, timeout=10, isolation_level=None)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys=ON")
            self.begin(conn, write=write)
            scope = self._connections.set((*self._connections.get(), conn))
            yield conn
            self.commit(conn)
        except sqlite3.Error as exc:
            if conn is not None:
                self.rollback(conn)
            raise CryptoException("Không thể hoàn tất giao dịch SQLite.") from exc
        except BaseException:
            if conn is not None:
                self.rollback(conn)
            raise
        finally:
            if scope is not None:
                self._connections.reset(scope)
            if conn is not None:
                conn.close()


class ExchangeDatabase(SqliteUnitOfWork):
    def __init__(self, path):
        super().__init__(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.transaction(write=True) as conn:
            # executescript would implicitly commit, separating checks from ALTER.
            for statement in _SCHEMA.split(";"):
                if statement.strip():
                    conn.execute(statement)
            if "reason" not in {
                r["name"] for r in conn.execute("PRAGMA table_info(exchange_audit)")
            }:
                conn.execute("ALTER TABLE exchange_audit ADD COLUMN reason TEXT")
            if "revoked_at" not in {
                r["name"] for r in conn.execute("PRAGMA table_info(key_version)")
            }:
                conn.execute("ALTER TABLE key_version ADD COLUMN revoked_at TEXT")
            if "signing_format_version" not in {
                r["name"] for r in conn.execute("PRAGMA table_info(transfer)")
            }:
                conn.execute(
                    "ALTER TABLE transfer ADD COLUMN signing_format_version INTEGER DEFAULT 1"
                )


def record_audit(conn, at, actor, action, subject, result="ok"):
    reason = {
        "ok": None,
        "denied": "permission_or_session_denied",
        "invalid": "invalid_signature",
        "error": "operation_failed",
    }.get(result, result)
    conn.execute(
        "INSERT INTO exchange_audit(at,actor,action,subject,result,reason) VALUES (?,?,?,?,?,?)",
        (at, actor, action, subject, result, reason),
    )
