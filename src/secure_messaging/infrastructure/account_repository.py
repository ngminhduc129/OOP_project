"""Account/session persistence. Authorization stays in the service layer."""

from collections.abc import Iterable
from sqlite3 import Connection, Row
from typing import Protocol

from secure_messaging.entities.multiuser import User
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.infrastructure.exchange_database import SqliteUnitOfWork


class IAccountRepository(Protocol):
    def find_account(self, conn: Connection, account_id: str) -> Row | None: ...
    def save_account(
        self,
        conn: Connection,
        account_id: str,
        *,
        new_record: tuple[str, str] | None = None,
        bootstrap: bool = False,
        fields: dict[str, object] | None = None,
        roles: Iterable[str] | None = None,
        required_active_roles: frozenset[str] | None = None,
        invalidate_at: str | None = None,
    ) -> None: ...
    def find_session(self, conn: Connection, token_hash: str, now: str) -> str | None: ...
    def save_session(
        self, conn: Connection, token_hash: str, account_id: str, expires: str, created_at: str
    ) -> None: ...


class IAccountDirectory(Protocol):
    def is_empty(self, conn: Connection) -> bool: ...
    def account(self, conn: Connection, row: Row) -> User: ...
    def active_ids(self, conn: Connection) -> list[str]: ...
    def list_accounts(self, conn: Connection) -> list[User]: ...


class IRoleReader(Protocol):
    def get_roles(self, conn: Connection, account_id: str) -> frozenset[str]: ...
    def active_roles(self, conn: Connection) -> frozenset[str]: ...


class ISessionRevoker(Protocol):
    def revoke_session(self, conn: Connection, token_hash: str, at: str) -> None: ...


class SqliteAccountRepository(IAccountRepository, IAccountDirectory, IRoleReader, ISessionRevoker):
    def __init__(self, uow: SqliteUnitOfWork | None = None):
        self._uow = uow

    def _connection(self, conn):
        if self._uow is not None:
            return self._uow.require_connection(conn)
        return conn

    def is_empty(self, conn):
        conn = self._connection(conn)
        return conn.execute("SELECT 1 FROM account LIMIT 1").fetchone() is None

    def find_account(self, conn, account_id):
        conn = self._connection(conn)
        return conn.execute("SELECT * FROM account WHERE id=?", (account_id,)).fetchone()

    get = find_account  # Compatibility with existing callers of the SQLite adapter.

    def get_roles(self, conn, account_id):
        conn = self._connection(conn)
        rows = conn.execute("SELECT role FROM account_role WHERE account_id=?", (account_id,))
        return frozenset(row[0] for row in rows)

    def find_session(self, conn, token_hash, now):
        conn = self._connection(conn)
        row = conn.execute(
            """SELECT s.account_id FROM session s
               LEFT JOIN session_lifecycle l ON l.token_hash=s.token_hash
               WHERE s.token_hash=? AND s.expires>? AND l.revoked_at IS NULL
                 AND (l.created_at IS NULL OR l.created_at<=?)""",
            (token_hash, now, now),
        ).fetchone()
        return None if row is None else row[0]

    lookup_session = find_session

    def invalidate_sessions(self, conn, account_id, at):
        conn = self._connection(conn)
        # Keep the historical timestamp but remove the active entry, so an older
        # executable that only understands the session table also rejects it.
        conn.execute(
            """INSERT INTO session_lifecycle (token_hash, expires, revoked_at)
               SELECT token_hash, expires, ? FROM session WHERE account_id=?
               ON CONFLICT(token_hash) DO UPDATE SET revoked_at=excluded.revoked_at""",
            (at, account_id),
        )
        conn.execute("DELETE FROM session WHERE account_id=?", (account_id,))

    def create(self, conn, account_id, name, password_hash, roles=("user",)):
        conn = self._connection(conn)
        conn.execute("INSERT INTO account VALUES (?,?,?,1)", (account_id, name, password_hash))
        self.set_roles(conn, account_id, roles)

    def save_account(
        self,
        conn: Connection,
        account_id: str,
        *,
        new_record: tuple[str, str] | None = None,
        bootstrap: bool = False,
        fields: dict[str, object] | None = None,
        roles: Iterable[str] | None = None,
        required_active_roles: frozenset[str] | None = None,
        invalidate_at: str | None = None,
    ) -> None:
        """Stage changes, guards and session invalidation in the caller's write transaction."""
        conn = self._connection(conn)
        if bootstrap and (new_record is None or not self.is_empty(conn)):
            raise PermissionError("Chỉ khởi tạo quản trị viên khi CSDL chưa có tài khoản.")
        if new_record is not None:
            if roles is None or fields is not None:
                raise ValueError("A new account needs its initial roles, not an update")
            self.create(conn, account_id, *new_record, roles)
        else:
            if fields:
                self.change(conn, account_id, **fields)
            if roles is not None:
                self.set_roles(conn, account_id, roles)
        if required_active_roles is not None and not (
            self.active_roles(conn) & required_active_roles
        ):
            raise CryptoException("Cần duy trì ít nhất một tài khoản hoạt động có quyền ROLE_ASSIGN.")
        if invalidate_at is not None:
            self.invalidate_sessions(conn, account_id, invalidate_at)

    def account(self, conn, row):
        return User(row["id"], row["name"], bool(row["active"]), self.get_roles(conn, row["id"]))

    def set_roles(self, conn, account_id, roles: Iterable[str]):
        conn = self._connection(conn)
        conn.execute("DELETE FROM account_role WHERE account_id=?", (account_id,))
        conn.executemany(
            "INSERT INTO account_role VALUES (?,?)", ((account_id, role) for role in roles)
        )

    def save_session(self, conn, token_hash, account_id, expires, created_at):
        conn = self._connection(conn)
        conn.execute("DELETE FROM session_lifecycle WHERE expires<=?", (created_at,))
        conn.execute(
            "INSERT INTO session (token_hash, account_id, expires) VALUES (?,?,?)",
            (token_hash, account_id, expires),
        )
        conn.execute(
            "INSERT INTO session_lifecycle (token_hash, expires, created_at) VALUES (?,?,?)",
            (token_hash, expires, created_at),
        )

    create_session = save_session

    def revoke_session(self, conn, token_hash, at):
        conn = self._connection(conn)
        conn.execute(
            """INSERT INTO session_lifecycle (token_hash, expires, revoked_at)
               SELECT token_hash, expires, ? FROM session WHERE token_hash=?
               ON CONFLICT(token_hash) DO UPDATE SET revoked_at=excluded.revoked_at""",
            (at, token_hash),
        )
        conn.execute("DELETE FROM session WHERE token_hash=?", (token_hash,))

    def change(self, conn, account_id, **fields):
        conn = self._connection(conn)
        # Column names come only from this allow-list; values always use placeholders.
        if not fields or fields.keys() - {"name", "active", "password_hash"}:
            raise ValueError("Unexpected account fields")
        assignments = ",".join(f"{key}=?" for key in fields)
        conn.execute(f"UPDATE account SET {assignments} WHERE id=?", (*fields.values(), account_id))

    def active_ids(self, conn):
        conn = self._connection(conn)
        return [row[0] for row in conn.execute("SELECT id FROM account WHERE active=1 ORDER BY id")]

    def list_accounts(self, conn):
        conn = self._connection(conn)
        rows = conn.execute("SELECT id,name,active FROM account ORDER BY id").fetchall()
        return [self.account(conn, row) for row in rows]

    def active_roles(self, conn):
        conn = self._connection(conn)
        rows = conn.execute(
            """SELECT DISTINCT r.role FROM account_role r
               JOIN account a ON a.id = r.account_id WHERE a.active = 1"""
        )
        return frozenset(row[0] for row in rows)
