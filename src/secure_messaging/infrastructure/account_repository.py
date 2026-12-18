"""Account/session persistence. Authorization stays in the service layer."""

from collections.abc import Iterable
from sqlite3 import Connection, Row
from typing import Protocol

from secure_messaging.entities.multiuser import Account


class IAccountRepository(Protocol):
    def get(self, conn: Connection, account_id: str) -> Row | None: ...
    def get_roles(self, conn: Connection, account_id: str) -> frozenset[str]: ...
    def lookup_session(self, conn: Connection, token_hash: str, now: str) -> str | None: ...
    def invalidate_sessions(self, conn: Connection, account_id: str) -> None: ...


class SqliteAccountRepository:
    def is_empty(self, conn):
        return conn.execute("SELECT 1 FROM account LIMIT 1").fetchone() is None

    def get(self, conn, account_id):
        return conn.execute("SELECT * FROM account WHERE id=?", (account_id,)).fetchone()

    def get_roles(self, conn, account_id):
        rows = conn.execute("SELECT role FROM account_role WHERE account_id=?", (account_id,))
        return frozenset(row[0] for row in rows)

    def lookup_session(self, conn, token_hash, now):
        row = conn.execute(
            "SELECT account_id FROM session WHERE token_hash=? AND expires>?", (token_hash, now)
        ).fetchone()
        return None if row is None else row[0]

    def invalidate_sessions(self, conn, account_id):
        conn.execute("DELETE FROM session WHERE account_id=?", (account_id,))

    def create(self, conn, account_id, name, password_hash, roles=("user",)):
        conn.execute("INSERT INTO account VALUES (?,?,?,1)", (account_id, name, password_hash))
        self.set_roles(conn, account_id, roles)

    def account(self, conn, row):
        return Account(row["id"], row["name"], bool(row["active"]), self.get_roles(conn, row["id"]))

    def set_roles(self, conn, account_id, roles: Iterable[str]):
        conn.execute("DELETE FROM account_role WHERE account_id=?", (account_id,))
        conn.executemany(
            "INSERT INTO account_role VALUES (?,?)", ((account_id, role) for role in roles)
        )

    def create_session(self, conn, token_hash, account_id, expires):
        conn.execute("INSERT INTO session VALUES (?,?,?)", (token_hash, account_id, expires))

    def delete_session(self, conn, token_hash):
        conn.execute("DELETE FROM session WHERE token_hash=?", (token_hash,))

    def change(self, conn, account_id, **fields):
        # Column names come only from this allow-list; values always use placeholders.
        if not fields or fields.keys() - {"name", "active", "password_hash"}:
            raise ValueError("Unexpected account fields")
        assignments = ",".join(f"{key}=?" for key in fields)
        conn.execute(f"UPDATE account SET {assignments} WHERE id=?", (*fields.values(), account_id))

    def active_ids(self, conn):
        return [row[0] for row in conn.execute("SELECT id FROM account WHERE active=1 ORDER BY id")]

    def list_accounts(self, conn):
        rows = conn.execute("SELECT id,name,active FROM account ORDER BY id").fetchall()
        return [self.account(conn, row) for row in rows]

    def active_roles(self, conn):
        rows = conn.execute(
            """SELECT DISTINCT r.role FROM account_role r
               JOIN account a ON a.id = r.account_id WHERE a.active = 1"""
        )
        return frozenset(row[0] for row in rows)
