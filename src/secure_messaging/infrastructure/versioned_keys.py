"""SQLite persistence for key versions; public metadata never reads the private PEM."""

from sqlite3 import Connection
from typing import Protocol

from secure_messaging.entities.multiuser import KeyVersion
from secure_messaging.infrastructure.exceptions import CryptoException

_PUBLIC = "id,owner,algorithm,public_der,starts,expires,retired_at,revoked"


def _version(row):
    return (
        None
        if row is None
        else KeyVersion(
            row["id"],
            row["owner"],
            row["algorithm"],
            row["public_der"],
            row["starts"],
            row["expires"],
            row["retired_at"],
            bool(row["revoked"]),
        )
    )


class IVersionedKeyRepository(Protocol):
    def current(self, conn: Connection, owner: str) -> KeyVersion | None: ...
    def get(self, conn: Connection, owner: str, key_id: str) -> KeyVersion | None: ...
    def encrypted_private(self, conn: Connection, owner: str, key_id: str) -> bytes: ...
    def activate(
        self, conn: Connection, version: KeyVersion, pem: bytes, *, replace: bool
    ) -> None: ...


class SqliteVersionedKeyRepository:
    def current(self, conn, owner):
        return _version(
            conn.execute(
                f"SELECT {_PUBLIC} FROM key_version WHERE owner=? AND retired_at IS NULL", (owner,)
            ).fetchone()
        )

    def get(self, conn, owner, key_id):
        return _version(
            conn.execute(
                f"SELECT {_PUBLIC} FROM key_version WHERE owner=? AND id=?", (owner, key_id)
            ).fetchone()
        )

    def encrypted_private(self, conn, owner, key_id):
        row = conn.execute(
            "SELECT encrypted_pem FROM key_version WHERE owner=? AND id=?", (owner, key_id)
        ).fetchone()
        if row is None:
            raise CryptoException("Không tìm thấy đúng phiên bản khóa riêng.")
        return row[0]

    def activate(self, conn, version, pem, *, replace):
        current = self.current(conn, version.owner)
        if current is not None and not replace:
            raise CryptoException("Đã có khóa hiện hành. Hãy dùng chức năng thay khóa.")
        if current is None and replace:
            raise CryptoException("Chưa có khóa hiện hành. Hãy dùng chức năng tạo khóa lần đầu.")
        if current is not None:
            conn.execute(
                "UPDATE key_version SET retired_at=? WHERE owner=? AND id=?",
                (version.starts, version.owner, current.id),
            )
        conn.execute(
            """INSERT INTO key_version(id,owner,algorithm,public_der,encrypted_pem,starts,expires)
                        VALUES (?,?,?,?,?,?,?)""",
            (
                version.id,
                version.owner,
                version.algorithm,
                version.public_der,
                pem,
                version.starts,
                version.expires,
            ),
        )

    def revoke(self, conn, owner, key_id):
        result = conn.execute(
            "UPDATE key_version SET revoked=1 WHERE owner=? AND id=? AND revoked=0", (owner, key_id)
        )
        if result.rowcount != 1:
            raise CryptoException("Không tìm thấy khóa hoặc khóa đã bị thu hồi.")

    def list_versions(self, conn, owner):
        rows = conn.execute(
            f"SELECT {_PUBLIC} FROM key_version WHERE owner=? ORDER BY starts DESC,id", (owner,)
        ).fetchall()
        return [_version(row) for row in rows]
