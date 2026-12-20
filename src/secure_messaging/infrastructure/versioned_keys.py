"""SQLite persistence for key versions; public metadata never reads the private PEM."""

from sqlite3 import Connection
from typing import Protocol

from secure_messaging.entities.multiuser import KeyVersion, stamp, utc_now
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.infrastructure.exchange_database import SqliteUnitOfWork

_PUBLIC = "id,owner,algorithm,public_der,starts,expires,retired_at,revoked,revoked_at"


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
            row["revoked_at"],
        )
    )


class IKeyRepository(Protocol):
    """Public metadata and changes made inside the caller's transaction."""

    def find(self, conn: Connection, owner: str, key_id: str) -> KeyVersion | None: ...
    def find_latest(self, conn: Connection, owner: str) -> KeyVersion | None: ...
    def save(
        self,
        conn: Connection,
        version: KeyVersion,
        encrypted_key: bytes,
        expected_latest_id: str | None,
    ) -> None: ...
    def revoke(
        self, conn: Connection, owner: str, key_id: str, *, revoked_at: str | None = None
    ) -> None: ...


IVersionedKeyRepository = IKeyRepository


class IPrivateKeyReader(Protocol):
    def read_private(self, conn: Connection, owner: str, key_id: str) -> bytes: ...


class IKeyVersionReader(Protocol):
    """History queries return public metadata only, newest first."""

    def list_versions(self, conn: Connection, owner: str) -> list[KeyVersion]: ...


class FileKeyRepository(IKeyRepository, IPrivateKeyReader, IKeyVersionReader):
    """Account-backed SQLite-file repository, not the legacy directory adapter."""

    def __init__(self, uow: SqliteUnitOfWork | None = None):
        self._uow = uow

    def _connection(self, conn):
        if self._uow is not None:
            return self._uow.require_connection(conn)
        return conn

    def find_latest(self, conn, owner):
        conn = self._connection(conn)
        # Keys are append-only. Two rotations may have the same timestamp.
        return _version(
            conn.execute(
                f"SELECT {_PUBLIC} FROM key_version WHERE owner=? ORDER BY rowid DESC LIMIT 1",
                (owner,),
            ).fetchone()
        )

    def current(self, conn, owner, *, at=None):
        latest = self.find_latest(conn, owner)
        return latest if latest and latest.valid_at(at or stamp(utc_now())) else None

    def find(self, conn, owner, key_id):
        return self.get(conn, owner, key_id)

    def get(self, conn, owner, key_id):
        conn = self._connection(conn)
        return _version(
            conn.execute(
                f"SELECT {_PUBLIC} FROM key_version WHERE owner=? AND id=?", (owner, key_id)
            ).fetchone()
        )

    def read_private(self, conn, owner, key_id):
        return self.encrypted_private(conn, owner, key_id)

    def encrypted_private(self, conn, owner, key_id):
        conn = self._connection(conn)
        row = conn.execute(
            "SELECT encrypted_pem FROM key_version WHERE owner=? AND id=?", (owner, key_id)
        ).fetchone()
        if row is None:
            raise CryptoException("Không tìm thấy đúng phiên bản khóa riêng.")
        return row[0]

    def save(self, conn, version, encrypted_key, expected_latest_id):
        self.activate(
            conn,
            version,
            encrypted_key,
            replace=expected_latest_id is not None,
            expected_latest_id=expected_latest_id,
        )

    def activate(self, conn, version, pem, *, replace, expected_latest_id=None):
        conn = self._connection(conn)
        # BEGIN IMMEDIATE covers the comparison, retirement, insert and caller's audit.
        latest = self.find_latest(conn, version.owner)
        if (latest is not None) != replace or (
            expected_latest_id is not None and latest.id != expected_latest_id
        ):
            raise CryptoException("Phiên bản khóa mới nhất vừa thay đổi. Hãy thử lại.")
        if not isinstance(pem, bytes) or not pem.startswith(
            b"-----BEGIN ENCRYPTED PRIVATE KEY-----"
        ):
            raise CryptoException("Khóa riêng phải được mã hóa ở định dạng PKCS#8.")
        if latest is not None and latest.retired_at is None:
            conn.execute(
                "UPDATE key_version SET retired_at=? WHERE owner=? AND id=?",
                (version.starts, version.owner, latest.id),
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

    def revoke(self, conn, owner, key_id, *, revoked_at=None):
        conn = self._connection(conn)
        at = revoked_at or stamp(utc_now())
        result = conn.execute(
            """UPDATE key_version SET revoked=1, revoked_at=?, retired_at=coalesce(retired_at,?)
               WHERE owner=? AND id=? AND revoked=0""",
            (at, at, owner, key_id),
        )
        if result.rowcount != 1:
            raise CryptoException("Không tìm thấy khóa hoặc khóa đã bị thu hồi.")

    def list_versions(self, conn, owner):
        conn = self._connection(conn)
        rows = conn.execute(
            f"SELECT {_PUBLIC} FROM key_version WHERE owner=? ORDER BY rowid DESC", (owner,)
        ).fetchall()
        return [_version(row) for row in rows]


# Preserve the earlier name of the account-backed adapter.
SqliteVersionedKeyRepository = FileKeyRepository
