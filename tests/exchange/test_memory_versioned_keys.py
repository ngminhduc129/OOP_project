"""T41 uses the real KeyService, authorization, schema and audit boundary."""

from contextlib import closing

import pytest

from secure_messaging.infrastructure.account_repository import SqliteAccountRepository
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.infrastructure.exchange_database import ExchangeDatabase
from secure_messaging.infrastructure.memory_versioned_keys import (
    InMemoryExchangeDatabase,
    InMemoryVersionedKeyRepository,
)
from secure_messaging.infrastructure.versioned_keys import FileKeyRepository
from secure_messaging.services.access_service import AccessService
from secure_messaging.services.account_service import AccountService
from secure_messaging.services.versioned_key_service import KeyService

SECRET = b"temporary-test-password"


@pytest.fixture(params=["ram", "file"])
def service(request, tmp_path):
    if request.param == "ram":
        db = InMemoryExchangeDatabase()
        request.addfinalizer(db.close)
        repo = InMemoryVersionedKeyRepository(db)
    else:
        db = ExchangeDatabase(tmp_path / "compare.sqlite")
        repo = FileKeyRepository(db)
    accounts = SqliteAccountRepository(db)
    access = AccessService(accounts)
    users = AccountService(db, accounts, access)
    users.bootstrap_admin("admin", "Admin", "temporary-login")
    token = users.login("admin", "temporary-login").token
    return db, repo, KeyService(db, repo, access), token


def test_interchangeable_versions_and_encrypted_private_material(service):
    db, repo, keys, token = service
    first = keys.generate(token, "ECC", SECRET, SECRET)
    keys.revoke(token, "admin", first.id)
    second = keys.replace(token, "ECC", SECRET, SECRET)
    latest, previous = keys.list_own(token)
    assert latest == second and previous.revoked and previous.id == first.id
    with db.transaction() as conn:
        assert repo.find_latest(conn, "admin") == second
        assert repo.find(conn, "other", second.id) is None
        pem = repo.read_private(conn, "admin", second.id)
        assert pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
        with pytest.raises(CryptoException):
            repo.read_private(conn, "other", second.id)
    with pytest.raises(CryptoException):
        repo.find_latest(conn, "admin")
    with pytest.raises(CryptoException, match="vừa thay đổi"), db.transaction(write=True) as conn:
        repo.save(conn, second, pem, expected_latest_id=first.id)
    assert keys.list_own(token) == [latest, previous]


def test_failed_success_audit_rolls_back_retirement_and_insert(service):
    db, repo, keys, token = service
    first = keys.generate(token, "ECC", SECRET, SECRET)
    with db.transaction(write=True) as conn:
        conn.execute("""CREATE TRIGGER reject_success BEFORE INSERT ON exchange_audit
            WHEN NEW.action='replace_key' AND NEW.result='ok'
            BEGIN SELECT RAISE(ABORT, 'test'); END""")
    with pytest.raises(CryptoException):
        keys.replace(token, "ECC", SECRET, SECRET)
    with db.transaction() as conn:
        assert repo.list_versions(conn, "admin") == [first]
        assert conn.execute(
            "SELECT count(*) FROM exchange_audit WHERE action='replace_key' AND result='ok'"
        ).fetchone()[0] == 0


def test_memory_store_is_isolated_and_rejects_disk_and_nested_transactions(tmp_path):
    disk = ExchangeDatabase(tmp_path / "disk.sqlite")
    with pytest.raises(CryptoException):
        InMemoryVersionedKeyRepository(disk)
    with closing(InMemoryExchangeDatabase()) as db, closing(InMemoryExchangeDatabase()) as other:
        repo = InMemoryVersionedKeyRepository(db)
        with db.transaction(write=True) as conn:
            assert conn.execute("PRAGMA database_list").fetchone()["file"] == ""
            conn.execute("INSERT INTO account VALUES ('admin','Admin','test',1)")
            with pytest.raises(CryptoException), db.transaction():
                pytest.fail("nested transactions must be rejected before BEGIN")
        with other.transaction() as conn:
            assert conn.execute("SELECT count(*) FROM account").fetchone()[0] == 0
            with pytest.raises(CryptoException):
                repo.find_latest(conn, "admin")
    with pytest.raises(CryptoException), db.transaction():
        pytest.fail("the store was closed")
