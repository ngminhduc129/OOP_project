"""Nhánh lỗi của FileKeyRepository (TC15, TC16, TC31)."""

import pytest

from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.infrastructure.repositories import FileKeyRepository
from secure_messaging.services.key_service import generate_key_pair

PASSWORD = b"pw-test-123"


@pytest.fixture(scope="module")
def pair():
    return generate_key_pair("ECC")


@pytest.fixture
def repo(tmp_path):
    return FileKeyRepository(tmp_path / "keys", lambda: PASSWORD)


def test_password_provider_must_be_callable(tmp_path):
    with pytest.raises(CryptoException):
        FileKeyRepository(tmp_path, PASSWORD)


def test_directory_that_is_a_file_is_rejected(tmp_path):
    blocker = tmp_path / "keys"
    blocker.write_text("not a directory")
    with pytest.raises(CryptoException):
        FileKeyRepository(blocker / "nested", lambda: PASSWORD)


@pytest.mark.parametrize("owner", ["", "   ", None])
def test_owner_is_required(repo, pair, owner):
    with pytest.raises(CryptoException):
        repo.save(owner, pair)


def test_owner_binding_is_immutable(repo, pair):
    repo.save("alice", pair)
    with pytest.raises(CryptoException, match="already"):
        repo.save("alice", generate_key_pair("ECC"))


@pytest.mark.parametrize("call", ["load", "revoke", "is_revoked"])
def test_unknown_owner(repo, call):
    with pytest.raises(CryptoException):
        getattr(repo, call)("nobody")


def test_revoke_twice_is_rejected(repo, pair):
    repo.save("alice", pair)
    repo.revoke("alice")
    with pytest.raises(CryptoException):
        repo.revoke("alice")
    assert repo.is_revoked("alice")


def test_private_key_is_not_stored_in_clear(tmp_path, pair):
    FileKeyRepository(tmp_path, lambda: PASSWORD).save("alice", pair)
    assert b"BEGIN PRIVATE KEY" not in (tmp_path / "keys.sqlite3").read_bytes()
