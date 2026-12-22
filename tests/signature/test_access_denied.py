"""Lỗi phân quyền nằm trong cây CryptoException (TC24, TC30)."""

import pytest

from secure_messaging.entities.identity import User
from secure_messaging.infrastructure.exceptions import AccessDeniedException, CryptoException
from secure_messaging.infrastructure.repositories import InMemoryKeyRepository
from secure_messaging.services.audit import AuditLogger
from secure_messaging.services.key_service import KeyService


def test_tc24_revoke_by_user_is_access_denied():
    keys = KeyService(InMemoryKeyRepository())
    keys.save("alice", keys.generate("alice", "ECC"))
    with pytest.raises(AccessDeniedException) as info:
        keys.revoke("alice", User("alice"))
    assert isinstance(info.value, CryptoException) and isinstance(info.value, PermissionError)
    assert keys.ensure_usable("alice")


def test_tc30_audit_read_by_user_is_access_denied(tmp_path):
    with pytest.raises(CryptoException):
        AuditLogger(tmp_path / "audit.jsonl").read_all(User("alice"))
