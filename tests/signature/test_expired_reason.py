"""Nhật ký ghi rõ lý do khi ký bằng khóa hết hạn (TC28)."""

import json
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from secure_messaging.business.signing.signers import EcdsaSigner
from secure_messaging.entities.identity import User
from secure_messaging.entities.keys import KeyPair
from secure_messaging.infrastructure.key_errors import KeyExpiredException
from secure_messaging.infrastructure.repositories import InMemoryKeyRepository
from secure_messaging.services.audit import AuditLogger
from secure_messaging.services.key_service import KeyService
from secure_messaging.services.messenger import SecureMessenger


def test_tc28_expired_key_is_logged_with_reason(tmp_path):
    keys = KeyService(InMemoryKeyRepository())
    past = datetime.now(UTC) - timedelta(days=2)
    key = ec.generate_private_key(ec.SECP256R1())
    keys.save("alice", KeyPair.from_private(key, past, past + timedelta(days=1)))
    messenger = SecureMessenger(keys, User("alice"))
    messenger.set_signer(EcdsaSigner())
    audit = AuditLogger(tmp_path / "audit.jsonl")
    audit.subscribe(messenger)
    with pytest.raises(KeyExpiredException):
        messenger.sign(b"message", "alice")
    record = json.loads(audit.read_all(User("staff", "admin"))[0])
    assert (record["action"], record["result"]) == ("sign", "error")
    assert record["reason"] == "Key expired"
