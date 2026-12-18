"""T41: select a volatile adapter without changing KeyService."""

import pytest

from secure_messaging.entities.identity import User
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.infrastructure.key_errors import KeyRevokedException
from secure_messaging.infrastructure.memory_key_repository import InMemoryKeyRepository
from secure_messaging.services.key_service import KeyService


def test_memory_adapter_isolated_and_works_with_existing_key_service():
    service = KeyService(InMemoryKeyRepository())
    independent = KeyService(InMemoryKeyRepository())
    pair = service.generate("test-owner", "ECC")
    service.save("test-owner", pair)
    assert service.ensure_usable("test-owner").public.export() == pair.public.export()
    with pytest.raises(CryptoException):
        independent.load("test-owner")
    service.revoke("test-owner", User("test-admin", "admin"))
    with pytest.raises(KeyRevokedException):
        service.ensure_usable("test-owner")
