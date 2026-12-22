from datetime import UTC, datetime

from secure_messaging.infrastructure.exceptions import AccessDeniedException, CryptoException
from secure_messaging.infrastructure.key_errors import KeyExpiredException, KeyRevokedException
from secure_messaging.infrastructure.repositories import IKeyRepository
from secure_messaging.services.key_pair_factory import KeyPairFactory


class KeyService:
    def __init__(self, repository: IKeyRepository):
        self._repo = repository
        self._observers = []

    def subscribe(self, callback):
        self._observers.append(callback)

    def generate(self, owner, algorithm, bits=None, days=365):
        if not isinstance(owner, str) or not owner.strip():
            raise CryptoException("Invalid owner or validity period")
        return generate_key_pair(algorithm, bits, days)

    def save(self, owner, pair):
        self._repo.save(owner, pair)

    def load(self, owner):
        return self._repo.load(owner)

    get = load

    def revoke(self, owner, requester):
        if not requester.is_admin():
            raise AccessDeniedException("Administrator role required")
        self._repo.revoke(owner)
        event = {
            "time": datetime.now(UTC).isoformat(),
            "user": requester.name,
            "action": "revoke",
            "owner": owner,
            "result": "ok",
        }
        for observe in self._observers:
            try:
                observe(event.copy())
            except CryptoException as exc:
                raise CryptoException("Khóa đã thu hồi nhưng không ghi được nhật ký.") from exc

    def ensure_usable(self, owner):
        if self._repo.is_revoked(owner):
            raise KeyRevokedException("Key revoked")
        pair = self.get(owner)
        if pair.public.is_expired():
            raise KeyExpiredException("Key expired")
        return pair


generate_key_pair = KeyPairFactory.generate_key_pair
