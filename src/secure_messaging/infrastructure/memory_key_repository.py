"""Volatile IKeyRepository adapter; no files are written by this implementation."""

from secure_messaging.infrastructure.exceptions import CryptoException


class InMemoryKeyRepository:
    def __init__(self):
        self._keys = {}
        self._revoked = set()

    def save(self, owner, pair):
        if not isinstance(owner, str) or not owner.strip() or owner in self._keys:
            raise CryptoException("Invalid or duplicate owner")
        self._keys[owner] = pair

    def load(self, owner):
        try:
            return self._keys[owner]
        except KeyError as exc:
            raise CryptoException("Unknown owner") from exc

    def revoke(self, owner):
        if self.is_revoked(owner):
            raise CryptoException("Khóa đã được thu hồi trước đó.")
        self._revoked.add(owner)

    def is_revoked(self, owner):
        self.load(owner)
        return owner in self._revoked
