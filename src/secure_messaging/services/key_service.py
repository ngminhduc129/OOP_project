from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives.asymmetric import ec, rsa

from secure_messaging.business.arithmetic.ec_point import ECPoint
from secure_messaging.business.arithmetic.elliptic_curve import EllipticCurve
from secure_messaging.entities.keys import KeyPair
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.infrastructure.key_errors import KeyExpiredException, KeyRevokedException
from secure_messaging.infrastructure.repositories import IKeyRepository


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
            raise PermissionError("Administrator role required")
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


def generate_key_pair(algorithm, bits=None, days=365, *, validate_ecc_point=None):
    """Generate compatible key material without needing a persistence adapter."""
    if type(days) is not int or not 1 <= days <= 36500:
        raise CryptoException("Invalid owner or validity period")
    if algorithm == "RSA" and bits in (None, 2048, 3072, 4096):
        key = rsa.generate_private_key(public_exponent=65537, key_size=bits or 2048)
    elif algorithm == "ECC" and bits in (None, 256):
        key = ec.generate_private_key(ec.SECP256R1())
        numbers = key.public_key().public_numbers()
        validator = (
            EllipticCurve.named("P-256").validate_public_key
            if validate_ecc_point is None else validate_ecc_point
        )
        validator(ECPoint(numbers.x, numbers.y))
    else:
        raise CryptoException("Unsupported algorithm or key size")
    now = datetime.now(UTC)
    return KeyPair.from_private(key, now, now + timedelta(days=days))
