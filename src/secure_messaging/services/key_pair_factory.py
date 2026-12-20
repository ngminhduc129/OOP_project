"""Key generation choices for both account-backed and legacy clients."""

from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives.asymmetric import ec, rsa

from secure_messaging.business.arithmetic.ec_point import ECPoint
from secure_messaging.business.arithmetic.elliptic_curve import EllipticCurve
from secure_messaging.entities.keys import KeyPair
from secure_messaging.infrastructure.exceptions import CryptoException


class KeyPairFactory:
    @staticmethod
    def configured_bits(algorithm, rsa_bits):
        return rsa_bits if algorithm == "RSA" else None

    @staticmethod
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
