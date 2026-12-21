"""Key entities shared by PH1 ciphers and PH2 services."""
from dataclasses import dataclass
from datetime import UTC, datetime

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from secure_messaging.infrastructure.exceptions import CryptoException


def _key_algorithm(key):
    if isinstance(key, (rsa.RSAPublicKey, rsa.RSAPrivateKey)) and key.key_size >= 2048:
        return "RSA"
    if isinstance(key, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)) and isinstance(
        key.curve, ec.SECP256R1
    ):
        return "ECC"
    raise CryptoException("Unsupported key")


class VerificationKey:
    """Public DER material supplied by the verifier, without repository metadata."""
    def __init__(self, der):
        try:
            key = ser.load_der_public_key(der)
            self._algorithm = _key_algorithm(key)
        except (ValueError, TypeError, UnsupportedAlgorithm, CryptoException) as exc:
            raise CryptoException("Khóa công khai không hợp lệ. Dùng RSA hoặc ECC P-256.") from exc
        self._data = key.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)

    algorithm = property(lambda self: self._algorithm)

    def export(self):
        return self._data


class AsymmetricKey:
    def __init__(self, key, created_at, expires_at):
        self._algorithm = _key_algorithm(key)
        if any(
            not isinstance(t, datetime) or t.utcoffset() is None for t in (created_at, expires_at)
        ):
            raise CryptoException("Expected timezone-aware dates")
        self._created_at, self._expires_at = created_at, expires_at
        self._bits = key.key_size

    algorithm = property(lambda self: self._algorithm)
    bits = property(lambda self: self._bits)
    created_at = property(lambda self: self._created_at)
    expires_at = property(lambda self: self._expires_at)

    def is_expired(self):
        return datetime.now(UTC) >= self.expires_at


class PublicKey(AsymmetricKey):
    def __init__(self, key, created_at, expires_at):
        super().__init__(key, created_at, expires_at)
        self._data = key.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)

    def export(self):
        return self._data

    @classmethod
    def from_der(cls, der, created_at, expires_at):
        """Reconstruct only public material, independent of a temporary KeyPair."""
        try:
            key = ser.load_der_public_key(der)
            return cls(key, created_at, expires_at)
        except (ValueError, TypeError, UnsupportedAlgorithm, CryptoException) as exc:
            raise CryptoException("Khóa công khai không hợp lệ. Dùng RSA hoặc ECC P-256.") from exc


class PrivateKey(AsymmetricKey):
    def __init__(self, key, created_at, expires_at):
        super().__init__(key, created_at, expires_at)
        self._material = key

    def _get_material(self):
        if self._material is None:
            raise CryptoException("Key was released")
        return self._material

    def wipe(self):
        self._material = None

    def export_encrypted(self, password):
        if not isinstance(password, bytes) or not password:
            raise CryptoException("Password required")
        return self._get_material().private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8,
                                                  ser.BestAvailableEncryption(password))


@dataclass(frozen=True)
class KeyPair:
    public: PublicKey
    private: PrivateKey

    def __post_init__(self):
        actual = self.private._get_material().public_key().public_bytes(
            ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)
        if actual != self.public.export() or self.private.expires_at != self.public.expires_at:
            raise CryptoException("Key pair mismatch")

    @classmethod
    def from_private(cls, key, created, expires):
        return cls(PublicKey(key.public_key(), created, expires), PrivateKey(key, created, expires))
