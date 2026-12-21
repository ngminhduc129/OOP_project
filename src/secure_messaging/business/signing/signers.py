import hashlib
from typing import Protocol

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, utils

from secure_messaging.entities.keys import PrivateKey, PublicKey
from secure_messaging.infrastructure.exceptions import CryptoException

_HASHES = {"SHA256": hashes.SHA256, "SHA384": hashes.SHA384, "SHA512": hashes.SHA512}


class HashService:
    @staticmethod
    def digest(data: bytes, hash_algorithm: str) -> bytes:
        if hash_algorithm not in _HASHES:
            raise CryptoException("Unsupported hash algorithm")
        return hashlib.new(hash_algorithm.lower(), data).digest()

    @staticmethod
    def sha256(data: bytes) -> bytes:
        return hashlib.sha256(data).digest()


class ISigner(Protocol):
    algorithm: str
    key_type: str
    hash_algorithm: str

    def sign(self, digest: bytes, private: PrivateKey) -> bytes: ...
    def verify(self, digest: bytes, signature: bytes, public: PublicKey) -> bool: ...


class _Signer:
    hash_algorithm = "SHA256"
    digest_size = 32

    def sign(self, digest, private):
        if (
            not isinstance(digest, bytes)
            or len(digest) != self.digest_size
            or private.algorithm != self.key_type
        ):
            raise CryptoException("Invalid digest or signing key")
        return private._get_material().sign(digest, *self.params)

    def verify(self, digest, signature, public):
        if not isinstance(digest, bytes) or not isinstance(signature, bytes):
            return False
        if public.algorithm != self.key_type or len(digest) != self.digest_size:
            return False
        try:
            key = serialization.load_der_public_key(public.export())
            key.verify(signature, digest, *self.params)
        except (InvalidSignature, ValueError, UnsupportedAlgorithm):
            return False
        return True


class RsaSigner(_Signer, ISigner):
    algorithm = "RSA-PSS"
    key_type = "RSA"

    def __init__(self, hash_algorithm=None):
        if hash_algorithm is not None:
            if hash_algorithm not in _HASHES:
                raise CryptoException("Unsupported RSA profile")
            self.algorithm = "RSA-PSS-" + hash_algorithm
            self.hash_algorithm = hash_algorithm
        digest = _HASHES[self.hash_algorithm]()
        self.digest_size = digest.digest_size
        self.params = (
            padding.PSS(mgf=padding.MGF1(digest), salt_length=self.digest_size),
            utils.Prehashed(digest),
        )


class EcdsaSigner(_Signer, ISigner):
    algorithm = "ECDSA"
    key_type = "ECC"
    params = (ec.ECDSA(utils.Prehashed(hashes.SHA256()), deterministic_signing=True),)


class EcdsaP256Signer(EcdsaSigner):
    algorithm = "ECDSA-P256-SHA256"
