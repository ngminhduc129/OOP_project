"""Build a fresh set of cryptographic strategies and observers per operation."""

from typing import ClassVar

from secure_messaging.business.signing.signers import (
    EcdsaP256Signer,
    EcdsaSigner,
    ISigner,
    RsaSigner,
)
from secure_messaging.entities.identity import User
from secure_messaging.entities.keys import KeyPair
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.services.bound_key import BoundKey
from secure_messaging.services.messenger import SecureMessenger


def signing_profile(key_type, hash_algorithm="SHA256"):
    name, choices = CryptoContextFactory.signing_options(key_type)
    if hash_algorithm not in tuple(choice.replace("-", "") for choice in choices):
        raise CryptoException("Cấu hình ký không phù hợp với khóa.")
    return ("ECDSA-P256" if name == "ECDSA" else name) + "-" + hash_algorithm


class CryptoContextFactory:
    _SIGNING: ClassVar[dict[str, tuple[str, tuple[str, ...]]]] = {
        "RSA": ("RSA-PSS", ("SHA-256", "SHA-384", "SHA-512")),
        "ECC": ("ECDSA", ("SHA-256",)),
    }

    @classmethod
    def signing_options(cls, key_type):
        try:
            return cls._SIGNING[key_type]
        except (KeyError, TypeError) as exc:
            raise CryptoException("Cấu hình ký không phù hợp với khóa.") from exc

    @classmethod
    def legacy_signer(cls, key_type):
        name, _ = cls.signing_options(key_type)
        return cls.create_signer(1, name)

    @classmethod
    def legacy_names(cls):
        return tuple(name for name, _ in cls._SIGNING.values())

    @staticmethod
    def create_context(observer, owner: str, pair: KeyPair | None = None) -> SecureMessenger:
        """Bind only an authorized signing key. Verification requires no private key."""
        messenger = SecureMessenger(BoundKey(owner, pair), User(owner))
        messenger.subscribe(observer)
        return messenger

    @staticmethod
    def create_signer(signing_format_version: int, signing_algorithm: str) -> ISigner:
        if type(signing_format_version) is not int:
            raise CryptoException("Phiên bản chữ ký không hợp lệ.")
        if signing_format_version == 1:
            if signing_algorithm == "RSA-PSS":
                return RsaSigner()
            if signing_algorithm == "ECDSA":
                return EcdsaSigner()
        elif signing_format_version == 2:
            if signing_algorithm in ("RSA-PSS-SHA256", "RSA-PSS-SHA384", "RSA-PSS-SHA512"):
                return RsaSigner(signing_algorithm.rsplit("-", 1)[1])
            if signing_algorithm == "ECDSA-P256-SHA256":
                return EcdsaP256Signer()
        raise CryptoException("Cấu hình hoặc phiên bản chữ ký không được hỗ trợ.")
