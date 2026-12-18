"""Build a fresh set of cryptographic strategies and observers per operation."""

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
    if key_type == "RSA" and hash_algorithm in ("SHA256", "SHA384", "SHA512"):
        return "RSA-PSS-" + hash_algorithm
    if key_type == "ECC" and hash_algorithm == "SHA256":
        return "ECDSA-P256-SHA256"
    raise CryptoException("Cấu hình ký không phù hợp với khóa.")


class CryptoContextFactory:
    @staticmethod
    def create_context(observer, owner: str, pair: KeyPair | None = None) -> SecureMessenger:
        """Bind only an authorized signing key. Verification requires no private key."""
        messenger = SecureMessenger(BoundKey(owner, pair), User(owner))
        messenger.subscribe(getattr(observer, "on_message_processed", observer))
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
