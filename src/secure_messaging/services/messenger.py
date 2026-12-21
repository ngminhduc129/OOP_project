from collections.abc import Callable
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from secure_messaging.business.crypto.interfaces import ICipher
from secure_messaging.business.signing.document_payload import DocumentPayload
from secure_messaging.business.signing.signers import HashService, ISigner
from secure_messaging.entities.identity import DigitalSignature
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.infrastructure.key_errors import KeyExpiredException, KeyRevokedException

if TYPE_CHECKING:
    from secure_messaging.services.exchange_audit import IMessageObserver


class SecureMessenger:
    def __init__(self, keys, user):
        self._keys, self._user = keys, user
        self._observers: list[IMessageObserver | Callable[[dict], None]] = []
        self._cipher: ICipher | None = None
        self._signer: ISigner | None = None

    def subscribe(self, observer: "IMessageObserver | Callable[[dict], None]") -> None:
        self._observers.append(observer)

    def set_cipher(self, cipher: ICipher | None) -> None:
        self._cipher = cipher

    def set_signer(self, signer: ISigner | None) -> None:
        self._signer = signer

    def _operation(self, action, algorithm, perform):
        result = "error"
        reason = None
        try:
            value = perform()
            result = "invalid" if value is False else "ok"
            return value
        except KeyRevokedException:
            reason = "Key revoked"
            raise
        except KeyExpiredException:
            reason = "Key expired"
            raise
        finally:
            event = {
                "time": datetime.now(UTC).isoformat(),
                "user": self._user.name,
                "action": action,
                "algorithm": algorithm,
                "result": result,
            }
            if reason:
                event["reason"] = reason
            for observer in self._observers:
                notify = getattr(observer, "on_message_processed", observer)
                notify(event.copy())

    def send(self, data):
        if self._cipher is None:
            raise CryptoException("Select a cipher")
        return self._operation(
            "encrypt", self._cipher.cipher_type.value, lambda: self._cipher.encrypt(data)
        )

    def receive(self, data):
        if self._cipher is None:
            raise CryptoException("Select a cipher")
        return self._operation(
            "decrypt", self._cipher.cipher_type.value, lambda: self._cipher.decrypt(data)
        )

    def sign(self, data, owner, algorithm=None):
        signer = self._signer
        if signer is None or algorithm not in (None, signer.algorithm):
            raise CryptoException("Select the matching signer")

        def perform():
            pair = self._keys.ensure_usable(owner)
            value = signer.sign(HashService.digest(data, signer.hash_algorithm), pair.private)
            return DigitalSignature(value, owner, signer.algorithm, datetime.now(UTC))

        return self._operation("sign", signer.algorithm, perform)

    def sign_document(self, document, metadata):
        data = DocumentPayload.signed_bytes(document.name, document.content, metadata)
        signature = self.sign(data, metadata.sender_id, metadata.signing_algorithm)
        return DocumentPayload(document.name, document.content, signature, metadata)

    def verify_document(self, payload, public):
        data = DocumentPayload.signed_bytes(payload.filename, payload.content, payload.metadata)
        return self.verify(data, payload.signature, public)

    def verify(self, data, signature, public):
        signer = self._signer
        if signer is None:
            raise CryptoException("Select a signer")
        return self._operation(
            "verify",
            signer.algorithm,
            lambda: (
                signature.algorithm == signer.algorithm
                and signer.verify(
                    HashService.digest(data, signer.hash_algorithm), signature.value, public
                )
            ),
        )
