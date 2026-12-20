"""Value objects for the account-backed local exchange."""

from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from secure_messaging.entities.keys import PublicKey
from secure_messaging.infrastructure.exceptions import CryptoException

if TYPE_CHECKING:
    from secure_messaging.business.signing.document_payload import DocumentPayload


def utc_now() -> datetime:
    return datetime.now(UTC)


def stamp(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="microseconds")


def sent_stamp(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


Clock = Callable[[], datetime]


@dataclass(frozen=True)
class User:
    """Authenticated user projection; password hashes stay in the repository."""

    user_id: str
    display_name: str
    active: bool
    roles: frozenset[str]

    @property
    def id(self) -> str:
        return self.user_id

    @property
    def username(self) -> str:
        return self.user_id

    @property
    def name(self) -> str:
        return self.display_name

    @property
    def status(self) -> str:
        return "active" if self.active else "locked"

    def is_active(self) -> bool:
        return self.active


Account = User  # Legacy module import, not a second account model.


@dataclass(frozen=True)
class Session:
    token: str
    account: User
    expires_at: str
    created_at: str | None = None
    revoked_at: str | None = None

    @property
    def user_id(self) -> str:
        return self.account.user_id

    def is_valid(self, at: str) -> bool:
        return (
            self.revoked_at is None
            and (self.created_at is None or self.created_at <= at)
            and at < self.expires_at
        )

    def revoke(self, at: str) -> "Session":
        return self if self.revoked_at is not None else replace(self, revoked_at=at)


@dataclass(frozen=True)
class KeyVersion:
    id: str
    owner: str
    algorithm: str
    public_der: bytes
    starts: str
    expires: str
    retired_at: str | None
    revoked: bool
    revoked_at: str | None = None

    def to_public_key(self) -> PublicKey:
        """Materialize the public half stored with this historical version."""
        try:
            starts = datetime.fromisoformat(self.starts)
            expires = datetime.fromisoformat(self.expires)
        except (ValueError, TypeError) as exc:
            raise CryptoException("Mốc hiệu lực của phiên bản khóa không hợp lệ.") from exc
        public = PublicKey.from_der(self.public_der, starts, expires)
        if public.algorithm != self.algorithm:
            raise CryptoException("Thuật toán khóa công khai không khớp phiên bản.")
        return public

    def is_usable_for(self, purpose: str, sent_at: str | None, now: str | None) -> bool:
        if purpose in {"sign", "encrypt"}:
            at = now
        elif purpose in {"decrypt", "verify"}:
            at = sent_at
        else:
            raise ValueError("Unknown key purpose")
        return at is not None and self.valid_at(at)

    def valid_at(self, at: str) -> bool:
        instant = datetime.fromisoformat(at)
        start = datetime.fromisoformat(self.starts)
        if at.endswith("Z") and len(at) == 24:
            # QT7 timestamps are signed at millisecond precision.
            start = start.replace(microsecond=start.microsecond // 1000 * 1000)
        return (
            not self.revoked
            and start <= instant < datetime.fromisoformat(self.expires)
            and (self.retired_at is None or instant < datetime.fromisoformat(self.retired_at))
        )


@dataclass(frozen=True)
class SendTransaction:
    id: str
    sender: str
    recipient: str
    sent_at: str
    status: str
    signing_key_id: str | None = None
    recipient_key_id: str | None = None
    signing_algorithm: str | None = None
    encryption_algorithm: str | None = None
    reason: str | None = None
    signing_format_version: int | None = 1
    # Attached only when reading or staging a delivery, not when listing metadata.
    envelope: "DocumentEnvelope | None" = field(default=None, repr=False, compare=False)

    def with_envelope(self, envelope: "DocumentEnvelope") -> "SendTransaction":
        if (
            self.status != "SENT"
            or not envelope.matches(self)
            or (self.envelope is not None and self.envelope != envelope)
        ):
            raise ValueError("Thông tin định tuyến của gói không khớp giao dịch.")
        return replace(self, envelope=envelope)

    @property
    def transaction_id(self) -> str:
        return self.id

    @property
    def sender_id(self) -> str:
        return self.sender

    @property
    def recipient_id(self) -> str | None:
        # Keep the existing SQLite blank sentinel out of the domain association.
        return self.recipient or None

    @property
    def cipher_algorithm(self) -> str | None:
        return self.encryption_algorithm

    @property
    def failure_reason(self) -> str | None:
        return self.reason


# Existing UI integrations use the previous type name.
Transfer = SendTransaction


@dataclass(frozen=True)
class DocumentEnvelope:
    transaction_id: str
    recipient_id: str
    recipient_key_id: str
    cipher_algorithm: str
    ciphertext: bytes

    def matches(self, transaction: SendTransaction) -> bool:
        return (
            self.transaction_id == transaction.transaction_id
            and self.recipient_id == transaction.recipient_id
            and self.recipient_key_id == transaction.recipient_key_id
            and self.cipher_algorithm == transaction.cipher_algorithm
        )

    @classmethod
    def seal(cls, payload: "DocumentPayload", encrypt: Callable[[bytes], bytes]) -> "DocumentEnvelope":
        # Persist only the ciphertext; the payload is never owned by the envelope.
        return cls.for_transaction(payload.metadata, encrypt(payload.encode()))

    def open(
        self,
        transaction: SendTransaction,
        decrypt: Callable[[bytes], bytes],
        decode: Callable[[bytes, SendTransaction], "DocumentPayload"],
    ) -> "DocumentPayload":
        if not self.matches(transaction):
            raise ValueError("Thông tin định tuyến của gói không khớp giao dịch.")
        return decode(decrypt(self.ciphertext), transaction)

    @classmethod
    def for_transaction(cls, transaction: SendTransaction, ciphertext: bytes) -> "DocumentEnvelope":
        recipient_id = transaction.recipient_id
        if recipient_id is None or not transaction.recipient_key_id or not transaction.cipher_algorithm:
            raise ValueError("Thiếu thông tin định tuyến gói tài liệu.")
        return cls(
            transaction.transaction_id,
            recipient_id,
            transaction.recipient_key_id,
            transaction.cipher_algorithm,
            ciphertext,
        )


@dataclass(frozen=True)
class InboxEntry:
    id: str
    sender: str
    sent_at: str


@dataclass(frozen=True)
class Document:
    name: str
    content: bytes


@dataclass(frozen=True)
class AuditEntry:
    at: str
    actor: str
    action: str
    subject: str
    result: str
    reason: str | None = None
