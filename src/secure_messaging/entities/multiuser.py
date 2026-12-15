"""Value objects for the account-backed local exchange."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime


def utc_now() -> datetime:
    return datetime.now(UTC)


def stamp(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="microseconds")


Clock = Callable[[], datetime]


@dataclass(frozen=True)
class Account:
    id: str
    name: str
    active: bool
    roles: frozenset[str]


@dataclass(frozen=True)
class Session:
    token: str
    account: Account
    expires_at: str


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

    def valid_at(self, at: str) -> bool:
        return (
            not self.revoked
            and self.starts <= at < self.expires
            and (self.retired_at is None or at < self.retired_at)
        )


@dataclass(frozen=True)
class Transfer:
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
