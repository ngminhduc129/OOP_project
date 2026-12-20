"""Session-authorized audit. One observer buffer per operation, never per window."""

from contextlib import contextmanager
from typing import Protocol

from secure_messaging.entities.multiuser import AuditEntry, stamp, utc_now
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.infrastructure.exchange_database import record_audit
from secure_messaging.infrastructure.key_errors import KeyExpiredException, KeyRevokedException
from secure_messaging.services.access_service import Permission


class IMessageObserver(Protocol):
    def on_message_processed(self, event: dict) -> None: ...


def _failure(exc):
    if isinstance(exc, PermissionError):
        return "denied"
    if isinstance(exc, KeyRevokedException):
        return "Key revoked"
    if isinstance(exc, KeyExpiredException):
        return "Key expired"
    return "error"


class _Operation:
    def __init__(self, audit, action, subject):
        self._audit, self.action, self.subject = audit, action, subject
        self.actor = None
        self._events = []
        self.observer = audit._for_operation(self._events)

    def on_message_processed(self, event):
        self.observer.on_message_processed(event)

    __call__ = on_message_processed

    def complete(self, conn, result="ok"):
        # Keep the buffer until the caller's COMMIT has actually succeeded.
        for action, algorithm, outcome in self._events:
            self._audit.append(conn, self.actor, action, algorithm, outcome)
        self._audit.append(conn, self.actor, self.action, self.subject, result)


class AuditLogger(IMessageObserver):
    """SQLite logger. A subscribed instance is scoped to exactly one operation."""

    def __init__(self, database, access, clock=utc_now, *, _events=None):
        self._db, self._access, self._clock = database, access, clock
        self._events = _events

    def _for_operation(self, events):
        return AuditLogger(self._db, self._access, self._clock, _events=events)

    def on_message_processed(self, event):
        if self._events is None:
            raise CryptoException("Observer phải thuộc một lượt xử lý.")
        # The sender's identity comes from the session, never the callback.
        action = event.get("action")
        if action not in ("encrypt", "decrypt", "sign", "verify"):
            raise CryptoException("Sự kiện mật mã không hợp lệ.")
        algorithm = event.get("algorithm")
        if algorithm not in (
            "AES",
            "RSA",
            "ECC",
            "CHACHA20",
            "RSA-PSS",
            "ECDSA",
            "RSA-PSS-SHA256",
            "RSA-PSS-SHA384",
            "RSA-PSS-SHA512",
            "ECDSA-P256-SHA256",
        ):
            raise CryptoException("Thuật toán sự kiện không hợp lệ.")
        result = event.get("result")
        if result not in ("ok", "invalid", "error"):
            raise CryptoException("Kết quả sự kiện không hợp lệ.")
        if event.get("reason") == "Key revoked":
            result = "Key revoked"
        self._events.append((action, algorithm, result))

    __call__ = on_message_processed

    def append(self, conn, actor, action, subject, result="ok"):
        record_audit(
            conn, stamp(self._clock()), actor or "anonymous", action, subject or "-", result
        )

    @contextmanager
    def operation(self, token, action, subject):
        op = _Operation(self, action, subject)
        try:
            yield op
        except (CryptoException, PermissionError) as exc:
            # Caller has already rolled back. No retry or recursion if this also fails.
            with self._db.transaction(write=True) as conn:
                if not op.actor and token:
                    try:
                        op.actor = self._access.require_session(conn, token).id
                    except PermissionError:
                        op.actor = "anonymous"
                op.complete(conn, _failure(exc))
            raise
        finally:
            op.observer._events = None
            op._events.clear()

    def read_all(self, token):
        with self.operation(token, "view_audit", "exchange_audit") as op:
            with self._db.transaction() as conn:
                op.actor = self._access.require_permission(conn, token, Permission.AUDIT_READ).id
            with self._db.transaction(write=True) as conn:
                op.actor = self._access.require_permission(conn, token, Permission.AUDIT_READ).id
                rows = conn.execute(
                    "SELECT at,actor,action,subject,result,reason FROM exchange_audit ORDER BY seq"
                )
                entries = [AuditEntry(*row) for row in rows]
                op.complete(conn)
            return entries


# Preserve imports used by earlier versions of the account-backed application.
ExchangeAudit = AuditLogger
