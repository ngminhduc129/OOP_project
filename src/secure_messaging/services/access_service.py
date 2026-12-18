"""Resolve caller identity and permissions from a live session, never from UI input."""

import hashlib
from enum import StrEnum

from secure_messaging.entities.multiuser import stamp, utc_now


class Permission(StrEnum):
    """Plan names mapped to the existing console and desktop grant values."""

    DOCUMENT_SEND = "document_send"
    DOCUMENT_RECEIVE = "document_receive"
    OWN_KEYS = "own_keys"
    ACCOUNT_MANAGE = "account_manage"
    ROLE_ASSIGN = "assign_roles"
    KEY_REVOKE = "revoke_key"
    AUDIT_READ = "view_audit"


_USER = frozenset({Permission.DOCUMENT_SEND, Permission.DOCUMENT_RECEIVE, Permission.OWN_KEYS})
_ADMIN = frozenset(
    {
        Permission.ACCOUNT_MANAGE,
        Permission.ROLE_ASSIGN,
        Permission.KEY_REVOKE,
        Permission.AUDIT_READ,
    }
)
ROLES = {
    "user": _USER,
    "admin": _USER | _ADMIN,
    "auditor": _USER | {Permission.AUDIT_READ},
    "key_officer": _USER | {Permission.KEY_REVOKE},
    "account_manager": _USER | {Permission.ACCOUNT_MANAGE},
    "role_manager": _USER | {Permission.ROLE_ASSIGN},
}


def token_hash(token):
    if not isinstance(token, str) or not 20 <= len(token) <= 150:
        raise PermissionError("Phiên không hợp lệ. Hãy đăng nhập lại.")
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def permissions(roles):
    try:
        return frozenset().union(*(ROLES[role] for role in roles))
    except KeyError as exc:
        raise PermissionError("Vai trò không hợp lệ.") from exc


class AccessService:
    def __init__(self, accounts, clock=utc_now):
        self._accounts = accounts
        self._clock = clock

    def require_session(self, conn, session_token):
        owner = self._accounts.lookup_session(conn, token_hash(session_token), stamp(self._clock()))
        row = self._accounts.get(conn, owner) if owner else None
        if row is None or not row["active"]:
            raise PermissionError("Phiên hết hiệu lực. Hãy đăng nhập lại.")
        return self._accounts.account(conn, row)

    def require_permission(self, conn, session_token, permission):
        account = self.require_session(conn, session_token)
        if permission not in self.effective_permissions(account):
            raise PermissionError("Tài khoản không có quyền thực hiện thao tác này.")
        return account

    @staticmethod
    def effective_permissions(account):
        return permissions(account.roles) if account.active else frozenset()
