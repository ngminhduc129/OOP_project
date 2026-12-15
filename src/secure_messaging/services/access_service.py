"""Resolve caller identity and permissions from a live session, never from UI input."""

import hashlib

from secure_messaging.entities.multiuser import stamp, utc_now

_USER = frozenset({"document_send", "document_receive", "own_keys"})
_ADMIN = frozenset({"account_manage", "assign_roles", "revoke_key", "view_audit"})
ROLES = {
    "user": _USER,
    "admin": _USER | _ADMIN,
    "auditor": _USER | {"view_audit"},
    "key_officer": _USER | {"revoke_key"},
    "account_manager": _USER | {"account_manage"},
    "role_manager": _USER | {"assign_roles"},
}


def token_hash(token):
    if not isinstance(token, str) or not 20 <= len(token) <= 150:
        raise PermissionError("Phiên không hợp lệ. Hãy đăng nhập lại.")
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def permissions(roles):
    return frozenset().union(*(ROLES[role] for role in roles))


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
        if permission not in permissions(account.roles):
            raise PermissionError("Tài khoản không có quyền thực hiện thao tác này.")
        return account
