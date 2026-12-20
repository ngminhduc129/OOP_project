"""Resolve caller identity and permissions from a live session, never from UI input."""

import hashlib
from dataclasses import dataclass, replace
from enum import StrEnum

from secure_messaging.entities.multiuser import stamp, utc_now
from secure_messaging.infrastructure.account_repository import (
    IAccountDirectory,
    IAccountRepository,
)
from secure_messaging.services.config import AppConfig


class Permission(StrEnum):
    """Plan names mapped to the existing console and desktop grant values."""

    DOCUMENT_SEND = "document_send"
    DOCUMENT_RECEIVE = "document_receive"
    OWN_KEYS = "own_keys"
    ACCOUNT_MANAGE = "account_manage"
    ROLE_ASSIGN = "assign_roles"
    KEY_REVOKE = "revoke_key"
    AUDIT_READ = "view_audit"


@dataclass(frozen=True)
class Role:
    role_id: str
    permissions: frozenset[Permission]
    parent_role_id: str | None = None

    def effective_permissions(self, catalog):
        if self.parent_role_id is None:
            return self.permissions
        return self.permissions | catalog[self.parent_role_id].effective_permissions(catalog)


_DEFAULT_CONFIG = AppConfig()
ROLE_CATALOG = {
    role_id: Role(role_id, frozenset(map(Permission, direct_grants)), parent)
    for role_id, (parent, direct_grants) in _DEFAULT_CONFIG.get("role_catalog").items()
}
# Public effective-grant map used by authorization and existing clients.
ROLES = {role_id: role.effective_permissions(ROLE_CATALOG) for role_id, role in ROLE_CATALOG.items()}


def token_hash(token):
    if not isinstance(token, str) or not 20 <= len(token) <= 150:
        raise PermissionError("Phiên không hợp lệ. Hãy đăng nhập lại.")
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def supported_roles(roles, config=None):
    """QT14: keep only recognized roles in the effective account view."""
    catalog = (_DEFAULT_CONFIG if config is None else config).get("role_catalog")
    return frozenset(roles).intersection(catalog, ROLE_CATALOG)


def permissions(roles, config=None):
    # Historical assignments outside QT14 convey no permission. Reads do not
    # rewrite stored roles; the administrator may replace them explicitly.
    return frozenset().union(*(ROLES[role] for role in supported_roles(roles, config)))


def account_with_supported_roles(account, config=None):
    roles = supported_roles(account.roles, config)
    return account if roles == account.roles else replace(account, roles=roles)


class AccessService:
    def __init__(self, accounts, clock=utc_now, *, config=None):
        self._accounts: IAccountRepository = accounts
        self._directory: IAccountDirectory = accounts
        self._clock = clock
        self._config = _DEFAULT_CONFIG if config is None else config

    def require_session(self, conn, session_token):
        owner = self._accounts.find_session(conn, token_hash(session_token), stamp(self._clock()))
        row = self._accounts.find_account(conn, owner) if owner else None
        if row is None or not row["active"]:
            raise PermissionError("Phiên hết hiệu lực. Hãy đăng nhập lại.")
        return account_with_supported_roles(self._directory.account(conn, row), self._config)

    def require_permission(self, conn, session_token, permission):
        account = self.require_session(conn, session_token)
        if permission not in self.effective_permissions(account):
            raise PermissionError("Tài khoản không có quyền thực hiện thao tác này.")
        return account

    def effective_permissions(self, account):
        return permissions(account.roles, self._config) if account.active else frozenset()
