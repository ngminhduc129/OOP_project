"""Account creation, password/session lifecycle, and RBAC administration."""

import hashlib
import hmac
import re
import secrets
from contextlib import contextmanager
from datetime import timedelta
from functools import lru_cache

from secure_messaging.entities.multiuser import Session, stamp, utc_now
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.services.access_service import ROLES, Permission, permissions, token_hash
from secure_messaging.services.exchange_audit import ExchangeAudit

_ACCOUNT = re.compile(r"[a-z][a-z0-9_.-]{2,31}")


def normalize_id(value):
    candidate = value.strip().lower() if isinstance(value, str) else ""
    if not _ACCOUNT.fullmatch(candidate):
        raise CryptoException(
            "Mã tài khoản cần 3–32 ký tự a–z, 0–9, _, . hoặc -; bắt đầu bằng chữ."
        )
    return candidate


def _derive(password, salt):
    return hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=2**15, r=8, p=1, maxmem=64 * 1024 * 1024, dklen=32
    )


def _hash_password(password):
    if not isinstance(password, str) or not 8 <= len(password) <= 128:
        raise CryptoException("Mật khẩu đăng nhập cần 8–128 ký tự.")
    salt = secrets.token_bytes(16)
    return f"{salt.hex()}:{_derive(password, salt).hex()}"


@lru_cache(maxsize=1)
def _dummy_password_hash():
    return _hash_password(secrets.token_urlsafe(24))


def _matches(password, encoded):
    if not isinstance(password, str) or not 1 <= len(password) <= 128:
        return False
    salt, key = encoded.split(":")
    return hmac.compare_digest(_derive(password, bytes.fromhex(salt)), bytes.fromhex(key))


def _display_name(value):
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= 80 or not value.isprintable():
        raise CryptoException("Tên hiển thị cần 1–80 ký tự in được.")
    return value.strip()


class AccountService:
    def __init__(self, database, accounts, access, clock=utc_now, *, audit=None):
        self._db, self._accounts, self._access, self._clock = database, accounts, access, clock
        self._audit = audit or ExchangeAudit(database, access, clock)

    def register(self, account_id, name, password):
        return self._create(account_id, name, password, bootstrap=False)

    def needs_bootstrap(self):
        """Installation hint only. The write transaction always rechecks the database."""
        with self._db.transaction() as conn:
            return self._accounts.is_empty(conn)

    def bootstrap_admin(self, account_id, name, password):
        """First installation only. Public registration cannot choose a role."""
        return self._create(account_id, name, password, bootstrap=True)

    def _create(self, account_id, name, password, *, bootstrap):
        action = "bootstrap_admin" if bootstrap else "register"
        with self._audit.operation(None, action, "account") as op:
            account_id = normalize_id(account_id)
            op.actor = op.subject = account_id
            name, encoded = _display_name(name), _hash_password(password)
            with self._db.transaction(write=True) as conn:
                if bootstrap:
                    if not self._accounts.is_empty(conn):
                        raise PermissionError(
                            "Chỉ khởi tạo quản trị viên khi CSDL chưa có tài khoản."
                        )
                elif Permission.ROLE_ASSIGN not in permissions(self._accounts.active_roles(conn)):
                    raise PermissionError("Cần khởi tạo quản trị viên trước khi đăng ký.")
                if self._accounts.get(conn, account_id) is not None:
                    raise CryptoException("Mã tài khoản đã tồn tại.")
                roles = ("user", "admin") if bootstrap else ("user",)
                self._accounts.create(conn, account_id, name, encoded, roles)
                self._audit.append(conn, account_id, action, account_id)
                return self._accounts.account(conn, self._accounts.get(conn, account_id))

    def login(self, account_id, password):
        with self._audit.operation(None, "login", "account") as op:
            account_id = normalize_id(account_id)
            op.actor = op.subject = account_id
            with self._db.transaction() as conn:
                candidate = self._accounts.get(conn, account_id)
            encoded = candidate["password_hash"] if candidate else _dummy_password_hash()
            verified = _matches(password, encoded)
            with self._db.transaction(write=True) as conn:
                row = self._accounts.get(conn, account_id)
                now = self._clock()
                if not verified or not row or not row["active"] or row["password_hash"] != encoded:
                    raise PermissionError("Không thể đăng nhập bằng thông tin đã cung cấp.")
                token = secrets.token_urlsafe(32)
                expires = stamp(now + timedelta(hours=8))
                conn.execute("DELETE FROM session WHERE expires<=?", (stamp(now),))
                self._accounts.create_session(conn, token_hash(token), account_id, expires)
                self._audit.append(conn, account_id, "login", account_id)
                return Session(token, self._accounts.account(conn, row), expires)

    def logout(self, token):
        with (
            self._audit.operation(token, "logout", "self") as op,
            self._db.transaction(write=True) as conn,
        ):
            account = self._access.require_session(conn, token)
            op.actor = op.subject = account.id
            self._accounts.delete_session(conn, token_hash(token))
            self._audit.append(conn, account.id, "logout", account.id)

    def change_password(self, token, old_password, new_password, confirmation):
        with self._audit.operation(token, "change_password", "self") as op:
            with self._db.transaction() as conn:
                actor = self._access.require_session(conn, token)
                op.actor = op.subject = actor.id
                old_hash = self._accounts.get(conn, actor.id)["password_hash"]
            if (
                not isinstance(new_password, str)
                or not isinstance(confirmation, str)
                or not hmac.compare_digest(new_password.encode(), confirmation.encode())
            ):
                raise CryptoException("Hai lần nhập mật khẩu mới không khớp.")
            if not _matches(old_password, old_hash):
                raise PermissionError("Mật khẩu hiện tại không đúng.")
            new_hash = _hash_password(new_password)
            with self._db.transaction(write=True) as conn:
                current = self._access.require_session(conn, token)
                if (
                    current.id != actor.id
                    or self._accounts.get(conn, actor.id)["password_hash"] != old_hash
                ):
                    raise PermissionError("Phiên đã thay đổi. Hãy đăng nhập lại.")
                self._accounts.change(conn, actor.id, password_hash=new_hash)
                self._accounts.invalidate_sessions(conn, actor.id)
                self._audit.append(conn, actor.id, "change_password", actor.id)

    def validate_session(self, token):
        with self._db.transaction() as conn:
            return self._access.require_session(conn, token)

    def effective_permissions(self, token):
        return self._access.effective_permissions(self.validate_session(token))

    @contextmanager
    def _authorized(self, token, permission, action, subject, *, target=False):
        """Check grants and commit the result and its audit record in one transaction."""
        with (
            self._audit.operation(token, action, "account" if target else subject) as op,
            self._db.transaction(write=True) as conn,
        ):
            if target:
                op.subject = normalize_id(subject)
            actor = self._access.require_permission(conn, token, permission)
            op.actor = actor.id
            yield conn, actor, op.subject
            self._audit.append(conn, actor.id, action, op.subject)

    def recipient_ids(self, token):
        with self._authorized(token, Permission.DOCUMENT_SEND, "recipient_ids", "accounts") as (
            conn,
            actor,
            _,
        ):
            return [name for name in self._accounts.active_ids(conn) if name != actor.id]

    def roles_for_assignment(self, token, account_id):
        with self._authorized(
            token, Permission.ROLE_ASSIGN, "roles_for_assignment", account_id, target=True
        ) as (conn, _, target):
            roles = self._accounts.get_roles(conn, target)
            if not roles:
                raise CryptoException("Không tìm thấy tài khoản.")
            return roles

    def list_accounts(self, token):
        with self._authorized(token, Permission.ACCOUNT_MANAGE, "list_accounts", "accounts") as (
            conn,
            _,
            _,
        ):
            return self._accounts.list_accounts(conn)

    def update_profile(self, token, account_id, name):
        self._admin_change(token, account_id, "update_profile", name=name)

    def set_status(self, token, account_id, active):
        self._admin_change(token, account_id, "set_status", active=active)

    def _ensure_assigner(self, conn):
        # QT14 uses the post-change state while BEGIN IMMEDIATE still holds the writer lock.
        if Permission.ROLE_ASSIGN not in permissions(self._accounts.active_roles(conn)):
            raise CryptoException(
                "Cần duy trì ít nhất một tài khoản hoạt động có quyền ROLE_ASSIGN."
            )

    def _admin_change(self, token, account_id, action, **fields):
        with self._authorized(
            token, Permission.ACCOUNT_MANAGE, action, account_id, target=True
        ) as (conn, actor, target):
            row = self._accounts.get(conn, target)
            if row is None:
                raise CryptoException("Không tìm thấy tài khoản.")
            roles = self._accounts.get_roles(conn, target)
            if not permissions(roles) <= self._access.effective_permissions(actor):
                raise PermissionError("Không được quản lý tài khoản vượt quyền.")
            if "name" in fields:
                fields["name"] = _display_name(fields["name"])
            if "active" in fields and type(fields["active"]) is not bool:
                raise CryptoException("Trạng thái tài khoản không hợp lệ.")
            self._accounts.change(conn, target, **fields)
            if "active" in fields and bool(fields["active"]) != bool(row["active"]):
                self._ensure_assigner(conn)
                self._accounts.invalidate_sessions(conn, target)

    def assign_roles(self, token, account_id, roles):
        with self._authorized(
            token, Permission.ROLE_ASSIGN, "assign_roles", account_id, target=True
        ) as (conn, actor, target):
            if isinstance(roles, str):
                raise CryptoException("Cần cung cấp danh sách vai trò.")
            try:
                requested = frozenset(roles) | {"user"}
            except TypeError as exc:
                raise CryptoException("Vai trò không hợp lệ.") from exc
            if not requested <= ROLES.keys():
                raise CryptoException("Vai trò không hợp lệ.")
            row = self._accounts.get(conn, target)
            if row is None:
                raise CryptoException("Không tìm thấy tài khoản.")
            previous = self._accounts.get_roles(conn, target)
            if not permissions(previous | requested) <= self._access.effective_permissions(actor):
                raise PermissionError("Không được gán hoặc gỡ vai trò vượt quyền.")
            if requested != previous:
                self._accounts.set_roles(conn, target, requested)
                self._ensure_assigner(conn)
                self._accounts.invalidate_sessions(conn, target)
