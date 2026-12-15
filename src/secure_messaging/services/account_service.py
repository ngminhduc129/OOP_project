"""Account creation, password/session lifecycle, and RBAC administration."""

import hashlib
import hmac
import re
import secrets
from datetime import timedelta
from functools import lru_cache

from secure_messaging.entities.multiuser import Session, stamp, utc_now
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.infrastructure.exchange_database import record_audit
from secure_messaging.services.access_service import ROLES, permissions, token_hash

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
    def __init__(self, database, accounts, access, clock=utc_now):
        self._db, self._accounts, self._access, self._clock = database, accounts, access, clock

    def register(self, account_id, name, password):
        return self._create(account_id, name, password, bootstrap=False)

    def bootstrap_admin(self, account_id, name, password):
        """Local maintenance only; never exposed via registration or normal UI."""
        return self._create(account_id, name, password, bootstrap=True)

    def _create(self, account_id, name, password, *, bootstrap):
        account_id, name = normalize_id(account_id), _display_name(name)
        encoded = _hash_password(password)
        with self._db.transaction(write=True) as conn:
            if bootstrap and conn.execute("SELECT 1 FROM account LIMIT 1").fetchone() is not None:
                raise PermissionError("Chỉ khởi tạo quản trị viên khi CSDL chưa có tài khoản.")
            if self._accounts.get(conn, account_id) is not None:
                raise CryptoException("Mã tài khoản đã tồn tại.")
            roles = ("user", "admin") if bootstrap else ("user",)
            self._accounts.create(conn, account_id, name, encoded, roles)
            record_audit(
                conn,
                stamp(self._clock()),
                account_id,
                "bootstrap_admin" if bootstrap else "register",
                account_id,
            )
            return self._accounts.account(conn, self._accounts.get(conn, account_id))

    def login(self, account_id, password):
        account_id = normalize_id(account_id)
        with self._db.transaction() as conn:
            candidate = self._accounts.get(conn, account_id)
        encoded = candidate["password_hash"] if candidate else _dummy_password_hash()
        verified = _matches(password, encoded)
        failure = None
        with self._db.transaction(write=True) as conn:
            row = self._accounts.get(conn, account_id)
            now = self._clock()
            if not verified or row is None or not row["active"] or row["password_hash"] != encoded:
                record_audit(conn, stamp(now), account_id, "login", account_id, "denied")
                failure = PermissionError("Không thể đăng nhập bằng thông tin đã cung cấp.")
            else:
                token = secrets.token_urlsafe(32)
                expires = stamp(now + timedelta(hours=8))
                conn.execute("DELETE FROM session WHERE expires<=?", (stamp(now),))
                self._accounts.create_session(conn, token_hash(token), account_id, expires)
                record_audit(conn, stamp(now), account_id, "login", account_id)
                result = Session(token, self._accounts.account(conn, row), expires)
        if failure is not None:
            raise failure
        return result

    def logout(self, token):
        with self._db.transaction(write=True) as conn:
            account = self._access.require_session(conn, token)
            self._accounts.delete_session(conn, token_hash(token))
            record_audit(conn, stamp(self._clock()), account.id, "logout", account.id)

    def change_password(self, token, old_password, new_password, confirmation):
        if new_password != confirmation:
            raise CryptoException("Hai lần nhập mật khẩu mới không khớp.")
        with self._db.transaction() as conn:
            actor = self._access.require_session(conn, token)
            old_hash = self._accounts.get(conn, actor.id)["password_hash"]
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
            record_audit(conn, stamp(self._clock()), actor.id, "change_password", actor.id)

    def validate_session(self, token):
        with self._db.transaction() as conn:
            return self._access.require_session(conn, token)

    def effective_permissions(self, token):
        return permissions(self.validate_session(token).roles)

    def list_accounts(self, token):
        with self._db.transaction() as conn:
            self._access.require_permission(conn, token, "account_manage")
            return self._accounts.list_accounts(conn)

    def update_profile(self, token, account_id, name):
        self._admin_change(
            token, account_id, "account_manage", "update_profile", name=_display_name(name)
        )

    def set_status(self, token, account_id, active):
        if type(active) is not bool:
            raise ValueError("active must be boolean")
        self._admin_change(token, account_id, "account_manage", "set_status", active=int(active))

    def _admin_change(self, token, account_id, permission, action, **fields):
        account_id = normalize_id(account_id)
        with self._db.transaction(write=True) as conn:
            actor = self._access.require_permission(conn, token, permission)
            row = self._accounts.get(conn, account_id)
            if row is None:
                raise CryptoException("Không tìm thấy tài khoản.")
            roles = self._accounts.get_roles(conn, account_id)
            if "admin" in roles and "admin" not in actor.roles:
                raise PermissionError("Không được quản lý tài khoản quản trị cấp cao.")
            if (
                fields.get("active") == 0
                and row["active"]
                and "admin" in roles
                and self._accounts.count_active_admins(conn) == 1
            ):
                raise CryptoException("Cần duy trì ít nhất một quản trị viên đang hoạt động.")
            self._accounts.change(conn, account_id, **fields)
            if "active" in fields and bool(fields["active"]) != bool(row["active"]):
                self._accounts.invalidate_sessions(conn, account_id)
            record_audit(conn, stamp(self._clock()), actor.id, action, account_id)

    def assign_roles(self, token, account_id, roles):
        account_id = normalize_id(account_id)
        if isinstance(roles, str):
            raise TypeError("roles must be a collection")
        requested = frozenset(roles) | {"user"}
        if not requested <= ROLES.keys():
            raise CryptoException("Vai trò không hợp lệ.")
        with self._db.transaction(write=True) as conn:
            actor = self._access.require_permission(conn, token, "assign_roles")
            row = self._accounts.get(conn, account_id)
            if row is None:
                raise CryptoException("Không tìm thấy tài khoản.")
            previous = self._accounts.get_roles(conn, account_id)
            if "admin" not in actor.roles and (
                "admin" in (previous | requested)
                or not permissions(previous ^ requested) <= permissions(actor.roles)
            ):
                raise PermissionError("Không được gán hoặc gỡ vai trò vượt quyền.")
            if (
                row["active"]
                and "admin" in previous - requested
                and self._accounts.count_active_admins(conn) == 1
            ):
                raise CryptoException("Không thể gỡ vai trò quản trị cuối cùng.")
            if requested != previous:
                self._accounts.set_roles(conn, account_id, requested)
                self._accounts.invalidate_sessions(conn, account_id)
            record_audit(conn, stamp(self._clock()), actor.id, "assign_roles", account_id)
