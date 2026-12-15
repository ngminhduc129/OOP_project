"""Lifecycle rules for a user's current and historical asymmetric keys."""

from datetime import datetime, timedelta
from uuid import uuid4

from cryptography.hazmat.primitives import serialization

from secure_messaging.entities.keys import KeyPair, VerificationKey
from secure_messaging.entities.multiuser import KeyVersion, stamp, utc_now
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.infrastructure.exchange_database import record_audit
from secure_messaging.infrastructure.key_errors import KeyExpiredException, KeyRevokedException
from secure_messaging.services.account_service import normalize_id
from secure_messaging.services.key_service import generate_key_pair

_NEW = frozenset({"sign", "encrypt"})
_HISTORICAL = frozenset({"decrypt", "verify"})


def _password(value, confirmation=None):
    if not isinstance(value, bytes) or not 1 <= len(value) <= 128:
        raise CryptoException("Cần mật khẩu bảo vệ khóa riêng (tối đa 128 byte).")
    if confirmation is not None and value != confirmation:
        raise CryptoException("Hai lần nhập mật khẩu bảo vệ khóa không khớp.")
    return value


class VersionedKeyService:
    def __init__(self, database, versions, access, clock=utc_now):
        self._db, self._versions, self._access, self._clock = database, versions, access, clock

    def generate(self, token, algorithm, password, confirmation, *, bits=None, days=365):
        return self._save(token, algorithm, password, confirmation, bits, days, replace=False)

    def replace(self, token, algorithm, password, confirmation, *, bits=None, days=365):
        return self._save(token, algorithm, password, confirmation, bits, days, replace=True)

    def _save(self, token, algorithm, password, confirmation, bits, days, *, replace):
        if confirmation is None:
            raise CryptoException("Cần xác nhận mật khẩu bảo vệ khóa.")
        secret = _password(password, confirmation)
        with self._db.transaction() as conn:
            owner = self._access.require_permission(conn, token, "own_keys")
            previous = self._versions.current(conn, owner.id)
            if (previous is not None) != replace:
                raise CryptoException(
                    "Chọn tạo khóa lần đầu hoặc thay khóa tùy theo trạng thái hiện tại."
                )
        # Reuse the original algorithm/size checks without writing to the legacy store.
        pair = generate_key_pair(algorithm, bits, days)
        try:
            pem, der = pair.private.export_encrypted(secret), pair.public.export()
        finally:
            pair.private.wipe()
        with self._db.transaction(write=True) as conn:
            self._access.require_permission(conn, token, "own_keys")
            actual = self._versions.current(conn, owner.id)
            if (actual.id if actual else None) != (previous.id if previous else None):
                raise CryptoException("Khóa hiện hành vừa thay đổi. Hãy thử lại.")
            now = self._clock()
            version = KeyVersion(
                uuid4().hex,
                owner.id,
                algorithm,
                der,
                stamp(now),
                stamp(now + timedelta(days=days)),
                None,
                False,
            )
            self._versions.activate(conn, version, pem, replace=replace)
            record_audit(
                conn, stamp(now), owner.id, "replace_key" if replace else "create_key", version.id
            )
        return version

    def get_public_key(self, conn, owner, key_id=None, *, purpose, sent_at=None):
        return self.resolve(conn, owner, key_id, purpose=purpose, sent_at=sent_at)

    def resolve(self, conn, owner, key_id, *, purpose, sent_at=None):
        if purpose in _NEW:
            key = self._versions.current(conn, owner)
            if key is None or (key_id is not None and key.id != key_id):
                raise CryptoException("Không tìm thấy đúng khóa hiện hành.")
            at = stamp(self._clock())
        elif purpose in _HISTORICAL:
            if not key_id or not sent_at:
                raise CryptoException("Thiếu mã khóa hoặc thời điểm của tài liệu.")
            key = self._versions.get(conn, owner, key_id)
            if key is None:
                raise CryptoException("Không tìm thấy đúng phiên bản khóa lịch sử.")
            at = sent_at
        else:
            raise ValueError("Unknown key purpose")
        if key.revoked:
            raise KeyRevokedException("Khóa đã bị thu hồi.")
        if not key.valid_at(at):
            raise KeyExpiredException("Khóa không có hiệu lực tại thời điểm yêu cầu.")
        return key

    def private_material(self, conn, account, key_id, *, purpose, sent_at=None):
        if purpose not in {"sign", "decrypt"}:
            raise ValueError("Unsupported private-key operation")
        version = self.resolve(conn, account.id, key_id, purpose=purpose, sent_at=sent_at)
        return version, self._versions.encrypted_private(conn, account.id, version.id)

    @staticmethod
    def unlock(version, pem, password):
        try:
            private = serialization.load_pem_private_key(pem, _password(password))
        except (ValueError, TypeError) as exc:
            raise CryptoException("Không mở được khóa riêng bằng mật khẩu bảo vệ đã nhập.") from exc
        pair = KeyPair.from_private(
            private, datetime.fromisoformat(version.starts), datetime.fromisoformat(version.expires)
        )
        if pair.public.export() != version.public_der or pair.public.algorithm != version.algorithm:
            pair.private.wipe()
            raise CryptoException("Vật liệu khóa không khớp phiên bản đã ghi.")
        return pair

    @staticmethod
    def public_material(version):
        public = VerificationKey(version.public_der)
        if public.algorithm != version.algorithm:
            raise CryptoException("Thuật toán khóa công khai không khớp phiên bản.")
        return public

    def list_own(self, token):
        with self._db.transaction() as conn:
            actor = self._access.require_permission(conn, token, "own_keys")
            return self._versions.list_versions(conn, actor.id)

    def revoke(self, token, owner, key_id):
        owner = normalize_id(owner)
        with self._db.transaction(write=True) as conn:
            actor = self._access.require_permission(conn, token, "revoke_key")
            self._versions.revoke(conn, owner, key_id)
            record_audit(conn, stamp(self._clock()), actor.id, "revoke_key", key_id)
