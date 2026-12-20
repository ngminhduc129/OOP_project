"""Console UI for the real account-backed workflow."""

from getpass import getpass
from pathlib import Path

from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.services.account_service import AccountService
from secure_messaging.services.crypto_context_factory import CryptoContextFactory
from secure_messaging.services.document_service import DocumentService
from secure_messaging.services.exchange_audit import AuditLogger
from secure_messaging.services.versioned_key_service import KeyService

_REASONS = {
    "Key revoked": "Khóa đã bị thu hồi. Hãy thay khóa trước khi gửi lại.",
    "Key expired": "Khóa đã hết hạn. Hãy thay khóa trước khi gửi lại.",
    "denied": "Phiên hoặc quyền gửi không còn hiệu lực.",
    "invalid_profile": "Cấu hình ký không phù hợp với khóa.",
    "invalid_recipient": "Người nhận không hợp lệ, bị khóa hoặc không có khóa hiện hành.",
    "signing_key": "Người gửi chưa có khóa ký hiện hành hợp lệ.",
    "invalid_document": "Tài liệu không hợp lệ hoặc quá 8 MiB.",
    "signing_failed": "Không ký được tài liệu. Kiểm tra mật khẩu bảo vệ khóa.",
    "encryption_failed": "Không mã hóa được tài liệu.",
    "delivery_recheck_or_write_failed": "Không giao được tài liệu; kiểm tra lại phiên và khóa nhận.",
}
_STATUS = {"SENT": "Đã gửi", "FAILED": "Gửi lỗi"}


def _secret(prompt="Mật khẩu bảo vệ khóa riêng: "):
    return getpass(prompt).encode("utf-8")


class ConsoleMenu:
    def __init__(self, exchange):
        self._accounts: AccountService = exchange.accounts
        self._documents: DocumentService = exchange.documents
        self._keys: KeyService = exchange.keys
        self._audit: AuditLogger = exchange.audit
        self._session = None

    @property
    def token(self):
        return self._session.token

    def bootstrap_admin(self):
        account = input("Mã quản trị viên: ")
        name = input("Tên hiển thị: ")
        secret = getpass("Mật khẩu đăng nhập: ")
        if getpass("Nhập lại: ") != secret:
            raise CryptoException("Hai lần nhập mật khẩu không khớp.")
        created = self._accounts.bootstrap_admin(account, name, secret)
        print(f"Đã tạo quản trị viên {created.id}.")

    def run(self):
        print("CryptoLab · Trao đổi tài liệu an toàn trên máy này")
        while True:
            try:
                if self._session is None:
                    if self._accounts.needs_bootstrap():
                        if input("1 Tạo quản trị viên đầu tiên | 0 Thoát: ").strip() != "1":
                            return
                        self.bootstrap_admin()
                        continue
                    selection = input("\n1 Đăng ký | 2 Đăng nhập | 0 Thoát: ").strip()
                    if selection == "0":
                        return
                    if selection == "1":
                        self._register()
                    elif selection == "2":
                        self._session = self._accounts.login(
                            input("Mã tài khoản: "), getpass("Mật khẩu đăng nhập: ")
                        )
                    else:
                        print("Lựa chọn không hợp lệ.")
                    continue
                if self._run_account_menu():
                    return
            except (CryptoException, PermissionError, OSError, UnicodeError) as exc:
                print(f"Không hoàn tất: {exc}")
                if self._session is not None:
                    try:
                        self._accounts.validate_session(self.token)
                    except PermissionError:
                        self._session = None

    def _register(self):
        account = input("Mã tài khoản: ")
        name = input("Tên hiển thị: ")
        secret = getpass("Mật khẩu đăng nhập (8–128 ký tự): ")
        if getpass("Nhập lại: ") != secret:
            raise CryptoException("Hai lần nhập mật khẩu không khớp.")
        self._accounts.register(account, name, secret)
        print("Đã tạo tài khoản. Hãy đăng nhập.")

    def _run_account_menu(self):
        options = [
            ("1", "Tạo khóa lần đầu", lambda: self._key(False)),
            ("2", "Thay cặp khóa", lambda: self._key(True)),
            ("3", "Gửi tài liệu", self._send),
            ("4", "Xem hộp thư và mở tài liệu", self._receive),
            ("5", "Xem lịch sử gửi", lambda: self._show(self._documents.list_sent(self.token))),
            ("6", "Đổi mật khẩu đăng nhập", self._change_password),
            ("7", "Xem phiên bản khóa của tôi", self._my_keys),
            ("8", "Đăng xuất", self._logout),
        ]
        grants = self._accounts.effective_permissions(self.token)
        options.extend(
            (code, label, handler)
            for code, label, permission, handler in (
                (
                    "9",
                    "Quản lý thông tin và trạng thái tài khoản",
                    "account_manage",
                    self._admin_accounts,
                ),
                ("10", "Gán và gỡ vai trò", "assign_roles", self._assign_roles),
                ("11", "Thu hồi phiên bản khóa", "revoke_key", self._revoke),
                ("12", "Xem nhật ký hoạt động", "view_audit", self._audit),
            )
            if permission in grants
        )
        print(f"\nĐang dùng: {self._session.account.id}")
        print(" | ".join(f"{code} {label}" for code, label, _ in options))
        choice = input("0 Thoát. Chọn: ").strip()
        if choice == "0":
            self._logout()
            return True
        handler = {code: fn for code, _, fn in options}.get(choice)
        if handler is None:
            print("Lựa chọn không hợp lệ.")
        else:
            handler()
        return False

    def _logout(self):
        token = self.token
        try:
            self._accounts.logout(token)
        finally:
            # UC11 drops the local session even if SQLite cannot confirm its revocation.
            self._session = None

    def _change_password(self):
        self._accounts.change_password(
            self.token,
            getpass("Mật khẩu hiện tại: "),
            getpass("Mật khẩu mới: "),
            getpass("Nhập lại: "),
        )
        self._session = None
        print("Đã đổi mật khẩu. Hãy đăng nhập lại; mật khẩu bảo vệ khóa không đổi.")

    def _key(self, replace):
        keys = self._keys
        op = keys.replace if replace else keys.generate
        algo = input("Thuật toán RSA hoặc ECC: ").strip().upper()
        version = op(self.token, algo, _secret(), _secret("Nhập lại mật khẩu bảo vệ khóa: "))
        print(f"Đã lưu khóa {version.algorithm}, mã {version.id}. Hiệu lực đến {version.expires}.")

    def _my_keys(self):
        for key in self._keys.list_own(self.token):
            status = "Thu hồi" if key.revoked else "Đã thay" if key.retired_at else "Hiện hành"
            print(f"{key.id} | {key.algorithm} | {status} | hạn {key.expires}")

    @staticmethod
    def _show(transfers):
        if not transfers:
            print("Không có giao dịch.")
        for tx in transfers:
            suffix = f" | {_REASONS.get(tx.reason, tx.reason)}" if tx.reason else ""
            print(
                f"{tx.id} | {tx.sender} → {tx.recipient or '?'} | {_STATUS[tx.status]} | {tx.sent_at}{suffix}"
            )

    def _send(self):
        recipient = input("Mã người nhận: ")
        path = input("Đường dẫn tệp để gửi (để trống để nhập văn bản): ").strip().strip('"')
        if path:
            source = Path(path)
            with source.open("rb") as stream:
                data = stream.read(8 * 1024 * 1024 + 1)
            name = source.name
        else:
            name, data = "van-ban.txt", input("Văn bản: ").encode("utf-8")
        profile = "SHA256"
        signing_key = self._keys.list_own(self.token)
        current = next((key for key in signing_key if not key.retired_at), None)
        if current:
            signer_name, choices = CryptoContextFactory.signing_options(current.algorithm)
            if len(choices) > 1:
                options = ", ".join(choices)
                prompt = f"{signer_name} · {options} (mặc định {choices[0]}): "
                profile = input(prompt).strip().upper() or profile
        tx = self._documents.send(
            self.token, recipient, name, data, _secret(), hash_algorithm=profile.replace("-", "")
        )
        self._show([tx])

    def _receive(self):
        docs = self._documents
        rows = docs.list_inbox(self.token)
        if not rows:
            print("Hộp thư trống.")
            return
        for row in rows:
            print(f"{row.id} | {row.sender} | {row.sent_at}")
        transfer_id = input("Mã giao dịch để mở (trống để quay lại): ").strip()
        if not transfer_id:
            return
        doc = docs.receive(
            self.token, transfer_id, _secret("Mật khẩu bảo vệ phiên bản khóa nhận: ")
        )
        print(f"Đã xác minh chữ ký: {doc.name} ({len(doc.content)} byte).")
        if doc.name.lower().endswith(".txt"):
            preview = doc.content[:4096].decode("utf-8", errors="replace")
            print("".join(ch if ch.isprintable() or ch in "\n\t" else "�" for ch in preview))
        target = input("Đường dẫn tệp mới để lưu (trống để bỏ qua): ").strip().strip('"')
        if target:
            with Path(target).open("xb") as stream:
                stream.write(doc.content)
            print("Đã lưu tệp đã xác minh.")

    def _admin_accounts(self):
        accounts = self._accounts
        for user in accounts.list_accounts(self.token):
            print(f"{user.id} | {user.name} | {'Hoạt động' if user.active else 'Đã khóa'}")
        account_id = input("Mã tài khoản cần chỉnh (trống để quay lại): ").strip()
        if not account_id:
            return
        action = input("1 Đổi tên | 2 Khóa | 3 Mở khóa: ").strip()
        if action == "1":
            accounts.update_profile(self.token, account_id, input("Tên mới: "))
        elif action in {"2", "3"}:
            accounts.set_status(self.token, account_id, action == "3")
        else:
            raise CryptoException("Lựa chọn không hợp lệ.")
        print("Đã cập nhật.")

    def _assign_roles(self):
        account_id = input("Mã tài khoản: ")
        print("Vai trò Người dùng luôn được giữ; vai trò cũ ngoài danh mục sẽ được bỏ.")
        choice = input("1 Cấp Quản trị viên | 2 Gỡ Quản trị viên | 0 Hủy: ").strip()
        if choice == "0":
            return
        if choice not in {"1", "2"}:
            raise CryptoException("Lựa chọn vai trò không hợp lệ.")
        self._accounts.assign_roles(
            self.token, account_id, ["admin"] if choice == "1" else ["user"]
        )
        print("Đã cập nhật vai trò.")

    def _revoke(self):
        owner = input("Mã tài khoản sở hữu khóa: ")
        key_id = input("Mã phiên bản khóa: ").strip()
        if (
            input("Thu hồi sẽ chặn cả tài liệu cũ dùng khóa này. Gõ THUHOI để xác nhận: ")
            != "THUHOI"
        ):
            print("Đã hủy thao tác.")
            return
        self._keys.revoke(self.token, owner, key_id)
        print("Đã thu hồi khóa.")

    def _audit(self):
        for event in self._audit.read_all(self.token):
            print(f"{event.at} | {event.actor} | {event.action} | {event.subject} | {event.result}")


ExchangeConsole = ConsoleMenu  # Compatibility for the original exchange entry point.
