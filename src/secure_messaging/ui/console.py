import json
from base64 import b64decode, b64encode
from datetime import datetime
from getpass import getpass

from secure_messaging.entities.cipher_type import CipherType
from secure_messaging.entities.identity import DigitalSignature
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.services.cipher_factory import CipherFactory
from secure_messaging.services.crypto_context_factory import CryptoContextFactory
from secure_messaging.services.key_pair_factory import KeyPairFactory


class ConsoleMenu:
    def __init__(self, messenger, keys, logger, user, config):
        self._messenger, self._keys, self._logger = messenger, keys, logger
        self._user, self._config = user, config

    def generate(self):
        algorithm = input("RSA / ECC: ").strip().upper()
        pair = self._keys.generate(self._user.name, algorithm,
                                   KeyPairFactory.configured_bits(algorithm, self._config.get("key_size")))
        try:
            self._keys.save(self._user.name, pair)
        finally:
            pair.private.wipe()
        print("Đã lưu khóa.")

    def public_key(self):
        print(b64encode(self._keys.get(input("Chủ khóa: ")).public.export()).decode())

    def _select_cipher(self):
        kind = CipherType(input("AES / RSA / ECC / CHACHA20: ").strip().upper())
        if kind in CipherFactory.supported_symmetric():
            cipher = CipherFactory.create_symmetric(kind, bytes.fromhex(getpass("Khóa dạng hex: ")))
        else:
            pair = self._keys.ensure_usable(input("Chủ khóa: "))
            cipher = CipherFactory.create_asymmetric(kind, pair)
        self._messenger.set_cipher(cipher)

    def handle_encrypt(self):
        self._select_cipher()
        print(b64encode(self._messenger.send(input("Bản rõ: ").encode())).decode())

    def handle_decrypt(self):
        self._select_cipher()
        print(self._messenger.receive(b64decode(input("Bản mã Base64: "), validate=True)).decode())

    def handle_sign(self):
        public = self._keys.get(self._user.name).public
        self._messenger.set_signer(CryptoContextFactory.legacy_signer(public.algorithm))
        sig = self._messenger.sign(input("Văn bản: ").encode(), self._user.name)
        print(json.dumps({"value": sig.to_base64(), "signer_id": sig.signer_id,
                              "algorithm": sig.algorithm, "created_at": sig.created_at.isoformat()}))

    def handle_verify(self):
        data = input("Văn bản: ").encode()
        raw = json.loads(input("Chữ ký JSON: "))
        sig = DigitalSignature(b64decode(raw["value"], validate=True), raw["signer_id"],
                               raw["algorithm"], datetime.fromisoformat(raw["created_at"]))
        public = self._keys.get(sig.signer_id).public
        self._messenger.set_signer(CryptoContextFactory.legacy_signer(public.algorithm))
        print("Hợp lệ" if self._messenger.verify(data, sig, public) else "Không hợp lệ")

    def revoke_key(self):
        self._keys.revoke(input("Chủ khóa: "), self._user)
        print("Đã thu hồi.")

    def view_log(self):
        print(*self._logger.read_all(self._user), sep="\n")

    def run(self):
        groups = [
            ("Khóa", [("1", "Sinh và lưu khóa", self.generate),
                      ("2", "Tải khóa công khai", self.public_key)]),
            ("Mã hóa", [("3", "Mã hóa dữ liệu", self.handle_encrypt),
                        ("4", "Giải mã dữ liệu", self.handle_decrypt)]),
            ("Chữ ký", [("5", "Ký văn bản", self.handle_sign),
                        ("6", "Xác minh chữ ký", self.handle_verify)]),
        ]
        if self._user.is_admin():
            groups.append(("Quản trị", [("7", "Thu hồi khóa", self.revoke_key),
                                        ("8", "Xem nhật ký", self.view_log)]))

        actions = {}
        role = "Quản trị viên" if self._user.is_admin() else "Người dùng"
        menu = ["CryptoLab", f"Tài khoản: {self._user.name}  |  Vai trò: {role}"]
        for title, entries in groups:
            menu.extend(("", title))
            for key, label, handler in entries:
                menu.append(f"  {key}. {label}")
                actions[key] = handler
        menu.extend(("", "  0. Thoát"))
        while True:
            print("\n" + "\n".join(menu))
            choice = input(f"Chọn chức năng [0–{len(actions)}]: ").strip()
            if choice == "0":
                return
            if choice not in actions:
                print("Lựa chọn không hợp lệ. Hãy nhập số trong menu.")
                continue
            try:
                actions[choice]()
            except (CryptoException, PermissionError, ValueError, KeyError, TypeError) as exc:
                print("Thao tác thất bại:", exc if isinstance(exc, (CryptoException, PermissionError)) else "Dữ liệu không hợp lệ")
