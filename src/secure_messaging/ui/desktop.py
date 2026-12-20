"""Native desktop workspace for the CryptoLab services."""
import json
import tkinter as tk
from base64 import b64decode, b64encode
from datetime import datetime
from tkinter import messagebox, simpledialog, ttk

from secure_messaging.entities.cipher_type import CipherType
from secure_messaging.entities.identity import DigitalSignature
from secure_messaging.entities.keys import VerificationKey
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.services.cipher_factory import CipherFactory
from secure_messaging.services.crypto_context_factory import CryptoContextFactory
from secure_messaging.services.key_pair_factory import KeyPairFactory
from secure_messaging.ui.branding import brand_label

PAPER, WHITE, INK, MUTED = "#f4f5ef", "#ffffff", "#192e2a", "#4c625d"
TEAL, NAV, EDGE = "#126b59", "#142e29", "#cbd6cf"
FONT = "Segoe UI"


class Desktop:
    def __init__(self, root, messenger, keys, audit, user, config, on_logout=None):
        self.root, self.msg, self.keys, self.audit = root, messenger, keys, audit
        self.user, self.config = user, config
        self.public_keys = {}
        self.pages, self.buttons = {}, {}
        self.password = None
        root.title("CryptoLab")
        root.geometry("1050x650")
        root.minsize(830, 560)
        root.configure(bg=PAPER)
        root.columnconfigure(1, weight=1)
        root.rowconfigure(0, weight=1)

        nav = tk.Frame(root, bg=NAV, padx=18, pady=26)
        nav.grid(row=0, column=0, sticky="ns")
        brand_label(nav, bg=NAV, fg="#effad4",
                    font=(FONT, 18, "bold")).pack(anchor="w", pady=(0, 32))
        self.body = tk.Frame(root, bg=PAPER, padx=24, pady=20)
        self.body.grid(row=0, column=1, sticky="nsew")
        self.body.columnconfigure(0, weight=1)
        self.body.rowconfigure(0, weight=1)
        self.status = tk.Label(self.body, text="", anchor="w", bg=PAPER, fg=TEAL,
                               wraplength=570, justify="left", font=(FONT, 11, "bold"))
        self.status.grid(row=1, column=0, sticky="ew", pady=(12, 0))

        sections = [("Quản lý khóa", self.key_page), ("Mã hóa dữ liệu", self.cipher_page),
                    ("Ký văn bản", self.signature_page), ("Xác minh chữ ký", self.verify_page)]
        if user.is_admin():
            sections.append(("Quản trị", self.admin_page))
        guides = {
            "Quản lý khóa": "Chọn RSA hoặc ECC rồi bấm Tạo và lưu khóa. Ghi nhớ mật khẩu kho khóa để ký lần sau. "
                            "Bấm Sao chép khóa để gửi khóa công khai cho người xác minh.",
            "Mã hóa dữ liệu": "Nhập văn bản bên trái rồi bấm Mã hóa. Để đọc lại, dán bản mã Base64 bên phải, "
                              "chọn cùng thuật toán và khóa rồi bấm Giải mã.",
            "Ký văn bản": f"Nhập nguyên văn nội dung rồi bấm Ký với tên {user.name}. "
                          "Gửi cho người nhận ba thứ: văn bản gốc, chữ ký JSON và khóa công khai từ Quản lý khóa.",
            "Xác minh chữ ký": "Dán văn bản gốc bên trái. Bên phải, nhập khóa công khai của người ký và dán toàn bộ "
                               "chữ ký JSON, kể cả hai dấu ngoặc nhọn. Bấm Xác minh để kiểm tra.",
            "Quản trị": "Bấm Tải nhật ký để xem hoạt động mới nhất ở đầu bảng. Để thu hồi khóa, nhập tên chủ khóa "
                        "rồi xác nhận. Sau đó tài khoản này sẽ không thể ký tiếp bằng khóa đã thu hồi.",
        }
        for title, build in sections:
            page = tk.Frame(self.body, bg=PAPER)
            page.grid(row=0, column=0, sticky="nsew")
            tk.Label(page, text=title, font=(FONT, 24, "bold"), bg=PAPER, fg=INK).pack(anchor="w")
            guide = tk.Label(page, text=guides[title], font=(FONT, 10), bg=PAPER,
                             fg=MUTED, anchor="w", justify="left", wraplength=540)
            guide.pack(fill="x", pady=(3, 0))
            page.bind("<Configure>", lambda event, label=guide:
                      label.configure(wraplength=max(200, event.width - 8)))
            self.pages[title] = page
            build(page)
            btn = tk.Button(nav, text=title, anchor="w", width=16, padx=10, pady=9,
                            font=(FONT, 11), relief="flat", bd=0, cursor="hand2",
                            command=lambda t=title: self.select(t))
            btn.pack(fill="x", pady=2)
            self.buttons[title] = btn
        role = "Quản trị viên" if user.is_admin() else "Người dùng"
        if on_logout:
            tk.Button(nav, text="Đổi chế độ", command=on_logout, bg=NAV, fg=WHITE,
                      relief="flat", cursor="hand2", font=(FONT, 10)).pack(
                          side="bottom", anchor="w", pady=(6, 0))
        tk.Label(nav, text=f"{user.name}\n{role}", font=(FONT, 10), justify="left",
                 bg=NAV, fg="#c3d6c9").pack(side="bottom", anchor="w")
        self.select("Quản trị" if user.is_admin() else
                    "Xác minh chữ ký" if user.name == "Bob" else "Quản lý khóa")

    def select(self, title):
        self.pages[title].tkraise()
        for name, btn in self.buttons.items():
            btn.configure(bg=TEAL if name == title else NAV, fg=WHITE,
                          activebackground=TEAL, activeforeground=WHITE)
        self.notice("")

    def notice(self, text, error=False):
        self.status.configure(text=text, fg="#a32e2b" if error else TEAL)

    def unlock(self):
        if self.password is None:
            answer = simpledialog.askstring("Kho khóa", "Mật khẩu bảo vệ khóa riêng:",
                                            parent=self.root, show="•")
            if answer is None:
                raise InterruptedError()
            if not answer:
                raise ValueError("Cần nhập mật khẩu.")
            self.password = answer.encode()
        return self.password

    def perform(self, callback):
        self.notice("")
        try:
            callback()
        except InterruptedError:
            self.notice("Đã hủy.")
        except (CryptoException, PermissionError, ValueError, KeyError, TypeError) as exc:
            messages = {"Unknown owner": "Chưa có khóa cho tài khoản này. Kiểm tra tên chủ khóa hoặc mở Quản lý khóa để tạo khóa.",
                        "Key revoked": "Khóa đã bị thu hồi.",
                        "Owner already has a key": "Tài khoản này đã có khóa. Hãy chọn Tải khóa công khai."}
            self.notice(messages.get(str(exc), f"Không thể hoàn tất. {exc}"), True)
        finally:
            self.password = None

    def button(self, parent, label, action, primary=False):
        tk.Button(parent, text=label, font=(FONT, 10, "bold"), relief="flat",
                  cursor="hand2", bg=TEAL if primary else "#e4ece6",
                  fg=WHITE if primary else INK, padx=12, pady=6,
                  command=lambda: self.perform(action)).pack(side="left", padx=(0, 8))

    def pair(self, page, left, right):
        row = tk.Frame(page, bg=PAPER)
        row.pack(fill="both", expand=True, pady=(16, 0))
        row.rowconfigure(0, weight=1)
        cards = []
        for i, title in enumerate((left, right)):
            row.columnconfigure(i, weight=1, uniform="card")
            card = tk.Frame(row, bg=WHITE, padx=14, pady=14, highlightthickness=1,
                            highlightbackground=EDGE)
            card.grid(row=0, column=i, sticky="nsew", padx=(0, 6) if i == 0 else (6, 0))
            tk.Label(card, text=title, font=(FONT, 13, "bold"), fg=INK, bg=WHITE).pack(anchor="w")
            cards.append(card)
        return cards

    def bar(self, parent):
        bar = tk.Frame(parent, bg=parent["bg"])
        bar.pack(fill="x", pady=(12, 0))
        return bar

    def editor(self, parent):
        box = tk.Text(parent, width=14, height=5, wrap="word", undo=True, bg="#fafcf9",
                      fg=INK, font=(FONT, 11), padx=9, pady=9, bd=0,
                      highlightthickness=1, highlightbackground=EDGE, highlightcolor=EDGE)
        box.pack(fill="both", expand=True, pady=(10, 0))
        return box

    def field(self, parent, label, initial="", options=()):
        tk.Label(parent, text=label, anchor="w", bg=parent["bg"], fg=MUTED,
                 font=(FONT, 10)).pack(anchor="w", pady=(14, 4))
        var = tk.StringVar(parent, value=initial)
        widget = (ttk.Combobox(parent, textvariable=var, values=options, state="readonly")
                  if options else ttk.Entry(parent, textvariable=var))
        widget.pack(fill="x")
        return var

    @staticmethod
    def put(editor, value):
        editor.delete("1.0", "end")
        editor.insert("1.0", value)

    @staticmethod
    def read(editor):
        return editor.get("1.0", "end-1c")

    def copy(self, value, label):
        if not value:
            raise ValueError(f"Chưa có {label} để sao chép.")
        self.root.clipboard_clear()
        self.root.clipboard_append(value)
        self.notice(f"Đã sao chép {label}.")

    def key_page(self, page):
        left, right = self.pair(page, "Cặp khóa của tôi", "Khóa công khai · Base64")
        self.key_kind = self.field(left, "Loại khóa", "RSA", ("RSA", "ECC"))
        self.button(self.bar(left), "Tạo và lưu khóa", self.generate, True)
        self.owner = self.field(left, "Tải khóa của tài khoản", self.user.name)
        self.button(self.bar(left), "Tải khóa công khai", self.load_public)
        self.public_box = self.editor(right)
        self.button(self.bar(right), "Sao chép khóa", lambda: self.copy(self.read(self.public_box), "khóa công khai"))

    def remember(self, owner, public):
        self.public_keys[owner] = public
        self.put(self.public_box, b64encode(public.export()).decode())

    def generate(self):
        kind = self.key_kind.get()
        pair = self.keys.generate(self.user.name, kind, KeyPairFactory.configured_bits(kind, self.config.get("key_size")))
        try:
            self.keys.save(self.user.name, pair)
            self.remember(self.user.name, pair.public)
        finally:
            pair.private.wipe()
        self.notice("Đã lưu khóa. Chọn Ký văn bản ở thanh bên để tiếp tục.")

    def load_public(self):
        owner = self.owner.get().strip()
        pair = self.keys.get(owner)
        self.remember(owner, pair.public)
        self.notice(f"Đã tải khóa công khai của {owner}.")

    def signature_page(self, page):
        left, right = self.pair(page, "Nội dung cần ký", "Chữ ký đã tạo")
        self.draft = self.editor(left)
        self.signed_output = self.editor(right)
        self.signed_output.configure(state="disabled")
        self.button(self.bar(left), f"Ký với tên {self.user.name}", self.sign, True)
        self.button(self.bar(right), "Sao chép chữ ký",
                    lambda: self.copy(self.read(self.signed_output), "chữ ký"))
        self.button(self.bar(right), "Mở màn xác minh", lambda: self.select("Xác minh chữ ký"))

    def verify_page(self, page):
        left, right = self.pair(page, "Văn bản nhận được", "Chữ ký nhận được · JSON")
        self.document = self.editor(left)
        self.verify_material = self.field(right, "Khóa công khai của người ký · Base64")
        self.verify_material.trace_add("write", lambda *_: self.notice(""))
        self.button(self.bar(right), "Dán khóa công khai", self.paste_public_key)
        self.signature = self.editor(right)
        self.button(self.bar(right), "Xác minh", self.verify, True)
        for box in (self.document, self.signature):
            box.bind("<<Modified>>", self.signature_edited)

    def paste_public_key(self):
        try:
            material = self.root.clipboard_get()
        except tk.TclError as exc:
            raise ValueError("Bộ nhớ tạm chưa có khóa công khai.") from exc
        self.verify_material.set(material.strip())
        self.parse_verification_key(material)
        self.notice("Đã dán khóa. Bấm Xác minh để kiểm tra.")

    @staticmethod
    def parse_verification_key(material):
        try:
            der = b64decode("".join(material.split()), validate=True)
        except ValueError as exc:
            raise ValueError("Khóa công khai phải ở dạng Base64.") from exc
        return VerificationKey(der)

    def signature_edited(self, event):
        if event.widget.edit_modified():
            self.notice("")
            event.widget.edit_modified(False)

    def sign(self):
        self.signed_output.configure(state="normal")
        self.put(self.signed_output, "")
        self.signed_output.configure(state="disabled")
        data = self.read(self.draft).encode()
        if not data:
            raise ValueError("Hãy nhập văn bản cần ký.")
        owner = self.user.name
        public = self.public_keys.get(owner) or self.keys.get(owner).public
        self.msg.set_signer(CryptoContextFactory.legacy_signer(public.algorithm))
        sig = self.msg.sign(data, owner)
        self.public_keys[owner] = public
        self.verify_material.set(b64encode(public.export()).decode())
        encoded = json.dumps({"value": sig.to_base64(), "signer_id": owner,
                             "algorithm": sig.algorithm, "created_at": sig.created_at.isoformat()}, indent=2)
        self.signed_output.configure(state="normal")
        self.put(self.signed_output, encoded)
        self.signed_output.configure(state="disabled")
        self.put(self.document, data.decode())
        self.document.edit_modified(False)
        self.put(self.signature, encoded)
        self.signature.edit_modified(False)
        self.notice(f"Đã ký bằng {sig.algorithm}. Bạn có thể sao chép chữ ký hoặc mở màn xác minh.")

    def verify(self):
        try:
            raw = json.loads(self.read(self.signature))
            sig = DigitalSignature(b64decode(raw["value"], validate=True), raw["signer_id"],
                                   raw["algorithm"], datetime.fromisoformat(raw["created_at"]))
            if not isinstance(sig.signer_id, str):
                raise TypeError("signer_id must be a string")
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("Chữ ký JSON không hợp lệ.") from exc
        material = self.verify_material.get().strip()
        if not material:
            raise ValueError("Hãy dán khóa công khai của người ký trước khi xác minh.")
        public = self.parse_verification_key(material)
        self.msg.set_signer(CryptoContextFactory.legacy_signer(public.algorithm))
        ok = self.msg.verify(self.read(self.document).encode(), sig, public)
        self.notice("Hợp lệ · Chữ ký khớp với văn bản." if ok else
                    "Không hợp lệ · Chữ ký không khớp với văn bản hoặc khóa.", not ok)

    def cipher_page(self, page):
        left, right = self.pair(page, "Bản rõ", "Bản mã · Base64")
        self.kind = self.field(left, "Thuật toán", "AES", tuple(c.value for c in CipherType))
        self.owner_field = tk.Frame(right, bg=WHITE)
        self.cipher_owner = self.field(self.owner_field, "Chủ khóa RSA / ECC", self.user.name)
        self.plain, self.encrypted = self.editor(left), self.editor(right)
        self.button(self.bar(left), "Mã hóa", lambda: self.crypt(True), True)
        self.button(self.bar(right), "Giải mã", lambda: self.crypt(False), True)

        self.kind.trace_add("write", self.update_owner_field)
        self.update_owner_field()

    def update_owner_field(self, *_):
        if CipherType(self.kind.get()) in CipherFactory.supported_symmetric():
            self.owner_field.pack_forget()
        else:
            self.owner_field.pack(fill="x", before=self.encrypted)

    def crypt(self, encrypt):
        kind = CipherType(self.kind.get())
        if kind in CipherFactory.supported_symmetric():
            options = [str(size // 4) for size in CipherFactory.symmetric_bits(kind.value)]
            lengths = " hoặc ".join([", ".join(options[:-1]), options[-1]]) if len(options) > 1 else options[0]
            raw = simpledialog.askstring("Khóa đối xứng", f"Nhập khóa gồm {lengths} ký tự hex (0–9, A–F).\n"
                                         "Dùng lại đúng khóa này khi giải mã.",
                                         show="•", parent=self.root)
            if raw is None:
                raise InterruptedError()
            cipher = CipherFactory.create_symmetric(kind, bytes.fromhex(raw))
        else:
            pair = self.keys.ensure_usable(self.cipher_owner.get().strip())
            cipher = CipherFactory.create_asymmetric(kind, pair)
        self.msg.set_cipher(cipher)
        if encrypt:
            result = self.msg.send(self.read(self.plain).encode())
            self.put(self.encrypted, b64encode(result).decode())
        else:
            result = self.msg.receive(b64decode(self.read(self.encrypted).strip(), validate=True))
            self.put(self.plain, result.decode())
        self.notice("Đã mã hóa." if encrypt else "Đã giải mã.")

    def admin_page(self, page):
        controls = self.bar(page)
        tk.Label(controls, text="Chủ khóa", bg=PAPER, fg=INK).pack(side="left")
        self.revoke_owner = tk.StringVar(page)
        ttk.Entry(controls, textvariable=self.revoke_owner, width=18).pack(side="left", padx=8)
        self.button(controls, "Thu hồi khóa…", self.revoke)
        header = self.bar(page)
        tk.Label(header, text="Nhật ký hoạt động", font=(FONT, 15, "bold"),
                 bg=PAPER, fg=INK).pack(side="left", padx=(0, 16))
        self.button(header, "Tải nhật ký", self.read_logs, True)
        table = tk.Frame(page, bg=WHITE)
        table.pack(fill="both", expand=True, pady=(8, 0))
        columns = ("time", "user", "action", "result", "detail")
        self.logs = ttk.Treeview(table, columns=columns, show="headings", selectmode="browse")
        for key, title, width in zip(columns,
                ("Giờ địa phương", "Tài khoản", "Thao tác", "Kết quả", "Chi tiết"),
                (130, 72, 96, 92, 145)):
            self.logs.heading(key, text=title, anchor="w")
            self.logs.column(key, width=width, minwidth=52, anchor="w")
        scrollbar = ttk.Scrollbar(table, command=self.logs.yview)
        self.logs.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        self.logs.pack(fill="both", expand=True)
        self.logs.bind("<Control-c>", self.copy_log_row)

    def copy_log_row(self, _event):
        if self.logs.selection():
            values = self.logs.item(self.logs.selection()[0], "values")
            self.copy("\t".join(values), "dòng nhật ký")
        return "break"

    def revoke(self):
        owner = self.revoke_owner.get().strip()
        if not owner:
            raise ValueError("Hãy nhập tên chủ khóa.")
        if messagebox.askyesno("Thu hồi khóa", f"Thu hồi khóa của {owner}?", parent=self.root):
            self.keys.revoke(owner, self.user)
            self.notice(f"Đã thu hồi khóa của {owner}.")

    def read_logs(self):
        records = self.audit.read_all(self.user)
        actions = {"sign": "Ký văn bản", "verify": "Xác minh", "revoke": "Thu hồi khóa",
                   "view_log": "Xem nhật ký", "encrypt": "Mã hóa", "decrypt": "Giải mã"}
        results = {"ok": "Thành công", "invalid": "Không hợp lệ", "error": "Lỗi"}
        rows = []
        for line in reversed(records):
            try:
                event = json.loads(line)
                when = datetime.fromisoformat(event["time"]).astimezone()
                detail = [event[key] for key in ("algorithm", "owner", "reason") if event.get(key)]
                rows.append((when.strftime("%d/%m/%Y %H:%M:%S"), event["user"],
                             actions.get(event["action"], event["action"]),
                             results.get(event["result"], event["result"]), " · ".join(detail)))
            except (ValueError, KeyError, TypeError):
                rows.append(("", "", "Bản ghi cũ", "", line))
        self.logs.delete(*self.logs.get_children())
        for row in rows:
            self.logs.insert("", "end", values=row)
        self.logs.yview_moveto(0)
        self.notice(f"Đã tải {len(records)} bản ghi.")
