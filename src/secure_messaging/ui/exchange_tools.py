"""Standalone tools. All key access is delegated to the active exchange session."""

import secrets
import tkinter as tk
from base64 import b64encode
from pathlib import Path
from tkinter import filedialog, ttk

from secure_messaging.business.signing.document_payload import MAX_DOCUMENT_BYTES
from secure_messaging.services.cipher_factory import CipherFactory
from secure_messaging.services.crypto_tools import MAX_PACKAGE
from secure_messaging.ui import theme
from secure_messaging.ui.exchange_documents import save_new
from secure_messaging.ui.exchange_widgets import (
    AMBER,
    INK,
    MUTED,
    WHITE,
    SummaryCard,
    editor,
    field,
    label,
    line,
    local_time,
    paragraph,
)
from secure_messaging.ui.win_ime import protect_masked_entry

ALGORITHMS = {
    "AES-GCM": "AES",
    "ChaCha20-Poly1305": "CHACHA20",
    "RSA hybrid": "RSA",
    "ECC · ECIES": "ECC",
}


def copy(w, value):
    w.top.clipboard_clear()
    w.top.clipboard_append(value)
    w.notice("Đã sao chép vào bộ nhớ tạm.")


def read_limited(path, limit):
    with path.open("rb") as file:
        data = file.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Tệp quá lớn. Dữ liệu gốc tối đa 8 MiB.")
    return data


def read_hex(text):
    try:
        key = bytes.fromhex(text.strip())
    except ValueError as exc:
        raise ValueError("Khóa cần có dạng hex, mỗi byte gồm hai ký tự 0–9 hoặc A–F.") from exc
    if not key:
        raise ValueError("Nhập khóa hex hoặc tạo khóa ngẫu nhiên.")
    return key


def secret_row(w, parent, var, *, allow_copy=False):
    row = line(parent, (4, 6))
    entry = ttk.Entry(row, textvariable=var, show="•", width=10, font=theme.FONTS["entry"])
    protect_masked_entry(entry)
    entry.pack(side="left", fill="x", expand=True)

    def toggle():
        hide = not entry.cget("show")
        entry.configure(show="•" if hide else "")
        show.configure(text="Hiện" if hide else "Ẩn")

    show = w.action(row, "Hiện", toggle)
    show.pack(side="left", padx=4)

    def reset():
        var.set("")
        entry.configure(show="•")
        show.configure(text="Hiện")

    if allow_copy:

        def copy_key():
            read_hex(var.get())
            copy(w, var.get())
            w.notice("Đã sao chép khóa bí mật. Hãy giữ riêng với bản mã.", AMBER)

        w.action(row, "Chép khóa", copy_key).pack(side="left")
    return reset


def split(w):
    area = line(w.body, (theme.S8, 0))
    area.pack_configure(fill="both", expand=True)
    left, right = (theme.Card(area, stretch=True) for _ in range(2))
    area.rowconfigure(0, weight=1)
    wide = None

    def arrange(event=None):
        nonlocal wide
        state = (event.width if event else area.winfo_width()) >= theme.PANEL_BREAKPOINT
        if state == wide:
            return
        wide = state
        area.columnconfigure(0, weight=1, uniform="tools" if wide else "")
        area.columnconfigure(1, weight=int(wide), uniform="tools" if wide else "")
        area.rowconfigure(1, weight=int(not wide))
        left.grid(row=0, column=0, sticky="nsew", padx=(0, theme.S8 if wide else 0))
        right.grid(
            row=int(not wide),
            column=int(wide),
            sticky="nsew",
            padx=(theme.S4 if wide else 0, 0),
            pady=(0 if wide else theme.S8, 0),
        )
        w.defer(w.area.fit)

    area.bind("<Configure>", arrange)
    arrange()
    return left.body, right.body


def watch(box, changed):
    box.edit_modified(False)

    def modified(_):
        if box.edit_modified():
            box.edit_modified(False)
            changed()

    box.bind("<<Modified>>", modified)


class Source:
    """Read files in the worker. Keep binary file bytes out of Tk text controls."""

    def __init__(self, w, parent, changed, *, package=False, initial=None, button_factory=None):
        self.path = None
        self.limit = MAX_PACKAGE if package else MAX_DOCUMENT_BYTES
        row = line(parent, (4, 0))
        label(row, "Bản mã JSON" if package else "Nội dung", 10, INK, True).pack(side="left")
        self.box = editor(parent, 3)
        self.filename = paragraph(parent, "", MUTED, pady=0)
        self.filename.pack_forget()

        def choose():
            path = filedialog.askopenfilename(parent=w.top)
            if path:
                self.use(Path(path))
                changed()

        def clear():
            self.use("")
            changed()

        action = button_factory or w.action
        action(row, "Chọn tệp", choose).pack(side="right")
        action(row, "Xóa", clear).pack(side="right", padx=theme.S4)
        if initial:
            self.use(initial)
        watch(self.box, changed)

    def use(self, value):
        self.box.configure(state="normal")
        self.box.delete("1.0", "end")
        self.path = value if isinstance(value, Path) else None
        if self.path:
            self.box.configure(state="disabled")
            self.box.master.pack_forget()
            self.filename.configure(text=f"Tệp  ·  {self.path.name}")
            self.filename.pack(fill="x", pady=8)
        else:
            self.filename.pack_forget()
            self.box.master.pack(fill="both", expand=True, pady=(6, 10))
            self.box.insert("1.0", value)

    def snapshot(self):
        return self.path or self.box.get("1.0", "end-1c")

    def read(self, value):
        return read_limited(value, self.limit) if isinstance(value, Path) else value.encode()


class Output:
    def __init__(self, w, parent, title, filename):
        self.data = None
        self.revision = 0
        self.w = w
        self.page = w.body
        row = line(parent, (4, 0))
        label(row, title, 10, INK, True).pack(side="left")

        def save():
            path = filedialog.asksaveasfilename(
                parent=w.top, initialfile=filename, confirmoverwrite=False
            )
            if path:
                data = self.data
                w.job(
                    lambda: save_new(Path(path), data),
                    lambda _: w.notice("Đã lưu tệp mới."),
                    "Đang lưu…",
                    notify=False,
                )

        self.save = w.action(row, "Lưu tệp", save)
        self.save.pack(side="right")
        self.copy = w.action(row, "Sao chép", lambda: copy(w, self.data.decode()))
        self.copy.pack(side="right", padx=4)
        self.box = editor(parent, 3)
        self.placeholder = label(self.box, "Chưa có kết quả", theme.SMALL, MUTED)
        self.clear()

    def clear(self, *_):
        self.revision += 1
        self.data = None
        self.copy.configure(state="disabled")
        self.save.configure(state="disabled")
        self.box.configure(state="normal")
        self.box.delete("1.0", "end")
        self.box.configure(state="disabled")
        self.placeholder.place(relx=.5, rely=.5, anchor="center")
        if not self.w.busy and self.w.body is self.page:
            self.w.notice("")

    def display(self, data):
        self.placeholder.place_forget()
        self.data = data
        self.save.configure(state="normal")
        try:
            preview = data.decode()
            if "\0" in preview:
                raise ValueError
            self.copy.configure(state="normal")
            if len(preview) > 8192:
                preview = preview[:8192] + "\n… Bản xem trước. Sao chép hoặc lưu để lấy toàn bộ."
        except ValueError:
            preview = f"Tệp nhị phân · {len(data):,} byte. Chọn Lưu tệp để lưu bản gốc."
        self.box.configure(state="normal")
        self.box.insert("1.0", preview)
        self.box.configure(state="disabled")

    def run(self, task, message, done):
        self.clear()
        ticket = self.revision

        def finish(value):
            if ticket != self.revision:
                self.w.notice("Dữ liệu vừa thay đổi. Hãy thực hiện lại.", AMBER)
                return
            self.display(value)
            done()

        self.w.job(task, finish, message)


class ToolPages:
    def __init__(self, w):
        self.w = w
        self.prefill = {}

    def open(self, page, **values):
        self.prefill = values
        try:
            self.w.show(page, rebuild=True)
        finally:
            self.prefill = {}

    def encrypt(self):
        w = self.w
        SummaryCard(
            w.body, "lock", "Bảo vệ tài liệu",
            "Mã hóa văn bản hoặc tệp tối đa 8 MiB. Bản mã không tự gửi vào hộp thư.",
        )
        card = theme.Card(w.body)
        card.pack(fill="x")
        paragraph(card.body, "Cấu hình mã hóa", bold=True)
        group = line(card.body)
        algorithm = tk.StringVar(group, value=self.prefill.get("algorithm", "AES-GCM"))
        chooser = ttk.Combobox(
            group,
            textvariable=algorithm,
            state="readonly",
            values=list(ALGORITHMS),
            width=20,
            font=theme.FONTS["entry"],
        )
        chooser.pack(side="left", fill="x", expand=True)
        bits = tk.StringVar(group, value="256")
        sizes = ttk.Combobox(
            group,
            textvariable=bits,
            state="readonly",
            values=("128", "192", "256"),
            width=5,
            font=theme.FONTS["entry"],
        )
        suffix = label(group, "bit", 10, MUTED)
        settings = line(card.body)
        sym = tk.Frame(settings, bg=WHITE)
        asym = tk.Frame(settings, bg=WHITE)
        key = tk.StringVar(sym)
        heading = line(sym, (8, 0))
        label(heading, "Khóa bí mật · hex", 10, INK, True).pack(side="left")

        def random_key():
            key.set(secrets.token_hex(int(bits.get()) // 8))

        w.action(heading, "Tạo ngẫu nhiên", random_key).pack(side="right")
        reset_secret = secret_row(w, sym, key, allow_copy=True)
        paragraph(sym, "Lưu khóa riêng với bản mã. Ứng dụng không lưu khóa này.", AMBER, 9)
        owners = [w.account.id, *w.exchange.accounts.recipient_ids(w.token)]
        owner = field(
            asym,
            "Dùng khóa công khai của",
            initial=self.prefill.get("owner", owners[0]),
            options=owners,
        )
        left, right = split(w)
        out = Output(w, right, "Bản mã JSON", "ban-ma.json")
        src = Source(w, left, out.clear)

        def switch(*_):
            sym.pack_forget()
            asym.pack_forget()
            sizes.pack_forget()
            suffix.pack_forget()
            choices = CipherFactory.symmetric_bits(ALGORITHMS[algorithm.get()])
            if choices:
                if len(choices) > 1:
                    sizes.configure(values=tuple(map(str, choices)))
                    sizes.pack(side="left", padx=5)
                    suffix.pack(side="left")
                else:
                    bits.set(str(choices[0]))
                sym.pack(fill="x")
                random_key()
            else:
                key.set("")
                asym.pack(fill="x")
            out.clear()

        def submit():
            out.clear()
            algo = ALGORITHMS[algorithm.get()]
            value = src.snapshot()
            target = owner.get()
            raw = None
            if CipherFactory.symmetric_bits(algo):
                raw = read_hex(key.get())
                if len(raw) * 8 != int(bits.get()):
                    raise ValueError(
                        f"Cần {int(bits.get()) // 4} ký tự hex cho khóa {bits.get()} bit."
                    )
            out.run(
                lambda: w.exchange.tools.encrypt(
                    w.token, algo, src.read(value), key=raw, recipient=target
                ).encode(),
                "Đang mã hóa…",
                lambda: w.notice("Đã mã hóa. Lưu bản mã JSON để giải mã sau."),
            )

        algorithm.trace_add("write", switch)
        sizes.bind("<<ComboboxSelected>>", lambda _: random_key())
        key.trace_add("write", out.clear)
        owner.trace_add("write", out.clear)
        switch()
        w.action(w.body, "Mã hóa", submit, primary=True).pack(fill="x", pady=(6, 0))
        owner_widget = next(child for child in asym.winfo_children() if isinstance(child, ttk.Combobox))

        def hide():
            src.use("")
            src.filename.configure(text="")
            reset_secret()
            owner.set("")
            owner_widget.configure(values=())
            out.clear()

        def enter():
            current = [w.account.id, *w.exchange.accounts.recipient_ids(w.token)]
            owner_widget.configure(values=current)
            owner.set(self.prefill.get("owner", current[0]))
            bits.set("256")
            algorithm.set(self.prefill.get("algorithm", "AES-GCM"))

        w.on_show, w.on_hide = enter, hide

    def decrypt(self):
        w = self.w
        SummaryCard(
            w.body, "open", "Mở bản mã CryptoLab",
            "Dán JSON hoặc chọn tệp bản mã. App tự nhận diện thuật toán và phiên bản khóa.",
        )
        settings = theme.Card(w.body)
        settings.pack(fill="x")
        label(
            settings.body,
            "Khóa hex cho AES / ChaCha20"
            + ("" if w.sample else " hoặc mật khẩu khóa riêng cho RSA / ECC"),
            10,
            INK,
            True,
            wraplength=300,
        ).pack(anchor="w")
        secret = tk.StringVar(settings.body)
        reset_secret = secret_row(w, settings.body, secret)
        if w.sample:
            paragraph(
                settings.body,
                "RSA và ECC dùng khóa riêng của bạn trong phiên demo. Để trống ô trên.",
                MUTED,
                9,
            )
        left, right = split(w)
        out = Output(w, right, "Bản rõ", "noi-dung.bin")
        src = Source(w, left, out.clear, package=True)
        secret.trace_add("write", out.clear)

        def submit():
            value = src.snapshot()
            raw = secret.get()

            def work():
                package = src.read(value).decode("utf-8-sig")
                return w.exchange.tools.decrypt(
                    w.token, package, key=raw, password=w.secret if w.sample else raw.encode()
                )

            out.run(
                work,
                "Đang giải mã…",
                lambda: w.notice("Đã giải mã. Gói này không chứa chữ ký người gửi."),
            )

        w.action(w.body, "Giải mã", submit, primary=True).pack(fill="x", pady=(6, 0))

        def hide():
            src.use("")
            src.filename.configure(text="")
            reset_secret()
            out.clear()

        w.on_hide = hide

    def sign(self):
        from secure_messaging.ui.sign_page import SignPage

        page = SignPage(self.w, self.open, lambda path: read_limited(path, MAX_DOCUMENT_BYTES))
        self.w.on_show, self.w.on_hide = page.on_show, page.on_hide

    def verify(self):
        from secure_messaging.ui.verify_page import VerifyPage

        page = VerifyPage(self.w, self.prefill)
        self.w.on_show = lambda: page.apply(self.prefill)
        self.w.on_hide = lambda: page.apply({})

    def public(self):
        w = self.w
        SummaryCard(
            w.body, "key", "Tra cứu khóa công khai",
            "Dùng khóa hiện hành để mã hóa hoặc kiểm tra chữ ký. Không cần mật khẩu của chủ khóa.",
        )
        users = [w.account.id, *w.exchange.accounts.recipient_ids(w.token)]
        lookup_card = theme.Card(w.body)
        lookup_card.pack(fill="x")
        owner = field(
            lookup_card.body,
            "Mã tài khoản",
            initial="alice" if w.sample else users[0],
            options=users,
        )
        toolbar = line(lookup_card.body, (theme.S4, theme.S8))
        result = theme.Card(w.body, stretch=True)
        result.pack(fill="both", expand=True, pady=(theme.S8, 0))
        details = paragraph(result.body, "", INK, 10, True)
        out = Output(w, result.body, "Khóa Base64", "khoa-cong-khai.txt")
        row = line(result.body)
        version = None

        def reset(*_):
            nonlocal version
            version = None
            out.clear()
            details.configure(text="")

        def lookup():
            nonlocal version
            reset()
            version = w.exchange.keys.lookup_public(w.token, owner.get())
            details.configure(
                text=f"{version.owner}   ·   {version.algorithm}   ·   Hết hạn {local_time(version.expires)}\nPhiên bản  {version.id}"
            )
            out.display(b64encode(version.public_der))

        def forward(page):
            if not version:
                w.notice("Tra cứu khóa trước khi tiếp tục.", AMBER)
                return
            if page == "encrypt":
                algorithm = next(
                    name for name, kind in ALGORITHMS.items() if kind == version.algorithm
                )
                self.open(page, owner=version.owner, algorithm=algorithm)
            else:
                self.open(page, public=out.data.decode())

        owner.trace_add("write", reset)
        w.action(toolbar, "Tra cứu", lookup, primary=True).pack(side="left")
        w.action(row, "Mã hóa", lambda: forward("encrypt")).pack(side="left", fill="x", expand=True)
        w.action(row, "Xác minh với khóa này", lambda: forward("verify")).pack(
            side="left", padx=(6, 0)
        )
        owner_widget = next(
            child for child in lookup_card.body.winfo_children() if isinstance(child, ttk.Combobox)
        )

        def hide():
            owner.set("")
            owner_widget.configure(values=())
            reset()

        def enter():
            users = [w.account.id, *w.exchange.accounts.recipient_ids(w.token)]
            owner_widget.configure(values=users)
            owner.set("alice" if w.sample else users[0])

        w.refresh = lookup
        w.on_show, w.on_hide = enter, hide
