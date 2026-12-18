"""Standalone tools. All key access is delegated to the active exchange session."""

import json
import secrets
import tkinter as tk
from base64 import b64decode, b64encode
from pathlib import Path
from tkinter import filedialog, simpledialog, ttk

from secure_messaging.business.signing.document_payload import MAX_DOCUMENT_BYTES
from secure_messaging.services.crypto_tools import MAX_PACKAGE
from secure_messaging.ui.exchange_documents import save_new
from secure_messaging.ui.exchange_widgets import (
    AMBER,
    GREEN,
    INK,
    MUTED,
    RED,
    WHITE,
    editor,
    field,
    label,
    line,
    local_time,
    paragraph,
)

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
    entry = ttk.Entry(row, textvariable=var, show="•", width=10)
    entry.pack(side="left", fill="x", expand=True)

    def toggle():
        hide = not entry.cget("show")
        entry.configure(show="•" if hide else "")
        show.configure(text="Hiện" if hide else "Ẩn")

    show = w.action(row, "Hiện", toggle)
    show.pack(side="left", padx=4)
    if allow_copy:

        def copy_key():
            read_hex(var.get())
            copy(w, var.get())
            w.notice("Đã sao chép khóa bí mật. Hãy giữ riêng với bản mã.", AMBER)

        w.action(row, "Chép khóa", copy_key).pack(side="left")


def split(w):
    area = tk.Frame(w.body, bg=WHITE)
    area.pack(fill="both", expand=True)
    left, right = (tk.Frame(area, bg=WHITE) for _ in range(2))
    area.columnconfigure(0, weight=1, uniform="tools")
    area.rowconfigure(0, weight=1)
    wide = None

    def arrange(event=None):
        nonlocal wide
        state = (event.width if event else w.body.winfo_width()) >= 680
        if state == wide:
            return
        wide = state
        area.columnconfigure(1, weight=int(wide), uniform="tools" if wide else "")
        area.rowconfigure(1, weight=int(not wide))
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 8 if wide else 0))
        right.grid(row=int(not wide), column=int(wide), sticky="nsew", padx=(8 if wide else 0, 0))
        w.top.after_idle(w.area.fit)

    area.bind("<Configure>", arrange)
    arrange()
    return left, right


def watch(box, changed):
    box.edit_modified(False)

    def modified(_):
        if box.edit_modified():
            box.edit_modified(False)
            changed()

    box.bind("<<Modified>>", modified)


class Source:
    """Read files in the worker. Keep binary file bytes out of Tk text controls."""

    def __init__(self, w, parent, changed, *, package=False, initial=None):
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

        w.action(row, "Chọn tệp", choose).pack(side="right")
        w.action(row, "Xóa", clear).pack(side="right", padx=4)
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
        self.clear()

    def clear(self, *_):
        self.revision += 1
        self.data = None
        self.copy.configure(state="disabled")
        self.save.configure(state="disabled")
        self.box.configure(state="normal")
        self.box.delete("1.0", "end")
        self.box.configure(state="disabled")
        if not self.w.busy:
            self.w.notice("")

    def display(self, data):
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
            self.w.show(page)
        finally:
            self.prefill = {}

    def encrypt(self):
        w = self.w
        paragraph(w.body, "Mã hóa văn bản hoặc tệp tối đa 8 MiB. Bản mã không tự gửi vào hộp thư.")
        group = line(w.body)
        algorithm = tk.StringVar(group, value=self.prefill.get("algorithm", "AES-GCM"))
        chooser = ttk.Combobox(
            group, textvariable=algorithm, state="readonly", values=list(ALGORITHMS), width=20
        )
        chooser.pack(side="left", fill="x", expand=True)
        bits = tk.StringVar(group, value="256")
        sizes = ttk.Combobox(
            group, textvariable=bits, state="readonly", values=("128", "192", "256"), width=5
        )
        suffix = label(group, "bit", 10, MUTED)
        settings = line(w.body)
        sym = tk.Frame(settings, bg=WHITE)
        asym = tk.Frame(settings, bg=WHITE)
        key = tk.StringVar(sym)
        heading = line(sym, (8, 0))
        label(heading, "Khóa bí mật · hex", 10, INK, True).pack(side="left")

        def random_key():
            key.set(secrets.token_hex(int(bits.get()) // 8))

        w.action(heading, "Tạo ngẫu nhiên", random_key).pack(side="right")
        secret_row(w, sym, key, allow_copy=True)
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
            if ALGORITHMS[algorithm.get()] in ("AES", "CHACHA20"):
                if algorithm.get() == "AES-GCM":
                    sizes.pack(side="left", padx=5)
                    suffix.pack(side="left")
                else:
                    bits.set("256")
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
            if algo in ("AES", "CHACHA20"):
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

    def decrypt(self):
        w = self.w
        paragraph(
            w.body,
            "Dán bản mã JSON hoặc chọn tệp do CryptoLab tạo. Thuật toán và phiên bản khóa được nhận diện tự động.",
        )
        label(
            w.body,
            "Khóa hex cho AES / ChaCha20"
            + ("" if w.sample else " hoặc mật khẩu khóa riêng cho RSA / ECC"),
            10,
            INK,
            True,
            wraplength=300,
        ).pack(anchor="w")
        secret = tk.StringVar(w.body)
        secret_row(w, w.body, secret)
        if w.sample:
            paragraph(
                w.body,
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

    def sign(self):
        w = self.w
        paragraph(
            w.body,
            "Ký bằng khóa cá nhân hiện hành. Giữ nguyên văn bản hoặc tệp gốc để xác minh cùng chữ ký JSON.",
        )
        keys = w.exchange.keys.list_own(w.token)
        if keys:
            kind = "RSA-PSS" if keys[0].algorithm == "RSA" else "ECDSA"
            paragraph(
                w.body,
                f"{w.account.id}   ·   {kind}   ·   SHA-256   ·   {keys[0].id[:10]}",
                GREEN,
                10,
                True,
            )
        else:
            paragraph(w.body, "Bạn cần tạo khóa trong mục Khóa cá nhân trước khi ký.", AMBER)
        left, right = split(w)
        out = Output(w, right, "Chữ ký JSON", "chu-ky.json")
        src = Source(w, left, out.clear)

        def submit():
            out.clear()
            password = w.secret
            if not w.sample:
                raw = simpledialog.askstring(
                    "Ký số", "Mật khẩu bảo vệ khóa riêng", show="•", parent=w.top
                )
                if raw is None:
                    return
                password = raw.encode()
            value = src.snapshot()

            def done():
                meta = json.loads(out.data)
                w.notice(f"Đã ký bằng {meta['algorithm']} lúc {local_time(meta['created_at'])}.")

            out.run(
                lambda: w.exchange.tools.sign(w.token, src.read(value), password).encode(),
                "Đang ký…",
                done,
            )

        def forward():
            if out.data:
                self.open("verify", value=src.snapshot(), signature=out.data.decode())
            else:
                w.notice("Hãy ký nội dung trước khi chuyển sang xác minh.", AMBER)

        row = line(w.body, 4)
        w.action(row, "Ký số", submit, primary=True).pack(side="left", fill="x", expand=True)
        w.action(row, "Chuyển sang xác minh", forward).pack(side="left", padx=(6, 0))

    def verify(self):
        w = self.w
        paragraph(
            w.body,
            "Nhập nội dung gốc và chữ ký JSON. Mặc định, hệ thống tra đúng phiên bản khóa của người ký.",
        )
        external = tk.BooleanVar(w.body, value="public" in self.prefill)
        revision = 0

        def changed(*_):
            nonlocal revision
            revision += 1
            if not w.busy:
                w.notice("")

        row = line(w.body)
        extra = line(w.body)
        pub = tk.Frame(extra, bg=WHITE)
        key = field(
            pub,
            "Khóa Base64 · chỉ đối chiếu với khóa bạn cung cấp",
            initial=self.prefill.get("public", ""),
        )
        key.trace_add("write", changed)

        def toggle():
            if external.get():
                pub.pack(fill="x")
            else:
                pub.pack_forget()
            changed()

        ttk.Checkbutton(
            row, text="Dùng khóa công khai dán thủ công", variable=external, command=toggle
        ).pack(side="left")
        toggle()
        left, right = split(w)
        src = Source(w, left, changed, initial=self.prefill.get("value"))
        header = line(right, (4, 0))
        label(header, "Chữ ký JSON", 10, INK, True).pack(side="left")
        box = editor(right, 4)
        box.insert("1.0", self.prefill.get("signature", ""))
        watch(box, changed)

        def load_sig():
            path = filedialog.askopenfilename(parent=w.top)
            if path:

                def fill(value):
                    box.delete("1.0", "end")
                    box.insert("1.0", value)
                    w.notice("")

                w.job(
                    lambda: read_limited(Path(path), 16384).decode("utf-8-sig"),
                    fill,
                    "Đang đọc chữ ký…",
                    notify=False,
                )

        w.action(header, "Mở JSON", load_sig).pack(side="right")
        w.action(header, "Xóa", lambda: box.delete("1.0", "end")).pack(side="right", padx=4)

        def submit():
            value = src.snapshot()
            sig = box.get("1.0", "end-1c")
            ticket = revision
            der = None
            if external.get():
                try:
                    der = b64decode("".join(key.get().split()), validate=True)
                except ValueError as exc:
                    raise ValueError("Khóa công khai cần ở dạng Base64.") from exc

            def done(ok):
                if ticket != revision:
                    w.notice("Nội dung đã đổi. Hãy xác minh lại.", AMBER)
                elif not ok:
                    w.notice("Chữ ký không hợp lệ. Kiểm tra nội dung gốc, chữ ký và khóa.", RED)
                elif der is not None:
                    w.notice(
                        "Khớp khóa đã dán. Chưa xác thực danh tính hoặc trạng thái thu hồi.", AMBER
                    )
                else:
                    meta = json.loads(sig)
                    w.notice(
                        f"Chữ ký hợp lệ  ·  {meta['signer_id']}  ·  {meta['algorithm']}  ·  {local_time(meta['created_at'])}"
                    )

            w.job(
                lambda: w.exchange.tools.verify(w.token, src.read(value), sig, public_der=der),
                done,
                "Đang xác minh…",
            )

        w.action(w.body, "Xác minh", submit, primary=True).pack(fill="x", pady=(6, 0))

    def public(self):
        w = self.w
        paragraph(
            w.body,
            "Tra cứu khóa công khai hiện hành để mã hóa hoặc kiểm tra chữ ký. Không cần mật khẩu của chủ khóa.",
        )
        users = [w.account.id, *w.exchange.accounts.recipient_ids(w.token)]
        owner = field(
            w.body, "Mã tài khoản", initial="alice" if w.sample else users[0], options=users
        )
        toolbar = line(w.body, (2, 8))
        details = paragraph(w.body, "", INK, 10, True)
        out = Output(w, w.body, "Khóa Base64", "khoa-cong-khai.txt")
        row = line(w.body)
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
        w.refresh = lookup
