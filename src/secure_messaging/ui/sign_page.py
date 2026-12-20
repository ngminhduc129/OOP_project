"""Tkinter workspace for detached signatures; cryptographic work stays in the service."""

import base64
import json
import re
import tkinter as tk
from hashlib import sha256
from pathlib import Path
from tkinter import filedialog, simpledialog

from secure_messaging.business.signing.document_payload import MAX_DOCUMENT_BYTES
from secure_messaging.entities.multiuser import stamp, utc_now
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.services.crypto_context_factory import CryptoContextFactory
from secure_messaging.ui import theme
from secure_messaging.ui.components import (
    AutoScrollbar,
    Banner,
    GhostButton,
    JourneyStepper,
    PrimaryButton,
    SecondaryButton,
    SegmentedControl,
    Toast,
)
from secure_messaging.ui.exchange_documents import save_new
from secure_messaging.ui.exchange_widgets import local_time
from secure_messaging.ui.win_file_drop import bind_file_drop
from secure_messaging.ui.win_ime import bind_composition_font

_STEPS = ("Nhập nội dung", "Ký", "Nhận chữ ký")
_TOKEN = re.compile(r'"(?:\\.|[^"\\])*"\s*(?=:)|"(?:\\.|[^"\\])*"|[{}\[\]:,]|\b\d+\b')
_NO_KEY = "Chưa có khóa ký hợp lệ. Vào Khóa cá nhân để tạo hoặc thay khóa."
_FILE_CHANGED = "Tệp đã thay đổi. Chọn lại tệp để xem SHA-256 mới trước khi ký."


def can_sign(has_input, key_usable, operation):
    return bool(has_input and key_usable and operation is None)


def current_step(has_input, signed):
    """Index of the active step; a completed signature shows the final step."""
    return 2 if signed else 1 if has_input else 0


def format_signature_metadata(metadata, display_time):
    size = len(base64.b64decode(metadata["value"], validate=True))
    return (
        f"Người ký: {metadata['signer_id']}    ·    {metadata['algorithm']}\n"
        f"{display_time}    ·    Chữ ký: {size} byte\n"
        f"Mã khóa: {metadata['key_id'][:12]}…"
    )


def _label(parent, text="", *, size=10, tone=None, bold=False, mono=False, **options):
    return tk.Label(
        parent,
        text=text,
        bg=parent.cget("bg"),
        fg=tone or theme.INK,
        font=theme.face(size, mono=mono, bold=bold),
        anchor=options.pop("anchor", "w"),
        justify=options.pop("justify", "left"),
        borderwidth=0,
        **options,
    )


def _wrap(label, *, pad=4):
    def width(event):
        current = max(48, event.width - pad)
        if int(label.cget("wraplength")) != current:
            label.configure(wraplength=current)

    label.bind("<Configure>", width, add="+")


def _text_editor(parent, *, mono=False, lines=7):
    background = theme.CODE_BG
    frame = tk.Frame(parent, bg=background, highlightthickness=1, highlightbackground=theme.BORDER)
    box = tk.Text(
        frame,
        bg=background,
        fg=theme.INK,
        font=theme.FONTS["mono" if mono else "entry"],
        bd=0,
        highlightthickness=0,
        width=12,
        height=lines,
        padx=theme.S8,
        pady=theme.S8,
        wrap="char" if mono else "word",
        undo=not mono,
        takefocus=True,
        insertbackground=theme.GREEN,
        selectbackground=theme.GREEN,
        selectforeground=theme.CARD,
    )
    gutter = tk.Frame(frame, bg=background, width=theme.S8)
    gutter.pack(side="right", fill="y", pady=theme.S4)
    box.pack(fill="both", expand=True)
    bar = AutoScrollbar(gutter, box.yview)
    box.configure(yscrollcommand=bar.set)
    theme.bind_keyboard_focus(box, border=frame)
    if not mono:
        bind_composition_font(box)
    return frame, box


def _pen(master):
    image = tk.PhotoImage(master=master, width=15, height=15)
    for offset in range(8):
        x, y = 4 + offset, 10 - offset
        image.put(theme.CARD, to=(x, y, x + 2, y + 2))
    image.put(theme.CARD, to=(3, 11, 5, 13))
    image.put(theme.CARD, to=(2, 13, 3, 14))
    image.put(theme.CARD, to=(12, 2, 13, 4))
    return image


def _file_size(size):
    if size < 1024:
        return f"{size} byte"
    return f"{size / 1024:.1f} KiB" if size < 1024 * 1024 else f"{size / (1024 * 1024):.2f} MiB"


class SignPage:
    """One reusable view per workspace. Neither editors nor hashing alter signed bytes."""

    def __init__(self, window, open_verify, read_file):
        self.w = window
        self.open_verify = open_verify
        self.read_file = read_file
        self.mode = "text"
        self.operation = None
        self.file = None
        self.file_hash = None
        self.signature = None
        self.signed_source = None
        self.key = None
        self.key_usable = False
        self.fingerprint = None
        self.page = tk.Frame(window.body, bg=theme.PAPER, padx=theme.S4, pady=theme.S4)
        self.page.pack(fill="both", expand=True)
        self._build_key()
        self._build_steps()
        self.columns = tk.Frame(self.page, bg=theme.PAPER)
        self.columns.pack(fill="both", expand=True, pady=(theme.S8, 0))
        self.input_card = theme.Card(self.columns, stretch=True)
        self.result_card = theme.Card(self.columns, stretch=True)
        self._build_input(self.input_card.body)
        self._build_result(self.result_card.body)
        self._build_actions()
        self.page.bind("<Configure>", self._layout, add="+")
        self.key_binding = window.top.bind("<Control-Return>", self._shortcut, add="+")
        self.text.bind("<Control-Return>", self._shortcut)
        self.json.bind("<Control-Return>", self._shortcut)
        self.page.bind("<Destroy>", self._destroy, add="+")
        self._read_key()
        self._select("text")
        self._layout()

    def on_show(self):
        self._read_key()
        self._status()

    def on_hide(self):
        self.text.delete("1.0", "end")
        self.text.edit_modified(False)
        self.file = self.file_hash = None
        for widget in (self.file_name, self.digest_text):
            widget.configure(text="")
            widget.pack_forget()
        self._clear_result()
        self.key, self.fingerprint, self.key_usable = None, None, False
        self.fingerprint_text.configure(text="")
        self._select("text")
        self._changed()

    def _build_key(self):
        key_card = theme.Card(self.page)
        key_card.pack(fill="x")
        body = key_card.body
        avatar = tk.Canvas(
            body, width=46, height=46, bg=theme.CARD, highlightthickness=0, takefocus=False
        )
        avatar.create_oval(2, 2, 44, 44, fill=theme.MINT, outline="")
        avatar.create_text(
            23,
            23,
            text=(self.w.account.name or self.w.account.id or "?")[0].upper(),
            font=theme.face(16, bold=True),
            fill=theme.GREEN,
        )
        avatar.grid(row=0, rowspan=3, column=0, sticky="n", padx=(0, theme.S12))
        body.columnconfigure(1, weight=1)
        _label(body, "KHÓA KÝ ĐANG DÙNG", size=8, tone=theme.MUTED, bold=True).grid(
            row=0, column=1, columnspan=2, sticky="ew"
        )
        self.key_name = _label(body, self.w.account.name, size=14, bold=True)
        self.key_name.grid(row=1, column=1, columnspan=2, sticky="ew")
        _wrap(self.key_name)
        badges = tk.Frame(body, bg=theme.CARD)
        badges.grid(row=2, column=1, columnspan=2, sticky="ew", pady=(theme.S4, 0))
        self.algo = _label(badges, bold=True, tone=theme.GREEN, size=theme.SMALL, padx=theme.S8, pady=2)
        self.hash_algo = _label(
            badges, "SHA-256", bold=True, tone=theme.GREEN, size=theme.SMALL, padx=theme.S8, pady=2
        )
        for badge in (self.algo, self.hash_algo):
            badge.configure(bg=theme.MINT)
        self.fingerprint_text = _label(body, tone=theme.MUTED, size=theme.SMALL)
        self.fingerprint_text.grid(row=3, column=1, sticky="ew", pady=(theme.S4, 0))
        _wrap(self.fingerprint_text)
        self.key_copy = GhostButton(body, "Chép vân tay", self._copy_key)
        self.key_copy.grid(row=3, column=2, sticky="e")
        self.key_msg = _label(body, tone=theme.RED, size=theme.SMALL)
        _wrap(self.key_msg)
        self.key_help = SecondaryButton(body, "Mở Khóa cá nhân", lambda: self.w.show("keys"))

    def _read_key(self):
        keys = self.w.exchange.keys.list_own(self.w.token)
        self.key = keys[0] if keys else None
        self.key_usable = self.key is not None and self.key.valid_at(stamp(utc_now()))
        if self.key_usable:
            self.fingerprint = sha256(self.key.public_der).hexdigest()
            self.key_name.configure(text=f"{self.w.account.name}  ·  @{self.w.account.id}")
            self.algo.configure(text=CryptoContextFactory.signing_options(self.key.algorithm)[0])
            self.algo.pack(side="left", padx=(0, theme.S4))
            self.hash_algo.pack(side="left")
            groups = ":".join(self.fingerprint[i : i + 4] for i in range(0, 12, 4))
            self.fingerprint_text.configure(
                text=f"Vân tay SHA-256  {groups}…", font=theme.face(theme.SMALL, mono=True)
            )
            self.fingerprint_text.grid()
            self.key_copy.grid()
            self.key_msg.grid_remove()
            self.key_help.grid_remove()
        else:
            self.fingerprint = None
            self.key_name.configure(text="Chưa sẵn sàng ký")
            self.algo.pack_forget()
            self.hash_algo.pack_forget()
            self.fingerprint_text.grid_remove()
            self.key_copy.grid_remove()
            self.key_msg.configure(text=_NO_KEY)
            self.key_msg.grid(row=3, column=1, columnspan=2, sticky="ew", pady=(theme.S4, theme.S4))
            self.key_help.grid(row=4, column=1, columnspan=2, sticky="w")

    def _build_steps(self):
        self.steps = JourneyStepper(self.page, _STEPS)
        self.steps.pack(fill="x", pady=(theme.S8, 0))

    def _build_input(self, body):
        heading = tk.Frame(body, bg=theme.CARD)
        heading.pack(fill="x")
        _label(heading, "Nội dung cần ký", size=13, bold=True).pack(side="left")
        self.clear_btn = GhostButton(heading, "Xóa", self._clear)
        self.clear_btn.pack(side="right")
        _label(body, "Văn bản hoặc 1 tệp · Tối đa 8 MiB", size=theme.SMALL, tone=theme.MUTED).pack(
            anchor="w", pady=(theme.S4, theme.S8)
        )
        self.segments = SegmentedControl(
            body, (("text", "Văn bản"), ("file", "Tệp")), self._select, initial="text"
        )
        self.segments.pack(anchor="w")
        self.tab_text = self.segments.buttons["text"]
        self.tab_file = self.segments.buttons["file"]
        self.input_content = tk.Frame(body, bg=theme.CARD)
        self.input_content.pack(fill="both", expand=True, pady=(theme.S8, 0))
        self.text_panel, self.text = _text_editor(self.input_content)
        self.placeholder = _label(
            self.text_panel, "Nhập hoặc dán văn bản cần ký…", tone=theme.MUTED, size=10
        )
        self.placeholder.configure(bg=theme.CODE_BG, cursor="xterm")
        self.placeholder.bind("<Button-1>", lambda _: self.text.focus_set())
        self.text.edit_modified(False)
        self.text.bind("<<Modified>>", self._text_changed)
        self.text.bind("<FocusIn>", self._placeholder, add="+")
        self.text.bind("<FocusOut>", self._placeholder, add="+")
        self.text.bind("<Configure>", self._placeholder, add="+")
        self.file_panel = tk.Frame(self.input_content, bg=theme.CARD)
        self.drop = tk.Canvas(
            self.file_panel, bg=theme.CODE_BG, height=76, highlightthickness=0, takefocus=False
        )
        self.drop.pack(fill="x")
        self.drop.bind("<Configure>", self._draw_drop)
        self.drop.bind("<Button-1>", lambda _: self._choose_file())
        self.drop.configure(cursor="hand2")
        self.drop_enabled = bind_file_drop(self.drop, self._drop_file)
        self.file_name = _label(self.file_panel, bold=True)
        _wrap(self.file_name)
        self.digest_text = _label(self.file_panel, mono=True, size=theme.SMALL, tone=theme.MUTED)
        _wrap(self.digest_text)
        self.choose = GhostButton(self.file_panel, "Chọn tệp", self._choose_file)
        self.choose.pack(anchor="w", pady=(theme.S4, 0))
        self.input_error = Banner(body)

    def _build_result(self, body):
        _label(body, "Chữ ký JSON", size=13, bold=True).pack(anchor="w")
        _label(body, "Giữ chữ ký cùng nội dung gốc để xác minh.", size=theme.SMALL, tone=theme.MUTED).pack(
            anchor="w", pady=(theme.S4, theme.S8)
        )
        content = tk.Frame(body, bg=theme.CARD)
        content.pack(fill="both", expand=True)
        self.empty = tk.Frame(content, bg=theme.CODE_BG, pady=theme.S12)
        self.empty.pack(fill="both", expand=True)
        icon = tk.Canvas(self.empty, width=48, height=48, bg=theme.CODE_BG, highlightthickness=0)
        icon.pack()
        icon.create_oval(2, 2, 46, 46, outline="", fill=theme.MINT)
        icon.create_rectangle(15, 13, 33, 35, outline=theme.GREEN, width=2)
        icon.create_line(19, 25, 23, 29, 29, 21, fill=theme.GREEN, width=2)
        _label(self.empty, "Chưa có chữ ký", bold=True, anchor="center").pack(
            fill="x", pady=(theme.S8, theme.S4)
        )
        help_text = _label(
            self.empty,
            "Nhập văn bản hoặc chọn tệp, rồi bấm Ký số.",
            size=theme.SMALL,
            tone=theme.MUTED,
            anchor="center",
            justify="center",
        )
        help_text.pack(fill="x", padx=theme.S12)
        _wrap(help_text)
        self.meta = _label(content, size=theme.SMALL, tone=theme.MUTED)
        _wrap(self.meta)
        self.code_panel, self.json = _text_editor(content, mono=True, lines=6)
        self.json.configure(state="disabled")
        self.json.tag_configure("key", foreground=theme.CODE_KEY)
        self.json.tag_configure("string", foreground=theme.CODE_STRING)
        self.json.tag_configure("mark", foreground=theme.CODE_MARK)
        controls = tk.Frame(body, bg=theme.CARD)
        controls.pack(fill="x", pady=(theme.S8, 0))
        self.copy = GhostButton(controls, "Sao chép", self._copy_signature)
        self.copy.pack(side="left")
        self.save = GhostButton(controls, "Lưu tệp", self._save)
        self.save.pack(side="left", padx=(theme.S4, 0))
        self.result_error = Banner(body)

    def _build_actions(self):
        self.actions = tk.Frame(self.page, bg=theme.PAPER)
        self.actions.pack(fill="x", pady=(theme.S8, 0))
        self.pen = _pen(self.actions)
        self.sign = PrimaryButton(
            self.actions, "Ký số", self._sign, image=self.pen, compound="left",
            style="Hero.Primary.TButton"
        )
        self.forward = SecondaryButton(self.actions, "Chuyển sang xác minh", self._forward)
        self.key_hint = _label(self.page, "Ctrl+Enter để ký", tone=theme.MUTED, size=theme.SMALL)
        self.key_hint.pack(anchor="w", pady=(theme.S4, 0))
        self.toast = Toast(self.page, padx=theme.S8, pady=theme.S4)

    def _layout(self, _=None):
        width = self.w.top.winfo_width()
        available = self.page.winfo_width()
        wide = width >= 900 and available >= 600
        self.columns.columnconfigure(0, weight=1, uniform="cards" if wide else "")
        self.columns.columnconfigure(1, weight=int(wide), uniform="cards" if wide else "")
        self.columns.rowconfigure(0, weight=1, uniform="" if wide else "panels")
        self.columns.rowconfigure(1, weight=int(not wide), uniform="" if wide else "panels")
        self.input_card.grid(row=0, column=0, sticky="nsew", padx=(0, theme.S8 if wide else 0))
        self.result_card.grid(
            row=int(not wide),
            column=int(wide),
            sticky="nsew",
            padx=(theme.S4 if wide else 0, 0),
            pady=(0 if wide else theme.S12, 0),
        )
        stacked = available < 450
        self.actions.columnconfigure(0, weight=1)
        self.actions.columnconfigure(1, weight=int(not stacked))
        self.sign.grid(row=0, column=0, sticky="ew", padx=(0, 0 if stacked else theme.S8))
        self.forward.grid(
            row=int(stacked),
            column=int(not stacked),
            sticky="ew",
            pady=(theme.S4 if stacked else 0, 0),
        )

    def _draw_drop(self, _=None):
        width, height = self.drop.winfo_width(), self.drop.winfo_height()
        self.drop.delete("all")
        self.drop.create_rectangle(2, 2, width - 2, height - 2, outline=theme.FOCUS, dash=(4, 4))
        heading = "Kéo thả tệp vào đây" if self.drop_enabled else "Chọn tệp cần ký"
        if self.file:
            heading = "Thả tệp khác để thay" if self.drop_enabled else "Chọn tệp khác để thay"
        self.drop.create_text(
            width / 2, height / 2 - 8, text=heading, fill=theme.GREEN, font=theme.FONTS["nav_bold"]
        )
        self.drop.create_text(
            width / 2,
            height / 2 + 13,
            text="Một tệp · tối đa 8 MiB",
            fill=theme.MUTED,
            font=theme.face(theme.SMALL),
        )

    def _placeholder(self, event=None):
        if not self.text.get("1.0", "end-1c") and self.text.focus_get() != self.text:
            self.placeholder.place(x=theme.S12, y=theme.S8, relwidth=1, width=-theme.S24)
            self.placeholder.lift()
        else:
            self.placeholder.place_forget()

    def _text_changed(self, _):
        if self.text.edit_modified():
            self.text.edit_modified(False)
            if self.mode == "text":
                self._changed()
            self._placeholder()

    def _snapshot(self):
        return self.file if self.mode == "file" else self.text.get("1.0", "end-1c")

    def _status(self):
        active = self.operation is not None
        source = self._snapshot()
        has_value = bool(source)
        signed = self.signature is not None
        state = "disabled" if active else "normal"
        self.sign.configure(
            state="normal" if can_sign(has_value, self.key_usable, self.operation) else "disabled"
        )
        result_state = "normal" if signed and not active else "disabled"
        for action in (self.forward, self.copy, self.save):
            action.configure(state=result_state)
        self.clear_btn.configure(state="normal" if has_value and not active else "disabled")
        self.tab_text.configure(state=state)
        self.tab_file.configure(state=state)
        self.text.configure(state=state)
        self.choose.configure(state=state)
        self.key_copy.configure(state="normal" if self.fingerprint and not active else "disabled")
        self.key_help.configure(state=state)
        current = current_step(has_value, signed)
        self.steps.paint(current, finished=signed)
        self.key_hint.configure(
            text={
                "sign": "Đang ký…",
                "file": "Đang đọc tệp và tính SHA-256…",
                "save": "Đang lưu chữ ký…",
            }.get(self.operation, "Ctrl+Enter để ký"),
            fg=theme.GREEN if active else theme.MUTED,
        )

    def _notice(self, message="", *, error=False):
        self.toast.show(message, error=error)

    def _message(self, widget, text=""):
        if not text and not widget.winfo_manager():
            return
        if text:
            widget.set_message(text, error=True)
            widget.pack(fill="x", pady=(theme.S8, 0), ipady=theme.S4, ipadx=theme.S4)
        else:
            widget.pack_forget()
        card = self.input_card if widget is self.input_error else self.result_card
        card.request_layout()

    def _changed(self):
        if self.signature is not None:
            self._clear_result()
        self._notice()
        self._message(self.input_error)
        self._message(self.result_error)
        if not self.w.busy and self.w.page == "sign":
            self.w.notice("")
        self._status()

    def _clear_result(self):
        self.signature = self.signed_source = None
        self.meta.pack_forget()
        self.code_panel.pack_forget()
        self.json.configure(state="normal")
        self.json.delete("1.0", "end")
        self.json.configure(state="disabled")
        self.empty.pack(fill="both", expand=True)
        self.result_card.request_layout()

    def _select(self, mode):
        if self.operation:
            return
        changed = self.mode != mode
        self.mode = mode
        self.text_panel.pack_forget()
        self.file_panel.pack_forget()
        self.segments.select(mode)
        if mode == "text":
            self.text_panel.pack(fill="both", expand=True)
            self._placeholder()
        else:
            self.file_panel.pack(fill="x")
        self.input_card.request_layout()
        if changed:
            self._changed()
        else:
            self._status()

    def _drop_file(self, path, multiple=False):
        if self.w.closed or self.w.page != "sign" or self.mode != "file" or self.operation:
            return
        if multiple:
            self._fail(self.input_error, "Chỉ thả một tệp mỗi lần.")
        elif not path:
            self._fail(self.input_error, "Không nhận được tệp. Hãy dùng nút Chọn tệp.")
        else:
            self._prepare_file(Path(path))

    def _choose_file(self):
        if self.operation:
            return
        path = filedialog.askopenfilename(parent=self.w.top)
        if path:
            self._prepare_file(Path(path))

    def _prepare_file(self, filename):
        self.file = None
        self.file_hash = None
        self.file_name.pack_forget()
        self.digest_text.pack_forget()
        self._changed()
        self._draw_drop()

        def read():
            data = self.read_file(filename)
            if not data:
                raise ValueError("Tệp rỗng. Chọn một tệp có nội dung.")
            return len(data), sha256(data).hexdigest()

        def loaded(result):
            size, self.file_hash = result
            self.file = filename
            self.file_name.configure(text=f"{filename.name}  ·  {_file_size(size)}")
            self.file_name.pack(fill="x", after=self.drop, pady=(theme.S8, 0))
            self.digest_text.configure(text=f"SHA-256\n{self.file_hash}")
            self.digest_text.pack(fill="x", after=self.file_name, pady=(theme.S4, 0))
            self._draw_drop()
            self.input_card.request_layout()

        self._task("file", read, loaded, self.input_error, "Đang đọc tệp…", notify=False)

    def _clear(self):
        if self.operation:
            return
        if self.mode == "file":
            self.file = self.file_hash = None
            self.file_name.pack_forget()
            self.digest_text.pack_forget()
            self._draw_drop()
        else:
            self.text.delete("1.0", "end")
            self._placeholder()
        self._changed()

    def _fail(self, target, message):
        self._message(target, message)
        self._notice(message, error=True)
        self.w.notice(message, theme.RED)

    def _task(self, state, work, done, target, progress, *, notify):
        self.operation = state
        self._status()
        self._notice()

        def guarded():
            try:
                return work(), None
            except (CryptoException, OSError, ValueError) as exc:
                return None, exc

        def finish(result):
            self.operation = None
            payload, problem = result
            if problem is not None:
                if isinstance(problem, PermissionError):
                    self.w.error(problem)
                    if not self.page.winfo_exists():
                        return
                if isinstance(problem, OSError) and state == "file":
                    message = "Không đọc được tệp. Kiểm tra tên tệp và quyền đọc."
                elif isinstance(problem, OSError) and state == "save":
                    message = "Không lưu được tệp. Chọn vị trí và tên tệp mới."
                else:
                    message = str(problem) or "Không thể thực hiện thao tác."
                self._fail(target, message)
            else:
                done(payload)
            self._status()

        self.w.job(guarded, finish, progress, notify=notify)

    def _shortcut(self, _):
        if self.w.page == "sign" and self.page.winfo_exists():
            self._sign()
            return "break"
        return None

    def _sign(self):
        if self.w.busy or self.operation:
            return
        value = self._snapshot()
        self._message(self.input_error)
        self._message(self.result_error)
        if not value:
            self._fail(self.input_error, "Chưa có nội dung. Nhập văn bản hoặc chọn tệp để ký.")
            return
        if not self.key_usable:
            self._notice(_NO_KEY, error=True)
            self.w.notice(_NO_KEY, theme.RED)
            return
        password = self.w.secret
        if not self.w.sample:
            user_input = simpledialog.askstring(
                "Ký số", "Mật khẩu bảo vệ khóa riêng", show="•", parent=self.w.top
            )
            if user_input is None:
                return
            password = user_input.encode()
        self._clear_result()
        expected = self.file_hash

        def work():
            if isinstance(value, Path):
                data = self.read_file(value)
                if sha256(data).hexdigest() != expected:
                    raise ValueError(_FILE_CHANGED)
            else:
                data = value.encode()
            if len(data) > MAX_DOCUMENT_BYTES:
                raise ValueError("Nội dung vượt quá giới hạn 8 MiB.")
            raw = self.w.exchange.tools.sign(self.w.token, data, password)
            return raw, json.loads(raw)

        def success(payload):
            raw, metadata = payload
            self._display(raw, metadata, value)
            self._notice("Đã ký thành công")
            self.w.notice("Đã ký thành công. Giữ chữ ký JSON cùng với nội dung gốc.")

        self._task("sign", work, success, self.input_error, "Đang ký…", notify=True)

    def _display(self, raw, metadata, source):
        self.signature, self.signed_source = raw, source
        self.meta.configure(
            text=format_signature_metadata(metadata, local_time(metadata["created_at"]))
        )
        self.empty.pack_forget()
        self.meta.pack(fill="x", pady=(0, theme.S8))
        self.code_panel.pack(fill="both", expand=True)
        self.json.configure(state="normal")
        self.json.insert("1.0", raw)
        for match in _TOKEN.finditer(raw):
            token = match.group()
            if token.startswith('"'):
                tag = "key" if raw[match.end() :].lstrip().startswith(":") else "string"
            else:
                tag = "mark"
            self.json.tag_add(tag, f"1.0 + {match.start()} chars", f"1.0 + {match.end()} chars")
        self.json.configure(state="disabled")
        self.result_card.request_layout()

    def _copy_value(self, value):
        if value is None or self.operation:
            return
        try:
            self.w.top.clipboard_clear()
            self.w.top.clipboard_append(value)
        except tk.TclError:
            self._fail(self.result_error, "Không thể sao chép lúc này.")
            return
        self._notice("Đã sao chép")
        self.w.notice("Đã sao chép vào bộ nhớ tạm.")

    def _copy_key(self):
        self._copy_value(self.fingerprint)

    def _copy_signature(self):
        self._copy_value(self.signature)

    def _save(self):
        if self.signature is None or self.operation:
            return
        path = filedialog.asksaveasfilename(
            parent=self.w.top,
            initialfile="chu-ky.json",
            defaultextension=".json",
            confirmoverwrite=False,
        )
        if path:
            data = self.signature.encode()

            def saved(_):
                self._notice("Đã lưu chữ ký")
                self.w.notice("Đã lưu tệp mới.")

            self._task(
                "save",
                lambda: save_new(Path(path), data),
                saved,
                self.result_error,
                "Đang lưu…",
                notify=False,
            )

    def _forward(self):
        if self.signature is not None and not self.operation:
            self.open_verify("verify", value=self.signed_source, signature=self.signature)

    def _destroy(self, event):
        if event.widget is not self.page:
            return
        try:
            self.w.top.unbind("<Control-Return>", self.key_binding)
        except tk.TclError:
            pass
