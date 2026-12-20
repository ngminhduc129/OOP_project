"""Verification workspace. A result belongs only to the exact input snapshot."""

import base64
import json
import tkinter as tk
from hashlib import sha256
from pathlib import Path
from tkinter import filedialog, ttk

from secure_messaging.business.signing.document_payload import MAX_DOCUMENT_BYTES
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.services.access_service import Permission
from secure_messaging.ui import theme
from secure_messaging.ui.components import (
    JourneyStepper,
    PrimaryButton,
    SegmentedControl,
    SubtleActionButton,
)
from secure_messaging.ui.exchange_tools import read_limited, watch
from secure_messaging.ui.exchange_widgets import editor, field, label, line, paragraph

_STEPS = ("Nhập nội dung và chữ ký", "Xác minh", "Kết quả")
_LIMIT = 16 * 1024
_RESULTS = {
    "empty": ("○", "Chưa xác minh", theme.CODE_BG, theme.MUTED),
    "working": ("…", "Đang xác minh", theme.CODE_BG, theme.INK),
    "loading": ("…", "Đang đọc chữ ký", theme.CODE_BG, theme.INK),
    "valid": ("✓", "Chữ ký hợp lệ", theme.STATUS_BG, theme.GREEN),
    "invalid": ("✕", "Chữ ký không hợp lệ", theme.ERROR_BG, theme.RED),
    "error": ("!", "Không thể xác minh", theme.ERROR_BG, theme.RED),
}


class VerifyPage:
    def __init__(self, w, prefill):
        self.w = w
        self.revision = 0
        self.operation = None
        self.file_path = prefill.get("value") if isinstance(prefill.get("value"), Path) else None
        self.mode = "file" if self.file_path else "text"
        self.page = tk.Frame(w.body, bg=theme.PAPER, padx=theme.S4, pady=theme.S4)
        self.page.pack(fill="both", expand=True)
        self.external = tk.BooleanVar(self.page, value="public" in prefill)
        self._build_key(prefill.get("public", ""))
        self._build_steps()
        self.columns = tk.Frame(self.page, bg=theme.PAPER)
        self.columns.pack(fill="both", expand=True, pady=(theme.S8, 0))
        self.source_panel = theme.Card(self.columns, stretch=True)
        self.signature_panel = theme.Card(self.columns, stretch=True)
        self._build_source(prefill.get("value"))
        self._build_signature(prefill.get("signature", ""))

        result = theme.Card(self.page)
        result.pack(fill="x", pady=(theme.S8, 0))
        self.result_strip = tk.Frame(result.body, padx=theme.S12, pady=theme.S8)
        self.result_strip.pack(fill="x")
        self.result_title = paragraph(self.result_strip, "", bold=True, pady=(0, theme.S4))
        self.result_reason = paragraph(self.result_strip, "", size=theme.SMALL, pady=0)
        actions = line(self.page, (theme.S8, 0))
        self.check_icon = tk.PhotoImage(master=actions, width=18, height=18)
        for n in range(5):
            self.check_icon.put(theme.CARD, to=(2+n, 8+n, 4+n, 10+n))
        for n in range(9):
            self.check_icon.put(theme.CARD, to=(6+n, 12-n, 8+n, 14-n))
        self.submit = PrimaryButton(
            actions, "Xác minh", lambda: self.w.call(self._submit),
            style="Hero.Primary.TButton", image=self.check_icon, compound="left",
        )
        self.submit.pack(side="left", fill="x", expand=True)
        self.columns.bind("<Configure>", self._layout, add="+")
        self.key.trace_add("write", self._input_changed)
        watch(self.source, self._input_changed)
        watch(self.signature, self._input_changed)
        self._mode(self.mode)
        self._toggle_key()
        self._layout()

    def apply(self, prefill):
        value = prefill.get("value")
        self.file_path = value if isinstance(value, Path) else None
        mode = "file" if self.file_path else "text"
        self.source.delete("1.0", "end")
        if isinstance(value, str):
            self.source.insert("1.0", value)
        self.signature.delete("1.0", "end")
        self.signature.insert("1.0", prefill.get("signature", ""))
        self.source.edit_modified(False)
        self.signature.edit_modified(False)
        self.external.set("public" in prefill)
        self.key.set(prefill.get("public", ""))
        self.mode_control.select(mode)
        self._mode(mode)
        self._toggle_key()

    def _build_key(self, initial):
        key_card = theme.Card(self.page)
        key_card.pack(fill="x")
        paragraph(key_card.body, "Khóa công khai dùng để xác minh", bold=True, size=13)
        self.owner_text = paragraph(key_card.body, "", bold=True, pady=(0, theme.S4))
        self.key_text = paragraph(key_card.body, "", size=theme.SMALL, pady=(0, theme.S4))
        self.key_text.configure(font=theme.face(theme.SMALL, mono=True))
        ttk.Checkbutton(
            key_card.body,
            text="Dùng khóa công khai dán thủ công",
            variable=self.external,
            command=self._toggle_key,
        ).pack(anchor="w")
        self.manual = tk.Frame(key_card.body, bg=theme.CARD)
        self.key = field(
            self.manual,
            "Khóa Base64 · chỉ đối chiếu với khóa bạn cung cấp",
            initial=initial,
        )

    def _build_steps(self):
        self.steps = JourneyStepper(self.page, _STEPS)
        self.steps.pack(fill="x", pady=(theme.S8, 0))

    def _action(self, parent, title, command):
        return SubtleActionButton(parent, title, lambda: self.w.call(command))

    def _build_source(self, value):
        body = self.source_panel.body
        header = line(body, (0, theme.S4))
        label(header, "Nội dung gốc", 13, theme.INK, True).pack(side="left")
        self.clear_source = self._action(header, "Xóa", self._reset_content)
        self.clear_source.pack(side="right")
        mode_row = line(body)
        self.mode_control = SegmentedControl(
            mode_row, (("text", "Văn bản"), ("file", "Tệp")), self._mode, initial=self.mode
        )
        self.mode_control.pack(side="left")
        self.choose = self._action(mode_row, "Chọn tệp", self._choose_file)
        self.choose.pack(side="right")
        self.source_content = tk.Frame(body, bg=theme.CARD)
        self.source_content.pack(fill="both", expand=True)
        self.source = editor(self.source_content, 6)
        if isinstance(value, str):
            self.source.insert("1.0", value)
        self.file_infobox = tk.Frame(self.source_content, bg=theme.CODE_BG, padx=theme.S12)
        self.file_hint = paragraph(self.file_infobox, "", pady=(theme.S12, theme.S12))

    def _build_signature(self, value):
        header = line(self.signature_panel.body, (0, theme.S4))
        label(header, "Chữ ký JSON", 13, theme.INK, True).pack(side="left")
        self.clear_signature = self._action(
            header, "Xóa", lambda: self.signature.delete("1.0", "end")
        )
        self.load_signature = self._action(header, "Mở JSON", self._open_json)
        self.clear_signature.pack(side="right")
        self.load_signature.pack(side="right", padx=(0, theme.S4))
        paragraph(self.signature_panel.body, "Dán hoặc mở tệp chữ ký đi cùng nội dung gốc.", size=theme.SMALL)
        self.signature = editor(self.signature_panel.body, 6)
        self.signature.configure(font=theme.FONTS["mono"], wrap="char")
        self.signature.insert("1.0", value)

    def _layout(self, _event=None):
        wide = (
            self.w.top.winfo_width() >= 900 and self.columns.winfo_width() >= theme.PANEL_BREAKPOINT
        )
        self.columns.columnconfigure(0, weight=1, uniform="verify-panels" if wide else "")
        self.columns.columnconfigure(1, weight=int(wide), uniform="verify-panels" if wide else "")
        self.columns.rowconfigure(0, weight=1, uniform="verify-stack" if not wide else "")
        self.columns.rowconfigure(
            1, weight=int(not wide), uniform="verify-stack" if not wide else ""
        )
        self.source_panel.grid(row=0, column=0, sticky="nsew", padx=(0, theme.S8 if wide else 0))
        self.signature_panel.grid(
            row=int(not wide),
            column=int(wide),
            sticky="nsew",
            padx=(theme.S4 if wide else 0, 0),
            pady=(0 if wide else theme.S12, 0),
        )

    def _toggle_key(self):
        if self.external.get():
            self.manual.pack(fill="x")
        else:
            self.manual.pack_forget()
        self._input_changed()

    def _mode(self, mode):
        self.mode = mode
        if not hasattr(self, "source"):
            return
        if mode == "file":
            self.source.master.pack_forget()
            self.file_infobox.pack(fill="both", expand=True, pady=(theme.S8, theme.S12))
        else:
            self.file_infobox.pack_forget()
            self.source.master.pack(fill="both", expand=True, pady=(theme.S8, theme.S12))
        self._input_changed()

    def _choose_file(self):
        path = filedialog.askopenfilename(parent=self.w.top)
        if path:
            self.file_path = Path(path)
            self.mode_control.select("file")
            self._mode("file")

    def _reset_content(self):
        if self.mode == "file":
            self.file_path = None
        else:
            self.source.delete("1.0", "end")
        self._input_changed()

    def _snapshot(self):
        return self.file_path if self.mode == "file" else self.source.get("1.0", "end-1c")

    def _input_changed(self, *_):
        self.revision += 1
        self.file_hint.configure(
            text=(f"Tệp đã chọn: {self.file_path.name}" if self.file_path else "Chưa chọn tệp.")
        )
        self._clear_key_card()
        if not self.operation:
            if self.w.page == "verify":
                self.w.notice("")
            self._result("empty", "Nhập nội dung gốc và chữ ký JSON, sau đó bấm Xác minh.")
        else:
            self._sync_buttons()

    def _clear_key_card(self):
        self.owner_text.configure(
            text="Khóa do bạn cung cấp" if self.external.get() else "Chưa xác định người ký"
        )
        self.key_text.configure(text="Thuật toán và vân tay hiện sau khi xác minh.")

    def _sync_buttons(self, result=None):
        busy = self.operation is not None
        ready = bool(self._snapshot() and self.signature.get("1.0", "end-1c").strip())
        if self.external.get():
            ready = ready and bool(self.key.get().strip())
        self.submit.configure(state="normal" if ready and not busy else "disabled")
        for button in (self.choose, self.load_signature, *self.mode_control.buttons.values()):
            button.configure(state="disabled" if busy else "normal")
        self.clear_source.configure(state="normal" if self._snapshot() and not busy else "disabled")
        self.clear_signature.configure(
            state="normal" if self.signature.get("1.0", "end-1c") and not busy else "disabled"
        )
        if result in {"valid", "invalid", "error"}:
            index = 2
        elif self.operation == "load":
            index = 0
        else:
            index = 1 if ready or busy else 0
        self.steps.paint(index, finished=result == "valid")

    def _result(self, kind, reason):
        symbol, title, bg, fg = _RESULTS[kind]
        self.result_strip.configure(bg=bg)
        self.result_title.configure(text=f"{symbol}  {title}", bg=bg, fg=fg)
        self.result_reason.configure(text=reason, bg=bg, fg=theme.INK)
        self._sync_buttons(kind)
        self.w.defer(self.w.area.fit)

    def _open_json(self):
        selected = filedialog.askopenfilename(parent=self.w.top)
        if not selected:
            return
        path, revision = Path(selected), self.revision

        def task():
            return read_limited(path, _LIMIT).decode("utf-8-sig")

        def done(value):
            self.signature.delete("1.0", "end")
            self.signature.insert("1.0", value)
            self.signature.edit_modified(False)
            self._input_changed()

        self._run("load", task, done, revision, "Đang đọc chữ ký…")

    def _submit(self):
        self._clear_key_card()
        value = self._snapshot()
        signature = self.signature.get("1.0", "end-1c")
        der = None
        if self.external.get():
            try:
                der = base64.b64decode("".join(self.key.get().split()), validate=True)
            except ValueError:
                message = "Khóa công khai cần ở dạng Base64."
                self._result("error", message)
                self.w.notice(message, theme.RED)
                return
        revision, token = self.revision, self.w.token
        exchange = self.w.exchange

        def work():
            data = (
                read_limited(value, MAX_DOCUMENT_BYTES)
                if isinstance(value, Path)
                else value.encode()
            )
            if not exchange.tools.verify(token, data, signature, public_der=der):
                return None
            header = json.loads(signature)
            if der is not None:
                return None, header["algorithm"], sha256(der).hexdigest()
            # The verification API returns a boolean. Read only the public material
            # for the already verified historical version, with the same permission.
            try:
                with exchange.database.transaction() as conn:
                    exchange.access.require_permission(conn, token, Permission.DOCUMENT_RECEIVE)
                    version = exchange.keys.get_public_key(
                        conn,
                        header["signer_id"],
                        header["key_id"],
                        purpose="verify",
                        sent_at=header["created_at"],
                    )
            except CryptoException:
                # The signature did match. Its public key may have been revoked
                # between the check and this display-only read.
                return header["signer_id"], header["algorithm"], None
            return version.owner, header["algorithm"], sha256(version.public_der).hexdigest()

        def done(metadata):
            if metadata is None:
                reason = "Nội dung, chữ ký hoặc khóa không khớp. Kiểm tra lại đúng bộ dữ liệu."
                self._result("invalid", reason)
                self.w.notice(f"Chữ ký không hợp lệ. {reason}", theme.RED)
                return
            owner, algorithm, fingerprint = metadata
            self.owner_text.configure(
                text=f"Người ký: {owner}"
                if owner
                else "Khóa do bạn cung cấp · chưa xác thực người ký"
            )
            fingerprint_label = (
                "Vân tay SHA-256  "
                + ":".join(fingerprint[i : i + 4] for i in range(0, len(fingerprint), 4))
                if fingerprint
                else "Không hiển thị được vân tay lúc này."
            )
            self.key_text.configure(text=f"{algorithm}\n{fingerprint_label}")
            if owner is None:
                reason = "Khớp khóa đã dán. Chưa xác thực danh tính hoặc trạng thái thu hồi."
                self._result("valid", reason)
                self.w.notice(reason, theme.AMBER)
            else:
                reason = "Nội dung và chữ ký khớp với đúng phiên bản khóa công khai của người ký."
                self._result("valid", reason)
                self.w.notice(f"Chữ ký hợp lệ · {owner} · {algorithm}")

        self._run("verify", work, done, revision, "Đang xác minh…")

    def _run(self, operation, task, done, revision, progress):
        self._clear_key_card()
        self.operation = operation
        if operation == "verify":
            self._result("working", "Đang đối chiếu nội dung, chữ ký và khóa công khai.")
        else:
            self._result("loading", "Đang mở tệp chữ ký JSON.")

        def managed():
            try:
                return task(), None
            except (CryptoException, OSError, ValueError) as exc:
                return None, exc

        def finish(response):
            self.operation = None
            value, error = response
            if isinstance(error, PermissionError):
                self.w.error(error)
                if not self.page.winfo_exists():
                    return
            if self.revision != revision:
                self._result("empty", "Nội dung đã đổi. Hãy xác minh lại.")
                self.w.notice("Nội dung đã đổi. Hãy xác minh lại.", theme.AMBER)
            elif error is not None:
                message = str(error) or "Hãy kiểm tra lại nội dung, chữ ký và khóa."
                if operation == "load":
                    message = "Không mở được chữ ký. Kiểm tra tệp JSON UTF-8 và quyền đọc."
                elif isinstance(error, OSError) and not isinstance(error, PermissionError):
                    message = "Không đọc được tệp nội dung. Kiểm tra tên tệp và quyền đọc."
                self._result("error", message)
                self.w.notice(message, theme.RED)
            else:
                done(value)

        self.w.job(managed, finish, progress, notify=operation == "verify")
