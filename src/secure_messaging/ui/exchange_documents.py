"""Send, history and verify-before-preview screens."""

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, simpledialog

from secure_messaging.business.signing.document_payload import MAX_DOCUMENT_BYTES
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.ui import theme
from secure_messaging.ui.components import SecondaryButton, SegmentedControl
from secure_messaging.ui.exchange_console import _REASONS, _STATUS
from secure_messaging.ui.exchange_widgets import (
    AMBER,
    GREEN,
    INK,
    MUTED,
    RED,
    SummaryCard,
    Table,
    combobox,
    editor,
    label,
    line,
    local_time,
    paragraph,
    surface,
)


def read_file(path):
    with path.open("rb") as source:
        return source.read(MAX_DOCUMENT_BYTES + 1)


def save_new(path, data):
    with path.open("xb") as target:
        try:
            target.write(data)
            target.flush()
        except OSError:
            target.close()
            path.unlink(missing_ok=True)
            raise


class DocumentPages:
    def __init__(self, window):
        self.window = window

    def _secret(self, prompt):
        w = self.window
        if w.sample:
            return w.secret
        secret = simpledialog.askstring("Mở khóa riêng", prompt, show="•", parent=w.top)
        return None if secret is None else secret.encode()

    def send(self):
        w = self.window
        panel = w.body
        summary = SummaryCard(
            panel, "send", "Tóm tắt gửi",
            "CryptoLab ký và mã hóa nội dung trước khi gửi.",
            (("Người nhận", "Chưa chọn"), ("Hàm băm khi ký", "—"),
             ("Khóa cá nhân", "Đang kiểm tra")),
        )
        missing_key = tk.Frame(panel, bg=theme.WARNING_BG, padx=theme.S12, pady=theme.S8)
        label(
            missing_key, "⚠  Bạn chưa có khóa cá nhân", theme.BODY, AMBER, True
        ).pack(anchor="w")
        paragraph(missing_key, "Tạo một cặp khóa để ký trước khi gửi.", AMBER)
        if "keys" in w.menu:
            SecondaryButton(
                missing_key, "Tạo khóa cá nhân", lambda: w.show("keys")
            ).pack(anchor="w")
        address = surface(panel, title="Thiết lập gửi")
        label(address, "Người nhận", theme.SMALL, INK, True).pack(anchor="w")
        recipient = combobox(address, width=20)
        recipient.pack(fill="x", pady=(theme.S4, theme.S8))
        recipients = w.exchange.accounts.recipient_ids(w.token)
        recipient.configure(values=recipients)
        if w.sample:
            recipient.set("bob" if w.account.id == "alice" else "alice")
        options = line(address)
        label(options, "Hàm băm khi ký", theme.SMALL, INK, True).pack(side="left")
        hashes = combobox(options, width=11, state="readonly", values=("SHA-256",))
        hashes.set("SHA-256")
        hashes.pack(side="left", padx=theme.S8)
        route = paragraph(address, "", GREEN, theme.SMALL, True, pady=(theme.S4, 0))

        sender_ready = False

        def show_summary(*_):
            summary.set("Người nhận", recipient.get().strip() or "Chưa chọn")
            summary.set("Hàm băm khi ký", hashes.get() if sender_ready and hashes.get() else "—")

        def preview(*_):
            nonlocal sender_ready
            missing_key.pack_forget()
            try:
                signer = w.exchange.keys.lookup_public(w.token, w.account.id)
            except CryptoException:
                try:
                    has_versions = bool(w.exchange.keys.list_own(w.token))
                except (CryptoException, PermissionError):
                    has_versions = True  # Do not infer a missing key from a permission error.
                sender_ready = has_versions
                if not has_versions:
                    send_button.state(("disabled",))
                    hashes.configure(state="disabled", values=())
                    hashes.set("")
                    missing_key.pack(before=address, fill="x", pady=(0, theme.S8))
                    route.configure(text="", fg=AMBER)
                else:
                    # Preserve the service's failure/audit path for an existing invalid key.
                    send_button.state(("!disabled",))
                    hashes.configure(state="disabled")
                    if not hashes.get():
                        hashes.set("SHA-256")
                    route.configure(
                        text="Không có khóa cá nhân đang hiệu lực. Hãy kiểm tra ở Khóa cá nhân.",
                        fg=AMBER,
                    )
                summary.set("Khóa cá nhân", "Không hiệu lực" if has_versions else "Chưa tạo")
                show_summary()
                return

            sender_ready = True
            send_button.state(("!disabled",))
            allowed = ("SHA-256", "SHA-384", "SHA-512") if signer.algorithm == "RSA" else ("SHA-256",)
            hashes.configure(state="readonly", values=allowed)
            if hashes.get() not in allowed:
                hashes.set(allowed[0])
            summary.set("Khóa cá nhân", f"Sẵn sàng · {signer.algorithm}")
            show_summary()
            alg = "RSA-PSS" if signer.algorithm == "RSA" else "ECDSA"
            if not recipient.get().strip():
                route.configure(text=f"Ký {alg} · Chọn người nhận để xem cách mã hóa.", fg=GREEN)
                return
            try:
                receiver = w.exchange.keys.lookup_public(w.token, recipient.get())
            except CryptoException:
                route.configure(
                    text="Không tìm thấy khóa công khai đang hiệu lực của người nhận.", fg=AMBER
                )
                return
            mode_name = "RSA hybrid" if receiver.algorithm == "RSA" else "ECC · ECIES"
            route.configure(text=f"Ký {alg}    →    Mã hóa {mode_name}", fg=GREEN)

        recipient.bind("<<ComboboxSelected>>", preview)
        recipient.bind("<FocusOut>", preview)
        def entered(_):
            route.configure(text="")
            show_summary()

        recipient.bind("<KeyRelease>", entered)
        hashes.bind("<<ComboboxSelected>>", show_summary, add="+")
        w.refresh = preview
        compose = surface(panel, title="Nội dung tài liệu", expand=True)
        modes = line(compose, (0, theme.S4))
        content = tk.Frame(compose, bg=theme.CARD)
        content.pack(fill="both", expand=True)
        text_panel = tk.Frame(content, bg=theme.CARD)
        file_panel = tk.Frame(content, bg=theme.CARD)
        box = editor(text_panel, 4)
        path = tk.StringVar(panel)

        def choose():
            selected = filedialog.askopenfilename(parent=w.top, title="Chọn tài liệu để gửi")
            if selected:
                path.set(selected)
                filename.configure(text=Path(selected).name, fg=INK)

        w.action(file_panel, "Chọn tệp…", choose).pack(anchor="w", pady=theme.S8)
        filename = paragraph(file_panel, "Mỗi lần gửi một tệp, tối đa 8 MiB.", MUTED)

        def switch(value):
            text_panel.pack_forget()
            file_panel.pack_forget()
            active = text_panel if value == "text" else file_panel
            active.pack(fill="both", expand=True)

        mode = SegmentedControl(
            modes, (("text", "Văn bản"), ("file", "Tệp đính kèm")), switch, initial="text"
        )
        mode.pack(anchor="w")
        switch(mode.value.get())

        def submit():
            if not sender_ready:
                return
            target = recipient.get().strip()
            if not target:
                w.notice("Hãy chọn hoặc nhập mã người nhận.", AMBER)
                return
            is_file = mode.value.get() == "file"
            if is_file and not path.get():
                w.notice("Hãy chọn tệp cần gửi.", AMBER)
                return
            source = Path(path.get()) if is_file else None
            text = "" if is_file else box.get("1.0", "end-1c")
            if not is_file and not text.strip():
                w.notice("Hãy nhập nội dung cần gửi.", AMBER)
                return
            password = self._secret("Mật khẩu khóa riêng của bạn để ký tài liệu")
            if password is None:
                return

            digest = hashes.get().replace("-", "")

            def deliver():
                name, data = (
                    (source.name, read_file(source))
                    if source
                    else ("van-ban.txt", text.encode("utf-8"))
                )
                return w.exchange.documents.send(
                    w.token, target, name, data, password, hash_algorithm=digest
                )

            def result(tx):
                if tx.status == "SENT":
                    w.notice(
                        f"Đã gửi cho {tx.recipient} · {tx.signing_algorithm} · "
                        f"{tx.encryption_algorithm}"
                    )
                    if source and source == Path(path.get()):
                        path.set("")
                        filename.configure(text="Chọn tệp tiếp theo.", fg=MUTED)
                    elif not source and box.get("1.0", "end-1c") == text:
                        box.delete("1.0", "end")
                else:
                    w.notice("Gửi lỗi. " + _REASONS.get(tx.reason, "Hãy kiểm tra lại."), RED)

            w.job(deliver, result, "Đang ký và mã hóa…")

        send_button = w.action(panel, "Gửi tài liệu", submit, primary=True)
        send_button.pack(fill="x", pady=(theme.S4, 0))
        preview()

    def sent(self):
        w = self.window
        paragraph(w.body, "Chọn giao dịch để xem kết quả và nguyên nhân nếu gửi lỗi.")
        history = surface(w.body, title="Danh sách giao dịch", expand=True)
        table = Table(
            history,
            [("Người nhận", 100), ("Trạng thái", 90), ("Thời gian", 154), ("Mã giao dịch", 254)],
            "Chưa có tài liệu đã gửi.",
        )
        detail = paragraph(history, "")

        def select(_=None):
            tx = table.selected()
            if tx:
                detail.configure(
                    text=_REASONS.get(tx.reason, tx.reason)
                    if tx.reason
                    else f"{tx.signing_algorithm}  ·  {tx.encryption_algorithm}",
                    fg=RED if tx.reason else GREEN,
                )

        def refresh():
            rows = w.exchange.documents.list_sent(w.token)
            table.fill(
                [
                    (
                        tx.id,
                        tx,
                        (tx.recipient or "?", _STATUS[tx.status], local_time(tx.sent_at), tx.id),
                        "error" if tx.reason else "success",
                    )
                    for tx in rows
                ]
            )
            select()

        table.view.bind("<<TreeviewSelect>>", select)
        w.refresh = refresh
        refresh()

    def inbox(self):
        w = self.window
        summary = SummaryCard(
            w.body, "inbox", "Tóm tắt hộp thư",
            "Chọn giao dịch để giải mã và kiểm tra chữ ký của người gửi.",
            (("Số tài liệu", "0"), ("Tài liệu đang chọn", "Chưa chọn")),
        )
        messages = surface(w.body, title="Danh sách tài liệu", expand=True)
        table = Table(
            messages,
            [("Người gửi", 90), ("Thời gian", 154), ("Mã giao dịch", 255)],
            "Chưa có tài liệu trong hộp thư.",
            3,
        )
        controls = line(messages, theme.S4)
        document = surface(w.body, title="Xem trước tài liệu", expand=True)
        heading = paragraph(document, "Nội dung sẽ hiện sau khi xác minh.", MUTED, pady=0)
        box = editor(document, 3)
        box.configure(state="disabled")
        verified = None
        chosen = None

        def preview(text):
            box.configure(state="normal")
            box.delete("1.0", "end")
            box.insert("1.0", text)
            box.configure(state="disabled")

        def clear():
            nonlocal verified
            verified = None
            preview("")
            save.configure(state="disabled")
            heading.configure(text="Nội dung sẽ hiện sau khi xác minh.", fg=MUTED)

        def selected(_=None):
            nonlocal chosen
            tx = table.selected()
            current = tx.id if tx else None
            summary.set("Tài liệu đang chọn", (
                verified.name if tx and chosen == tx.id and verified is not None
                else f"{tx.sender} · {tx.id[:12]}…" if tx else "Chưa chọn"
            ))
            if current != chosen:
                chosen = current
                clear()
                w.notice("")

        def open_document():
            nonlocal verified
            tx = table.selected()
            clear()
            if not tx:
                w.notice("Hãy chọn một tài liệu trong hộp thư.", AMBER)
                return
            password = self._secret("Mật khẩu bảo vệ khóa nhận tại thời điểm gửi")
            if password is None:
                return

            def opened(doc):
                nonlocal verified
                if table.selected() != tx:
                    w.notice("Bạn đã chuyển sang tài liệu khác.", AMBER)
                    return
                verified = doc
                summary.set("Tài liệu đang chọn", doc.name)
                heading.configure(
                    text=f"Chữ ký hợp lệ · {doc.name} ({len(doc.content):,} byte)", fg=GREEN
                )
                if doc.name.lower().endswith(".txt"):
                    limit = 65536
                    value = (
                        doc.content[:limit].decode("utf-8", errors="replace").replace("\x00", "�")
                    )
                    if len(doc.content) > limit:
                        value += "\n… Lưu tệp để đọc toàn bộ nội dung."
                    preview(value)
                else:
                    preview("Đã xác minh tệp. Chọn Lưu tệp để xem bằng ứng dụng phù hợp.")
                save.configure(state="normal")
                w.notice(f"Đã giải mã và xác minh chữ ký của {tx.sender}.")

            w.job(
                lambda: w.exchange.documents.receive(w.token, tx.id, password),
                opened,
                "Đang giải mã và xác minh…",
            )

        def download():
            if verified is None:
                return
            document = verified
            target = filedialog.asksaveasfilename(
                parent=w.top, initialfile=document.name, title="Lưu vào tệp mới"
            )
            if target:
                w.exchange.accounts.validate_session(w.token)
                w.job(
                    lambda: save_new(Path(target), document.content),
                    lambda _: w.notice("Đã lưu tệp đã xác minh."),
                    "Đang lưu…",
                    notify=False,
                )

        w.action(controls, "Mở tài liệu", open_document, primary=True).pack(side="left")
        save = w.action(controls, "Lưu tệp", download)
        save.pack(side="left", padx=theme.S8)
        save.configure(state="disabled")

        def refresh():
            rows = w.exchange.documents.list_inbox(w.token)
            summary.set("Số tài liệu", str(len(rows)))
            table.fill(
                [
                    (
                        tx.id,
                        tx,
                        (tx.sender, local_time(tx.sent_at), tx.id),
                        "",
                    )
                    for tx in rows
                ]
            )
            selected()

        table.view.bind("<<TreeviewSelect>>", selected)
        table.view.bind("<Double-1>", lambda _: w.call(open_document))
        w.refresh = refresh
        refresh()
