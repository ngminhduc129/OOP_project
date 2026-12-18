"""Send, history and verify-before-preview screens."""

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, simpledialog, ttk

from secure_messaging.business.signing.document_payload import MAX_DOCUMENT_BYTES
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.ui.exchange_console import _REASONS, _STATUS
from secure_messaging.ui.exchange_widgets import (
    AMBER,
    GREEN,
    INK,
    MUTED,
    RED,
    Table,
    editor,
    label,
    line,
    local_time,
    paragraph,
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
        paragraph(
            panel,
            "Chọn người nhận rồi nhập văn bản hoặc chọn một tệp. "
            "CryptoLab sẽ ký và mã hóa trước khi gửi.",
        )
        label(panel, "Người nhận", 10, INK, True).pack(anchor="w")
        recipient = ttk.Combobox(panel, width=20)
        recipient.pack(fill="x", pady=(4, 9))
        recipients = w.exchange.accounts.recipient_ids(w.token)
        recipient.configure(values=recipients)
        if w.sample:
            recipient.set("bob" if w.account.id == "alice" else "alice")
        options = line(panel, 0)
        label(options, "Hàm băm khi ký", 10, INK, True).pack(side="left")
        hashes = ttk.Combobox(options, width=11, state="readonly", values=("SHA-256",))
        hashes.set("SHA-256")
        hashes.pack(side="left", padx=10)
        route = paragraph(panel, "", GREEN, 10, True)

        def preview(*_):
            try:
                signer = w.exchange.keys.lookup_public(w.token, w.account.id)
                hashes.configure(
                    values=("SHA-256", "SHA-384", "SHA-512")
                    if signer.algorithm == "RSA"
                    else ("SHA-256",)
                )
                if signer.algorithm != "RSA":
                    hashes.set("SHA-256")
                receiver = w.exchange.keys.lookup_public(w.token, recipient.get())
            except CryptoException:
                route.configure(text="Kiểm tra khóa của bạn và người nhận trước khi gửi.", fg=AMBER)
                return
            alg = "RSA-PSS" if signer.algorithm == "RSA" else "ECDSA"
            mode_name = "RSA hybrid" if receiver.algorithm == "RSA" else "ECC · ECIES"
            route.configure(text=f"Ký {alg}    →    Mã hóa {mode_name}", fg=GREEN)

        recipient.bind("<<ComboboxSelected>>", preview)
        recipient.bind("<FocusOut>", preview)
        recipient.bind("<KeyRelease>", lambda _: route.configure(text=""))
        w.refresh = preview
        preview()
        modes = line(panel, (0, 2))
        mode = tk.StringVar(panel, value="text")
        content = tk.Frame(panel, bg=panel["bg"])
        content.pack(fill="both", expand=True)
        text_panel = tk.Frame(content, bg=panel["bg"])
        file_panel = tk.Frame(content, bg=panel["bg"])
        box = editor(text_panel)
        path = tk.StringVar(panel)

        def choose():
            selected = filedialog.askopenfilename(parent=w.top, title="Chọn tài liệu để gửi")
            if selected:
                path.set(selected)
                filename.configure(text=Path(selected).name, fg=INK)

        w.action(file_panel, "Chọn tệp…", choose).pack(anchor="w", pady=10)
        filename = paragraph(file_panel, "Mỗi lần gửi một tệp, tối đa 8 MiB.", MUTED)

        def switch():
            text_panel.pack_forget()
            file_panel.pack_forget()
            active = text_panel if mode.get() == "text" else file_panel
            active.pack(fill="both", expand=True)

        for title, value in (("Văn bản", "text"), ("Tệp đính kèm", "file")):
            ttk.Radiobutton(modes, text=title, variable=mode, value=value, command=switch).pack(
                side="left", padx=(0, 15), pady=3
            )
        switch()

        def submit():
            target = recipient.get().strip()
            if not target:
                w.notice("Hãy chọn hoặc nhập mã người nhận.", AMBER)
                return
            is_file = mode.get() == "file"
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

        w.action(panel, "Gửi tài liệu", submit, primary=True).pack(fill="x", pady=(4, 0))

    def sent(self):
        w = self.window
        paragraph(w.body, "Chọn giao dịch để xem kết quả và nguyên nhân nếu gửi lỗi.")
        table = Table(
            w.body,
            [("Người nhận", 100), ("Trạng thái", 90), ("Thời gian", 154), ("Mã giao dịch", 254)],
            "Chưa có tài liệu đã gửi.",
        )
        detail = paragraph(w.body, "")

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
        paragraph(w.body, "Chọn tài liệu để giải mã và kiểm tra chữ ký của người gửi.")
        table = Table(
            w.body,
            [("Người gửi", 90), ("Thời gian", 154), ("Mã giao dịch", 255)],
            "Chưa có tài liệu trong hộp thư.",
            3,
        )
        controls = line(w.body, 4)
        heading = paragraph(w.body, "Nội dung sẽ hiện sau khi xác minh.", MUTED, pady=(5, 0))
        box = editor(w.body, 3)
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
        save.pack(side="left", padx=8)
        save.configure(state="disabled")

        def refresh():
            rows = w.exchange.documents.list_inbox(w.token)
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
