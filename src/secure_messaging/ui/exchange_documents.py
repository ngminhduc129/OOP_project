"""Send, history and verify-before-preview screens."""

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, simpledialog

from secure_messaging.business.signing.document_payload import MAX_DOCUMENT_BYTES
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.services.cipher_factory import CipherFactory
from secure_messaging.services.crypto_context_factory import CryptoContextFactory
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

        def read_preview(token, owner, target):
            keys = w.key_service
            try:
                signer = keys.lookup_public(token, owner)
            except CryptoException:
                try:
                    has_versions = bool(keys.list_own(token))
                except (CryptoException, PermissionError):
                    has_versions = True  # Permission errors do not mean the key was never created.
                return None, has_versions, None
            receiver = None
            if target.strip():
                try:
                    receiver = keys.lookup_public(token, target)
                except CryptoException:
                    pass
            return signer, True, receiver

        def render_preview(state):
            nonlocal sender_ready
            signer, has_versions, receiver = state
            missing_key.pack_forget()
            if signer is None:
                sender_ready = has_versions
                if not has_versions:
                    send_button.state(("disabled",))
                    hashes.configure(state="disabled", values=())
                    hashes.set("")
                    missing_key.pack(before=address, fill="x", pady=(0, theme.S8))
                    route.configure(text="", fg=AMBER)
                else:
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
            alg, allowed = CryptoContextFactory.signing_options(signer.algorithm)
            hashes.configure(state="readonly", values=allowed)
            if hashes.get() not in allowed:
                hashes.set(allowed[0])
            summary.set("Khóa cá nhân", f"Sẵn sàng · {signer.algorithm}")
            show_summary()
            if not recipient.get().strip():
                route.configure(text=f"Ký {alg} · Chọn người nhận để xem cách mã hóa.", fg=GREEN)
            elif receiver is None:
                route.configure(
                    text="Không tìm thấy khóa công khai đang hiệu lực của người nhận.", fg=AMBER
                )
            else:
                mode_name = CipherFactory.encryption_label(receiver.algorithm)
                route.configure(text=f"Ký {alg}    →    Mã hóa {mode_name}", fg=GREEN)

        def preview(*_):
            if w.closed or w.page != "send" or recipient.instate(("disabled",)):
                return
            render_preview(read_preview(w.token, w.account.id, recipient.get()))

        recipient.bind("<<ComboboxSelected>>", preview)
        recipient.bind("<FocusOut>", preview)
        def entered(_):
            route.configure(text="")
            show_summary()

        recipient.bind("<KeyRelease>", entered)
        hashes.bind("<<ComboboxSelected>>", show_summary, add="+")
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
                return w.documents.send(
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

        def hide():
            nonlocal sender_ready
            sender_ready = False
            box.delete("1.0", "end")
            path.set("")
            filename.configure(text="Mỗi lần gửi một tệp, tối đa 8 MiB.", fg=MUTED)
            mode.select("text")
            switch("text")
            recipient.set("")
            recipient.configure(values=())
            hashes.set("SHA-256")
            route.configure(text="")
            missing_key.pack_forget()
            summary.set("Khóa cá nhân", "Đang kiểm tra")
            show_summary()
            send_button.state(("disabled",))

        def enter():
            owner = w.account.id
            target = ("bob" if owner == "alice" else "alice") if w.sample else recipient.get()
            recipient.configure(state="disabled")
            hashes.configure(state="disabled")
            send_button.state(("disabled",))

            def read(token):
                people = w.accounts.recipient_ids(token)
                return people, read_preview(token, owner, target)

            def render(data):
                people, state = data
                recipient.configure(state="normal", values=people)
                if w.sample:
                    recipient.set(target)
                render_preview(state)

            def clear():
                recipient.configure(state="normal", values=())
                summary.set("Khóa cá nhân", "Không tải được")
                send_button.state(("disabled",))

            w.load_page_data(read, render, clear)

        w.on_hide, w.on_show, w.refresh = hide, enter, enter
        enter()

    def sent(self):
        w = self.window
        paragraph(w.body, "Chọn giao dịch để xem kết quả và nguyên nhân nếu gửi lỗi.")
        history = surface(w.body, title="Danh sách giao dịch", expand=True)
        table = Table(
            history,
            [("Người nhận", 100), ("Trạng thái", 90), ("Thời gian", 154), ("Mã giao dịch", 254)],
            "Chưa có tài liệu đã gửi.",
        )
        pager = line(history, theme.S4)
        previous = w.action(pager, "Trang trước", lambda: turn(-1))
        previous.pack(side="left")
        page_label = label(pager, "", theme.SMALL, MUTED)
        page_label.pack(side="left", padx=theme.S8)
        following = w.action(pager, "Trang sau", lambda: turn(1))
        following.pack(side="left")
        detail = paragraph(history, "")
        transactions = []
        offset = 0
        page_size = 50

        def select(_=None):
            tx = table.selected()
            if not tx:
                detail.configure(text="")
                return
            detail.configure(
                text=_REASONS.get(tx.reason, tx.reason)
                if tx.reason
                else f"{tx.signing_algorithm}  ·  {tx.encryption_algorithm}",
                fg=RED if tx.reason else GREEN,
            )

        def render():
            count = len(transactions)
            table.fill(
                (
                    tx.id,
                    tx,
                    (tx.recipient or "?", _STATUS[tx.status], local_time(tx.sent_at), tx.id),
                    "error" if tx.reason else "success",
                )
                for tx in transactions[offset:offset + page_size]
            )
            start = offset + 1 if count else 0
            page_label.configure(text=f"{start}–{min(offset + page_size, count)} / {count}")
            previous.configure(state="normal" if offset else "disabled")
            following.configure(state="normal" if offset + page_size < count else "disabled")
            select()

        def turn(delta):
            nonlocal offset
            # Paging is a view of the authorized list already read, not a second list request.
            if w.page != "sent":
                return
            target = offset + delta * page_size
            if 0 <= target < len(transactions):
                offset = target
                render()

        def render_sent(fresh):
            nonlocal offset
            selected = table.selected()
            transactions[:] = fresh
            last = max(0, (len(transactions) - 1) // page_size * page_size)
            offset = min(offset, last)
            if selected:
                position = next(
                    (i for i, tx in enumerate(transactions) if tx.id == selected.id), None
                )
                if position is not None:
                    offset = position // page_size * page_size
            render()

        def refresh():
            w.load_page_data(w.documents.list_sent, render_sent, hide)

        table.view.bind("<<TreeviewSelect>>", select)
        w.refresh = refresh

        def hide():
            nonlocal offset
            transactions.clear()
            offset = 0
            render()

        w.on_hide = hide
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
        loading = True
        entries = []
        offset = 0
        page_size = 50

        def preview(text):
            box.configure(state="normal")
            box.delete("1.0", "end")
            box.insert("1.0", text)
            box.configure(state="disabled")

        def can_open():
            return (
                not w.closed and w.page == "inbox" and not loading and not w.busy
                and chosen is not None and table.selected() == chosen
            )

        def update_actions():
            ready = can_open()
            open_button.configure(state="normal" if ready else "disabled")
            save.configure(state="normal" if ready and verified is not None else "disabled")

        def clear():
            nonlocal verified
            verified = None
            preview("")
            save.configure(state="disabled")
            heading.configure(text="Nội dung sẽ hiện sau khi xác minh.", fg=MUTED)
            summary.set(
                "Tài liệu đang chọn",
                f"{chosen.sender} · {chosen.id[:12]}…" if chosen else "Chưa chọn",
            )

        def selected(_=None):
            nonlocal chosen
            if w.closed or w.page != "inbox":
                return
            tx = table.selected()
            if tx != chosen:
                chosen = tx
                clear()
                w.notice("")
            update_actions()

        def open_document():
            if not can_open():
                return
            tx = chosen
            clear()
            w.notice("")
            open_button.configure(state="disabled")
            try:
                password = self._secret("Mật khẩu bảo vệ khóa nhận tại thời điểm gửi")
            finally:
                if not w.closed:
                    update_actions()
            if password is None or not can_open() or chosen != tx:
                return

            def opened(doc):
                nonlocal verified
                if not can_open() or chosen != tx:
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
                update_actions()
                w.notice(f"Đã giải mã và xác minh chữ ký của {tx.sender}.")

            w.job(
                lambda: w.documents.receive(w.token, tx.id, password),
                opened,
                "Đang giải mã và xác minh…",
                on_finish=update_actions,
            )
            update_actions()

        def download():
            if not can_open() or verified is None:
                return
            document = verified
            target = filedialog.asksaveasfilename(
                parent=w.top, initialfile=document.name, title="Lưu vào tệp mới"
            )
            if target and can_open() and document is verified:
                w.accounts.validate_session(w.token)
                w.job(
                    lambda: save_new(Path(target), document.content),
                    lambda _: w.notice("Đã lưu tệp đã xác minh."),
                    "Đang lưu…",
                    notify=False,
                    on_finish=update_actions,
                )
                update_actions()

        open_button = w.action(controls, "Mở tài liệu", open_document, primary=True)
        open_button.pack(side="left")
        save = w.action(controls, "Lưu tệp", download)
        save.pack(side="left", padx=theme.S8)
        update_actions()

        def render_page():
            total = len(entries)
            summary.set("Số tài liệu", str(total))
            table.fill(
                [
                    (
                        tx.id,
                        tx,
                        (tx.sender, local_time(tx.sent_at), tx.id),
                        "",
                    )
                    for tx in entries[offset:offset + page_size]
                ]
            )
            first = offset + 1 if total else 0
            page_label.configure(text=f"{first}–{min(offset + page_size, total)} / {total}")
            previous.configure(state="normal" if offset else "disabled")
            following.configure(state="normal" if offset + page_size < total else "disabled")
            selected()

        def move_page(delta):
            nonlocal offset
            target = offset + delta * page_size
            if w.page == "inbox" and 0 <= target < len(entries):
                offset = target
                render_page()

        paging = line(messages, theme.S4)
        previous = w.action(paging, "Trang trước", lambda: move_page(-1))
        previous.pack(side="left")
        following = w.action(paging, "Trang sau", lambda: move_page(1))
        following.pack(side="left", padx=theme.S8)
        page_label = paragraph(paging, "", size=theme.SMALL, pady=0)
        page_label.pack_configure(side="left")

        def render_inbox(rows):
            nonlocal offset, loading
            active = table.selected()
            entries[:] = rows
            offset = min(offset, max(0, (len(entries) - 1) // page_size * page_size))
            if active:
                row = next((i for i, tx in enumerate(entries) if tx.id == active.id), None)
                if row is not None:
                    offset = row // page_size * page_size
            loading = False
            render_page()

        def refresh():
            nonlocal loading
            loading = True
            update_actions()
            w.load_page_data(w.documents.list_inbox, render_inbox, hide)

        def hide():
            nonlocal chosen, offset, loading
            entries.clear()
            offset = 0
            chosen = None
            loading = True
            clear()
            update_actions()
            render_page()

        def double_click(event):
            if (
                can_open()
                and table.view.identify_region(event.x, event.y) in {"tree", "cell"}
                and table.view.identify_row(event.y) == chosen.id
            ):
                open_button.invoke()
            return "break"

        def enter(_):
            if table.view.focus_get() is table.view:
                open_button.invoke()
            return "break"

        table.view.bind("<<TreeviewSelect>>", selected)
        table.view.bind("<Double-1>", double_click)
        table.view.bind("<Return>", enter)
        w.refresh = refresh
        w.on_hide = hide
        render_page()
        refresh()
