"""Session-scoped workspace for the multi-user exchange."""

import tkinter as tk
from datetime import datetime
from tkinter import messagebox, simpledialog, ttk

from secure_messaging.entities.multiuser import Transfer
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.ui.exchange_admin import ROLE_NAMES, AdminPages
from secure_messaging.ui.exchange_documents import DocumentPages
from secure_messaging.ui.exchange_navigation import Navigation, ScrollArea
from secure_messaging.ui.exchange_tools import ToolPages
from secure_messaging.ui.exchange_widgets import (
    AMBER,
    GREEN,
    INK,
    MINT,
    PAPER,
    RED,
    Table,
    button,
    field,
    label,
    line,
    local_time,
    paragraph,
)

PAGES = {
    "home": ("Tổng quan", None),
    "send": ("Gửi tài liệu", "document_send"),
    "inbox": ("Hộp thư đến", "document_receive"),
    "sent": ("Đã gửi", "document_send"),
    "encrypt": ("Mã hóa", "document_send"),
    "decrypt": ("Giải mã", "document_receive"),
    "sign": ("Ký số", "document_send"),
    "verify": ("Xác minh chữ ký", "document_receive"),
    "public": ("Khóa công khai", "document_send"),
    "password": ("Đổi mật khẩu", None),
    "keys": ("Khóa cá nhân", "own_keys"),
    "account": ("Tài khoản", None),
    "users": ("Quản lý tài khoản", "account_manage"),
    "roles": ("Phân quyền", "assign_roles"),
    "revoke": ("Khóa hệ thống", "revoke_key"),
    "audit": ("Nhật ký hoạt động", "view_audit"),
}


def key_state(key):
    if key.revoked:
        return "Đã thu hồi"
    if key.retired_at:
        return "Đã thay"
    if datetime.fromisoformat(key.expires).astimezone() <= datetime.now().astimezone():
        return "Hết hạn"
    return "Hiện hành"


class ExchangeDesktop:
    def __init__(self, app, top, exchange, session):
        self.app, self.top, self.exchange = app, top, exchange
        self.token = session.token
        self.account = session.account
        self.sample = app.demo is not None
        self.secret = app.demo.passwords[self.account.id] if self.sample else None
        self.page = None
        self.busy = False
        self.pending_sync = False
        self.refresh = None
        self.compact = None
        docs, admin = DocumentPages(self), AdminPages(self)
        self.tools = ToolPages(self)
        self.builders = {
            "encrypt": self.tools.encrypt,
            "decrypt": self.tools.decrypt,
            "sign": self.tools.sign,
            "verify": self.tools.verify,
            "public": self.tools.public,
            "password": self.password,
            "home": self.home,
            "keys": self.keys,
            "account": self.profile,
            "send": docs.send,
            "inbox": docs.inbox,
            "sent": docs.sent,
            "users": admin.users,
            "roles": admin.roles,
            "revoke": admin.revoke,
            "audit": admin.audit,
        }
        grants = exchange.accounts.effective_permissions(self.token)
        self.menu = {
            key: title
            for key, (title, permission) in PAGES.items()
            if (not permission or permission in grants) and not (key == "password" and self.sample)
        }
        top.title(f"CryptoLab · {self.account.name}" + (" · Demo" if self.sample else ""))
        top.minsize(390, 565)
        top.configure(bg=PAPER)
        top.protocol("WM_DELETE_WINDOW", self.logout)
        top.columnconfigure(1, weight=1)
        top.rowconfigure(1, weight=1)
        self.navigation = Navigation(self)
        self.main = tk.Frame(top, bg=PAPER, padx=16, pady=12)
        self.main.grid(row=1, column=1, sticky="nsew")
        toolbar = line(self.main, (0, 10))
        self.title = label(toolbar, "", 19, INK, True)
        self.title.pack(side="left")
        self.reload = button(toolbar, "Làm mới", self.reload_page)
        self.status = label(self.main, "", 10, GREEN, True, wraplength=335)
        self.status.pack(side="bottom", fill="x", pady=(7, 0))
        self.status.bind(
            "<Configure>", lambda e: self.status.configure(wraplength=max(250, e.width - 5))
        )
        self.area = ScrollArea(self.main, padx=14, pady=12)
        self.body = self.area.panel
        top.bind("<MouseWheel>", self.area.wheel, add="+")
        top.bind("<Configure>", self.resize)
        self.layout(self.sample)
        top.after(5000, self.check_session)

    def resize(self, event):
        if event.widget is self.top:
            self.layout(event.width < 800)

    def layout(self, compact):
        if compact == self.compact:
            return
        self.compact = compact
        self.navigation.layout(compact)
        self.title.configure(font=("Segoe UI", 16 if compact else 19, "bold"))

    def notice(self, message, color=GREEN):
        self.status.configure(text=message, fg=color)
        self.top.after_idle(self.area.fit)

    def check_session(self):
        if not self.busy:
            try:
                self.account = self.exchange.accounts.validate_session(self.token)
            except PermissionError:
                self.expired()
                return
            except CryptoException as exc:
                self.notice(str(exc), RED)
        self.top.after(5000, self.check_session)

    def expired(self):
        self.secret = None
        self.app.remove(self)
        messagebox.showwarning(
            "CryptoLab",
            "Phiên đã hết hiệu lực. Vui lòng đăng nhập lại.",
            parent=self.app.root if not self.app.windows else self.app.windows[0].top,
        )

    def error(self, exc):
        if isinstance(exc, PermissionError):
            try:
                self.exchange.accounts.validate_session(self.token)
            except PermissionError:
                self.expired()
                return
        self.notice(str(exc), RED)

    def call(self, action):
        if self.busy:
            return
        try:
            action()
        except (CryptoException, OSError, ValueError) as exc:
            self.error(exc)

    def action(self, parent, title, callback, **style):
        return button(parent, title, lambda: self.call(callback), **style)

    def job(self, task, done, message, *, notify=True):
        if self.busy:
            return
        self.busy = True
        self.notice(message, AMBER)
        self.navigation.trigger.configure(state="disabled")

        def finish():
            self.busy = False
            self.navigation.trigger.configure(state="normal")
            if notify:
                self.app.changed(self)
            if self.pending_sync:
                self.pending_sync = False
                self.top.after_idle(self.sync)

        def success(result):
            finish()
            self.call(lambda: done(result))

        def failure(exc):
            finish()
            self.error(exc)

        self.app.run_job(task, success, failure)

    def show(self, page):
        if self.busy:
            return
        if page not in self.menu:
            self.notice("Bạn không có quyền mở mục này.", RED)
            return
        self.page = page
        self.refresh = None
        self.reload.pack_forget()
        self.navigation.select(page)
        self.title.configure(text=self.menu[page])
        self.area.canvas.yview_moveto(0)
        self.notice("")
        for child in self.body.winfo_children():
            child.destroy()
        self.call(self.builders[page])
        self.top.after_idle(self.area.fit)
        if self.refresh:
            self.reload.pack(side="right")

    def reload_page(self):
        if self.refresh:
            self.call(self.refresh)

    def sync(self):
        if self.busy:
            self.pending_sync = True
            return
        try:
            self.account = self.exchange.accounts.validate_session(self.token)
        except (PermissionError, CryptoException) as exc:
            self.error(exc)
            return
        if self.page in {
            "audit",
            "inbox",
            "sent",
            "home",
            "keys",
            "revoke",
            "users",
            "public",
            "send",
        }:
            self.reload_page()

    def logout(self):
        if self.busy:
            self.top.bell()
            return
        try:
            self.exchange.accounts.logout(self.token)
        except PermissionError:
            # The session was already invalidated by a password or role change.
            self.token = None
        except CryptoException as exc:
            self.error(exc)
            return
        self.secret = None
        self.app.remove(self)

    def home(self):
        panel = self.body
        paragraph(panel, f"Xin chào, {self.account.name}", INK, 16, True)
        paragraph(
            panel,
            f"@{self.account.id}   ·   "
            + ", ".join(ROLE_NAMES[r] for r in sorted(self.account.roles)),
        )
        state = paragraph(panel, "", GREEN, 11, True)
        stats = line(panel, (4, 14))
        values = []
        for i, title in enumerate(("Đã nhận", "Đã gửi", "Gửi lỗi", "Bản khóa")):
            stats.columnconfigure(i, weight=1, uniform="count")
            tile = tk.Frame(stats, bg=MINT, pady=7)
            tile.grid(row=0, column=i, sticky="ew", padx=2)
            number = label(tile, "", 16, GREEN, True)
            number.pack()
            values.append(number)
            label(tile, title, 9, INK).pack()
        shortcuts = line(panel, (0, 12))
        for index, (key, title) in enumerate(
            (
                ("send", "Gửi tài liệu"),
                ("encrypt", "Mã hóa"),
                ("sign", "Ký số"),
                ("verify", "Xác minh"),
            )
        ):
            shortcuts.columnconfigure(index % 2, weight=1, uniform="quick")
            self.action(
                shortcuts, title, lambda name=key: self.show(name), primary=index == 0
            ).grid(row=index // 2, column=index % 2, padx=2, pady=2, sticky="ew")
        label(panel, "Giao dịch gần đây", 11, INK, True).pack(anchor="w")
        table = Table(
            panel,
            [("Thao tác", 95), ("Tài khoản", 112), ("Thời gian", 160)],
            "Chưa có tài liệu gửi hoặc nhận.",
            4,
        )

        def refresh():
            keys = self.exchange.keys.list_own(self.token)
            inbox = self.exchange.documents.list_inbox(self.token)
            sent = self.exchange.documents.list_sent(self.token)
            success = sum(tx.status == "SENT" for tx in sent)
            for widget, count in zip(values, (len(inbox), success, len(sent) - success, len(keys))):
                widget.configure(text=count)
            usable = bool(keys and key_state(keys[0]) == "Hiện hành")
            info = f"{keys[0].algorithm}  ·  {key_state(keys[0])}" if keys else "Chưa có khóa"
            state.configure(
                text=info
                + (
                    "  ·  Sẵn sàng ký và nhận"
                    if usable
                    else "  ·  Vào Khóa cá nhân để tạo khóa mới"
                ),
                fg=GREEN if usable else AMBER,
            )
            recent = sorted([*inbox, *sent], key=lambda tx: tx.sent_at, reverse=True)[:5]
            rows = []
            for tx in recent:
                outbound = isinstance(tx, Transfer)
                action = ("Đã gửi" if tx.status == "SENT" else "Gửi lỗi") if outbound else "Đã nhận"
                rows.append(
                    (
                        f"{action}:{tx.id}",
                        tx,
                        (action, tx.recipient if outbound else tx.sender, local_time(tx.sent_at)),
                        "error" if outbound and tx.status != "SENT" else "",
                    )
                )
            table.fill(rows, select_first=False)

        self.refresh = refresh
        refresh()

    def profile(self):
        panel = self.body
        paragraph(panel, f"{self.account.name}  ·  {self.account.id}", INK, 13, True)
        paragraph(
            panel, "Vai trò  ·  " + ", ".join(ROLE_NAMES[r] for r in sorted(self.account.roles))
        )
        if self.sample:
            paragraph(
                panel,
                "Phiên mẫu dùng mật khẩu ngẫu nhiên. Để đổi mật khẩu cá nhân, "
                "hãy đăng nhập bằng tài khoản thật.",
                AMBER,
            )
            return
        self.action(panel, "Đổi mật khẩu", lambda: self.show("password"), primary=True).pack(
            anchor="w"
        )

    def password(self):
        panel = self.body
        paragraph(
            panel,
            "Đổi mật khẩu đăng nhập sẽ kết thúc các phiên của bạn. Mật khẩu bảo vệ khóa riêng vẫn được giữ nguyên.",
        )
        old = field(panel, "Mật khẩu hiện tại", secret=True)
        new = field(panel, "Mật khẩu mới (8–128 ký tự)", secret=True)
        confirm = field(panel, "Nhập lại mật khẩu mới", secret=True)

        def change():
            inputs = old.get(), new.get(), confirm.get()
            for value in (old, new, confirm):
                value.set("")
            self.job(
                lambda: self.exchange.accounts.change_password(self.token, *inputs),
                changed,
                "Đang đổi mật khẩu…",
            )

        def changed(_):
            self.app.remove(self)
            self.app.note.configure(text="Đã đổi mật khẩu. Hãy đăng nhập lại.", fg=GREEN)

        self.action(panel, "Đổi mật khẩu", change, primary=True).pack(fill="x", pady=10)

    def keys(self):

        panel = self.body
        paragraph(panel, "Chọn thuật toán để tạo hoặc thay khóa. Khóa cũ dùng để mở tài liệu cũ.")
        row = line(panel)
        algo = ttk.Combobox(row, values=("RSA", "ECC"), state="readonly", width=8)
        algo.set("RSA")
        algo.pack(side="left")
        table = Table(
            panel,
            [("Loại", 65), ("Trạng thái", 105), ("Hết hạn", 105), ("Mã phiên bản", 255)],
            "Bạn chưa tạo khóa.",
            3,
        )
        self.action(panel, "Tra cứu khóa công khai", lambda: self.show("public")).pack(
            fill="x", pady=(6, 0)
        )

        def create():
            replace = bool(table.items)
            if replace and not messagebox.askyesno(
                "Thay khóa", "Dùng khóa mới cho các lần gửi và nhận tiếp theo?", parent=self.top
            ):
                return
            op = self.exchange.keys.replace if replace else self.exchange.keys.generate
            password = confirmation = self.secret
            if not self.sample:
                first = simpledialog.askstring(
                    "Khóa riêng", "Đặt mật khẩu bảo vệ khóa riêng", show="•", parent=self.top
                )
                if first is None:
                    return
                again = simpledialog.askstring(
                    "Khóa riêng", "Nhập lại mật khẩu bảo vệ", show="•", parent=self.top
                )
                if again is None:
                    return
                password, confirmation = first.encode(), again.encode()
            algorithm = algo.get()
            self.job(
                lambda: op(self.token, algorithm, password, confirmation),
                created,
                "Đang tạo cặp khóa…",
            )

        def created(key):
            refresh()
            self.notice(f"Đã lưu khóa {key.algorithm}.")

        generate = self.action(row, "Tạo cặp khóa", create, primary=True)
        generate.pack(side="left", padx=8)

        def refresh():
            versions = self.exchange.keys.list_own(self.token)
            generate.configure(text="Thay cặp khóa" if versions else "Tạo cặp khóa")
            table.fill(
                [
                    (
                        k.id,
                        k,
                        (k.algorithm, key_state(k), local_time(k.expires)[:10], k.id),
                        "error"
                        if k.revoked
                        else "success"
                        if key_state(k) == "Hiện hành"
                        else "warning",
                    )
                    for k in versions
                ]
            )

        self.refresh = refresh
        refresh()
