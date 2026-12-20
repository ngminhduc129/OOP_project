"""Session-scoped workspace for the multi-user exchange."""

import tkinter as tk
from datetime import datetime
from tkinter import messagebox, simpledialog

from secure_messaging.entities.multiuser import Transfer
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.services.account_service import AccountService
from secure_messaging.services.document_service import DocumentService
from secure_messaging.services.exchange_audit import AuditLogger
from secure_messaging.services.versioned_key_service import KeyService
from secure_messaging.ui import theme
from secure_messaging.ui.components import (
    DangerButton,
    OverviewShortcut,
    PrimaryButton,
    SecondaryButton,
    SubtleActionButton,
)
from secure_messaging.ui.exchange_admin import ROLE_NAMES, AdminPages
from secure_messaging.ui.exchange_documents import DocumentPages
from secure_messaging.ui.exchange_navigation import Navigation, ScrollArea
from secure_messaging.ui.exchange_tools import ToolPages
from secure_messaging.ui.exchange_widgets import (
    AMBER,
    GREEN,
    INK,
    PAPER,
    RED,
    SummaryCard,
    Table,
    combobox,
    label,
    line,
    local_time,
    paragraph,
    surface,
)
from secure_messaging.ui.password_page import build_password_page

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


DEMO_ONLY_PAGES = frozenset({"encrypt", "decrypt", "sign", "verify", "public"})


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
        self.accounts: AccountService = exchange.accounts
        self.documents: DocumentService = exchange.documents
        self.key_service: KeyService = exchange.keys
        self.audit: AuditLogger = exchange.audit
        self.token = session.token
        self.account = session.account
        self.sample = app.demo is not None
        self.secret = app.demo.passwords[self.account.id] if self.sample else None
        self.page = None
        self.busy = False
        self.pending_sync = False
        self.refresh = None
        self.compact = None
        self._layout_pending = False
        self.closed = False
        self._bindings = []
        self._scheduled = set()
        self._pages = {}
        self._navigating = False
        self._load_generation = 0
        self.on_show = self.on_hide = None
        self._workspace_roles = frozenset(self.account.roles)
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
        grants = self.accounts.effective_permissions(self.token)
        self.menu = {
            key: title
            for key, (title, permission) in PAGES.items()
            if (not permission or permission in grants)
            and not (key == "password" and self.sample)
            and (self.sample or key not in DEMO_ONLY_PAGES)
        }
        top.title(f"CryptoLab · {self.account.name}" + (" · Demo" if self.sample else ""))
        top.minsize(*(462, 475) if top is app.root else (390, 565))
        top.configure(bg=PAPER)
        top.protocol("WM_DELETE_WINDOW", lambda: self.logout(close_app=top is app.root))
        top.columnconfigure(1, weight=1)
        top.rowconfigure(1, weight=1)
        self.navigation = Navigation(self)
        self.main = tk.Frame(top, bg=PAPER, padx=theme.S16, pady=theme.S16)
        self.main.grid(row=1, column=1, sticky="nsew")
        toolbar = line(self.main, (0, theme.S12))
        self.title = label(toolbar, "", 20, INK, True)
        self.title.pack(side="left")
        self.reload = SecondaryButton(toolbar, "Làm mới", self.reload_page)
        tk.Frame(self.main, bg=theme.BORDER, height=1).pack(fill="x", pady=(0, theme.S8))
        self.status = label(self.main, "", 10, GREEN, True, wraplength=335)
        self.status.pack(side="bottom", fill="x", pady=(7, 0))
        self.status.bind(
            "<Configure>", lambda e: self.status.configure(wraplength=max(250, e.width - 5))
        )
        self.area = ScrollArea(self.main, padx=theme.S12, pady=theme.S12)
        self.body = self.area.panel
        self.bind_window("<MouseWheel>", self.area.wheel)
        self.bind_window("<Configure>", self.resize)
        self.layout(self.sample or (top.winfo_ismapped() and top.winfo_width() < 800))
        self.defer(self.check_session, delay=5000)

    def bind_window(self, sequence, callback):
        binding = self.top.bind(sequence, callback, add="+")
        self._bindings.append((sequence, binding))

    def defer(self, callback, *, delay=None):
        if self.closed:
            return

        def run():
            self._scheduled.discard(token)
            if not self.closed:
                callback()

        token = self.top.after_idle(run) if delay is None else self.top.after(delay, run)
        self._scheduled.add(token)

    def dispose(self):
        self.closed = True
        for token in self._scheduled:
            self.top.after_cancel(token)
        self._scheduled.clear()
        for sequence, binding in self._bindings:
            self.top.unbind(sequence, binding)
        self._bindings.clear()
        if self.on_hide:
            self.on_hide()
        for frame, *_ in self._pages.values():
            frame.destroy()
        self._pages.clear()
        self.on_show = self.on_hide = self.refresh = None
        self.secret = None
        self.token = None

    def resize(self, event):
        if (
            not self.closed and event.widget is self.top
            and not self._layout_pending and (event.width < 800) != self.compact
        ):
            self._layout_pending = True
            self.defer(self._apply_layout)

    def _apply_layout(self):
        self._layout_pending = False
        self.layout(self.top.winfo_width() < 800)

    def layout(self, compact):
        if compact == self.compact:
            return
        self.compact = compact
        self.navigation.layout(compact)
        self.title.configure(font=theme.face(16 if compact else 20, bold=True))

    def notice(self, message, color=GREEN):
        self.status.configure(text=message, fg=color)
        self.area.fit()

    def check_session(self):
        if not self.busy:
            try:
                self.account = self.accounts.validate_session(self.token)
            except PermissionError:
                self.expired()
                return
            except CryptoException as exc:
                self.notice(str(exc), RED)
        self.defer(self.check_session, delay=5000)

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
                self.accounts.validate_session(self.token)
            except PermissionError:
                self.expired()
                return
        self.notice(str(exc), RED)

    def call(self, action):
        if self.busy or self.closed:
            return
        try:
            action()
        except (CryptoException, OSError, ValueError) as exc:
            self.error(exc)

    def action(self, parent, title, callback, *, primary=False, danger=False):
        component = DangerButton if danger else PrimaryButton if primary else SubtleActionButton
        return component(parent, title, lambda: self.call(callback))

    def job(self, task, done, message, *, notify=True, on_error=None, on_finish=None):
        if self.busy:
            return
        self.busy = True
        self.notice(message, AMBER)
        self.navigation.trigger.configure(state="disabled")

        def finish():
            self.busy = False
            self.navigation.trigger.configure(state="normal")
            if on_finish:
                on_finish()
            if notify:
                self.app.changed(self)
            if self.pending_sync:
                self.pending_sync = False
                self.defer(self.sync)

        def success(result):
            finish()
            self.call(lambda: done(result))

        def failure(exc):
            finish()
            (on_error or self.error)(exc)

        self.app.run_job(task, success, failure)

    def navigate(self, page):
        """Mouse/keyboard routes may load read-only page data after the first draw."""
        self._navigating = True
        try:
            self.show(page)
        finally:
            self._navigating = False

    def load_page_data(self, read, render, clear=None):
        """Run a page read through its existing service, never touching Tk in the worker."""
        self._load_generation += 1
        if not self._navigating:
            try:
                data = read(self.token)
            except (OSError, CryptoException, ValueError):
                if clear:
                    clear()
                raise
            render(data)
            return

        generation, page, token = self._load_generation, self.page, self.token

        def current():
            return (
                not self.closed and self._load_generation == generation
                and self.page == page and self.token == token
            )

        def failed(exc):
            if current():
                if clear:
                    clear()
                self.status.configure(text="")
                self.error(exc)

        def ready(data):
            if not current():
                return
            try:
                account = self.accounts.validate_session(token)
                if frozenset(account.roles) != self._workspace_roles:
                    self.expired()
                    return
                self.status.configure(text="")
                render(data)
            except (OSError, CryptoException, ValueError) as exc:
                failed(exc)

        def start():
            if current():
                self.app.run_job(lambda: read(token), ready, failed)

        self.status.configure(text="Đang tải…", fg=GREEN)
        # Register the worker after Tk has had a chance to map the new frame.
        self.defer(lambda: self.defer(start, delay=1))

    def show(self, page, *, rebuild=False):
        if self.busy or self.closed:
            return
        if page not in self.menu:
            self.notice("Bạn không có quyền mở mục này.", RED)
            return
        if page == self.page and not rebuild:
            self.navigation.close()
            return

        try:
            account = self.accounts.validate_session(self.token)
        except (PermissionError, CryptoException) as exc:
            self.error(exc)
            return
        if frozenset(account.roles) != self._workspace_roles:
            self.expired()
            return

        self.account = account
        outgoing = self.on_hide
        self._load_generation += 1
        self.page = page
        self.on_show = self.on_hide = self.refresh = None
        if outgoing:
            outgoing()
        self.navigation.select(page)
        self.title.configure(text="Tạo chữ ký" if page == "sign" else self.menu[page])
        self.area.set_themed(page == "sign")
        self.status.configure(text="", fg=GREEN)

        if page in self._pages:
            self.body, self.refresh, self.on_show, self.on_hide = self._pages[page]
            enter = self.on_show or self.refresh
            if enter:
                self.call(enter)
        else:
            self.body = self.area.new_panel()
            self.call(self.builders[page])
            if self.closed:
                return
            self._pages[page] = self.body, self.refresh, self.on_show, self.on_hide

        if self.closed:
            return
        self.area.show_panel(self.body)
        if self.refresh and not self.reload.winfo_manager():
            self.reload.pack(side="right")
        elif not self.refresh and self.reload.winfo_manager():
            self.reload.pack_forget()

    def reload_page(self):
        if self.refresh:
            self.call(self.refresh)

    def sync(self):
        if self.busy:
            self.pending_sync = True
            return
        try:
            self.account = self.accounts.validate_session(self.token)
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

    def logout(self, *, close_app=False):
        if self.busy:
            self.top.bell()
            return
        try:
            self.accounts.logout(self.token)
        except PermissionError:
            # The session was already invalidated by a password or role change.
            self.token = None
        except (CryptoException, OSError):
            # UC11: a failed transaction cannot confirm server-side revocation,
            # but the app must not retain or reuse the local session.
            self.secret = self.token = None
            self.app.remove(self)
            parent = self.app.windows[0].top if self.app.windows else self.app.root
            messagebox.showwarning(
                "CryptoLab",
                "Chưa xác nhận được việc hủy phiên trong cơ sở dữ liệu. "
                "Phiên trên cửa sổ này đã được đóng.",
                parent=parent,
            )
            if close_app:
                self.app.quit()
            return
        self.secret = None
        self.app.remove(self, close_app=close_app)

    def home(self):
        panel = self.body
        greeting = paragraph(panel, "", INK, 26, True, pady=(0, theme.S4))
        identity = paragraph(panel, "", pady=(0, theme.S16))
        top_action = tk.Frame(panel, bg=panel.cget("bg"))
        if "send" in self.menu:
            PrimaryButton(top_action, "Gửi tài liệu", lambda: self.navigate("send")).pack(anchor="w")
        state_card = theme.Card(panel)
        state_card.pack(fill="x", pady=(0, theme.S12))
        avatar = tk.Label(
            state_card.body, text=self.account.name[:1].upper(), font=theme.face(19, bold=True),
            fg=theme.GREEN, bg=theme.MINT, width=3, pady=theme.S8,
        )
        avatar.pack(side="left", padx=(0, theme.S12))
        key_detail = tk.Frame(state_card.body, bg=theme.CARD)
        key_detail.pack(side="left", fill="x", expand=True)
        key_heading = line(key_detail, theme.S4)
        label(key_heading, "Khóa đang dùng", theme.SUBHEAD, INK, True).pack(side="left")
        badge = tk.Label(key_heading, font=theme.FONTS["nav_bold"], bg=theme.MINT, fg=theme.GREEN,
                         padx=theme.S8, pady=2)
        badge.pack(side="left", padx=theme.S8)
        state = paragraph(key_detail, "", GREEN, 11, pady=(0, 0))
        shortcuts = line(panel, (0, theme.S16))
        links = []
        for key, title, detail in (
            ("inbox", "Hộp thư đến", "Xem tài liệu đã nhận"),
            ("sign", "Ký số", "Tạo chữ ký cho tài liệu"),
            ("verify", "Xác minh", "Kiểm tra chữ ký số"),
        ):
            if key in self.menu:
                tile = tk.Frame(shortcuts, bg=theme.SHADOW, padx=1, pady=2)
                OverviewShortcut(tile, title, detail, key, lambda name=key: self.navigate(name)).pack(fill="x")
                links.append(tile)
        wide_shortcuts = None

        def arrange_shortcuts(event):
            nonlocal wide_shortcuts
            wide = (event.width if event else panel.winfo_width()) >= 600
            if wide_shortcuts == wide:
                return
            wide_shortcuts = wide
            for index, control in enumerate(links):
                shortcuts.columnconfigure(index, weight=int(wide or index == 0), uniform="shortcut")
                control.grid(
                    row=0 if wide else index,
                    column=index if wide else 0,
                    sticky="ew",
                    padx=(0, theme.S8 if wide and index < len(links) - 1 else 0),
                    pady=(0, theme.S4 if not wide else 0),
                )
        shortcuts.bind("<Configure>", arrange_shortcuts, add="+")
        arrange_shortcuts(None)
        stats = line(panel, (0, theme.S16))
        values = []
        for i, title in enumerate(("Đã nhận", "Đã gửi", "Gửi lỗi", "Bản khóa")):
            stats.columnconfigure(i, weight=1, uniform="count")
            tile = theme.Card(stats, padding=theme.S8, stretch=True)
            tile.grid(row=0, column=i, sticky="nsew", padx=(0, theme.S8 if i < 3 else 0))
            label(tile.body, title, theme.SMALL, theme.MUTED).pack(anchor="w")
            number = label(tile.body, "", 22, INK, True)
            number.pack(anchor="w", pady=(theme.S4, 0))
            values.append(number)
        label(panel, "Hoạt động gần đây", 12, INK, True).pack(anchor="w")
        activity_table = tk.Frame(panel, bg=panel.cget("bg"))
        table = Table(
            activity_table, [("Thao tác", 95), ("Tài khoản", 112), ("Thời gian", 160)], "", 4
        )
        empty = theme.Card(panel)
        label(empty.body, "Chưa có hoạt động", 12, INK, True).pack(anchor="w")
        paragraph(empty.body, "Tài liệu gửi hoặc nhận sẽ xuất hiện tại đây.", pady=(theme.S4, theme.S8))
        if "send" in self.menu:
            PrimaryButton(empty.body, "Gửi tài liệu", lambda: self.navigate("send")).pack(anchor="w")

        def read_home(token):
            keys = self.key_service.list_own(token)
            inbox = self.documents.list_inbox(token)
            sent = self.documents.list_sent(token)
            success = sum(tx.status == "SENT" for tx in sent)
            recent = sorted([*inbox, *sent], key=lambda tx: tx.sent_at, reverse=True)[:5]
            return keys, (len(inbox), success, len(sent) - success, len(keys)), recent

        def render_home(data):
            keys, counts, recent = data
            for widget, count in zip(values, counts):
                widget.configure(text=count)
            usable = bool(keys and key_state(keys[0]) == "Hiện hành")
            badge.configure(text=keys[0].algorithm if keys else "Chưa thiết lập",
                            bg=theme.MINT if usable else theme.WARNING_BG,
                            fg=theme.GREEN if usable else theme.AMBER)
            info = key_state(keys[0]) if keys else "Chưa có khóa"
            state.configure(
                text=info
                + (
                    "  ·  Sẵn sàng ký và nhận"
                    if usable
                    else "  ·  Vào Khóa cá nhân để tạo khóa mới"
                ),
                fg=GREEN if usable else AMBER,
            )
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
            if rows:
                empty.pack_forget()
                activity_table.pack(fill="both", expand=True)
                if "send" in self.menu:
                    top_action.pack(before=state_card, fill="x", pady=(0, theme.S16))
            else:
                top_action.pack_forget()
                activity_table.pack_forget()
                empty.pack(fill="x", pady=(theme.S8, 0))

        def clear():
            # Retain widgets, not rows or account data returned by the repositories.
            if table.items:
                table.fill([], select_first=False)
            for widget in values:
                widget.configure(text="")
            badge.configure(text="")
            state.configure(text="")
            activity_table.pack_forget()
            top_action.pack_forget()
            empty.pack_forget()

        def refresh():
            greeting.configure(text=f"Xin chào, {self.account.name}")
            roles = ", ".join(ROLE_NAMES[r] for r in sorted(self.account.roles))
            identity.configure(text=f"@{self.account.id}  ·  {roles}")
            avatar.configure(text=self.account.name[:1].upper())
            self.load_page_data(read_home, render_home, clear)

        self.refresh = refresh
        self.on_hide = clear
        refresh()

    def profile(self):
        SummaryCard(self.body, "user", "Hồ sơ CryptoLab", "Xem thông tin đăng nhập và vai trò.")
        panel = surface(self.body, title="Thông tin cá nhân")
        identity = paragraph(panel, "", INK, 13, True)
        roles = paragraph(panel, "")

        def update():
            identity.configure(text=f"{self.account.name}  ·  {self.account.id}")
            roles.configure(
                text="Vai trò  ·  " + ", ".join(ROLE_NAMES[r] for r in sorted(self.account.roles))
            )

        self.on_show = update
        update()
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
        build_password_page(self)

    def keys(self):
        SummaryCard(
            self.body, "key", "Quản lý phiên bản khóa",
            "Chọn thuật toán để tạo hoặc thay khóa. Khóa cũ dùng để mở tài liệu cũ.",
        )
        panel = surface(self.body, title="Khóa của bạn", expand=True)
        row = line(panel)
        algo = combobox(row, values=("RSA", "ECC"), state="readonly", width=8)
        algo.set("RSA")
        algo.pack(side="left")
        hints = {
            "RSA": "RSA ký bằng RSA-PSS. Khi gửi, bạn có thể chọn SHA-256, SHA-384 hoặc SHA-512.",
            "ECC": "ECC dùng khóa P-256 nhỏ gọn và ký bằng ECDSA với SHA-256.",
        }
        guide = line(panel, (theme.S8, 0))
        hint = paragraph(guide, hints["RSA"], pady=(0, theme.S4))
        details = tk.Frame(guide, bg=guide["bg"])
        paragraph(
            details,
            "Cả hai loại khóa đều dùng để ký và nhận tài liệu. Người gửi dùng khóa công khai "
            "của bạn để mã hóa theo RSA hybrid nếu bạn chọn RSA, hoặc ECIES nếu bạn chọn ECC.",
            pady=(theme.S4, 0),
        )

        def explain(expanded):
            if expanded:
                details.pack(fill="x")
            else:
                details.pack_forget()
            info.configure(text="Thu gọn" if expanded else "ⓘ  So sánh RSA và ECC")

        info = SubtleActionButton(
            guide, "ⓘ  So sánh RSA và ECC", lambda: explain(not details.winfo_manager())
        )
        info.pack(anchor="w")
        algo.bind("<<ComboboxSelected>>", lambda _: hint.configure(text=hints[algo.get()]))
        table = Table(
            panel,
            [("Loại", 65), ("Trạng thái", 105), ("Hết hạn", 105), ("Mã phiên bản", 255)],
            "Bạn chưa tạo khóa.",
            3,
        )
        if "public" in self.menu:
            self.action(panel, "Tra cứu khóa công khai", lambda: self.show("public")).pack(
                fill="x", pady=(6, 0)
            )

        def create():
            replace = bool(table.items)
            if replace and not messagebox.askyesno(
                "Thay khóa", "Dùng khóa mới cho các lần gửi và nhận tiếp theo?", parent=self.top
            ):
                return
            op = self.key_service.replace if replace else self.key_service.generate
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
        generate.pack(side="left", padx=theme.S8)

        def refresh():
            versions = self.key_service.list_own(self.token)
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

        def reset():
            algo.set("RSA")
            hint.configure(text=hints["RSA"])
            explain(False)
            table.fill([])
            generate.configure(text="Tạo cặp khóa")

        self.refresh = refresh
        self.on_hide = reset
        refresh()
