"""One Tk event loop for real sign-in and isolated multi-window demonstrations."""

import secrets
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from tkinter import messagebox

from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.services.exchange import Exchange
from secure_messaging.ui import theme
from secure_messaging.ui.branding import (
    brand_label,
    configure_dpi,
    configure_taskbar,
    set_window_icon,
)
from secure_messaging.ui.components import (
    Banner,
    LabeledEntry,
    LinkButton,
    PrimaryButton,
    SecondaryButton,
    symbol_icon,
)
from secure_messaging.ui.exchange_navigation import ScrollArea
from secure_messaging.ui.exchange_widgets import (
    EDGE,
    WHITE,
    label,
    paragraph,
)


class Demo:
    def __init__(self):
        self.storage = TemporaryDirectory(prefix="CryptoLab-demo-")
        self.passwords = {}
        self.sessions = {}
        try:
            self.exchange = Exchange(Path(self.storage.name) / "sample.sqlite3")
            accounts = self.exchange.accounts
            for name, algorithm in (("Admin", None), ("Alice", "RSA"), ("Bob", "ECC")):
                owner = name.lower()
                secret = secrets.token_urlsafe(24)
                create = accounts.bootstrap_admin if owner == "admin" else accounts.register
                create(owner, name, secret)
                session = accounts.login(owner, secret)
                self.sessions[owner] = session
                password = secrets.token_bytes(32)
                self.passwords[owner] = password
                if algorithm:
                    self.exchange.keys.generate(session.token, algorithm, password, password)
        except Exception:
            self.close()
            raise

    def close(self):
        self.sessions.clear()
        self.passwords.clear()
        self.storage.cleanup()


class DesktopApp:
    def __init__(self, root, path, *, fullscreen=False, maximized=False):
        self.root = root
        self.path = path
        self.fullscreen_preference = fullscreen
        self.maximize_default = maximized
        self.windows = []
        self._auth_wheel = None
        self.demo = None
        self.pool = ThreadPoolExecutor(max_workers=3, thread_name_prefix="cryptolab")
        self.waiting = False
        theme.apply_theme(root)
        set_window_icon(root)
        root.protocol("WM_DELETE_WINDOW", self.quit)
        self._bind_fullscreen(root)
        root.report_callback_exception = self.report_error
        self.home()

    def report_error(self, kind, exc, trace):
        message = (
            str(exc)
            if isinstance(exc, (CryptoException, PermissionError, OSError))
            else ("Không thể hoàn tất thao tác. Hãy kiểm tra lại dữ liệu.")
        )
        messagebox.showerror("CryptoLab", message, parent=self.root)

    def run_job(self, task, success, failure):
        # All widget access and completion callbacks stay on the Tk thread.
        future = self.pool.submit(task)

        def poll():
            if not future.done():
                self.root.after(40, poll)
                return
            error = future.exception()
            if error is not None:
                failure(error)
            else:
                success(future.result())

        self.root.after(40, poll)

    def _bind_fullscreen(self, window):
        def toggle(event):
            self._set_fullscreen(window, not window.tk.getboolean(window.attributes("-fullscreen")))
            return "break"

        def escape(event):
            if window.tk.getboolean(window.attributes("-fullscreen")):
                self._set_fullscreen(window, False)
                return "break"
            return None

        window.bind("<F11>", toggle, add="+")
        window.bind("<Escape>", escape, add="+")

    def _set_fullscreen(self, window, enabled):
        window.attributes("-fullscreen", enabled)
        self.fullscreen_preference = bool(enabled)

    def _apply_window_mode(self, window):
        self._set_fullscreen(window, self.fullscreen_preference)
        if self.maximize_default and not self.fullscreen_preference:
            try:
                window.state("zoomed")
            except tk.TclError:
                try:
                    window.attributes("-zoomed", True)
                except tk.TclError:
                    pass  # Some window managers do not expose maximization.

    def _clear_auth_bindings(self):
        self.root.unbind("<Return>")
        if self._auth_wheel is not None:
            self.root.unbind("<MouseWheel>", self._auth_wheel)
            self._auth_wheel = None

    def home(self, *, preserve_window=False):
        root = self.root
        self._clear_auth_bindings()
        for widget in root.winfo_children():
            widget.destroy()
        root.title("CryptoLab · Trao đổi tài liệu")
        root.protocol("WM_DELETE_WINDOW", self.quit)
        root.minsize(462, 475)
        root.configure(bg=theme.PAPER)
        if not preserve_window:
            root.geometry("640x654")
            root.deiconify()
            self._apply_window_mode(root)
        shell = tk.Frame(root, bg=theme.PAPER)
        shell.pack(fill="both", expand=True)
        # The top-level window determines the available size, even before
        # the scrollable form and its gutter have their first geometry.
        shell.grid_propagate(False)
        shell.columnconfigure(1, weight=1)
        shell.rowconfigure(0, weight=1)
        brand = self._brand_panel(shell)
        right = tk.Frame(shell, bg=theme.PAPER)
        right.grid(row=0, column=1, sticky="nsew")
        self.auth_area = ScrollArea(right, bg=theme.PAPER, padx=theme.S24, pady=theme.S24)
        self._auth_wheel = root.bind("<MouseWheel>", self.auth_area.wheel, add="+")
        canvas = self.auth_area.panel
        canvas.columnconfigure((0, 2), weight=1)
        canvas.rowconfigure((0, 3), weight=1)
        header = tk.Frame(canvas, bg=theme.PAPER)
        header.grid(row=1, column=1, sticky="ew", pady=(0, theme.S12))
        brand_label(header, bg=theme.PAPER, fg=theme.INK, font=theme.FONTS["brand"]).pack(anchor="w")
        self.form = tk.Frame(
            canvas, bg=WHITE, padx=theme.S24, pady=theme.S16,
            highlightthickness=1, highlightbackground=EDGE, highlightcolor=EDGE,
        )
        self.form.grid(row=2, column=1, sticky="ew")

        def fit_card(event):
            width = min(theme.AUTH_WIDTH, max(1, event.width - 2 * theme.S24))
            canvas.columnconfigure(1, minsize=width)

        def fit_shell(event):
            if event.width >= theme.AUTH_SPLIT_WIDTH:
                width = min(545, round(event.width * .45))
                brand.configure(width=width)
                brand.grid(row=0, column=0, sticky="nsew")
                header.grid_remove()
            else:
                brand.grid_remove()
                header.grid()

        self.auth_area.canvas.bind("<Configure>", fit_card, add="+")
        shell.bind("<Configure>", fit_shell, add="+")
        self.show_auth()

    @staticmethod
    def _brand_panel(parent):
        bg = theme.COLORS["brand_panel"]
        pattern = theme.COLORS["brand_pattern"]
        cv = tk.Canvas(parent, bg=bg, bd=0, highlightthickness=0, takefocus=False)
        body = tk.Frame(cv, bg=bg)
        item = cv.create_window(0, 0, anchor="w", window=body)
        brand_label(body, bg=bg, fg=theme.CARD, font=theme.FONTS["login_brand"]).pack(anchor="w")
        title = tk.Label(
            body, text="Trao đổi tài liệu\nan toàn", font=theme.face(27, bold=True),
            bg=bg, fg=theme.CARD, anchor="w", justify="left",
        )
        title.pack(fill="x", pady=(theme.S24, theme.S16))
        for icon, text, detail in (
            ("pen", "Ký số", "Xác nhận ai đã ký tài liệu."),
            ("lock", "Mã hóa", "Bảo vệ nội dung trước khi gửi."),
            ("check", "Xác minh", "Kiểm tra tài liệu có bị thay đổi."),
        ):
            row = tk.Frame(body, bg=bg)
            row.pack(fill="x", pady=theme.S8)
            badge = tk.Frame(row, bg=theme.COLORS["brand_chip"], padx=theme.S8, pady=theme.S8)
            badge.pack(side="left", padx=(0, theme.S12))
            symbol_icon(badge, icon, size=theme.S24, fg=theme.NAV_ACCENT).pack()
            copy = tk.Frame(row, bg=bg)
            copy.pack(side="left", fill="x", expand=True)
            label(copy, text, theme.BODY, theme.CARD, True).pack(fill="x")
            label(copy, detail, theme.SMALL, theme.NAV_MUTED).pack(fill="x")

        def draw(event):
            w, h = event.width, event.height
            cv.delete("pattern")
            x, y = w - 105, h - 105
            for radius in (50, 76, 102):
                cv.create_oval(x-radius, y-radius, x+radius, y+radius,
                               outline=pattern, tags="pattern")
            cv.create_arc(x-18, y-30, x+18, y+13, start=0, extent=180,
                          style=tk.ARC, outline=pattern, width=3, tags="pattern")
            cv.create_rectangle(x-27, y-8, x+27, y+34, outline=pattern, width=3, tags="pattern")
            cv.create_line(x, y+5, x, y+19, fill=pattern, width=3, tags="pattern")
            pad = theme.S24 + theme.S12
            cv.coords(item, pad, h/2)
            cv.itemconfigure(item, width=max(1, w - 2*pad))
            cv.tag_lower("pattern")
        cv.bind("<Configure>", draw, add="+")
        return cv

    def _needs_bootstrap(self):
        # Do not create a real database merely to display the setup hint.
        return not Path(self.path).exists() or Exchange(self.path).accounts.needs_bootstrap()

    def show_auth(self, register=False, account="", *, admin=False, _setup_needed=None):
        if self.waiting:
            return
        # This is a display hint, not permission to register or bootstrap.
        # The respective AccountService writes recheck the same rule transactionally.
        empty = self._needs_bootstrap() if _setup_needed is None else _setup_needed
        bootstrap = admin and empty
        register_blocked = register and empty
        register = register and not empty and not admin
        creating = bootstrap or register

        for child in self.form.winfo_children():
            child.destroy()
        self.setup_banner = None
        self.setup_refresh = None
        self.setup_entry = None
        card = tk.Frame(self.form, bg=WHITE)
        card.pack(fill="x")
        if empty and not bootstrap:
            self.setup_banner = tk.Frame(
                card, bg=theme.WARNING_BG, padx=theme.S12, pady=theme.S8
            )
            self.setup_banner.pack(fill="x", pady=(0, theme.S12))
            title_row = tk.Frame(self.setup_banner, bg=theme.WARNING_BG)
            title_row.pack(fill="x")
            label(
                title_row, "⚠  Hệ thống chưa được thiết lập", 10, theme.AMBER, True
            ).pack(side="left")
            self.setup_refresh = LinkButton(title_row, "↻", lambda: refresh())
            self.setup_refresh.pack(side="right")
            self._setup_tooltip = theme.Tooltip(
                self.setup_refresh, "Tải lại trạng thái thiết lập"
            )
            self.setup_entry = SecondaryButton(
                self.setup_banner, "Thiết lập ngay", lambda: self.show_auth(admin=True)
            )
            self.setup_entry.pack(anchor="w", pady=(theme.S4, 0))
        if bootstrap:
            heading = "Tạo quản trị viên"
            intro = "Thiết lập lần đầu. Sau khi tạo, quay lại màn hình đăng nhập."
        elif admin:
            heading = "Đăng nhập quản trị viên"
            intro = "Dùng tài khoản có vai trò Quản trị viên."
        elif register:
            heading = "Tạo tài khoản"
            intro = "Đăng ký tài khoản người dùng CryptoLab trên máy này."
        else:
            heading = "Đăng nhập"
            intro = "Dùng tài khoản CryptoLab lưu trên máy này."
        label(card, heading, 20, theme.INK, True).pack(anchor="w", pady=(0, theme.S4))
        paragraph(card, intro)

        def add_entry(title, **kwargs):
            control = LabeledEntry(card, title, icon="lock" if kwargs.get("secret") else "user", **kwargs)
            control.pack(fill="x", pady=(0, theme.S4))
            return control

        user_field = add_entry("Mã tài khoản", initial=account)
        user = user_field.value
        name = add_entry("Tên hiển thị").value if creating else None
        password_field = add_entry(
            "Mật khẩu đăng nhập" + (" (8–128 ký tự)" if creating else ""), secret=True
        )
        password = password_field.value
        confirmation_field = add_entry("Nhập lại mật khẩu", secret=True) if creating else None
        self.note = Banner(card, padx=theme.S8, pady=theme.S4)
        blocked = empty and not bootstrap

        def refresh():
            if self.waiting or self.setup_refresh is None:
                return
            self.setup_refresh.configure(text="…")
            self.setup_refresh.state(["disabled"])
            self._setup_tooltip.text = "Đang tải trạng thái thiết lập…"
            self.begin(
                self._needs_bootstrap,
                lambda pending: self.show_auth(account=user.get(), _setup_needed=pending),
                "Đang tải trạng thái thiết lập…",
            )

        def sync_controls(*_):
            enabled = (
                not blocked
                and not self.waiting
                and bool(user.get().strip())
                and bool(password.get())
                and (name is None or bool(name.get().strip()))
                and (confirmation_field is None or bool(confirmation_field.value.get()))
            )
            self.auth_submit.state(["!disabled" if enabled else "disabled"])
            for link in self._auth_links:
                inactive = self.waiting or (blocked and link is self.register_link)
                link.state(["disabled" if inactive else "!disabled"])
            if self.setup_refresh is not None and not self.waiting:
                self.setup_refresh.configure(text="↻")
                self.setup_refresh.state(["!disabled"])
                self._setup_tooltip.text = "Tải lại trạng thái thiết lập"

        def submit():
            if self.waiting or blocked or self.auth_submit.instate(["disabled"]):
                return
            owner, secret = user.get(), password.get()
            display = name.get() if name is not None else ""
            user_field.set_error()
            password_field.set_error()
            if confirmation_field is not None:
                confirmation_field.set_error()
            if not owner.strip():
                user_field.set_error("Nhập mã tài khoản.")
                user_field.entry.focus_set()
                return
            if not secret:
                password_field.set_error("Nhập mật khẩu.")
                password_field.entry.focus_set()
                return
            if confirmation_field is not None and confirmation_field.value.get() != secret:
                confirmation_field.set_error("Hai mật khẩu chưa khớp.")
                confirmation_field.entry.focus_set()
                return
            password_field.hide_password()
            password.set("")
            if confirmation_field is not None:
                confirmation_field.hide_password()
                confirmation_field.value.set("")

            def work():
                exchange = Exchange(self.path)
                if creating:
                    create = (
                        exchange.accounts.bootstrap_admin
                        if bootstrap
                        else exchange.accounts.register
                    )
                    create(owner, display, secret)
                    return None
                session = exchange.accounts.login(owner, secret)
                if admin and "admin" not in session.account.roles:
                    try:
                        exchange.accounts.logout(session.token)
                    except PermissionError:
                        # A concurrent account/session change already invalidated it.
                        pass
                    raise PermissionError(
                        "Tài khoản này không có vai trò Quản trị viên. "
                        "Hãy dùng màn hình đăng nhập thông thường."
                    )
                return exchange, session

            def done(result):
                if creating:
                    self.show_auth(account=owner)
                    text = (
                        "Đã tạo quản trị viên. Hãy đăng nhập."
                        if bootstrap
                        else "Đã tạo tài khoản. Hãy đăng nhập."
                    )
                    self._show_auth_notice(text)
                else:
                    exchange, session = result
                    self.open_workspace(exchange, session)

            self.begin(work, done, "Đang xử lý…")

        self.auth_actions = tk.Frame(card, bg=WHITE)
        self.auth_actions.pack(fill="x")
        actions = self.auth_actions
        main_action = tk.Frame(actions, bg=theme.CARD)
        main_action.pack(fill="x", pady=(theme.S4, theme.S8))
        main_action.columnconfigure(0, weight=1)
        main_action.rowconfigure(0, minsize=theme.AUTH_ACTION_HEIGHT)
        self.auth_submit = PrimaryButton(main_action, heading, submit, style="Login.Primary.TButton")
        self.auth_submit.grid(sticky="nsew")
        self.register_link = None
        self._auth_links = [self.setup_entry] if self.setup_entry is not None else []
        if creating or admin:
            back = LinkButton(actions, "Quay lại đăng nhập", self.show_auth)
            back.pack(pady=(0, theme.S4))
            self._auth_links.append(back)
        else:
            self.register_link = LinkButton(
                actions, "Chưa có tài khoản? Đăng ký", lambda: self.show_auth(register=True)
            )
            self.register_link.pack(pady=(0, theme.S4))
            self._auth_links.append(self.register_link)
        self.quick = SecondaryButton(actions, "Demo nhanh", self.start_demo, style="Login.Secondary.TButton")
        self.quick.pack(fill="x", pady=(theme.S8, 0))
        if not (creating or admin):
            admin_link = LinkButton(
                actions, "Dành cho quản trị viên", lambda: self.show_auth(admin=True)
            )
            admin_link.pack(pady=(theme.S8, 0))
            self._auth_links.append(admin_link)
        self._sync_auth_controls = sync_controls
        for value in (user, password, name, confirmation_field.value if confirmation_field else None):
            if value is not None:
                value.trace_add("write", sync_controls)
        sync_controls()
        if register_blocked:
            self._show_auth_notice("Cần khởi tạo quản trị viên trước khi đăng ký.", error=True)
        self.root.bind("<Return>", lambda _: submit())
        self.auth_area.canvas.yview_moveto(0)
        self.auth_area.fit()
        user_field.entry.focus_set()

    def _show_auth_notice(self, message, *, error=False, loading=False):
        self.note.set_message(f"⚠  {message}" if error else message, error=error)
        if loading:
            self.note.configure(bg=theme.HEADING_BG, fg=theme.INK)
        self.note.pack(fill="x", before=self.auth_actions, pady=(theme.S4, 0))

    def begin(self, task, success, message):
        if self.waiting:
            return
        self.waiting = True
        self.quick.configure(state="disabled")
        self._sync_auth_controls()
        self._show_auth_notice(message, loading=True)

        def finish():
            self.waiting = False
            self.quick.configure(state="normal")
            self._sync_auth_controls()

        def done(value):
            finish()
            success(value)

        def fail(exc):
            finish()
            self._show_auth_notice(str(exc), error=True)

        self.run_job(task, done, fail)

    def start_demo(self):
        self.begin(Demo, self.open_demo, "Đang tạo ba tài khoản và hai cặp khóa mẫu…")

    def open_demo(self, demo):
        self.demo = demo
        for name, page in (("alice", "send"), ("bob", "inbox"), ("admin", "audit")):
            self.open_workspace(demo.exchange, demo.sessions[name], page)

    def open_workspace(self, exchange, session, page="home"):
        from secure_messaging.ui.exchange_desktop import ExchangeDesktop

        if not self.windows:
            self._clear_auth_bindings()
            for child in self.root.winfo_children():
                child.destroy()
        if self.demo is not None:
            self.root.withdraw()
            top = tk.Toplevel(self.root)
            set_window_icon(top)
            width = top.winfo_screenwidth()
            height = top.winfo_screenheight()
            tile = min(690, (width - 36) // 3)
            x = max(0, (width - (tile + 10) * 3) // 2)
            top.geometry(
                f"{max(400, tile)}x{min(820, height - 116)}+{x + len(self.windows) * (tile + 10)}+20"
            )
        else:
            top = self.root
        window = ExchangeDesktop(self, top, exchange, session)
        self.windows.append(window)
        window.show(page)
        top.lift()

    def changed(self, source):
        for window in self.windows.copy():
            if window is not source and window in self.windows:
                window.sync()

    def remove(self, window, *, close_app=False):
        if window not in self.windows:
            return
        self.windows.remove(window)
        shared_root = window.top is self.root
        window.dispose()
        if not shared_root:
            window.top.destroy()
        if close_app:
            self.quit()
            return
        if self.windows:
            for other in self.windows:
                if other.page == "audit":
                    other.reload_page()
            return
        if self.demo:
            self.demo.close()
            self.demo = None
        self.home(preserve_window=shared_root)

    def quit(self):
        if self.waiting:
            self._show_auth_notice("Đang hoàn tất thao tác, vui lòng chờ.", loading=True)
            return
        self.pool.shutdown(wait=True)
        self.root.destroy()


def launch(path, demo=False, *, fullscreen=False):
    configure_dpi()
    configure_taskbar()
    root = tk.Tk()
    app = DesktopApp(root, path, fullscreen=fullscreen and not demo, maximized=not demo)
    if demo:
        root.after(100, app.start_demo)
    root.mainloop()
