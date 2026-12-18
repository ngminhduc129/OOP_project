"""One Tk event loop for real sign-in and isolated multi-window demonstrations."""

import secrets
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from tkinter import messagebox

from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.services.exchange import Exchange
from secure_messaging.ui.branding import brand_label, configure_taskbar, set_window_icon
from secure_messaging.ui.exchange_widgets import (
    FONT,
    GREEN,
    NAV,
    RED,
    WHITE,
    button,
    configure,
    field,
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
    def __init__(self, root, path):
        self.root = root
        self.path = path
        self.windows = []
        self.demo = None
        self.pool = ThreadPoolExecutor(max_workers=3, thread_name_prefix="cryptolab")
        self.waiting = False
        configure(root)
        set_window_icon(root)
        root.protocol("WM_DELETE_WINDOW", self.quit)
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

    def home(self):
        root = self.root
        for widget in root.winfo_children():
            widget.destroy()
        root.title("CryptoLab · Trao đổi tài liệu")
        root.geometry("910x610")
        root.minsize(790, 560)
        root.configure(bg=WHITE)
        root.deiconify()
        left = tk.Frame(root, bg=NAV, padx=32, pady=36, width=350)
        left.pack(side="left", fill="y")
        left.pack_propagate(False)
        brand_label(left, bg=NAV, fg=WHITE, font=(FONT, 18, "bold")).pack(anchor="w")
        label(left, "Trao đổi tài liệu\nan toàn", 25, WHITE, True).pack(anchor="w", pady=(48, 14))
        paragraph(left, "Ký và mã hóa khi gửi. Giải mã và kiểm tra chữ ký khi nhận.", "#c4e9db", 12)
        self.quick = tk.Button(
            left,
            text="Demo nhanh   →",
            command=self.start_demo,
            font=(FONT, 12, "bold"),
            bg="#b9f0cb",
            fg=NAV,
            relief="flat",
            bd=0,
            pady=12,
            cursor="hand2",
        )
        self.quick.pack(fill="x", pady=(30, 12))
        paragraph(left, "Mở đồng thời Alice, Bob và Admin với dữ liệu mẫu riêng.", "#c4e9db", 10)
        self.form = tk.Frame(root, bg=WHITE, padx=40)
        self.form.pack(side="left", expand=True, fill="both")
        self.show_auth()

    def show_auth(self, register=False, account=""):
        if self.waiting:
            return
        for child in self.form.winfo_children():
            child.destroy()
        card = tk.Frame(self.form, bg=WHITE)
        card.place(relx=0.5, rely=0.5, relwidth=1, anchor="center")
        setup = not Path(self.path).exists() or Exchange(self.path).accounts.needs_bootstrap()
        register = register or setup
        heading = "Tạo quản trị viên" if setup else "Tạo tài khoản" if register else "Đăng nhập"
        label(card, heading, 22, NAV, True).pack(anchor="w", pady=(0, 6))
        paragraph(
            card,
            "Thiết lập lần đầu. Tạo quản trị viên trước khi mở đăng ký."
            if setup
            else "Dùng tài khoản CryptoLab lưu trên máy này.",
        )
        user = field(card, "Mã tài khoản", initial=account)
        user_entry = card.winfo_children()[-1]
        if register:
            name = field(card, "Tên hiển thị")
        password = field(
            card, "Mật khẩu đăng nhập" + (" (8–128 ký tự)" if register else ""), secret=True
        )
        if register:
            confirmation = field(card, "Nhập lại mật khẩu", secret=True)
        self.note = paragraph(card, "", RED, pady=(4, 4))

        def submit():
            if self.waiting:
                return
            owner, secret = user.get(), password.get()
            display = name.get() if register else ""
            if register and confirmation.get() != secret:
                self.note.configure(text="Hai mật khẩu chưa khớp.", fg=RED)
                return
            password.set("")
            if register:
                confirmation.set("")

            def work():
                exchange = Exchange(self.path)
                if register:
                    create = (
                        exchange.accounts.bootstrap_admin if setup else exchange.accounts.register
                    )
                    create(owner, display, secret)
                    return None
                return exchange, exchange.accounts.login(owner, secret)

            def done(result):
                if register:
                    self.show_auth(account=owner)
                    self.note.configure(text="Đã tạo tài khoản. Hãy đăng nhập.", fg=GREEN)
                else:
                    exchange, session = result
                    self.open_workspace(exchange, session)

            self.begin(work, done, "Đang xử lý…")

        button(card, heading, submit, primary=True).pack(fill="x", pady=(5, 10))
        if not setup:
            button(
                card,
                "Đã có tài khoản? Đăng nhập" if register else "Đăng ký tài khoản",
                lambda: self.show_auth(not register),
            ).pack(fill="x")
        else:
            button(card, "Đã thiết lập ở cửa sổ khác? Tải lại", self.show_auth).pack(fill="x")
        self.root.bind("<Return>", lambda _: submit())
        user_entry.focus_set()

    def begin(self, task, success, message):
        if self.waiting:
            return
        self.waiting = True
        self.quick.configure(state="disabled")
        self.note.configure(text=message, fg=GREEN)

        def finish():
            self.waiting = False
            self.quick.configure(state="normal")

        def done(value):
            finish()
            success(value)

        def fail(exc):
            finish()
            self.note.configure(text=str(exc), fg=RED)

        self.run_job(task, done, fail)

    def start_demo(self):
        self.begin(Demo, self.open_demo, "Đang tạo ba tài khoản và hai cặp khóa mẫu…")

    def open_demo(self, demo):
        self.demo = demo
        for name, page in (("alice", "send"), ("bob", "inbox"), ("admin", "audit")):
            self.open_workspace(demo.exchange, demo.sessions[name], page)

    def open_workspace(self, exchange, session, page="home"):
        from secure_messaging.ui.exchange_desktop import ExchangeDesktop

        self.root.unbind("<Return>")
        if not self.windows:
            for child in self.root.winfo_children():
                child.destroy()
        self.root.withdraw()
        top = tk.Toplevel(self.root)
        set_window_icon(top)
        if self.demo:
            width = top.winfo_screenwidth()
            height = top.winfo_screenheight()
            tile = min(690, (width - 36) // 3)
            x = max(0, (width - (tile + 10) * 3) // 2)
            top.geometry(
                f"{max(400, tile)}x{min(820, height - 116)}+{x + len(self.windows) * (tile + 10)}+20"
            )
        else:
            top.geometry("1120x720")
        window = ExchangeDesktop(self, top, exchange, session)
        self.windows.append(window)
        window.show(page)
        top.lift()

    def changed(self, source):
        for window in self.windows.copy():
            if window is not source and window in self.windows:
                window.sync()

    def remove(self, window):
        self.windows.remove(window)
        window.top.destroy()
        if self.windows:
            for other in self.windows:
                if other.page == "audit":
                    other.reload_page()
            return
        if self.demo:
            self.demo.close()
            self.demo = None
        self.home()

    def quit(self):
        if self.waiting:
            self.note.configure(text="Đang hoàn tất thao tác, vui lòng chờ.", fg=GREEN)
            return
        self.pool.shutdown(wait=True)
        self.root.destroy()


def launch(path, demo=False):
    configure_taskbar()
    root = tk.Tk()
    app = DesktopApp(root, path)
    if demo:
        root.after(100, app.start_demo)
    root.mainloop()
