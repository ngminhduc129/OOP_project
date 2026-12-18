import argparse

from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.infrastructure.repositories import FileKeyRepository
from secure_messaging.services.audit import AuditLogger
from secure_messaging.services.config import AppConfig
from secure_messaging.services.exchange import Exchange
from secure_messaging.services.key_service import KeyService
from secure_messaging.services.messenger import SecureMessenger
from secure_messaging.ui.exchange_console import ExchangeConsole


def services(config, user, password):
    keys = KeyService(FileKeyRepository(config.get("key_dir"), password))
    messenger = SecureMessenger(keys, user)
    audit = AuditLogger(config.get("audit_path"))
    audit.subscribe(messenger)
    audit.subscribe(keys)
    return messenger, keys, audit


def run_desktop(root, config):
    from secure_messaging.ui.branding import set_window_icon
    from secure_messaging.ui.desktop import Desktop
    from secure_messaging.ui.profile_picker import show_profiles

    root.option_add("*highlightThickness", 0)
    set_window_icon(root)
    window = None

    def reset():
        nonlocal window
        for widget in root.winfo_children():
            widget.destroy()
        if window is not None:
            window.public_keys.clear()
            window.password = None
            window = None

    def login(user):
        nonlocal window
        session = services(config, user, lambda: window.unlock())
        reset()
        window = Desktop(root, *session, user, config, on_logout=logout)

    def logout():
        reset()
        show_profiles(root, login)

    logout()
    root.mainloop()


def main():
    parser = argparse.ArgumentParser(description="CryptoLab")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--desktop", action="store_true", help="Giao diện trao đổi tài liệu")
    modes.add_argument("--demo", action="store_true", help="Mở ba cửa sổ mẫu riêng biệt")
    modes.add_argument("--console", action="store_true", help="Menu nhiều tài khoản (mặc định)")
    modes.add_argument(
        "--legacy-demo", action="store_true", help="Giao diện mẫu cũ, không phải đăng nhập thật"
    )
    modes.add_argument(
        "--init-admin", action="store_true", help="Khởi tạo quản trị viên trên CSDL trống"
    )
    parser.add_argument(
        "--db", default="data/exchange.sqlite3", help="Đường dẫn CSDL trao đổi cục bộ"
    )
    parser.add_argument(
        "--fullscreen", action="store_true", help="Mở Desktop toàn màn hình; Esc để thoát"
    )
    args = parser.parse_args()
    if args.fullscreen and not args.desktop:
        parser.error("--fullscreen dùng cùng --desktop")
    try:
        if args.desktop or args.demo:
            from secure_messaging.ui.exchange_app import launch

            launch(args.db, demo=args.demo, fullscreen=args.fullscreen)
            return
        if args.legacy_demo:
            import tkinter as tk

            from secure_messaging.ui.branding import configure_dpi, configure_taskbar

            configure_dpi()
            configure_taskbar()
            run_desktop(tk.Tk(), AppConfig().load())
            return
        console = ExchangeConsole(Exchange(args.db))
        if args.init_admin:
            console.bootstrap_admin()
        else:
            console.run()
    except (CryptoException, PermissionError, OSError) as exc:
        raise SystemExit(str(exc)) from exc
    except (KeyboardInterrupt, EOFError):
        return


if __name__ == "__main__":
    main()
