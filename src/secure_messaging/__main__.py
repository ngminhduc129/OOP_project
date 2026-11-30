import argparse
from getpass import getpass, getuser
from secure_messaging.entities.identity import User
from secure_messaging.infrastructure.repositories import FileKeyRepository
from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.services.audit import AuditLogger
from secure_messaging.services.config import AppConfig
from secure_messaging.services.key_service import KeyService
from secure_messaging.services.messenger import SecureMessenger
from secure_messaging.ui.console import ConsoleMenu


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
    parser.add_argument("--console", action="store_true", help="Dùng menu bàn phím")
    args = parser.parse_args()
    try:
        config = AppConfig().load()
        if not args.console:
            import tkinter as tk
            from secure_messaging.ui.branding import configure_taskbar
            configure_taskbar()
            run_desktop(tk.Tk(), config)
            return
        name = getuser()
        user = User(name, "admin" if name in config.get("admins") else "user")
        session = services(config, user, lambda: getpass("Mật khẩu kho khóa: ").encode())
        ConsoleMenu(*session, user, config).run()
    except CryptoException as exc:
        raise SystemExit(str(exc)) from exc
    except (KeyboardInterrupt, EOFError):
        return


if __name__ == "__main__":
    main()
