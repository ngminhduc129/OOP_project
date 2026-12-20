"""UC19 change-password form for a signed-in desktop session."""

import hmac

from secure_messaging.ui import theme
from secure_messaging.ui.components import LabeledEntry
from secure_messaging.ui.exchange_widgets import SummaryCard, surface


def _errors(current, new, confirmation):
    # Passwords are never stripped. Spaces can be part of the account password.
    current_error = new_error = confirmation_error = ""
    if not current:
        current_error = "Nhập mật khẩu hiện tại."
    elif len(current) > 128:
        current_error = "Mật khẩu hiện tại không được quá 128 ký tự."
    if not new:
        new_error = "Nhập mật khẩu mới."
    elif not 8 <= len(new) <= 128:
        new_error = "Mật khẩu mới cần 8–128 ký tự."
    if not confirmation:
        confirmation_error = "Nhập lại mật khẩu mới."
    elif new and not hmac.compare_digest(new.encode(), confirmation.encode()):
        confirmation_error = "Hai lần nhập mật khẩu mới không khớp."
    return current_error, new_error, confirmation_error


def build_password_page(window):
    SummaryCard(
        window.body,
        "lock",
        "Bảo vệ tài khoản",
        "Đổi mật khẩu sẽ kết thúc mọi phiên đăng nhập của bạn. "
        "Mật khẩu bảo vệ khóa riêng vẫn giữ nguyên.",
    )
    panel = surface(window.body, title="Mật khẩu đăng nhập")
    current = LabeledEntry(panel, "Mật khẩu hiện tại", secret=True)
    new = LabeledEntry(panel, "Mật khẩu mới (8–128 ký tự)", secret=True)
    confirmation = LabeledEntry(panel, "Nhập lại mật khẩu mới", secret=True)
    fields = (current, new, confirmation)

    def reset():
        for field in fields:
            field.hide_password()
            field.value.set("")
            field.set_error()

    window.on_hide = reset

    def set_pending(pending):
        state = ["disabled" if pending else "!disabled"]
        button.state(state)
        for field in fields:
            field.entry.state(state)
            field.toggle.state(state)

    def changed(_):
        window.app.remove(window)
        window.app._show_auth_notice("Đã đổi mật khẩu. Hãy đăng nhập lại.")

    def failed(exc):
        set_pending(False)
        # PermissionError also covers revoked and expired sessions. Only the
        # service's explicit wrong-password response belongs on this input.
        if isinstance(exc, PermissionError) and str(exc) == "Mật khẩu hiện tại không đúng.":
            window.notice("")
            current.set_error(str(exc))
            current.entry.focus_set()
        else:
            window.error(exc)

    def submit():
        inputs = tuple(field.value.get() for field in fields)
        errors = _errors(*inputs)
        first = None
        for field, message in zip(fields, errors, strict=True):
            field.set_error(message)
            if message and first is None:
                first = field
        if first is not None:
            window.notice("")
            first.entry.focus_set()
            return

        token = window.token
        for field in fields:
            field.hide_password()
        current.value.set("")
        set_pending(True)
        window.job(
            lambda: window.accounts.change_password(token, *inputs),
            changed,
            "Đang đổi mật khẩu…",
            on_error=failed,
        )

    def enter(_event):
        button.invoke()
        return "break"

    def watch(field):
        def edited(*_):
            if field.error.cget("text"):
                field.set_error()
            if field is new and confirmation.value.get() and confirmation.error.cget("text"):
                confirmation.set_error()

        trace = field.value.trace_add("write", edited)
        field.bind("<Destroy>", lambda _: field.value.trace_remove("write", trace), add="+")

    for field in fields:
        field.pack(fill="x", pady=(0, theme.S4))
        field.entry.bind("<Return>", enter, add="+")
        watch(field)
    button = window.action(panel, "Đổi mật khẩu", submit, primary=True)
    button.pack(fill="x", pady=theme.S8)
