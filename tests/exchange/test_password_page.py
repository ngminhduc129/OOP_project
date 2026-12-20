"""UC19 through the desktop form and a temporary SQLite database."""

import pytest
import test_desktop as ui

from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.services.exchange import Exchange
from secure_messaging.ui.components import LabeledEntry, PrimaryButton

desktop = ui.desktop
tk_root = ui.tk_root

CURRENT = "test-current-password"
NEW = "mật khẩu mới"


@pytest.fixture
def page(desktop):
    exchange = Exchange(desktop.path)
    exchange.accounts.bootstrap_admin("tester", "Tester", CURRENT)
    desktop.open_workspace(exchange, exchange.accounts.login("tester", CURRENT), page="password")
    desktop.root.update()
    window = desktop.windows[0]
    fields = ui.controls(window.body, LabeledEntry)
    (button,) = ui.controls(window.body, PrimaryButton)
    button.focus_force()
    desktop.root.update()
    return window, fields, button


def test_inline_errors_focus_and_tab_order_prevent_invalid_submissions(page, monkeypatch):
    window, fields, button = page
    current, new, confirmation = fields
    monkeypatch.setattr(window, "job", lambda *a, **kw: pytest.fail("Started invalid submission"))
    button.invoke()
    window.top.update()
    assert all(field.error.winfo_ismapped() for field in fields)
    assert window.top.focus_get() is current.entry
    for field in fields:
        assert field.entry.tk_focusNext() is field.toggle
    assert current.toggle.tk_focusNext() is new.entry
    assert new.toggle.tk_focusNext() is confirmation.entry
    assert confirmation.toggle.tk_focusNext() is button
    current.value.set(CURRENT)
    assert not current.error.cget("text")
    for length in (7, 129):
        new.value.set("a" * length)
        confirmation.value.set(new.value.get())
        current.entry.event_generate("<Return>")
        window.top.update()
        assert "8–128" in new.error.cget("text")
        assert window.top.focus_get() is new.entry
    new.value.set(NEW)
    new.entry.event_generate("<Return>")
    window.top.update()
    assert "không khớp" in confirmation.error.cget("text")
    assert window.top.focus_get() is confirmation.entry
    for field in fields:
        field.toggle.invoke()
    window.show("account")
    assert all(not field.value.get() and field.entry.cget("show") == "•" for field in fields)
    window.show("password")
    assert all(not field.error.cget("text") for field in fields)


def test_wrong_password_then_enter_retries_once_and_closes_sessions(page):
    window, fields, button = page
    app, accounts = window.app, window.accounts
    other = accounts.login("tester", CURRENT)
    current, new, confirmation = fields
    current.value.set("wrong")
    new.value.set(NEW)
    confirmation.value.set(NEW)
    confirmation.toggle.invoke()
    button.invoke()
    assert window.busy and button.instate(["disabled"])
    assert not current.value.get() and confirmation.entry.cget("show") == "•"
    ui.wait_for(app, lambda: not window.busy)
    assert current.error.winfo_ismapped() and "không đúng" in current.error.cget("text")
    assert app.root.focus_get() is current.entry
    assert new.value.get() == confirmation.value.get() == NEW
    assert not window.status.cget("text")
    current.value.set(CURRENT)
    confirmation.entry.focus_set()
    app.root.update()
    confirmation.entry.event_generate("<Return>")
    assert window.busy
    button.invoke()
    ui.wait_for(app, lambda: not app.windows)
    assert app.note.winfo_ismapped() and "Đã đổi mật khẩu" in app.note.cget("text")
    with pytest.raises(PermissionError):
        accounts.validate_session(other.token)
    fresh = accounts.login("tester", NEW)
    rows = [row for row in window.audit.read_all(fresh.token) if row.action == "change_password"]
    assert [row.result for row in rows] == ["denied", "ok"]


def test_expired_session_is_not_a_field_error(page, monkeypatch):
    window, fields, button = page
    app = window.app
    warnings = []
    monkeypatch.setattr(
        "tkinter.messagebox.showwarning", lambda title, text, **kw: warnings.append(text)
    )
    for field, value in zip(fields, (CURRENT, NEW, NEW), strict=True):
        field.value.set(value)
    window.accounts.logout(window.token)
    button.invoke()
    ui.wait_for(app, lambda: not window.busy)
    assert not app.windows and warnings and "Phiên" in warnings[0]
    assert all(not field.value.get() for field in fields)


def test_non_field_error_restores_controls_and_reports_status(page, monkeypatch):
    window, fields, button = page

    def write_failed(*args):
        raise CryptoException("Lỗi giao dịch")

    monkeypatch.setattr(window.accounts, "change_password", write_failed)
    for field, value in zip(fields, (CURRENT, NEW, NEW), strict=True):
        field.value.set(value)
    button.invoke()
    ui.wait_for(window.app, lambda: not window.busy)
    assert button.instate(["!disabled"]) and all(f.entry.instate(["!disabled"]) for f in fields)
    assert all(not field.error.cget("text") for field in fields)
    assert window.status.cget("text") == "Lỗi giao dịch"
