"""Round 2 login UI coverage with disposable on-disk authentication state."""

import time
import tkinter as tk
from threading import Event

import pytest

from secure_messaging.services.exchange import Exchange
from secure_messaging.ui import theme
from secure_messaging.ui.components import LabeledEntry, SecondaryButton
from secure_messaging.ui.exchange_app import DesktopApp


def walk(parent, kind):
    for item in parent.winfo_children():
        if isinstance(item, kind):
            yield item
        yield from walk(item, kind)


def wait_for(root, ready):
    stop = time.monotonic() + 10
    while not ready() and time.monotonic() < stop:
        root.update()
        time.sleep(0.01)
    assert ready()
    root.update()


@pytest.fixture(scope="module")
def root():
    try:
        host = tk.Tk()
    except tk.TclError as exc:
        if "display" in str(exc).lower():
            pytest.skip(f"Tk display not available: {exc}")
        raise
    yield host
    host.destroy()


@pytest.fixture
def auth(tmp_path, root):
    app = DesktopApp(root, tmp_path / "accounts.sqlite3")
    errors = []
    root.report_callback_exception = lambda kind, error, tb: errors.append(error.with_traceback(tb))
    root.update()
    try:
        yield app
    finally:
        app.pool.shutdown(wait=True)
        for child in root.winfo_children():
            child.destroy()
        for job in root.tk.call("after", "info"):
            root.after_cancel(job)
    if errors:
        raise errors[0]


def test_setup_banner_and_refresh_state(auth, monkeypatch):
    assert auth.setup_banner.winfo_ismapped()
    assert auth.setup_banner.cget("background") == theme.WARNING_BG
    assert auth.setup_refresh.cget("text") == "↻"
    assert auth._setup_tooltip.text == "Tải lại trạng thái thiết lập"
    setup = next(
        item
        for item in walk(auth.setup_banner, SecondaryButton)
        if item.cget("text") == "Thiết lập ngay"
    )
    setup.invoke()
    assert auth.auth_submit.cget("text") == "Tạo quản trị viên"
    assert not auth.path.exists()
    auth.show_auth()

    release = Event()

    def read_initialization():
        assert release.wait(2)
        return False

    monkeypatch.setattr(auth, "_needs_bootstrap", read_initialization)
    button = auth.setup_refresh
    try:
        button.invoke()
        assert auth.waiting
        assert button.instate(["disabled"])
        assert auth.setup_entry.instate(["disabled"])
        assert button.cget("text") == "…"
        assert "Đang tải" in auth._setup_tooltip.text
    finally:
        release.set()
    wait_for(auth.root, lambda: not auth.waiting)
    assert not button.winfo_exists()
    assert auth.setup_banner is None


def test_login_button_is_disabled_until_ready_and_errors_are_inline(auth):
    user, password = walk(auth.form, LabeledEntry)
    user.value.set("operator")
    password.value.set("invalid-login")
    assert auth.auth_submit.instate(["disabled"])
    assert auth.auth_submit.winfo_height() >= 44

    Exchange(auth.path).accounts.bootstrap_admin("operator", "Operator", "known-secret")
    auth.show_auth()
    assert auth.setup_banner is None
    user, password = walk(auth.form, LabeledEntry)
    assert auth.auth_submit.instate(["disabled"])
    user.value.set("   ")
    password.value.set("invalid-login")
    assert auth.auth_submit.instate(["disabled"])
    user.value.set("operator")
    assert auth.auth_submit.instate(["!disabled"])
    password.value.set("")
    assert auth.auth_submit.instate(["disabled"])
    password.value.set("invalid-login")
    auth.auth_submit.invoke()
    assert auth.auth_submit.instate(["disabled"])
    wait_for(auth.root, lambda: not auth.waiting)
    assert auth.note.winfo_ismapped()
    assert auth.note.cget("background") == theme.ERROR_BG
    assert auth.note.cget("text")
    assert password.value.get() == ""
    assert auth.auth_submit.instate(["disabled"])
