"""The detached verification screen reports the real service outcome."""

import base64
import tkinter as tk
from hashlib import sha256
from time import monotonic, sleep
from tkinter import ttk

import pytest

from secure_messaging.ui import theme
from secure_messaging.ui.exchange_app import Demo, DesktopApp


def walk(parent, kind):
    for child in parent.winfo_children():
        if isinstance(child, kind):
            yield child
        yield from walk(child, kind)


def wait_for(root, ready):
    until = monotonic() + 15
    while not ready():
        assert monotonic() < until, "Timed out waiting for Tk callback"
        root.update()
        sleep(0.01)
    root.update()


@pytest.fixture(scope="module")
def verification_root():
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        if "display" in str(exc).lower():
            pytest.skip(f"No Tk display: {exc}")
        raise
    yield root
    root.destroy()


@pytest.fixture
def verification(verification_root, tmp_path):
    root = verification_root
    app = DesktopApp(root, tmp_path / "verification-ui.sqlite3")
    errors = []
    root.report_callback_exception = lambda cls, exc, tb: errors.append(exc.with_traceback(tb))
    demo = Demo()
    try:
        app.open_demo(demo)
        alice, bob, _admin = app.windows
        content = "Tài liệu kiểm thử"
        sig = alice.exchange.tools.sign(alice.token, content.encode(), alice.secret)
        public = alice.exchange.keys.list_own(alice.token)[0].public_der
        bob.top.geometry("1180x820")
        root.update()
        yield root, bob, content, sig, public
        assert not errors
    finally:
        app.pool.shutdown(wait=True)
        for child in root.winfo_children():
            child.destroy()
        for after_id in root.tk.call("after", "info"):
            root.after_cancel(after_id)
        demo.close()


def labels(window):
    return {str(item.cget("text")): item for item in walk(window.body, tk.Label)}


def submit(root, window):
    button = next(item for item in walk(window.body, ttk.Button) if item.cget("text") == "Xác minh")
    button.invoke()
    assert window.busy and button.instate(("disabled",))
    assert labels(window)["…  Đang xác minh"]
    wait_for(root, lambda: not window.busy)
    assert button.instate(("!disabled",))


def test_verifies_original_and_invalidates_result_when_content_changes(verification):
    root, window, content, sig, public = verification
    window.tools.open("verify", value=content, signature=sig)
    root.update()
    assert labels(window)["○  Chưa xác minh"]
    submit(root, window)
    assert labels(window)["✓  Chữ ký hợp lệ"].cget("bg") == theme.STATUS_BG
    assert labels(window)["Người ký: alice"]
    short = sha256(public).hexdigest()[:8]
    assert any(f"{short[:4]}:{short[4:]}" in message for message in labels(window))

    source, _signature = list(walk(window.body, tk.Text))
    source.insert("end", " đã sửa")
    root.update()
    assert "✓  Chữ ký hợp lệ" not in labels(window)
    assert "Người ký: alice" not in labels(window)
    submit(root, window)
    assert labels(window)["✕  Chữ ký không hợp lệ"].cget("bg") == theme.ERROR_BG
    assert any("không khớp" in message for message in labels(window))


def test_external_key_result_does_not_assert_signer_identity(verification):
    root, window, content, sig, public = verification
    window.tools.open(
        "verify", value=content, signature=sig, public=base64.b64encode(public).decode()
    )
    root.update()
    submit(root, window)
    assert labels(window)["✓  Chữ ký hợp lệ"].cget("bg") == theme.STATUS_BG
    assert any("Chưa xác thực danh tính" in message for message in labels(window))
    assert not any(message.startswith("Người ký:") for message in labels(window))
