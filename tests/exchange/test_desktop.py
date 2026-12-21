"""Desktop workflows use disposable databases and real application services."""

import time

import pytest

tk = pytest.importorskip("tkinter")
ttk = pytest.importorskip("tkinter.ttk")

from secure_messaging.services.exchange import Exchange
from secure_messaging.ui.exchange_app import Demo, DesktopApp
from secure_messaging.ui.exchange_documents import save_new


def test_isolated_demo_directory_and_grants(tmp_path):
    real = Exchange(tmp_path / "real.sqlite3")
    real.accounts.bootstrap_admin("admin", "Admin", "test-sign-in")
    real.accounts.register("alice", "Real Alice", "test-sign-in")
    demo = Demo()
    try:
        x = demo.exchange
        admin, alice, bob = (demo.sessions[user].token for user in ("admin", "alice", "bob"))
        assert x.keys.lookup_public(bob, "Alice").algorithm == "RSA"
        assert x.keys.lookup_public(alice, "bob").algorithm == "ECC"
        assert x.keys.list_for_revocation(admin, "alice")[0].owner == "alice"
        assert x.accounts.roles_for_assignment(admin, "bob") == {"user"}
        assert "alice" in x.accounts.recipient_ids(bob)
        with pytest.raises(PermissionError):
            x.keys.list_for_revocation(alice, "bob")
        with pytest.raises(PermissionError):
            x.accounts.roles_for_assignment(bob, "admin")
        x.accounts.set_status(admin, "bob", False)
        assert "bob" not in x.accounts.recipient_ids(alice)
        with pytest.raises(PermissionError):
            x.keys.lookup_public(bob, "alice")
        assert real.accounts.login("alice", "test-sign-in").account.name == "Real Alice"
        sample = x.database.path
    finally:
        demo.close()
    assert not sample.exists()


def test_save_refuses_overwrite(tmp_path):
    path = tmp_path / "report.txt"
    save_new(path, b"verified")
    with pytest.raises(FileExistsError):
        save_new(path, b"other")
    assert path.read_bytes() == b"verified"


def controls(panel, kind):
    found = []
    for child in panel.winfo_children():
        if isinstance(child, kind):
            found.append(child)
        found.extend(controls(child, kind))
    return found


def click(panel, text):
    widget = next(btn for btn in controls(panel, tk.Button) if btn["text"] == text)
    widget.invoke()


def wait_for(app, condition):
    deadline = time.monotonic() + 15
    while not condition():
        assert time.monotonic() < deadline, "Desktop did not finish the action"
        app.root.update()
        time.sleep(0.01)
    app.root.update()


@pytest.fixture(scope="module")
def tk_root():
    root = tk.Tk()
    yield root
    root.destroy()


@pytest.fixture
def desktop(tmp_path, monkeypatch, tk_root):
    root = tk_root
    app = DesktopApp(root, tmp_path / "real.sqlite3")
    errors = []
    root.report_callback_exception = lambda kind, exc, tb: errors.append(exc.with_traceback(tb))
    monkeypatch.setattr("tkinter.messagebox.askyesno", lambda *a, **kw: True)
    try:
        yield app
    finally:
        app.pool.shutdown(wait=True)
        if app.demo:
            app.demo.close()
        for after_id in root.tk.call("after", "info"):
            root.after_cancel(after_id)
        for child in root.winfo_children():
            child.destroy()
    if errors:
        raise errors[0]


def test_demo_click_send_open_revoke(desktop, monkeypatch, tmp_path):
    app = desktop
    monkeypatch.setattr(
        "tkinter.simpledialog.askstring",
        lambda *args, **kwargs: pytest.fail("Demo prompted for a password"),
    )
    app.quick.invoke()
    wait_for(app, lambda: not app.waiting)
    alice, bob, admin = app.windows
    assert [w.page for w in app.windows] == ["send", "inbox", "audit"]
    assert "audit" not in bob.menu and "roles" in admin.menu
    assert controls(alice.body, ttk.Combobox)[0].get() == "bob"
    profile = controls(alice.body, ttk.Combobox)[1]
    assert profile.get() == "SHA-256"
    profile.set("SHA-384")
    note = "Chào Bob, tài liệu đã ký."
    box = controls(alice.body, tk.Text)[0]
    box.insert("1.0", note)
    click(alice.body, "Gửi tài liệu")
    wait_for(app, lambda: not alice.busy)
    assert "Đã gửi" in alice.status["text"] and "RSA-PSS-SHA384" in alice.status["text"]
    assert len(controls(bob.body, ttk.Treeview)[0].get_children()) == 1
    click(bob.body, "Mở tài liệu")
    wait_for(app, lambda: not bob.busy)
    assert controls(bob.body, tk.Text)[0].get("1.0", "end-1c") == note
    assert "Đã giải mã" in bob.status["text"]
    output = tmp_path / "new.txt"
    monkeypatch.setattr("tkinter.filedialog.asksaveasfilename", lambda **kw: str(output))
    click(bob.body, "Lưu tệp")
    wait_for(app, lambda: not bob.busy)
    assert output.read_bytes() == note.encode()
    audit = controls(admin.body, ttk.Treeview)[0]
    assert any("Nhận tài liệu" in audit.item(row, "values") for row in audit.get_children())
    for page in admin.menu:
        admin.show(page)
        app.root.update()
        assert admin.status["fg"] != "#a62329", page
    admin.show("revoke")
    click(admin.body, "Thu hồi phiên bản đã chọn")
    box.insert("1.0", note)
    click(alice.body, "Gửi tài liệu")
    wait_for(app, lambda: not alice.busy)
    assert "Gửi lỗi" in alice.status["text"]
    click(bob.body, "Mở tài liệu")
    wait_for(app, lambda: not bob.busy)
    assert "thu hồi" in bob.status["text"]
    assert not controls(bob.body, tk.Text)[0].get("1.0", "end-1c")
    alice.show("sent")
    assert len(controls(alice.body, ttk.Treeview)[0].get_children()) == 2
    for window in app.windows.copy():
        window.logout()
    assert not app.path.exists() and app.demo is None


def test_register_login_and_rotate_keys(desktop, monkeypatch):
    app = desktop
    for entry, value in zip(
        controls(app.form, ttk.Entry),
        ("admin", "Admin", "test-sign-in", "test-sign-in"),
        strict=True,
    ):
        entry.insert(0, value)
    click(app.form, "Tạo quản trị viên")
    wait_for(app, lambda: not app.waiting)
    assert not Exchange(app.path).accounts.needs_bootstrap()
    app.show_auth(True)
    for entry, value in zip(
        controls(app.form, ttk.Entry),
        ("owner", "Owner", "test-sign-in", "test-sign-in"),
        strict=True,
    ):
        entry.insert(0, value)
    click(app.form, "Tạo tài khoản")
    wait_for(app, lambda: not app.waiting)
    controls(app.form, ttk.Entry)[1].insert(0, "test-sign-in")
    click(app.form, "Đăng nhập")
    wait_for(app, lambda: not app.waiting)
    window = app.windows[0]
    assert window.page == "home" and not app.demo
    monkeypatch.setattr("tkinter.simpledialog.askstring", lambda *a, **kw: "sample-key")
    window.show("keys")
    click(window.body, "Tạo cặp khóa")
    wait_for(app, lambda: not window.busy)
    click(window.body, "Thay cặp khóa")
    wait_for(app, lambda: not window.busy)
    assert len(window.exchange.keys.list_own(window.token)) == 2
    window.show("account")
    click(window.body, "Đổi mật khẩu")
    assert window.page == "password"
    for entry, value in zip(
        controls(window.body, ttk.Entry),
        ("test-sign-in", "changed-password", "changed-password"),
        strict=True,
    ):
        entry.insert(0, value)
    click(window.body, "Đổi mật khẩu")
    wait_for(app, lambda: not app.windows)
    assert Exchange(app.path).accounts.login("owner", "changed-password").account.id == "owner"


def test_tool_pages_and_navigation(desktop, monkeypatch, tmp_path):
    app = desktop
    app.quick.invoke()
    wait_for(app, lambda: not app.waiting)
    alice, bob, _admin = app.windows
    assert {"encrypt", "decrypt", "sign", "verify", "public"} <= alice.menu.keys()
    assert "users" not in alice.menu and "password" not in alice.menu
    alice.navigation.trigger.invoke()
    app.root.update()
    assert alice.navigation.drawer
    alice.navigation.items["encrypt"][1].invoke()
    app.root.update()
    assert not alice.navigation.drawer
    assert alice.page == "encrypt"
    key = next(e for e in controls(alice.body, ttk.Entry) if not isinstance(e, ttk.Combobox)).get()
    assert len(key) == 64

    def editable(w):
        return next(t for t in controls(w.body, tk.Text) if t.cget("state") == "normal")

    def result(w):
        return next(t for t in controls(w.body, tk.Text) if t.cget("state") == "disabled").get(
            "1.0", "end-1c"
        )

    editable(alice).insert("1.0", "Tiếng Việt")
    app.root.update()
    click(alice.body, "Mã hóa")
    wait_for(app, lambda: not alice.busy)
    package = result(alice)
    assert "ciphertext" in package, alice.status["text"]
    bob.show("decrypt")
    controls(bob.body, ttk.Entry)[0].insert(0, key)
    editable(bob).insert("1.0", package)
    app.root.update()
    click(bob.body, "Giải mã")
    wait_for(app, lambda: not bob.busy)
    assert result(bob) == "Tiếng Việt", bob.status["text"]
    editable(bob).insert("end", "!")
    app.root.update()
    assert not result(bob)
    bob.show("public")
    click(bob.body, "Tra cứu")
    assert result(bob)
    click(bob.body, "Mã hóa")
    assert controls(bob.body, ttk.Combobox)[0].get() == "RSA hybrid"
    alice.show("sign")
    app.root.update()
    editable(alice).insert("1.0", "Đơn xin nghỉ")
    app.root.update()
    click(alice.body, "Ký số")
    wait_for(app, lambda: not alice.busy)
    assert "RSA-PSS" in result(alice), alice.status["text"]
    click(alice.body, "Chuyển sang xác minh")
    app.root.update()
    click(alice.body, "Xác minh")
    wait_for(app, lambda: not alice.busy)
    assert "Chữ ký hợp lệ" in alice.status["text"], alice.status["text"]
    editable(alice).insert("end", "!")
    app.root.update()
    assert "hợp lệ" not in alice.status["text"]
    click(alice.body, "Xác minh")
    wait_for(app, lambda: not alice.busy)
    assert "không hợp lệ" in alice.status["text"]
    alice.top.geometry("1120x720")
    app.root.update()
    assert not alice.compact and alice.navigation.side.winfo_ismapped()
    original = tmp_path / "input.bin"
    original.write_bytes(bytes(range(256)) * 200)
    encrypted = tmp_path / "encrypted.json"
    recovered = tmp_path / "output.bin"
    paths = iter([original, encrypted])
    dest = iter([encrypted, recovered])
    monkeypatch.setattr("tkinter.filedialog.askopenfilename", lambda **kw: str(next(paths)))
    monkeypatch.setattr("tkinter.filedialog.asksaveasfilename", lambda **kw: str(next(dest)))
    click(bob.body, "Chọn tệp")
    app.root.update()
    click(bob.body, "Mã hóa")
    wait_for(app, lambda: not bob.busy)
    click(bob.body, "Lưu tệp")
    wait_for(app, lambda: not bob.busy)
    assert encrypted.exists(), bob.status["text"]
    alice.show("decrypt")
    click(alice.body, "Chọn tệp")
    app.root.update()
    click(alice.body, "Giải mã")
    wait_for(app, lambda: not alice.busy)
    click(alice.body, "Lưu tệp")
    wait_for(app, lambda: not alice.busy)
    assert recovered.read_bytes() == original.read_bytes()
    for win in app.windows.copy():
        win.logout()
