"""Desktop workflows use disposable databases and real application services."""

import gc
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
    widget = next(btn for btn in controls(panel, (tk.Button, ttk.Button, ttk.Radiobutton)) if btn["text"] == text)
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
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        if "display" in str(exc).lower():
            pytest.skip(f"No Tk display: {exc}")
        raise
    yield root
    root.destroy()


@pytest.fixture
def desktop(tmp_path, monkeypatch, tk_root):
    # Finalize cycles from the previous workspace on Tk's thread, before
    # any background read in the next test can collect its images or variables.
    gc.collect()
    root = tk_root
    app = DesktopApp(root, tmp_path / "real.sqlite3")
    errors = []
    root.report_callback_exception = lambda kind, exc, tb: errors.append(exc.with_traceback(tb))
    monkeypatch.setattr("tkinter.messagebox.askyesno", lambda *a, **kw: True)
    try:
        yield app
    finally:
        app.pool.shutdown(wait=True)
        for window in app.windows.copy():
            if not window.closed and window.top.winfo_exists():
                window.dispose()
        if app.demo:
            app.demo.close()
        for child in root.winfo_children():
            child.destroy()
        for after_id in root.tk.call("after", "info"):
            root.after_cancel(after_id)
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
    assert all(isinstance(window.top, tk.Toplevel) for window in app.windows)
    assert len({window.top.winfo_id() for window in app.windows}) == 3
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


def test_admin_entry_is_separate_and_uses_rbac(desktop):
    app = desktop

    def button_for(text):
        return next(
            btn for btn in controls(app.form, (tk.Button, ttk.Button)) if btn["text"] == text
        )

    def enter_credentials(account, secret):
        for entry, value in zip(controls(app.form, ttk.Entry), (account, secret), strict=True):
            entry.delete(0, tk.END)
            entry.insert(0, value)

    assert button_for("Đăng nhập").instate(["disabled"])
    assert button_for("Chưa có tài khoản? Đăng ký").instate(["disabled"])
    assert len(controls(app.form, ttk.Entry)) == 2
    assert not app.path.exists()

    click(app.form, "Dành cho quản trị viên")
    assert len(controls(app.form, ttk.Entry)) == 4
    click(app.form, "Quay lại đăng nhập")
    assert not app.path.exists()

    exchange = Exchange(app.path)
    exchange.accounts.bootstrap_admin("admin", "Admin", "test-sign-in")
    exchange.accounts.register("alice", "Alice", "test-sign-in")
    click(app.form, "Dành cho quản trị viên")
    assert len(controls(app.form, ttk.Entry)) == 2
    enter_credentials("alice", "test-sign-in")
    click(app.form, "Đăng nhập quản trị viên")
    wait_for(app, lambda: not app.waiting)
    assert not app.windows
    assert "không có vai trò Quản trị viên" in app.note["text"]
    with exchange.database.transaction() as connection:
        assert connection.execute("SELECT COUNT(*) FROM session").fetchone()[0] == 0

    enter_credentials("admin", "test-sign-in")
    click(app.form, "Đăng nhập quản trị viên")
    wait_for(app, lambda: not app.waiting)
    assert len(app.windows) == 1 and "roles" in app.windows[0].menu
    app.windows[0].logout()
    wait_for(app, lambda: not app.windows)
    assert button_for("Đăng nhập").instate(["disabled"])
    assert button_for("Chưa có tài khoản? Đăng ký").instate(["!disabled"])


def test_register_login_and_rotate_keys(desktop, monkeypatch):
    app = desktop
    click(app.form, "Dành cho quản trị viên")
    for entry, value in zip(
        controls(app.form, ttk.Entry),
        ("admin", "Admin", "test-sign-in", "test-sign-in"),
        strict=True,
    ):
        entry.insert(0, value)
    click(app.form, "Tạo quản trị viên")
    wait_for(app, lambda: not app.waiting)
    assert not Exchange(app.path).accounts.needs_bootstrap()
    assert "Đã tạo quản trị viên" in app.note["text"]
    assert len(controls(app.form, ttk.Entry)) == 2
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

    from secure_messaging.ui.components import QuickActionButton

    shortcuts = controls(window.body, QuickActionButton)
    assert [item.cget("text").splitlines()[0] for item in shortcuts] == [
        "Hộp thư đến", "Ký số", "Xác minh"
    ]
    style = ttk.Style(app.root)
    kind = shortcuts[0].cget("style")
    idle = style.lookup(kind, "background")
    hover = style.lookup(kind, "background", ("active",))
    pressed = style.lookup(kind, "background", ("active", "pressed"))
    assert len({idle, hover, pressed}) == 3
    assert style.lookup(kind, "background", ("pressed",)) == idle
    assert style.lookup(kind, "bordercolor") == style.lookup(kind, "bordercolor", ("focus",))
    assert idle != style.lookup(kind, "background", ("focus",))
    inbox = shortcuts[0]
    app.root.update()
    inbox.event_generate("<Enter>", x=8, y=8)
    inbox.event_generate("<ButtonPress-1>", x=8, y=8)
    assert inbox.instate(("pressed",))
    assert window.page == "home"
    inbox.event_generate("<Leave>", x=-1, y=8)
    inbox.event_generate("<ButtonRelease-1>", x=-1, y=8)
    assert window.page == "home"
    inbox.event_generate("<Enter>", x=8, y=8)
    inbox.event_generate("<ButtonPress-1>", x=8, y=8)
    assert window.page == "home"
    inbox.event_generate("<ButtonRelease-1>", x=8, y=8)
    assert window.page == "inbox"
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


def editable(w):
    return next(t for t in controls(w.body, tk.Text) if t.cget("state") == "normal")


def result(w):
    return next(t for t in controls(w.body, tk.Text) if t.cget("state") == "disabled").get(
        "1.0", "end-1c"
    )


def test_real_account_standalone_tools(desktop, monkeypatch):
    app = desktop
    x = Exchange(app.path)
    x.accounts.bootstrap_admin("admin", "Admin", "test-sign-in")
    x.accounts.register("alice", "Alice", "test-sign-in")
    session = x.accounts.login("alice", "test-sign-in")
    password = "test-key-password"
    x.keys.generate(session.token, "ECC", password.encode(), password.encode())
    app.open_workspace(x, session)
    (w,) = app.windows
    assert not w.sample and w.secret is None
    assert {"encrypt", "decrypt", "sign", "verify"} <= w.navigation.items.keys()
    assert not {"public", "users", "roles", "revoke", "audit"} & w.menu.keys()

    def submit(label):
        app.root.update()
        click(w.body, label)
        wait_for(app, lambda: not w.busy)

    message = "Tài liệu độc lập"
    w.navigation.items["encrypt"][1].invoke()
    controls(w.body, ttk.Combobox)[0].set("ECC · ECIES")
    editable(w).insert("1.0", message)
    submit("Mã hóa")
    package = result(w)
    assert "ciphertext" in package, w.status["text"]

    w.navigation.items["decrypt"][1].invoke()
    secret = controls(w.body, ttk.Entry)[0]
    secret.insert(0, password)
    editable(w).insert("1.0", package)
    submit("Giải mã")
    assert result(w) == message, w.status["text"]

    w.navigation.items["sign"][1].invoke()
    assert secret.get() == ""
    monkeypatch.setattr("tkinter.simpledialog.askstring", lambda *a, **kw: password)
    editable(w).insert("1.0", message)
    submit("Ký số")
    assert "ECDSA" in result(w), w.status["text"]
    click(w.body, "Chuyển sang xác minh")
    assert w.page == "verify"
    submit("Xác minh")
    assert "Chữ ký hợp lệ" in w.status["text"], w.status["text"]
    assert not x.documents.list_inbox(w.token) and not x.documents.list_sent(w.token)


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
    from secure_messaging.ui import theme
    from secure_messaging.ui.components import SubtleActionButton

    actions = controls(alice.body, SubtleActionButton)
    assert sorted(action.cget("text") for action in actions) == ["Chọn tệp", "Mở JSON", "Xóa", "Xóa"]
    style = ttk.Style(app.root)
    for action in actions:
        kind = action.cget("style")
        assert style.lookup(kind, "background", ("active", "pressed")) == (
            theme.COLORS["quick_pressed"]
        )
        assert style.lookup(kind, "foreground", ("active", "pressed")) == (
            theme.COLORS["quick_text"]
        )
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
    nav = alice.navigation
    style_name = str(nav.items["verify"][1]["style"])
    assert style_name == "NavSelected.TButton"
    style = ttk.Style(app.root)
    assert "Button.focus" not in repr(style.layout(style_name))
    assert style.lookup(style_name, "bordercolor", ("focus",)) == style.lookup(
        style_name, "bordercolor", ()
    )
    nav.toggle_collapse()
    assert str(nav.items["verify"][1]["style"]) == "NavIconSelected.TButton"
    assert nav.items["encrypt"][1]["text"] != nav.items["decrypt"][1]["text"]
    nav.toggle_collapse()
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


def test_sign_page_file_states(desktop, monkeypatch, tmp_path):
    """Exercise the redesigned widgets against the real signing service."""
    from hashlib import sha256

    from secure_messaging.ui import sign_page

    app = desktop
    app.quick.invoke()
    wait_for(app, lambda: not app.waiting)
    alice = app.windows[0]
    pages = []
    cls = sign_page.SignPage

    def create_page(*args):
        page = cls(*args)
        pages.append(page)
        return page

    monkeypatch.setattr(sign_page, "SignPage", create_page)
    alice.show("sign")
    app.root.update()
    (page,) = pages
    assert page.sign.instate(["disabled"])
    assert all(btn.instate(["disabled"]) for btn in (page.copy, page.save))
    assert page.empty.winfo_ismapped()
    page._shortcut(None)
    app.root.update()
    assert page.input_error.winfo_ismapped()
    alice.top.geometry("780x650")
    app.root.update()
    page._layout()
    assert page.result_card.grid_info()["row"] == 1
    alice.top.geometry("1200x760")
    app.root.update()
    page._layout()
    assert page.result_card.grid_info()["column"] == 1

    page.tab_file.invoke()
    original = tmp_path / "tai-lieu-\u0111\u00e3-k\u00fd.txt"
    original.write_bytes(b"sample file")
    monkeypatch.setattr("tkinter.filedialog.askopenfilename", lambda **kw: str(original))
    page.choose.invoke()
    wait_for(app, lambda: not alice.busy and not page.operation)
    assert page.file == original
    assert page.file_hash == sha256(original.read_bytes()).hexdigest()
    assert page.sign.instate(["!disabled"])
    original.write_bytes(b"changed after preview")
    page.sign.invoke()
    assert page.operation == "sign" and page.sign.instate(["disabled"])
    wait_for(app, lambda: not alice.busy and not page.operation)
    assert page.signature is None and page.input_error.winfo_ismapped()
    page.choose.invoke()
    wait_for(app, lambda: not alice.busy and not page.operation)
    assert page._shortcut(None) == "break"
    wait_for(app, lambda: not alice.busy and not page.operation)
    assert page.signature and page.json.tag_ranges("key")
    assert "RSA-PSS" in page.meta.cget("text")
    assert all(btn.instate(["!disabled"]) for btn in (page.copy, page.save))
    page.copy.invoke()
    assert alice.top.clipboard_get() == page.signature
    output = tmp_path / "signature.json"
    monkeypatch.setattr("tkinter.filedialog.asksaveasfilename", lambda **kw: str(output))
    page.save.invoke()
    wait_for(app, lambda: not alice.busy and not page.operation)
    assert output.read_text(encoding="utf-8") == page.signature
    page.forward.invoke()
    assert alice.page == "verify"
    click(alice.body, "X\u00e1c minh")
    wait_for(app, lambda: not alice.busy)
    assert "Ch\u1eef k\u00fd h\u1ee3p l\u1ec7" in alice.status["text"]
    for window in app.windows.copy():
        window.logout()


def test_login_entry_keeps_font_and_mask_through_focus_and_error(desktop):
    from secure_messaging.ui import theme
    from secure_messaging.ui.components import LabeledEntry

    click(desktop.form, "Dành cho quản trị viên")
    account, name, password, confirmation = controls(desktop.form, LabeledEntry)
    parts = tuple(str(value) for value in password.entry.tk.splitlist(password.entry["font"]))
    assert parts == tuple(map(str, theme.FONTS["entry"]))
    password.value.set("pass-test")
    assert password.entry["show"] == "•"
    password.toggle.invoke()
    assert password.entry["show"] == "" and password.value.get() == "pass-test"
    assert password.entry["font"] == account.entry["font"]
    password.hide_password()
    assert password.entry["show"] == "•"
    account.value.set("sample")
    name.value.set("Sample")
    confirmation.value.set("not-the-same")
    click(desktop.form, "Tạo quản trị viên")
    assert confirmation.error.cget("text") == "Hai mật khẩu chưa khớp."
    for state in ("focus", "!focus", "disabled", "!disabled"):
        confirmation.entry.state([state])
        assert confirmation.entry["font"] == password.entry["font"]
    assert not desktop.path.exists()


def test_login_text_appearance_survives_real_tab_with_selection(desktop):
    from secure_messaging.ui.components import LabeledEntry

    root = desktop.root
    account, password = controls(desktop.form, LabeledEntry)
    entry = account.entry
    style = ttk.Style(root)
    account.value.set("mau-ABC123")
    password.value.set("password-test")
    entry.focus_force()
    root.update()
    assert root.focus_get() == entry
    entry.selection_range(1, 5)
    assert entry.selection_present()

    def ink_and_metrics():
        name = entry.cget("style") or "TEntry"
        effective = {
            attribute: style.lookup(name, attribute, entry.state())
            for attribute in (
                "foreground",
                "fieldbackground",
                "selectforeground",
                "selectbackground",
            )
        }
        font = entry.tk.call("font", "actual", entry.cget("font"), "-displayof", str(entry))
        metrics = tuple(entry.index(f"@{x}") for x in range(0, 164, 4))
        return effective, font, metrics

    focused = ink_and_metrics()
    assert entry.instate(["focus"])
    entry.event_generate("<Tab>")
    root.update()
    assert root.focus_get() == password.entry
    assert entry.instate(["!focus"])
    assert not entry.selection_present()
    assert not password.entry.selection_present()
    password.entry.event_generate("<<SelectAll>>")
    root.update()
    assert password.entry.selection_present()
    password.entry.event_generate("<Shift-Tab>")
    root.update()
    assert root.focus_get() == entry
    assert not entry.selection_present()
    assert not password.entry.selection_present()
    assert ink_and_metrics() == focused
    password.entry.event_generate("<Button-1>", x=15, y=13)
    password.entry.event_generate("<ButtonRelease-1>", x=15, y=13)
    root.update()
    assert root.focus_get() == password.entry
    assert not entry.selection_present()
    account.set_error("Nhập mã tài khoản.")
    root.update()
    assert ink_and_metrics() == focused


def test_windows_ime_composition_uses_editor_font(desktop):
    import sys
    from ctypes import byref, c_void_p, wintypes

    from secure_messaging.ui.components import LabeledEntry
    from secure_messaging.ui.win_ime import _functions, _LogFont

    if sys.platform != "win32":
        pytest.skip("Windows IME")
    from ctypes import WinDLL

    account, _ = controls(desktop.form, LabeledEntry)
    entry = account.entry
    entry.focus_force()
    desktop.root.update()
    account.value.set("Mẫu tiếng Việt")
    get_context, _, release = _functions()
    handle = entry.winfo_id()
    context = get_context(handle)
    if not context:
        pytest.skip("No Windows input-method context on this display")
    try:
        read = WinDLL("imm32").ImmGetCompositionFontW
        read.argtypes = (c_void_p, c_void_p)
        read.restype = wintypes.BOOL
        font = _LogFont()
        assert read(context, byref(font))
        assert font.family == "Segoe UI" and font.weight == 400
        assert font.height == -round(entry.winfo_fpixels("11p"))
        assert account.value.get() == "Mẫu tiếng Việt"
    finally:
        release(handle, context)


def test_minimal_auth_remains_usable_in_short_window(desktop):
    from secure_messaging.ui.components import PrimaryButton

    desktop.root.geometry("462x475")
    desktop.root.update()
    (primary,) = controls(desktop.form, PrimaryButton)
    assert primary["text"] == "Đăng nhập"
    assert desktop.form.winfo_width() <= desktop.auth_area.canvas.winfo_width()
    click(desktop.form, "Dành cho quản trị viên")
    desktop.root.update()
    (primary,) = controls(desktop.form, PrimaryButton)
    assert primary["text"] == "Tạo quản trị viên"
    if desktop.auth_area.panel.winfo_reqheight() > desktop.auth_area.canvas.winfo_height():
        assert desktop.auth_area.bar.winfo_ismapped()
    desktop.auth_area.canvas.yview_moveto(1)
    desktop.root.update()
    bottom = desktop.auth_area.canvas.winfo_rooty() + desktop.auth_area.canvas.winfo_height()
    assert primary.winfo_rooty() + primary.winfo_height() <= bottom


def test_scrollbars_hide_when_empty_and_reappear_for_overflow(desktop):
    from secure_messaging.ui.exchange_widgets import Table

    root = desktop.root
    table_root = tk.Toplevel(root)
    table_root.geometry("510x235")
    table = Table(table_root, [("Cột A", 214), ("Cột B", 210)], "Không có dữ liệu", height=3)
    try:
        root.update()
        assert not table.ybar.winfo_ismapped()
        assert not table.xbar.winfo_ismapped()
        table.fill([(str(i), i, ("A", "B"), "") for i in range(20)])
        table_root.geometry("340x235")
        root.update()
        assert table.ybar.winfo_ismapped() and table.xbar.winfo_ismapped()
        assert table.xbar.cget("style") == "Thin.Horizontal.TScrollbar"
        table.view.xview_moveto(1)
        table.view.yview_moveto(1)
        root.update()
        assert table.view.xview()[0] > 0 and table.view.yview()[0] > 0
        table_root.geometry("510x235")
        table.fill([])
        root.update()
        assert not table.ybar.winfo_ismapped()
        assert not table.xbar.winfo_ismapped()
    finally:
        table_root.destroy()


def test_login_real_fullscreen_can_exit_with_escape(desktop):
    root = desktop.root
    root.focus_force()
    root.update()
    assert not root.tk.getboolean(root.attributes("-fullscreen"))
    root.event_generate("<F11>")
    root.update()
    assert root.tk.getboolean(root.attributes("-fullscreen"))
    root.event_generate("<Escape>")
    root.update()
    assert not root.tk.getboolean(root.attributes("-fullscreen"))


def test_desktop_can_start_maximized_without_fullscreen(desktop):
    import sys

    if sys.platform != "win32":
        pytest.skip("Windows window state")
    desktop.maximize_default = True
    root = desktop.root
    desktop._apply_window_mode(root)
    root.update()
    assert root.state() == "zoomed"
    assert not root.tk.getboolean(root.attributes("-fullscreen"))
    root.state("normal")


def test_real_login_and_logout_reuse_visible_window(desktop):
    app = desktop
    root = app.root
    exchange = Exchange(app.path)
    exchange.accounts.bootstrap_admin("owner", "Owner", "test-sign-in")
    app.show_auth(account="owner")
    root.update()
    hwnd = root.winfo_id()
    transitions = []
    binding = {
        kind: root.bind(
            kind,
            lambda event: transitions.append(event.type) if event.widget is root else None,
            add="+",
        )
        for kind in ("<Map>", "<Unmap>")
    }
    try:
        for _ in range(2):
            controls(app.form, ttk.Entry)[1].insert(0, "test-sign-in")
            click(app.form, "Đăng nhập")
            wait_for(app, lambda: not app.waiting)
            (window,) = app.windows
            assert window.top is root and root.winfo_ismapped() and root.winfo_id() == hwnd
            assert not any(isinstance(child, tk.Toplevel) for child in root.winfo_children())
            handlers = list(window._bindings)
            window.logout()
            root.update()
            assert not app.windows and window.token is None and not window._scheduled
            assert root.winfo_ismapped() and root.winfo_id() == hwnd
            assert all(handler not in root.bind(sequence) for sequence, handler in handlers)
            assert root.protocol("WM_DELETE_WINDOW")
            app.show_auth(account="owner")
        assert not transitions
    finally:
        for kind, token in binding.items():
            root.unbind(kind, token)


def test_auth_buttons_use_keyboard_focus_and_keep_keyboard_action(desktop):
    app = desktop
    style = ttk.Style(app.root)
    register = next(
        item for item in controls(app.form, ttk.Button) if item.cget("text") == "Chưa có tài khoản? Đăng ký"
    )
    kind = register.cget("style")
    assert "Button.focus" not in repr(style.layout(kind))
    assert style.lookup(kind, "bordercolor", ("focus",)) == style.lookup(kind, "bordercolor", ())
    assert style.lookup(kind, "background", ("focus",)) != style.lookup(kind, "background", ())
    admin = next(
        item
        for item in controls(app.form, ttk.Button)
        if item.cget("text") == "Dành cho quản trị viên"
    )
    admin.focus_force()
    app.root.update()
    admin.event_generate("<<TraverseIn>>")
    app.root.update()
    assert str(admin.cget("style")).startswith("Keyboard.")
    assert style.lookup(admin.cget("style"), "borderwidth") == 2
    admin.event_generate("<Return>")
    app.root.update()
    assert any(item.cget("text") == "Tạo quản trị viên" for item in controls(app.form, ttk.Button))

def test_send_offers_create_key_only_when_sender_has_no_personal_key(desktop):
    app = desktop
    exchange = Exchange(app.path)
    exchange.accounts.bootstrap_admin("admin", "Admin", "test-sign-in")
    exchange.accounts.register("owner", "Owner", "test-sign-in")
    session = exchange.accounts.login("owner", "test-sign-in")
    app.open_workspace(exchange, session, "send")
    window = app.windows[0]
    app.root.update()

    def controls_named(text):
        return [item for item in controls(window.body, ttk.Button) if item.cget("text") == text]

    assert controls_named("Tạo khóa cá nhân")[0].winfo_ismapped()
    assert controls_named("Gửi tài liệu")[0].instate(("disabled",))
    digest = controls(window.body, ttk.Combobox)[1]
    assert digest.instate(("disabled",)) and not digest.get()
    click(window.body, "Tạo khóa cá nhân")
    assert window.page == "keys"

    password = b"disposable-key-password"
    exchange.keys.generate(session.token, "RSA", password, password)
    window.show("send")
    app.root.update()
    assert not controls_named("Tạo khóa cá nhân")[0].winfo_ismapped()
    assert not controls_named("Gửi tài liệu")[0].instate(("disabled",))
    digest = controls(window.body, ttk.Combobox)[1]
    assert tuple(digest.cget("values")) == ("SHA-256", "SHA-384", "SHA-512")

def test_navigation_reuses_pages_without_retaining_input(desktop, monkeypatch):
    app = desktop
    x = Exchange(app.path)
    x.accounts.bootstrap_admin("admin", "Admin", "test-sign-in")
    x.accounts.register("alice", "Alice", "test-sign-in")
    session = x.accounts.login("admin", "test-sign-in")
    counts = {"inbox": 0, "sent": 0, "audit": 0}

    def count(method, key):
        def call(*args, **kwargs):
            counts[key] += 1
            return method(*args, **kwargs)

        return call

    monkeypatch.setattr(x.documents, "list_sent", count(x.documents.list_sent, "sent"))
    monkeypatch.setattr(x.documents, "list_inbox", count(x.documents.list_inbox, "inbox"))
    monkeypatch.setattr(x.audit, "read_all", count(x.audit.read_all, "audit"))
    app.open_workspace(x, session)
    w = app.windows[0]
    assert (w.accounts, w.documents, w.key_service, w.audit) == (
        x.accounts, x.documents, x.keys, x.audit
    )
    home = w.body
    assert counts == {"inbox": 1, "sent": 1, "audit": 0}
    w.show("home")
    assert w.body is home and counts["sent"] == 1
    w.reload_page()
    assert counts["sent"] == 2

    w.show("send")
    send = w.body
    draft = controls(send, tk.Text)[0]
    draft.insert("1.0", "temporary draft")
    w.show("send")
    assert draft.get("1.0", "end-1c") == "temporary draft"
    w.show("inbox")
    inbox = w.body
    assert draft.get("1.0", "end-1c") == ""
    assert counts["inbox"] == 3
    w.show("inbox")
    assert counts["inbox"] == 3
    w.reload_page()
    assert counts["inbox"] == 4
    w.show("send")
    assert w.body is send
    w.show("inbox")
    assert w.body is inbox and counts["inbox"] == 5

    assert {"encrypt", "decrypt", "sign", "verify"} <= w.menu.keys()
    assert "public" not in w.menu
    w.tools.open("public", owner="alice")
    assert w.page == "inbox" and w.body is inbox and not w.tools.prefill

    w.show("password")
    password = w.body
    secret = controls(password, ttk.Entry)[0]
    secret.insert(0, "temporary secret")
    click(password, "Hiện")
    assert secret.cget("show") == ""
    w.show("home")
    assert secret.get() == "" and secret.cget("show") == "•"

    assert len(w.menu) == 15
    for page in w.menu:
        w.show(page)
    frames = {page: entry[0] for page, entry in w._pages.items()}
    assert set(frames) == set(w.menu)
    for _ in range(3):
        for page in w.menu:
            w.show(page)
            assert w.body is frames[page] and w.area.panel is w.body
        assert len(w.area.canvas.winfo_children()) == len(frames) + 1
    assert counts["audit"] == 4
    w.logout()
    assert not app.windows and not w._pages
    assert all(not frame.winfo_exists() for frame in frames.values())

    app.open_workspace(x, x.accounts.login("alice", "test-sign-in"))
    other = app.windows[0]
    assert set(other._pages) == {"home"} and "users" not in other.menu
    other.show("users")
    assert set(other._pages) == {"home"}
    other.show("keys")
    other.show("home")
    monkeypatch.setattr("tkinter.messagebox.showwarning", lambda *args, **kwargs: None)
    x.accounts.logout(other.token)
    other.show("keys")
    assert not other._pages and not app.windows


def test_navigation_drops_background_result_after_leaving(desktop, monkeypatch):
    from threading import Event, current_thread, main_thread

    app = desktop
    x = Exchange(app.path)
    x.accounts.bootstrap_admin("admin", "Admin", "test-sign-in")
    session = x.accounts.login("admin", "test-sign-in")
    app.open_workspace(x, session)
    w = app.windows[0]
    started, release, returned, settled = Event(), Event(), Event(), Event()
    failures = []

    def slow_read(token):
        if current_thread() is main_thread() or token != session.token:
            failures.append("Read did not use the current session in a worker")
        started.set()
        if not release.wait(8):
            failures.append("Timed out waiting for the page switch")
        returned.set()
        return []

    monkeypatch.setattr(x.documents, "list_sent", slow_read)
    try:
        w.navigate("sent")
        assert w.area.panel is w.body
        assert w.status.cget("text") == "Đang tải…"
        wait_for(app, started.is_set)
        w.navigate("account")
        w.notice("Giữ trạng thái trang mới")
        release.set()
        wait_for(app, returned.is_set)
        app.root.after(160, settled.set)
        wait_for(app, settled.is_set)
        assert w.page == "account"
        assert w.status.cget("text") == "Giữ trạng thái trang mới"
        assert failures == []
    finally:
        release.set()


def test_logout_storage_failure_clears_local_session(desktop, monkeypatch):
    from secure_messaging.infrastructure.exceptions import CryptoException

    app = desktop
    x = Exchange(app.path)
    x.accounts.bootstrap_admin("admin", "Admin", "test-sign-in")
    session = x.accounts.login("admin", "test-sign-in")
    app.open_workspace(x, session)
    window = app.windows[0]
    window.show("send")
    warnings = []

    def unavailable(token):
        assert token == session.token
        raise CryptoException("storage unavailable")

    monkeypatch.setattr(x.accounts, "logout", unavailable)
    monkeypatch.setattr("tkinter.messagebox.showwarning", lambda *args, **kw: warnings.append(args))
    window.logout()
    assert window.closed and window.token is None and window.secret is None
    assert not window._pages and not app.windows
    assert warnings and "Chưa xác nhận" in warnings[0][1]
    assert x.accounts.validate_session(session.token).id == "admin"


def test_demo_verification_reuses_page_and_clears_input(desktop):
    app = desktop
    app.quick.invoke()
    wait_for(app, lambda: not app.waiting)
    w = app.windows[0]
    w.tools.open("verify", value="temporary plaintext", signature="temporary signature")
    verify = w.body
    fields = controls(verify, tk.Text)
    assert fields[0].get("1.0", "end-1c") == "temporary plaintext"
    w.show("home")
    assert all(field.get("1.0", "end-1c") == "" for field in fields)
    w.tools.open("verify", value="different plaintext", signature="different signature")
    assert w.body is verify and fields[0].get("1.0", "end-1c") == "different plaintext"

    for window in app.windows.copy():
        window.logout()
