"""State and shortcuts of the inbox, using only disposable accounts."""

import tkinter as tk
from tkinter import ttk

import pytest
import test_desktop
from test_desktop import controls, wait_for

from secure_messaging.infrastructure.exceptions import CryptoException
from secure_messaging.services.exchange import Exchange

desktop, tk_root = test_desktop.desktop, test_desktop.tk_root
PASSWORD = "disposable-inbox-key"


@pytest.fixture(autouse=True)
def hidden(tk_root):
    tk_root.attributes("-alpha", 0)


@pytest.fixture
def inbox(desktop, monkeypatch):
    app = desktop
    x = Exchange(app.path)
    x.accounts.bootstrap_admin("alice", "Alice", PASSWORD)
    x.accounts.register("bob", "Bob", PASSWORD)
    alice, bob = (x.accounts.login(owner, PASSWORD) for owner in ("alice", "bob"))
    for user in (alice, bob):
        x.keys.generate(user.token, "ECC", PASSWORD.encode(), PASSWORD.encode())
    app.open_workspace(x, bob, "inbox")
    window = app.windows[0]
    app.root.update()
    monkeypatch.setattr("tkinter.simpledialog.askstring", lambda *_a, **_kw: PASSWORD)

    def deliver(text):
        result = x.documents.send(alice.token, "bob", "note.txt", text.encode(), PASSWORD.encode())
        assert result.status == "SENT"
        window.sync()
        app.root.update()
        return result.id

    buttons = {b.cget("text"): b for b in controls(window.body, ttk.Button)}
    (tree,) = controls(window.body, ttk.Treeview)
    (preview,) = controls(window.body, tk.Text)
    return window, deliver, tree, buttons["Mở tài liệu"], buttons["Lưu tệp"], preview


def test_selection_and_refresh_clear_only_stale_documents(inbox, monkeypatch):
    w, deliver, tree, opened, save, preview = inbox
    assert opened.instate(["disabled"]) and save.instate(["disabled"])
    first = deliver("first")
    assert opened.instate(["!disabled"]) and save.instate(["disabled"])
    tree.selection_remove(first)
    w.top.update()
    assert opened.instate(["disabled"])
    tree.selection_set(first)
    w.top.update()
    opened.invoke()
    assert w.busy and opened.instate(["disabled"])
    wait_for(w.app, lambda: not w.busy)
    second = deliver("second")
    assert tree.selection() == (first,) and preview.get("1.0", "end-1c") == "first"
    assert save.instate(["!disabled"])
    tree.selection_set(second)
    w.top.update()
    assert not preview.get("1.0", "end-1c") and save.instate(["disabled"])
    opened.invoke()
    tree.selection_set(first)
    wait_for(w.app, lambda: not w.busy)
    assert not preview.get("1.0", "end-1c") and save.instate(["disabled"])
    assert opened.instate(["!disabled"])

    def unavailable(_token):
        raise CryptoException("Không tải được danh sách.")

    with monkeypatch.context() as patch:
        patch.setattr(w.documents, "list_inbox", unavailable)
        w.reload_page()
        assert not tree.get_children() and opened.instate(["disabled"])
    w.show("account")
    w.navigate("inbox")
    assert opened.instate(["disabled"])
    wait_for(w.app, lambda: bool(tree.get_children()))
    assert opened.instate(["!disabled"])
    w.show("account")
    assert opened.instate(["disabled"]) and not tree.get_children()


def test_shortcuts_and_retry_after_key_error(inbox, monkeypatch, tmp_path):
    w, deliver, tree, opened, save, preview = inbox
    row = deliver("verified text")
    prompts = []

    def password(*_args, **_kwargs):
        prompts.append(True)
        return PASSWORD

    monkeypatch.setattr("tkinter.simpledialog.askstring", password)
    preview.focus_force()
    w.top.update()
    preview.event_generate("<Return>")
    assert not prompts
    tree.focus_force()
    w.top.update()
    tree.event_generate("<Return>")
    tree.event_generate("<Return>")
    assert len(prompts) == 1 and w.busy and opened.instate(["disabled"])
    wait_for(w.app, lambda: not w.busy)
    assert preview.get("1.0", "end-1c") == "verified text"
    output = tmp_path / "copy.txt"
    monkeypatch.setattr("tkinter.filedialog.asksaveasfilename", lambda **_kw: str(output))
    save.invoke()
    assert w.busy and opened.instate(["disabled"]) and save.instate(["disabled"])
    wait_for(w.app, lambda: not w.busy)
    assert output.read_text() == "verified text" and opened.instate(["!disabled"])

    def twice(y):
        for _ in range(2):
            tree.event_generate("<ButtonPress-1>", x=12, y=y)
            tree.event_generate("<ButtonRelease-1>", x=12, y=y)

    _, y, _, height = tree.bbox(row)
    twice(y + height + 5)  # Empty space must not reopen the last selection.
    assert len(prompts) == 1
    twice(y + height // 2)
    assert len(prompts) == 2
    wait_for(w.app, lambda: not w.busy)
    monkeypatch.setattr("tkinter.simpledialog.askstring", lambda *_a, **_kw: "wrong")
    opened.invoke()
    wait_for(w.app, lambda: not w.busy)
    assert opened.instate(["!disabled"]) and save.instate(["disabled"])
    assert not preview.get("1.0", "end-1c")
    assert not any("note.txt" in item.cget("text") for item in controls(w.body, tk.Label))
    monkeypatch.setattr("tkinter.simpledialog.askstring", lambda *_a, **_kw: None)
    opened.invoke()
    assert not w.busy and opened.instate(["!disabled"])
