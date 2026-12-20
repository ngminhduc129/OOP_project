"""Rendering and keyboard regressions for a signed-in, disposable workspace."""

import tkinter as tk
from tkinter import ttk

import pytest
import test_desktop as ui

from secure_messaging.services.exchange import Exchange

desktop, tk_root = ui.desktop, ui.tk_root


@pytest.fixture
def workspace(desktop):
    root = desktop.root
    root.attributes("-alpha", 0)
    exchange = Exchange(desktop.path)
    exchange.accounts.bootstrap_admin("admin", "Admin", "test-sign-in")
    exchange.accounts.register("tester", "Tester", "test-sign-in")
    desktop.open_workspace(exchange, exchange.accounts.login("tester", "test-sign-in"))
    root.update()
    return desktop.windows[0]


def test_single_page_during_switch_and_constant_viewport(workspace):
    w = workspace
    area = w.area
    canvas = area.canvas
    for width, height in ((1100, 730), (799, 600), (800, 600), (462, 475)):
        w.top.geometry(f"{width}x{height}")
        w.top.update()
        assert w.compact == (width < 800)
        initial = canvas.winfo_width()
        assert initial > 300
        widths = []
        binding = canvas.bind("<Configure>", lambda e, items=widths: items.append(e.width), add="+")
        for page in ("send", "account", "send", "inbox", "home"):
            previous = w.body
            w.navigate(page)
            if previous is not w.body:
                assert not previous.winfo_viewable()
            assert canvas.find_all() == (area.item,)
            assert canvas.itemcget(area.item, "window") == str(w.body.master)
            ui.wait_for(w.app, lambda: w.status.cget("text") != "Đang tải…")
            assert w.body.winfo_viewable()
            assert w.body.winfo_height() >= w.body.winfo_reqheight()
            assert sum(frame.winfo_ismapped() for frame in canvas.winfo_children()) == 1
            assert canvas.yview()[0] == 0
            assert w.body.winfo_width() == initial
            overflow = w.body.winfo_reqheight() > canvas.winfo_height()
            assert bool(area.bar.winfo_ismapped()) == overflow
            canvas.yview_moveto(1)
        w.show("home", rebuild=True)
        assert canvas.yview()[0] == 0
        canvas.unbind("<Configure>", binding)
        assert all(size == initial for size in widths)
    # Rapid navigation before the event loop has processed outstanding reads.
    for page in ("send", "account", "home", "send", "keys"):
        w.navigate(page)
    w.top.update()
    assert w.page == "keys" and area.panel == w.body
    assert canvas.find_all() == (area.item,)


def test_keyboard_drawer_editor_and_resize(workspace):
    w = workspace
    root, nav = w.top, w.navigation
    root.geometry("520x560")
    root.update()

    def key(sequence):
        root.focus_get().event_generate(sequence)
        root.update()

    nav.trigger.focus_force()
    root.update()
    key("<Return>")
    assert nav.drawer and root.focus_get() == nav.collapse
    key("<Shift-Tab>")
    assert root.focus_get() == nav.logout
    key("<Tab>")
    assert root.focus_get() == nav.collapse
    key("<Escape>")
    assert not nav.drawer and root.focus_get() == nav.trigger
    key("<Return>")
    key("<Tab>")
    key("<Return>")
    assert not nav.drawer and w.page == "home"
    key("<Return>")
    key("<Tab>")
    key("<Tab>")
    assert root.focus_get() == nav.items["send"][1]
    key("<Return>")
    ui.wait_for(w.app, lambda: not w.status.cget("text"))
    assert w.page == "send" and not nav.drawer
    (box,) = ui.controls(w.body, tk.Text)
    box.focus_set()
    root.update()
    key("<Return>")
    after = box.tk_focusNext()
    key("<Tab>")
    assert root.focus_get() == after and after != box
    key("<Shift-Tab>")
    assert root.focus_get() == box
    assert box.get("1.0", "end-1c") == "\n"
    assert not any(b.instate(["disabled"]) and b == after for b in ui.controls(w.body, ttk.Button))
    nav.trigger.focus_set()
    root.update()
    root.geometry("995x680")
    root.update()
    assert root.focus_get() == nav.collapse
    root.geometry("510x510")
    root.update()
    assert root.focus_get() == nav.trigger


def test_key_hints_follow_choice_and_reset(workspace):
    w = workspace
    w.show("keys")
    w.top.update()
    (selector,) = ui.controls(w.body, ttk.Combobox)
    labels = ui.controls(w.body, tk.Label)
    hint = next(label for label in labels if "RSA-PSS" in label.cget("text"))
    more = next(label for label in labels if "ECIES" in label.cget("text"))
    assert hint.winfo_ismapped() and not more.winfo_ismapped()
    selector.set("ECC")
    selector.event_generate("<<ComboboxSelected>>")
    assert "ECDSA" in hint.cget("text") and "P-256" in hint.cget("text")
    ui.click(w.body, "ⓘ  So sánh RSA và ECC")
    w.top.update()
    assert more.winfo_ismapped()
    w.show("home")
    w.show("keys")
    w.top.update()
    assert selector.get() == "RSA" and "RSA-PSS" in hint.cget("text")
    assert not more.winfo_ismapped()
