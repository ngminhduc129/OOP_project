"""Regression checks for shared exchange controls used outside the sign-in page."""

import tkinter as tk
from tkinter import ttk

import pytest

from secure_messaging.ui import theme
from secure_messaging.ui.exchange_navigation import GROUPS
from secure_messaging.ui.exchange_widgets import combobox, editor, field, surface


def _children(widget):
    for child in widget.winfo_children():
        yield child
        yield from _children(child)


def test_exchange_input_fonts_and_keyboard_focus():
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        if "display" in str(exc).lower():
            pytest.skip(f"No Tk display: {exc}")
        raise
    try:
        theme.apply_theme(root)
        root.configure(bg=theme.PAPER)
        root.geometry("600x560")
        panel = surface(root, title="Thử giao diện")
        label_value = field(panel, "Người dùng")
        secret_value = field(panel, "Mật khẩu", secret=True)
        picker = combobox(panel, values=("Alice", "Bob"))
        picker.pack(fill="x")
        text = editor(panel, 3)
        root.update()

        entries = [widget for widget in _children(panel) if type(widget) is ttk.Entry]
        assert len(entries) == 2
        assert entries[1].cget("show") == "•"
        assert label_value.get() == secret_value.get() == ""
        targets = [*entries, picker, text]
        fonts = [str(widget.cget("font")) for widget in targets]
        root.focus_force()
        root.update()
        for index, widget in enumerate(targets):
            widget.event_generate("<<TraverseIn>>")
            widget.focus_set()
            root.update()
            assert root.focus_get() is widget
            assert str(widget.cget("font")) == fonts[index]
            if widget is text:
                assert int(text.cget("highlightthickness")) == 2
                assert text.cget("highlightcolor") == theme.FOCUS
            else:
                style = str(widget.cget("style"))
                assert style.startswith("Keyboard.")
                assert ttk.Style(root).lookup(style, "bordercolor") == theme.FOCUS
            panel.event_generate("<ButtonPress-1>", x=4, y=4)
            panel.event_generate("<ButtonRelease-1>", x=4, y=4)
            root.update()
            assert str(widget.cget("font")) == fonts[index]
            if widget is text:
                assert int(text.cget("highlightthickness")) == 0
            else:
                assert not str(widget.cget("style")).startswith("Keyboard.")
    finally:
        root.destroy()


def test_encrypt_and_decrypt_have_distinct_icons():
    tools = GROUPS["CÔNG CỤ MẬT MÃ"]
    encrypt, decrypt = tools["encrypt"], tools["decrypt"]
    assert all(left != right for left, right in zip(encrypt, decrypt, strict=True))
