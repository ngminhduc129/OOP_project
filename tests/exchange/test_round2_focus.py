"""Exercise real focus changes without a live user session."""

import tkinter as tk
from tkinter import ttk

import pytest

from secure_messaging.ui import theme
from secure_messaging.ui.components import LabeledEntry, PrimaryButton
from secure_messaging.ui.exchange_navigation import GROUPS
from secure_messaging.ui.exchange_widgets import combobox, editor


def test_focus_fonts_ring_and_mouse_modes():
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        if "display" in str(exc).lower():
            pytest.skip(f"No Tk display: {exc}")
        raise
    errors = []
    root.report_callback_exception = lambda kind, exc, tb: errors.append(exc.with_traceback(tb))
    try:
        style = theme.apply_theme(root)
        panel = tk.Frame(root, bg=theme.CARD)
        panel.pack(fill="both", expand=True)
        controls = []
        for secret in (False, True):
            field = LabeledEntry(panel, "Mật khẩu" if secret else "Mã tài khoản", secret=secret)
            field.pack(fill="x")
            controls.append(field.entry)
        combo = combobox(panel, values=("RSA", "ECC"), state="readonly")
        combo.pack()
        controls.extend([combo, editor(panel)])
        primary = PrimaryButton(panel, "Chạy", lambda: None)
        primary.pack()
        root.update()
        controls[0].focus_force()
        root.update()
        controls[0].event_generate("<<TraverseIn>>")
        fonts = [str(widget.cget("font")) for widget in controls]
        for widget in [*controls, primary]:
            widget.focus_set()
            root.update()
            assert root.focus_get() is widget
            if isinstance(widget, ttk.Widget):
                active_style = widget.cget("style")
                assert active_style.startswith("Keyboard.")
                assert style.lookup(active_style, "borderwidth") == theme.FOCUS_WIDTH
                assert style.lookup(active_style, "bordercolor", ("focus",)) == theme.FOCUS
            else:
                border = getattr(widget, "_crypto_focus_border", widget)
                assert int(border.cget("highlightthickness")) == theme.FOCUS_WIDTH
                assert border.cget("highlightcolor") == theme.FOCUS
            assert [str(item.cget("font")) for item in controls] == fonts
        primary.event_generate("<ButtonPress-1>", x=5, y=5)
        root.update()
        assert not primary.cget("style").startswith("Keyboard.")
        assert [str(item.cget("font")) for item in controls] == fonts
        secure_tools = next(section for section in GROUPS.values() if "encrypt" in section)
        assert all(a != b for a, b in zip(secure_tools["encrypt"], secure_tools["decrypt"]))
        assert not errors
    finally:
        root.destroy()
