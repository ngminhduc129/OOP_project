"""Shared Tk/ttk controls backed by the CryptoLab theme."""

import tkinter as tk
from tkinter import ttk
from typing import ClassVar

from secure_messaging.ui import theme
from secure_messaging.ui.win_ime import bind_composition_font, protect_masked_entry


class ActionButton(ttk.Button):
    style_name = "Ghost.TButton"

    def __init__(self, parent, text, command, **kwargs):
        kwargs.setdefault("takefocus", "ttk::takefocus")
        kwargs.setdefault("cursor", "hand2")
        kwargs.setdefault("style", self.style_name)
        super().__init__(parent, text=text, command=command, **kwargs)
        self.bind("<Return>", self._invoke, add="+")
        self.bind("<KP_Enter>", self._invoke, add="+")

    def _invoke(self, _event):
        self.invoke()
        return "break"

    def set_variant(self, variant):
        theme.set_control_style(self, {"secondary": "Secondary.TButton", "ghost": "Ghost.TButton"}[variant])


class PrimaryButton(ActionButton):
    style_name = "Primary.TButton"


class LinkButton(ActionButton):
    style_name = "Link.Ghost.TButton"


class DangerButton(ActionButton):
    style_name = "Danger.Secondary.TButton"


class SecondaryButton(ActionButton):
    style_name = "Secondary.TButton"


class QuickActionButton(SecondaryButton):
    style_name = "QuickAction.TButton"

    def __init__(self, parent, text, command, **kwargs):
        super().__init__(parent, text, command, **kwargs)
        self.bind("<ButtonRelease-1>", self._cancel_outside_release, add="+")

    def _cancel_outside_release(self, event):
        if not (0 <= event.x < self.winfo_width() and 0 <= event.y < self.winfo_height()):
            # ttk otherwise invokes a pressed button even on an outside release.
            self.state(("!pressed", "!active"))
            return "break"
        return None


class OverviewShortcut(QuickActionButton):
    """One keyboard stop, with an independent visual description."""
    style_name = "Overview.QuickAction.TButton"
    _icons: ClassVar[dict[str, tuple[str, ...]]] = {
        "inbox": ("...........", "...........", ".#########.", ".#.......#.",
                  ".#.......#.", ".###...###.", ".#.#####.#.", ".#.......#.",
                  ".#########.", "...........", "..........."),
        "sign": ("...........", ".......##..", "......####.", ".....###...",
                 "....###....", "...###.....", "..###......", "..##.......",
                 "..#........", ".#########.", "..........."),
        "verify": ("...........", ".....#.....", "...##.##...", ".##.....##.",
                   ".#......##.", ".#.#...#.#.", "..#.###.#..", "..#.....#..",
                   "...#...#...", "....#.#....", ".....#....."),
    }

    def __init__(self, parent, title, detail, icon, command):
        glyph = tk.PhotoImage(master=parent, width=33, height=33)
        for y, row in enumerate(self._icons[icon]):
            for x, cell in enumerate(row):
                if cell == "#":
                    glyph.put(theme.COLORS["quick_text"], to=(3*x, 3*y, 3*x+3, 3*y+3))
        super().__init__(parent, title, command, image=glyph, compound="left")
        self._glyph = glyph
        self.detail = tk.Label(
            self, text=detail, fg=theme.MUTED, font=theme.FONTS["small"],
            anchor="w", bg=theme.CARD, cursor="hand2", bd=0,
        )
        self.detail.place(x=theme.S24, y=theme.S8, rely=.54, anchor="w")
        for sequence in ("<Enter>", "<Leave>", "<ButtonPress-1>", "<ButtonRelease-1>"):
            self.detail.bind(sequence, lambda event, kind=sequence: self._relay(event, kind))
        for sequence in ("<Enter>", "<Leave>", "<ButtonPress-1>", "<ButtonRelease-1>", "<FocusIn>", "<FocusOut>"):
            self.bind(sequence, self._tint_detail, add="+")
        self.bind("<Configure>", self._tint_detail, add="+")

    def _relay(self, event, kind):
        self.event_generate(kind, x=event.x_root-self.winfo_rootx(),
                            y=event.y_root-self.winfo_rooty(), when="tail")

    def _tint_detail(self, _event):
        self._root().after_idle(self._apply_detail_tint)

    def _apply_detail_tint(self):
        if self.winfo_exists():
            sty = ttk.Style(self)
            tint = sty.lookup(self.cget("style"), "background", self.state())
            self.detail.configure(bg=tint or theme.CARD)


class SubtleActionButton(QuickActionButton):
    style_name = "SubtleAction.QuickAction.TButton"


class GhostButton(ActionButton):
    pass


class NavigationButton(ActionButton):
    style_name = "NavIdle.TButton"

    def paint(self, *, compact=False, selected=False, hovered=False):
        state = "Selected" if selected else "Hover" if hovered else "Idle"
        icon = "Icon" if compact else ""
        theme.set_control_style(self, f"Nav{icon}{state}.TButton")


class AutoScrollbar(ttk.Scrollbar):
    """Show the thumb only for overflow; the gutter keeps the viewport stable."""

    def __init__(self, gutter, command, *, orient="vertical"):
        super().__init__(
            gutter,
            command=command,
            orient=orient,
            style=f"Thin.{orient.title()}.TScrollbar",
            takefocus=False,
        )
        self._shown = False

    def set(self, first, last):
        super().set(first, last)
        shown = float(first) > 1e-8 or float(last) < 1 - 1e-8
        if shown == self._shown:
            return
        self._shown = shown
        if shown:
            self.place(relwidth=1, relheight=1)
        else:
            self.place_forget()


def symbol_icon(parent, name, *, size=24, bg=None, fg=theme.GREEN):
    """Small outline symbols drawn in normalized 24×24 coordinates."""
    cv = tk.Canvas(
        parent, width=size, height=size, bg=bg or parent.cget("bg"),
        bd=0, highlightthickness=0, takefocus=False
    )
    scale = size / 24
    stroke = max(1, round(size / 12))

    def coords(values):
        return [round(value * scale) for value in values]

    def line(*values):
        cv.create_line(*coords(values), fill=fg, width=stroke, capstyle=tk.ROUND, joinstyle=tk.ROUND)

    def box(*values):
        cv.create_rectangle(*coords(values), outline=fg, width=stroke)

    def circle(*values):
        cv.create_oval(*coords(values), outline=fg, width=stroke)

    if name == "user":
        circle(8, 3, 16, 11)
        line(4, 21, 4, 18, 7, 15, 17, 15, 20, 18, 20, 21)
    elif name == "pen":
        line(4, 20, 9, 18, 21, 6, 18, 3, 6, 15, 4, 20)
        line(15, 6, 18, 9)
    elif name == "check":
        circle(2, 2, 22, 22)
        line(7, 12, 10, 15, 17, 8)
    elif name == "open":
        cv.create_arc(*coords((7, 2, 17, 14)), start=18, extent=170,
                      style=tk.ARC, outline=fg, width=stroke)
        box(5, 10, 19, 21)
        line(12, 14, 12, 17)
    elif name == "send":
        line(3, 4, 21, 12, 3, 20, 6, 12, 3, 4)
        line(6, 12, 17, 12)
    elif name == "inbox":
        line(3, 15, 6, 6, 18, 6, 21, 15, 21, 20, 3, 20, 3, 15, 8, 15,
             9, 17, 15, 17, 16, 15, 21, 15)
    elif name == "key":
        circle(3, 4, 13, 14)
        line(12, 13, 21, 22, 21, 17, 17, 17)
    else:
        cv.create_arc(*coords((7, 3, 17, 14)), start=0, extent=180,
                      style=tk.ARC, outline=fg, width=stroke)
        box(5, 10, 19, 21)
        line(12, 14, 12, 17)
    return cv


class LabeledEntry(tk.Frame):
    def __init__(self, parent, title, *, secret=False, initial="", icon=None):
        bg = parent.cget("bg")
        super().__init__(parent, bg=bg)
        self.columnconfigure(0, weight=1)
        self.value = tk.StringVar(self, value=initial)
        self._shown = False
        self._secret = secret
        self._icon = icon
        tk.Label(
            self, text=title, bg=bg, fg=theme.MUTED, font=theme.FONTS["nav_bold"], anchor="w"
        ).grid(row=0, column=0, columnspan=2, sticky="ew", pady=(theme.S4, theme.S4))
        shell = tk.Frame(self, bg=theme.CARD)
        shell.grid(row=1, column=0, columnspan=2, sticky="ew")
        self.entry = ttk.Entry(
            shell,
            style=self._entry_style(),
            textvariable=self.value,
            show="•" if secret else "",
            width=15,
            font=theme.FONTS["entry"],
        )
        shell.columnconfigure(0, weight=1)
        if icon:
            shell.rowconfigure(0, minsize=theme.AUTH_FIELD_HEIGHT)
        self.entry.grid(row=0, column=0, sticky="nsew")
        if icon:
            glyph = symbol_icon(shell, icon, size=theme.S16, bg=theme.CARD, fg=theme.MUTED)
            glyph.place(x=theme.S12, rely=.5, anchor="w")
            glyph.bind("<Button-1>", lambda _: self.entry.focus_set())
        # The ttk class binding selects all on Tab. Keep traversal and the
        # caret, but do not make ordinary focus look like text selection.
        self.entry.bind("<<TraverseIn>>", self._enter_by_tab)
        self.entry.bind("<FocusOut>", self._clear_selection, add="+")
        bind_composition_font(self.entry)
        if secret:
            protect_masked_entry(self.entry)
            self.toggle = LinkButton(shell, "Hiện", self._toggle_password)
            self.toggle.place(relx=1, rely=.5, x=-theme.S4, anchor="e")
        self.error = tk.Label(
            self, bg=bg, fg=theme.RED, font=theme.FONTS["small"], anchor="w", justify="left"
        )
        self.error.grid(row=2, column=0, columnspan=2, sticky="ew")
        self.error.grid_remove()
        self.bind("<Configure>", self._wrap_error, add="+")

    def _enter_by_tab(self, _event):
        self.entry.selection_clear()
        self.entry.icursor(tk.END)
        return "break"

    def _clear_selection(self, _event):
        self.entry.selection_clear()

    def _wrap_error(self, event):
        self.error.configure(wraplength=max(80, event.width - theme.S8))

    def _toggle_password(self):
        self._shown = not self._shown
        self.entry.configure(show="" if self._shown else "•")
        self.toggle.configure(text="Ẩn" if self._shown else "Hiện")

    def hide_password(self):
        if self._shown:
            self._toggle_password()

    def _entry_style(self, error=False):
        if self._secret:
            style = "InsetError.Error.TEntry" if error else "Inset.TEntry"
        else:
            style = "Error.TEntry" if error else "TEntry"
        return "Login." + style if self._icon else style

    def set_error(self, message=""):
        theme.set_control_style(self.entry, self._entry_style(bool(message)))
        self.error.configure(text=message)
        if message:
            self.error.grid()
        else:
            self.error.grid_remove()


class JourneyStepper(tk.Frame):
    """A row of numbered stages. The caller owns workflow state."""
    def __init__(self, parent, titles):
        super().__init__(parent, bg=parent.cget("bg"))
        self.stages = []
        for index, title in enumerate(titles):
            cell = tk.Frame(self, bg=theme.CARD, padx=theme.S8, pady=theme.S4)
            cell.columnconfigure(1, weight=1)
            self.columnconfigure(index, weight=1, uniform="journey")
            cell.grid(row=0, column=index, sticky="nsew",
                      padx=(0, theme.S4 if index < len(titles)-1 else 0))
            number = tk.Canvas(cell, width=24, height=24, bd=0, highlightthickness=0)
            number.grid(row=0, column=0, padx=(0, theme.S4))
            caption = tk.Label(cell, text=title, font=theme.FONTS["nav_bold"], anchor="w",
                               justify="left", bd=0)
            caption.grid(row=0, column=1, sticky="ew")
            caption.bind("<Configure>", lambda e, lbl=caption: self._wrap(lbl, e.width))
            self.stages.append((cell, number, caption))

    @staticmethod
    def _wrap(label, width):
        value = max(40, width)
        if int(label.cget("wraplength")) != value:
            label.configure(wraplength=value)

    def paint(self, current, *, finished=False):
        for index, (cell, number, caption) in enumerate(self.stages):
            checked = index < current or (finished and index == current)
            now = index == current
            bg = theme.MINT if now else theme.CARD
            fg = theme.GREEN if now or checked else theme.MUTED
            cell.configure(bg=bg)
            caption.configure(bg=bg, fg=fg)
            number.configure(bg=bg)
            number.delete("all")
            number.create_oval(2, 2, 22, 22, outline=fg if now or checked else theme.EDGE,
                               fill=theme.GREEN if checked else theme.CARD)
            number.create_text(12, 12, text="✓" if checked else str(index + 1),
                               font=theme.FONTS["nav_bold"], fill=theme.CARD if checked else fg)


class SegmentedControl(tk.Frame):
    def __init__(self, parent, options, command, *, initial):
        super().__init__(parent, bg=parent.cget("bg"))
        self.value = tk.StringVar(self, initial)
        self.buttons = {}
        for index, (value, label) in enumerate(options):
            button = ttk.Radiobutton(
                self, text=label, value=value, variable=self.value,
                command=lambda: command(self.value.get()), style="Segment.TCheckbutton",
                cursor="hand2",
            )
            button.bind("<Return>", lambda event: (event.widget.invoke(), "break")[1])
            button.grid(row=0, column=index, sticky="ew")
            self.columnconfigure(index, weight=1)
            self.buttons[value] = button

    def select(self, value):
        self.value.set(value)


class Banner(tk.Label):
    def __init__(self, parent, **kwargs):
        super().__init__(
            parent,
            bg=parent.cget("bg"),
            fg=theme.MUTED,
            anchor="w",
            justify="left",
            font=theme.FONTS["small"],
            **kwargs,
        )
        self.bind("<Configure>", self._wrap, add="+")

    def _wrap(self, event):
        width = max(80, event.width - theme.S16)
        if self.cget("wraplength") != width:
            self.configure(wraplength=width)

    def set_message(self, message, *, error=False):
        self.configure(
            text=message,
            bg=theme.ERROR_BG if error else theme.STATUS_BG,
            fg=theme.RED if error else theme.GREEN,
        )


class Toast(Banner):
    def __init__(self, parent, **kwargs):
        super().__init__(parent, **kwargs)
        self._job = None
        self.bind("<Destroy>", self._cancel, add="+")

    def _cancel(self, _event=None):
        if self._job is not None:
            self.after_cancel(self._job)
            self._job = None

    def show(self, message, *, error=False):
        self._cancel()
        if not message:
            self.pack_forget()
            return
        self.set_message(message, error=error)
        self.pack(fill="x", pady=(theme.S4, 0))
        self._job = self.after(4800, self._hide)

    def _hide(self):
        self._job = None
        self.pack_forget()
