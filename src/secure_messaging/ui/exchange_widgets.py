"""Reusable, keyboard-friendly controls for the exchange desktop."""

import tkinter as tk
from datetime import datetime
from tkinter import ttk

from secure_messaging.ui import theme
from secure_messaging.ui.components import AutoScrollbar, LabeledEntry, symbol_icon
from secure_messaging.ui.win_ime import bind_composition_font

INK, MUTED, NAV, GREEN = theme.INK, theme.MUTED, theme.NAV, theme.GREEN
MINT, PAPER, WHITE, EDGE = theme.MINT, theme.PAPER, theme.WHITE, theme.EDGE
RED, AMBER, FONT = theme.LEGACY_RED, theme.AMBER, theme.FONT


def local_time(stamp):
    return datetime.fromisoformat(stamp).astimezone().strftime("%d/%m/%Y %H:%M:%S")


configure = theme.apply_theme


def label(parent, text, size=theme.SMALL, color=INK, bold=False, **opts):
    return tk.Label(
        parent,
        text=text,
        font=theme.face(size, bold=bold),
        anchor="w",
        justify="left",
        bg=parent["bg"],
        fg=color,
        bd=0,
        **opts,
    )


def paragraph(parent, text, color=MUTED, size=theme.SMALL, bold=False, pady=(0, theme.S8)):
    def wrap(event):
        width = max(100, event.width - theme.S8)
        if int(widget.cget("wraplength")) != width:
            widget.configure(wraplength=width)

    widget = label(parent, text, size, color, bold, wraplength=320)
    widget.pack(fill="x", pady=pady)
    widget.bind("<Configure>", wrap)
    return widget


def line(parent, pady=0):
    row = tk.Frame(parent, bg=parent["bg"])
    row.pack(fill="x", pady=pady)
    return row


def button(parent, title, command, *, primary=False, danger=False):
    bg = RED if danger else GREEN if primary else MINT
    return tk.Button(
        parent,
        text=title,
        font=(FONT, 10, "bold"),
        bg=bg,
        fg=WHITE if danger or primary else NAV,
        bd=0,
        relief="flat",
        highlightthickness=0,
        activebackground=INK,
        activeforeground=WHITE,
        padx=12,
        pady=7,
        cursor="hand2",
        command=command,
    )


def surface(parent, *, title="", expand=False, pady=(0, theme.S12)):
    """A content group with the same spacing and border across desktop pages."""
    frame = tk.Frame(
        parent,
        bg=theme.CARD,
        padx=theme.S12,
        pady=theme.S8,
        highlightthickness=1,
        highlightbackground=EDGE,
        highlightcolor=EDGE,
    )
    frame.pack(fill="both" if expand else "x", expand=expand, pady=pady)
    if title:
        label(frame, title, theme.SUBHEAD, INK, True).pack(fill="x", pady=(0, theme.S4))
    return frame


class SummaryCard:
    """Page header with an icon and optional presentation-only facts."""
    def __init__(self, parent, icon, title, detail="", facts=()):
        self.panel = theme.Card(parent)
        self.panel.pack(fill="x", pady=(0, theme.S12))
        body = self.panel.body
        header = line(body)
        tint = tk.Frame(header, bg=theme.MINT, padx=theme.S8, pady=theme.S8)
        tint.pack(side="left", padx=(0, theme.S12))
        symbol_icon(tint, icon, size=theme.S24, fg=theme.GREEN).pack()
        info = tk.Frame(header, bg=theme.CARD)
        info.pack(side="left", fill="x", expand=True)
        label(info, title, theme.SUBHEAD, INK, True).pack(fill="x")
        if detail:
            paragraph(info, detail, pady=(theme.S4, 0))
        self.values = {}
        if facts:
            row = line(body, (theme.S8, 0))
            for index, (name, value) in enumerate(facts):
                row.columnconfigure(index, weight=1, uniform="summary")
                cell = tk.Frame(row, bg=theme.HEADING_BG, padx=theme.S8, pady=theme.S4)
                cell.grid(row=0, column=index, sticky="nsew", padx=(0, theme.S4 if index < len(facts)-1 else 0))
                caption = paragraph(cell, name, size=theme.SMALL, pady=(0, theme.S4))
                value_label = paragraph(cell, value, INK, theme.SMALL, True, pady=0)
                for widget in (caption, value_label):
                    widget.bind("<Configure>", self._wrap)
                self.values[name] = value_label

    @staticmethod
    def _wrap(event):
        width = max(30, event.width - 2)
        if int(event.widget.cget("wraplength")) != width:
            event.widget.configure(wraplength=width)

    def set(self, name, value):
        self.values[name].configure(text=value)


def combobox(parent, **options):
    control = ttk.Combobox(parent, font=theme.FONTS["entry"], **options)
    if options.get("state") != "readonly":
        bind_composition_font(control)
    return control


def field(parent, title, *, secret=False, initial="", options=None, readonly=False):
    if options is None:
        control = LabeledEntry(parent, title, secret=secret, initial=initial)
        control.pack(fill="x", pady=(0, theme.S4))
        return control.value
    label(parent, title, theme.SMALL, MUTED, True).pack(fill="x", pady=(theme.S8, theme.S4))
    value = tk.StringVar(parent, value=initial)
    control = combobox(
        parent,
        values=options,
        textvariable=value,
        width=14,
        state="readonly" if readonly else "normal",
    )
    control.pack(fill="x", pady=(0, theme.S4))
    return value


def editor(parent, height=5):
    panel = tk.Frame(parent, bg=WHITE, highlightthickness=1, highlightbackground=EDGE)
    panel.pack(fill="both", expand=True, pady=(theme.S4, theme.S8))
    box = tk.Text(
        panel,
        font=theme.FONTS["entry"],
        bg=WHITE,
        fg=INK,
        insertbackground=GREEN,
        selectbackground=MINT,
        selectforeground=INK,
        padx=theme.S12,
        pady=theme.S8,
        width=15,
        height=height,
        bd=0,
        highlightthickness=0,
        wrap="word",
    )
    bind_composition_font(box)
    theme.bind_keyboard_focus(box, border=EDGE)
    gutter = tk.Frame(panel, bg=WHITE, width=theme.S8)
    gutter.pack(side="right", fill="y")
    box.pack(fill="both", expand=True)
    bar = AutoScrollbar(gutter, box.yview)
    box.configure(yscrollcommand=bar.set)
    return box


class Table:
    def __init__(self, parent, columns, empty, height=5):
        frame = tk.Frame(parent, bg=theme.CARD)
        frame.pack(fill="both", expand=True, pady=(theme.S8, theme.S4))
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(0, weight=1)
        ids = [str(n) for n in range(len(columns))]
        self.view = ttk.Treeview(
            frame, columns=ids, show="headings", selectmode="browse", height=height
        )
        for key, (name, width) in zip(ids, columns):
            self.view.heading(key, text=name, anchor="w")
            self.view.column(key, width=width, minwidth=width, anchor="w")
        self.view.grid(row=0, column=0, sticky="nsew")
        y_gutter = tk.Frame(frame, bg=WHITE, width=theme.S8)
        x_gutter = tk.Frame(frame, bg=WHITE, height=theme.S8)
        y_gutter.grid(row=0, column=1, sticky="ns")
        x_gutter.grid(row=1, column=0, sticky="ew")
        self.ybar = AutoScrollbar(y_gutter, self.view.yview)
        self.xbar = AutoScrollbar(x_gutter, self.view.xview, orient="horizontal")
        self.view.configure(yscrollcommand=self.ybar.set, xscrollcommand=self.xbar.set)
        self.empty = label(frame, empty, 10, MUTED, wraplength=240)
        self.empty.configure(anchor="center", justify="center")
        self.view.tag_configure("error", foreground=RED)
        self.view.tag_configure("warning", foreground=AMBER)
        self.view.tag_configure("success", foreground=GREEN)
        self.items = {}
        self._displayed = {}

    def fill(self, rows, *, select_first=True):
        previous = self.view.selection()
        old_order = tuple(self.items)
        items = {}
        displayed = {}
        for key, item, cells, tag in rows:
            if key in items:
                raise ValueError(f"Duplicate table row ID: {key}")
            items[key] = item
            displayed[key] = (tuple(cells), tag)

        removed = [key for key in old_order if key not in items]
        if removed:
            self.view.delete(*removed)
        for key, (cells, tag) in displayed.items():
            old = self._displayed.get(key)
            if old is None:
                self.view.insert("", "end", iid=key, values=cells, tags=(tag,))
            elif old != (cells, tag):
                self.view.item(key, values=cells, tags=(tag,))
        # Appends with unchanged order need no extra Tcl operation.
        current_order = tuple(key for key in old_order if key in items) + tuple(
            key for key in items if key not in self.items
        )
        if current_order != tuple(items):
            self.view.set_children("", *items)
        self.items = items
        self._displayed = displayed
        if not items:
            self.empty.place(relx=0.5, rely=0.55, anchor="center")
            return
        self.empty.place_forget()
        target = previous[0] if previous and previous[0] in items else (
            next(iter(items)) if select_first else None
        )
        if target is not None and self.view.selection() != (target,):
            self.view.selection_set(target)

    def selected(self):
        selection = self.view.selection()
        return self.items.get(selection[0]) if selection else None
