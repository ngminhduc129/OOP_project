"""Reusable, keyboard-friendly controls for the exchange desktop."""

import tkinter as tk
from datetime import datetime
from tkinter import ttk

INK = "#153832"
MUTED = "#4f6962"
NAV = "#103a32"
GREEN = "#0c7056"
MINT = "#e0f4e9"
PAPER = "#f2f6f3"
WHITE = "#ffffff"
EDGE = "#d4e2db"
RED = "#a62329"
AMBER = "#944900"
FONT = "Segoe UI"


def local_time(stamp):
    return datetime.fromisoformat(stamp).astimezone().strftime("%d/%m/%Y %H:%M:%S")


def configure(root):
    style = ttk.Style(root)
    style.theme_use("clam")
    root.option_add("*Font", (FONT, 10))
    root.option_add("*TCombobox*Listbox.font", (FONT, 10))
    style.configure(".", font=(FONT, 10), foreground=INK, background=WHITE)
    for kind in ("TEntry", "TCombobox"):
        style.configure(
            kind,
            padding=7,
            fieldbackground=WHITE,
            bordercolor=EDGE,
            lightcolor=WHITE,
            darkcolor=WHITE,
            arrowcolor=GREEN,
        )
        style.map(kind, bordercolor=[("focus", GREEN)], fieldbackground=[("readonly", WHITE)])
    style.configure(
        "Treeview",
        rowheight=34,
        borderwidth=0,
        fieldbackground=WHITE,
        background=WHITE,
        foreground=INK,
    )
    style.configure(
        "Treeview.Heading",
        font=(FONT, 10, "bold"),
        background="#e6f0ea",
        foreground=NAV,
        relief="flat",
        padding=(5, 8),
    )
    style.map("Treeview", background=[("selected", GREEN)], foreground=[("selected", WHITE)])
    style.configure("TCheckbutton", background=WHITE)
    style.configure("TRadiobutton", background=WHITE)


def label(parent, text, size=10, color=INK, bold=False, **opts):
    return tk.Label(
        parent,
        text=text,
        font=(FONT, size, "bold" if bold else "normal"),
        anchor="w",
        justify="left",
        bg=parent["bg"],
        fg=color,
        bd=0,
        **opts,
    )


def paragraph(parent, text, color=MUTED, size=10, bold=False, pady=(0, 8)):
    widget = label(parent, text, size, color, bold, wraplength=320)
    widget.pack(fill="x", pady=pady)
    widget.bind("<Configure>", lambda e: widget.configure(wraplength=max(100, e.width - 6)))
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
        activebackground=INK,
        activeforeground=WHITE,
        padx=12,
        pady=7,
        cursor="hand2",
        command=command,
    )


def field(parent, title, *, secret=False, initial="", options=None, readonly=False):
    label(parent, title, 10, MUTED, True).pack(fill="x", pady=(6, 4))
    value = tk.StringVar(parent, value=initial)
    if options is None:
        control = ttk.Entry(parent, textvariable=value, show="•" if secret else "", width=15)
    else:
        control = ttk.Combobox(
            parent,
            values=options,
            textvariable=value,
            width=14,
            state="readonly" if readonly else "normal",
        )
    control.pack(fill="x", pady=(0, 5))
    return value


def editor(parent, height=5):
    panel = tk.Frame(parent, bg=WHITE, highlightthickness=1, highlightbackground=EDGE)
    panel.pack(fill="both", expand=True, pady=(6, 10))
    box = tk.Text(
        panel,
        font=(FONT, 11),
        bg=WHITE,
        fg=INK,
        insertbackground=GREEN,
        padx=10,
        pady=8,
        width=15,
        height=height,
        bd=0,
        wrap="word",
    )
    bar = ttk.Scrollbar(panel, command=box.yview)
    box.configure(yscrollcommand=bar.set)
    bar.pack(side="right", fill="y")
    box.pack(fill="both", expand=True)
    return box


class Table:
    def __init__(self, parent, columns, empty, height=5):
        frame = tk.Frame(parent, bg=WHITE)
        frame.pack(fill="both", expand=True, pady=(8, 6))
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(0, weight=1)
        ids = [str(n) for n in range(len(columns))]
        self.view = ttk.Treeview(
            frame, columns=ids, show="headings", selectmode="browse", height=height
        )
        for key, (name, width) in zip(ids, columns):
            self.view.heading(key, text=name, anchor="w")
            self.view.column(key, width=width, minwidth=width, anchor="w")
        ybar = ttk.Scrollbar(frame, command=self.view.yview)
        xbar = ttk.Scrollbar(frame, orient="horizontal", command=self.view.xview)
        self.view.configure(yscrollcommand=ybar.set, xscrollcommand=xbar.set)
        self.view.grid(row=0, column=0, sticky="nsew")
        ybar.grid(row=0, column=1, sticky="ns")
        xbar.grid(row=1, column=0, sticky="ew")
        self.empty = label(frame, empty, 10, MUTED, wraplength=240)
        self.empty.configure(anchor="center", justify="center")
        self.view.tag_configure("error", foreground=RED)
        self.view.tag_configure("warning", foreground=AMBER)
        self.view.tag_configure("success", foreground=GREEN)
        self.items = {}

    def fill(self, rows, *, select_first=True):
        previous = self.view.selection()
        self.view.delete(*self.view.get_children())
        self.items.clear()
        for key, item, cells, tag in rows:
            self.items[key] = item
            self.view.insert("", "end", iid=key, values=cells, tags=(tag,))
        if not self.items:
            self.empty.place(relx=0.5, rely=0.55, anchor="center")
            return
        self.empty.place_forget()
        if previous and previous[0] in self.items:
            self.view.selection_set(previous[0])
        elif select_first:
            self.view.selection_set(next(iter(self.items)))

    def selected(self):
        selection = self.view.selection()
        return self.items.get(selection[0]) if selection else None
