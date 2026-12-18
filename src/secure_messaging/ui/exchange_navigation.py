"""Responsive desktop navigation and scrollable work area."""

import tkinter as tk
from tkinter import ttk

from secure_messaging.ui.branding import brand_label
from secure_messaging.ui.exchange_widgets import FONT, GREEN, NAV, WHITE, button, label

GROUPS = {
    "KHÔNG GIAN LÀM VIỆC": {
        "home": "\ue80f",
        "send": "\ue724",
        "inbox": "\ue715",
        "sent": "\ue81c",
    },
    "CÔNG CỤ MẬT MÃ": {
        "encrypt": "\ue72e",
        "decrypt": "\ue785",
        "sign": "\ue70f",
        "verify": "\ue73e",
    },
    "QUẢN LÝ KHÓA": {"keys": "\ue8d7", "public": "\ue721"},
    "QUẢN TRỊ": {"users": "\ue716", "roles": "\ue72e", "revoke": "\ue711", "audit": "\ue9d9"},
    "CÁ NHÂN": {"account": "\ue77b", "password": "\ue8d7"},
}


class ScrollArea:
    """Keep the page at least as tall as its natural size on small windows."""

    def __init__(self, parent, *, bg=WHITE, width=1, padx=0, pady=0):
        self.frame = tk.Frame(parent, bg=bg)
        self.frame.pack(fill="both", expand=True)
        self.canvas = tk.Canvas(self.frame, bg=bg, width=width, height=1, highlightthickness=0)
        self.bar = ttk.Scrollbar(self.frame, command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=self.bar.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.panel = tk.Frame(self.canvas, bg=bg, padx=padx, pady=pady)
        self.item = self.canvas.create_window(0, 0, anchor="nw", window=self.panel)
        self.canvas.bind("<Configure>", self.fit)
        self.panel.bind("<Configure>", self.fit)

    def fit(self, _=None):
        width, height = self.canvas.winfo_width(), self.canvas.winfo_height()
        needed = self.panel.winfo_reqheight()
        size = max(height, needed)
        self.canvas.itemconfigure(self.item, width=width, height=size)
        self.canvas.configure(scrollregion=(0, 0, width, size))
        if needed > height:
            self.bar.pack(side="right", fill="y")
        else:
            self.bar.pack_forget()

    def wheel(self, event):
        if (
            str(event.widget).startswith(str(self.frame))
            and self.bar.winfo_ismapped()
            and not isinstance(event.widget, (tk.Text, ttk.Treeview, ttk.Combobox))
        ):
            self.canvas.yview_scroll(-1 if event.delta > 0 else 1, "units")


class Navigation:
    def __init__(self, w):
        self.w = w
        self.drawer = False
        self.items = {}
        self.side = tk.Frame(w.top, bg=NAV, padx=10, pady=10)
        brand_label(self.side, bg=NAV, fg=WHITE, font=(FONT, 16, "bold")).pack(
            anchor="w", pady=(0, 6)
        )
        button(self.side, "Đăng xuất", w.logout).pack(side="bottom", fill="x", pady=(8, 0))
        label(self.side, w.account.id[:20], 10, "#c6efde", True).pack(
            side="bottom", anchor="w", pady=(8, 0)
        )
        self.area = ScrollArea(self.side, bg=NAV, width=202)
        panel = self.area.panel
        for title, entries in GROUPS.items():
            if not w.menu.keys() & entries.keys():
                continue
            label(panel, title, 8, "#a2cebf", True).pack(anchor="w", pady=(10, 4), padx=7)
            for key, glyph in entries.items():
                if key not in w.menu:
                    continue
                row = tk.Frame(panel, bg=NAV)
                row.pack(fill="x", pady=1)
                icon = tk.Label(
                    row,
                    text=glyph,
                    font=("Segoe MDL2 Assets", 12),
                    bg=NAV,
                    fg="#98dcc6",
                    width=3,
                    cursor="hand2",
                )
                icon.pack(side="left", fill="y")
                item = tk.Button(
                    row,
                    text=w.menu[key],
                    anchor="w",
                    bd=0,
                    padx=3,
                    pady=5,
                    font=(FONT, 10),
                    cursor="hand2",
                    relief="flat",
                    fg=WHITE,
                    bg=NAV,
                    activebackground=GREEN,
                    activeforeground=WHITE,
                    command=lambda target=key: w.show(target),
                )
                item.pack(side="left", fill="x", expand=True)
                icon.bind("<Button-1>", lambda event, b=item: b.invoke())
                self.items[key] = (icon, item)
        self.header = tk.Frame(w.top, bg=NAV, padx=10, pady=8)
        self.trigger = button(self.header, "☰  Menu", self.toggle)
        self.trigger.pack(side="left")
        button(self.header, "Đăng xuất", w.logout).pack(side="right")
        label(
            self.header,
            w.account.name[:14] + ("  ·  Demo" if w.sample else ""),
            11,
            "#c3f0db",
            True,
        ).pack(side="left", padx=12)
        w.top.bind("<Escape>", lambda _: self.close())
        w.top.bind("<Button-1>", self.outside, add="+")
        w.top.bind("<MouseWheel>", self.area.wheel, add="+")
        self.side.lift()

    def outside(self, event):
        if event.widget != self.trigger and not str(event.widget).startswith(str(self.side)):
            self.close()

    def toggle(self):
        if self.drawer:
            self.close()
        elif not self.w.busy:
            self.drawer = True
            self.side.place(x=0, y=0, relheight=1)
            self.side.lift()
            self.area.fit()

    def close(self):
        if self.drawer:
            self.drawer = False
            self.side.place_forget()

    def layout(self, compact):
        self.close()
        if compact:
            self.side.grid_remove()
            self.header.grid(row=0, column=0, columnspan=2, sticky="ew")
        else:
            self.header.grid_remove()
            self.side.grid(row=0, column=0, rowspan=2, sticky="ns")

    def select(self, page):
        self.close()
        for key, (icon, item) in self.items.items():
            color = GREEN if key == page else NAV
            icon.configure(bg=color, fg=WHITE if key == page else "#98dcc6")
            item.configure(bg=color, font=(FONT, 10, "bold" if key == page else "normal"))
