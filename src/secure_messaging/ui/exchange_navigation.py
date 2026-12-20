"""Responsive desktop navigation and scrollable work area."""

import sys
import tkinter as tk
from tkinter import ttk

from secure_messaging.ui import theme
from secure_messaging.ui.branding import brand_label
from secure_messaging.ui.components import AutoScrollbar, NavigationButton

USES_MDL = sys.platform == "win32"
GROUPS = {
    "KHÔNG GIAN LÀM VIỆC": {
        "home": ("\ue80f", "⌂"),
        "send": ("\ue724", "➤"),
        "inbox": ("\ue715", "▣"),
        "sent": ("\ue81c", "↗"),
    },
    "CÔNG CỤ MẬT MÃ": {
        "encrypt": ("\ue72e", "⛨"),
        "decrypt": ("\ue8d7", "↯"),
        "sign": ("\ue70f", "✎"),
        "verify": ("\ue73e", "✓"),
    },
    "QUẢN LÝ KHÓA": {"keys": ("\ue8d7", "◆"), "public": ("\ue721", "◎")},
    "QUẢN TRỊ": {
        "users": ("\ue716", "♟"),
        "roles": ("\ue902", "☷"),
        "revoke": ("\ue711", "⊘"),
        "audit": ("\ue9d9", "▤"),
    },
    "CÁ NHÂN": {"account": ("\ue77b", "◉"), "password": ("\ue8d4", "•••")},
}


class ScrollArea:
    """Keep the page at least as tall as its natural size on small windows."""

    def __init__(self, parent, *, bg=theme.WHITE, width=1, padx=0, pady=0, themed=False):
        self.frame = tk.Frame(parent, bg=bg)
        self.frame.pack(fill="both", expand=True)
        gutter = tk.Frame(self.frame, bg=bg, width=theme.S8)
        gutter.pack(side="right", fill="y")
        self.canvas = tk.Canvas(self.frame, bg=bg, width=width, height=1, highlightthickness=0)
        self.canvas.pack(side="left", fill="both", expand=True)
        self._panel_options = {"bg": bg, "padx": padx, "pady": pady}
        self.panel = self.new_panel()
        self.item = self.canvas.create_window(0, 0, anchor="nw", window=self.panel.master)
        self._fit_job = None
        self.bar = AutoScrollbar(gutter, self.canvas.yview)
        self.canvas.configure(yscrollcommand=self.bar.set)
        self._canvas_size = None
        self.themed = None
        self.set_themed(themed)
        self.canvas.bind("<Configure>", self.fit)
        self._top = parent.winfo_toplevel()
        self._focus_binding = self._top.bind("<FocusIn>", self.reveal, add="+")
        self.frame.bind("<Destroy>", self._dispose, add="+")

    def new_panel(self):
        # Keep a minimum viewport height without pinning the content height.
        # Wrapping text, validation messages and asynchronous reads can all
        # change a page's natural size after its first draw.
        holder = tk.Frame(self.canvas, bg=self._panel_options["bg"])
        holder.columnconfigure(0, weight=1)
        panel = tk.Frame(holder, **self._panel_options)
        panel.grid(row=0, column=0, sticky="nsew")
        panel.bind("<Configure>", lambda event: self.fit() if event.widget is self.panel else None)
        return panel

    def show_panel(self, panel):
        # Pages are built off-screen. Replace the only window and its geometry
        # together, so a second page can never be drawn over the first one.
        if panel is not self.panel:
            self.panel = panel
            self._size_panel(switch=True)
        self.canvas.yview_moveto(0)
        self.fit()

    def _dispose(self, event):
        if event.widget == self.frame:
            if self._fit_job is not None:
                self.frame.after_cancel(self._fit_job)
                self._fit_job = None
            self._top.unbind("<FocusIn>", self._focus_binding)

    def set_themed(self, enabled):
        if self.themed == enabled:
            return
        self.themed = enabled
        nav = enabled and self.frame.cget("bg") == theme.SIDEBAR
        style = "Nav.Vertical.TScrollbar" if nav else "Thin.Vertical.TScrollbar"
        if self.bar.cget("style") != style:
            self.bar.configure(style=style)

    def fit(self, _=None):
        if self._fit_job is None and self.frame.winfo_exists():
            self._fit_job = self.frame.after_idle(self._fit_now)

    def _fit_now(self):
        self._fit_job = None
        self._size_panel()

    def _size_panel(self, *, switch=False):
        width, height = self.canvas.winfo_width(), self.canvas.winfo_height()
        size = max(height, self.panel.winfo_reqheight())
        if switch or (width, height, size) != self._canvas_size:
            holder = self.panel.master
            holder.rowconfigure(0, minsize=height, weight=1)
            options = {"window": holder} if switch else {}
            self.canvas.itemconfigure(self.item, width=width, **options)
            self.canvas.configure(scrollregion=(0, 0, width, size))
            self._canvas_size = width, height, size

    def reveal(self, event):
        widget = event.widget
        if not (
            self.bar.winfo_ismapped()
            and widget.winfo_ismapped()
            and str(widget).startswith(f"{self.panel}.")
        ):
            return
        height = self.canvas.winfo_height()
        top = widget.winfo_rooty() - self.canvas.winfo_rooty()
        bottom = top + min(widget.winfo_height(), height)
        if top < 0:
            delta = top
        elif bottom > height:
            delta = bottom - height
        else:
            return
        total = max(height, self.panel.winfo_height())
        self.canvas.yview_moveto((self.canvas.canvasy(0) + delta) / total)

    def wheel(self, event):
        if (
            str(event.widget).startswith(f"{self.frame}.")
            and self.bar.winfo_ismapped()
            and not isinstance(event.widget, (tk.Text, ttk.Treeview, ttk.Combobox))
        ):
            self.canvas.yview_scroll(-1 if event.delta > 0 else 1, "units")


class Navigation:
    """Full sidebar, manually collapsed desktop rail, and narrow-window drawer."""

    def __init__(self, w):
        self.w = w
        self.drawer = False
        self.compact = None
        self.collapsed = False
        self.selected = None
        self.hovered = None
        self.items = {}
        self.rows = {}
        self.groups = []
        self.hints = {}
        self.side = tk.Frame(w.top, bg=theme.SIDEBAR, padx=theme.S8, pady=theme.S8)
        self.top_row = tk.Frame(self.side, bg=theme.SIDEBAR)
        self.top_row.pack(fill="x", pady=(0, theme.S8))
        self.collapse = self._nav_button(self.top_row, "‹", self.toggle_collapse)
        self.collapse.pack(side="right")
        self.collapse_hint = theme.Tooltip(self.collapse, "Thu gọn thanh điều hướng")
        self.brand = brand_label(
            self.top_row, bg=theme.SIDEBAR, fg=theme.INK, font=theme.FONTS["brand"]
        )
        self.brand.pack(side="left")
        self.logout = self._nav_button(self.side, "Đăng xuất", w.logout)
        self.logout.pack(side="bottom", fill="x", pady=(theme.S8, 0))
        self.logout_hint = theme.Tooltip(
            self.logout, "Đăng xuất", enabled=lambda: self.collapsed and not self.compact
        )
        self.identity = tk.Label(
            self.side,
            text=w.account.id[:20],
            font=theme.FONTS["nav_bold"],
            fg=theme.MUTED,
            bg=theme.SIDEBAR,
            anchor="w",
            bd=0,
        )
        self.identity.pack(side="bottom", fill="x", pady=(theme.S8, 0))
        self.area = ScrollArea(self.side, bg=theme.SIDEBAR, width=theme.NAV_WIDTH, themed=True)
        panel = self.area.panel
        for title, entries in GROUPS.items():
            if not w.menu.keys() & entries.keys():
                continue
            section = tk.Frame(panel, bg=theme.SIDEBAR)
            section.pack(fill="x")
            heading = tk.Label(
                section,
                text=title,
                font=theme.FONTS["section"],
                bg=theme.SIDEBAR,
                fg=theme.MUTED,
                anchor="w",
                bd=0,
            )
            heading.pack(fill="x", pady=(theme.S16, theme.S4), padx=theme.S8)
            self.groups.append(heading)
            actions = tk.Frame(section, bg=theme.SIDEBAR)
            actions.pack(fill="x")
            for key, glyphs in entries.items():
                if key not in w.menu:
                    continue
                self._add_item(actions, key, glyphs[0 if USES_MDL else 1])
        self.header = tk.Frame(w.top, bg=theme.SIDEBAR, padx=theme.S8, pady=theme.S4)
        self.trigger = self._nav_button(self.header, "☰  Menu", self.toggle)
        self.trigger.pack(side="left")
        self._nav_button(self.header, "Đăng xuất", w.logout).pack(side="right")
        tk.Label(
            self.header,
            text=w.account.name[:14] + ("  ·  Demo" if w.sample else ""),
            font=theme.FONTS["nav_bold"],
            fg=theme.MUTED,
            bg=theme.SIDEBAR,
            bd=0,
        ).pack(side="left", padx=theme.S8)
        w.bind_window("<Escape>", lambda _: self.close())
        w.bind_window("<Button-1>", self.outside)
        w.bind_window("<MouseWheel>", self.area.wheel)
        self._drawer_buttons = [self.collapse, *(b for _, b in self.items.values()), self.logout]
        for button in self._drawer_buttons:
            button.bind("<Tab>", self._traverse)
            button.bind("<Shift-Tab>", lambda e: self._traverse(e, -1))
            button.bind("<ISO_Left_Tab>", lambda e: self._traverse(e, -1))
            button.bind("<Escape>", self._escape)
        self.side.lift()

    def _traverse(self, event, step=1):
        if self.drawer:
            buttons = self._drawer_buttons
            index = (buttons.index(event.widget) + step) % len(buttons)
            buttons[index].focus_set()
            return "break"
        return None

    def _escape(self, _event):
        if self.drawer:
            self.close()
            return "break"
        return None

    def _nav_button(self, parent, text, command):
        return NavigationButton(parent, text, command)

    def _add_item(self, parent, key, glyph):
        row = tk.Frame(parent, bg=theme.SIDEBAR)
        row.pack(fill="x", pady=1)
        stripe = tk.Frame(row, bg=theme.SIDEBAR, width=3)
        stripe.pack(side="left", fill="y")
        icon = tk.Label(
            row,
            text=glyph,
            font=theme.FONTS["nav_icon" if USES_MDL else "nav_fallback"],
            bg=theme.SIDEBAR,
            fg=theme.MUTED,
            width=3,
            cursor="hand2",
            bd=0,
        )
        icon.pack(side="left", fill="y")
        item = NavigationButton(row, self.w.menu[key], lambda: self.w.navigate(key))
        item.configure(width=1)
        item.pack(side="left", fill="x", expand=True)
        icon.bind("<Button-1>", lambda _: item.invoke())
        for widget in (row, icon, item):
            widget.bind("<Enter>", lambda _: self._hover(key))
            widget.bind("<Leave>", lambda _: self._unhover(key))
        self.items[key] = icon, item
        self.rows[key] = row, stripe, glyph
        self.hints[key] = theme.Tooltip(
            item, self.w.menu[key], enabled=lambda: self.collapsed and not self.compact
        )

    def _hover(self, key):
        previous = self.hovered
        self.hovered = key
        if previous is not None and previous != key:
            self._paint(previous)
        self._paint(key)

    def _unhover(self, key):
        if self.hovered == key:
            self.hovered = None
            self._paint(key)

    def _paint(self, key):
        row, stripe, _ = self.rows[key]
        icon, item = self.items[key]
        active = key == self.selected
        bg = (
            theme.SIDEBAR_SELECTED
            if active
            else theme.SIDEBAR_HOVER
            if key == self.hovered
            else theme.SIDEBAR
        )
        row.configure(bg=bg)
        stripe.configure(bg=theme.GREEN if active else bg)
        icon.configure(bg=bg, fg=theme.GREEN if active else theme.MUTED)
        item.paint(
            compact=self.collapsed and not self.compact,
            selected=active,
            hovered=key == self.hovered,
        )

    def _apply_rail(self):
        rail = self.collapsed and not self.compact
        self.collapse_hint.hide()
        self.collapse_hint.text = (
            "Đóng menu"
            if self.compact
            else "Mở rộng thanh điều hướng"
            if rail
            else "Thu gọn thanh điều hướng"
        )
        self.collapse.configure(text="×" if self.compact else "›" if rail else "‹")
        if rail:
            self.brand.pack_forget()
            self.identity.configure(text=self.w.account.id[:2].upper(), anchor="center")
            self.logout.configure(text="↪")
            self.logout.paint(compact=True)
            self.area.canvas.configure(width=theme.NAV_RAIL_WIDTH)
        else:
            if not self.brand.winfo_manager():
                self.brand.pack(side="left")
            self.identity.configure(text=self.w.account.id[:20], anchor="w")
            self.logout.configure(text="Đăng xuất")
            self.logout.paint()
            self.area.canvas.configure(width=theme.NAV_WIDTH)
        for heading in self.groups:
            if rail:
                heading.pack_forget()
            elif not heading.winfo_manager():
                heading.pack(
                    before=heading.master.winfo_children()[-1],
                    fill="x",
                    pady=(theme.S16, theme.S4),
                    padx=theme.S8,
                )
        for key, (icon, item) in self.items.items():
            self.hints[key].hide()
            if rail:
                icon.pack_forget()
                item.configure(text=self.rows[key][2])
            else:
                if not icon.winfo_manager():
                    icon.pack(before=item, side="left", fill="y")
                item.configure(text=self.w.menu[key])
            self._paint(key)
        self.area.fit()

    def outside(self, event):
        if event.widget != self.trigger and not str(event.widget).startswith(f"{self.side}."):
            self.close()

    def toggle_collapse(self):
        if self.compact:
            self.close()
        elif not self.w.busy:
            self.collapsed = not self.collapsed
            self._apply_rail()

    def toggle(self):
        if self.drawer:
            self.close()
        elif self.compact and not self.w.busy:
            self.drawer = True
            self.side.place(x=0, y=0, relheight=1)
            self.side.lift()
            self.area.fit()
            self.collapse.focus_set()

    def close(self):
        if self.drawer:
            self.drawer = False
            self.side.place_forget()
            if self.trigger.winfo_ismapped():
                self.trigger.focus_set()

    def layout(self, compact):
        self.close()
        focus = str(self.w.top.tk.call("focus", "-displayof", self.w.top))
        self.compact = compact
        if compact:
            self.side.grid_remove()
            self.header.grid(row=0, column=0, columnspan=2, sticky="ew")
            if focus.startswith(f"{self.side}."):
                self.trigger.focus_set()
        else:
            self.header.grid_remove()
            self.side.grid(row=0, column=0, rowspan=2, sticky="ns")
            if focus.startswith(f"{self.header}."):
                self.collapse.focus_set()
        self._apply_rail()

    def select(self, page):
        self.close()
        focus = str(self.w.top.tk.call("focus", "-displayof", self.w.top))
        if focus.startswith(f"{self.w.body}."):
            target = self.trigger if self.compact else self.items[page][1]
            target.focus_set()
        previous = self.selected
        self.selected = page
        if previous is not None and previous != page:
            self._paint(previous)
        self._paint(page)
