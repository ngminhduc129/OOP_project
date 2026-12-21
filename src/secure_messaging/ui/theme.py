"""Shared CryptoLab desktop presentation tokens and focused Tk widgets."""

import tkinter as tk
from tkinter import font as tkfont
from tkinter import ttk

SPACING = {4: 4, 8: 8, 12: 12, 16: 16, 24: 24}
RADIUS = 12
NAV_WIDTH, NAV_RAIL_WIDTH = 208, 49
AUTH_WIDTH = 420
AUTH_SPLIT_WIDTH = 900
AUTH_FIELD_HEIGHT = 40
AUTH_ACTION_HEIGHT = 44
FOCUS_WIDTH = 2
INLINE_TOGGLE_WIDTH = 76
PANEL_BREAKPOINT = 700
S4, S8, S12, S16, S24 = SPACING.values()
FONT = "Segoe UI"
MONO = "Consolas"
ICON_FONT = "Segoe MDL2 Assets"
SMALL, BODY, SUBHEAD, HEAD = 10, 11, 13, 18
FONTS = {
    "family": FONT,
    "mono_family": MONO,
    "icon_family": ICON_FONT,
    "entry": (FONT, BODY),
    "small": (FONT, SMALL),
    "body": (FONT, BODY),
    "mono": (MONO, SMALL),
    "button": (FONT, BODY, "bold"),
    "button_disabled": (FONT, BODY),
    "shortcut": (FONT, BODY, "bold"),
    "shortcut_detail": (FONT, SMALL),
    "section": (FONT, 9, "bold"),
    "nav": (FONT, 10),
    "nav_bold": (FONT, 10, "bold"),
    "nav_icon": (ICON_FONT, 12),
    "nav_fallback": (FONT, 12),
    "brand": (FONT, 14, "bold"),
    "login_brand": (FONT, HEAD, "bold"),
}
COLORS = {
    "nav": "#12382F",
    "nav_hover": "#1B4D40",
    "nav_selected": "#205748",
    "nav_muted": "#B9D9CD",
    "nav_icon": "#C3EBDD",
    "nav_accent": "#93E7BE",
    "paper": "#F7F8F7",
    "card": "#FFFFFF",
    "white": "#FFFFFF",
    "ink": "#18342A",
    "muted": "#52695F",
    "green": "#175542",
    "green_hover": "#0E4535",
    "mint": "#DDEFE5",
    "border": "#D9E0DC",
    "edge": "#D9E0DC",
    "shadow": "#EAEDEB",
    "focus": "#26725C",
    "red": "#9D2525",
    "amber": "#7D4B11",
    "error_bg": "#FCECEC",
    "warning_bg": "#FFF3D7",
    "status_bg": "#E1F3E8",
    "disabled_bg": "#E9EFEB",
    "disabled_fg": "#57635D",
    "code_bg": "#F7F8F8",
    "code_key": "#21517D",
    "code_string": "#176142",
    "code_mark": "#674292",
    "scrollbar_track": "#F4F6F5",
    "scrollbar_thumb": "#74867C",
    "scrollbar_hover": "#476559",
    "heading_bg": "#F2F5F3",
    "legacy_red": "#a62329",
    "sidebar": "#F0F3F1",
    "sidebar_hover": "#E6ECE8",
    "sidebar_selected": "#DDECE4",
    "quick_text": "#242529",
    "quick_border": "#D4D5D8",
    "brand_panel": "#134A39",
    "brand_pattern": "#2C6552",
    "brand_chip": "#225844",
    "quick_idle": "#F4F5F5",
    "quick_hover": "#EDEEEF",
    "quick_hover_border": "#A7A8AC",
    "quick_pressed": "#E0E1E3",
    "quick_pressed_border": "#85878C",
}

NAV = COLORS["nav"]
NAV_HOVER = COLORS["nav_hover"]
NAV_SELECTED = COLORS["nav_selected"]
NAV_MUTED = COLORS["nav_muted"]
NAV_ICON = COLORS["nav_icon"]
NAV_ACCENT = COLORS["nav_accent"]
PAPER = COLORS["paper"]
CARD = COLORS["card"]
WHITE = COLORS["white"]
INK = COLORS["ink"]
MUTED = COLORS["muted"]
GREEN = COLORS["green"]
GREEN_HOVER = COLORS["green_hover"]
MINT = COLORS["mint"]
BORDER = COLORS["border"]
EDGE = COLORS["edge"]
SHADOW = COLORS["shadow"]
FOCUS = COLORS["focus"]
RED = COLORS["red"]
AMBER = COLORS["amber"]
ERROR_BG = COLORS["error_bg"]
WARNING_BG = COLORS["warning_bg"]
STATUS_BG = COLORS["status_bg"]
DISABLED_BG = COLORS["disabled_bg"]
DISABLED_FG = COLORS["disabled_fg"]
CODE_BG = COLORS["code_bg"]
CODE_KEY = COLORS["code_key"]
CODE_STRING = COLORS["code_string"]
CODE_MARK = COLORS["code_mark"]
SCROLLBAR_TRACK = COLORS["scrollbar_track"]
SCROLLBAR_THUMB = COLORS["scrollbar_thumb"]
SCROLLBAR_HOVER = COLORS["scrollbar_hover"]
HEADING_BG = COLORS["heading_bg"]
LEGACY_RED = COLORS["legacy_red"]
SIDEBAR = COLORS["sidebar"]
SIDEBAR_HOVER = COLORS["sidebar_hover"]
SIDEBAR_SELECTED = COLORS["sidebar_selected"]

_STYLES = {
    "primary": (GREEN, WHITE, GREEN_HOVER, WHITE, GREEN),
    "secondary": (CARD, GREEN, MINT, GREEN, FOCUS),
    "ghost": (CARD, GREEN, MINT, GREEN, CARD),
}


def face(size=SMALL, *, mono=False, bold=False):
    return (MONO if mono else FONT, size, "bold" if bold else "normal")


def _without_focus_elements(layout):
    """Strip ttk's decorative focus elements without removing their labels."""
    result = []
    for name, options in layout:
        options = dict(options)
        children = options.pop("children", [])
        children = _without_focus_elements(children)
        if name.rsplit(".", 1)[-1].lower() == "focus":
            result.extend(children)
        else:
            if children:
                options["children"] = children
            result.append((name, options))
    return result


def apply_theme(root):
    """Install one font and explicit state palettes on the root's ttk interpreter."""
    style = ttk.Style(root)
    style.theme_use("clam")
    root.option_add("*highlightThickness", 0)
    for base in ("TButton", "TCheckbutton", "TRadiobutton", "TNotebook.Tab", "Treeview.Item"):
        layout = style.layout(base)
        style.layout(base, _without_focus_elements(layout))

    _install_keyboard_focus(root, style)
    # Native Tk Entry in standard dialogs and the explicitly themed ttk entry agree.
    tkfont.nametofont("TkTextFont", root=root).configure(family=FONT, size=BODY)
    root.option_add("*TCombobox*Listbox.font", FONTS["entry"])
    root.option_add("*Entry.font", FONTS["entry"])
    root.option_add("*Text.font", FONTS["entry"])
    style.configure(".", font=FONTS["small"], foreground=INK, background=CARD)
    for name in ("TEntry", "TCombobox"):
        style.configure(
            name,
            font=FONTS["entry"],
            padding=S8,
            fieldbackground=CARD,
            bordercolor=EDGE,
            lightcolor=CARD,
            darkcolor=CARD,
            arrowcolor=GREEN,
            foreground=INK,
            insertcolor=INK,
        )
        style.map(
            name,
            bordercolor=[("disabled", EDGE), ("!disabled", EDGE)],
            fieldbackground=[("disabled", DISABLED_BG), ("!disabled", CARD)],
            foreground=[("disabled", DISABLED_FG), ("!disabled", INK)],
            # Clam otherwise swaps the selected text/background on !focus via ".".
            # Match normal ink, so only the focus ring and caret signal focus.
            selectforeground=[("disabled", DISABLED_FG), ("!disabled", INK)],
            selectbackground=[("disabled", DISABLED_BG), ("!disabled", MINT)],
            lightcolor=[("disabled", DISABLED_BG), ("!disabled", CARD)],
            darkcolor=[("disabled", DISABLED_BG), ("!disabled", CARD)],
        )
    style.configure("Error.TEntry", bordercolor=RED)
    style.map("Error.TEntry", bordercolor=[("disabled", EDGE), ("!disabled", RED)])
    style.configure("Inset.TEntry", padding=(S8, S8, INLINE_TOGGLE_WIDTH, S8))
    style.configure("InsetError.Error.TEntry", padding=(S8, S8, INLINE_TOGGLE_WIDTH, S8))
    for name, right in (
        ("Login.TEntry", S8), ("Login.Inset.TEntry", INLINE_TOGGLE_WIDTH),
        ("Login.Error.TEntry", S8), ("Login.InsetError.Error.TEntry", INLINE_TOGGLE_WIDTH),
    ):
        style.configure(name, padding=(S24+S8, S8, right, S8))
    style.configure("TButton", borderwidth=2)
    style.map("TButton", font=[("disabled", FONTS["button_disabled"])])
    for name, variant in (("Primary", "primary"), ("Secondary", "secondary"), ("Ghost", "ghost")):
        key = f"{name}.TButton"
        bg, fg, hover, hover_fg, border = _STYLES[variant]
        style.configure(
            key,
            background=bg,
            foreground=fg,
            bordercolor=border,
            font=FONTS["button"],
            padding=(S16, S8) if variant != "ghost" else (S12, S4),
            relief="flat",
            lightcolor=bg,
            darkcolor=bg,
            borderwidth=1,
        )
        style.map(
            key,
            background=[
                ("disabled", DISABLED_BG),
                ("pressed", hover),
                ("active", hover),
                ("focus", hover),
            ],
            foreground=[("disabled", DISABLED_FG), ("pressed", hover_fg), ("active", hover_fg)],
            bordercolor=[("disabled", EDGE), ("!disabled", border)],
            lightcolor=[("disabled", DISABLED_BG), ("active", hover)],
            darkcolor=[("disabled", DISABLED_BG), ("active", hover)],
            font=[("disabled", FONTS["button_disabled"])],
        )
    style.configure("Login.Primary.TButton", padding=(S16, S12), borderwidth=2)
    style.configure("Hero.Primary.TButton", padding=(S16, S12), borderwidth=2)
    login_secondary = "Login.Secondary.TButton"
    style.configure(login_secondary, relief="solid", borderwidth=1, lightcolor=BORDER, darkcolor=BORDER)
    style.map(login_secondary,
        bordercolor=[("disabled", EDGE), ("!disabled", BORDER)],
        lightcolor=[("disabled", EDGE), ("!disabled", BORDER)],
        darkcolor=[("disabled", EDGE), ("!disabled", BORDER)],
    )
    style.configure("Link.Ghost.TButton", relief="flat", padding=(S4, S4), font=FONTS["nav_bold"])
    style.configure("Danger.Secondary.TButton", foreground=RED, background=ERROR_BG, bordercolor=RED)
    style.map("Danger.Secondary.TButton", foreground=[("disabled", DISABLED_FG), ("!disabled", RED)])
    style.map("Danger.Secondary.TButton", bordercolor=[("disabled", EDGE), ("!disabled", RED)])
    _install_scroll_thumb(root, style)
    for axis, sticky in (("Vertical", "ns"), ("Horizontal", "ew")):
        name = f"Thin.{axis}.TScrollbar"
        style.configure(
            name,
            width=S8,
            arrowsize=0,
            borderwidth=0,
            troughcolor=SCROLLBAR_TRACK,
            bordercolor=SCROLLBAR_TRACK,
            background=SCROLLBAR_THUMB,
        )
        style.layout(
            name,
            [
                (
                    f"{axis}.Scrollbar.trough",
                    {
                        "sticky": "nswe",
                        "children": [
                            (f"Crypto.{axis}.Scrollbar.thumb", {"expand": "1", "sticky": sticky}),
                        ],
                    },
                ),
            ],
        )
        style.map(name, background=[("pressed", SCROLLBAR_HOVER), ("active", SCROLLBAR_HOVER)])
    for compact in (False, True):
        font = (
            FONTS[
                "nav_icon" if root.tk.call("tk", "windowingsystem") == "win32" else "nav_fallback"
            ]
            if compact
            else FONTS["nav"]
        )
        for state_name, bg in (
            ("Idle", SIDEBAR),
            ("Hover", SIDEBAR_HOVER),
            ("Selected", SIDEBAR_SELECTED),
        ):
            name = f"Nav{'Icon' if compact else ''}{state_name}.TButton"
            # The focus color is already mapped on the border. Avoid adding
            # clam's second, dotted focus rectangle around the button label.
            style.layout(
                name,
                [
                    (
                        "Button.border",
                        {
                            "sticky": "nswe",
                            "children": [
                                (
                                    "Button.padding",
                                    {
                                        "sticky": "nswe",
                                        "children": [
                                            ("Button.label", {"sticky": "nswe"}),
                                        ],
                                    },
                                ),
                            ],
                        },
                    ),
                ],
            )
            style.configure(
                name,
                background=bg,
                foreground=GREEN if state_name == "Selected" else INK,
                bordercolor=bg,
                lightcolor=bg,
                darkcolor=bg,
                relief="flat",
                borderwidth=1,
                font=font,
                anchor="center" if compact else "w",
                padding=(S4, S4),
            )
            active = SIDEBAR_SELECTED if state_name == "Selected" else SIDEBAR_HOVER
            style.map(
                name,
                background=[
                    ("disabled", SIDEBAR),
                    ("active", active),
                    ("pressed", active),
                    ("focus", active),
                ],
                foreground=[("disabled", DISABLED_FG)],
                bordercolor=[("!disabled", bg)],
                lightcolor=[("active", active)],
                darkcolor=[("active", active)],
            )
    quick = "QuickAction.TButton"
    style.layout(quick, style.layout("NavIdle.TButton"))
    quick_border = COLORS["quick_border"]
    quick_hover_border = COLORS["quick_hover_border"]
    quick_pressed_border = COLORS["quick_pressed_border"]
    quick_edges = [
        ("disabled", quick_border),
        ("pressed", "active", quick_pressed_border),
        ("active", quick_hover_border),
        ("!disabled", quick_border),
    ]
    style.configure(
        quick,
        background=CARD,
        foreground=COLORS["quick_text"],
        bordercolor=quick_border,
        lightcolor=quick_border,
        darkcolor=quick_border,
        relief="solid",
        borderwidth=1,
        padding=(S12, S12),
        font=FONTS["nav_bold"],
        anchor="w",
    )
    style.map(
        quick,
        bordercolor=quick_edges,
        lightcolor=quick_edges,
        darkcolor=quick_edges,
        relief=[("pressed", "solid")],
        padding=[("pressed", "active", (S12, S12 + 1, S12, S12 - 1))],
        background=[
            ("disabled", DISABLED_BG),
            ("pressed", "active", COLORS["quick_pressed"]),
            ("active", COLORS["quick_hover"]),
            ("focus", COLORS["quick_hover"]),
            ("!disabled", COLORS["quick_idle"]),
        ],
        foreground=[("disabled", DISABLED_FG), ("!disabled", COLORS["quick_text"])],
    )
    overview = "Overview.QuickAction.TButton"
    style.layout(overview, style.layout(quick))
    style.configure(overview, justify="left", font=FONTS["button"], padding=(S12, S8, S12, S24))
    style.map(
        overview,
        padding=[("pressed", "active", (S12, S8 + 1, S12, S24 - 1))],
        background=[("disabled", DISABLED_BG), ("pressed", "active", COLORS["quick_pressed"]),
                    ("active", COLORS["quick_hover"]), ("focus", COLORS["quick_hover"]),
                    ("!disabled", CARD)],
    )
    subtle = "SubtleAction.QuickAction.TButton"
    style.layout(subtle, style.layout(quick))
    style.configure(subtle, padding=(S8, S4), font=FONTS["nav"])
    style.map(subtle, padding=[("pressed", "active", (S8, S4 + 1, S8, S4 - 1))])
    segment = "Segment.TCheckbutton"
    style.layout(segment, style.layout(quick))
    style.configure(segment, background=HEADING_BG, bordercolor=BORDER, padding=(S12, S4))
    style.map(
        segment,
        background=[("disabled", DISABLED_BG), ("selected", MINT), ("active", COLORS["quick_hover"])],
        foreground=[("disabled", DISABLED_FG), ("selected", GREEN), ("!disabled", INK)],
        bordercolor=[("selected", GREEN), ("!disabled", BORDER)],
        font=[("disabled", FONTS["nav"]), ("selected", FONTS["nav_bold"])],
    )
    style.layout("Nav.Vertical.TScrollbar", style.layout("Thin.Vertical.TScrollbar"))
    style.configure(
        "Nav.Vertical.TScrollbar",
        width=S8,
        arrowsize=0,
        gripcount=0,
        borderwidth=0,
        troughcolor=SIDEBAR,
        background=SCROLLBAR_THUMB,
        bordercolor=SIDEBAR,
        lightcolor=SCROLLBAR_THUMB,
        darkcolor=SCROLLBAR_THUMB,
    )
    style.map("Nav.Vertical.TScrollbar", background=[("active", FOCUS)])

    style.configure(
        "Treeview",
        rowheight=34,
        borderwidth=0,
        fieldbackground=CARD,
        background=CARD,
        foreground=INK,
    )
    style.configure(
        "Treeview.Heading",
        font=FONTS["nav_bold"],
        background=HEADING_BG,
        foreground=NAV,
        relief="flat",
        padding=(S4, S8),
    )
    style.map("Treeview", background=[("selected", GREEN)], foreground=[("selected", WHITE)])
    for name in ("TCheckbutton", "TRadiobutton"):
        style.configure(name, background=CARD)
    return style


def _install_keyboard_focus(root, style):
    """Use real solid Clam borders for keyboard traversal, not the native dotted ring."""
    if hasattr(root, "_crypto_input_modality"):
        return
    root._crypto_input_modality = "mouse"
    tag = "CryptoKeyboardFocus"
    ttk_controls = (ttk.Button, ttk.Entry, ttk.Combobox, ttk.Checkbutton, ttk.Radiobutton,
                    ttk.Notebook, ttk.Treeview, ttk.Spinbox)
    tk_controls = (tk.Button, tk.Entry, tk.Text, tk.Checkbutton, tk.Radiobutton, tk.Spinbox)

    def paint(widget, visible):
        if isinstance(widget, ttk_controls):
            current = widget.cget("style") or widget.winfo_class()
            base = current.removeprefix("Keyboard.")
            keyboard = "Keyboard." + base
            if visible:
                if keyboard not in root._crypto_focus_styles:
                    layout = style.layout(base)
                    if (
                        isinstance(widget, (ttk.Checkbutton, ttk.Radiobutton, ttk.Notebook, ttk.Treeview))
                        and not base.startswith("Segment.")
                    ):
                        layout = [("Button.border", {"sticky": "nswe", "children": layout})]
                    style.layout(keyboard, layout)
                    style.configure(keyboard, borderwidth=FOCUS_WIDTH)
                    ring = [("!disabled", FOCUS), ("disabled", EDGE)]
                    style.map(keyboard, bordercolor=ring, lightcolor=ring, darkcolor=ring)
                    root._crypto_focus_styles.add(keyboard)
                if current != keyboard:
                    widget.configure(style=keyboard)
            elif current.startswith("Keyboard."):
                widget.configure(style=base)
        elif isinstance(widget, tk_controls):
            border = getattr(widget, "_crypto_focus_border", widget)
            border.configure(
                highlightcolor=FOCUS,
                highlightbackground=getattr(border, "_crypto_idle_edge", border.cget("background")),
                highlightthickness=FOCUS_WIDTH if visible else getattr(border, "_crypto_idle_width", 0),
            )

    def map_widget(event):
        widget = event.widget
        if not isinstance(widget, tk.Misc):
            return  # Tcl-owned widgets (for example native combobox listboxes).
        if tag not in widget.bindtags():
            widget.bindtags((tag, *widget.bindtags()))
        if (
            isinstance(widget, tk_controls)
            and not isinstance(widget, ttk_controls)
            and not hasattr(widget, "_crypto_idle_width")
        ):
            widget._crypto_idle_width = int(widget.cget("highlightthickness"))
            widget._crypto_idle_edge = widget.cget("highlightbackground")
            if isinstance(widget, tk.Entry):  # Classic entries in stdlib dialogs.
                from secure_messaging.ui.win_ime import bind_composition_font, protect_masked_entry

                bind_composition_font(widget)
                if widget.cget("show"):
                    protect_masked_entry(widget)

    def mode(event, mode):
        root._crypto_input_modality = mode
        try:
            target = root.focus_get()
        except (KeyError, tk.TclError):
            return  # Tcl-owned controls have no Python widget wrapper.
        if target is not None:
            paint(target, mode == "keyboard")

    root._crypto_focus_styles = set()
    root.bind_all("<Map>", map_widget, add="+")
    for sequence in ("<KeyPress-Tab>", "<KeyPress-ISO_Left_Tab>", "<<TraverseIn>>"):
        root.bind_class(tag, sequence, lambda event: mode(event, "keyboard"))
    root.bind_class(tag, "<ButtonPress-1>", lambda event: mode(event, "mouse"))
    root.bind_class(
        tag, "<FocusIn>", lambda event: paint(event.widget, root._crypto_input_modality == "keyboard")
    )
    root.bind_class(tag, "<FocusOut>", lambda event: paint(event.widget, False))
    root._crypto_paint_focus = paint


def bind_keyboard_focus(widget, *, border=None):
    """Keep multiline editors in the form's tab order and record the idle outline."""
    if isinstance(widget, tk.Text):
        def traverse(_, reverse=False):
            target = widget.tk_focusPrev() if reverse else widget.tk_focusNext()
            if target:
                target.focus_set()
            return "break"

        widget.bind("<Tab>", traverse)
        widget.bind("<Shift-Tab>", lambda event: traverse(event, True))
        widget.bind("<ISO_Left_Tab>", lambda event: traverse(event, True))

    if border is not None:
        target = border if isinstance(border, tk.Misc) else widget
        widget._crypto_focus_border = target
        target._crypto_idle_width = int(target.cget("highlightthickness"))
        target._crypto_idle_edge = (
            target.cget("highlightbackground") if isinstance(border, tk.Misc) else border
        )


def set_control_style(widget, name):
    root = widget._root()
    active = str(widget.cget("style")).startswith("Keyboard.")
    widget.configure(style=name)
    if active and hasattr(root, "_crypto_paint_focus"):
        root._crypto_paint_focus(widget, True)


def _install_scroll_thumb(root, style):
    if "Crypto.Vertical.Scrollbar.thumb" in style.element_names():
        return

    def thumb(color, vertical):
        width, height = (S8, S16) if vertical else (S16, S8)
        image = tk.PhotoImage(master=root, width=width, height=height)
        # A six-pixel shape within the eight-pixel hit area; curve the ends.
        for pos in range(S16):
            edge = min(pos, S16 - 1 - pos)
            pad = 3 if edge == 0 else 2 if edge == 1 else 1
            box = (pad, pos, S8 - pad, pos + 1) if vertical else (pos, pad, pos + 1, S8 - pad)
            image.put(color, to=box)
        return image

    retained = []
    for axis, vertical in (("Vertical", True), ("Horizontal", False)):
        idle, active, disabled = [
            thumb(color, vertical) for color in (SCROLLBAR_THUMB, SCROLLBAR_HOVER, DISABLED_FG)
        ]
        retained.extend((idle, active, disabled))
        style.element_create(
            f"Crypto.{axis}.Scrollbar.thumb",
            "image",
            idle,
            ("disabled", disabled),
            ("pressed", active),
            ("active", active),
            border=(1, 4, 1, 4) if vertical else (4, 1, 4, 1),
            sticky="nswe",
        )
    root._crypto_thumb_images = retained


def _rounded(canvas, x1, y1, x2, y2, radius, **opts):
    radius = max(0, min(radius, (x2 - x1) / 2, (y2 - y1) / 2))
    r = radius
    path = (
        x1 + r,
        y1,
        x2 - r,
        y1,
        x2,
        y1,
        x2,
        y1 + r,
        x2,
        y2 - r,
        x2,
        y2,
        x2 - r,
        y2,
        x1 + r,
        y2,
        x1,
        y2,
        x1,
        y2 - r,
        x1,
        y1 + r,
        x1,
        y1,
    )
    return canvas.create_polygon(*path, smooth=True, splinesteps=14, **opts)


class Card(tk.Canvas):
    """Rounded paper and restrained shadow; place the content inside .body."""

    def __init__(self, parent, *, padding=S12, bg=None, color=CARD, stretch=False, **opts):
        if bg is None:
            bg = parent.cget("bg")
        super().__init__(parent, bg=bg, width=1, height=1, highlightthickness=0, bd=0, **opts)
        self.padding = max(padding, S8)
        self.color = color
        self.stretch = stretch
        self.body = tk.Frame(self, bg=color)
        self._item = self.create_window(self.padding, self.padding, anchor="nw", window=self.body)
        self._pending = None
        self.bind("<Configure>", self.request_layout, add="+")
        self.body.bind("<Configure>", self.request_layout, add="+")
        self.bind("<Destroy>", self._cancel, add="+")
        self.request_layout()

    def _cancel(self, _event):
        if self._pending is not None:
            self.after_cancel(self._pending)
            self._pending = None

    def request_layout(self, _event=None):
        """Remeasure after content changes even if the stretched body hasn't resized."""
        if self._pending is None:
            self._pending = self.after_idle(self._fit)

    def _fit(self):
        self._pending = None
        width = self.winfo_width()
        natural = self.body.winfo_reqheight() + 2 * self.padding + S4
        if int(self.cget("height")) != natural:
            self.configure(height=natural)
        height = max(natural, self.winfo_height()) if self.stretch else natural
        self.itemconfigure(
            self._item,
            width=max(1, width - 2 * self.padding),
            height=max(1, height - 2 * self.padding - S4) if self.stretch else 0,
        )
        self.delete("paper")
        if width > 2 * self.padding:
            _rounded(self, 1, 3, width - 1, height - 1, RADIUS, fill=SHADOW, tags="paper")
            _rounded(
                self,
                0,
                0,
                width - 1,
                height - S4,
                RADIUS,
                fill=self.color,
                outline=BORDER,
                tags="paper",
            )
            self.tag_lower("paper", self._item)


class Tooltip:
    """Show the name of an icon-only control on hover and keyboard focus."""

    def __init__(self, widget, text, *, enabled=lambda: True):
        self.widget = widget
        self.text = text
        self.enabled = enabled
        self.pending = None
        self.popup = None
        for event in ("<Enter>", "<FocusIn>"):
            widget.bind(event, self.start, add="+")
        for event in ("<Leave>", "<FocusOut>", "<ButtonPress>", "<Destroy>"):
            widget.bind(event, self.hide, add="+")

    def start(self, _event=None):
        self.hide()
        if self.enabled():
            self.pending = self.widget.after(450, self.show)

    def show(self):
        self.pending = None
        if not self.enabled() or not self.widget.winfo_ismapped():
            return
        self.popup = tk.Toplevel(self.widget, bg=NAV)
        self.popup.withdraw()
        self.popup.overrideredirect(True)
        tk.Label(
            self.popup,
            text=self.text,
            font=(FONT, SMALL),
            fg=WHITE,
            bg=NAV,
            padx=S8,
            pady=S4,
        ).pack()
        popup = self.popup
        popup.update_idletasks()
        # Layout can dispatch a focus or destroy event that hides this tooltip.
        if self.popup is not popup:
            return
        x = self.widget.winfo_rootx() + self.widget.winfo_width() + S4
        y = self.widget.winfo_rooty()
        if x + self.popup.winfo_reqwidth() > self.widget.winfo_screenwidth():
            x = max(0, self.widget.winfo_rootx() - self.popup.winfo_reqwidth() - S4)
        self.popup.geometry(f"+{x}+{max(0, y)}")
        self.popup.deiconify()
        self.popup.lift()

    def hide(self, _event=None):
        if self.pending is not None:
            self.widget.after_cancel(self.pending)
            self.pending = None
        if self.popup is not None:
            self.popup.destroy()
            self.popup = None
