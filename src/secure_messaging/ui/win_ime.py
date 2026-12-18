"""Match the Windows IME composition font to a focused Tk editor."""

import sys
import tkinter as tk
from ctypes import POINTER, Structure, byref, c_size_t, c_ssize_t, c_void_p, wintypes
from ctypes import c_int as ctypes_int
from functools import lru_cache


class _LogFont(Structure):
    # LOGFONTW: five signed 32-bit dimensions, eight byte flags and 32 WCHARs.
    _fields_ = (
        [
            (name, wintypes.LONG)
            for name in ("height", "width", "escapement", "orientation", "weight")
        ]
        + [
            (name, wintypes.BYTE)
            for name in (
                "italic",
                "underline",
                "strikeout",
                "charset",
                "out",
                "clip",
                "quality",
                "pitch",
            )
        ]
        + [("family", wintypes.WCHAR * 32)]
    )


@lru_cache(maxsize=1)
def _functions():
    from ctypes import WinDLL

    imm = WinDLL("imm32", use_last_error=True)
    get_context = imm.ImmGetContext
    get_context.argtypes = (wintypes.HWND,)
    get_context.restype = c_void_p
    set_font = imm.ImmSetCompositionFontW
    set_font.argtypes = (c_void_p, POINTER(_LogFont))
    set_font.restype = wintypes.BOOL
    release = imm.ImmReleaseContext
    release.argtypes = (wintypes.HWND, c_void_p)
    release.restype = wintypes.BOOL
    return get_context, set_font, release


def match_composition_font(editor):
    """Set only the preedit font; leave composition, layout and input events alone."""
    if sys.platform != "win32":
        return False
    try:
        if not editor.winfo_exists() or editor.focus_get() != editor:
            return False
        actual = iter(
            editor.tk.splitlist(
                editor.tk.call("font", "actual", editor.cget("font"), "-displayof", str(editor))
            )
        )
        attrs = dict(zip(actual, actual, strict=True))
        size = int(attrs["-size"])
        pixels = editor.winfo_fpixels(f"{size}p") if size > 0 else abs(size)
        font = _LogFont(
            height=-max(1, round(pixels)),
            weight=700 if attrs["-weight"] == "bold" else 400,
            italic=attrs["-slant"] == "italic",
            underline=int(attrs["-underline"]),
            strikeout=int(attrs["-overstrike"]),
            charset=1,  # DEFAULT_CHARSET; let Windows select Unicode glyphs.
            family=attrs["-family"][:31],
        )
        get_context, set_font, release = _functions()
        hwnd = editor.winfo_id()
        context = get_context(hwnd)
        if not context:
            return False
        try:
            return bool(set_font(context, byref(font)))
        finally:
            release(hwnd, context)
    except (AttributeError, OSError, tk.TclError):
        return False


def bind_composition_font(editor):
    if sys.platform == "win32":
        # The IME selects the native window on focus. Wait until Tk finishes it.
        editor.bind(
            "<FocusIn>", lambda _: editor.after_idle(match_composition_font, editor), add="+"
        )


_WM_NCDESTROY = 0x0082
_WM_IME_STARTCOMPOSITION = 0x010D
_WM_IME_COMPOSITION = 0x010F
_WM_IME_SETCONTEXT = 0x0281
_WM_IME_NOTIFY = 0x0282
_GCS_RESULTSTR = 0x0800
_IME_TEXT_WINDOWS = 0xC000000F  # Composition, reading and candidate windows, not soft keyboards.
_CANDIDATE_UPDATE = {0x0003, 0x0005}
_PASSWORD_SUBCLASSES = {}


def filter_password_ime(message, wparam, lparam):
    # Tk itself receives committed Unicode and renders the configured mask.
    # Do not let Windows render the intermediate plain text over that widget.
    if message == _WM_IME_SETCONTEXT:
        return message, wparam, lparam & ~_IME_TEXT_WINDOWS
    if message == _WM_IME_STARTCOMPOSITION:
        return None
    if message == _WM_IME_COMPOSITION and not (lparam & _GCS_RESULTSTR):
        return None
    if message == _WM_IME_NOTIFY and wparam in _CANDIDATE_UPDATE:
        return None
    return message, wparam, lparam


@lru_cache(maxsize=1)
def _subclass_functions():
    from ctypes import WINFUNCTYPE, WinDLL

    callback = WINFUNCTYPE(
        c_ssize_t,
        wintypes.HWND,
        wintypes.UINT,
        wintypes.WPARAM,
        wintypes.LPARAM,
        c_size_t,
        c_size_t,
    )
    controls = WinDLL("comctl32", use_last_error=True)
    install, remove = controls.SetWindowSubclass, controls.RemoveWindowSubclass
    install.argtypes = (wintypes.HWND, callback, c_size_t, c_size_t)
    remove.argtypes = (wintypes.HWND, callback, c_size_t)
    install.restype = remove.restype = wintypes.BOOL
    default = controls.DefSubclassProc
    default.argtypes = (wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
    default.restype = c_ssize_t
    return callback, install, remove, default


@lru_cache(maxsize=1)
def _keyboard_functions():
    from ctypes import WinDLL

    user = WinDLL("user32", use_last_error=True)
    get = user.GetKeyboardLayout
    get.argtypes, get.restype = (wintypes.DWORD,), c_void_p
    listing = user.GetKeyboardLayoutList
    listing.argtypes = (ctypes_int, POINTER(c_void_p))
    listing.restype = ctypes_int
    set_layout = user.ActivateKeyboardLayout
    set_layout.argtypes, set_layout.restype = (c_void_p, wintypes.UINT), c_void_p
    return get, listing, set_layout


def _bind_private_keyboard(editor):
    """Temporarily use an installed US layout only on this UI thread."""
    get, listing, activate = _keyboard_functions()
    count = listing(0, None)
    if not 0 < count <= 128:
        return
    layouts = (c_void_p * count)()
    available = listing(count, layouts)
    english = next((h for h in layouts[:available] if h and (h & 0xFFFF) == 0x0409), None)
    if english is None:
        return
    previous = None

    def enter(_event=None):
        nonlocal previous
        if not editor.cget("show") or previous is not None:
            return
        current = get(0)
        if current is not None and current != english and activate(english, 0):
            previous = current

    def leave(_event=None):
        nonlocal previous
        if previous is not None:
            if get(0) == english:
                activate(previous, 0)
            previous = None

    editor.bind("<FocusIn>", enter, add="+")
    editor.bind("<FocusOut>", leave, add="+")
    editor.bind("<Destroy>", leave, add="+")
    if editor.focus_get() == editor:
        enter()


def protect_masked_entry(editor):
    if sys.platform != "win32":
        return False
    try:
        callback, install, remove, default = _subclass_functions()
        handle = editor.winfo_id()
    except (AttributeError, OSError, tk.TclError):
        return False
    if handle in _PASSWORD_SUBCLASSES:
        return True

    @callback
    def handler(hwnd, message, wparam, lparam, subclass, _reference):
        if message == _WM_NCDESTROY:
            remove(hwnd, handler, subclass)
            _PASSWORD_SUBCLASSES.pop(handle, None)
        elif message in (
            _WM_IME_SETCONTEXT,
            _WM_IME_STARTCOMPOSITION,
            _WM_IME_COMPOSITION,
            _WM_IME_NOTIFY,
        ):
            try:
                masked = bool(editor.cget("show"))
            except tk.TclError:
                masked = True
            if masked:
                filtered = filter_password_ime(message, wparam, lparam)
                if filtered is None:
                    return 0
                message, wparam, lparam = filtered
        return default(hwnd, message, wparam, lparam)

    if not install(handle, handler, 1, 0):
        return False
    _PASSWORD_SUBCLASSES[handle] = handler
    try:
        _bind_private_keyboard(editor)
    except (AttributeError, OSError, tk.TclError):
        pass
    return True
