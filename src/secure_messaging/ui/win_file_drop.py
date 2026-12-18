"""Small optional WM_DROPFILES target for a Tk canvas on Windows.

The callback stays on Tk's GUI thread and only hands a path to the view. The
window that owns the drop handle always frees it, and never reads a file here.
"""

import ctypes
import sys
import tkinter as tk
from ctypes import wintypes

_WM_DROPFILES = 0x0233
_WM_NCDESTROY = 0x0082
# Hold Python callbacks as long as the native control still uses them.
_SUBCLASSES = {}


def bind_file_drop(widget, receive):
    """Return False on platforms without a native target; file picker still works."""
    if sys.platform != "win32":
        return False
    try:
        shell = ctypes.WinDLL("shell32", use_last_error=True)
        controls = ctypes.WinDLL("comctl32", use_last_error=True)
        callback = ctypes.WINFUNCTYPE(
            ctypes.c_ssize_t,
            wintypes.HWND,
            wintypes.UINT,
            wintypes.WPARAM,
            wintypes.LPARAM,
            ctypes.c_size_t,
            ctypes.c_size_t,
        )
        install, remove, default = (
            controls.SetWindowSubclass,
            controls.RemoveWindowSubclass,
            controls.DefSubclassProc,
        )
        install.argtypes = (wintypes.HWND, callback, ctypes.c_size_t, ctypes.c_size_t)
        remove.argtypes = (wintypes.HWND, callback, ctypes.c_size_t)
        default.argtypes = (wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
        install.restype = remove.restype = wintypes.BOOL
        default.restype = ctypes.c_ssize_t
        accept, query, finish = shell.DragAcceptFiles, shell.DragQueryFileW, shell.DragFinish
        accept.argtypes, accept.restype = (wintypes.HWND, wintypes.BOOL), None
        query.argtypes = (wintypes.HANDLE, wintypes.UINT, wintypes.LPWSTR, wintypes.UINT)
        query.restype = wintypes.UINT
        finish.argtypes, finish.restype = (wintypes.HANDLE,), None
        handle = widget.winfo_id()
    except (AttributeError, OSError, tk.TclError):
        return False

    pending = set()

    def drop_job(args):
        token = None

        def deliver():
            pending.discard(token)
            if widget.winfo_exists():
                receive(*args)

        token = widget.after_idle(deliver)
        pending.add(token)

    def cleanup(*_):
        if handle in _SUBCLASSES and remove(handle, proc, 1):
            accept(handle, False)
            _SUBCLASSES.pop(handle, None)
        for token in tuple(pending):
            try:
                widget.after_cancel(token)
            except tk.TclError:
                pass
        pending.clear()

    @callback
    def proc(hwnd, message, wparam, lparam, _subclass, _ref):
        if message == _WM_DROPFILES:
            try:
                count = query(wparam, 0xFFFFFFFF, None, 0)
                path = None
                if count == 1:
                    length = query(wparam, 0, None, 0)
                    if 0 < length < 32768:
                        buffer = ctypes.create_unicode_buffer(length + 1)
                        if query(wparam, 0, buffer, length + 1) == length:
                            path = buffer.value
                drop_job((path, count > 1))
            except (OSError, ValueError, tk.TclError):
                pass
            finally:
                finish(wparam)
            return 0
        if message == _WM_NCDESTROY:
            remove(hwnd, proc, 1)
            _SUBCLASSES.pop(hwnd, None)
        return default(hwnd, message, wparam, lparam)

    if not install(handle, proc, 1, 0):
        return False
    _SUBCLASSES[handle] = proc
    accept(handle, True)
    widget.bind("<Destroy>", cleanup, add="+")
    return True
