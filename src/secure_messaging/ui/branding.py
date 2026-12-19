import sys
import tkinter as tk
from pathlib import Path

ASSETS = Path(__file__).with_name("assets")


def configure_dpi():
    """Let Tk draw at Windows system DPI rather than stretching a 96-DPI bitmap."""
    if sys.platform != "win32":
        return

    import ctypes

    try:
        # Tk 8.6 uses one system scaling value. Do not switch to per-monitor v2.
        set_awareness = ctypes.windll.shcore.SetProcessDpiAwareness
        set_awareness.argtypes = [ctypes.c_int]
        set_awareness.restype = ctypes.c_long
        result = set_awareness(1)  # PROCESS_SYSTEM_DPI_AWARE
        if (result & 0xFFFFFFFF) in (0, 0x80070005):
            return  # Succeeded, or awareness already set by the process host.
    except (AttributeError, OSError):
        pass
    try:
        ctypes.windll.user32.SetProcessDPIAware()  # Windows versions without shcore.
    except (AttributeError, OSError):
        pass


def configure_taskbar():
    if sys.platform == "win32":
        import ctypes

        set_id = ctypes.OleDLL("shell32").SetCurrentProcessExplicitAppUserModelID
        set_id.argtypes = [ctypes.c_wchar_p]
        set_id.restype = ctypes.HRESULT
        set_id("CryptoLab.SecureMessaging.Desktop")


def brand_label(parent, **style):
    interpreter = parent._root()
    icon = getattr(interpreter, "_cryptolab_brand_image", None)
    if icon is None:
        icon = tk.PhotoImage(master=interpreter, file=ASSETS / "cryptolab-32.png")
        interpreter._cryptolab_brand_image = icon
    label = tk.Label(parent, text="CryptoLab", image=icon, compound="left", padx=5, **style)
    label.logo = icon
    return label


def set_window_icon(root):
    if sys.platform == "win32":
        icon_path = str(ASSETS / "cryptolab.ico")
        root.iconbitmap(default=icon_path)
        root.iconbitmap(icon_path)
        return
    icons = [
        tk.PhotoImage(master=root, file=ASSETS / f"cryptolab-{size}.png") for size in (32, 128)
    ]
    root.iconphoto(True, *icons)
