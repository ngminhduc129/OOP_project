from pathlib import Path
import sys
import tkinter as tk


ASSETS = Path(__file__).with_name("assets")


def configure_taskbar():
    if sys.platform == "win32":
        import ctypes
        set_id = ctypes.OleDLL("shell32").SetCurrentProcessExplicitAppUserModelID
        set_id.argtypes = [ctypes.c_wchar_p]
        set_id.restype = ctypes.HRESULT
        set_id("CryptoLab.SecureMessaging.Desktop")


def brand_label(parent, **style):
    icon = tk.PhotoImage(master=parent, file=ASSETS / "cryptolab-32.png")
    label = tk.Label(parent, text="CryptoLab", image=icon, compound="left", padx=5, **style)
    label.logo = icon
    return label


def set_window_icon(root):
    if sys.platform == "win32":
        icon_path = str(ASSETS / "cryptolab.ico")
        root.iconbitmap(default=icon_path)
        root.iconbitmap(icon_path)
        return
    icons = [tk.PhotoImage(master=root, file=ASSETS / f"cryptolab-{size}.png")
             for size in (32, 128)]
    root.iconphoto(True, *icons)
