import tkinter as tk

from secure_messaging.entities.identity import User
from secure_messaging.ui.branding import brand_label
from secure_messaging.ui.desktop import EDGE, FONT, INK, NAV, PAPER, TEAL, WHITE


def show_profiles(root, on_select):
    root.title("CryptoLab · Chọn chế độ")
    root.geometry("900x600")
    root.minsize(620, 520)
    root.configure(bg=PAPER)
    panel = tk.Frame(root, bg=WHITE, padx=32, pady=26, highlightthickness=1,
                     highlightbackground=EDGE)
    panel.place(relx=.5, rely=.5, anchor="center")
    brand_label(panel, bg=WHITE, fg=TEAL,
             font=(FONT, 12, "bold")).pack(anchor="w")
    tk.Label(panel, text="Bạn muốn vào vai ai?", bg=WHITE, fg=INK,
             font=(FONT, 22, "bold")).pack(anchor="w", pady=(2, 14))
    tk.Label(panel, text="Lần đầu dùng? Chọn Alice để tạo khóa và ký.\n"
             "Dùng Đổi chế độ ở thanh bên để chuyển sang Bob hoặc Admin.",
             bg=WHITE, fg=INK, font=(FONT, 10), justify="left",
             wraplength=365).pack(anchor="w", pady=(0, 10))
    for user, label in ((User("Alice"), "Alice    ·    Tạo khóa và ký"),
                        (User("Bob"), "Bob     ·    Xác minh chữ ký"),
                        (User("admin", "admin"), "Admin  ·    Quản lý và xem nhật ký")):
        button = tk.Button(panel, text=label, command=lambda u=user: on_select(u),
                           anchor="w", padx=16, pady=10, bg=NAV if user.is_admin() else TEAL,
                           fg=WHITE, activebackground=INK, activeforeground=WHITE, relief="flat",
                           cursor="hand2", font=(FONT, 12, "bold"))
        button.pack(fill="x", pady=4)
        button.bind("<Return>", lambda event: event.widget.invoke())
        if user.name == "Alice":
            button.focus_set()
