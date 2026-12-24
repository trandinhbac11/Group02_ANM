"""Cửa sổ chính điều hướng 4 chức năng của ứng dụng Desktop (khớp Hình 2.8)."""

import tkinter as tk
from tkinter import messagebox

from gui.key_view import KeyView
from gui.sign_view import SignView
from gui.theme import (
    ACCENT_BLUE,
    ACCENT_GOLD,
    ACCENT_GREEN,
    BG_CARD,
    BG_MAIN,
    BORDER,
    FONT_BODY,
    FONT_LABEL,
    FONT_SUBTITLE,
    FONT_TITLE,
    TEXT_MUTED,
    TEXT_PRIMARY,
    apply_dark_ttk_theme,
)
from gui.verify_view import VerifyView


class MainWindow:
    """Điều phối giao diện chính và chuyển đổi các màn hình chức năng."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Ký số & Xác thực văn bản")
        self.root.geometry("820x620")
        self.root.minsize(740, 560)
        self.root.configure(bg=BG_MAIN)

        apply_dark_ttk_theme(self.root)

        self.container = tk.Frame(self.root, bg=BG_MAIN)
        self.container.pack(fill="both", expand=True)

        self.current_frame: tk.Frame | None = None
        self.show_home()

    def _switch_frame(self, frame: tk.Frame, title: str) -> None:
        if self.current_frame is not None:
            self.current_frame.destroy()
        self.current_frame = frame
        self.current_frame.pack(fill="both", expand=True)
        self.root.title(title)

    def show_home(self) -> None:
        home = tk.Frame(self.container, bg=BG_MAIN)

        center = tk.Frame(home, bg=BG_MAIN)
        center.pack(expand=True)

        # Biểu tượng lục giác dấu tích căn giữa tuyệt đối (khớp Hình 2.8, tránh lệch emoji)
        logo = tk.Canvas(center, width=76, height=76, bg=BG_MAIN, highlightthickness=0)
        logo.pack(pady=(0, 10))
        logo.create_polygon(
            38, 6, 66, 22, 66, 54, 38, 70, 10, 54, 10, 22,
            outline=ACCENT_BLUE, fill="", width=3.5, joinstyle="round",
        )
        logo.create_line(
            26, 39, 35, 48, 52, 29,
            fill=ACCENT_BLUE, width=4, capstyle="round", joinstyle="round",
        )

        tk.Label(
            center,
            text="Ứng dụng ký số và xác thực văn bản",
            bg=BG_MAIN,
            fg=TEXT_PRIMARY,
            font=FONT_TITLE,
        ).pack()

        tk.Label(
            center,
            text="RSA & SHA-256",
            bg=BG_MAIN,
            fg=ACCENT_BLUE,
            font=(FONT_TITLE[0], 14, "bold"),
        ).pack(pady=(2, 28))

        # Hàng 4 nút chức năng khớp Hình 2.8
        cards = tk.Frame(center, bg=BG_MAIN)
        cards.pack()

        items = [
            ("🔑", "Quản lý khóa", ACCENT_GOLD, self.show_key_view),
            ("✎", "Ký số", ACCENT_BLUE, self.show_sign_view),
            ("✔", "Xác thực", ACCENT_GREEN, self.show_verify_view),
            ("ℹ", "Giới thiệu", ACCENT_BLUE, self.show_about),
        ]

        for icon, label, color, cmd in items:
            card = tk.Frame(
                cards,
                bg=BG_CARD,
                highlightbackground=BORDER,
                highlightthickness=1,
                width=140,
                height=120,
                cursor="hand2",
            )
            card.pack(side="left", padx=10)
            card.pack_propagate(False)

            lbl_icon = tk.Label(card, text=icon, bg=BG_CARD, fg=color, font=("Segoe UI", 24))
            lbl_icon.pack(pady=(20, 6))
            lbl_text = tk.Label(card, text=label, bg=BG_CARD, fg=TEXT_PRIMARY, font=FONT_LABEL)
            lbl_text.pack()

            for widget in (card, lbl_icon, lbl_text):
                widget.bind("<Button-1>", lambda _e, action=cmd: action())

        tk.Label(
            home,
            text="Ứng dụng ký số và xác thực văn bản bằng RSA 2048-bit & SHA-256",
            bg=BG_MAIN,
            fg=TEXT_MUTED,
            font=FONT_SUBTITLE,
        ).pack(side="bottom", pady=14)

        self._switch_frame(home, "Ký số & Xác thực văn bản")

    def show_key_view(self) -> None:
        self._switch_frame(KeyView(self.container, on_back=self.show_home), "Quản lý khóa RSA")

    def show_sign_view(self) -> None:
        self._switch_frame(SignView(self.container, on_back=self.show_home), "Ký số văn bản")

    def show_verify_view(self) -> None:
        self._switch_frame(VerifyView(self.container, on_back=self.show_home), "Xác thực chữ ký")

    def show_about(self) -> None:
        messagebox.showinfo(
            "Giới thiệu ứng dụng",
            "Đề tài 14: Xây dựng sản phẩm ký số và xác thực văn bản\n"
            "bằng thuật toán RSA và hàm băm SHA-256\n\n"
            "• Chuẩn khóa: RSA 2048-bit (PKCS#8 mã hóa mật khẩu)\n"
            "• Chuẩn ký: RSA-PSS kết hợp SHA-256\n"
            "• Định dạng hỗ trợ: .txt, .pdf | Khóa: .pem | Chữ ký: .sig\n"
            "• Nhóm 02 - Học phần An ninh mạng (HaUI)",
            parent=self.root,
        )
