"""Bảng màu và cấu hình giao diện Dark Mode thống nhất cho toàn bộ ứng dụng."""

import tkinter as tk
from tkinter import ttk

BG_MAIN = "#161920"
BG_CARD = "#20242d"
BG_INPUT = "#11141a"
BORDER = "#343b48"

ACCENT_BLUE = "#4a90e2"
ACCENT_BLUE_HOVER = "#357abd"
ACCENT_GREEN = "#2ea043"
ACCENT_RED = "#da3633"
ACCENT_GOLD = "#e3b341"

BG_SUCCESS = "#122b1d"
BORDER_SUCCESS = "#23603b"
BG_ERROR = "#2d1417"
BORDER_ERROR = "#7a272a"
BG_WARN = "#2b2313"
BORDER_WARN = "#7d5d1e"

TEXT_PRIMARY = "#f0f4f8"
TEXT_MUTED = "#9aa5b5"

FONT_FAMILY = "Segoe UI"
FONT_TITLE = (FONT_FAMILY, 16, "bold")
FONT_SUBTITLE = (FONT_FAMILY, 11)
FONT_LABEL = (FONT_FAMILY, 10, "bold")
FONT_BODY = (FONT_FAMILY, 10)
FONT_MONO = ("Consolas", 9)


def apply_dark_ttk_theme(root: tk.Tk) -> None:
    """Cấu hình style cho các widget ttk (Notebook, Button, Combobox)."""
    style = ttk.Style(root)
    style.theme_use("clam")

    style.configure("TNotebook", background=BG_MAIN, borderwidth=0)
    style.configure(
        "TNotebook.Tab",
        background=BG_CARD,
        foreground=TEXT_MUTED,
        padding=(18, 9),
        font=(FONT_FAMILY, 10, "bold"),
        borderwidth=0,
    )
    style.map(
        "TNotebook.Tab",
        background=[("selected", BG_INPUT)],
        foreground=[("selected", ACCENT_BLUE)],
    )
    style.configure("Dark.TFrame", background=BG_MAIN)
