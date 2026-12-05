"""Điểm khởi chạy ứng dụng Desktop Ký số và Xác thực văn bản (RSA + SHA-256)."""

import tkinter as tk

from gui.main_window import MainWindow


def main() -> None:
    root = tk.Tk()
    MainWindow(root)
    root.mainloop()


if __name__ == "__main__":
    main()
