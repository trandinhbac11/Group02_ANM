"""Giao diện Xác thực chữ ký số RSA-PSS + SHA-256 (khớp Hình 2.11 & Tuần 3 GĐ5)."""

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox

from core.signer import compute_sha256_hex
from core.verifier import verify_file
from gui.theme import (
    ACCENT_BLUE,
    ACCENT_BLUE_HOVER,
    ACCENT_GOLD,
    ACCENT_GREEN,
    ACCENT_RED,
    BG_CARD,
    BG_ERROR,
    BG_INPUT,
    BG_MAIN,
    BG_SUCCESS,
    BG_WARN,
    BORDER,
    BORDER_ERROR,
    BORDER_SUCCESS,
    BORDER_WARN,
    FONT_BODY,
    FONT_LABEL,
    FONT_MONO,
    FONT_TITLE,
    TEXT_MUTED,
    TEXT_PRIMARY,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
KEYS_DIR = PROJECT_ROOT / "keys"
SIGNATURES_DIR = PROJECT_ROOT / "signatures"


class VerifyView(tk.Frame):
    """Màn hình Xác thực chữ ký số kết nối trực tiếp với core.verifier."""

    def __init__(self, master: tk.Widget, on_back) -> None:
        super().__init__(master, bg=BG_MAIN)
        self.on_back = on_back
        self._build_ui()

    def _build_ui(self) -> None:
        header = tk.Frame(self, bg=BG_MAIN)
        header.pack(fill="x", padx=24, pady=(16, 10))

        tk.Button(
            header,
            text="← Quay lại",
            command=self.on_back,
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            activebackground=BORDER,
            activeforeground=TEXT_PRIMARY,
            relief="flat",
            padx=12,
            pady=5,
            font=FONT_BODY,
            cursor="hand2",
        ).pack(side="left")

        tk.Label(
            header,
            text="Xác thực chữ ký",
            bg=BG_MAIN,
            fg=TEXT_PRIMARY,
            font=FONT_TITLE,
        ).pack(side="left", padx=16)

        # Khung chọn 3 tệp đầu vào (khớp Hình 2.11)
        card = tk.Frame(self, bg=BG_CARD, highlightbackground=BORDER, highlightthickness=1)
        card.pack(fill="x", padx=24, pady=(4, 14))

        form = tk.Frame(card, bg=BG_CARD)
        form.pack(fill="x", padx=24, pady=20)
        form.columnconfigure(0, weight=0, minsize=185)
        form.columnconfigure(1, weight=1)
        form.columnconfigure(2, weight=0)

        self.doc_var = tk.StringVar()
        self.sig_var = tk.StringVar()
        self.pub_var = tk.StringVar()

        self._build_file_row(form, 0, "Chọn tệp cần xác thực:", self.doc_var, self._browse_document)
        self._build_file_row(form, 1, "Chọn tệp chữ ký:", self.sig_var, self._browse_signature)
        self._build_file_row(form, 2, "Chọn khóa công khai:", self.pub_var, self._browse_public_key)

        action_bar = tk.Frame(form, bg=BG_CARD)
        action_bar.grid(row=3, column=0, columnspan=3, pady=(18, 4))

        tk.Button(
            action_bar,
            text="Kiểm tra",
            command=self._handle_verify,
            bg=ACCENT_BLUE,
            fg="#ffffff",
            activebackground=ACCENT_BLUE_HOVER,
            activeforeground="#ffffff",
            relief="flat",
            font=(FONT_LABEL[0], 11, "bold"),
            padx=36,
            pady=9,
            cursor="hand2",
        ).pack()

        # Banner kết quả xác thực nổi bật (khớp Hình 2.11)
        self.result_banner = tk.Frame(self, bg=BG_CARD, highlightbackground=BORDER, highlightthickness=1)
        self.result_banner.pack(fill="x", padx=24, pady=(0, 14))

        banner_inner = tk.Frame(self.result_banner, bg=BG_CARD)
        banner_inner.pack(fill="x", padx=22, pady=18)
        self.banner_inner = banner_inner

        self.badge_canvas = tk.Canvas(
            banner_inner, width=44, height=44, bg=BG_CARD, highlightthickness=0
        )
        self.badge_canvas.pack(side="left", padx=(0, 16))

        text_col = tk.Frame(banner_inner, bg=BG_CARD)
        text_col.pack(side="left", fill="x", expand=True)
        self.text_col = text_col

        self.verdict_title = tk.Label(
            text_col,
            text="Chưa thực hiện kiểm tra",
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            font=(FONT_LABEL[0], 12, "bold"),
            anchor="w",
        )
        self.verdict_title.pack(fill="x")

        self.verdict_detail = tk.Label(
            text_col,
            text="Chọn tệp văn bản (.txt/.pdf), tệp chữ ký (.sig) và khóa công khai (.pem), sau đó nhấn Kiểm tra.",
            bg=BG_CARD,
            fg=TEXT_MUTED,
            font=FONT_BODY,
            anchor="w",
            justify="left",
            wraplength=600,
        )
        self.verdict_detail.pack(fill="x", pady=(3, 0))

        # Khu vực hiển thị mã băm SHA-256 đối chiếu
        digest_card = tk.Frame(self, bg=BG_CARD, highlightbackground=BORDER, highlightthickness=1)
        digest_card.pack(fill="x", padx=24, pady=(0, 20))

        digest_inner = tk.Frame(digest_card, bg=BG_CARD)
        digest_inner.pack(fill="x", padx=22, pady=14)

        tk.Label(
            digest_inner,
            text="Giá trị băm SHA-256 của tệp đang kiểm tra:",
            bg=BG_CARD,
            fg=TEXT_MUTED,
            font=FONT_BODY,
            anchor="w",
        ).pack(fill="x")

        self.hash_var = tk.StringVar(value="—")
        tk.Entry(
            digest_inner,
            textvariable=self.hash_var,
            state="readonly",
            readonlybackground=BG_INPUT,
            fg=TEXT_PRIMARY,
            font=FONT_MONO,
            relief="flat",
            highlightbackground=BORDER,
            highlightthickness=1,
        ).pack(fill="x", pady=(4, 0), ipady=6)

        self._draw_badge("idle")

    def _build_file_row(self, parent: tk.Widget, row: int, label: str, var: tk.StringVar, cmd) -> None:
        tk.Label(
            parent,
            text=label,
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            font=FONT_BODY,
            anchor="w",
        ).grid(row=row, column=0, sticky="w", padx=(0, 12), pady=7)

        tk.Entry(
            parent,
            textvariable=var,
            state="readonly",
            readonlybackground=BG_INPUT,
            fg=TEXT_PRIMARY,
            relief="flat",
            font=FONT_BODY,
            highlightbackground=BORDER,
            highlightthickness=1,
        ).grid(row=row, column=1, sticky="ew", pady=7, ipady=6)

        tk.Button(
            parent,
            text="Chọn tệp",
            command=cmd,
            bg=BG_INPUT,
            fg=TEXT_PRIMARY,
            activebackground=BORDER,
            activeforeground=TEXT_PRIMARY,
            relief="flat",
            font=FONT_BODY,
            padx=14,
            pady=6,
            highlightbackground=BORDER,
            highlightthickness=1,
            cursor="hand2",
        ).grid(row=row, column=2, sticky="e", padx=(10, 0), pady=7)

    def _draw_badge(self, state: str) -> None:
        self.badge_canvas.delete("all")
        if state == "valid":
            self.badge_canvas.create_oval(2, 2, 42, 42, fill=ACCENT_GREEN, outline="")
            self.badge_canvas.create_text(22, 22, text="✓", fill="#ffffff", font=("Segoe UI", 18, "bold"))
        elif state == "invalid":
            self.badge_canvas.create_oval(2, 2, 42, 42, fill=ACCENT_RED, outline="")
            self.badge_canvas.create_text(22, 22, text="✕", fill="#ffffff", font=("Segoe UI", 16, "bold"))
        elif state == "warn":
            self.badge_canvas.create_oval(2, 2, 42, 42, fill=ACCENT_GOLD, outline="")
            self.badge_canvas.create_text(22, 22, text="!", fill="#11141a", font=("Segoe UI", 18, "bold"))
        else:
            self.badge_canvas.create_oval(2, 2, 42, 42, fill=BG_INPUT, outline=BORDER, width=1)
            self.badge_canvas.create_text(22, 22, text="•", fill=TEXT_MUTED, font=("Segoe UI", 18, "bold"))

    def _set_banner(self, state: str, title: str, detail: str) -> None:
        styles = {
            "valid": (BG_SUCCESS, BORDER_SUCCESS, "#7ee787", TEXT_PRIMARY),
            "invalid": (BG_ERROR, BORDER_ERROR, "#ff7b72", TEXT_PRIMARY),
            "warn": (BG_WARN, BORDER_WARN, ACCENT_GOLD, TEXT_PRIMARY),
            "idle": (BG_CARD, BORDER, TEXT_PRIMARY, TEXT_MUTED),
        }
        bg, border, title_fg, detail_fg = styles[state]
        self.result_banner.config(bg=bg, highlightbackground=border)
        self.banner_inner.config(bg=bg)
        self.badge_canvas.config(bg=bg)
        self.text_col.config(bg=bg)
        self.verdict_title.config(text=title, bg=bg, fg=title_fg)
        self.verdict_detail.config(text=detail, bg=bg, fg=detail_fg)
        self._draw_badge(state)

    def _browse_document(self) -> None:
        path = filedialog.askopenfilename(
            title="Chọn tệp văn bản cần xác thực (.txt hoặc .pdf)",
            filetypes=[("Văn bản hỗ trợ", "*.txt *.pdf"), ("Text files", "*.txt"), ("PDF files", "*.pdf")],
        )
        if not path:
            return
        self.doc_var.set(path)
        try:
            self.hash_var.set(compute_sha256_hex(path))
        except ValueError:
            self.hash_var.set("—")

    def _browse_signature(self) -> None:
        path = filedialog.askopenfilename(
            title="Chọn tệp chữ ký số (.sig)",
            initialdir=str(SIGNATURES_DIR) if SIGNATURES_DIR.is_dir() else None,
            filetypes=[("Signature files", "*.sig"), ("All files", "*.*")],
        )
        if path:
            self.sig_var.set(path)

    def _browse_public_key(self) -> None:
        path = filedialog.askopenfilename(
            title="Chọn tệp khóa công khai RSA (.pem)",
            initialdir=str(KEYS_DIR) if KEYS_DIR.is_dir() else None,
            filetypes=[("PEM files", "*.pem"), ("All files", "*.*")],
        )
        if path:
            self.pub_var.set(path)

    def _handle_verify(self) -> None:
        doc = self.doc_var.get().strip()
        sig = self.sig_var.get().strip()
        pub = self.pub_var.get().strip()

        if not doc or not sig or not pub:
            messagebox.showwarning(
                "Thiếu dữ liệu đầu vào",
                "Cần chọn đủ tệp văn bản (.txt/.pdf), tệp chữ ký (.sig) và khóa công khai (.pem).",
            )
            return

        try:
            self.hash_var.set(compute_sha256_hex(doc))
            is_valid, message = verify_file(doc, sig, pub)
        except ValueError as exc:
            self._set_banner("warn", "Dữ liệu đầu vào không hợp lệ", str(exc))
            return
        except OSError as exc:
            self._set_banner("warn", "Không thể đọc tệp", f"Lỗi hệ thống tệp: {exc}")
            return

        if is_valid:
            self._set_banner(
                "valid",
                "Chữ ký hợp lệ!",
                f"{message}\nLưu ý: Tính xác thực danh tính phụ thuộc vào độ tin cậy của khóa công khai đã nạp.",
            )
        else:
            self._set_banner("invalid", "Chữ ký KHÔNG hợp lệ!", message)
