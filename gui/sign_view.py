"""Giao diện Ký số văn bản (.txt/.pdf) bằng RSA-PSS + SHA-256 (khớp Hình 2.10 & Tuần 3 GĐ4)."""

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox

from core.signer import compute_sha256_hex, sign_file
from gui.theme import (
    ACCENT_BLUE,
    ACCENT_BLUE_HOVER,
    ACCENT_GREEN,
    ACCENT_RED,
    BG_CARD,
    BG_INPUT,
    BG_MAIN,
    BORDER,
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


class SignView(tk.Frame):
    """Màn hình Ký số văn bản kết nối trực tiếp với core.signer."""

    def __init__(self, master: tk.Widget, on_back) -> None:
        super().__init__(master, bg=BG_MAIN)
        self.on_back = on_back
        self.show_pwd = False
        self.last_signature_b64: str = ""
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
            text="Ký số văn bản",
            bg=BG_MAIN,
            fg=TEXT_PRIMARY,
            font=FONT_TITLE,
        ).pack(side="left", padx=16)

        # Khung biểu mẫu chính
        card = tk.Frame(self, bg=BG_CARD, highlightbackground=BORDER, highlightthickness=1)
        card.pack(fill="x", padx=24, pady=(4, 12))

        form = tk.Frame(card, bg=BG_CARD)
        form.pack(fill="x", padx=24, pady=20)
        form.columnconfigure(0, weight=0, minsize=185)
        form.columnconfigure(1, weight=1)
        form.columnconfigure(2, weight=0)

        self.doc_var = tk.StringVar()
        self.key_var = tk.StringVar()
        self.pwd_var = tk.StringVar()
        self.out_var = tk.StringVar()

        self._build_file_row(form, 0, "Chọn tệp cần ký:", self.doc_var, "Chọn tệp", self._browse_document)
        self._build_file_row(form, 1, "Chọn khóa bí mật:", self.key_var, "Chọn tệp", self._browse_private_key)
        self._build_password_row(form, 2)
        self._build_file_row(form, 3, "Tệp chữ ký đầu ra:", self.out_var, "Chọn nơi lưu", self._browse_output)

        # Nút hành động chính duy nhất
        action_bar = tk.Frame(form, bg=BG_CARD)
        action_bar.grid(row=4, column=0, columnspan=3, pady=(16, 4))

        tk.Button(
            action_bar,
            text="Ký số",
            command=self._handle_sign,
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

        # Khu vực dữ liệu mật mã (SHA-256 & chữ ký Base64)
        output_card = tk.Frame(self, bg=BG_CARD, highlightbackground=BORDER, highlightthickness=1)
        output_card.pack(fill="both", expand=True, padx=24, pady=(0, 20))

        out_inner = tk.Frame(output_card, bg=BG_CARD)
        out_inner.pack(fill="both", expand=True, padx=24, pady=16)

        tk.Label(
            out_inner,
            text="Giá trị băm SHA-256 (256-bit):",
            bg=BG_CARD,
            fg=TEXT_MUTED,
            font=FONT_BODY,
            anchor="w",
        ).pack(fill="x")

        self.hash_var = tk.StringVar(value="—")
        tk.Entry(
            out_inner,
            textvariable=self.hash_var,
            state="readonly",
            readonlybackground=BG_INPUT,
            fg=TEXT_PRIMARY,
            font=FONT_MONO,
            relief="flat",
            highlightbackground=BORDER,
            highlightthickness=1,
        ).pack(fill="x", pady=(4, 10), ipady=6)

        sig_header = tk.Frame(out_inner, bg=BG_CARD)
        sig_header.pack(fill="x")

        tk.Label(
            sig_header,
            text="Chữ ký số RSA-PSS (Base64):",
            bg=BG_CARD,
            fg=TEXT_MUTED,
            font=FONT_BODY,
            anchor="w",
        ).pack(side="left")

        tk.Button(
            sig_header,
            text="Lưu tệp .sig",
            command=self._handle_save_signature_as,
            bg=BG_INPUT,
            fg=TEXT_PRIMARY,
            activebackground=BORDER,
            activeforeground=TEXT_PRIMARY,
            relief="flat",
            font=FONT_BODY,
            padx=10,
            pady=3,
            highlightbackground=BORDER,
            highlightthickness=1,
            cursor="hand2",
        ).pack(side="right", padx=(8, 0))

        tk.Button(
            sig_header,
            text="Sao chép Base64",
            command=self._handle_copy_base64,
            bg=BG_INPUT,
            fg=TEXT_PRIMARY,
            activebackground=BORDER,
            activeforeground=TEXT_PRIMARY,
            relief="flat",
            font=FONT_BODY,
            padx=10,
            pady=3,
            highlightbackground=BORDER,
            highlightthickness=1,
            cursor="hand2",
        ).pack(side="right")

        self.sig_text = tk.Text(
            out_inner,
            height=4,
            bg=BG_INPUT,
            fg=TEXT_PRIMARY,
            font=FONT_MONO,
            relief="flat",
            highlightbackground=BORDER,
            highlightthickness=1,
            padx=10,
            pady=8,
            wrap="char",
            state="disabled",
        )
        self.sig_text.pack(fill="both", expand=True, pady=(6, 8))

        self.status_lbl = tk.Label(
            out_inner,
            text="Chọn tệp văn bản (.txt hoặc .pdf), khóa bí mật (.pem) và nhập mật khẩu để ký số.",
            bg=BG_CARD,
            fg=TEXT_MUTED,
            font=FONT_BODY,
            anchor="w",
        )
        self.status_lbl.pack(fill="x")

    def _build_file_row(
        self, parent: tk.Widget, row: int, label: str, var: tk.StringVar, btn_text: str, cmd
    ) -> None:
        tk.Label(
            parent,
            text=label,
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            font=FONT_BODY,
            anchor="w",
        ).grid(row=row, column=0, sticky="w", padx=(0, 12), pady=6)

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
        ).grid(row=row, column=1, sticky="ew", pady=6, ipady=6)

        tk.Button(
            parent,
            text=btn_text,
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
        ).grid(row=row, column=2, sticky="e", padx=(10, 0), pady=6)

    def _build_password_row(self, parent: tk.Widget, row: int) -> None:
        tk.Label(
            parent,
            text="Mật khẩu khóa bí mật:",
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            font=FONT_BODY,
            anchor="w",
        ).grid(row=row, column=0, sticky="w", padx=(0, 12), pady=6)

        self.pwd_entry = tk.Entry(
            parent,
            textvariable=self.pwd_var,
            show="•",
            bg=BG_INPUT,
            fg=TEXT_PRIMARY,
            insertbackground=TEXT_PRIMARY,
            relief="flat",
            font=FONT_BODY,
            highlightbackground=BORDER,
            highlightthickness=1,
        )
        self.pwd_entry.grid(row=row, column=1, sticky="ew", pady=6, ipady=6)

        self.toggle_btn = tk.Button(
            parent,
            text="Hiện",
            command=self._toggle_password,
            bg=BG_INPUT,
            fg=TEXT_MUTED,
            activebackground=BORDER,
            activeforeground=TEXT_PRIMARY,
            relief="flat",
            font=FONT_BODY,
            padx=14,
            pady=6,
            highlightbackground=BORDER,
            highlightthickness=1,
            cursor="hand2",
        )
        self.toggle_btn.grid(row=row, column=2, sticky="ew", padx=(10, 0), pady=6)

    def _toggle_password(self) -> None:
        self.show_pwd = not self.show_pwd
        self.pwd_entry.config(show="" if self.show_pwd else "•")
        self.toggle_btn.config(text="Ẩn" if self.show_pwd else "Hiện")

    def _set_signature_box(self, text: str) -> None:
        self.sig_text.config(state="normal")
        self.sig_text.delete("1.0", tk.END)
        self.sig_text.insert("1.0", text)
        self.sig_text.config(state="disabled")

    def _browse_document(self) -> None:
        path = filedialog.askopenfilename(
            title="Chọn tệp văn bản cần ký (.txt hoặc .pdf)",
            filetypes=[("Văn bản hỗ trợ", "*.txt *.pdf"), ("Text files", "*.txt"), ("PDF files", "*.pdf")],
        )
        if not path:
            return
        self.doc_var.set(path)
        doc_path = Path(path)
        default_dir = SIGNATURES_DIR if SIGNATURES_DIR.is_dir() else doc_path.parent
        self.out_var.set(str(default_dir / f"{doc_path.name}.sig"))
        try:
            self.hash_var.set(compute_sha256_hex(doc_path))
            self.status_lbl.config(text=f"Đã nạp tệp {doc_path.name} và tính giá trị băm SHA-256.", fg=TEXT_MUTED)
        except ValueError as exc:
            self.hash_var.set("—")
            self.status_lbl.config(text=str(exc), fg=ACCENT_RED)

    def _browse_private_key(self) -> None:
        path = filedialog.askopenfilename(
            title="Chọn khóa bí mật RSA (.pem)",
            initialdir=str(KEYS_DIR) if KEYS_DIR.is_dir() else None,
            filetypes=[("PEM files", "*.pem"), ("All files", "*.*")],
        )
        if path:
            self.key_var.set(path)

    def _browse_output(self) -> None:
        initial_name = "signature.sig"
        if self.doc_var.get().strip():
            initial_name = f"{Path(self.doc_var.get().strip()).name}.sig"
        path = filedialog.asksaveasfilename(
            title="Chọn nơi lưu tệp chữ ký số (.sig)",
            initialdir=str(SIGNATURES_DIR) if SIGNATURES_DIR.is_dir() else None,
            initialfile=initial_name,
            defaultextension=".sig",
            filetypes=[("Signature files", "*.sig"), ("All files", "*.*")],
        )
        if path:
            self.out_var.set(path)

    def _handle_sign(self) -> None:
        doc = self.doc_var.get().strip()
        priv = self.key_var.get().strip()
        out = self.out_var.get().strip() or None
        pwd = self.pwd_var.get() or None

        if not doc:
            messagebox.showwarning("Thiếu tệp văn bản", "Chọn tệp văn bản (.txt hoặc .pdf) cần ký.")
            return
        if not priv:
            messagebox.showwarning("Thiếu khóa bí mật", "Chọn tệp khóa bí mật (.pem) trước khi ký.")
            return

        try:
            digest = compute_sha256_hex(doc)
            saved_path, sig_b64 = sign_file(doc, priv, out, password=pwd)
        except ValueError as exc:
            self.status_lbl.config(text=str(exc), fg=ACCENT_RED)
            messagebox.showerror("Ký số không thành công", str(exc))
            return
        except OSError as exc:
            msg = f"Không thể đọc/ghi tệp: {exc}"
            self.status_lbl.config(text=msg, fg=ACCENT_RED)
            messagebox.showerror("Lỗi tệp", msg)
            return

        self.last_signature_b64 = sig_b64
        self.hash_var.set(digest)
        self._set_signature_box(sig_b64)

        if saved_path is not None:
            self.status_lbl.config(text=f"Ký số thành công. Đã lưu chữ ký tại: {saved_path}", fg=ACCENT_GREEN)
            messagebox.showinfo("Ký số thành công", f"Đã tạo và lưu tệp chữ ký số:\n{saved_path}")
        else:
            self.status_lbl.config(
                text="Ký số thành công. Bạn có thể sao chép Base64 hoặc nhấn 'Lưu tệp .sig'.",
                fg=ACCENT_GREEN,
            )

    def _handle_copy_base64(self) -> None:
        if not self.last_signature_b64:
            messagebox.showwarning("Chưa có chữ ký", "Thực hiện ký số trước khi sao chép chuỗi Base64.")
            return
        self.clipboard_clear()
        self.clipboard_append(self.last_signature_b64)
        self.status_lbl.config(text="Đã sao chép chuỗi chữ ký Base64 vào bộ nhớ tạm.", fg=ACCENT_GREEN)

    def _handle_save_signature_as(self) -> None:
        if not self.last_signature_b64:
            messagebox.showwarning("Chưa có chữ ký", "Thực hiện ký số trước khi lưu tệp chữ ký.")
            return
        initial_name = "signature.sig"
        if self.doc_var.get().strip():
            initial_name = f"{Path(self.doc_var.get().strip()).name}.sig"
        path = filedialog.asksaveasfilename(
            title="Lưu tệp chữ ký số (.sig)",
            initialdir=str(SIGNATURES_DIR) if SIGNATURES_DIR.is_dir() else None,
            initialfile=initial_name,
            defaultextension=".sig",
            filetypes=[("Signature files", "*.sig"), ("All files", "*.*")],
        )
        if not path:
            return
        try:
            Path(path).write_text(self.last_signature_b64, encoding="utf-8")
            self.out_var.set(path)
            self.status_lbl.config(text=f"Đã lưu tệp chữ ký tại: {path}", fg=ACCENT_GREEN)
        except OSError as exc:
            messagebox.showerror("Lỗi ghi tệp", f"Không thể lưu tệp chữ ký:\n{exc}")
