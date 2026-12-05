"""Giao diện Tạo và Quản lý khóa RSA 2048-bit (2 tab: Tạo khóa & Quản lý khóa)."""

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog

from core.key_manager import (
    RSA_KEY_SIZE,
    generate_rsa_keypair,
    is_encrypted_private_key_pem,
    load_private_key_from_pem,
    load_public_key_from_pem,
    save_keypair_to_pem,
    serialize_private_key_pem,
    serialize_public_key_pem,
)
from gui.theme import (
    ACCENT_BLUE,
    ACCENT_BLUE_HOVER,
    ACCENT_GOLD,
    ACCENT_GREEN,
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


KEYS_DIR = Path(__file__).resolve().parent.parent / "keys"


class KeyView(tk.Frame):
    """Màn hình Tạo và Quản lý khóa RSA khớp với thiết kế mục 2.4.2."""

    def __init__(self, master: tk.Widget, on_back) -> None:
        super().__init__(master, bg=BG_MAIN)
        self.on_back = on_back

        self.private_key = None
        self.public_key = None
        self.active_password: str | None = None
        self.show_pwd = False

        self._build_ui()

    def _build_ui(self) -> None:
        # Thanh tiêu đề + nút quay lại
        header = tk.Frame(self, bg=BG_MAIN)
        header.pack(fill="x", padx=24, pady=(16, 8))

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
            text="Quản lý khóa RSA",
            bg=BG_MAIN,
            fg=TEXT_PRIMARY,
            font=FONT_TITLE,
        ).pack(side="left", padx=16)

        # Thanh tab phẳng bằng nhau có gạch chân xanh dương (khớp Hình 2.9, tránh lỗi nhảy chiều cao ttk.Notebook)
        shell = tk.Frame(self, bg=BG_CARD, highlightbackground=BORDER, highlightthickness=1)
        shell.pack(fill="both", expand=True, padx=24, pady=(8, 20))

        tab_bar = tk.Frame(shell, bg=BG_INPUT)
        tab_bar.pack(fill="x")

        self._tab_buttons: dict[str, tuple[tk.Button, tk.Frame]] = {}
        for key, label in (("create", "Tạo khóa"), ("manage", "Quản lý khóa")):
            wrap = tk.Frame(tab_bar, bg=BG_INPUT)
            wrap.pack(side="left")
            btn = tk.Button(
                wrap,
                text=label,
                command=lambda k=key: self._select_tab(k),
                bg=BG_INPUT,
                fg=TEXT_MUTED,
                activebackground=BG_CARD,
                activeforeground=TEXT_PRIMARY,
                relief="flat",
                bd=0,
                highlightthickness=0,
                font=FONT_LABEL,
                padx=24,
                pady=11,
                cursor="hand2",
            )
            btn.pack()
            indicator = tk.Frame(wrap, bg=BG_INPUT, height=3)
            indicator.pack(fill="x")
            self._tab_buttons[key] = (btn, indicator)

        tk.Frame(shell, bg=BORDER, height=1).pack(fill="x")

        self.tab_body = tk.Frame(shell, bg=BG_CARD)
        self.tab_body.pack(fill="both", expand=True)

        self.tab_create = tk.Frame(self.tab_body, bg=BG_CARD)
        self.tab_manage = tk.Frame(self.tab_body, bg=BG_CARD)

        self._build_create_tab()
        self._build_manage_tab()
        self._select_tab("create")

    def _select_tab(self, name: str) -> None:
        self.tab_create.pack_forget()
        self.tab_manage.pack_forget()
        target = self.tab_create if name == "create" else self.tab_manage
        target.pack(fill="both", expand=True)

        for key, (btn, indicator) in self._tab_buttons.items():
            active = key == name
            btn.config(fg=TEXT_PRIMARY if active else TEXT_MUTED)
            indicator.config(bg=ACCENT_BLUE if active else BG_INPUT)

    def _build_create_tab(self) -> None:
        form = tk.Frame(self.tab_create, bg=BG_CARD)
        form.pack(fill="both", expand=True, padx=36, pady=28)

        # Dòng 1: Kích thước khóa cố định 2048 bit
        self._make_row_label(form, "Kích thước khóa:", 0)
        size_box = tk.Label(
            form,
            text=f"{RSA_KEY_SIZE} bit (Chuẩn an toàn cố định)",
            bg=BG_INPUT,
            fg=ACCENT_BLUE,
            font=FONT_LABEL,
            anchor="w",
            padx=12,
            pady=9,
            highlightbackground=BORDER,
            highlightthickness=1,
        )
        size_box.grid(row=0, column=1, sticky="ew", pady=8)

        # Dòng 2: Mật khẩu bảo vệ khóa bí mật
        self._make_row_label(form, "Mật khẩu bảo vệ khóa bí mật:", 1)
        pwd_wrap = tk.Frame(form, bg=BG_INPUT, highlightbackground=BORDER, highlightthickness=1)
        pwd_wrap.grid(row=1, column=1, sticky="ew", pady=8)

        self.pwd_var = tk.StringVar()
        self.pwd_entry = tk.Entry(
            pwd_wrap,
            textvariable=self.pwd_var,
            show="•",
            bg=BG_INPUT,
            fg=TEXT_PRIMARY,
            insertbackground=TEXT_PRIMARY,
            relief="flat",
            font=FONT_BODY,
        )
        self.pwd_entry.pack(side="left", fill="x", expand=True, padx=10, pady=8)

        self.toggle_btn = tk.Button(
            pwd_wrap,
            text="Hiện",
            command=self._toggle_password,
            bg=BG_INPUT,
            fg=TEXT_MUTED,
            activebackground=BG_INPUT,
            activeforeground=TEXT_PRIMARY,
            relief="flat",
            font=FONT_BODY,
            cursor="hand2",
            padx=10,
        )
        self.toggle_btn.pack(side="right")

        # Dòng 3: Xác nhận mật khẩu
        self._make_row_label(form, "Xác nhận mật khẩu:", 2)
        confirm_wrap = tk.Frame(form, bg=BG_INPUT, highlightbackground=BORDER, highlightthickness=1)
        confirm_wrap.grid(row=2, column=1, sticky="ew", pady=8)

        self.confirm_var = tk.StringVar()
        self.confirm_entry = tk.Entry(
            confirm_wrap,
            textvariable=self.confirm_var,
            show="•",
            bg=BG_INPUT,
            fg=TEXT_PRIMARY,
            insertbackground=TEXT_PRIMARY,
            relief="flat",
            font=FONT_BODY,
        )
        self.confirm_entry.pack(fill="x", expand=True, padx=10, pady=8)

        form.columnconfigure(0, weight=0, minsize=220)
        form.columnconfigure(1, weight=1)

        # Nút Tạo cặp khóa
        btn_row = tk.Frame(form, bg=BG_CARD)
        btn_row.grid(row=3, column=0, columnspan=2, pady=(24, 10))

        tk.Button(
            btn_row,
            text="Tạo cặp khóa",
            command=self._handle_generate_keys,
            bg=ACCENT_BLUE,
            fg="#ffffff",
            activebackground=ACCENT_BLUE_HOVER,
            activeforeground="#ffffff",
            relief="flat",
            font=(FONT_LABEL[0], 11, "bold"),
            padx=32,
            pady=10,
            cursor="hand2",
        ).pack()

        self.create_status_lbl = tk.Label(
            form,
            text="Nhập mật khẩu để mã hóa bảo vệ khóa bí mật (PKCS#8) khi tạo và lưu khóa.",
            bg=BG_CARD,
            fg=TEXT_MUTED,
            font=FONT_BODY,
            wraplength=520,
        )
        self.create_status_lbl.grid(row=4, column=0, columnspan=2, pady=(8, 0))

    def _build_manage_tab(self) -> None:
        container = tk.Frame(self.tab_manage, bg=BG_CARD)
        container.pack(fill="both", expand=True, padx=28, pady=20)

        self.manage_status_lbl = tk.Label(
            container,
            text="Trạng thái: Chưa có khóa nào được tạo hoặc nạp.",
            bg=BG_CARD,
            fg=ACCENT_GOLD,
            font=FONT_LABEL,
            anchor="w",
        )
        self.manage_status_lbl.pack(fill="x", pady=(0, 10))

        # Vùng xem trước nội dung PEM
        tk.Label(
            container,
            text="Xem trước thông tin khóa (định dạng PEM):",
            bg=BG_CARD,
            fg=TEXT_MUTED,
            font=FONT_BODY,
            anchor="w",
        ).pack(fill="x")

        self.preview_text = tk.Text(
            container,
            height=12,
            bg=BG_INPUT,
            fg=TEXT_PRIMARY,
            font=FONT_MONO,
            relief="flat",
            highlightbackground=BORDER,
            highlightthickness=1,
            padx=10,
            pady=8,
            state="disabled",
        )
        self.preview_text.pack(fill="both", expand=True, pady=(6, 14))

        # Nút Lưu và Tải khóa (.pem)
        actions = tk.Frame(container, bg=BG_CARD)
        actions.pack(fill="x")

        tk.Button(
            actions,
            text="Lưu cặp khóa (.pem)",
            command=self._handle_save_keys,
            bg=ACCENT_BLUE,
            fg="#ffffff",
            activebackground=ACCENT_BLUE_HOVER,
            activeforeground="#ffffff",
            relief="flat",
            font=FONT_LABEL,
            padx=18,
            pady=9,
            cursor="hand2",
        ).pack(side="left", padx=(0, 12))

        tk.Button(
            actions,
            text="Tải tệp khóa (.pem)",
            command=self._handle_load_key,
            bg=BG_INPUT,
            fg=TEXT_PRIMARY,
            activebackground=BORDER,
            activeforeground=TEXT_PRIMARY,
            relief="flat",
            font=FONT_LABEL,
            padx=18,
            pady=9,
            highlightbackground=BORDER,
            highlightthickness=1,
            cursor="hand2",
        ).pack(side="left")

    @staticmethod
    def _make_row_label(parent: tk.Widget, text: str, row: int) -> None:
        tk.Label(
            parent,
            text=text,
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            font=FONT_BODY,
            anchor="w",
        ).grid(row=row, column=0, sticky="w", padx=(0, 12), pady=8)

    def _toggle_password(self) -> None:
        self.show_pwd = not self.show_pwd
        char = "" if self.show_pwd else "•"
        self.pwd_entry.config(show=char)
        self.confirm_entry.config(show=char)
        self.toggle_btn.config(text="Ẩn" if self.show_pwd else "Hiện")

    def _set_preview(self, content: str) -> None:
        self.preview_text.config(state="normal")
        self.preview_text.delete("1.0", tk.END)
        self.preview_text.insert("1.0", content)
        self.preview_text.config(state="disabled")

    def _handle_generate_keys(self) -> None:
        pwd = self.pwd_var.get()
        confirm = self.confirm_var.get()

        if not pwd or not pwd.strip():
            messagebox.showwarning("Thiếu mật khẩu", "Vui lòng nhập mật khẩu bảo vệ khóa bí mật.")
            return
        if pwd != confirm:
            messagebox.showerror("Lỗi mật khẩu", "Mật khẩu xác nhận không khớp!")
            return

        try:
            priv, pub = generate_rsa_keypair()
            priv_pem = serialize_private_key_pem(priv, pwd).decode("ascii")
            pub_pem = serialize_public_key_pem(pub).decode("ascii")
        except Exception as exc:
            messagebox.showerror("Lỗi sinh khóa", f"Không thể tạo cặp khóa RSA: {exc}")
            return

        self.private_key = priv
        self.public_key = pub
        self.active_password = pwd

        self.create_status_lbl.config(
            text="✅ Đã tạo cặp khóa RSA 2048-bit thành công! Chuyển sang tab 'Quản lý khóa' để lưu tệp .pem.",
            fg=ACCENT_GREEN,
        )
        self.manage_status_lbl.config(
            text="Trạng thái: Đã tạo cặp khóa RSA 2048-bit mới (sẵn sàng lưu ra tệp .pem).",
            fg=ACCENT_GREEN,
        )
        self._set_preview(f"--- PUBLIC KEY ---\n{pub_pem}\n--- ENCRYPTED PRIVATE KEY (PKCS#8) ---\n{priv_pem}")
        self._select_tab("manage")

    def _handle_save_keys(self) -> None:
        if self.private_key is None or self.public_key is None:
            messagebox.showwarning("Chưa có khóa", "Chưa có cặp khóa RSA trong bộ nhớ để lưu.")
            return

        pwd = self.active_password or self.pwd_var.get()
        if not pwd:
            pwd = simpledialog.askstring(
                "Mật khẩu bảo vệ",
                "Nhập mật khẩu mã hóa khóa bí mật:",
                show="•",
                parent=self,
            )
            if not pwd:
                return

        folder = filedialog.askdirectory(
            title="Chọn thư mục lưu cặp khóa (.pem)",
            initialdir=str(KEYS_DIR) if KEYS_DIR.is_dir() else None,
        )
        if not folder:
            return

        priv_path = Path(folder) / "private_key.pem"
        pub_path = Path(folder) / "public_key.pem"

        if priv_path.exists() or pub_path.exists():
            overwrite = messagebox.askyesno(
                "Xác nhận ghi đè",
                "Thư mục đã có sẵn tệp private_key.pem hoặc public_key.pem.\nBạn có muốn ghi đè không?",
            )
            if not overwrite:
                return

        try:
            save_keypair_to_pem(self.private_key, self.public_key, priv_path, pub_path, pwd)
        except Exception as exc:
            messagebox.showerror("Lỗi ghi tệp", f"Lưu tệp khóa không thành công:\n{exc}")
            return

        messagebox.showinfo(
            "Lưu khóa thành công",
            f"Đã lưu thành công:\n• {pub_path}\n• {priv_path}\n\n"
            "Lưu ý bảo mật: Tuyệt đối không chia sẻ tệp private_key.pem cho người khác!",
        )

    def _handle_load_key(self) -> None:
        file_path = filedialog.askopenfilename(
            title="Chọn tệp khóa RSA (.pem)",
            initialdir=str(KEYS_DIR) if KEYS_DIR.is_dir() else None,
            filetypes=[("PEM files", "*.pem"), ("All files", "*.*")],
        )
        if not file_path:
            return

        try:
            raw_bytes = Path(file_path).read_bytes()
        except OSError as exc:
            messagebox.showerror("Lỗi đọc tệp", f"Không thể đọc tệp:\n{exc}")
            return

        try:
            if b"PUBLIC KEY" in raw_bytes:
                pub = load_public_key_from_pem(file_path)
                self.public_key = pub
                self.private_key = None
                self.active_password = None
                self.manage_status_lbl.config(
                    text=f"Trạng thái: Đã nạp Public Key ({Path(file_path).name}).",
                    fg=ACCENT_GREEN,
                )
                self._set_preview(raw_bytes.decode("utf-8", errors="replace"))
                messagebox.showinfo("Thành công", "Đã nạp Public Key hợp lệ!")
                return

            pwd = None
            if is_encrypted_private_key_pem(raw_bytes):
                pwd = simpledialog.askstring(
                    "Giải mã khóa bí mật",
                    "Nhập mật khẩu để giải mã tệp Private Key:",
                    show="•",
                    parent=self,
                )
                if pwd is None:
                    return

            priv = load_private_key_from_pem(file_path, password=pwd)
            self.private_key = priv
            self.public_key = priv.public_key()
            self.active_password = pwd
            self.manage_status_lbl.config(
                text=f"Trạng thái: Đã nạp Private Key ({Path(file_path).name}).",
                fg=ACCENT_GREEN,
            )
            self._set_preview(raw_bytes.decode("utf-8", errors="replace"))
            messagebox.showinfo("Thành công", "Đã giải mã và nạp Private Key hợp lệ!")
        except ValueError as exc:
            messagebox.showerror("Tệp khóa không hợp lệ", str(exc))
