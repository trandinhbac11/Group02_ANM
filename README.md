# Ứng dụng Ký số và Xác thực văn bản (RSA 2048-bit + SHA-256)

Sản phẩm Bài tập lớn học phần **An ninh mạng** — Đề tài 14: _"Xây dựng sản phẩm ký số và xác thực văn bản bằng thuật toán RSA và hàm băm SHA-256"_.

- **Nhóm thực hiện:** Nhóm 02 — Lớp `20261IT6070002` (Trường CNTT & Truyền thông, Đại học Công nghiệp Hà Nội)

## Tải và chạy nhanh (Windows `.exe`)

Không cần cài Python — tải trực tiếp tệp `RSADigitalSignature.exe` tại trang [Releases](https://github.com/trandinhbac11/Group02_ANM/releases/latest) và chạy ngay trên Windows.

## Cấu trúc dự án

```text
RSA-Digital-Signature/
├── main.py                 # Điểm khởi chạy ứng dụng Desktop
├── core/                   # Xử lý mật mã (RSA 2048-bit, SHA-256, RSA-PSS, PKCS#8)
│   ├── __init__.py
│   ├── key_manager.py      # Sinh, lưu (.pem mã hóa mật khẩu) và tải khóa RSA
│   ├── signer.py           # Băm SHA-256 và ký số tệp .txt/.pdf xuất .sig
│   └── verifier.py         # Xác thực chữ ký số .sig và phát hiện sửa đổi
├── gui/                    # Giao diện người dùng Desktop (Tkinter)
│   ├── __init__.py
│   ├── theme.py            # Bảng màu & style Dark mode thống nhất
│   ├── main_window.py      # Màn hình chính (4 chức năng)
│   ├── key_view.py         # Giao diện Quản lý khóa RSA (2 tab)
│   ├── sign_view.py        # Giao diện Ký số văn bản
│   └── verify_view.py      # Giao diện Xác thực chữ ký
├── tests/
│   └── test_core.py        # Kiểm thử đơn vị cho toàn bộ lõi mật mã
├── assets/                 # Tài nguyên ứng dụng (icon nếu có)
├── keys/                   # Thư mục mẫu lưu khóa .pem (không đẩy khóa thật lên Git)
├── signatures/             # Thư mục mẫu lưu chữ ký .sig
└── requirements.txt
```

## Hướng dẫn cài đặt & chạy (cho thành viên nhóm)

```powershell
# 1. Clone repo và di chuyển vào thư mục dự án
git clone https://github.com/trandinhbac11/Group02_ANM.git
cd Group02_ANM

# 2. Tạo và kích hoạt môi trường ảo
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Cài đặt thư viện
pip install -r requirements.txt

# 4. Chạy kiểm thử lõi mật mã
python -m unittest discover -s tests -v

# 5. Chạy ứng dụng
python main.py
```

## Đóng gói file thực thi `.exe` (Windows)

```powershell
pyinstaller --onefile --windowed --name RSADigitalSignature main.py
```
