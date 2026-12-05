"""Băm SHA-256 và ký số tệp văn bản (.txt/.pdf) bằng RSA-PSS."""

import base64
import hashlib
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from core.key_manager import load_private_key_from_pem

SUPPORTED_EXTENSIONS = {".txt", ".pdf"}


def read_document_bytes(file_path: str | Path) -> bytes:
    """Đọc toàn bộ byte gốc của tệp văn bản (.txt hoặc .pdf) để đảm bảo toàn vẹn từng bit."""
    path = Path(file_path)
    if not path.is_file():
        raise ValueError("Không tìm thấy tệp văn bản.")
    if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
        raise ValueError("Chỉ hỗ trợ tệp văn bản định dạng .txt hoặc .pdf.")
    return path.read_bytes()


def compute_sha256_hex(file_path: str | Path) -> str:
    """Tính chuỗi giá trị băm SHA-256 (64 ký tự hex) để hiển thị cho người dùng."""
    data = read_document_bytes(file_path)
    return hashlib.sha256(data).hexdigest()


def sign_file(
    document_path: str | Path,
    private_key_path: str | Path,
    signature_output_path: str | Path | None = None,
    password: str | None = None,
) -> tuple[Path | None, str]:
    """
    Ký số tệp .txt/.pdf bằng thuật toán RSA-PSS + SHA-256.
    Lưu ý: thư viện cryptography tự băm SHA-256 trên data bên trong hàm sign().
    Nếu signature_output_path được truyền vào thì ghi tệp .sig; nếu None thì chỉ trả về Base64.
    """
    data = read_document_bytes(document_path)
    private_key = load_private_key_from_pem(private_key_path, password=password)

    signature_bytes = private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )
    signature_b64 = base64.b64encode(signature_bytes).decode("ascii")

    if signature_output_path is None:
        return None, signature_b64

    out_path = Path(signature_output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(signature_b64, encoding="utf-8")
    return out_path, signature_b64
