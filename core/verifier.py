"""Xác thực chữ ký số (.sig) và kiểm tra tính toàn vẹn tệp văn bản (.txt/.pdf)."""

import base64
import binascii
from pathlib import Path
from typing import Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from core.key_manager import load_public_key_from_pem
from core.signer import read_document_bytes


def load_signature_bytes(signature_path: str | Path) -> bytes:
    """Đọc tệp chữ ký số (.sig) dạng Base64 và giải mã về bytes thô."""
    path = Path(signature_path)
    if not path.is_file():
        raise ValueError("Không tìm thấy tệp chữ ký số.")
    raw_text = path.read_text(encoding="utf-8", errors="strict").strip()
    if not raw_text:
        raise ValueError("Tệp chữ ký số bị rỗng.")
    try:
        return base64.b64decode(raw_text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Tệp chữ ký số (.sig) không đúng định dạng Base64 hợp lệ.") from exc


def verify_file(
    document_path: str | Path,
    signature_path: str | Path,
    public_key_path: str | Path,
) -> Tuple[bool, str]:
    """
    Xác minh chữ ký số RSA-PSS + SHA-256 trên tệp văn bản.
    Trả về (True/False, thông báo kết quả chi tiết).
    """
    data = read_document_bytes(document_path)
    signature_bytes = load_signature_bytes(signature_path)
    public_key = load_public_key_from_pem(public_key_path)

    try:
        public_key.verify(
            signature_bytes,
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True, "Chữ ký hợp lệ! Văn bản toàn vẹn, chưa bị thay đổi và đúng nguồn gốc."
    except InvalidSignature:
        return (
            False,
            "Chữ ký KHÔNG hợp lệ! Văn bản đã bị chỉnh sửa hoặc chữ ký/khóa công khai không khớp.",
        )
