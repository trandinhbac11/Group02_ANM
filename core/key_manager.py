"""Quản lý vòng đời cặp khóa RSA 2048-bit (sinh, mã hóa PKCS#8, lưu và tải tệp .pem)."""

from pathlib import Path
from typing import Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

RSA_KEY_SIZE = 2048
RSA_PUBLIC_EXPONENT = 65537


def generate_rsa_keypair() -> Tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    """Sinh cặp khóa RSA 2048-bit bằng bộ sinh số ngẫu nhiên an toàn mật mã (CSPRNG)."""
    private_key = rsa.generate_private_key(
        public_exponent=RSA_PUBLIC_EXPONENT,
        key_size=RSA_KEY_SIZE,
    )
    return private_key, private_key.public_key()


def serialize_private_key_pem(private_key: rsa.RSAPrivateKey, password: str) -> bytes:
    """Chuyển khóa bí mật sang định dạng PEM (PKCS#8) có mã hóa bảo vệ bằng mật khẩu."""
    if not password or not password.strip():
        raise ValueError("Mật khẩu bảo vệ khóa bí mật không được để trống.")
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password.encode("utf-8")),
    )


def serialize_public_key_pem(public_key: rsa.RSAPublicKey) -> bytes:
    """Chuyển khóa công khai sang định dạng PEM (SubjectPublicKeyInfo)."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def save_keypair_to_pem(
    private_key: rsa.RSAPrivateKey,
    public_key: rsa.RSAPublicKey,
    private_path: str | Path,
    public_path: str | Path,
    password: str,
) -> Tuple[Path, Path]:
    """Lưu tách biệt khóa bí mật (mã hóa mật khẩu) và khóa công khai ra hai tệp .pem."""
    priv_pem = serialize_private_key_pem(private_key, password)
    pub_pem = serialize_public_key_pem(public_key)

    priv_file = Path(private_path)
    pub_file = Path(public_path)
    priv_file.parent.mkdir(parents=True, exist_ok=True)
    pub_file.parent.mkdir(parents=True, exist_ok=True)

    priv_file.write_bytes(priv_pem)
    pub_file.write_bytes(pub_pem)
    return priv_file, pub_file


def is_encrypted_private_key_pem(pem_bytes: bytes) -> bool:
    """Kiểm tra nhanh tệp PEM có phải khóa bí mật đang được mã hóa mật khẩu hay không."""
    return b"BEGIN ENCRYPTED PRIVATE KEY" in pem_bytes


def load_private_key_from_pem(
    file_path: str | Path, password: str | None = None
) -> rsa.RSAPrivateKey:
    """Đọc và giải mã tệp khóa bí mật RSA (.pem)."""
    path = Path(file_path)
    if not path.is_file():
        raise ValueError("Không tìm thấy tệp khóa bí mật.")
    data = path.read_bytes()
    if not data.strip():
        raise ValueError("Tệp khóa bí mật bị rỗng.")

    pwd_bytes = password.encode("utf-8") if password is not None else None
    try:
        key = serialization.load_pem_private_key(data, password=pwd_bytes)
    except TypeError as exc:
        raise ValueError("Tệp khóa bí mật yêu cầu mật khẩu giải mã.") from exc
    except ValueError as exc:
        raise ValueError("Tệp khóa không hợp lệ hoặc sai mật khẩu giải mã.") from exc

    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("Tệp không phải là khóa bí mật RSA hợp lệ.")
    return key


def load_public_key_from_pem(file_path: str | Path) -> rsa.RSAPublicKey:
    """Đọc và kiểm tra tính hợp lệ của tệp khóa công khai RSA (.pem)."""
    path = Path(file_path)
    if not path.is_file():
        raise ValueError("Không tìm thấy tệp khóa công khai.")
    data = path.read_bytes()
    if not data.strip():
        raise ValueError("Tệp khóa công khai bị rỗng.")

    try:
        key = serialization.load_pem_public_key(data)
    except ValueError as exc:
        raise ValueError("Tệp khóa công khai không đúng định dạng PEM hợp lệ.") from exc

    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError("Tệp không phải là khóa công khai RSA hợp lệ.")
    return key
