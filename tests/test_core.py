"""Kiểm thử đơn vị cho toàn bộ lõi mật mã RSA 2048-bit + SHA-256."""

import tempfile
import unittest
from pathlib import Path

from core.key_manager import (
    RSA_KEY_SIZE,
    generate_rsa_keypair,
    is_encrypted_private_key_pem,
    load_private_key_from_pem,
    load_public_key_from_pem,
    save_keypair_to_pem,
)
from core.signer import compute_sha256_hex, sign_file
from core.verifier import verify_file


class TestCoreCryptography(unittest.TestCase):
    """Kiểm thử sinh khóa, lưu khóa mã hóa mật khẩu, ký số và phát hiện sửa đổi."""

    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp_dir.name)
        self.priv_path = self.base / "private_key.pem"
        self.pub_path = self.base / "public_key.pem"
        self.password = "MatKhauAnToan@2026"

        priv, pub = generate_rsa_keypair()
        self.assertEqual(priv.key_size, RSA_KEY_SIZE)
        save_keypair_to_pem(priv, pub, self.priv_path, self.pub_path, self.password)

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_private_key_is_encrypted_and_requires_correct_password(self) -> None:
        pem_bytes = self.priv_path.read_bytes()
        self.assertTrue(is_encrypted_private_key_pem(pem_bytes))

        # Tải với đúng mật khẩu thành công
        loaded_priv = load_private_key_from_pem(self.priv_path, self.password)
        self.assertEqual(loaded_priv.key_size, 2048)

        # Sai mật khẩu -> báo lỗi ValueError
        with self.assertRaises(ValueError):
            load_private_key_from_pem(self.priv_path, "SaiMatKhau")

        # Không truyền mật khẩu -> báo lỗi ValueError
        with self.assertRaises(ValueError):
            load_private_key_from_pem(self.priv_path, None)

    def test_reject_invalid_pem_files(self) -> None:
        bad_pem = self.base / "bad.pem"
        bad_pem.write_text("day khong phai file khoa pem", encoding="utf-8")

        with self.assertRaises(ValueError):
            load_public_key_from_pem(bad_pem)
        with self.assertRaises(ValueError):
            load_private_key_from_pem(bad_pem, self.password)

    def test_sign_and_verify_txt_and_detect_1_char_tamper(self) -> None:
        doc_path = self.base / "hop_dong.txt"
        sig_path = self.base / "hop_dong.txt.sig"
        doc_path.write_text("Hop dong giao dich so 01 - So tien: 1000000 VND", encoding="utf-8")

        digest = compute_sha256_hex(doc_path)
        self.assertEqual(len(digest), 64)

        # Ký không ghi file (chỉ lấy chuỗi Base64)
        out_none, sig_only_b64 = sign_file(doc_path, self.priv_path, None, self.password)
        self.assertIsNone(out_none)
        self.assertTrue(len(sig_only_b64) > 0)

        out_path, sig_b64 = sign_file(doc_path, self.priv_path, sig_path, self.password)
        self.assertEqual(out_path, sig_path)
        self.assertTrue(len(sig_b64) > 0)

        # Văn bản nguyên vẹn -> Hợp lệ
        ok, _ = verify_file(doc_path, sig_path, self.pub_path)
        self.assertTrue(ok)

        # Sửa đúng 1 ký tự -> Không hợp lệ
        doc_path.write_text("Hop dong giao dich so 01 - So tien: 2000000 VND", encoding="utf-8")
        ok_tampered, _ = verify_file(doc_path, sig_path, self.pub_path)
        self.assertFalse(ok_tampered)

    def test_sign_and_verify_pdf_and_detect_1_byte_tamper(self) -> None:
        pdf_path = self.base / "hop_dong.pdf"
        sig_path = self.base / "hop_dong.pdf.sig"
        pdf_bytes = b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF"
        pdf_path.write_bytes(pdf_bytes)

        sign_file(pdf_path, self.priv_path, sig_path, self.password)
        ok, _ = verify_file(pdf_path, sig_path, self.pub_path)
        self.assertTrue(ok)

        # Sửa 1 byte trong PDF -> Không hợp lệ
        pdf_path.write_bytes(pdf_bytes.replace(b"1.4", b"1.5"))
        ok_tampered, _ = verify_file(pdf_path, sig_path, self.pub_path)
        self.assertFalse(ok_tampered)

    def test_wrong_public_key_and_corrupted_sig(self) -> None:
        doc_path = self.base / "test.txt"
        sig_path = self.base / "test.txt.sig"
        doc_path.write_text("Noi dung goc", encoding="utf-8")
        sign_file(doc_path, self.priv_path, sig_path, self.password)

        # Dùng Public Key của cặp khóa khác
        other_priv, other_pub = generate_rsa_keypair()
        other_pub_path = self.base / "other_pub.pem"
        save_keypair_to_pem(
            other_priv, other_pub, self.base / "other_priv.pem", other_pub_path, "Other@123"
        )
        ok_wrong_key, _ = verify_file(doc_path, sig_path, other_pub_path)
        self.assertFalse(ok_wrong_key)

        # Tệp .sig bị hỏng định dạng Base64
        sig_path.write_text("!!!not-base64!!!", encoding="utf-8")
        with self.assertRaises(ValueError):
            verify_file(doc_path, sig_path, self.pub_path)


if __name__ == "__main__":
    unittest.main()
