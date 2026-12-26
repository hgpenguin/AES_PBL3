"""Bộ kiểm thử 15 kịch bản (TC01–TC15): lõi AES-128, PKCS#7, ECB/CBC, PBKDF2, HMAC-SHA256 và ảnh BMP.

Cách chạy: python -m unittest -v test_aes.py
"""

from __future__ import annotations

import os
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from aes import (
    AES,
    HEADER_SIZE,
    MAGIC,
    TAG_SIZE,
    IntegrityError,
    decrypt_bmp,
    decrypt_file,
    derive_key,
    encrypt_bmp,
    encrypt_file,
    generate_key,
    matrix2bytes,
    pad,
    unpad,
)

FIPS_KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
FIPS_PLAINTEXT = bytes.fromhex("00112233445566778899aabbccddeeff")
FIPS_CIPHERTEXT = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
FIPS_ROUND_KEYS = (
    "000102030405060708090a0b0c0d0e0f",
    "d6aa74fdd2af72fadaa678f1d6ab76fe",
    "b692cf0b643dbdf1be9bc5006830b3fe",
    "b6ff744ed2c2c9bf6c590cbf0469bf41",
    "47f7f7bc95353e03f96c32bcfd058dfd",
    "3caaa3e8a99f9deb50f3af57adf622aa",
    "5e390f7df7a69296a7553dc10aa31f6b",
    "14f9701ae35fe28c440adf4d4ea9c026",
    "47438735a41c65b9e016baf4aebf7ad2",
    "549932d1f08557681093ed9cbe2c974e",
    "13111d7fe3944a17f307a78b4d2b30c5",
)

NIST_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
SP800_INIT_VEC = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
SP800_PLAINTEXT = bytes.fromhex(
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52ef"
    "f69f2445df4f9b17ad2b417be66c3710"
)
SP800_ECB = bytes.fromhex(
    "3ad77bb40d7a3660a89ecaf32466ef97"
    "f5d3d58503b9699de785895a96fdbaaf"
    "43b1cd7f598ece23881b00e3ed030688"
    "7b0c785e27e8ad3f8223207104725dd4"
)
SP800_CBC = bytes.fromhex(
    "7649abac8119b246cee98e9b12e9197d"
    "5086cb9b507219ee95db113a917678b2"
    "73bed6b8e3c1743b7116e69e22229516"
    "3ff1caa1681fac09120eca307586e1a7"
)


def make_sample_bmp(width: int = 32, height: int = 16) -> bytes:
    """Tạo dữ liệu ảnh BMP 24-bit đơn giản (nửa trắng, nửa xanh) để kiểm thử."""
    row = b"\xff\xff\xff" * (width // 2) + b"\xc0\x40\x00" * (width - width // 2)
    row += bytes((4 - (len(row) % 4)) % 4)
    pixels = row * height
    header = struct.pack("<2sIHHI", b"BM", 54 + len(pixels), 0, 0, 54)
    dib = struct.pack("<IiiHHIIiiII", 40, width, height, 1, 24, 0, len(pixels), 2835, 2835, 0, 0)
    return header + dib + pixels


class AESWeek4Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.aes = AES(FIPS_KEY)

    # TC01: Mã hóa và giải mã dữ liệu mẫu chuẩn FIPS 197 Phụ lục C.1
    def test_01_fips_197_encrypt_decrypt(self) -> None:
        self.assertEqual(self.aes.encrypt_block(FIPS_PLAINTEXT), FIPS_CIPHERTEXT)
        self.assertEqual(self.aes.decrypt_block(FIPS_CIPHERTEXT), FIPS_PLAINTEXT)

    # TC02: 11 khóa vòng mở rộng khớp FIPS 197 C.1
    def test_02_key_expansion_11_round_keys(self) -> None:
        self.assertEqual(len(self.aes.round_keys), 11)
        actual = tuple(matrix2bytes(rk).hex() for rk in self.aes.round_keys)
        self.assertEqual(actual, FIPS_ROUND_KEYS)

    # TC03: 41 trạng thái trung gian khi mã hóa và khi giải mã (FIPS 197 C.1)
    def test_03_intermediate_states_encrypt_decrypt(self) -> None:
        enc_states: list[tuple[int, str, str]] = []
        ciphertext = self.aes.encrypt_block(
            FIPS_PLAINTEXT, trace=lambda r, step, val: enc_states.append((r, step, val.hex()))
        )
        self.assertEqual(ciphertext, FIPS_CIPHERTEXT)
        self.assertEqual(len(enc_states), 41)
        self.assertEqual(enc_states[1], (0, "AddRoundKey", "00102030405060708090a0b0c0d0e0f0"))
        self.assertEqual(enc_states[2], (1, "SubBytes", "63cab7040953d051cd60e0e7ba70e18c"))
        self.assertEqual(enc_states[3], (1, "ShiftRows", "6353e08c0960e104cd70b751bacad0e7"))
        self.assertEqual(enc_states[4], (1, "MixColumns", "5f72641557f5bc92f7be3b291db9f91a"))
        self.assertEqual(enc_states[5], (1, "AddRoundKey", "89d810e8855ace682d1843d8cb128fe4"))
        self.assertEqual(enc_states[-1], (10, "AddRoundKey", FIPS_CIPHERTEXT.hex()))

        dec_states: list[tuple[int, str, str]] = []
        plaintext = self.aes.decrypt_block(
            FIPS_CIPHERTEXT, trace=lambda r, step, val: dec_states.append((r, step, val.hex()))
        )
        self.assertEqual(plaintext, FIPS_PLAINTEXT)
        self.assertEqual(len(dec_states), 41)
        self.assertEqual(dec_states[0], (0, "Input", FIPS_CIPHERTEXT.hex()))
        self.assertEqual(dec_states[1], (0, "AddRoundKey", "7ad5fda789ef4e272bca100b3d9ff59f"))
        self.assertEqual(dec_states[-2], (10, "InvSubBytes", "00102030405060708090a0b0c0d0e0f0"))
        self.assertEqual(dec_states[-1], (10, "AddRoundKey", FIPS_PLAINTEXT.hex()))

    # TC04: Từ chối khóa, khối dữ liệu, InitVec sai độ dài hoặc sai kiểu
    def test_04_reject_invalid_key_block_init_vec(self) -> None:
        with self.assertRaises(TypeError):
            AES("not_bytes")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            AES(b"short_key")
        with self.assertRaises(ValueError):
            self.aes.encrypt_block(b"short_block")
        with self.assertRaises(ValueError):
            self.aes.decrypt_block(b"short_block")
        with self.assertRaises(ValueError):
            self.aes.cbc_encrypt_blocks(b"A" * 16, b"bad_init_vec")
        with self.assertRaises(ValueError):
            self.aes.ecb_encrypt_blocks(b"not_multiple_of_16")

    # TC05: Đệm và gỡ đệm PKCS#7 với 10 độ dài biên
    def test_05_pkcs7_padding_boundary_lengths(self) -> None:
        for length in (0, 1, 2, 15, 16, 17, 31, 32, 64, 255):
            with self.subTest(length=length):
                raw = os.urandom(length)
                padded = pad(raw)
                self.assertEqual(len(padded) % 16, 0)
                self.assertGreater(len(padded), len(raw))
                self.assertEqual(unpad(padded), raw)

    # TC06: Phát hiện đệm PKCS#7 bị hỏng
    def test_06_pkcs7_reject_corrupt_padding(self) -> None:
        valid = pad(b"Hello PBL3 12345")
        bad_last = bytearray(valid)
        bad_last[-1] = 0xFF
        bad_zero = bytearray(valid)
        bad_zero[-1] = 0x00
        bad_mismatch = bytearray(pad(b"Hello PBL3!"))
        bad_mismatch[-2] ^= 0x01
        for sample in (bytes(bad_last), bytes(bad_zero), bytes(bad_mismatch), b"Not16Bytes", b""):
            with self.assertRaises(ValueError):
                unpad(sample)

    # TC07: Chế độ ECB khớp vector kiểm thử chuẩn NIST SP 800-38A F.1.1 (cùng 4 khối mẫu AES_Core128)
    def test_07_nist_sp800_38a_ecb_vector(self) -> None:
        aes = AES(NIST_KEY)
        self.assertEqual(aes.ecb_encrypt_blocks(SP800_PLAINTEXT), SP800_ECB)
        self.assertEqual(aes.ecb_decrypt_blocks(SP800_ECB), SP800_PLAINTEXT)

    # TC08: Chế độ CBC khớp vector kiểm thử chuẩn NIST SP 800-38A F.2.1
    def test_08_nist_sp800_38a_cbc_vector(self) -> None:
        aes = AES(NIST_KEY)
        self.assertEqual(aes.cbc_encrypt_blocks(SP800_PLAINTEXT, SP800_INIT_VEC), SP800_CBC)
        self.assertEqual(aes.cbc_decrypt_blocks(SP800_CBC, SP800_INIT_VEC), SP800_PLAINTEXT)

    # TC09: So sánh ECB làm lộ khối lặp, CBC tạo các khối bản mã khác nhau
    def test_09_ecb_leaks_repeated_blocks_cbc_hides(self) -> None:
        repeated_pt = b"PBL3_AES128_TEST" * 3 + b"KHOI_CUOI_KHAC!!"
        ecb_ct = self.aes.ecb_encrypt_blocks(repeated_pt)
        ecb_blocks = [ecb_ct[i:i + 16] for i in range(0, 64, 16)]
        self.assertEqual(ecb_blocks[0], ecb_blocks[1])
        self.assertEqual(ecb_blocks[1], ecb_blocks[2])
        self.assertEqual(len(set(ecb_blocks)), 2)

        init_vec = os.urandom(16)
        cbc_ct = self.aes.cbc_encrypt_blocks(repeated_pt, init_vec)
        cbc_blocks = [cbc_ct[i:i + 16] for i in range(0, 64, 16)]
        self.assertEqual(len(set(cbc_blocks)), 4)

    # TC10: CBC độ dài bất kỳ, UTF-8 và sinh InitVec ngẫu nhiên mới mỗi lần
    def test_10_cbc_arbitrary_length_and_fresh_init_vec(self) -> None:
        msg = "Học phần PBL3 - Mã hóa và xác thực AES-128-CBC + HMAC".encode("utf-8")
        init_vec1, ct1 = self.aes.encrypt_cbc(msg)
        init_vec2, ct2 = self.aes.encrypt_cbc(msg)
        self.assertNotEqual(init_vec1, init_vec2)
        self.assertNotEqual(ct1, ct2)
        self.assertEqual(self.aes.decrypt_cbc(ct1, init_vec1), msg)
        self.assertEqual(self.aes.decrypt_cbc(ct2, init_vec2), msg)

    # TC11: Dẫn xuất khóa PBKDF2-HMAC-SHA256 phụ thuộc salt và mật khẩu
    def test_11_pbkdf2_salt_and_password_sensitivity(self) -> None:
        k1, salt1 = derive_key("MatKhauPBL3@2026", iterations=1_000)
        k1_repeat, _ = derive_key("MatKhauPBL3@2026", salt=salt1, iterations=1_000)
        k_diff_salt, _ = derive_key("MatKhauPBL3@2026", iterations=1_000)
        k_diff_pwd, _ = derive_key("MatKhauKhac@2026", salt=salt1, iterations=1_000)
        self.assertEqual(k1, k1_repeat)
        self.assertNotEqual(k1, k_diff_salt)
        self.assertNotEqual(k1, k_diff_pwd)

    # TC12: Định dạng tệp .enc có HMAC-SHA256 đúng công thức kích thước và khôi phục
    def test_12_file_hmac_format_size_and_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            src, enc_pwd, dec_pwd = folder / "raw.bin", folder / "raw.enc", folder / "out.bin"
            raw = os.urandom(500)
            src.write_bytes(raw)

            _, sha_src = encrypt_file(src, enc_pwd, password="MatKhau@2026")
            sha_dec = decrypt_file(enc_pwd, dec_pwd, password="MatKhau@2026")
            expected_size = HEADER_SIZE + 16 * (len(raw) // 16 + 1) + TAG_SIZE
            self.assertEqual(enc_pwd.stat().st_size, expected_size)
            self.assertEqual(sha_src, sha_dec)
            self.assertEqual(dec_pwd.read_bytes(), raw)

    # TC13: HMAC-SHA256 từ chối lật 1 bit ở 7 vị trí và từ chối tệp bị cắt cụt
    def test_13_hmac_reject_tampering_7_positions_and_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            src, enc = folder / "data.bin", folder / "data.bin.enc"
            src.write_bytes(os.urandom(200))
            encrypt_file(src, enc, password="MatKhau@2026")
            original_enc = enc.read_bytes()

            # 7 vị trí: MAGIC(0), Salt(8), InitVec(24), Bản mã đầu(40), giữa(len//2), cuối(-33), Tag(-1)
            positions = (0, 8, 24, 40, len(original_enc) // 2, len(original_enc) - 33, len(original_enc) - 1)
            for idx, pos in enumerate(positions):
                tampered = bytearray(original_enc)
                tampered[pos] ^= 0x01
                bad_file = folder / f"tampered_{idx}.enc"
                out_file = folder / f"rejected_{idx}.bin"
                bad_file.write_bytes(bytes(tampered))
                if pos < len(MAGIC):
                    with self.assertRaises(ValueError):
                        decrypt_file(bad_file, out_file, password="MatKhau@2026")
                else:
                    with self.assertRaises(IntegrityError):
                        decrypt_file(bad_file, out_file, password="MatKhau@2026")
                self.assertFalse(out_file.exists())

            trunc_file = folder / "truncated.enc"
            trunc_out = folder / "truncated_out.bin"
            trunc_file.write_bytes(original_enc[:-1])
            with self.assertRaises(ValueError):
                decrypt_file(trunc_file, trunc_out, password="MatKhau@2026")
            self.assertFalse(trunc_out.exists())

    # TC14: HMAC-SHA256 từ chối toàn bộ 300 mật khẩu sai khác nhau
    def test_14_hmac_reject_300_wrong_passwords(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            src, enc = folder / "secret.bin", folder / "secret.bin.enc"
            src.write_bytes(b"Du lieu bi mat can bao ve toan ven bang HMAC-SHA256")
            encrypt_file(src, enc, password="MatKhauDung@2026")

            for i in range(300):
                out = folder / f"wrong_{i}.bin"
                with self.assertRaises(IntegrityError):
                    decrypt_file(enc, out, password=f"MatKhauSai_{i:03d}")
                self.assertFalse(out.exists())

    # TC15: Kiểm thử ứng dụng tệp nén ZIP (HMAC-SHA256) và ảnh BMP (ECB/CBC & .enc HMAC)
    def test_15_zip_and_image_bmp_hmac_ecb_cbc(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            zip_src, zip_enc, zip_dec = folder / "doc.zip", folder / "doc.zip.enc", folder / "doc_out.zip"
            with zipfile.ZipFile(zip_src, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("baocao.txt", "Nội dung báo cáo PBL3")
            _, sha_zip_src = encrypt_file(zip_src, zip_enc, password="MatKhau@2026")
            sha_zip_dec = decrypt_file(zip_enc, zip_dec, password="MatKhau@2026")
            self.assertEqual(sha_zip_src, sha_zip_dec)

            bmp_src = folder / "sample.bmp"
            bmp_bytes = make_sample_bmp()
            bmp_src.write_bytes(bmp_bytes)
            key = generate_key()

            ecb_bmp, cbc_bmp = folder / "ecb.bmp", folder / "cbc.bmp"
            ecb_rec, cbc_rec = folder / "ecb_rec.bmp", folder / "cbc_rec.bmp"
            _, sha_bmp = encrypt_bmp(bmp_src, ecb_bmp, key=key, mode="ecb")
            self.assertEqual(decrypt_bmp(ecb_bmp, ecb_rec, key=key, mode="ecb"), sha_bmp)
            init_vec, _ = encrypt_bmp(bmp_src, cbc_bmp, key=key, mode="cbc")
            self.assertEqual(decrypt_bmp(cbc_bmp, cbc_rec, key=key, mode="cbc", init_vec=init_vec), sha_bmp)
            self.assertEqual(ecb_bmp.read_bytes()[:54], bmp_bytes[:54])
            self.assertNotEqual(ecb_bmp.read_bytes()[54:], cbc_bmp.read_bytes()[54:])

            bmp_enc, bmp_hmac_rec = folder / "sample.bmp.enc", folder / "sample_hmac.bmp"
            encrypt_file(bmp_src, bmp_enc, password="MatKhau@2026")
            self.assertEqual(decrypt_file(bmp_enc, bmp_hmac_rec, password="MatKhau@2026"), sha_bmp)


if __name__ == "__main__":
    unittest.main()
