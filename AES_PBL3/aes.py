"""AES-128 thuần Python: lõi ma trận 2D, ECB/CBC, PKCS#7, PBKDF2, mã hóa tệp HMAC và ảnh BMP.

Lõi biến đổi State, mở rộng khóa, pad/unpad và CBC tham khảo từ boppreh/aes (MIT)
và sách The Design of Rijndael.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from collections.abc import Callable
from pathlib import Path

S_BOX: tuple[int, ...] = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)

INV_S_BOX: tuple[int, ...] = (
    0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38, 0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB,
    0x7C, 0xE3, 0x39, 0x82, 0x9B, 0x2F, 0xFF, 0x87, 0x34, 0x8E, 0x43, 0x44, 0xC4, 0xDE, 0xE9, 0xCB,
    0x54, 0x7B, 0x94, 0x32, 0xA6, 0xC2, 0x23, 0x3D, 0xEE, 0x4C, 0x95, 0x0B, 0x42, 0xFA, 0xC3, 0x4E,
    0x08, 0x2E, 0xA1, 0x66, 0x28, 0xD9, 0x24, 0xB2, 0x76, 0x5B, 0xA2, 0x49, 0x6D, 0x8B, 0xD1, 0x25,
    0x72, 0xF8, 0xF6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xD4, 0xA4, 0x5C, 0xCC, 0x5D, 0x65, 0xB6, 0x92,
    0x6C, 0x70, 0x48, 0x50, 0xFD, 0xED, 0xB9, 0xDA, 0x5E, 0x15, 0x46, 0x57, 0xA7, 0x8D, 0x9D, 0x84,
    0x90, 0xD8, 0xAB, 0x00, 0x8C, 0xBC, 0xD3, 0x0A, 0xF7, 0xE4, 0x58, 0x05, 0xB8, 0xB3, 0x45, 0x06,
    0xD0, 0x2C, 0x1E, 0x8F, 0xCA, 0x3F, 0x0F, 0x02, 0xC1, 0xAF, 0xBD, 0x03, 0x01, 0x13, 0x8A, 0x6B,
    0x3A, 0x91, 0x11, 0x41, 0x4F, 0x67, 0xDC, 0xEA, 0x97, 0xF2, 0xCF, 0xCE, 0xF0, 0xB4, 0xE6, 0x73,
    0x96, 0xAC, 0x74, 0x22, 0xE7, 0xAD, 0x35, 0x85, 0xE2, 0xF9, 0x37, 0xE8, 0x1C, 0x75, 0xDF, 0x6E,
    0x47, 0xF1, 0x1A, 0x71, 0x1D, 0x29, 0xC5, 0x89, 0x6F, 0xB7, 0x62, 0x0E, 0xAA, 0x18, 0xBE, 0x1B,
    0xFC, 0x56, 0x3E, 0x4B, 0xC6, 0xD2, 0x79, 0x20, 0x9A, 0xDB, 0xC0, 0xFE, 0x78, 0xCD, 0x5A, 0xF4,
    0x1F, 0xDD, 0xA8, 0x33, 0x88, 0x07, 0xC7, 0x31, 0xB1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xEC, 0x5F,
    0x60, 0x51, 0x7F, 0xA9, 0x19, 0xB5, 0x4A, 0x0D, 0x2D, 0xE5, 0x7A, 0x9F, 0x93, 0xC9, 0x9C, 0xEF,
    0xA0, 0xE0, 0x3B, 0x4D, 0xAE, 0x2A, 0xF5, 0xB0, 0xC8, 0xEB, 0xBB, 0x3C, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2B, 0x04, 0x7E, 0xBA, 0x77, 0xD6, 0x26, 0xE1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0C, 0x7D,
)

R_CON: tuple[int, ...] = (
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40,
    0x80, 0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D, 0x9A,
    0x2F, 0x5E, 0xBC, 0x63, 0xC6, 0x97, 0x35, 0x6A,
    0xD4, 0xB3, 0x7D, 0xFA, 0xEF, 0xC5, 0x91, 0x39,
)

TraceCallback = Callable[[int, str, bytes], None]


# ----------------------------------------------------------------------
# Các phép biến đổi trên State 4x4, lưu theo cột: s[cột][hàng]
# ----------------------------------------------------------------------
def bytes2matrix(data: bytes) -> list[list[int]]:
    return [list(data[i:i + 4]) for i in range(0, len(data), 4)]


def matrix2bytes(matrix: list[list[int]]) -> bytes:
    return bytes(b for col in matrix for b in col)


def xtime(a: int) -> int:
    """Nhân một byte với 0x02 trong GF(2^8)."""
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def sub_bytes(s: list[list[int]], box: tuple[int, ...] = S_BOX) -> None:
    for col in s:
        for i in range(4):
            col[i] = box[col[i]]


def shift_rows(s: list[list[int]]) -> None:
    """Dịch vòng trái từng hàng theo chỉ số hàng."""
    s[0][1], s[1][1], s[2][1], s[3][1] = s[1][1], s[2][1], s[3][1], s[0][1]
    s[0][2], s[1][2], s[2][2], s[3][2] = s[2][2], s[3][2], s[0][2], s[1][2]
    s[0][3], s[1][3], s[2][3], s[3][3] = s[3][3], s[0][3], s[1][3], s[2][3]


def inv_shift_rows(s: list[list[int]]) -> None:
    """Dịch vòng phải từng hàng theo chỉ số hàng."""
    s[0][1], s[1][1], s[2][1], s[3][1] = s[3][1], s[0][1], s[1][1], s[2][1]
    s[0][2], s[1][2], s[2][2], s[3][2] = s[2][2], s[3][2], s[0][2], s[1][2]
    s[0][3], s[1][3], s[2][3], s[3][3] = s[1][3], s[2][3], s[3][3], s[0][3]


def mix_columns(s: list[list[int]]) -> None:
    for a in s:
        t = a[0] ^ a[1] ^ a[2] ^ a[3]
        u = a[0]
        a[0] ^= t ^ xtime(a[0] ^ a[1])
        a[1] ^= t ^ xtime(a[1] ^ a[2])
        a[2] ^= t ^ xtime(a[2] ^ a[3])
        a[3] ^= t ^ xtime(a[3] ^ u)


def inv_mix_columns(s: list[list[int]]) -> None:
    """Tiền xử lý từng cột rồi gọi lại mix_columns."""
    for a in s:
        u = xtime(xtime(a[0] ^ a[2]))
        v = xtime(xtime(a[1] ^ a[3]))
        a[0] ^= u
        a[1] ^= v
        a[2] ^= u
        a[3] ^= v
    mix_columns(s)


def add_round_key(s: list[list[int]], k: list[list[int]]) -> None:
    for c in range(4):
        for r in range(4):
            s[c][r] ^= k[c][r]


# ----------------------------------------------------------------------
# Đệm PKCS#7 và quản lý khóa
# ----------------------------------------------------------------------
def pad(data: bytes) -> bytes:
    padding_len = 16 - (len(data) % 16)
    return data + bytes([padding_len] * padding_len)


def unpad(data: bytes) -> bytes:
    if not data or len(data) % 16 != 0:
        raise ValueError("Dữ liệu không phải bội số của 16 byte")
    padding_len = data[-1]
    if not 1 <= padding_len <= 16 or data[-padding_len:] != bytes([padding_len] * padding_len):
        raise ValueError("Đệm PKCS#7 không hợp lệ")
    return data[:-padding_len]


def generate_key() -> bytes:
    return os.urandom(16)


def derive_key(
    password: str | bytes,
    salt: bytes | None = None,
    iterations: int = 100_000,
    length: int = 16,
) -> tuple[bytes, bytes]:
    """Dẫn xuất khóa bằng PBKDF2-HMAC-SHA256. Trả về (khóa, salt)."""
    if isinstance(password, str):
        password = password.encode("utf-8")
    salt = salt or os.urandom(16)
    return hashlib.pbkdf2_hmac("sha256", password, salt, iterations, dklen=length), salt


def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


# ----------------------------------------------------------------------
# Lớp AES-128
# ----------------------------------------------------------------------
class AES:
    """Bộ mã hóa và giải mã AES-128 trên ma trận 2D."""

    def __init__(self, key: bytes):
        if not isinstance(key, (bytes, bytearray)):
            raise TypeError("Khóa phải là kiểu bytes hoặc bytearray")
        if len(key) != 16:
            raise ValueError("AES-128 yêu cầu khóa dài đúng 16 byte")
        self.round_keys = self._expand_key(bytes(key))

    @staticmethod
    def _expand_key(key: bytes) -> list[list[list[int]]]:
        """Sinh 44 word, ghép thành 11 khóa vòng K0..K10."""
        words = bytes2matrix(key)
        for i in range(4, 44):
            word = list(words[i - 1])
            if i % 4 == 0:
                word = [S_BOX[b] for b in word[1:] + word[:1]]
                word[0] ^= R_CON[i // 4]
            words.append([a ^ b for a, b in zip(word, words[i - 4])])
        return [words[i:i + 4] for i in range(0, 44, 4)]

    def encrypt_block(self, block: bytes, trace: TraceCallback | None = None) -> bytes:
        if len(block) != 16:
            raise ValueError("Khối bản rõ phải dài đúng 16 byte")
        s = bytes2matrix(block)
        log = (lambda r, step: trace(r, step, matrix2bytes(s))) if trace else (lambda r, step: None)

        log(0, "Input")
        add_round_key(s, self.round_keys[0])
        log(0, "AddRoundKey")
        for r in range(1, 11):
            sub_bytes(s)
            log(r, "SubBytes")
            shift_rows(s)
            log(r, "ShiftRows")
            if r < 10:
                mix_columns(s)
                log(r, "MixColumns")
            add_round_key(s, self.round_keys[r])
            log(r, "AddRoundKey")
        return matrix2bytes(s)

    def decrypt_block(self, block: bytes, trace: TraceCallback | None = None) -> bytes:
        if len(block) != 16:
            raise ValueError("Khối bản mã phải dài đúng 16 byte")
        s = bytes2matrix(block)
        log = (lambda r, step: trace(r, step, matrix2bytes(s))) if trace else (lambda r, step: None)

        log(0, "Input")
        add_round_key(s, self.round_keys[10])
        log(0, "AddRoundKey")
        for r in range(1, 11):
            inv_shift_rows(s)
            log(r, "InvShiftRows")
            sub_bytes(s, INV_S_BOX)
            log(r, "InvSubBytes")
            add_round_key(s, self.round_keys[10 - r])
            log(r, "AddRoundKey")
            if r < 10:
                inv_mix_columns(s)
                log(r, "InvMixColumns")
        return matrix2bytes(s)

    @staticmethod
    def _check_blocks(data: bytes, init_vec: bytes | None = None) -> None:
        if len(data) % 16 != 0:
            raise ValueError("Dữ liệu phải là bội số của 16 byte")
        if init_vec is not None and len(init_vec) != 16:
            raise ValueError("InitVec phải dài đúng 16 byte")

    def ecb_encrypt_blocks(self, data: bytes) -> bytes:
        self._check_blocks(data)
        return b"".join(self.encrypt_block(data[i:i + 16]) for i in range(0, len(data), 16))

    def ecb_decrypt_blocks(self, data: bytes) -> bytes:
        self._check_blocks(data)
        return b"".join(self.decrypt_block(data[i:i + 16]) for i in range(0, len(data), 16))

    def cbc_encrypt_blocks(self, data: bytes, init_vec: bytes) -> bytes:
        self._check_blocks(data, init_vec)
        out, prev = [], init_vec
        for i in range(0, len(data), 16):
            prev = self.encrypt_block(xor_bytes(data[i:i + 16], prev))
            out.append(prev)
        return b"".join(out)

    def cbc_decrypt_blocks(self, data: bytes, init_vec: bytes) -> bytes:
        self._check_blocks(data, init_vec)
        out, prev = [], init_vec
        for i in range(0, len(data), 16):
            block = data[i:i + 16]
            out.append(xor_bytes(self.decrypt_block(block), prev))
            prev = block
        return b"".join(out)

    def encrypt_cbc(self, plaintext: bytes, init_vec: bytes | None = None) -> tuple[bytes, bytes]:
        """Mã hóa CBC kèm đệm PKCS#7 cho dữ liệu độ dài bất kỳ. Trả về (init_vec, ciphertext)."""
        init_vec = init_vec or os.urandom(16)
        return init_vec, self.cbc_encrypt_blocks(pad(plaintext), init_vec)

    def decrypt_cbc(self, ciphertext: bytes, init_vec: bytes) -> bytes:
        """Giải mã CBC và gỡ đệm PKCS#7."""
        if not ciphertext:
            raise ValueError("Bản mã không được rỗng")
        return unpad(self.cbc_decrypt_blocks(ciphertext, init_vec))


# ----------------------------------------------------------------------
# Tệp .enc: Encrypt-then-MAC (AES-128-CBC rồi HMAC-SHA256), khóa từ mật khẩu
# ----------------------------------------------------------------------
MAGIC = b"AES4PWD\x00"
SALT_SIZE = 16
TAG_SIZE = 32
HEADER_SIZE = len(MAGIC) + SALT_SIZE + 16   # MAGIC || salt || InitVec


class IntegrityError(ValueError):
    """Tag HMAC không khớp: sai mật khẩu hoặc tệp đã bị thay đổi."""


def _file_keys(password: str | bytes, salt: bytes | None = None) -> tuple[bytes, bytes, bytes]:
    """PBKDF2-HMAC-SHA256 sinh 32 byte, tách đôi thành (K_AES, K_HMAC). Trả kèm salt."""
    material, salt = derive_key(password, salt, length=32)
    return material[:16], material[16:], salt


def encrypt_file(
    input_path: str | Path,
    output_path: str | Path,
    password: str | bytes,
    init_vec: bytes | None = None,
) -> tuple[bytes, str]:
    """Mã hóa CBC trước, tính tag HMAC-SHA256 trên MAGIC||salt||InitVec||C sau. Trả về (InitVec, SHA-256 gốc)."""
    plaintext = Path(input_path).read_bytes()
    k_aes, k_hmac, salt = _file_keys(password)
    init_vec, ciphertext = AES(k_aes).encrypt_cbc(plaintext, init_vec)
    data = MAGIC + salt + init_vec + ciphertext
    tag = hmac.new(k_hmac, data, hashlib.sha256).digest()
    Path(output_path).write_bytes(data + tag)
    return init_vec, hashlib.sha256(plaintext).hexdigest()


def decrypt_file(
    input_path: str | Path,
    output_path: str | Path,
    password: str | bytes,
) -> str:
    """Kiểm tra tag HMAC trước; chỉ khi khớp mới giải mã và ghi tệp. Trả về SHA-256 khôi phục."""
    raw = Path(input_path).read_bytes()
    if raw[:len(MAGIC)] != MAGIC:
        raise ValueError("Không phải tệp .enc của chương trình")
    body = len(raw) - HEADER_SIZE - TAG_SIZE
    if body < 16 or body % 16 != 0:
        raise ValueError("Tệp mã hóa không hợp lệ hoặc bị cắt cụt")
    salt = raw[len(MAGIC):len(MAGIC) + SALT_SIZE]
    init_vec = raw[len(MAGIC) + SALT_SIZE:HEADER_SIZE]
    k_aes, k_hmac, _ = _file_keys(password, salt)
    expected = hmac.new(k_hmac, raw[:-TAG_SIZE], hashlib.sha256).digest()
    if not hmac.compare_digest(expected, raw[-TAG_SIZE:]):
        raise IntegrityError("HMAC không khớp: sai mật khẩu hoặc tệp đã bị sửa")
    plaintext = AES(k_aes).decrypt_cbc(raw[HEADER_SIZE:-TAG_SIZE], init_vec)
    Path(output_path).write_bytes(plaintext)
    return hashlib.sha256(plaintext).hexdigest()


# ----------------------------------------------------------------------
# Mã hóa và giải mã vùng điểm ảnh BMP (giữ nguyên header để mở xem trực tiếp)
# ----------------------------------------------------------------------
def _split_bmp(data: bytes) -> tuple[bytes, bytes, bytes]:
    """Tách tệp BMP thành (header, vùng điểm ảnh chẵn 16B, phần đuôi < 16B)."""
    if len(data) < 54 or data[:2] != b"BM":
        raise ValueError("Tệp không phải định dạng ảnh BMP hợp lệ")
    offset = int.from_bytes(data[10:14], "little")
    if offset < 54 or offset > len(data):
        raise ValueError("Header BMP không hợp lệ")
    pixels = data[offset:]
    aligned = (len(pixels) // 16) * 16
    return data[:offset], pixels[:aligned], pixels[aligned:]


def encrypt_bmp(
    input_path: str | Path,
    output_path: str | Path,
    key: bytes,
    mode: str = "ecb",
    init_vec: bytes | None = None,
) -> tuple[bytes | None, str]:
    """Mã hóa vùng điểm ảnh BMP theo chế độ ECB hoặc CBC. Trả về (init_vec, SHA-256 gốc)."""
    raw = Path(input_path).read_bytes()
    header, body, tail = _split_bmp(raw)
    aes = AES(key)

    if mode == "ecb":
        used_init_vec = None
        encrypted = aes.ecb_encrypt_blocks(body)
    elif mode == "cbc":
        used_init_vec = init_vec or os.urandom(16)
        encrypted = aes.cbc_encrypt_blocks(body, used_init_vec)
    else:
        raise ValueError("Chế độ mã hóa ảnh phải là 'ecb' hoặc 'cbc'")

    Path(output_path).write_bytes(header + encrypted + tail)
    return used_init_vec, hashlib.sha256(raw).hexdigest()


def decrypt_bmp(
    input_path: str | Path,
    output_path: str | Path,
    key: bytes,
    mode: str = "ecb",
    init_vec: bytes | None = None,
) -> str:
    """Giải mã vùng điểm ảnh BMP theo chế độ ECB hoặc CBC. Trả về SHA-256 khôi phục."""
    raw = Path(input_path).read_bytes()
    header, body, tail = _split_bmp(raw)
    aes = AES(key)

    if mode == "ecb":
        decrypted = aes.ecb_decrypt_blocks(body)
    elif mode == "cbc":
        if init_vec is None:
            raise ValueError("Giải mã ảnh chế độ CBC cần truyền tham số init_vec")
        decrypted = aes.cbc_decrypt_blocks(body, init_vec)
    else:
        raise ValueError("Chế độ giải mã ảnh phải là 'ecb' hoặc 'cbc'")

    restored = header + decrypted + tail
    Path(output_path).write_bytes(restored)
    return hashlib.sha256(restored).hexdigest()
