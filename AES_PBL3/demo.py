"""Demo AES-128: một khối, so sánh ECB/CBC, văn bản, tệp có HMAC và ảnh BMP."""

from __future__ import annotations

import argparse
import sys
import tempfile
import zipfile
from pathlib import Path

from aes import (
    AES,
    HEADER_SIZE,
    MAGIC,
    SALT_SIZE,
    TAG_SIZE,
    IntegrityError,
    decrypt_bmp,
    decrypt_file,
    derive_key,
    encrypt_bmp,
    encrypt_file,
)

DEFAULT_KEY = "000102030405060708090a0b0c0d0e0f"
DEFAULT_PLAINTEXT = "00112233445566778899aabbccddeeff"
EXPECTED_CIPHERTEXT = "69c4e0d86a7b0430d8cdb78070b4c55a"
DEFAULT_PASSWORD = "MatKhau@2026"
DEFAULT_BMP = Path(__file__).resolve().parent / "hinh_mau.bmp"


def hex_block(value: str) -> bytes:
    try:
        block = bytes.fromhex(value)
    except ValueError as err:
        raise argparse.ArgumentTypeError("Cần nhập chuỗi hex hợp lệ (ví dụ: 001122...)") from err
    if len(block) != 16:
        raise argparse.ArgumentTypeError(
            f"Yêu cầu đúng 16 byte (32 ký tự hex), nhận được {len(block)} byte"
        )
    return block


def print_matrix_state(round_no: int, step: str, value: bytes) -> None:
    """In từng hàng của ma trận State."""
    print(f"Round {round_no:02d} | {step:<14} | {value.hex()}")
    for row in range(4):
        print("    " + " ".join(f"{value[4 * col + row]:02x}" for col in range(4)))


def run_single_block_demo(plaintext: bytes, key: bytes, trace: bool) -> None:
    print("AES-128 · Một khối 16 byte")
    print(f"Bản rõ: {plaintext.hex()}")
    print(f"Khóa:   {key.hex()}")

    aes = AES(key)
    callback = print_matrix_state if trace else None
    if trace:
        print("\nMã hóa")
    ciphertext = aes.encrypt_block(plaintext, trace=callback)
    if trace:
        print("\nGiải mã")
    recovered = aes.decrypt_block(ciphertext, trace=callback)

    print(f"\nBản mã:           {ciphertext.hex()}")
    print(f"Bản rõ khôi phục: {recovered.hex()}")
    if plaintext.hex() == DEFAULT_PLAINTEXT and key.hex() == DEFAULT_KEY:
        fips_pass = ciphertext.hex() == EXPECTED_CIPHERTEXT
        print(f"Đối chiếu NIST C.1: {'PASS' if fips_pass else 'FAIL'}")
    print(f"Kiểm tra hai chiều: {'PASS' if recovered == plaintext else 'FAIL'}")


def run_ecb_cbc_demo(key: bytes) -> None:
    """So sánh trực tiếp chế độ ECB và CBC trên bản rõ có khối lặp lại."""
    plaintext = b"PBL3_AES128_TEST" * 3 + b"KHOI_CUOI_KHAC!!"
    aes = AES(key)
    init_vec = bytes.fromhex("a1b2c3d4e5f60718293a4b5c6d7e8f90")

    ecb_ct = aes.ecb_encrypt_blocks(plaintext)
    cbc_ct = aes.cbc_encrypt_blocks(plaintext, init_vec)
    ecb_dec = aes.ecb_decrypt_blocks(ecb_ct)
    cbc_dec = aes.cbc_decrypt_blocks(cbc_ct, init_vec)

    p_blocks = [plaintext[i:i + 16] for i in range(0, len(plaintext), 16)]
    ecb_blocks = [ecb_ct[i:i + 16] for i in range(0, len(ecb_ct), 16)]
    cbc_blocks = [cbc_ct[i:i + 16] for i in range(0, len(cbc_ct), 16)]

    print("AES-128 · So sánh chế độ ECB và CBC trên văn bản lặp khối (64 byte)")
    print(f"Khóa: {key.hex()}")
    print(f"InitVec (chỉ dùng cho CBC): {init_vec.hex()}")
    print("\nBản rõ (4 khối, 3 khối đầu giống hệt nhau):")
    for idx, blk in enumerate(p_blocks):
        print(f"  P[{idx}] = {blk.decode('ascii')} ({blk.hex()})")

    print(f"\nChế độ ECB ({len(set(ecb_blocks))}/4 khối bản mã khác nhau -> Lộ cấu trúc lặp):")
    for idx, blk in enumerate(ecb_blocks):
        print(f"  C_ECB[{idx}] = {blk.hex()}")

    print(f"\nChế độ CBC ({len(set(cbc_blocks))}/4 khối bản mã khác nhau -> Che giấu hoàn toàn):")
    for idx, blk in enumerate(cbc_blocks):
        print(f"  C_CBC[{idx}] = {blk.hex()}")

    ok = (ecb_dec == plaintext) and (cbc_dec == plaintext)
    print(f"\nGiải mã khôi phục hai chiều (ECB & CBC): {'PASS' if ok else 'FAIL'}")


def run_text_cbc_demo(text: str, key: bytes) -> None:
    data = text.encode("utf-8")
    aes = AES(key)
    init_vec, ciphertext = aes.encrypt_cbc(data)
    recovered = aes.decrypt_cbc(ciphertext, init_vec).decode("utf-8")

    print("AES-128-CBC · Văn bản UTF-8")
    print(f'Văn bản gốc: "{text}" ({len(data)} byte)')
    print(f"Khóa:    {key.hex()}")
    print(f"InitVec: {init_vec.hex()}")
    print(f"Bản mã:  {ciphertext.hex()} ({len(ciphertext)} byte)")
    print(f'Văn bản khôi phục: "{recovered}"')
    print(f"Kiểm tra hai chiều: {'PASS' if recovered == text else 'FAIL'}")


def run_zip_file_demo(password: str) -> None:
    work_dir = Path(__file__).resolve().parent
    sample_zip = work_dir / "sample_archive.zip"
    encrypted_file = work_dir / "sample_archive.zip.enc"
    recovered_zip = work_dir / "sample_archive_recovered.zip"

    with zipfile.ZipFile(sample_zip, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("baocao_pbl3.txt", "Báo cáo tiến độ - Học phần Mạng thông tin máy tính PBL3.")
        archive.writestr(
            "data/students.csv",
            "id,name,role\n1,Nguyen Thai Hoang,Student\n2,Le Truong Uyen Nhi,Student\n",
        )

    init_vec, sha256_orig = encrypt_file(sample_zip, encrypted_file, password=password)
    sha256_rec = decrypt_file(encrypted_file, recovered_zip, password=password)

    orig_size = sample_zip.stat().st_size
    enc_size = encrypted_file.stat().st_size
    ct_size = enc_size - HEADER_SIZE - TAG_SIZE

    print("AES-128-CBC + HMAC-SHA256 · Tệp ZIP")
    print(f"Mật khẩu:      {password}")
    print(f"Tệp gốc:       {sample_zip.name} ({orig_size} byte)")
    print(
        f"Tệp mã hóa:    {encrypted_file.name} ({enc_size} byte = "
        f"{len(MAGIC)} MAGIC + {SALT_SIZE} salt + 16 InitVec + {ct_size} bản mã + {TAG_SIZE} tag HMAC)"
    )
    print(f"Tệp khôi phục: {recovered_zip.name} ({recovered_zip.stat().st_size} byte)")
    print(f"InitVec: {init_vec.hex()}")
    print(f"SHA-256 gốc:       {sha256_orig}")
    print(f"SHA-256 khôi phục: {sha256_rec}")
    print(f"Đối chiếu SHA-256: {'PASS' if sha256_orig == sha256_rec else 'FAIL'}")

    with zipfile.ZipFile(recovered_zip) as archive:
        print("Tệp trong ZIP: " + ", ".join(archive.namelist()))

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        tampered_file = tmp_dir / "tampered.enc"
        rejected_out = tmp_dir / "rejected.zip"

        raw_enc = bytearray(encrypted_file.read_bytes())
        raw_enc[len(raw_enc) // 2] ^= 0x01
        tampered_file.write_bytes(bytes(raw_enc))
        try:
            decrypt_file(tampered_file, rejected_out, password=password)
            print("Thử lật 1 bit bản mã: FAIL")
        except IntegrityError as err:
            print(f"Thử lật 1 bit bản mã: BỊ TỪ CHỐI (PASS) - {err}")

        try:
            decrypt_file(encrypted_file, rejected_out, password="SaiMatKhau")
            print("Thử giải mã sai mật khẩu: FAIL")
        except IntegrityError as err:
            print(f"Thử giải mã sai mật khẩu: BỊ TỪ CHỐI (PASS) - {err}")


def run_image_demo(bmp_path: Path, key: bytes) -> None:
    work_dir = Path(__file__).resolve().parent
    stem = bmp_path.stem

    ecb_enc = work_dir / f"{stem}_ecb.bmp"
    ecb_dec = work_dir / f"{stem}_ecb_recovered.bmp"
    cbc_enc = work_dir / f"{stem}_cbc.bmp"
    cbc_dec = work_dir / f"{stem}_cbc_recovered.bmp"

    _, sha_orig = encrypt_bmp(bmp_path, ecb_enc, key=key, mode="ecb")
    sha_ecb_rec = decrypt_bmp(ecb_enc, ecb_dec, key=key, mode="ecb")

    init_vec, _ = encrypt_bmp(bmp_path, cbc_enc, key=key, mode="cbc")
    sha_cbc_rec = decrypt_bmp(cbc_enc, cbc_dec, key=key, mode="cbc", init_vec=init_vec)

    print("AES-128 · Mã hóa & Giải mã ảnh BMP (ECB & CBC)")
    print(f"Ảnh gốc: {bmp_path.name} ({bmp_path.stat().st_size} byte)")
    print(f"SHA-256 gốc: {sha_orig}")
    print(f"ECB: {ecb_enc.name} -> {ecb_dec.name} | Đối chiếu SHA-256: {'PASS' if sha_ecb_rec == sha_orig else 'FAIL'}")
    print(f"CBC: {cbc_enc.name} -> {cbc_dec.name} | Đối chiếu SHA-256: {'PASS' if sha_cbc_rec == sha_orig else 'FAIL'}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--key", type=hex_block, default=DEFAULT_KEY,
        help="Khóa 16 byte dạng hex cho demo một khối, ECB/CBC và ảnh BMP (mặc định: FIPS C.1)",
    )
    parser.add_argument("--password", help="Mật khẩu để dẫn xuất khóa qua PBKDF2")
    parser.add_argument(
        "--plaintext", type=hex_block, default=DEFAULT_PLAINTEXT,
        help="Bản rõ 16 byte dạng hex (mặc định: FIPS C.1)",
    )
    parser.add_argument("--text", help="Văn bản cần mã hóa CBC")
    parser.add_argument("--trace", action="store_true", help="In ma trận ở từng bước")
    parser.add_argument("--ecb-cbc", action="store_true", help="So sánh chế độ ECB và CBC trên văn bản lặp khối")
    parser.add_argument("--demo-zip", action="store_true", help="Chạy demo mã hóa tệp ZIP có HMAC bằng mật khẩu")
    parser.add_argument(
        "--demo-image", nargs="?", const=str(DEFAULT_BMP), metavar="BMP_PATH",
        help="Chạy demo mã hóa & giải mã ảnh BMP (mặc định: hinh_mau.bmp)",
    )
    parser.add_argument("--encrypt-file", help="Tệp cần mã hóa (.enc có HMAC, bắt buộc --password)")
    parser.add_argument("--decrypt-file", help="Tệp cần giải mã (bắt buộc --password và --out)")
    parser.add_argument("--out", help="Tệp đầu ra")

    args = parser.parse_args()
    password = args.password or None

    try:
        if args.encrypt_file:
            if password is None:
                parser.error("Mã hóa tệp cần --password <mật_khẩu>")
            out_path = args.out or args.encrypt_file + ".enc"
            init_vec, sha = encrypt_file(args.encrypt_file, out_path, password=password)
            print(f"Đã mã hóa: {args.encrypt_file} -> {out_path}")
            print(f"InitVec: {init_vec.hex()}")
            print(f"SHA-256 gốc: {sha}")
            return

        if args.decrypt_file:
            if password is None:
                parser.error("Giải mã tệp cần --password <mật_khẩu>")
            if not args.out:
                parser.error("Giải mã tệp cần --out <đường_dẫn>")
            sha = decrypt_file(args.decrypt_file, args.out, password=password)
            print(f"Đã giải mã: {args.decrypt_file} -> {args.out}")
            print(f"SHA-256 khôi phục: {sha}")
            return

        if args.demo_zip:
            run_zip_file_demo(password or DEFAULT_PASSWORD)
            return

        key = args.key
        if password is not None:
            key, salt = derive_key(password)
            print(f"Salt PBKDF2: {salt.hex()}")

        if args.ecb_cbc:
            run_ecb_cbc_demo(key)
        elif args.demo_image:
            run_image_demo(Path(args.demo_image), key)
        elif args.text is not None:
            run_text_cbc_demo(args.text, key)
        else:
            run_single_block_demo(args.plaintext, key, args.trace)

    except ValueError as err:
        print(f"Lỗi: {err}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8")
            except (OSError, ValueError):
                pass
    main()
