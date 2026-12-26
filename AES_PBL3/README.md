# AES_PBL3 — Mã nguồn AES-128 thuần Python

Cài đặt hoàn chỉnh thuật toán **AES-128** bằng thư viện chuẩn của Python, tích hợp chế độ ECB/CBC, đệm PKCS#7, dẫn xuất khóa PBKDF2-HMAC-SHA256, xác thực toàn vẹn tệp `.enc` bằng `HMAC-SHA256` (mô hình Encrypt-then-MAC) và demo mã hóa ảnh BMP.

## Thành phần

- `aes.py`: lõi AES-128 (ma trận State 4×4 theo cột, mở rộng khóa, `xtime`, `SubBytes`/`ShiftRows`/`MixColumns`/`AddRoundKey` và các hàm nghịch đảo), đệm PKCS#7, chế độ ECB/CBC với `InitVec`, `derive_key` (PBKDF2-HMAC-SHA256), `encrypt_file`/`decrypt_file` (định dạng `.enc` chỉ dùng mật khẩu) và `encrypt_bmp`/`decrypt_bmp`.
- `demo.py`: chương trình dòng lệnh chạy các kịch bản thực nghiệm (một khối FIPS 197, `--trace`, `--ecb-cbc`, `--text`, `--demo-zip`, `--demo-image`, `--encrypt-file`, `--decrypt-file`).
- `test_aes.py`: bộ 15 kịch bản kiểm thử tự động (`TC01–TC15`) bằng `unittest`.
- `hinh_mau.bmp`: ảnh mẫu 24-bit không nén (384 × 256 điểm ảnh, 294.966 byte).

## Định dạng tệp `.enc`

```text
MAGIC "AES4PWD\0" (8 B) || salt (16 B) || InitVec (16 B) || Bản mã AES-128-CBC (16·N B) || Tag HMAC-SHA256 (32 B)
```

- Tổng dung lượng: `L_enc = 16 · ⌊L / 16⌋ + 88` (byte) với tệp gốc dài `L` byte.
- Từ mật khẩu và `salt`, `PBKDF2-HMAC-SHA256` (100.000 vòng) sinh 32 byte, tách thành `K_AES` (16 byte) và `K_HMAC` (16 byte).
- Khi giải mã, chương trình kiểm tra `MAGIC`, độ dài, tái tạo khóa và so sánh `Tag` bằng `hmac.compare_digest` **trước** khi giải mã; nếu sai sẽ ném `IntegrityError` và không tạo tệp đầu ra.

## Hướng dẫn chạy

Mở terminal tại thư mục `AES_PBL3` (yêu cầu Python 3.10+, không cần thư viện ngoài):

### 1. Chạy bộ 15 kịch bản kiểm thử tự động
```bash
python -m unittest -v test_aes.py
```

### 2. Chạy Demo (`demo.py`)

* **Một khối chuẩn NIST FIPS 197 Phụ lục C.1 (và in State từng bước):**
  ```bash
  python demo.py
  python demo.py --trace
  ```
* **So sánh chế độ ECB và CBC trên văn bản lặp khối:**
  ```bash
  python demo.py --ecb-cbc
  ```
* **Mã hóa & giải mã văn bản UTF-8 với mật khẩu:**
  ```bash
  python demo.py --text "Học phần PBL3 Mạng máy tính" --password "MatKhau@2026"
  ```
* **Demo mã hóa tệp ZIP có HMAC-SHA256 bằng mật khẩu và thử lỗi:**
  ```bash
  python demo.py --demo-zip
  ```
* **So sánh ECB và CBC trên ảnh BMP mẫu:**
  ```bash
  python demo.py --demo-image
  ```
* **Mã hóa & giải mã một tệp bất kỳ bằng mật khẩu:**
  ```bash
  python demo.py --encrypt-file hinh_mau.bmp --out hinh_mau.bmp.enc --password "MatKhau@2026"
  python demo.py --decrypt-file hinh_mau.bmp.enc --out hinh_goc.bmp --password "MatKhau@2026"
  ```
