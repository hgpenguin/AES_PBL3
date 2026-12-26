# AES_PBL3 — Nghiên cứu AES-128 và ứng dụng mã hóa, xác thực toàn vẹn tệp, hình ảnh

Kho lưu trữ chính thức của đồ án **PBL3 — Học phần Mạng máy tính** (Khoa Điện tử và Trí tuệ nhân tạo, Trường Đại học Bách khoa – Đại học Đà Nẵng).

- **GVHD:** TS. Trần Thị Minh Hạnh
- **SVTH:** Nguyễn Thái Hoàng (106230011), Lê Trương Uyển Nhi (106230054)

## Cấu trúc kho lưu trữ

```text
AES_PBL3/
├── aes.py          # Lõi AES-128 thuần Python, PKCS#7, ECB/CBC, PBKDF2, tệp .enc (HMAC-SHA256), ảnh BMP
├── demo.py         # Chương trình dòng lệnh chạy demo và mã hóa/giải mã tệp
├── test_aes.py     # Bộ 15 kịch bản kiểm thử tự động (unittest)
├── hinh_mau.bmp    # Ảnh BMP mẫu (384 × 256, 294.966 byte) dùng cho thực nghiệm
└── README.md       # Hướng dẫn chi tiết mã nguồn và lệnh chạy
BAO_CAO_CUOI_KY_PBL3_AES_final.docx   # Báo cáo cuối kỳ hoàn chỉnh
```

## Tính năng chính

- **Lõi AES-128 thuần Python** (chỉ dùng thư viện chuẩn): ma trận State 4×4, mở rộng khóa 11 khóa vòng, đầy đủ mã hóa/giải mã và chế độ `--trace` đối chiếu chuẩn NIST FIPS 197 Phụ lục C.1.
- **Chế độ hoạt động & đệm dữ liệu:** ECB (dùng đối chiếu), CBC với vectơ khởi tạo `InitVec` 16 byte ngẫu nhiên, đệm/gỡ đệm PKCS#7.
- **Dẫn xuất khóa & xác thực toàn vẹn (Encrypt-then-MAC):** tệp `.enc` chỉ dùng mật khẩu, dẫn xuất qua `PBKDF2-HMAC-SHA256` (100.000 vòng, salt 16 byte) tách thành `K_AES` và `K_HMAC`; gắn tag `HMAC-SHA256` 32 byte bao phủ toàn bộ `MAGIC ‖ salt ‖ InitVec ‖ C` và kiểm tra bằng `hmac.compare_digest` trước khi giải mã.
- **Thực nghiệm ảnh BMP:** giữ nguyên header 54 byte để so sánh trực quan ECB và CBC trên vùng điểm ảnh, đồng thời hỗ trợ mã hóa toàn tệp ảnh sang `.enc`.
- **Kiểm thử tự động:** 15 kịch bản (`TC01–TC15`) trong `test_aes.py` kiểm chứng lõi AES-128, PKCS#7, ECB/CBC, PBKDF2, định dạng `.enc`, khả năng phát hiện lật bit/cắt cụt, 300 mật khẩu sai, tệp ZIP và ảnh BMP.

## Hướng dẫn chạy nhanh

Yêu cầu: **Python 3.10+** (không cần cài thêm thư viện ngoài).

```bash
cd AES_PBL3

# Chạy bộ 15 kịch bản kiểm thử tự động
python -m unittest -v test_aes.py

# Demo một khối chuẩn FIPS 197 C.1 (và in State từng bước)
python demo.py
python demo.py --trace

# So sánh ECB và CBC trên văn bản lặp khối
python demo.py --ecb-cbc

# Demo mã hóa & xác thực tệp ZIP bằng mật khẩu
python demo.py --demo-zip

# So sánh ECB và CBC trên ảnh BMP mẫu
python demo.py --demo-image

# Mã hóa và giải mã tệp bất kỳ bằng mật khẩu
python demo.py --encrypt-file hinh_mau.bmp --out hinh_mau.bmp.enc --password "MatKhau@2026"
python demo.py --decrypt-file hinh_mau.bmp.enc --out hinh_goc.bmp --password "MatKhau@2026"
```

Xem chi tiết các tùy chọn tại [AES_PBL3/README.md](AES_PBL3/README.md).
