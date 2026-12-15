# SANOVA WMS – Hệ Thống Quản Lý Kho & Điều Phối Xuất Nhập Hàng

Hệ thống **SANOVA WMS** là ứng dụng web phục vụ quản lý kho hàng, nhập – lưu trữ, kiểm kê, đóng gói trước (**Pre-packing & Combo**), lấy hàng, bàn giao vận chuyển và đối soát xuất hàng đa nền tảng (**Shopee, TikTok Shop, Lazada, Website/B2B**).

Hệ thống được xây dựng theo kiến trúc **Cloudflare Workers (Python) + D1 Database + R2 Storage + Static Assets**, đồng thời hỗ trợ chạy trực tiếp trên máy cá nhân qua máy chủ phát triển tích hợp (`run_local.py`).

---

## 1. Các Phân Hệ & Chức Năng Chính

Hệ thống phân quyền theo **4 vai trò nghiệp vụ**:

### 1.1. Quản trị hệ thống (Admin — `/admin`)
- Tổng quan hệ thống, giám sát hoạt động & sự cố (`/admin`, `/admin/monitoring`, `/admin/incidents`).
- Quản lý người dùng, phân quyền vai trò (`/admin/users`, `/admin/roles`).
- Cấu hình bảo mật, thiết lập hệ thống, sao lưu & khôi phục dữ liệu (`/admin/security`, `/admin/settings`).
- Nhật ký hệ thống & trung tâm thông báo (`/admin/logs`, `/admin/notifications`).

### 1.2. Quản lý kho (Manager — `/manager`)
- Tổng quan kho, tồn kho gộp theo sản phẩm và trạng thái tồn thực tế (`/manager`).
- Quản lý danh mục sản phẩm chuẩn hóa theo quy cách `PCS/Box` (`/manager/products`).
- Cấu hình sơ đồ kho (Kho, Khu vực, Kệ, Tầng, Vị trí, ngưỡng cảnh báo) & **Khu PRE – Pre-packing** quản lý Combo đóng sẵn (`/manager/warehouse-config`).
- Theo dõi tồn kho (hiển thị trạng thái vị trí đang tạm khóa kiểm kê), phê duyệt phiếu nhập/xuất, kiểm kê kho & điều chỉnh tồn (hỗ trợ yêu cầu kiểm lại, mở khóa khẩn cấp vị trí), chốt ca/chốt ngày & báo cáo (`/manager/inventory`, `/manager/approvals`, `/manager/stocktake`, `/manager/daily-closing`, `/manager/reports`).
- Chuông thông báo đồng bộ toàn phân hệ và chuyển đổi đa ngôn ngữ (**Tiếng Việt / English**).

### 1.3. Nhân viên kho (Staff — `/staff`)
- Tổng quan công việc theo ca đồng bộ hai chiều với Quản lý kho & Điều phối (`/staff/dashboard`).
- **Nhập kho & lưu trữ** theo quy trình 4 bước, tự động đề xuất vị trí khả dụng, sinh và in tem **QR / Barcode** quét được bằng thiết bị di động (`/staff/inbound`).
- **Quét QR / Barcode** đa chế độ (Camera, máy quét, nhập tay), tự động đề xuất nghiệp vụ theo trạng thái Box (`/staff/scan`).
- **Lấy hàng & Trả hàng** theo nhiệm vụ Điều phối giao, ưu tiên FEFO/FIFO, chống quét trùng (`/staff/picking-returns`).
- **Pre-packing & Combo** 4 bước (Tiếp nhận → Kiểm tra → Đóng Combo → Đối soát & lưu trữ vào Khu PRE) (`/staff/prepacking`).
- **Đóng gói & Bàn giao** (`/staff/packing-handover`).
- **Kiểm kê kho** chuẩn 5 bước (Tiếp nhận → Xác nhận vị trí → Kiểm đếm thực tế → Đối chiếu & giải trình → Gửi Quản lý kho phê duyệt), tổng quan 5 trạng thái (`Chờ kiểm kê`, `Đang kiểm kê`, `Yêu cầu kiểm lại`, `Chờ phê duyệt`, `Hoàn thành`), sơ đồ kiểm kê trực quan theo tầng/vị trí, quét QR bằng máy quét/Camera, chế độ kiểm kê mù, phân biệt 4 khu vực (`Hàng thường`, `Pre-packing`, `Hàng hoàn`, `Chờ xuất`), tạm khóa vị trí đang kiểm kê và đồng bộ hai chiều với Quản lý kho (`/staff/stocktake`).
- **Lịch sử giao dịch** cá nhân theo bố cục bảng danh sách + bảng chi tiết bên phải, lọc theo thời gian/ca làm/kho/9 nhóm nghiệp vụ, phân tách rõ tra cứu QR với biến động tồn kho, hiển thị luồng biến động & lịch sử xử lý, truy xuất phiếu gốc, chỉ đọc (không sửa/xóa) và xuất Excel trong phạm vi quyền nhân viên (`/staff/history`).

### 1.4. Điều phối kho (Dispatcher — `/dispatcher`)
- Tổng quan điều phối, tiến độ xử lý đơn theo 4 công đoạn, theo dõi khả năng đáp ứng thành phẩm PRE và giao nhiệm vụ đóng bổ sung (`/dispatcher`).
- **Yêu cầu lấy hàng** 3 bước (Xác định nhu cầu → Kiểm tra tồn khả dụng tách biệt hàng lẻ & Khu PRE → Giao nhiệm vụ), hỗ trợ tách phần thiếu (`backorder`) (`/dispatcher/picking-requests`).
- **Theo dõi xử lý đơn** & **Dữ liệu đối soát** đa sàn (`/dispatcher/order-tracking`, `/dispatcher/reconciliation-data`).
- **Đối soát xuất hàng** theo từng đơn hàng, từng SKU/Combo xuyên suốt 4 công đoạn (Đơn hàng → Thực lấy → Đóng gói → Bàn giao), xử lý chênh lệch liên kết phiếu gốc (`/dispatcher/outbound-reconciliation`).
- **Báo cáo & lịch sử** 4 tab (Xuất hàng, Pre-packing, Đối soát, Lịch sử điều phối chỉ đọc) kèm bộ lọc chung và xuất Excel nhiều sheet (`/dispatcher/reports`).

---

## 2. Cấu Trúc Thư Mục Chính

```text
Đồ Án SONOVA/
├── run_local.py                    # Khởi chạy hệ thống trên máy local (Flask -> src/ + static/)
├── wrangler.toml                   # Cấu hình triển khai Cloudflare Workers, D1 & R2
├── requirements.txt                # Thư viện Python cho môi trường local
├── src/
│   ├── entry.py                    # Bộ định tuyến chính & các API lõi Cloudflare Worker
│   ├── sanova_legacy_api.py        # Các API nghiệp vụ kho mở rộng chạy qua D1 shim
│   ├── flask_d1_shim.py            # Lớp tương thích giữa Flask route và Cloudflare D1
│   ├── sanova_reconciliation_api.py# Module API Đối soát xuất hàng (Điều phối)
│   └── sanova_reports_api.py       # Module API Báo cáo & Lịch sử điều phối
├── static/
│   ├── index.html, login.html      # Trang chào & đăng nhập
│   ├── admin/                      # Giao diện phân hệ Quản trị hệ thống
│   ├── manager/                    # Giao diện phân hệ Quản lý kho
│   ├── staff/                      # Giao diện phân hệ Nhân viên kho
│   ├── dispatcher/                 # Giao diện phân hệ Điều phối kho
│   └── js/                         # Thư viện JS dùng chung (chuông thông báo, i18n, QR/Barcode, Excel)
└── *.json                          # Lưu trữ dữ liệu local mô phỏng Cloudflare D1 khi chạy máy cá nhân
```

---

## 3. Hướng Dẫn Cài Đặt & Chạy Local

### Yêu cầu môi trường
- Python **3.10+** (khuyến nghị tạo môi trường ảo `.venv`).

### Các bước chạy
```powershell
# 1. Tạo và kích hoạt môi trường ảo (nếu chưa có)
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Cài đặt thư viện cần thiết
pip install -r requirements.txt

# 3. Khởi động máy chủ local
python run_local.py
```

Sau khi chạy thành công, mở trình duyệt tại:
- `http://127.0.0.1:5000` (hoặc `http://127.0.0.1:5000/login`)

---

## 4. Triển Khai Cloudflare Workers

Dự án được cấu hình sẵn trong `wrangler.toml` (Worker Python, D1 Database `sanova-db`, R2 Bucket `sanova-storage`, Assets `./static`):

```powershell
npx wrangler deploy
```

> **Lưu ý vận hành D1:** Khi cập nhật mã nguồn, chỉ cần chạy `npx wrangler deploy` để giữ nguyên dữ liệu kiểm kê, tồn kho và giao dịch đang vận hành trên Cloudflare D1 (không chạy script ghi đè dữ liệu mẫu lên D1 khi đã có dữ liệu thật).

---

## 5. Công Nghệ Sử Dụng
- **Backend:** Python (Cloudflare Python Workers, Flask dev wrapper).
- **Cơ sở dữ liệu & Lưu trữ:** Cloudflare D1 (JSON Store local fallback), Cloudflare R2.
- **Frontend:** HTML5, CSS3, Vanilla JavaScript, SheetJS (`xlsx`), chuẩn QR Code & Code 128 Barcode.
