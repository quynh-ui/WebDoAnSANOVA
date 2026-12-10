(function (global) {
    if (global.__SANOVA_SYSTEM_I18N_LOADED__) return;
    global.__SANOVA_SYSTEM_I18N_LOADED__ = true;

    const LANG_KEY = "sanova_lang";
    const ADMIN_LANG_KEY = "sanova_admin_lang";
    const THEME_KEY = "sanova_theme";
    const VN_CHAR_RE = /[àáạảãâầấậẩẫăằắặẳẵèéẹẻẽêềếệểễìíịỉĩòóọỏõôồốộổỗơờớợởỡùúụủũưừứựửữỳýỵỷỹđÀÁẠẢÃÂẦẤẬẨẪĂẰẮẶẲẴÈÉẸẺẼÊỀẾỆỂỄÌÍỊỈĨÒÓỌỎÕÔỒỐỘỔỖƠỜỚỢỞỠÙÚỤỦŨƯỪỨỰỬỮỲÝỴỶỸĐ]/;

    // Từ điển dịch đầy đủ toàn hệ thống SANOVA (tất cả 9 trang Manager + Staff + Dispatcher + Bell + Profile)
    const VI_TO_EN = {
        // --- SIDEBAR & ROLES ---
        "QUẢN LÝ KHO": "WAREHOUSE MANAGEMENT",
        "NHÂN VIÊN KHO": "WAREHOUSE STAFF",
        "ĐIỀU PHỐI KHO": "DISPATCH & COORDINATION",
        "ĐIỀU PHỐI / KẾ TOÁN": "COORDINATOR / ACCOUNTING",
        "QUẢN TRỊ HỆ THỐNG": "SYSTEM ADMINISTRATION",
        "Tổng quan": "Dashboard",
        "Danh mục sản phẩm": "Product Catalog",
        "Cấu hình kho": "Warehouse Config",
        "Duyệt & xác nhận": "Approvals",
        "Duyệt & Xác nhận": "Approvals",
        "Nhập kho · Bàn giao": "Inbound · Handover",
        "Giám sát tồn kho": "Inventory Monitor",
        "Box · PCS · OUT · RETURNED": "Box · PCS · OUT · RETURNED",
        "Kiểm kê & điều chỉnh": "Stocktake & Adjustments",
        "Chốt tồn cuối ngày": "Daily Closing",
        "Báo cáo & đối soát": "Reports & Reconciliation",
        "Tài khoản cá nhân": "My Account",
        "Đăng xuất": "Sign Out",
        "Tiếp nhận nhập kho": "Inbound Receiving",
        "Lấy hàng & Trả hàng": "Picking & Returns",
        "Quét mã QR / Barcode": "QR / Barcode Scan",
        "Đóng gói & Bàn giao": "Packing & Handover",
        "Kiểm kê kho": "Warehouse Stocktake",
        "Lịch sử công việc": "Work History",
        "Yêu cầu lấy hàng": "Picking Requests",
        "Theo dõi xử lý đơn": "Order Tracking",
        "Dữ liệu đối soát": "Reconciliation Data",
        "Đối soát xuất hàng": "Outbound Reconciliation",
        "Báo cáo & Lịch sử": "Reports & History",
        "Quản lý kho": "Warehouse Manager",
        "Quản lý kho (Manager)": "Warehouse Manager",
        "Nhân viên kho": "Warehouse Staff",
        "Điều phối": "Coordinator",
        "Điều phối / Kế toán kho": "Coordinator / Accounting",
        "Quản trị viên": "Administrator",
        "Gửi Quản lý kho": "Sent to Manager",

        // --- CHUNG / COMMON ---
        "Tất cả": "All",
        "Tất cả kho": "All Warehouses",
        "Tất cả danh mục": "All Categories",
        "Tất cả trạng thái": "All Statuses",
        "Tất cả nền tảng": "All Platforms",
        "Tất cả khu vực": "All Zones",
        "Tất cả cảnh báo": "All Alerts",
        "Kho chính (KHO-01)": "Main Warehouse (KHO-01)",
        "KHO-01 – Kho chính": "KHO-01 – Main Warehouse",
        "KHO-01 - Kho chính": "KHO-01 - Main Warehouse",
        "Kho chính": "Main Warehouse",
        "Kho chính - Hà Nội": "Main Warehouse - Hanoi",
        "Kho trả hàng (KHO-RT)": "Returns Warehouse (KHO-RT)",
        "Kho": "Warehouse",
        "STT": "No.",
        "Sản phẩm": "Product",
        "Tên sản phẩm": "Product Name",
        "Nhóm sản phẩm": "Product Group",
        "Danh mục": "Category",
        "Quy cách": "Pack Spec",
        "Quy cách đóng gói": "Pack Spec",
        "Đơn vị": "Unit",
        "Trạng thái": "Status",
        "Thao tác": "Actions",
        "Hành động": "Action",
        "Ghi chú": "Notes",
        "Lý do": "Reason",
        "Lý do / Ghi chú": "Reason / Notes",
        "Thời gian": "Time",
        "Ngày": "Date",
        "Chi tiết": "Details",
        "Xem": "View",
        "Xem chi tiết": "View Details",
        "Xem chi tiết →": "View details →",
        "Xem tất cả →": "View all →",
        "Xem tất cả": "View all",
        "Kiểm tra →": "Inspect →",
        "Xuất Excel": "Export Excel",
        "Xuất Excel (.csv)": "Export Excel (.csv)",
        "Xuất CSV": "Export CSV",
        "Nhập Excel": "Import Excel",
        "Nhập từ Excel": "Import Excel",
        "In / Xuất PDF": "Print / Export PDF",
        "Làm mới": "Refresh",
        "Thử tải lại": "Retry",
        "Tìm kiếm": "Search",
        "Lọc": "Filter",
        "Lưu": "Save",
        "Lưu thay đổi": "Save Changes",
        "Lưu thông tin": "Save Info",
        "Đang lưu...": "Saving...",
        "Cập nhật": "Update",
        "Xác nhận": "Confirm",
        "Xác nhận & lưu": "Confirm & Save",
        "Xác nhận lưu thay đổi": "Confirm Save Changes",
        "Quay lại kiểm tra": "Back to Review",
        "Quay lại / Hủy": "Back / Cancel",
        "Hủy": "Cancel",
        "Đóng": "Close",
        "Xóa": "Delete",
        "Sửa": "Edit",
        "Chỉnh sửa": "Edit",
        "Thêm mới": "Add New",
        "Xử lý": "Handle",
        "Xử lý ngay": "Handle Now",
        "Bổ sung": "Restock",
        "Kích hoạt": "Activate",
        "Đổi trạng thái": "Toggle Status",
        "Thu gọn": "Collapse",
        "Mở rộng": "Expand",
        "Thành công": "Success",
        "Thất bại": "Failed",
        "Hoàn tất": "Completed",
        "Hoàn thành": "Completed",
        "Đã hoàn tất": "Completed",
        "Đã duyệt": "Approved",
        "Cảnh báo": "Warning",
        "Bình thường": "Normal",
        "Khẩn": "Urgent",
        "Mẫu": "Demo",
        "Đang hoạt động": "Active",
        "Hoạt động": "Active",
        "Đang sử dụng": "Active",
        "Đang sử dụng (ACTIVE)": "Active (ACTIVE)",
        "Ngừng sử dụng": "Inactive",
        "Ngừng sử dụng (DISABLED)": "Disabled (DISABLED)",
        "Tạm khóa": "Locked",
        "Tạm khóa (LOCKED)": "Locked (LOCKED)",
        "Tạm khóa / Ngừng": "Locked / Disabled",
        "Chưa bắt đầu": "Not Started",
        "Đang xử lý": "In Progress",
        "Đang đối chiếu": "Reconciling",
        "Đã đối chiếu": "Reconciled",
        "Có vấn đề": "Issue Detected",
        "Chưa cấu hình": "Not configured",
        "Chưa cập nhật": "Not updated",
        "Chưa xếp kệ": "Not put away",
        "Chưa gán vị trí kệ": "No shelf slot assigned",
        "Đang đồng bộ dữ liệu từ D1...": "Syncing data from D1...",
        "Đang đồng bộ số liệu từ Cloudflare D1.": "Syncing data from Cloudflare D1.",
        "Không có sản phẩm phù hợp.": "No matching products found.",
        "Không có sản phẩm phù hợp với bộ lọc hiện tại.": "No products match the current filters.",
        "Không có dữ liệu": "No data available",
        "Không có dữ liệu sản phẩm phù hợp.": "No matching product data.",
        "Chăm sóc da": "Skincare",
        "Đơn nội bộ": "Internal Order",
        "Chưa có": "None",
        "Không có": "None",
        "Không": "None",
        "Có": "Yes",
        "Khớp": "Matched",
        "Lệch": "Discrepancy",
        "Lỗi kết nối": "Connection Error",
        "Lỗi kết nối máy chủ": "Server Connection Error",
        "Lỗi tải dữ liệu": "Failed to Load Data",
        "Lỗi đồng bộ dữ liệu": "Data Sync Error",
        "Thao tác thất bại": "Action failed",
        "Thao tác thất bại.": "Action failed.",
        "Người thực hiện": "Performed By",
        "Đối tượng": "Target",
        "Lịch sử": "History",

        // --- CHUÔNG THÔNG BÁO HỢP NHẤT ---
        "Thông báo kho": "Warehouse Alerts",
        "Thông báo điều hành kho": "Warehouse Notifications",
        "Thông báo vận hành kho": "Warehouse Notifications",
        "Cảnh báo & phiếu chờ duyệt": "Alerts & Pending Approvals",
        "Đánh dấu đã đọc": "Mark all read",
        "Duyệt phiếu": "Approvals",
        "Kiểm kê": "Stocktake",
        "Tồn kho": "Inventory",
        "Chốt tồn": "Closing",
        "Đang đồng bộ thông báo...": "Syncing notifications...",
        "Không có thông báo nào cần xử lý ở mục này.": "No pending notifications in this category.",
        "Không có cảnh báo mới": "No new alerts",
        "Duyệt & xác nhận →": "Approvals →",
        "Giám sát tồn kho →": "Inventory Monitor →",
        "Cảnh báo tồn kho": "Stock Alerts",
        "Hết hàng": "Out of Stock",
        "Còn hàng": "In Stock",
        "Có hàng": "In Stock",
        "Còn hàng · Dưới ngưỡng": "In Stock · Low",
        "Cần theo dõi": "Low Stock",
        "Dưới ngưỡng": "Below Min",
        "Chạm ngưỡng": "At Threshold",
        "Hết tồn": "Out of Stock",
        "Chưa có ngưỡng": "No Threshold",
        "Nguy cơ hết": "Stockout Risk",
        "Theo dõi": "Watchlist",
        "Chưa đủ dữ liệu": "Insufficient Data",

        // --- 1. TỔNG QUAN KHO HÀNG (DASHBOARD) ---
        "Tổng quan kho hàng": "Warehouse Overview",
        "Theo dõi tồn kho, sức chứa, dự báo và hoạt động vận hành kho": "Monitor inventory, capacity, trends, and warehouse operations",
        "Tổng tồn kho": "Total Inventory",
        "Tổng xuất kho": "Total Outbound",
        "Tổng nhập kho": "Total Inbound",
        "Hàng OUT": "OUT Processing",
        "Hàng RETURNED": "RETURNED Goods",
        "Sức chứa kho": "Warehouse Capacity",
        "Đang xử lý ngoài kệ": "Processing off-shelf",
        "Ngoài kệ đang xử lý": "Off-shelf processing",
        "Hàng hoàn theo dõi riêng": "Tracked return goods",
        "Chờ kiểm tra / phân loại": "Pending inspection / sorting",
        "Đồng bộ D1": "D1 Synced",
        "Dữ liệu đồng bộ D1": "D1 Synced Data",
        "Dữ liệu thực tế D1/R2": "Live D1/R2 Data",
        "Mẫu khởi tạo · Sẵn sàng chạy thật": "Seed Data · Production Ready",
        "Biến động tồn kho": "Inventory Trends",
        "Biến động tồn kho trong ngày": "Intraday Inventory Movements",
        "Cảnh báo & sự kiện": "Alerts & Events",
        "Hiệu suất kho": "Warehouse Performance",
        "Báo cáo nhanh": "Quick Export",
        "7 ngày": "7 Days",
        "30 ngày": "30 Days",
        "90 ngày": "90 Days",
        "90 ngày gần nhất": "Last 90 Days",
        "Xuất kho": "Outbound",
        "Nhập kho": "Inbound",
        "Tình trạng kho": "Warehouse Status",
        "Sử dụng": "Used",
        "Đã sử dụng:": "Used:",
        "Còn trống:": "Available:",
        "Tổng sức chứa:": "Total Capacity:",
        "Kho đang hoạt động ổn định": "Warehouse operating normally",
        "Cảnh báo nhanh": "Quick Alerts",
        "Không có cảnh báo tồn kho.": "No inventory alerts.",
        "Tồn kho theo sản phẩm": "Inventory by Product",
        "Đã gộp theo tên sản phẩm": "Grouped by product name",
        "Tồn kho (PCS)": "Stock (PCS)",
        "Tồn (Box)": "Stock (Box)",
        "Tồn (PCS)": "Stock (PCS)",
        "Hoạt động gần đây": "Recent Activity",
        "Nghiệp vụ quản lý kho & điều phối kho": "Warehouse Manager & Coordinator Activities",
        "Lịch sử hoạt động kho & điều phối": "Warehouse & Coordinator Activity Log",
        "Chỉ hiển thị nghiệp vụ quản lý kho và hoạt động điều phối liên quan (không gồm đăng nhập)": "Only warehouse management and related coordinator operations (excluding logins)",
        "Chưa có hoạt động nghiệp vụ kho hoặc điều phối nào.": "No warehouse or coordinator activities yet.",
        "Hiển thị 0 sản phẩm": "Showing 0 products",
        "Hiển thị 0 / 0 sản phẩm": "Showing 0 / 0 products",

        // --- 2. DANH MỤC SẢN PHẨM ---
        "Quản lý mã SKU, quy cách đóng gói, kích thước, trọng lượng và thuộc tính phục vụ lưu trữ kho": "Manage SKUs, pack specs, dimensions, weight, and storage attributes",
        "Tổng SKU": "Total SKUs",
        "Tổng số sản phẩm trong danh mục": "Total products in catalog",
        "Tổng sản phẩm": "Total Products",
        "Sản phẩm đang dùng": "Active Products",
        "Sản phẩm đang được sử dụng": "Products currently active",
        "Sản phẩm tạm ngừng sử dụng": "Products currently inactive",
        "Ngừng kinh doanh": "Discontinued",
        "Thiếu thông tin": "Missing Info",
        "SKU thiếu thông tin": "SKUs Missing Info",
        "Cần bổ sung thông tin (quy cách, kích thước, trọng lượng...)": "Needs details (pack spec, dimensions, weight...)",
        "Sản phẩm Combo": "Combo Products",
        "Sản phẩm dạng combo/bộ": "Combo / bundle products",
        "Thêm sản phẩm": "Add Product",
        "Thêm sản phẩm mới": "Add New Product",
        "Lưu sản phẩm": "Save Product",
        "Mã SKU": "SKU Code",
        "Mã SKU *": "SKU Code *",
        "Tên sản phẩm *": "Product Name *",
        "Quy cách (PCS/Box) *": "Pack Spec (PCS/Box) *",
        "Ngưỡng tồn": "Min Threshold",
        "Ngưỡng tồn tối thiểu": "Min Stock Threshold",
        "Ngưỡng tồn (PCS)": "Min Threshold (PCS)",
        "Tồn hiện tại": "Current Stock",
        "Tồn hiện tại (Box)": "Current Stock (Box)",
        "Tồn hiện tại (PCS)": "Current Stock (PCS)",
        "Tồn hiện tại (Box · chỉ đọc)": "Current Stock (Box · read-only)",
        "Tồn hiện tại (PCS · chỉ đọc)": "Current Stock (PCS · read-only)",
        "Tồn ban đầu (Box)": "Initial Stock (Box)",
        "Cảnh báo tồn": "Stock Alert",
        "Cảnh báo dự kiến": "Projected Alert",
        "Lịch sử nhập Excel": "Excel Import History",
        "Quy cách đóng gói: Tất cả": "Pack Spec: All",
        "Cảnh báo tồn: Tất cả": "Stock Alert: All",
        "Tình trạng tồn: Tất cả": "Stock Status: All",
        "Tình trạng tồn: Bình thường": "Stock Status: Normal",
        "Tình trạng tồn: Hết tồn": "Stock Status: Out of Stock",
        "Tình trạng tồn: Chạm ngưỡng": "Stock Status: At Threshold",
        "Tình trạng tồn: Dưới ngưỡng": "Stock Status: Below Min",
        "Tình trạng tồn: Chưa có ngưỡng": "Stock Status: No Threshold",
        "Đang tải danh mục sản phẩm...": "Loading product catalog...",
        "Kiểm tra & xác nhận tệp dữ liệu Excel": "Review & Confirm Excel Import",
        "Vui lòng kiểm tra kỹ danh sách sản phẩm và số lượng trích xuất từ tệp Excel bên dưới trước khi xác nhận nhập.": "Please review the extracted product list and quantities below before confirming import.",
        "Sheet đọc được": "Detected Sheet",
        "Sản phẩm hợp lệ": "Valid Products",
        "Tổng tồn trong file (Box)": "Total Stock in File (Box)",
        "Tổng tồn trong file (PCS)": "Total Stock in File (PCS)",
        "Đồng bộ số lượng tồn kho (Box / PCS) từ tệp này vào tồn kho thực tế": "Sync Box / PCS quantities from this file to live inventory",
        "Chế độ: Cập nhật & thêm mới SKU": "Mode: Update & Add New SKUs",
        "Chế độ: Thay thế toàn bộ danh mục cũ": "Mode: Replace Entire Catalog",
        "Cập nhật & thêm mới SKU": "Update & Add New SKUs",
        "Sai file, quay lại": "Wrong file, go back",
        "Chọn file khác": "Choose Another File",
        "Đúng file, xác nhận nhập dữ liệu": "Confirm & Import Data",
        "Xác nhận tích hợp dữ liệu vào hệ thống": "Confirm System Data Integration",
        "Bạn có đồng ý tích hợp dữ liệu từ tệp": "Do you confirm integrating data from file",
        "vào danh mục sản phẩm của hệ thống không?": "into the system product catalog?",
        "Số sản phẩm sẽ tích hợp": "Products to integrate",
        "Tổng tồn trong tệp": "Total stock in file",
        "Chế độ nạp": "Import mode",
        "Đồng bộ tồn kho thực tế": "Sync live inventory",
        "Không đồng ý, quay lại": "Cancel, Go Back",
        "Đồng ý & tích hợp dữ liệu": "Confirm & Integrate Data",
        "Để trống sẽ hiển thị “Chưa cấu hình”": "Leave blank to show “Not configured”",
        "Đã cập nhật sản phẩm thành công.": "Product updated successfully.",
        "Đã thêm sản phẩm mới vào danh mục.": "New product added to catalog.",

        // --- 3. CẤU HÌNH KHO ---
        "Quản lý kho, khu vực, kệ, tầng, vị trí và sức chứa lưu trữ": "Manage warehouses, zones, racks, levels, slots, and storage capacity",
        "Vị trí khả dụng": "Available Slots",
        "Danh sách cấu hình": "Config List",
        "Cấu trúc kho": "Warehouse Structure",
        "Sơ đồ vị trí": "Location Map",
        "Sơ đồ kho": "Warehouse Layout",
        "Khu vực lưu trữ": "Storage Zones",
        "Quy tắc sức chứa": "Capacity Rules",
        "Quy tắc sức chứa mặc định cho vị trí mới": "Default Capacity Rules for New Slots",
        "Số Box tối đa / vị trí *": "Max Boxes / Slot *",
        "Tải trọng tối đa (kg) *": "Max Weight (kg) *",
        "Ngưỡng cảnh báo sắp đầy (%)": "Near-Full Alert Threshold (%)",
        "Kích thước chuẩn D × R × C (cm)": "Standard Dimensions L × W × H (cm)",
        "Lưu quy tắc sức chứa": "Save Capacity Rules",
        "Lịch sử thay đổi": "Change History",
        "Lịch sử thay đổi cấu hình kho": "Warehouse Config Change History",
        "Chưa có lịch sử thay đổi cấu hình kho.": "No warehouse configuration changes yet.",
        "Thêm ▾": "Add ▾",
        "Thêm khu vực": "Add Zone",
        "Thêm kệ": "Add Rack",
        "Thêm tầng": "Add Level",
        "Thêm vị trí": "Add Slot",
        "Thêm vị trí (Tự sinh mã)": "Add Slots (Auto-generate)",
        "Thêm khu vực lưu trữ mới": "Add New Storage Zone",
        "Thêm kệ lưu trữ mới": "Add New Storage Rack",
        "Thêm tầng mới vào kệ": "Add New Level to Rack",
        "Thêm vị trí mới (Tự sinh mã không trùng)": "Add New Slots (Auto-generate unique IDs)",
        "Thêm cấu trúc kho": "Add Warehouse Structure",
        "Chỉnh sửa vị trí": "Edit Slot",
        "Thông tin vị trí": "Slot Information",
        "Tình trạng vị trí": "Slot Status",
        "Trạng thái vị trí": "Slot Status",
        "Trạng thái vận hành": "Operational Status",
        "Khu vực": "Zone",
        "Kệ": "Rack",
        "Tầng": "Level",
        "Vị trí": "Slot",
        "Vị trí kệ": "Shelf Slot",
        "Mã vị trí": "Slot Code",
        "Kệ / Tầng": "Rack / Level",
        "Box (Hiện tại / Tối đa)": "Boxes (Current / Max)",
        "Tải trọng (kg)": "Weight (kg)",
        "Tải trọng": "Weight",
        "Kích thước (cm)": "Dimensions (cm)",
        "Kích thước": "Dimensions",
        "Kích thước (D × R × C)": "Dimensions (L × W × H)",
        "Kích thước vị trí D × R × C (cm)": "Slot Dimensions L × W × H (cm)",
        "Sức chứa": "Capacity",
        "Sức chứa Box": "Box Capacity",
        "Sức chứa tối đa": "Max Capacity",
        "Sức chứa Box tối đa *": "Max Box Capacity *",
        "Số Box tối đa *": "Max Boxes *",
        "Box tối đa": "Max Boxes",
        "Đang lưu trữ": "Stored",
        "Còn lại": "Remaining",
        "Trống": "Empty",
        "Sắp đầy (≥90%)": "Near Full (≥90%)",
        "Giới hạn tải trọng": "Weight Limit",
        "Ngưỡng cảnh báo đầy": "Full Alert Threshold",
        "Ngưỡng cảnh báo (%)": "Alert Threshold (%)",
        "Lý do điều chỉnh / khóa vị trí": "Adjustment / Lock Reason",
        "Thuộc kho": "Warehouse",
        "Thuộc kho *": "Warehouse *",
        "Mã khu vực *": "Zone Code *",
        "Tên khu vực *": "Zone Name *",
        "Thuộc khu vực *": "Zone *",
        "Mã kệ *": "Rack Code *",
        "Số tầng dự kiến *": "Planned Levels *",
        "Số vị trí mỗi tầng *": "Slots per Level *",
        "Tạo kệ": "Create Rack",
        "Chọn kệ *": "Select Rack *",
        "Thứ tự / Mã tầng *": "Level No. / Code *",
        "Số vị trí tự sinh trong tầng *": "Auto-generated Slots per Level *",
        "Tầng *": "Level *",
        "Số lượng vị trí thêm *": "Number of Slots to Add *",
        "Sinh & thêm vị trí": "Generate & Add Slots",
        "Dữ liệu trước → sau": "Before → After",
        "Chọn một ô vị trí trên sơ đồ để xem chi tiết.": "Select a slot on the map to view details.",
        "Không có vị trí phù hợp.": "No matching slots found.",
        "Kiểm tra & xác nhận tệp Excel cấu hình kho": "Review & Confirm Warehouse Config Excel",
        "Xác nhận nhập cấu hình kho": "Confirm Config Import",
        "Dài": "Length",
        "Rộng": "Width",

        // --- 4. DUYỆT & XÁC NHẬN ---
        "Kiểm tra và xác nhận các yêu cầu nhập kho, bàn giao hàng do nhân viên kho gửi.": "Review and confirm inbound and handover tickets submitted by warehouse staff.",
        "Đang hiển thị": "Currently displaying",
        "dữ liệu mẫu minh họa": "sample demonstration data",
        "cho quy trình Duyệt & xác nhận (Nhập kho · Bàn giao). Khi nhân viên kho gửi phiếu thực tế, hệ thống sẽ tự động thay thế hoàn toàn bằng dữ liệu thật.": "for Approvals (Inbound · Handover). Once staff submits real tickets, sample data is automatically replaced.",
        "Tổng chờ xác nhận": "Total Pending",
        "Tất cả yêu cầu đang duyệt": "All pending requests",
        "Nhập kho chờ xác nhận": "Pending Inbound",
        "Phiếu nhập kho cần xác nhận": "Inbound tickets to approve",
        "Bàn giao chờ xác nhận": "Pending Handover",
        "Phiếu bàn giao cần xác nhận": "Handover tickets to approve",
        "Quá hạn": "Overdue",
        "Phiếu đã quá thời hạn xử lý": "Tickets past SLA deadline",
        "Đã xử lý hôm nay": "Processed Today",
        "Phiếu đã duyệt/từ chối trong hôm nay": "Approved/rejected today",
        "Chờ xác nhận": "Pending",
        "Đã xử lý": "Processed",
        "Lịch sử xác nhận": "Approval History",
        "Cần bổ sung": "Needs Info",
        "Đã xác nhận": "Confirmed",
        "Từ chối": "Rejected",
        "Xác nhận phiếu": "Confirm Ticket",
        "Từ ngày": "From Date",
        "Đến ngày": "To Date",
        "Nghiệp vụ: Tất cả": "Type: All",
        "Nền tảng: Tất cả": "Platform: All",
        "Trạng thái: Tất cả": "Status: All",
        "Kho: Tất cả": "Warehouse: All",
        "Khu vực: Tất cả": "Zone: All",
        "Kệ: Tất cả": "Rack: All",
        "Trạng thái hàng: Tất cả": "Stock State: All",
        "Mã phiếu": "Ticket ID",
        "Nghiệp vụ": "Type",
        "Đối tác / Nền tảng": "Partner / Platform",
        "Số lượng": "Quantity",
        "Người gửi": "Submitted By",
        "Thời gian gửi": "Submitted At",
        "Bàn giao": "Handover",
        "Chưa chọn phiếu": "No Ticket Selected",
        "Nhấn trực tiếp vào một dòng phiếu ở bảng bên trái để xem chi tiết và thực hiện xác nhận.": "Click any ticket row on the left table to view details and take action.",
        "Chi tiết phiếu": "Ticket Details",
        "Xem lịch sử xử lý": "View History",
        "Thông tin phiếu & Người thực hiện": "Ticket Info & Staff",
        "Kho lưu trữ": "Warehouse",
        "NV nhận hàng": "Receiving Staff",
        "NV lên kệ": "Putaway Staff",
        "Đã lên kệ": "Put away",
        "Nguồn hàng & Đối chiếu": "Source & Verification",
        "Nhà cung cấp": "Supplier",
        "Chứng từ nhập": "Inbound Doc",
        "Chứng từ đính kèm": "Attachment",
        "Sai lệch": "Discrepancy",
        "Có sai lệch": "Has Discrepancy",
        "Danh sách sản phẩm": "Product List",
        "Box (Thực/DK)": "Boxes (Act/Exp)",
        "PCS (Thực/DK)": "PCS (Act/Exp)",
        "Mã Box QR/Barcode": "Box QR/Barcode IDs",
        "Chưa có mã Box": "No Box IDs yet",
        "Chứng từ & Ảnh hàng hóa": "Documents & Photos",
        "Chưa có tệp đính kèm trên R2": "No attachments on R2",
        "Xác nhận nhập kho": "Confirm Inbound",
        "Xác nhận bàn giao": "Confirm Handover",
        "Yêu cầu bổ sung": "Request Info",
        "Thông tin bàn giao & Đơn hàng": "Handover & Order Info",
        "Mã bàn giao": "Handover ID",
        "Nền tảng / Nguồn": "Platform / Source",
        "Đơn vị / Người nhận": "Recipient / Carrier",
        "Trạng thái đóng gói": "Packing Status",
        "Kết quả đối chiếu": "Verification Result",
        "Danh sách mã đơn:": "Order Codes:",
        "Sản phẩm bàn giao": "Handover Items",
        "Số PCS": "PCS Qty",
        "Số Combo": "Combo Qty",
        "Người xử lý": "Processed By",
        "Kết quả": "Result",
        "Không có yêu cầu đang chờ xác nhận": "No pending requests",
        "Chưa có phiếu nào đã xử lý": "No processed tickets yet",
        "Chưa có lịch sử xử lý": "No approval history yet",
        "Chưa có lịch sử.": "No history yet.",
        "Đang tải danh sách phiếu...": "Loading tickets...",
        "Vui lòng chờ hệ thống đồng bộ dữ liệu kho.": "Please wait while warehouse data syncs.",
        "Hệ thống đã tải xong. Khi nhân viên kho gửi phiếu mới, danh sách sẽ tự động cập nhật tại đây.": "System loaded. New tickets submitted by staff will appear here automatically.",
        "Mọi thao tác xác nhận, yêu cầu bổ sung và từ chối sẽ được ghi nhận đầy đủ tại đây.": "All confirmations, info requests, and rejections are logged here.",
        "Tự động đồng bộ mỗi 10 giây": "Auto-sync every 10s",
        "Xác nhận từ chối": "Confirm Rejection",
        "Gửi yêu cầu bổ sung": "Send Info Request",
        "Hiển thị 0 phiếu": "Showing 0 tickets",
        "Hiển thị 0 bản ghi lịch sử": "Showing 0 history records",
        "Phiếu đã kết thúc xử lý ở trạng thái": "Ticket closed with status",
        "bởi": "by",

        // --- 5. GIÁM SÁT TỒN KHO ---
        "Theo dõi tồn kho theo thời gian thực (Box · PCS · OUT · RETURNED), quản lý cảnh báo và tra cứu chi tiết.": "Real-time inventory monitoring (Box · PCS · OUT · RETURNED), alerts, and detailed lookup.",
        "Tồn khả dụng": "Available Stock",
        "Tồn khả dụng (PCS)": "Available Stock (PCS)",
        "Khả dụng": "Available",
        "Tổng tồn": "Total Stock",
        "Tổng tồn (PCS)": "Total Stock (PCS)",
        "Tổng PCS": "Total PCS",
        "Tổng tồn hệ thống": "Total System Stock",
        "SKU cần bổ sung": "SKUs to Restock",
        "Dự báo thiếu trong 1–2 ngày": "Forecast shortage in 1–2 days",
        "Sử dụng sức chứa": "Capacity Usage",
        "Theo Box được phép dùng": "Of allowed Box capacity",
        "Chưa cấu hình sức chứa": "Capacity not configured",
        "Có hàng khả dụng": "Available in Stock",
        "Đang có hàng OUT": "Has OUT Stock",
        "Đang có hàng RETURNED": "Has RETURNED Stock",
        "Sắp hết hàng": "Running Low",
        "Tồn theo vị trí": "Stock by Location",
        "Theo vị trí": "By Slot",
        "Tồn theo trạng thái": "Stock by State",
        "Dự kiến còn": "Est. Cover",
        "Dự báo tiêu thụ TB/ngày (3 ngày)": "Avg Daily Consumption (3d)",
        "Dự kiến còn đáp ứng": "Estimated Days Cover",
        "Lịch sử biến động": "Movement History",
        "Chi tiết SKU": "SKU Details",
        "Vị trí lưu trữ": "Storage Location",
        "Vị trí phân cấp": "Location Hierarchy",
        "Chỉ đọc · Điều chỉnh số liệu tại": "Read-only · Adjust stock at",
        "Chưa chọn sản phẩm": "No Product Selected",
        "Nhấn vào một dòng SKU ở bảng bên trái để xem tồn theo vị trí, Box, lịch sử biến động và cảnh báo.": "Click a SKU row on the left to inspect slot stock, Boxes, movement history, and alerts.",
        "Đang tải cảnh báo tồn kho...": "Loading inventory alerts...",
        "Đang tải danh sách tồn kho...": "Loading inventory list...",
        "Đang tải dữ liệu tồn kho...": "Loading inventory data...",
        "Không có dữ liệu tồn kho": "No inventory data",
        "Không tìm thấy SKU nào khớp với điều kiện lọc hiện tại.": "No SKUs match the current filters.",
        "Không có cảnh báo tồn kho bất thường.": "No abnormal inventory alerts.",
        "Chưa có dữ liệu biểu đồ.": "No chart data yet.",
        "Không thể tải biểu đồ biến động.": "Unable to load trend chart.",
        "Chưa có Box lưu trữ trên kệ cho SKU này.": "No stored Boxes on shelf for this SKU.",
        "Chưa có nhật ký biến động tồn cho SKU này.": "No movement log for this SKU.",
        "SKU này hiện không có cảnh báo bất thường.": "No abnormal alerts for this SKU.",
        "Chưa có Box chi tiết gắn với vị trí này.": "No Boxes assigned to this slot.",
        "Không tìm thấy thông tin vị trí.": "Slot information not found.",
        "Phát hiện chênh lệch thực tế?": "Found a physical discrepancy?",
        "Lập kiểm kê & điều chỉnh →": "Open Stocktake & Adjustments →",

        // --- 6. KIỂM KÊ & ĐIỀU CHỈNH ---
        "Quản lý kiểm kê tồn kho, theo dõi sai lệch và phê duyệt các yêu cầu điều chỉnh.": "Manage stocktakes, track discrepancies, and approve inventory adjustments.",
        "Phiên kiểm kê": "Stocktake Sessions",
        "Đợt kiểm kê": "Stocktake Sessions",
        "Tổng đợt kiểm kê": "Total stocktake sessions",
        "Đang kiểm đếm tại kho": "Currently counting in warehouse",
        "Chờ duyệt điều chỉnh": "Pending Adjustments",
        "Cần Manager phê duyệt": "Requires Manager approval",
        "Đã hoàn thành kiểm kê": "Completed stocktakes",
        "Tổng yêu cầu điều chỉnh": "Total Adjustment Requests",
        "Kết quả kiểm kê": "Count Results",
        "Kết quả kiểm kê theo phiên": "Count Results by Session",
        "Yêu cầu điều chỉnh": "Adjustment Requests",
        "Lịch sử kiểm kê": "Stocktake History",
        "Lịch sử kiểm kê & điều chỉnh": "Stocktake & Adjustment History",
        "Danh sách phiên kiểm kê": "Stocktake Sessions List",
        "Danh sách yêu cầu điều chỉnh": "Adjustment Requests List",
        "Tạo phiên kiểm kê": "Create Stocktake",
        "Tạo phiên kiểm kê mới": "Create New Stocktake Session",
        "Tạo đợt kiểm kê": "Create Stocktake",
        "Tạo phiên": "Create Session",
        "Mã phiên": "Session ID",
        "Mã điều chỉnh": "Adjustment ID",
        "Phạm vi kiểm kê": "Count Scope",
        "Phạm vi kiểm kê *": "Count Scope *",
        "Phạm vi": "Scope",
        "Loại kiểm kê *": "Count Type *",
        "Loại & hình thức": "Type & Mode",
        "Hình thức *": "Mode *",
        "Theo kệ": "By Rack",
        "Theo kệ (phạm vi nhỏ)": "By Rack (Small Scope)",
        "Theo khu vực": "By Zone",
        "Theo vị trí": "By Slot",
        "Toàn kho": "Full Warehouse",
        "Kiểm kê định kỳ": "Periodic Stocktake",
        "Kiểm kê đột xuất": "Ad-hoc Stocktake",
        "Nhân viên phân công *": "Assigned Staff *",
        "Người phụ trách": "Assignee",
        "Mốc tồn đối chiếu": "Reference Snapshot",
        "Tiến độ": "Progress",
        "Tiến độ kiểm đếm": "Counting Progress",
        "Số vị trí / ô dự kiến": "Estimated Slots",
        "Thời hạn hoàn thành": "Target Deadline",
        "Tồn hệ thống": "System Stock",
        "Tồn thực tế": "Actual Stock",
        "Chênh lệch": "Discrepancy",
        "Vị trí kiểm kê": "Counted Locations",
        "Lý do đề xuất": "Proposed Reason",
        "Thông tin cần xác minh": "Verification Checklist",
        "Mã Box, SKU và vị trí liên quan.": "Related Box IDs, SKUs, and slots.",
        "Ảnh hoặc chứng cứ kiểm kê.": "Count photos or evidence.",
        "Kết quả kiểm đếm lại nếu có.": "Recount results if applicable.",
        "Giao dịch nhập/xuất phát sinh trong thời gian kiểm kê.": "Inbound/outbound transactions during count window.",
        "Chờ phê duyệt": "Pending Approval",
        "Chờ duyệt": "Pending Approval",
        "Đang thực hiện": "In Progress",
        "Đang kiểm kê": "Counting",
        "Đã phê duyệt": "Approved",
        "Yêu cầu kiểm lại": "Recount Requested",
        "Phê duyệt": "Approve",
        "Phê duyệt điều chỉnh": "Approve Adjustment",
        "Từ chối yêu cầu": "Reject Request",
        "Kiểm đếm lại": "Request Recount",
        "Nhập lý do": "Enter Reason",
        "Chưa chọn phiên hoặc yêu cầu điều chỉnh": "No Session or Adjustment Selected",
        "Nhấn vào một dòng ở bảng bên trái để xem chi tiết, kết quả kiểm đếm hoặc phê duyệt điều chỉnh.": "Click a row on the left to view session details, count results, or approve adjustments.",
        "Đang tải dữ liệu kiểm kê từ D1...": "Loading stocktake data from D1...",
        "Chưa có phiên kiểm kê nào. Bấm": "No stocktake sessions yet. Click",
        "để bắt đầu.": "to get started.",
        "Hiện chưa có yêu cầu điều chỉnh tồn kho nào.": "No stock adjustment requests at the moment.",
        "Chưa có lịch sử thao tác kiểm kê & điều chỉnh.": "No stocktake or adjustment history yet.",
        "Sai lệch khi kiểm đếm thực tế. Cần Manager xác minh và phê duyệt.": "Physical count discrepancy detected. Manager review and approval required.",

        // --- 7. CHỐT TỒN CUỐI NGÀY ---
        "Tổng hợp và xác nhận tồn kho cuối ngày theo từng kho, khu vực": "Summarize and confirm end-of-day inventory by warehouse and zone",
        "Tổng tồn cuối ngày": "End-of-Day Total Stock",
        "Sẵn sàng xuất/Picking": "Ready for Outbound / Picking",
        "Cảnh báo cần xử lý": "Alerts Requiring Action",
        "Phiếu chốt tồn": "Closing Tickets",
        "Lịch sử chốt tồn": "Closing History",
        "Ngày chốt": "Closing Date",
        "Thời gian chốt": "Closed At",
        "Chưa chốt sổ": "Not closed yet",
        "Người chốt": "Closed By",
        "Phê duyệt bởi": "Approved By",
        "Tổng hợp tồn kho": "Inventory Summary",
        "Chi tiết theo kho": "Breakdown by Warehouse",
        "Tồn đầu kỳ": "Opening Stock",
        "Tồn đầu": "Opening",
        "Nhập trong ngày": "Inbound Today",
        "Xuất trong ngày": "Outbound Today",
        "Tồn cuối kỳ": "Closing Stock",
        "Tồn cuối": "Closing",
        "Nhập": "Inbound",
        "Xuất": "Outbound",
        "Điều chỉnh": "Adjustment",
        "Chưa chốt": "Open",
        "Đã chốt": "Closed",
        "Đã chốt sổ & khóa kỳ": "Closed & Locked",
        "Xác nhận chốt tồn": "Confirm Daily Closing",
        "Xác nhận chốt tồn cuối ngày": "Confirm Daily Closing",
        "Đang tải chi tiết chốt tồn...": "Loading closing details...",
        "Đang tải dữ liệu chốt tồn từ D1...": "Loading daily closing data from D1...",
        "Cần xử lý trước khi khóa sổ chốt tồn ngày": "Must be resolved before locking daily closing",
        "SKU có nguy cơ hết hàng trong 1 ngày tới": "SKUs at stockout risk within 1 day",
        "Chưa có kỳ chốt tồn nào.": "No daily closing periods yet.",

        // --- 8. BÁO CÁO & ĐỐI SOÁT ---
        "Tổng hợp báo cáo, đối chiếu số liệu và xuất báo cáo theo nhu cầu": "Compile reports, reconcile data, and export custom reports",
        "Tổng quan báo cáo": "Report Overview",
        "Báo cáo tổng hợp": "Summary Report",
        "Đối soát tồn kho": "Inventory Reconciliation",
        "Báo cáo chi tiết": "Detailed Report",
        "Xuất báo cáo": "Export Reports",
        "Lịch sử báo cáo": "Report History",
        "Đối soát dữ liệu": "Data Reconciliation",
        "Đối soát chênh lệch": "Discrepancy Reconciliation",
        "Không tự sửa tồn khi lệch": "No auto-edit on discrepancy",
        "Tỷ lệ khớp số liệu": "Data Match Rate",
        "Trạng thái đối soát": "Reconciliation Status",
        "Khớp số liệu": "Data Matched",
        "Tất cả 5 nhóm nghiệp vụ đều khớp số liệu.": "All 5 operational modules match accurately.",
        "Tất cả nhóm dữ liệu đều khớp số liệu.": "All data groups match accurately.",
        "Báo cáo theo sản phẩm": "Report by Product",
        "Cần kiểm tra": "Needs Review",
        "Tồn dưới ngưỡng": "Below Min Threshold",
        "Đối soát theo kho": "Reconciliation by Warehouse",
        "Bảng đối chiếu 5 quy tắc nghiệp vụ kho": "5 Warehouse Reconciliation Rules",
        "Chạy đối soát": "Run Reconciliation",
        "Chạy kiểm tra đối soát": "Run Reconciliation Check",
        "Chi tiết chênh lệch & nguyên nhân cần xác minh": "Discrepancy Details & Root Causes",
        "Báo cáo chi tiết theo SKU, Box, PCS, OUT & RETURNED": "Detailed Report by SKU, Box, PCS, OUT & RETURNED",
        "Xuất báo cáo chi tiết (Excel)": "Export Detailed Report (Excel)",
        "1. Báo cáo tổng hợp Nhập – Xuất – Tồn": "1. Inbound – Outbound – Stock Summary Report",
        "Tổng hợp toàn bộ giao dịch đã hoàn tất trong kỳ lọc hiện tại, lưu bản sao trên Cloudflare R2.": "Summarizes all completed transactions in the selected period, archived on Cloudflare R2.",
        "2. Báo cáo Đối soát & Chênh lệch tồn kho": "2. Reconciliation & Stock Discrepancy Report",
        "Danh sách các SKU có chênh lệch kiểm kê, hàng RETURNED chờ kiểm tra và nguyên nhân liên quan.": "Lists SKUs with stocktake discrepancies, pending RETURNED items, and related causes.",
        "3. Báo cáo Tồn dưới ngưỡng & Hàng OUT / RETURNED": "3. Low-Stock & OUT / RETURNED Report",
        "Theo dõi các sản phẩm dưới ngưỡng an toàn và hàng đang nằm ngoài kệ.": "Tracks products below safety threshold and items currently off-shelf.",
        "Lịch sử tạo & xuất báo cáo (Lưu trên D1 & R2)": "Report Generation & Export History (Stored on D1 & R2)",
        "Không phát hiện chênh lệch tồn kho nào cần xử lý.": "No stock discrepancies detected.",
        "Chưa có lịch sử xuất báo cáo nào.": "No report export history yet.",
        "Nội dung đối soát": "Reconciliation Check",
        "Quy tắc đối chiếu": "Verification Rule",
        "Tổng nhập": "Total Inbound",
        "Tổng xuất": "Total Outbound",
        "Nhóm": "Group",
        "Mã phiếu liên quan": "Related Ticket",
        "Nguyên nhân": "Cause",
        "Mã báo cáo": "Report ID",
        "Loại báo cáo": "Report Type",
        "Kỳ dữ liệu": "Period",
        "Số dòng": "Rows",
        "Người xuất": "Exported By",
        "Hôm nay": "Today",
        "7 ngày gần nhất": "Last 7 Days",
        "30 ngày gần nhất": "Last 30 Days",
        "Tháng này": "This Month",
        "Quý này": "This Quarter",
        "Tùy chỉnh ngày": "Custom Range",

        // --- 9. TÀI KHOẢN CÁ NHÂN ---
        "Quản lý thông tin cá nhân, bảo mật tài khoản và tùy chỉnh hệ thống": "Manage personal info, account security, and system preferences",
        "Quản lý thông tin cá nhân và tùy chỉnh hệ thống": "Manage personal information and system preferences",
        "Hồ sơ cá nhân": "Personal Profile",
        "Bảo mật & Xác thực": "Security & Auth",
        "Cài đặt thông báo": "Notification Settings",
        "Nhật ký hoạt động": "Activity Log",
        "Thông tin cá nhân": "Personal Information",
        "Mã nhân viên": "Employee ID",
        "Vai trò": "Role",
        "Ngày tham gia": "Joined Date",
        "Nơi làm việc": "Workplace",
        "Phân quyền & Khu vực": "Permissions & Scope",
        "Duyệt phiếu xuất/nhập": "Inbound/Outbound Approval",
        "Giám sát kho": "Warehouse Monitoring",
        "Chỉnh sửa thông tin": "Edit Information",
        "Chỉnh sửa thông tin cá nhân": "Edit Personal Information",
        "Đổi ảnh đại diện": "Change Avatar",
        "Tùy chọn ngôn ngữ & hiển thị": "Language & Display Preferences",
        "Ngôn ngữ hiển thị": "Display Language",
        "Giao diện": "Theme",
        "Sáng": "Light",
        "Giao diện sáng": "Light mode",
        "Tối": "Dark",
        "Giao diện tối": "Dark mode",
        "Bảo mật tài khoản": "Account Security",
        "Đăng xuất tất cả thiết bị": "Sign out all devices",
        "Đổi mật khẩu": "Change Password",
        "Đổi mật khẩu →": "Change Password →",
        "Cập nhật mật khẩu để bảo vệ tài khoản của bạn": "Update your password to protect your account",
        "Quản lý thiết bị": "Device Management",
        "Xem thiết bị →": "View Devices →",
        "Xem và quản lý các thiết bị đã đăng nhập": "View and manage signed-in devices",
        "Bảo mật 2 lớp (2FA)": "Two-Factor Auth (2FA)",
        "Tăng cường bảo mật với xác thực hai lớp": "Enhance security with two-factor authentication",
        "Họ và tên *": "Full Name *",
        "Email đăng nhập *": "Login Email *",
        "Số điện thoại": "Phone Number",
        "Mật khẩu hiện tại *": "Current Password *",
        "Mật khẩu mới (tối thiểu 8 ký tự) *": "New Password (min 8 chars) *",
        "Xác nhận mật khẩu mới *": "Confirm New Password *",
        "Xác nhận đổi": "Confirm Change",
        "Thiết bị": "Device",
        "Thiết bị & phiên đăng nhập": "Devices & Active Sessions",
        "Thiết bị hiện tại": "Current Device",
        "Thiết bị lạ": "Unrecognized Device",
        "Thu hồi": "Revoke",
        "Đăng xuất tất cả thiết bị khác": "Sign out all other devices",
        "Tùy chỉnh kênh thông báo Quản lý kho": "Configure Warehouse Manager Notification Channels",
        "Chọn các nhóm thông báo nghiệp vụ bạn muốn ưu tiên theo dõi trên chuông thông báo.": "Choose which operational alert categories you want to monitor in the notification bell.",
        "Phiếu nhập kho & bàn giao chờ duyệt": "Pending Inbound & Handover Tickets",
        "Nhận thông báo khi nhân viên kho gửi phiếu mới hoặc phiếu sắp quá hạn.": "Notify when staff submits new tickets or tickets approach SLA deadline.",
        "Cảnh báo tồn kho hết hàng / dưới ngưỡng": "Out-of-Stock & Low-Stock Alerts",
        "Cảnh báo ngay khi sản phẩm về 0 Box hoặc thấp hơn ngưỡng tồn tối thiểu.": "Alert immediately when a product hits 0 Boxes or drops below minimum threshold.",
        "Yêu cầu phê duyệt điều chỉnh kiểm kê": "Stocktake Adjustment Requests",
        "Thông báo khi có phiếu đề xuất điều chỉnh chênh lệch tồn sau kiểm kê.": "Notify when stocktake discrepancy adjustments await approval.",
        "Nhắc nhở chốt tồn cuối ngày": "Daily Closing Reminders",
        "Nhắc hoàn tất đối chiếu và khóa kỳ tồn kho trước khi hết ngày làm việc.": "Remind to reconcile and lock daily inventory before end of day.",
        "Cảnh báo bảo mật & phiên đăng nhập": "Security & Login Session Alerts",
        "Cảnh báo khi phát hiện đổi mật khẩu, bật/tắt 2FA hoặc thiết bị đăng nhập mới.": "Alert on password changes, 2FA updates, or logins from new devices.",
        "Lưu cài đặt thông báo": "Save Notification Settings",
        "Nhật ký hoạt động tài khoản": "Account Activity History",
        "Theo dõi toàn bộ thao tác nghiệp vụ và bảo mật của tài khoản bạn.": "Track all operational and security actions performed by your account.",
        "Chưa có hoạt động nào được ghi nhận.": "No activities recorded yet.",
        "Chưa có dữ liệu phiên thiết bị.": "No device session data yet.",
        "Đã cập nhật thông tin cá nhân.": "Personal info updated.",
        "Đã cập nhật ảnh đại diện.": "Avatar updated.",
        "Đổi mật khẩu thành công.": "Password changed successfully.",
        "Đã đăng xuất thiết bị.": "Device signed out.",
        "Đã đăng xuất khỏi các thiết bị khác.": "Signed out from all other devices.",
        "Đã bật xác thực hai lớp (2FA).": "Two-factor auth (2FA) enabled.",
        "Đã tắt xác thực hai lớp (2FA).": "Two-factor auth (2FA) disabled.",
        "Đã lưu cài đặt thông báo.": "Notification settings saved.",
        "Đã bật giao diện tối": "Dark theme enabled",
        "Đã bật giao diện sáng": "Light theme enabled",
        "Đăng nhập hệ thống": "System Login",
        "Đăng xuất hệ thống": "System Logout",
        "Cập nhật thông tin tài khoản cá nhân": "Updated personal account info",
        "Đổi mật khẩu tài khoản cá nhân": "Changed account password",
        "Bật xác thực hai lớp (2FA)": "Enabled Two-Factor Auth (2FA)",
        "Tắt xác thực hai lớp (2FA)": "Disabled Two-Factor Auth (2FA)",
        "Đăng xuất khỏi các thiết bị khác": "Signed out from other devices",
        "Tạo phiếu yêu cầu lấy hàng": "Created picking request",
        "Hủy phiếu yêu cầu lấy hàng": "Cancelled picking request",
        "Chạy phiên đối soát dữ liệu kho": "Ran warehouse data reconciliation",
        "Kiểm kê định kỳ kho": "Periodic Warehouse Stocktake",
        "Xuất báo cáo tồn kho": "Exported Inventory Report",
    };

    const PLACEHOLDER_VI_TO_EN = {
        "Tìm sản phẩm, SKU...": "Search product, SKU...",
        "Tìm SKU, sản phẩm...": "Search SKU, product...",
        "Tìm tên sản phẩm...": "Search product name...",
        "Tìm theo mã phiếu, mã đơn, nhà cung cấp...": "Search ticket ID, order ID, supplier...",
        "Tìm theo mã phiếu, kho...": "Search ticket ID, warehouse...",
        "Tìm mã phiên, phạm vi, SKU...": "Search session ID, scope, SKU...",
        "Tìm theo SKU, tên sản phẩm, mã Box hoặc vị trí...": "Search SKU, product, Box ID, or slot...",
        "Tìm mã vị trí (VD: A1-038)...": "Search slot code (e.g. A1-038)...",
        "Tìm kiếm mã SKU, tên sản phẩm...": "Search SKU, product name...",
        "Tìm kiếm hoạt động, thiết bị...": "Search activity, device...",
        "Nhập nội dung ghi chú / lý do...": "Enter note or reason...",
        "Nhập ghi chú xác nhận (không bắt buộc)...": "Enter confirmation note (optional)...",
        "Ghi chú xác nhận (không bắt buộc)...": "Confirmation note (optional)...",
        "Nhập nội dung bắt buộc nhân viên cần bổ sung...": "Enter required info for staff to provide...",
        "Nhập lý do từ chối bắt buộc...": "Enter mandatory rejection reason...",
        "Nhập lý do chi tiết...": "Enter detailed reason...",
        "Nhập họ và tên...": "Enter full name...",
        "Nhập email...": "Enter email...",
        "Nhập số điện thoại...": "Enter phone number...",
        "Nhập nơi làm việc...": "Enter workplace...",
        "Để trống nếu chưa cấu hình": "Leave blank if not configured",
        "VD: Chăm sóc da hoặc Combo": "e.g. Skincare or Combo",
        "VD: Hàng khuyến mãi": "e.g. Promotional goods",
        "VD: Kệ A1 / Tầng 4 hoặc Vị trí A1-031 → A1-040": "e.g. Rack A1 / Level 4 or Slots A1-031 → A1-040",
        "VD: Trần Thị Thảo": "e.g. Tran Thi Thao",
        "Yêu cầu kiểm đếm cả Box và PCS thực tế...": "Require counting both actual Boxes and PCS...",
        "Bắt buộc nếu khóa hoặc ngừng sử dụng vị trí": "Required when locking or disabling a slot",
    };

    // Quy tắc regex dịch chuỗi động có chứa số / ngày / tên / mã phiếu
    const DYNAMIC_VI_TO_EN = [
        [/^Hiển thị\s+([\d.,]+)\s*[–-]\s*([\d.,]+)\s*\/\s*([\d.,]+)\s+sản phẩm$/i, "Showing $1 – $2 of $3 products"],
        [/^Hiển thị\s+([\d.,]+)\s*\/\s*([\d.,]+)\s+sản phẩm$/i, "Showing $1 / $2 products"],
        [/^Hiển thị\s+([\d.,]+)\s+sản phẩm$/i, "Showing $1 products"],
        [/^Hiển thị\s+([\d.,]+)\s+phiếu$/i, "Showing $1 tickets"],
        [/^Hiển thị\s+([\d.,]+)\s+bản ghi lịch sử$/i, "Showing $1 history records"],
        [/^Hiển thị\s+([\d.,]+)\s+kết quả$/i, "Showing $1 results"],
        [/^Đã gộp theo tên\s*·\s*([\d.,]+)\s+sản phẩm\s*\(([\d.,]+)\s+SKU\)$/i, "Grouped by name · $1 products ($2 SKUs)"],
        [/^Tổng\s+([\d.,]+)\s+sản phẩm$/i, "Total $1 products"],
        [/^Gộp\s+([\d.,]+)\s+SKU$/i, "Merged $1 SKUs"],
        [/^Bởi\s+(.+)$/i, "By $1"],
        [/^Hạn:\s*(.+)$/i, "Due: $1"],
        [/^Quy cách:\s*(.+)$/i, "Spec: $1"],
        [/^Nghiệp vụ:\s*(.+)$/i, "Type: $1"],
        [/^Nền tảng:\s*(.+)$/i, "Platform: $1"],
        [/^Trạng thái:\s*(.+)$/i, "Status: $1"],
        [/^Tệp:\s*(.+)$/i, "File: $1"],
        [/^Vị trí:\s*(.+)$/i, "Slot: $1"],
        [/^Box tối đa:\s*(.+)$/i, "Max Boxes: $1"],
        [/^Box đang lưu:\s*(.*)$/i, "Stored Boxes: $1"],
        [/^Sức chứa còn lại:\s*(.*)$/i, "Remaining Capacity: $1"],
        [/^Tải trọng tối đa:\s*(.+)$/i, "Max Weight: $1"],
        [/^Kích thước:\s*(.+)$/i, "Dimensions: $1"],
        [/^Ngưỡng cảnh báo:\s*(.+)$/i, "Alert Threshold: $1"],
        [/^Trạng thái vận hành:\s*(.+)$/i, "Operational Status: $1"],
        [/^Lý do:\s*(.*)$/i, "Reason: $1"],
        [/^Chi tiết chốt tồn ngày\s+(.+)$/i, "Daily Closing Details · $1"],
        [/^Chi tiết phiên kiểm kê:\s*(.+)$/i, "Stocktake Session Details: $1"],
        [/^Chi tiết điều chỉnh:\s*(.+)$/i, "Adjustment Details: $1"],
        [/^Tăng:\s*([\d.,]+)\s*\|\s*Giảm:\s*([\d.,]+)$/i, "Increase: $1 | Decrease: $2"],
        [/^([\d.,]+)%\s*\((\d+)\/(\d+)\s+vị trí\)$/i, "$1% ($2/$3 slots)"],
        [/^Kệ\s+([A-Z0-9-]+)\s*·\s*(\d+)\s+vị trí$/i, "Rack $1 · $2 slots"],
        [/^Khu vực\s+([A-Z0-9-]+)\s*·\s*(\d+)\s+vị trí$/i, "Zone $1 · $2 slots"],
        [/^Kệ\s+([A-Z0-9-]+)\s*·\s*Vị trí\s+([A-Z0-9-]+)$/i, "Rack $1 · Slot $2"],
        [/^(\d+)\s+vị trí tồn bất thường$/i, "$1 abnormal stock slot(s)"],
        [/^Kho:\s*([^|]+)\|\s*Khu:\s*([^|]+)\|\s*Tầng:\s*(\d+)\s*\|\s*Vị trí:\s*(\d+)$/i, "Warehouse: $1| Zone: $2| Levels: $3 | Slots: $4"],
        [/^([\d.,]+)\s+Box\s*·\s*Đã xác nhận$/i, "$1 Boxes · Confirmed"],
        [/^([\d.,]+)\s+Box\s*·\s*Đã Picking$/i, "$1 Boxes · Picked"],
        [/^([\d.,]+)\s+SKU dưới ngưỡng$/i, "$1 SKUs below min"],
        [/^Tương đương:\s*([\d.,]+)\s+PCS$/i, "Equivalent: $1 PCS"],
        [/^([\d.,]+)\s+chưa đọc$/i, "$1 unread"],
        [/^([\d.,]+)\s+thông báo$/i, "$1 notifications"],
        [/^([\d.,]+)\s+cần xử lý$/i, "$1 pending"],
        [/^([\d.,]+)\s+thiết bị đang hoạt động\s*·\s*Xem và quản lý thiết bị$/i, "$1 active devices · View & manage devices"],
        [/^([\d.,]+)\s+phiên thiết bị đang hoạt động$/i, "$1 active device sessions"],
        [/^Phát hiện\s+([\d.,]+)\s+phiên thiết bị lạ cần kiểm tra$/i, "Detected $1 unrecognized device session(s)"],
        [/^Kho đang hoạt động ổn định\s*·\s*(.*)$/i, "Warehouse operating normally · $1"],
        [/^Hết hàng \(0 Box\), cần bổ sung$/i, "Out of stock (0 Boxes), restock needed"],
        [/^Còn\s+([\d.,]+)\s+Box\s+\(([\d.,]+)\s+PCS\)\s*·\s*Dưới ngưỡng\s+([\d.,]+)\s+PCS$/i, "$1 Boxes ($2 PCS) left · Below min $3 PCS"],
        [/^Sản phẩm\s+(.+?)\s+đã hết hàng \(0 Box\)$/i, "Product $1 is out of stock (0 Boxes)"],
        [/^Sản phẩm\s+(.+?)\s+dưới ngưỡng tồn tối thiểu$/i, "Product $1 is below minimum stock threshold"],
        [/^SKU đại diện:\s*(.+?)\s*·\s*Cần lập kế hoạch nhập bổ sung kho\.$/i, "Primary SKU: $1 · Restock plan needed."],
        [/^Còn\s+([\d.,]+)\s+Box\s+\(([\d.,]+)\s+PCS\)\s*·\s*Ngưỡng tối thiểu\s+([\d.,]+)\s+PCS$/i, "$1 Boxes ($2 PCS) left · Min threshold $3 PCS"],
        [/^Phiếu nhập kho\s+([A-Z0-9-]+)\s+chờ xác nhận$/i, "Inbound ticket $1 pending approval"],
        [/^Phiếu bàn giao\s+([A-Z0-9-]+)\s+chờ xác nhận$/i, "Handover ticket $1 pending approval"],
        [/^Phiếu bàn giao\s+([A-Z0-9-]+)\s+đã quá hạn$/i, "Handover ticket $1 is overdue"],
        [/^Phiếu nhập kho\s+([A-Z0-9-]+)\s+đã quá hạn$/i, "Inbound ticket $1 is overdue"],
        [/^Phiếu nhập kho\s+([A-Z0-9-]+)\s+đang cần bổ sung$/i, "Inbound ticket $1 needs info"],
        [/^Phiếu bàn giao\s+([A-Z0-9-]+)\s+đang cần bổ sung$/i, "Handover ticket $1 needs info"],
        [/^Chốt tồn cuối ngày\s+([\d/]+)\s+chưa hoàn tất$/i, "Daily closing for $1 is not completed"],
        [/^Kiểm tra biến động nhập\/xuất và xác nhận chốt kỳ tồn kho trước khi kết thúc ngày\.$/i, "Review inbound/outbound movements and confirm daily closing before end of day."],
        [/^Chờ xác nhận\s*\((\d+)\)$/i, "Pending ($1)"],
        [/^Đã xử lý\s*\((\d+)\)$/i, "Processed ($1)"],
        [/^Danh sách sản phẩm\s*\((\d+)\)$/i, "Product List ($1)"],
        [/^Mã Box QR\/Barcode\s*\((\d+)\)$/i, "Box QR/Barcode IDs ($1)"],
        [/^Chứng từ & Ảnh hàng hóa\s*\((\d+)\)$/i, "Documents & Photos ($1)"],
        [/^Sản phẩm bàn giao\s*\((\d+)\)$/i, "Handover Items ($1)"],
        [/^Đồng bộ dữ liệu\s*·\s*(.+)$/i, "Data synced · $1"],
        [/^Xác nhận phiếu Nhập kho\s+(.+)$/i, "Confirmed Inbound ticket $1"],
        [/^Xác nhận phiếu Bàn giao\s+(.+)$/i, "Confirmed Handover ticket $1"],
        [/^Từ chối phiếu\s+(.+)$/i, "Rejected ticket $1"],
        [/^Yêu cầu bổ sung phiếu\s+(.+)$/i, "Requested info for ticket $1"],
        [/^Gửi phiếu nhập kho chờ Manager xác nhận$/i, "Submitted inbound receipt for Manager approval"],
        [/^Gửi phiếu bàn giao chờ Manager xác nhận$/i, "Submitted handover ticket for Manager approval"],
        [/^Nhập danh mục SKU từ Excel(.*)$/i, "Imported SKU catalog from Excel$1"],
        [/^Nhập danh mục sản phẩm từ Excel(.*)$/i, "Imported product catalog from Excel$1"],
        [/^Xác nhận chốt tồn cuối ngày\s+(.+)$/i, "Confirmed daily closing $1"],
        [/^Xuất báo cáo Giám sát tồn kho\s*(.*)$/i, "Exported Inventory Monitor report $1"],
        [/^Thu hồi phiên thiết bị\s*\((.+)\)$/i, "Revoked device session ($1)"],
        [/^Đã hoàn tất đóng gói\s*\((\d+)\s*kiện\)$/i, "Packing completed ($1 packages)"],
        [/^([\d.,]+)\s+đơn\s*·\s*([\d.,]+)\s+PCS$/i, "$1 orders · $2 PCS"],
        [/^([\d.,]+)\s+Box\s*·\s*([\d.,]+)\s+PCS$/i, "$1 Boxes · $2 PCS"],
        [/^>\s*([\d.,]+)\s+ngày$/i, "> $1 days"],
        [/^([\d.,]+)\s+ngày$/i, "$1 days"],
    ];

    // Dịch cụm từ ghép dự phòng cho các câu mô tả / ghi chú động từ backend vẫn còn tiếng Việt
    const FALLBACK_PHRASES = [
        ["Ghi chú:", "Notes:"],
        ["Kiểm kê định kỳ tháng", "Periodic stocktake"],
        ["Kiểm kê định kỳ", "Periodic stocktake"],
        ["Kiểm kê đột xuất", "Ad-hoc stocktake"],
        ["Kiểm kê phạm vi nhỏ", "Small-scope stocktake"],
        ["Đã hoàn tất", "Completed"],
        ["Đang đếm", "Counting"],
        ["chờ duyệt điều chỉnh", "pending adjustment approval"],
        ["theo dõi Box & PCS thực tế", "tracking actual Boxes & PCS"],
        ["Khu vực", "Zone"],
        ["Kho chính", "Main Warehouse"],
        ["Kệ ", "Rack "],
        ["Tầng ", "Level "],
        ["Vị trí ", "Slot "],
        ["vị trí", "slots"],
        ["tầng", "levels"],
        ["kiện", "packages"],
        ["đơn hàng", "orders"],
        ["tại ", "at "],
        ["Chưa tích hợp API", "API not integrated"],
        ["Đã đồng bộ", "Synced"],
        ["Mỹ phẩm", "Cosmetics"],
        ["Chăm sóc da", "Skincare"],
        ["Tất cả", "All"],
    ];

    const origTextMap = new WeakMap();
    const origAttrMap = new WeakMap();
    let origDocTitle = document.title || "";
    let isTranslating = false;

    function getLang() {
        try {
            const saved = localStorage.getItem(LANG_KEY) || localStorage.getItem(ADMIN_LANG_KEY);
            if (saved === "en" || saved === "vi") return saved;
            const uRaw = localStorage.getItem("sanova_user");
            if (uRaw) {
                const u = JSON.parse(uRaw);
                if (u && (u.lang === "en" || u.lang === "vi")) return u.lang;
            }
        } catch (_) {}
        return "vi";
    }

    function getTheme() {
        try {
            const t = localStorage.getItem(THEME_KEY);
            if (t === "dark" || t === "light") return t;
            const uRaw = localStorage.getItem("sanova_user");
            if (uRaw) {
                const u = JSON.parse(uRaw);
                if (u && (u.theme === "dark" || u.theme === "light")) return u.theme;
            }
        } catch (_) {}
        return "light";
    }

    function injectGlobalDarkThemeCss() {
        if (document.getElementById("sanovaGlobalDarkStyle")) return;
        const st = document.createElement("style");
        st.id = "sanovaGlobalDarkStyle";
        st.textContent = `
            body.sanova-dark-theme {
                --bg-page: #0b1311 !important;
                --card-bg: #13201c !important;
                --border: #233832 !important;
                --text-main: #f1f5f9 !important;
                --text-muted: #94a3b8 !important;
                background: #0b1311 !important;
                color: #f1f5f9 !important;
            }
            body.sanova-dark-theme .card,
            body.sanova-dark-theme .kpi-card,
            body.sanova-dark-theme .ctrl-pill,
            body.sanova-dark-theme .user-pill,
            body.sanova-dark-theme .profile-pill,
            body.sanova-dark-theme .sub-tab-btn:not(.active),
            body.sanova-dark-theme .m-tab:not(.active),
            body.sanova-dark-theme .f-input,
            body.sanova-dark-theme .f-select,
            body.sanova-dark-theme .filter-input,
            body.sanova-dark-theme .filter-select,
            body.sanova-dark-theme .btn:not(.btn-primary),
            body.sanova-dark-theme .modal-card,
            body.sanova-dark-theme .sanova-mgr-bell-btn,
            body.sanova-dark-theme .sanova-mgr-noti-dd,
            body.sanova-dark-theme .sanova-lang-pill {
                background: #13201c !important;
                border-color: #233832 !important;
                color: #f1f5f9 !important;
            }
            body.sanova-dark-theme th,
            body.sanova-dark-theme .seg-group,
            body.sanova-dark-theme .sanova-mgr-noti-tabs,
            body.sanova-dark-theme .sanova-mgr-noti-foot {
                background: #0f1b17 !important;
                color: #94a3b8 !important;
                border-color: #233832 !important;
            }
            body.sanova-dark-theme td,
            body.sanova-dark-theme .act-row,
            body.sanova-dark-theme .sanova-mgr-noti-item {
                border-color: #1e312b !important;
                color: #e2e8f0 !important;
            }
            body.sanova-dark-theme .donut-hole,
            body.sanova-dark-theme .ring-inner,
            body.sanova-dark-theme .sku-detail-item,
            body.sanova-dark-theme .sanova-mgr-nfoot-link {
                background: #13201c !important;
                border-color: #233832 !important;
                color: #e2e8f0 !important;
            }
            body.sanova-dark-theme .sanova-mgr-ntitle { color: #f8fafc !important; }
            body.sanova-dark-theme .sanova-mgr-nmsg { color: #94a3b8 !important; }
            body.sanova-dark-theme .pg-btn:not(.active) {
                background: #13201c !important;
                border-color: #233832 !important;
                color: #e2e8f0 !important;
            }
            body.sanova-dark-theme input,
            body.sanova-dark-theme select,
            body.sanova-dark-theme textarea {
                color: #f1f5f9 !important;
            }
            body.sanova-dark-theme option {
                background: #13201c;
                color: #f1f5f9;
            }
        `;
        document.head.appendChild(st);
    }

    function applyTheme(theme) {
        const mode = theme === "dark" ? "dark" : "light";
        injectGlobalDarkThemeCss();
        try { localStorage.setItem(THEME_KEY, mode); } catch (_) {}
        if (document.body) {
            document.body.classList.toggle("sanova-dark-theme", mode === "dark");
        }
    }

    function _applyFallbackPhrases(text) {
        if (!VN_CHAR_RE.test(text)) return text;
        let out = text;
        for (const [viP, enP] of FALLBACK_PHRASES) {
            if (out.includes(viP)) {
                out = out.split(viP).join(enP);
            }
        }
        return out;
    }

    function _lookupCore(str) {
        if (VI_TO_EN[str]) return VI_TO_EN[str];
        if (PLACEHOLDER_VI_TO_EN[str]) return PLACEHOLDER_VI_TO_EN[str];
        for (const [rx, rep] of DYNAMIC_VI_TO_EN) {
            if (rx.test(str)) return _applyFallbackPhrases(str.replace(rx, rep));
        }
        return null;
    }

    function translateViToEn(rawStr) {
        if (!rawStr) return rawStr;
        const trimmed = rawStr.trim();
        if (!trimmed) return rawStr;

        // Không dịch số thuần hoặc mã đơn lẻ không chứa chữ tiếng Việt
        if (/^[\d.,%+\-\s:/–—]+$/.test(trimmed)) return rawStr;
        if (/^(?:NK-|BG-|PK-|KK-|DC-|PO-|SPX-|TTS-|LZD-|BOX-|QR-|LOG-|SES-|SNAP-|ADM|NV\d|KHO-)[A-Z0-9_-]*$/i.test(trimmed)) {
            return rawStr;
        }

        // 1. Khớp trực tiếp (từ điển hoặc regex động)
        const direct = _lookupCore(trimmed);
        if (direct !== null) {
            return rawStr.replace(trimmed, direct);
        }

        // 2. Khớp tiêu đề trang "<Tên trang> · SANOVA"
        if (trimmed.endsWith("· SANOVA")) {
            const left = trimmed.slice(0, -8).trim();
            const trLeft = _lookupCore(left);
            if (trLeft) return rawStr.replace(trimmed, `${trLeft} · SANOVA`);
        }

        // 3. Tách tiền tố biểu tượng/emoji (VD: "⚠ ", "✓ ", "• ", "+ ", "📊 ") và hậu tố dấu câu (" (", " ·", ":")
        const affMatch = trimmed.match(/^([^\w\u00C0-\u1EF9]*)\s*(.+?)\s*([(:·–—→]*)$/);
        if (affMatch) {
            const pfx = affMatch[1] || "";
            const body = (affMatch[2] || "").trim();
            const sfx = affMatch[3] || "";
            if (body && body !== trimmed) {
                const trBody = _lookupCore(body);
                if (trBody !== null) {
                    const leftJoin = pfx ? (/[+•●✓✕⚠ℹ←→⬇↻📋📊📈🔔⚡📄⊞📦🕒👤✎⚙☀🌙🛡🔑💻🔒⚖🖨🏭🚚⏳💬⏰]$/.test(pfx) ? `${pfx} ` : pfx) : "";
                    const rightJoin = sfx ? (sfx === "(" || sfx === "·" || sfx === "→" ? ` ${sfx}` : sfx) : "";
                    return rawStr.replace(trimmed, `${leftJoin}${trBody}${rightJoin}`);
                }
            }
        }

        // 4. Nếu vẫn còn chữ tiếng Việt (VD: ghi chú động từ backend, "Kệ A1 · 24 vị trí"), áp dụng thay thế cụm từ an toàn
        if (VN_CHAR_RE.test(trimmed)) {
            let out = trimmed;
            let changed = false;
            for (const [viP, enP] of FALLBACK_PHRASES) {
                if (out.includes(viP)) {
                    out = out.split(viP).join(enP);
                    changed = true;
                }
            }
            if (changed) {
                return rawStr.replace(trimmed, out);
            }
        }

        return rawStr;
    }

    function translateDom(lang) {
        if (!document.body || isTranslating) return;
        isTranslating = true;
        try {
            document.documentElement.lang = lang;

            if (!origDocTitle && document.title) origDocTitle = document.title;
            if (origDocTitle) {
                document.title = lang === "en" ? translateViToEn(origDocTitle) : origDocTitle;
            }

            // 1. Duyệt toàn bộ Text Nodes (bao gồm cả <option> trong <select>)
            const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, null, false);
            let node;
            while ((node = walker.nextNode())) {
                const parent = node.parentElement;
                if (!parent) continue;
                const tag = parent.tagName;
                if (tag === "SCRIPT" || tag === "STYLE" || tag === "NOSCRIPT") continue;
                if (parent.closest && parent.closest("[data-no-i18n]")) continue;

                const cur = node.nodeValue || "";
                if (!origTextMap.has(node)) {
                    origTextMap.set(node, cur);
                } else {
                    const prevOrig = origTextMap.get(node);
                    const prevEn = translateViToEn(prevOrig);
                    if (cur !== prevEn && cur !== prevOrig) {
                        origTextMap.set(node, cur);
                    }
                }

                const orig = origTextMap.get(node);
                const nextVal = lang === "en" ? translateViToEn(orig) : orig;
                if (nextVal !== node.nodeValue) {
                    node.nodeValue = nextVal;
                }
            }

            // 2. Dịch placeholder & title
            document.querySelectorAll("input, textarea, select, button, a, span, div").forEach(function (el) {
                if (el.closest && el.closest("[data-no-i18n]")) return;
                let saved = origAttrMap.get(el);
                if (!saved) {
                    saved = {};
                    origAttrMap.set(el, saved);
                }
                const ph = el.getAttribute("placeholder");
                if (ph !== null) {
                    if (saved.placeholder === undefined) saved.placeholder = ph;
                    const origPh = saved.placeholder;
                    const nextPh = lang === "en"
                        ? (PLACEHOLDER_VI_TO_EN[origPh] || translateViToEn(origPh))
                        : origPh;
                    if (nextPh !== ph) el.setAttribute("placeholder", nextPh);
                }
                const ttl = el.getAttribute("title");
                if (ttl !== null) {
                    if (saved.title === undefined) saved.title = ttl;
                    const origTtl = saved.title;
                    const nextTtl = lang === "en" ? translateViToEn(origTtl) : origTtl;
                    if (nextTtl !== ttl) el.setAttribute("title", nextTtl);
                }
            });

            // 3. Đồng bộ nút chuyển ngôn ngữ nhanh (VN | EN)
            document.querySelectorAll(".sanova-lang-btn").forEach(function (btn) {
                btn.classList.toggle("active", btn.getAttribute("data-lang") === lang);
            });
        } finally {
            isTranslating = false;
        }
    }

    function mountQuickLangSwitcher() {
        if (!global.location || !global.location.pathname.startsWith("/manager")) return;
        if (document.getElementById("sanovaQuickLangPill")) return;

        if (!document.getElementById("sanovaLangPillStyle")) {
            const st = document.createElement("style");
            st.id = "sanovaLangPillStyle";
            st.textContent = `
                .sanova-lang-pill {
                    display: inline-flex; align-items: center; gap: 2px;
                    height: 36px; padding: 3px; border-radius: 999px;
                    border: 1px solid #e2e8f0; background: #ffffff;
                }
                .sanova-lang-btn {
                    border: none; background: transparent; color: #64748b;
                    height: 28px; padding: 0 9px; border-radius: 999px;
                    font-size: 11.5px; font-weight: 800; cursor: pointer;
                    transition: all 0.14s ease;
                }
                .sanova-lang-btn.active {
                    background: #065f46; color: #ffffff;
                }
            `;
            document.head.appendChild(st);
        }

        const pill = document.createElement("div");
        pill.className = "sanova-lang-pill";
        pill.id = "sanovaQuickLangPill";
        pill.setAttribute("data-no-i18n", "1");
        pill.setAttribute("title", "Chuyển ngôn ngữ / Switch Language");
        const curLang = getLang();
        pill.innerHTML = `
            <button type="button" class="sanova-lang-btn ${curLang === "vi" ? "active" : ""}" data-lang="vi">VN</button>
            <button type="button" class="sanova-lang-btn ${curLang === "en" ? "active" : ""}" data-lang="en">EN</button>
        `;

        pill.querySelectorAll(".sanova-lang-btn").forEach(function (btn) {
            btn.addEventListener("click", function () {
                const next = btn.getAttribute("data-lang");
                if (next && next !== getLang()) {
                    global.SanovaI18n.setLanguage(next, true);
                }
            });
        });

        const bellWrap = document.getElementById("sanovaMgrBellWrap");
        if (bellWrap && bellWrap.parentNode) {
            bellWrap.parentNode.insertBefore(pill, bellWrap);
            return;
        }
        const header = document.querySelector("header.top-header") || document.querySelector(".top-header");
        if (header) {
            const userPill = header.querySelector(".user-pill, .profile-pill");
            if (userPill && userPill.parentNode) {
                userPill.parentNode.insertBefore(pill, userPill);
            }
        }
    }

    function formatDateByLang(dateStr, lang) {
        if (!dateStr) return "—";
        const curLang = lang || getLang();
        const m = String(dateStr).match(/^(\d{2})\/(\d{2})\/(\d{4})/);
        if (!m) return dateStr;
        const dd = m[1], mm = m[2], yyyy = m[3];
        const formatted = curLang === "en" ? `${mm}/${dd}/${yyyy}` : `${dd}/${mm}/${yyyy}`;
        return String(dateStr).replace(`${dd}/${mm}/${yyyy}`, formatted);
    }

    async function setLanguage(lang, persistServer = true) {
        const nextLang = lang === "en" ? "en" : "vi";
        try {
            localStorage.setItem(LANG_KEY, nextLang);
            localStorage.setItem(ADMIN_LANG_KEY, nextLang);
            const uRaw = localStorage.getItem("sanova_user");
            if (uRaw) {
                const u = JSON.parse(uRaw);
                if (u && typeof u === "object") {
                    u.lang = nextLang;
                    localStorage.setItem("sanova_user", JSON.stringify(u));
                }
            }
        } catch (_) {}

        translateDom(nextLang);
        global.dispatchEvent(new CustomEvent("sanova:lang-changed", { detail: { lang: nextLang } }));

        if (persistServer && global.location && global.location.pathname.startsWith("/manager")) {
            try {
                await global.fetch("/manager/api/profile/preferences", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ lang: nextLang, theme: getTheme() }),
                });
            } catch (_) {}
        }
    }

    async function setTheme(theme, persistServer = true) {
        const nextTheme = theme === "dark" ? "dark" : "light";
        applyTheme(nextTheme);
        try {
            const uRaw = localStorage.getItem("sanova_user");
            if (uRaw) {
                const u = JSON.parse(uRaw);
                if (u && typeof u === "object") {
                    u.theme = nextTheme;
                    localStorage.setItem("sanova_user", JSON.stringify(u));
                }
            }
        } catch (_) {}
        global.dispatchEvent(new CustomEvent("sanova:theme-changed", { detail: { theme: nextTheme } }));

        if (persistServer && global.location && global.location.pathname.startsWith("/manager")) {
            try {
                await global.fetch("/manager/api/profile/preferences", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ lang: getLang(), theme: nextTheme }),
                });
            } catch (_) {}
        }
    }

    let mutTimer = null;
    const observer = new MutationObserver(function () {
        if (isTranslating) return;
        if (getLang() === "en") {
            clearTimeout(mutTimer);
            mutTimer = setTimeout(function () {
                translateDom("en");
            }, 35);
        }
    });

    function bootI18n() {
        applyTheme(getTheme());
        mountQuickLangSwitcher();
        translateDom(getLang());
        if (document.body) {
            observer.observe(document.body, { childList: true, subtree: true, characterData: true });
        }
        setTimeout(function () {
            mountQuickLangSwitcher();
            translateDom(getLang());
        }, 120);
    }

    global.SanovaI18n = {
        getLang: getLang,
        getTheme: getTheme,
        t: function (viText) {
            return getLang() === "en" ? translateViToEn(viText) : viText;
        },
        translate: function () {
            translateDom(getLang());
        },
        formatDate: formatDateByLang,
        setLanguage: setLanguage,
        setLang: setLanguage,
        setTheme: setTheme,
    };

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", bootI18n);
    } else {
        bootI18n();
    }
})(window);
