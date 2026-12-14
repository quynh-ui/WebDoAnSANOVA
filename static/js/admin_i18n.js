(function () {
    const VI_TO_EN = {
        // --- SIDEBAR & PHÂN NHÓM ---
        "QUẢN TRỊ HỆ THỐNG": "SYSTEM ADMINISTRATION",
        "VẬN HÀNH & BẢO MẬT": "OPERATIONS & SECURITY",
        "CÁ NHÂN": "PERSONAL",
        "Tổng quan": "Dashboard",
        "Quản lý người dùng": "User Management",
        "Vai trò & phân quyền": "Roles & Permissions",
        "Vai trò & Phân quyền": "Roles & Permissions",
        "Nhật ký hệ thống": "System Logs",
        "Vận hành hệ thống": "System Operations",
        "Bảo mật & truy cập": "Security & Access",
        "Bảo mật & Truy cập": "Security & Access",
        "Quản lý sự cố": "Incident Management",
        "Cấu hình hệ thống": "System Settings",
        "Tài khoản cá nhân": "My Account",
        "Quản lý hồ sơ và bảo mật tài khoản": "Manage profile and account security",
        "Thông tin cá nhân": "Personal Information",
        "Công việc & quyền": "Work & Permissions",
        "Bảo mật": "Security",
        "Chỉnh sửa": "Edit",
        "Họ và tên (Do Admin quản lý)": "Full Name (Managed by Admin)",
        "Mã nhân viên (Không thể tự sửa)": "Staff Code (Cannot be self-edited)",
        "Số điện thoại": "Phone Number",
        "Nhập số điện thoại liên hệ...": "Enter contact phone number...",
        "Email liên hệ (Đồng bộ từ Admin)": "Contact Email (Synced from Admin)",
        "Ngôn ngữ giao diện": "Interface Language",
        "Áp dụng cho toàn bộ hệ thống SANOVA.": "Applies across the entire SANOVA system.",
        "Thông tin công việc & Phân quyền": "Work Info & Permissions",
        "Chỉ xem · Quản lý bởi Admin": "Read-only · Managed by Admin",
        "Mã nhân viên": "Staff Code",
        "Tên đăng nhập": "Username",
        "Vai trò hệ thống": "System Role",
        "Bộ phận": "Department",
        "Kho vận SANOVA": "SANOVA Warehouse Operations",
        "Kho làm việc được phân công": "Assigned Warehouse",
        "Kho làm việc": "Warehouse",
        "Ca làm": "Shift",
        "Ca làm hiện tại": "Current Shift",
        "Trạng thái tài khoản": "Account Status",
        "Ngày tạo tài khoản": "Account Created Date",
        "Quyền hạn nghiệp vụ được cấp": "Assigned Operational Permissions",
        "Được phép thực hiện": "Allowed",
        "Không có quyền": "No Permission",
        "Bảo mật tài khoản & Đổi mật khẩu": "Account Security & Change Password",
        "Đổi mật khẩu đăng nhập": "Change Login Password",
        "Mật khẩu hiện tại *": "Current Password *",
        "Mật khẩu mới *": "New Password *",
        "Xác nhận mật khẩu mới *": "Confirm New Password *",
        "Cập nhật mật khẩu": "Update Password",
        "Phiên đăng nhập & Thiết bị": "Login Sessions & Devices",
        "Đăng xuất thiết bị khác": "Sign Out Other Devices",
        "Đăng xuất phiên hiện tại": "Sign Out Current Session",
        "Thu hồi phiên": "Revoke Session",
        "(Phiên hiện tại)": "(Current Session)",
        "Hoạt động": "Active",
        "Đăng xuất": "Log out",

        // --- HEADER & CHUNG ---
        "Đang tải...": "Loading...",
        "Thông báo": "Notifications",
        "0 chưa đọc": "0 unread",
        "Đánh dấu đã đọc": "Mark all as read",
        "Đánh dấu tất cả đã đọc": "Mark all as read",
        "Tất cả": "All",
        "Chưa đọc": "Unread",
        "Xem tất cả thông báo": "View all notifications",
        "Xem chi tiết": "View details",
        "Chi tiết": "Details",
        "Làm mới": "Refresh",
        "Đặt lại": "Reset",
        "Lưu thay đổi": "Save Changes",
        "Hủy thay đổi": "Cancel Changes",
        "Hủy": "Cancel",
        "Đóng": "Close",
        "Tìm kiếm": "Search",
        "Xuất Excel": "Export Excel",
        "Xuất Excel (.csv)": "Export Excel (.csv)",
        "Khôi phục mặc định": "Restore Default",
        "Quay lại": "Back",
        "Thao tác": "Actions",
        "Trạng thái": "Status",
        "Kết quả": "Result",
        "Thành công": "Success",
        "Thất bại": "Failed",
        "Cảnh báo": "Warning",
        "Nghiêm trọng": "Critical",
        "Thông tin": "Info",

        // --- 1. TỔNG QUAN (DASHBOARD) ---
        "Tổng quan hệ thống": "System Overview",
        "Tình hình hoạt động và các chỉ số quan trọng của SANOVA": "Operational status and key metrics of SANOVA",
        "Giám sát vận hành và bảo mật SANOVA": "SANOVA Operations & Security Monitoring",
        "Tổng tài khoản": "Total Accounts",
        "Tài khoản được kích hoạt": "Activated Accounts",
        "Được kích hoạt": "Activated",
        "Tài khoản bị khóa": "Locked Accounts",
        "Có quyền đăng nhập": "Login permitted",
        "Không thể đăng nhập": "Login disabled",
        "Lượt truy cập hôm nay": "Logins Today",
        "Truy cập hôm nay": "Logins Today",
        "Lượt đăng nhập thành công": "Successful logins",
        "Đăng nhập thành công": "Successful logins",
        "Lỗi API hôm nay": "API Errors Today",
        "Cần kiểm tra": "Needs attention",
        "Không phát sinh lỗi": "No errors detected",
        "Sự cố chưa xử lý": "Unresolved Incidents",
        "Đang hoạt động": "Active",
        "Hoạt động": "Active",
        "Tạm khóa": "Locked",
        "Bị khóa": "Locked",
        "Hoạt động hệ thống": "System Activity",
        "24 giờ gần nhất": "Last 24 hours",
        "7 ngày gần nhất": "Last 7 days",
        "30 ngày gần nhất": "Last 30 days",
        "24 giờ": "24h",
        "7 ngày": "7 days",
        "30 ngày": "30 days",
        "Xem nhật ký chi tiết →": "View detailed logs →",
        "Tất cả hoạt động": "All activities",
        "Tất cả trạng thái": "All statuses",
        "Chỉ Thành công": "Success only",
        "Chỉ Thất bại": "Failed only",
        "Trạng thái hệ thống": "System Status",
        "Hoạt động bình thường": "Operating Normally",
        "Chưa xác định": "Unknown",
        "Lỗi kết nối": "Connection Error",
        "Cơ sở dữ liệu D1": "D1 Database",
        "Bình thường": "Healthy",
        "Lưu trữ R2": "R2 Storage",
        "Đã kết nối": "Connected",
        "Khả dụng": "Available",
        "Đang tắt": "Disabled",
        "Đang bật": "Enabled",
        "Thời gian phản hồi API": "API Response Time",
        "Lần kiểm tra gần nhất": "Latest check",
        "Lỗi phía máy chủ": "Server-side errors",
        "Lỗi hệ thống hôm nay": "System Errors Today",
        "Sao lưu & phục hồi": "Backup & Restore",
        "Tự động: Đã bật": "Auto: Enabled",
        "Tự động: Đang tắt": "Auto: Disabled",
        "Tổng bản sao lưu": "Total Backups",
        "Sao lưu gần nhất": "Last backup",
        "Sao lưu tiếp theo": "Next backup",
        "Lịch sao lưu": "Backup schedule",
        "Kiểm tra bản sao lưu": "Backup integrity",
        "Hợp lệ": "Valid",
        "Chưa có": "None",
        "Chưa thiết lập": "Not scheduled",
        "00:00 hằng ngày": "Daily at 00:00",
        "Xem lịch sử sao lưu & phục hồi →": "View backup & restore history →",
        "Sự cố hệ thống": "System Incidents",
        "Chờ xử lý": "Pending",
        "Đang xử lý": "In Progress",
        "Đã xử lý": "Resolved",
        "Xem tất cả sự cố →": "View all incidents →",
        "Cảnh báo & thông báo": "Alerts & Notifications",
        "Xem tất cả →": "View all →",

        // --- 2. VAI TRÒ & PHÂN QUYỀN ---
        "Quản lý vai trò, thiết lập quyền nghiệp vụ kho và phạm vi thao tác trong hệ thống": "Manage roles, warehouse permissions, and operational scopes",
        "Tổng vai trò": "Total Roles",
        "Đang sử dụng": "Active",
        "Ngừng sử dụng": "Disabled",
        "Tài khoản được gán": "Assigned Accounts",
        "Danh sách vai trò": "Roles List",
        "Tất cả trạng thái": "All Statuses",
        "Thêm vai trò": "Add Role",
        "Sao chép": "Duplicate",
        "Chỉnh sửa": "Edit",
        "Phân quyền chức năng": "Function Permissions",
        "Thông tin vai trò": "Role Information",
        "Người dùng": "Users",
        "Mở rộng tất cả": "Expand All",
        "Thu gọn tất cả": "Collapse All",
        "Nhóm chức năng / Quyền chi tiết": "Module / Detailed Permissions",
        "Xem": "View",
        "Thêm": "Create",
        "Sửa": "Edit",
        "Xóa": "Delete",
        "Phê duyệt": "Approve",
        "Hệ thống": "System",
        "Tùy chỉnh": "Custom",

        // --- 3. NHẬT KÝ HỆ THỐNG ---
        "Ghi nhận và tra cứu toàn bộ hoạt động, thao tác của người dùng trên hệ thống": "Record and audit all user activities across the system",
        "Tự động đồng bộ D1": "D1 Live Sync",
        "Tổng số nhật ký": "Total Logs",
        "Đăng nhập / Đăng xuất": "Login / Logout",
        "Thao tác nghiệp vụ": "Warehouse Operations",
        "Cảnh báo bảo mật": "Security Alerts",
        "Loại hoạt động: Tất cả": "Category: All",
        "Người thực hiện: Tất cả": "Actor: All",
        "Kết quả: Tất cả": "Result: All",
        "Thời gian": "Timestamp",
        "Người thực hiện": "Performed By",
        "Loại hoạt động": "Category",
        "Nội dung chi tiết": "Details",
        "Đối tượng": "Target",
        "IP / Thiết bị": "IP / Device",
        "Hiển thị": "Show",
        "Tài khoản": "Account",
        "Nghiệp vụ kho": "Warehouse Operations",

        // --- 4. VẬN HÀNH HỆ THỐNG ---
        "Theo dõi và đảm bảo hệ thống SANOVA hoạt động ổn định trên Cloudflare Workers, D1 & R2": "Monitor and ensure SANOVA stability on Cloudflare Workers, D1 & R2",
        "Giám sát hệ thống": "System Monitoring",
        "Hiệu suất và tình trạng hoạt động": "Performance and health status",
        "Bảo vệ và khôi phục dữ liệu": "Data protection and recovery",
        "Tích hợp hệ thống": "System Integrations",
        "Quản lý các dịch vụ kết nối": "Manage connected services",
        "Các dịch vụ hoạt động ổn định": "All services running smoothly",
        "Trung bình trong 24 giờ": "24-hour average",
        "Yêu cầu trong ngày": "Daily Requests",
        "Tổng số request ghi nhận": "Total recorded requests",
        "Lỗi hệ thống": "System Errors",
        "Phát sinh trong ngày": "Occurred today",
        "Lưu lượng truy cập hệ thống": "System Traffic",
        "Tỷ lệ xử lý yêu cầu": "Request Success Rate",
        "Tình trạng kết nối hệ thống": "Service Connectivity Status",
        "Tài nguyên hệ thống (Gói Cloudflare Free)": "System Resources (Cloudflare Free Plan)",
        "Sao lưu ngay": "Backup Now",
        "Phục hồi": "Restore",
        "Kiểm tra": "Verify",
        "Tải về": "Download",
        "Kiểm tra kết nối": "Test Connection",

        // --- 5. BẢO MẬT & TRUY CẬP ---
        "Giám sát truy cập, quản lý phiên đăng nhập, phát hiện bất thường và thiết lập chính sách bảo mật": "Monitor access, manage sessions, detect anomalies, and enforce security policies",
        "Phiên đang hoạt động": "Active Sessions",
        "Tài khoản đang truy cập": "Active Accounts",
        "Cảnh báo bảo mật (24h)": "Security Alerts (24h)",
        "Lần đăng nhập thất bại (24h)": "Failed Logins (24h)",
        "Phiên đăng nhập": "Active Sessions",
        "Chính sách bảo mật": "Security Policies",
        "Quản lý các phiên truy cập còn hiệu lực và thu hồi phiên khi cần thiết": "Manage valid access sessions and revoke sessions when needed",
        "Tự động cập nhật: 30 giây": "Auto-refresh: 30s",
        "Tất cả vai trò": "All Roles",
        "Còn hiệu lực": "Valid",
        "Sắp hết hạn": "Expiring Soon",
        "Họ tên / Mã NV": "Full Name / Staff ID",
        "Thiết bị": "Device",
        "Địa chỉ IP": "IP Address",
        "Bắt đầu": "Started At",
        "Hoạt động cuối": "Last Active",
        "Phiên của bạn": "Current Session",
        "Thu hồi": "Revoke",
        "Một số lưu ý": "Important Notes",

        // --- 6. QUẢN LÝ SỰ CỐ ---
        "Tiếp nhận, phân loại mức độ ưu tiên và xử lý các sự cố do người dùng hoặc hệ thống gửi về": "Intake, prioritize, and resolve incidents reported by users or system monitors",
        "Tổng sự cố": "Total Incidents",
        "Chờ tiếp nhận": "Pending Intake",
        "Tỷ lệ đúng hạn": "SLA On-Time Rate",
        "Danh sách sự cố": "Incident List",
        "Thống kê & báo cáo": "Statistics & Reports",
        "Tất cả mức độ": "All Priorities",
        "Tất cả lĩnh vực": "All Categories",
        "Mã sự cố": "Incident ID",
        "Tiêu đề": "Title",
        "Nhóm sự cố": "Category",
        "Mức độ": "Priority",
        "Người gửi": "Reporter",
        "Thời gian gửi": "Reported At",
        "Khẩn cấp": "Critical",
        "Cao": "High",
        "Trung bình": "Medium",
        "Thấp": "Low",
        "Chờ xác nhận": "Awaiting Confirmation",
        "Đã đóng": "Closed",

        // --- 7. CẤU HÌNH HỆ THỐNG ---
        "Thiết lập chính sách, thông số và quy tắc vận hành dùng chung của SANOVA": "Configure shared policies, parameters, and operational rules for SANOVA",
        "Phiên bản hệ thống": "System Version",
        "Môi trường": "Environment",
        "Cập nhật gần nhất": "Last Updated",
        "Trạng thái cấu hình": "Configuration Status",
        "Đang áp dụng": "Active",
        "Cấu hình chung": "General Settings",
        "Thông tin hệ thống, thời gian và định dạng": "System info, time, and format",
        "Đăng nhập, phiên và mật khẩu": "Login, session, and password",
        "Chính sách sao lưu": "Backup Policy",
        "Lịch sao lưu và thời hạn lưu trữ": "Backup schedule and retention",
        "Thông báo & cảnh báo": "Notifications & Alerts",
        "Quy tắc gửi thông báo cho ADMIN": "Alert rules for ADMIN",
        "Chính sách nhật ký": "Audit Log Policy",
        "Lưu trữ và quản lý nhật ký hệ thống": "Log retention and management",
        "Ngưỡng giám sát": "Monitoring Thresholds",
        "Điều kiện cảnh báo hiệu năng và lỗi": "Performance and error alert thresholds",
        "Thông tin hệ thống": "System Information",
        "Tên hệ thống": "System Name",
        "Tên doanh nghiệp": "Company Name",
        "Email hỗ trợ kỹ thuật": "Technical Support Email",
        "Số điện thoại hỗ trợ": "Support Phone",
        "Thời gian & định dạng": "Time & Format",
        "Múi giờ hệ thống": "System Timezone",
        "Chế độ bảo trì": "Maintenance Mode",

        // --- 8. TÀI KHOẢN CÁ NHÂN ---
        "Quản lý thông tin, bảo mật và tùy chọn hiển thị của bạn": "Manage your profile information, security, and display preferences",
        "Thông tin cá nhân": "Personal Information",
        "Bảo mật tài khoản": "Account Security",
        "Ngôn ngữ & hiển thị": "Language & Display",
        "Cập nhật thông tin cơ bản của tài khoản.": "Update your basic account details.",
        "Họ và tên": "Full Name",
        "Tên đăng nhập": "Username",
        "Mã nhân viên": "Staff Code",
        "Vai trò": "Role",
        "Ngày tạo tài khoản": "Account Created Date",
        "Cập nhật thông tin": "Update Information",
        "Đổi mật khẩu để bảo vệ tài khoản.": "Change your password to protect your account.",
        "Mật khẩu hiện tại": "Current Password",
        "Mật khẩu mới": "New Password",
        "Xác nhận mật khẩu mới": "Confirm New Password",
        "Yêu cầu mật khẩu": "Password Requirements",
        "Ít nhất 8 ký tự": "At least 8 characters",
        "Có chữ hoa (A–Z)": "At least 1 uppercase letter (A–Z)",
        "Có chữ thường (a–z)": "At least 1 lowercase letter (a–z)",
        "Có số (0–9)": "At least 1 number (0–9)",
        "Đăng xuất khỏi tất cả thiết bị khác sau khi đổi mật khẩu": "Log out from all other devices after changing password",
        "Đổi mật khẩu": "Change Password",
        "Tùy chỉnh ngôn ngữ và định dạng hiển thị cho giao diện.": "Customize interface language and display format.",
        "Ngôn ngữ giao diện": "Interface Language",
        "Chưa chọn": "Not selected",
        "Định dạng ngày": "Date Format",
        "Định dạng giờ": "Time Format",
        "Múi giờ": "Timezone",
        "Lưu tùy chọn": "Save Preferences",
        "Quản trị viên (ADMIN)": "Administrator (ADMIN)",
        "Quản trị viên": "Administrator",
        "Quản lý kho": "Warehouse Manager",
        "Nhân viên kho": "Warehouse Staff",
        "Điều phối": "Coordinator",
        "Trung tâm thông báo quản trị": "Admin Notification Center",
        "Cảnh báo tài khoản, bảo mật, phân quyền, cấu hình và hệ thống SANOVA": "Account, security, permissions, settings, and SANOVA system alerts"
    };

    const PLACEHOLDER_VI_TO_EN = {
        "ADMIN có thể để trống": "Optional for ADMIN",
        "Tìm vai trò...": "Search roles...",
        "Tìm nhóm chức năng nghiệp vụ kho hoặc quyền chi tiết...": "Search warehouse modules or permissions...",
        "Tìm nội dung, mã NV, tài khoản, đối tượng...": "Search content, staff ID, account, target...",
        "Tìm tài khoản, họ tên, mã NV...": "Search account, full name, staff ID...",
        "Tìm theo mã sự cố, tiêu đề, người gửi...": "Search incident ID, title, reporter...",
        "Nhập nội dung phản hồi hoặc kết quả khắc phục kỹ thuật...": "Enter response note or technical resolution details...",
        "Nhập ghi chú kiểm tra...": "Enter inspection note...",
        "Nhập mật khẩu tài khoản Admin đang đăng nhập": "Enter current Admin password"
    };

    const EN_TO_VI = {};
    Object.entries(VI_TO_EN).forEach(([vi, en]) => {
        if (!EN_TO_VI[en]) EN_TO_VI[en] = vi;
    });
    const PLACEHOLDER_EN_TO_VI = {};
    Object.entries(PLACEHOLDER_VI_TO_EN).forEach(([vi, en]) => {
        PLACEHOLDER_EN_TO_VI[en] = vi;
    });

    let currentLang = localStorage.getItem("sanova_lang") || localStorage.getItem("sanova_admin_lang") || "vi";

    // Tách tiền tố ký tự/icon (VD: "↻ Đặt lại", "💾 Lưu thay đổi", "✓ Đang áp dụng") để dịch chuẩn
    function translateString(rawStr, lang) {
        if (!rawStr) return rawStr;
        const map = lang === "en" ? VI_TO_EN : EN_TO_VI;
        const trimmed = rawStr.trim();
        if (!trimmed) return rawStr;

        // Không dịch mã nghiệp vụ
        if (/^(NV|SC-|BOX-|LOG-|SES-|SNAP-|ADM|KHO-)\w+/i.test(trimmed)) return rawStr;

        if (map[trimmed]) {
            return rawStr.replace(trimmed, map[trimmed]);
        }

        // Kiểm tra nếu có icon/ký hiệu đứng trước khoảng trắng (VD: "💾 Cập nhật thông tin")
        const m = trimmed.match(/^([^\w\u00C0-\u1EF9]+)\s+(.+)$/);
        if (m) {
            const prefix = m[1];
            const body = m[2].trim();
            if (map[body]) {
                return rawStr.replace(trimmed, `${prefix} ${map[body]}`);
            }
        }
        return rawStr;
    }

    function applyAdminLanguage(lang) {
        currentLang = lang === "en" ? "en" : "vi";
        localStorage.setItem("sanova_admin_lang", currentLang);
        localStorage.setItem("sanova_lang", currentLang);
        document.documentElement.lang = currentLang;

        // 1. Dịch toàn bộ Text Nodes
        const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, null, false);
        let node;
        while ((node = walker.nextNode())) {
            if (node.parentElement && ["SCRIPT", "STYLE"].includes(node.parentElement.tagName)) continue;
            const nextVal = translateString(node.nodeValue, currentLang);
            if (nextVal !== node.nodeValue) {
                node.nodeValue = nextVal;
            }
        }

        // 2. Dịch thuộc tính placeholder & title
        const phMap = currentLang === "en" ? PLACEHOLDER_VI_TO_EN : PLACEHOLDER_EN_TO_VI;
        document.querySelectorAll("input, textarea, select, button, a").forEach(el => {
            const ph = el.getAttribute("placeholder");
            if (ph && phMap[ph]) el.setAttribute("placeholder", phMap[ph]);

            const ttl = el.getAttribute("title");
            if (ttl) {
                const nextTtl = translateString(ttl, currentLang);
                if (nextTtl !== ttl) el.setAttribute("title", nextTtl);
            }

            // Dịch giá trị của các ô input chỉ đọc (VD: "Quản trị viên (ADMIN)")
            if (el.tagName === "INPUT" && el.disabled && el.value) {
                const nextInputVal = translateString(el.value, currentLang);
                if (nextInputVal !== el.value) el.value = nextInputVal;
            }
        });
    }

    async function syncLanguageFromAccount() {
        try {
            const res = await fetch("/admin/api/profile", { credentials: "include" });
            if (!res.ok) return;
            const data = await res.json();
            const dbLang = data?.user?.preferences?.lang;
            if (dbLang === "vi" || dbLang === "en") {
                applyAdminLanguage(dbLang);
            }
        } catch (_) {}
    }

    let debounceTimer = null;
    const observer = new MutationObserver(() => {
        if (currentLang === "en") {
            clearTimeout(debounceTimer);
            debounceTimer = setTimeout(() => applyAdminLanguage("en"), 50);
        }
    });

    // =========================================================================
    // ĐỒNG BỘ CHUÔNG & SỐ THÔNG BÁO CHƯA ĐỌC REAL-TIME CHO TOÀN BỘ TRANG ADMIN
    // =========================================================================
    function initSharedAdminNotificationBell() {
        // Trang Tổng quan đã có sẵn #adminNotiBellWrap -> không ghi đè, chỉ giữ đồng bộ
        if (document.getElementById("adminNotiBellWrap")) {
            window.SanovaAdminBell = {
                refresh: () => {
                    if (typeof window.syncRealtimeNotifications === "function") {
                        window.syncRealtimeNotifications();
                    }
                }
            };
            return;
        }

        const anchorBell = document.querySelector('a.icon-btn[href="/admin/notifications"], a[href="/admin/notifications"].sanova-bell-slot');
        if (!anchorBell) return;

        if (!document.getElementById("sanovaSharedBellStyle")) {
            const st = document.createElement("style");
            st.id = "sanovaSharedBellStyle";
            st.textContent = `
                .sanova-noti-wrap { position: relative; display: inline-flex; align-items: center; }
                .sanova-bell-btn {
                    width: 40px; height: 40px; border-radius: 50%; background: #ffffff;
                    border: 1px solid #e2e8f0; display: inline-flex; align-items: center; justify-content: center;
                    color: #1e293b; cursor: pointer; position: relative; transition: 0.2s; padding: 0;
                }
                .sanova-bell-btn:hover { background: #f8fafc; border-color: #cbd5e1; }
                .sanova-bell-dot {
                    width: 9px; height: 9px; background: #ef4444; border-radius: 50%;
                    position: absolute; top: 8px; right: 9px; border: 2px solid #ffffff; display: none;
                }
                .sanova-bell-badge {
                    position: absolute; top: -4px; right: -4px; min-width: 18px; height: 18px;
                    padding: 0 4px; border-radius: 999px; background: #ef4444; color: #ffffff;
                    font-size: 10.5px; font-weight: 800; line-height: 1; display: none; align-items: center;
                    justify-content: center; border: 2px solid #ffffff; box-sizing: border-box;
                }
                .sanova-noti-dd {
                    position: absolute; top: 48px; right: 0; width: 390px; max-width: calc(100vw - 28px);
                    background: #ffffff; border: 1px solid #e2e8f0; border-radius: 16px;
                    box-shadow: 0 18px 38px rgba(15, 23, 42, 0.14); z-index: 9999;
                    display: none; flex-direction: column; overflow: hidden; text-align: left;
                }
                .sanova-noti-dd.show { display: flex; }
                .sanova-noti-head { display: flex; justify-content: space-between; align-items: center; padding: 15px 18px 11px; gap: 8px; }
                .sanova-noti-head-left { display: flex; align-items: center; gap: 9px; }
                .sanova-noti-head-title { font-size: 15.5px; font-weight: 800; color: #0f172a; }
                .sanova-noti-unread-pill { background: #fee2e2; color: #dc2626; font-size: 11.5px; font-weight: 700; padding: 3px 10px; border-radius: 999px; }
                .sanova-noti-mark-all { background: none; border: none; font-size: 12.5px; font-weight: 600; color: #475569; cursor: pointer; }
                .sanova-noti-mark-all:hover { color: #057a55; text-decoration: underline; }
                .sanova-noti-tabs { display: grid; grid-template-columns: 1fr 1fr; background: #f8fafc; margin: 0 16px 10px; padding: 4px; border-radius: 999px; border: 1px solid #f1f5f9; }
                .sanova-noti-tab { border: none; background: transparent; padding: 6px 12px; border-radius: 999px; font-size: 12.5px; font-weight: 700; color: #64748b; cursor: pointer; }
                .sanova-noti-tab.active { background: #ffffff; color: #0f172a; box-shadow: 0 1px 3px rgba(0,0,0,0.08); }
                .sanova-noti-list { max-height: 340px; overflow-y: auto; padding: 4px 8px; }
                .sanova-noti-item { display: flex; align-items: flex-start; gap: 11px; padding: 10px 10px; border-radius: 10px; cursor: pointer; transition: 0.15s; }
                .sanova-noti-item:hover { background: #f8fafc; }
                .sanova-noti-item.unread { background: #f0f9ff; }
                .sanova-noti-foot { padding: 12px 16px; border-top: 1px solid #f1f5f9; }
                .sanova-noti-view-all {
                    display: block; width: 100%; text-align: center; padding: 8px 14px;
                    border: 1px solid #e2e8f0; border-radius: 999px; font-size: 13px; font-weight: 700;
                    color: #1e293b; text-decoration: none;
                }
                .sanova-noti-view-all:hover { background: #f8fafc; }
            `;
            document.head.appendChild(st);
        }

        const wrap = document.createElement("div");
        wrap.className = "sanova-noti-wrap";
        wrap.id = "sanovaSharedBellWrap";
        wrap.innerHTML = `
            <button type="button" class="sanova-bell-btn" id="sanovaSharedBellBtn" title="Thông báo hệ thống" aria-label="Thông báo hệ thống">
                <svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"></path>
                    <path d="M13.73 21a2 2 0 0 1-3.46 0"></path>
                </svg>
                <span class="sanova-bell-dot" id="sanovaSharedBellDot"></span>
                <span class="sanova-bell-badge" id="sanovaSharedBellBadge">0</span>
            </button>
            <div class="sanova-noti-dd" id="sanovaSharedNotiDd">
                <div class="sanova-noti-head">
                    <div class="sanova-noti-head-left">
                        <span class="sanova-noti-head-title">Thông báo</span>
                        <span class="sanova-noti-unread-pill" id="sanovaSharedUnreadPill">0 chưa đọc</span>
                    </div>
                    <button type="button" class="sanova-noti-mark-all" id="sanovaSharedMarkAllBtn">Đánh dấu đã đọc</button>
                </div>
                <div class="sanova-noti-tabs">
                    <button type="button" class="sanova-noti-tab active" id="sanovaSharedTabAll">Tất cả</button>
                    <button type="button" class="sanova-noti-tab" id="sanovaSharedTabUnread">Chưa đọc</button>
                </div>
                <div class="sanova-noti-list" id="sanovaSharedNotiList">
                    <div style="text-align:center; padding:24px; font-size:13px; color:#64748b;">Đang tải thông báo...</div>
                </div>
                <div class="sanova-noti-foot">
                    <a href="/admin/notifications" class="sanova-noti-view-all">Xem tất cả thông báo</a>
                </div>
            </div>
        `;
        anchorBell.replaceWith(wrap);

        const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
        let cachedItems = [];
        let activeTab = "all";

        const ddEl = document.getElementById("sanovaSharedNotiDd");
        const btnEl = document.getElementById("sanovaSharedBellBtn");
        const dotEl = document.getElementById("sanovaSharedBellDot");
        const badgeEl = document.getElementById("sanovaSharedBellBadge");
        const pillEl = document.getElementById("sanovaSharedUnreadPill");
        const listEl = document.getElementById("sanovaSharedNotiList");
        const tabAllEl = document.getElementById("sanovaSharedTabAll");
        const tabUnreadEl = document.getElementById("sanovaSharedTabUnread");
        const markAllEl = document.getElementById("sanovaSharedMarkAllBtn");

        function renderList() {
            const items = activeTab === "unread" ? cachedItems.filter((n) => !n.is_read) : cachedItems;
            if (!items.length) {
                listEl.innerHTML = '<div style="text-align:center; padding:24px; font-size:13px; color:#64748b;">Không có thông báo nào.</div>';
                return;
            }
            listEl.innerHTML = items.slice(0, 8).map((n) => `
                <div class="sanova-noti-item ${n.is_read ? "" : "unread"}" data-nid="${esc(n.id)}" data-url="${esc(n.target_url || "/admin/notifications")}">
                    <div style="width:8px; height:8px; border-radius:50%; background:${n.is_read ? "#cbd5e1" : "#ef4444"}; margin-top:6px; flex-shrink:0;"></div>
                    <div style="flex:1; min-width:0;">
                        <div style="font-size:13px; font-weight:700; color:#0f172a;">${esc(n.title)}</div>
                        <div style="font-size:12px; color:#475569; margin-top:2px; line-height:1.4;">${esc(n.message)}</div>
                        <div style="font-size:11px; color:#94a3b8; margin-top:4px;">${esc(n.time_ago || "")}</div>
                    </div>
                </div>
            `).join("");
            listEl.querySelectorAll(".sanova-noti-item").forEach((row) => {
                row.addEventListener("click", async () => {
                    const nid = row.getAttribute("data-nid");
                    const targetUrl = row.getAttribute("data-url") || "/admin/notifications";
                    try {
                        await fetch(`/admin/api/notifications/read/${encodeURIComponent(nid)}`, { method: "POST", credentials: "include" });
                    } catch (_) {}
                    window.location.href = targetUrl;
                });
            });
        }

        async function refreshBell() {
            try {
                const res = await fetch("/admin/api/notifications", { credentials: "include" });
                if (!res.ok) return;
                const d = await res.json();
                if (!d.success) return;
                cachedItems = d.notifications || [];
                const unread = Number(d.unread_count || 0);
                if (unread > 0) {
                    badgeEl.style.display = "flex";
                    badgeEl.textContent = unread > 99 ? "99+" : String(unread);
                    dotEl.style.display = "block";
                } else {
                    badgeEl.style.display = "none";
                    dotEl.style.display = "none";
                }
                if (pillEl) pillEl.textContent = `${unread} chưa đọc`;
                renderList();
            } catch (_) {}
        }

        btnEl.addEventListener("click", (e) => {
            e.stopPropagation();
            ddEl.classList.toggle("show");
            if (ddEl.classList.contains("show")) refreshBell();
        });
        document.addEventListener("click", (e) => {
            if (!wrap.contains(e.target)) ddEl.classList.remove("show");
        });
        tabAllEl.addEventListener("click", () => {
            activeTab = "all";
            tabAllEl.classList.add("active");
            tabUnreadEl.classList.remove("active");
            renderList();
        });
        tabUnreadEl.addEventListener("click", () => {
            activeTab = "unread";
            tabUnreadEl.classList.add("active");
            tabAllEl.classList.remove("active");
            renderList();
        });
        markAllEl.addEventListener("click", async () => {
            try {
                await fetch("/admin/api/notifications/read-all", { method: "POST", credentials: "include" });
                await refreshBell();
                if (typeof window.loadPageNotifications === "function") {
                    window.loadPageNotifications();
                }
            } catch (_) {}
        });

        window.SanovaAdminBell = { refresh: refreshBell };
        refreshBell();
        setInterval(() => {
            if (!document.hidden) refreshBell();
        }, 30000);
        document.addEventListener("visibilitychange", () => {
            if (!document.hidden) refreshBell();
        });
    }

    // =========================================================================
    // HỆ THỐNG THÔNG BÁO TOAST NỘI BỘ SANOVA (THAY THẾ HOÀN TOÀN ALERT TRÌNH DUYỆT)
    // =========================================================================
    function initSanovaToastSystem() {
        if (window.showSanovaToast) return;

        if (!document.getElementById("sanovaToastStyle")) {
            const st = document.createElement("style");
            st.id = "sanovaToastStyle";
            st.textContent = `
                .sanova-toast-stack {
                    position: fixed; top: 18vh; left: 50%; transform: translateX(-50%); z-index: 99999;
                    display: flex; flex-direction: column; align-items: center; gap: 12px;
                    max-width: 560px; width: calc(100vw - 32px);
                    pointer-events: none;
                }
                .sanova-toast {
                    pointer-events: auto; width: 100%; background: #ffffff; border: 1px solid #cbd5e1; border-radius: 16px;
                    box-shadow: 0 22px 50px rgba(15, 23, 42, 0.22); padding: 18px 22px;
                    display: flex; align-items: flex-start; gap: 14px; position: relative; overflow: hidden;
                    animation: sanovaToastIn 0.24s cubic-bezier(0.16, 1, 0.3, 1);
                    font-family: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, sans-serif;
                }
                .sanova-toast.closing {
                    animation: sanovaToastOut 0.2s ease forwards;
                }
                .sanova-toast::before {
                    content: ''; position: absolute; left: 0; top: 0; bottom: 0; width: 5px;
                }
                .sanova-toast.t-success::before { background: #059669; }
                .sanova-toast.t-error::before { background: #dc2626; }
                .sanova-toast.t-warning::before { background: #d97706; }
                .sanova-toast.t-info::before { background: #2563eb; }
                .sanova-toast-ico {
                    width: 40px; height: 40px; border-radius: 12px; display: flex; align-items: center;
                    justify-content: center; flex-shrink: 0; margin-top: 1px;
                }
                .t-success .sanova-toast-ico { background: #ecfdf5; color: #059669; }
                .t-error .sanova-toast-ico { background: #fef2f2; color: #dc2626; }
                .t-warning .sanova-toast-ico { background: #fffbeb; color: #d97706; }
                .t-info .sanova-toast-ico { background: #eff6ff; color: #2563eb; }
                .sanova-toast-body { flex: 1; min-width: 0; }
                .sanova-toast-title { font-size: 15.5px; font-weight: 800; color: #0f172a; line-height: 1.3; }
                .sanova-toast-msg {
                    font-size: 14px; color: #475569; margin-top: 5px; line-height: 1.5;
                    white-space: pre-line; word-break: break-word;
                }
                .sanova-toast-close {
                    border: none; background: transparent; color: #94a3b8; cursor: pointer;
                    font-size: 17px; line-height: 1; padding: 4px 6px; border-radius: 8px; flex-shrink: 0;
                }
                .sanova-toast-close:hover { background: #f1f5f9; color: #334155; }
                @keyframes sanovaToastIn {
                    from { opacity: 0; transform: translateY(-16px) scale(0.96); }
                    to { opacity: 1; transform: translateY(0) scale(1); }
                }
                @keyframes sanovaToastOut {
                    from { opacity: 1; transform: translateY(0) scale(1); }
                    to { opacity: 0; transform: translateY(-12px) scale(0.97); }
                }
            `;
            document.head.appendChild(st);
        }

        function getStack() {
            let stack = document.getElementById("sanovaToastStack");
            if (!stack) {
                stack = document.createElement("div");
                stack.id = "sanovaToastStack";
                stack.className = "sanova-toast-stack";
                document.body.appendChild(stack);
            }
            return stack;
        }

        function inferType(msg) {
            const s = String(msg || "").toLowerCase();
            if (/(lỗi|không thể|thất bại|không hợp lệ|không chính xác|từ chối|sai mật khẩu|không khớp|không tìm thấy)/.test(s)) return "error";
            if (/(cảnh báo|xung đột|lưu ý|chưa chọn|vui lòng)/.test(s)) return "warning";
            if (/(thành công|đã cập nhật|đã lưu|đã xử lý|đã tạo|đã phục hồi|đã thu hồi|đã khóa|đã mở|hoàn tất|toàn vẹn)/.test(s)) return "success";
            return "info";
        }

        function iconForType(t) {
            if (t === "success") return '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"></polyline></svg>';
            if (t === "error") return '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><circle cx="12" cy="12" r="10"></circle><line x1="15" y1="9" x2="9" y2="15"></line><line x1="9" y1="9" x2="15" y2="15"></line></svg>';
            if (t === "warning") return '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"></path><line x1="12" y1="9" x2="12" y2="13"></line><line x1="12" y1="17" x2="12.01" y2="17"></line></svg>';
            return '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="16" x2="12" y2="12"></line><line x1="12" y1="8" x2="12.01" y2="8"></line></svg>';
        }

        function defaultTitleForType(t) {
            if (t === "success") return "Thông báo hệ thống";
            if (t === "error") return "Thao tác không thành công";
            if (t === "warning") return "Cảnh báo hệ thống";
            return "Thông báo SANOVA";
        }

        window.showSanovaToast = function (message, type, title, durationMs) {
            const msgStr = String(message ?? "").trim();
            if (!msgStr) return;
            const resolvedType = ["success", "error", "warning", "info"].includes(type) ? type : inferType(msgStr);
            const resolvedTitle = title || defaultTitleForType(resolvedType);
            const ms = Number(durationMs) > 0 ? Number(durationMs) : (msgStr.length > 140 ? 6500 : 4200);

            const stack = getStack();
            const card = document.createElement("div");
            card.className = `sanova-toast t-${resolvedType}`;
            const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
            card.innerHTML = `
                <div class="sanova-toast-ico">${iconForType(resolvedType)}</div>
                <div class="sanova-toast-body">
                    <div class="sanova-toast-title">${esc(resolvedTitle)}</div>
                    <div class="sanova-toast-msg">${esc(msgStr)}</div>
                </div>
                <button type="button" class="sanova-toast-close" aria-label="Đóng">✕</button>
            `;

            let closed = false;
            const dismiss = () => {
                if (closed) return;
                closed = true;
                card.classList.add("closing");
                setTimeout(() => card.remove(), 200);
            };
            card.querySelector(".sanova-toast-close").addEventListener("click", dismiss);
            stack.appendChild(card);

            // Giữ tối đa 4 toast cùng lúc cho gọn giao diện
            while (stack.children.length > 4) {
                stack.firstElementChild.remove();
            }
            setTimeout(dismiss, ms);
        };

        // Thay thế alert() mặc định của trình duyệt bằng Toast hệ thống SANOVA trên toàn bộ trang Admin
        window.alert = function (msg) {
            window.showSanovaToast(msg);
        };

        // Hộp thoại xác nhận & nhập liệu nội bộ SANOVA (thay thế confirm() & prompt() trình duyệt)
        if (!document.getElementById("sanovaDialogStyle")) {
            const dst = document.createElement("style");
            dst.id = "sanovaDialogStyle";
            dst.textContent = `
                .sanova-dlg-backdrop {
                    position: fixed; inset: 0; background: rgba(15, 23, 42, 0.52); z-index: 99998;
                    display: flex; align-items: center; justify-content: center; padding: 16px;
                    font-family: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, sans-serif;
                }
                .sanova-dlg-box {
                    background: #ffffff; border-radius: 16px; width: 100%; max-width: 440px;
                    box-shadow: 0 22px 48px rgba(15, 23, 42, 0.25); overflow: hidden;
                    animation: sanovaToastIn 0.2s cubic-bezier(0.16, 1, 0.3, 1);
                }
                .sanova-dlg-head {
                    padding: 15px 20px; border-bottom: 1px solid #e2e8f0;
                    display: flex; justify-content: space-between; align-items: center;
                }
                .sanova-dlg-title { font-size: 15px; font-weight: 800; color: #0f172a; }
                .sanova-dlg-body { padding: 16px 20px; font-size: 13.5px; color: #334155; line-height: 1.5; display: flex; flex-direction: column; gap: 10px; }
                .sanova-dlg-inp {
                    width: 100%; height: 38px; padding: 0 12px; border: 1px solid #cbd5e1;
                    border-radius: 9px; font-size: 13px; color: #0f172a; outline: none;
                }
                .sanova-dlg-inp:focus { border-color: #059669; }
                .sanova-dlg-foot {
                    padding: 12px 20px; border-top: 1px solid #e2e8f0; background: #f8fafc;
                    display: flex; justify-content: flex-end; gap: 8px;
                }
                .sanova-dlg-btn {
                    height: 35px; padding: 0 15px; border-radius: 9px; font-size: 12.5px; font-weight: 700; cursor: pointer;
                }
                .sanova-dlg-btn.cancel { background: #fff; border: 1px solid #cbd5e1; color: #334155; }
                .sanova-dlg-btn.cancel:hover { background: #f1f5f9; }
                .sanova-dlg-btn.ok { background: #065f46; border: none; color: #fff; }
                .sanova-dlg-btn.ok:hover { background: #047857; }
                .sanova-dlg-btn.danger { background: #dc2626; border: none; color: #fff; }
                .sanova-dlg-btn.danger:hover { background: #b91c1c; }
            `;
            document.head.appendChild(dst);
        }

        const escDlg = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

        window.sanovaConfirm = function (message, title, confirmText, isDanger) {
            return new Promise((resolve) => {
                const bd = document.createElement("div");
                bd.className = "sanova-dlg-backdrop";
                bd.innerHTML = `
                    <div class="sanova-dlg-box">
                        <div class="sanova-dlg-head">
                            <div class="sanova-dlg-title">${escDlg(title || "Xác nhận thao tác")}</div>
                            <button type="button" class="sanova-toast-close" data-act="cancel">✕</button>
                        </div>
                        <div class="sanova-dlg-body">${escDlg(message)}</div>
                        <div class="sanova-dlg-foot">
                            <button type="button" class="sanova-dlg-btn cancel" data-act="cancel">Hủy</button>
                            <button type="button" class="sanova-dlg-btn ${isDanger ? "danger" : "ok"}" data-act="ok">${escDlg(confirmText || "Xác nhận")}</button>
                        </div>
                    </div>
                `;
                const done = (val) => { bd.remove(); resolve(val); };
                bd.querySelectorAll('[data-act="cancel"]').forEach((b) => b.addEventListener("click", () => done(false)));
                bd.querySelector('[data-act="ok"]').addEventListener("click", () => done(true));
                bd.addEventListener("click", (e) => { if (e.target === bd) done(false); });
                document.body.appendChild(bd);
            });
        };

        window.sanovaPrompt = function (message, defaultValue, title, confirmText) {
            return new Promise((resolve) => {
                const bd = document.createElement("div");
                bd.className = "sanova-dlg-backdrop";
                bd.innerHTML = `
                    <div class="sanova-dlg-box">
                        <div class="sanova-dlg-head">
                            <div class="sanova-dlg-title">${escDlg(title || "Nhập thông tin xác nhận")}</div>
                            <button type="button" class="sanova-toast-close" data-act="cancel">✕</button>
                        </div>
                        <div class="sanova-dlg-body">
                            <div>${escDlg(message)}</div>
                            <input type="text" class="sanova-dlg-inp" id="sanovaPromptInput" value="${escDlg(defaultValue || "")}">
                        </div>
                        <div class="sanova-dlg-foot">
                            <button type="button" class="sanova-dlg-btn cancel" data-act="cancel">Hủy</button>
                            <button type="button" class="sanova-dlg-btn danger" data-act="ok">${escDlg(confirmText || "Xác nhận")}</button>
                        </div>
                    </div>
                `;
                const inp = bd.querySelector("#sanovaPromptInput");
                const done = (val) => { bd.remove(); resolve(val); };
                bd.querySelectorAll('[data-act="cancel"]').forEach((b) => b.addEventListener("click", () => done(null)));
                bd.querySelector('[data-act="ok"]').addEventListener("click", () => done(inp.value));
                inp.addEventListener("keydown", (e) => { if (e.key === "Enter") done(inp.value); });
                bd.addEventListener("click", (e) => { if (e.target === bd) done(null); });
                document.body.appendChild(bd);
                setTimeout(() => { inp.focus(); inp.select(); }, 30);
            });
        };
    }

    window.SanovaI18n = {
        getLang: () => currentLang,
        setLang: (lang) => applyAdminLanguage(lang),
        setLanguage: (lang) => applyAdminLanguage(lang),
        translate: () => applyAdminLanguage(currentLang),
        t: (viText) => (currentLang === "en" ? (VI_TO_EN[viText] || viText) : viText),
        sync: syncLanguageFromAccount
    };

    initSanovaToastSystem();

    document.addEventListener("DOMContentLoaded", () => {
        initSanovaToastSystem();
        initSharedAdminNotificationBell();
        applyAdminLanguage(currentLang);
        syncLanguageFromAccount();
        observer.observe(document.body, { childList: true, subtree: true });
    });
})();