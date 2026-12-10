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
        "Tổng tài khoản": "Total Accounts",
        "Đang hoạt động": "Active",
        "Hoạt động": "Active",
        "Tạm khóa": "Locked",
        "Bị khóa": "Locked",
        "Tổng sản phẩm": "Total Products",
        "Danh mục SKU": "SKU Catalog",
        "Tổng Box": "Total Boxes",
        "Đang lưu trữ": "Stored",
        "Vị trí lưu trữ": "Storage Slots",
        "Sơ đồ kệ": "Rack Layout",
        "Hoạt động hệ thống": "System Activity",
        "(24 giờ gần nhất)": "(Last 24 hours)",
        "Tự động cập nhật": "Auto-refresh",
        "Số lượt thao tác / yêu cầu ghi nhận": "Recorded operations / requests",
        "Trạng thái hệ thống": "System Status",
        "Hoạt động bình thường": "Operating Normally",
        "Cơ sở dữ liệu D1": "D1 Database",
        "Bình thường": "Healthy",
        "Lưu trữ R2": "R2 Storage",
        "Đã kết nối": "Connected",
        "Thời gian phản hồi API": "API Response Time",
        "Lỗi hệ thống hôm nay": "System Errors Today",
        "Sao lưu & phục hồi": "Backup & Restore",
        "Tự động: Đã bật": "Auto: Enabled",
        "Tổng bản sao lưu": "Total Backups",
        "Bản sao lưu gần nhất:": "Last backup:",
        "Chưa có": "None",
        "Lịch sao lưu:": "Backup schedule:",
        "00:00 hằng ngày": "Daily at 00:00",
        "Sự cố hệ thống": "System Incidents",
        "Chờ xử lý": "Pending",
        "Đang xử lý": "In Progress",
        "Đã xử lý": "Resolved",
        "Cảnh báo & thông báo": "Alerts & Notifications",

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

    window.SanovaI18n = {
        getLang: () => currentLang,
        setLang: (lang) => applyAdminLanguage(lang),
        sync: syncLanguageFromAccount
    };

    document.addEventListener("DOMContentLoaded", () => {
        applyAdminLanguage(currentLang);
        syncLanguageFromAccount();
        observer.observe(document.body, { childList: true, subtree: true });
    });
})();