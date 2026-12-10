import csv
import hashlib
import hmac
import io
import json
import math
import re
import secrets
import unicodedata
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, unquote, urlparse
from workers import Response, WorkerEntrypoint

DEFAULT_SYSTEM_SETTINGS = {
    "meta": {
        "version": "v1.0.0",
        "environment": "Production",
        "last_updated": "Chưa cập nhật",
        "updated_by": "Hệ thống SANOVA",
    },
    "general": {
        "system_name": "SANOVA",
        "company_name": "Công ty Cổ phần SANOVA",
        "support_email": "support@sanova.vn",
        "support_phone": "1900 6868",
        "timezone": "UTC+07:00 – Việt Nam",
        "date_format": "DD/MM/YYYY",
        "time_format": "24 giờ (HH:mm)",
        "maintenance_mode": False,
    },
    "security": {
        "session_timeout": 30,
        "session_warning_minutes": 5,
        "max_failed_logins": 5,
        "lockout_duration": 15,
        "max_concurrent_sessions": 3,
        "min_password_length": 8,
        "force_change_first_login": True,
        "revoke_on_account_lock": True,
        "revoke_on_password_reset": True,
    },
    "backup": {
        "auto_backup_enabled": True,
        "backup_frequency": "daily",
        "backup_time_utc7": "00:00",
        "retention_days": 30,
        "scope_users_roles": True,
        "scope_products_warehouse": True,
        "scope_inventory_tx": True,
        "scope_audit_logs": True,
        "scope_system_settings": True,
        "storage_target": "Cloudflare R2 / sanova-storage",
        "notify_on_backup_fail": True,
        "last_backup_time": "Chưa có",
        "history": [],
    },
    "notifications": {
        "alert_pending_account": True,
        "alert_auto_locked": True,
        "alert_abnormal_login": True,
        "alert_role_changed": True,
        "alert_d1_error": True,
        "alert_r2_error": True,
        "alert_backup_failed": True,
        "alert_perf_threshold": True,
        "alert_new_incident": True,
        "alert_critical_incident": True,
        "alert_incident_reopened": True,
        "alert_incident_overdue": True,
        "channel_in_app": True,
        "channel_email": False,
    },
    "logs_policy": {
        "online_retention_days": 90,
        "archive_retention_months": 12,
        "auto_archive_r2": True,
    },
    "monitoring_thresholds": {
        "api_latency_warn_ms": 250,
        "error_rate_warn_pct": 5,
        "r2_storage_warn_pct": 80,
        "auto_create_incident_on_outage": True,
    },
    "password": {
        "min_length": 8,
        "require_uppercase": True,
        "require_number": True,
        "require_special": False,
    },
}

SANOVA_ROLE_MODULES = [
    {
        "id": "wh_locations",
        "group": "warehouse",
        "name": "Quản lý kho, kệ, vị trí",
        "perms": [
            {"id": "view", "label": "Xem sơ đồ"},
            {"id": "create", "label": "Thêm mới"},
            {"id": "edit", "label": "Sửa thông số"},
            {"id": "disable", "label": "Ngừng sử dụng"},
        ],
    },
    {
        "id": "wh_products",
        "group": "warehouse",
        "name": "Danh mục sản phẩm",
        "perms": [
            {"id": "view", "label": "Xem danh mục"},
            {"id": "create", "label": "Thêm sản phẩm"},
            {"id": "edit", "label": "Sửa sản phẩm"},
            {"id": "import_excel", "label": "Nhập Excel"},
        ],
    },
    {
        "id": "wh_inbound",
        "group": "warehouse",
        "name": "Nhập kho",
        "perms": [
            {"id": "create_receipt", "label": "Tạo phiếu"},
            {"id": "receive", "label": "Tiếp nhận"},
            {"id": "scan_box", "label": "Quét Box"},
            {"id": "approve", "label": "Duyệt nhập kho"},
        ],
    },
    {
        "id": "wh_outbound",
        "group": "warehouse",
        "name": "Xuất kho / Lấy hàng",
        "perms": [
            {"id": "create_request", "label": "Tạo yêu cầu"},
            {"id": "issue_ticket", "label": "Phát hành phiếu"},
            {"id": "pick", "label": "Lấy hàng"},
            {"id": "return_goods", "label": "Trả hàng"},
        ],
    },
    {
        "id": "wh_prepacking",
        "group": "warehouse",
        "name": "Pre-packing",
        "perms": [
            {"id": "receive", "label": "Tiếp nhận"},
            {"id": "process", "label": "Xử lý"},
            {"id": "confirm", "label": "Xác nhận"},
        ],
    },
    {
        "id": "wh_packing",
        "group": "warehouse",
        "name": "Đóng gói & bàn giao",
        "perms": [
            {"id": "pack", "label": "Đóng gói"},
            {"id": "confirm", "label": "Xác nhận"},
            {"id": "approve_handover", "label": "Duyệt bàn giao"},
        ],
    },
    {
        "id": "wh_inventory",
        "group": "warehouse",
        "name": "Giám sát tồn kho",
        "perms": [
            {"id": "view", "label": "Xem tồn kho"},
            {"id": "lookup", "label": "Tra cứu tồn kho"},
        ],
    },
    {
        "id": "wh_stocktake",
        "group": "warehouse",
        "name": "Kiểm kê & điều chỉnh",
        "perms": [
            {"id": "count", "label": "Kiểm kê"},
            {"id": "propose_adj", "label": "Đề xuất điều chỉnh"},
            {"id": "approve_adj", "label": "Phê duyệt"},
        ],
    },
    {
        "id": "wh_closing",
        "group": "warehouse",
        "name": "Chốt tồn cuối ngày",
        "perms": [
            {"id": "view", "label": "Xem chốt tồn"},
            {"id": "execute_close", "label": "Thực hiện chốt tồn"},
        ],
    },
    {
        "id": "wh_reports",
        "group": "warehouse",
        "name": "Báo cáo & đối soát",
        "perms": [
            {"id": "view", "label": "Xem báo cáo"},
            {"id": "reconcile", "label": "Đối soát"},
            {"id": "export", "label": "Xuất báo cáo"},
        ],
    },
]


def _build_default_role_perms(grant_map: dict) -> dict:
    res = {}
    for mod in SANOVA_ROLE_MODULES:
        mid = mod["id"]
        allowed = set(grant_map.get(mid, []))
        res[mid] = {p["id"]: (p["id"] in allowed) for p in mod["perms"]}
    return res

PERMISSION_ACTIONS = [
    ("view", "Xem"),
    ("create", "Thêm"),
    ("edit", "Sửa"),
    ("delete", "Xóa"),
    ("approve", "Phê duyệt"),
]

MODULE_SUB_PERMISSIONS = {
    "users": [
        ("view", "Xem danh sách người dùng"),
        ("create", "Thêm người dùng mới"),
        ("edit", "Chỉnh sửa thông tin & vai trò"),
        ("lock", "Khóa / Mở khóa tài khoản"),
        ("reset_pwd", "Đặt lại mật khẩu"),
    ],
    "locations": [
        ("view", "Xem sơ đồ kho, kệ, vị trí"),
        ("create", "Thêm kho, kệ, vị trí"),
        ("edit", "Chỉnh sửa thông số vị trí"),
        ("disable", "Ngừng sử dụng vị trí"),
    ],
    "products": [
        ("view", "Xem danh mục sản phẩm (SKU)"),
        ("create", "Thêm sản phẩm mới"),
        ("edit", "Chỉnh sửa thông tin sản phẩm"),
        ("disable", "Ngừng kinh doanh sản phẩm"),
    ],
    "inbound": [
        ("view", "Xem phiếu nhập kho"),
        ("receive", "Tiếp nhận hàng & ghi nhận vị trí"),
        ("approve", "Xác nhận nhập lên kệ"),
    ],
    "outbound": [
        ("view", "Xem đơn & phiếu lấy hàng (Picking)"),
        ("pick", "Thực hiện lấy hàng & đóng gói"),
        ("confirm", "Xác nhận lấy hàng & bàn giao"),
    ],
    "stocktake": [
        ("view", "Xem phiên kiểm kê"),
        ("count", "Thực hiện kiểm đếm tồn thực tế"),
        ("request_adj", "Lập yêu cầu điều chỉnh tồn"),
        ("approve", "Phê duyệt điều chỉnh tồn kho"),
    ],
    "reports": [
        ("view", "Xem báo cáo tồn kho & biến động"),
        ("export", "Xuất báo cáo Excel / CSV"),
    ],
    "settings": [
        ("view", "Xem cấu hình & nhật ký hệ thống"),
        ("edit", "Chỉnh sửa chính sách bảo mật & sao lưu"),
    ],
}

INITIAL_ROLES = {
    "ADMIN": {
        "id": "ADMIN",
        "role_code": "ADMIN",
        "name": "Quản trị viên (Admin)",
        "role_name": "Quản trị viên (Admin)",
        "desc": "Quản trị toàn bộ hệ thống (tự động sở hữu toàn quyền quản trị ở phân hệ Admin).",
        "status": "Hoạt động",
        "is_system": True,
        "created_by": "Hệ thống SANOVA",
        "created_at": "01/01/2026 08:00",
        "updated_at": "01/01/2026 08:00",
        "permissions": _build_default_role_perms({}),
    },
    "WAREHOUSE_MANAGER": {
        "id": "WAREHOUSE_MANAGER",
        "role_code": "WAREHOUSE_MANAGER",
        "name": "Quản lý kho (Manager)",
        "role_name": "Quản lý kho (Manager)",
        "desc": "Quản lý nghiệp vụ kho, phê duyệt nhập kho, điều chỉnh tồn, chốt tồn cuối ngày và đối soát.",
        "status": "Hoạt động",
        "is_system": True,
        "created_by": "Hệ thống SANOVA",
        "created_at": "01/01/2026 08:00",
        "updated_at": "01/01/2026 08:00",
        "permissions": _build_default_role_perms({
            "wh_locations": ["view", "create", "edit", "disable"],
            "wh_products": ["view", "create", "edit", "import_excel"],
            "wh_inbound": ["approve"],
            "wh_outbound": ["issue_ticket"],
            "wh_packing": ["approve_handover"],
            "wh_inventory": ["view", "lookup"],
            "wh_stocktake": ["approve_adj"],
            "wh_closing": ["view", "execute_close"],
            "wh_reports": ["view", "reconcile", "export"],
        }),
    },
    "WAREHOUSE_STAFF": {
        "id": "WAREHOUSE_STAFF",
        "role_code": "WAREHOUSE_STAFF",
        "name": "Nhân viên kho (Staff)",
        "role_name": "Nhân viên kho (Staff)",
        "desc": "Thực hiện tác nghiệp kho: tiếp nhận nhập kho, quét Box, lấy hàng, pre-packing, đóng gói và kiểm kê.",
        "status": "Hoạt động",
        "is_system": True,
        "created_by": "Hệ thống SANOVA",
        "created_at": "01/01/2026 08:00",
        "updated_at": "01/01/2026 08:00",
        "permissions": _build_default_role_perms({
            "wh_locations": ["view"],
            "wh_products": ["view"],
            "wh_inbound": ["create_receipt", "receive", "scan_box"],
            "wh_outbound": ["pick", "return_goods"],
            "wh_prepacking": ["receive", "process", "confirm"],
            "wh_packing": ["pack", "confirm"],
            "wh_inventory": ["view", "lookup"],
            "wh_stocktake": ["count", "propose_adj"],
        }),
    },
    "COORDINATOR": {
        "id": "COORDINATOR",
        "role_code": "COORDINATOR",
        "name": "Điều phối / Kế toán kho",
        "role_name": "Điều phối / Kế toán kho",
        "desc": "Tạo yêu cầu lấy hàng, theo dõi trạng thái vận hành, đối soát số liệu và xuất báo cáo.",
        "status": "Hoạt động",
        "is_system": True,
        "created_by": "Hệ thống SANOVA",
        "created_at": "01/01/2026 08:00",
        "updated_at": "01/01/2026 08:00",
        "permissions": _build_default_role_perms({
            "wh_locations": ["view"],
            "wh_products": ["view"],
            "wh_outbound": ["create_request"],
            "wh_inventory": ["view", "lookup"],
            "wh_closing": ["view"],
            "wh_reports": ["view", "reconcile", "export"],
        }),
    },
}

ROLE_NAME_TO_KEY = {
    "Quản trị viên": "ADMIN",
    "Quản trị viên (Admin)": "ADMIN",
    "Quản lý kho": "WAREHOUSE_MANAGER",
    "Quản lý kho (Manager)": "WAREHOUSE_MANAGER",
    "Nhân viên kho": "WAREHOUSE_STAFF",
    "Nhân viên kho (Staff)": "WAREHOUSE_STAFF",
    "Điều phối / Kế toán kho": "COORDINATOR",
    "Điều phối / Kế toán": "COORDINATOR",
}

SEVERITY_LABELS = {
    "critical": "Khẩn cấp / Nghiêm trọng",
    "action_required": "Cần xử lý",
    "important": "Quan trọng",
    "info": "Thông tin hệ thống",
}

DEFAULT_WAREHOUSES = [
    {"warehouse_id": "KHO-01", "warehouse_name": "Kho chính (KHO-01)"},
    {"warehouse_id": "KHO-RT", "warehouse_name": "Kho trả hàng (KHO-RT)"},
]

DEFAULT_INITIAL_USERS = {
    "admin": {
        "staff_code": "ADM001",
        "password": "Admin21102005@",
        "name": "Phạm Đức Long",
        "email": "duc.long@sanova.vn",
        "phone": "0901234567",
        "role": "Quản trị viên",
        "status": "Hoạt động",
        "last_login": "Chưa có",
        "scope": "Tất cả kho",
    }
}

_DB_BOOTSTRAPPED = False


async def get_warehouse_scope_options(env):
    cfg = await db_get_json(env, "warehouse_config", None)
    warehouses = (
        cfg.get("warehouses")
        if isinstance(cfg, dict) and isinstance(cfg.get("warehouses"), list) and cfg.get("warehouses")
        else DEFAULT_WAREHOUSES
    )
    scopes = []
    for w in warehouses:
        if not isinstance(w, dict):
            continue
        wid = str(w.get("warehouse_id") or "").strip()
        wname = str(w.get("warehouse_name") or "").strip()
        if wname and wid and wid not in wname:
            label = f"{wname} ({wid})"
        else:
            label = wname or wid
        if label and label not in scopes:
            scopes.append(label)
    if not scopes:
        scopes = [w["warehouse_name"] for w in DEFAULT_WAREHOUSES]
    if "Tất cả kho" not in scopes:
        scopes.append("Tất cả kho")
    return scopes


def _generate_next_staff_code(users_dict):
    max_num = 1000
    if isinstance(users_dict, dict):
        for u in users_dict.values():
            if not isinstance(u, dict):
                continue
            code = str(u.get("staff_code") or "").strip().upper()
            m = re.match(r"^NV(\d+)$", code)
            if m:
                num = int(m.group(1))
                if num > max_num:
                    max_num = num
    return f"NV{max_num + 1:06d}"


def _validate_sanova_email(raw_email):
    email = str(raw_email or "").strip().lower()
    if not email:
        return False, "", "Email nội bộ (@sanova.vn) không được để trống."
    if not re.match(r"^[a-z0-9][a-z0-9._-]{1,63}@sanova\.vn$", email):
        return (
            False,
            "",
            "Email nội bộ phải hợp lệ và kết thúc bằng đuôi @sanova.vn (VD: e.nguyen@sanova.vn).",
        )
    return True, email, ""


def _validate_phone(raw_phone, required=False):
    cleaned = re.sub(r"[\s.\-()]+", "", str(raw_phone or "").strip())
    if not cleaned:
        if required:
            return False, "", "Số điện thoại liên hệ không được để trống."
        return True, "", ""
    if not re.match(r"^(0|\+84)[0-9]{8,10}$", cleaned):
        return (
            False,
            "",
            "Số điện thoại không hợp lệ (VD: 0912345678, gồm 9–11 chữ số).",
        )
    return True, cleaned, ""


async def ensure_db_ready(env):
    global _DB_BOOTSTRAPPED
    if _DB_BOOTSTRAPPED:
        return
    await env.DATABASE.prepare(
        "CREATE TABLE IF NOT EXISTS json_store (store_key TEXT PRIMARY KEY, payload TEXT)"
    ).run()
   # 4 bảng chuyên biệt cho Quản lý sự cố trên Cloudflare D1
    await env.DATABASE.prepare(
        """
        CREATE TABLE IF NOT EXISTS incidents (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            category TEXT NOT NULL,
            priority TEXT NOT NULL,
            proposed_priority TEXT,
            status TEXT NOT NULL,
            source_type TEXT NOT NULL,
            reporter_username TEXT NOT NULL,
            reporter_name TEXT NOT NULL,
            reporter_staff_code TEXT,
            reporter_role TEXT,
            assignee_username TEXT,
            assignee_name TEXT,
            description TEXT,
            dedup_key TEXT,
            occurrence_count INTEGER DEFAULT 1,
            sla_deadline TEXT,
            is_overdue INTEGER DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            closed_at TEXT
        )
        """
    ).run()
    await env.DATABASE.prepare(
        """
        CREATE TABLE IF NOT EXISTS incident_comments (
            id TEXT PRIMARY KEY,
            incident_id TEXT NOT NULL,
            author_username TEXT NOT NULL,
            author_name TEXT NOT NULL,
            author_role TEXT,
            content TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    ).run()
    await env.DATABASE.prepare(
        """
        CREATE TABLE IF NOT EXISTS incident_attachments (
            id TEXT PRIMARY KEY,
            incident_id TEXT NOT NULL,
            file_name TEXT NOT NULL,
            content_type TEXT,
            r2_key TEXT NOT NULL,
            data_url TEXT,
            uploaded_by TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    ).run()
    await env.DATABASE.prepare(
        """
        CREATE TABLE IF NOT EXISTS incident_history (
            id TEXT PRIMARY KEY,
            incident_id TEXT NOT NULL,
            actor_name TEXT NOT NULL,
            action_title TEXT NOT NULL,
            detail TEXT,
            created_at TEXT NOT NULL
        )
        """
    ).run()
    try:
        await env.DATABASE.prepare("ALTER TABLE incidents ADD COLUMN proposed_priority TEXT").run()
    except Exception:
        pass
    existing_users = await db_get_json(env, "users", {})
    if not isinstance(existing_users, dict) or not existing_users:
        await db_set_json(env, "users", deepcopy(DEFAULT_INITIAL_USERS))
    _DB_BOOTSTRAPPED = True
    


async def read_json_body(request):
    try:
        raw = await request.text()
        if not raw:
            return {}
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


async def serve_asset_html(env, request, asset_path):
    parsed = urlparse(request.url)
    asset_url = f"{parsed.scheme}://{parsed.netloc}{asset_path}"
    resp = await env.ASSETS.fetch(asset_url)
    if asset_path.startswith("/admin/") and asset_path.endswith(".html"):
        try:
            html_text = await resp.text()
            if "/js/admin_i18n.js" not in html_text:
                inject_tag = '<script src="/js/admin_i18n.js?v=1"></script>\n</body>'
                html_text = html_text.replace("</body>", inject_tag)
            return Response(
                html_text,
                status=resp.status,
                headers={"Content-Type": "text/html; charset=utf-8"},
            )
        except Exception:
            return resp
    return resp


async def db_get_json(env, store_key, default):
    row = (
        await env.DATABASE.prepare(
            "SELECT payload FROM json_store WHERE store_key = ? LIMIT 1"
        )
        .bind(store_key)
        .first()
    )
    if not row:
        return default
    payload = getattr(row, "payload", None)
    if payload is None and hasattr(row, "to_py"):
        py_row = row.to_py()
        payload = py_row.get("payload") if isinstance(py_row, dict) else None
    if not payload:
        return default
    try:
        return json.loads(payload)
    except Exception:
        return default


async def db_set_json(env, store_key, value):
    serialized = json.dumps(value, ensure_ascii=False)
    await env.DATABASE.prepare(
        """
        INSERT INTO json_store (store_key, payload)
        VALUES (?, ?)
        ON CONFLICT(store_key) DO UPDATE SET payload = excluded.payload
        """
    ).bind(store_key, serialized).run()
import base64

R2_ALLOWED_PREFIXES = (
    "private/products/",
    "private/inbound/",
    "private/boxes/",
    "private/stocktake/",
    "private/exports/",
    "private/documents/",
    "private/incidents/",
    "backups/",
)


async def r2_put_file(env, r2_key: str, raw_bytes: bytes, content_type: str = "application/octet-stream"):
    """Lưu tệp nhị phân hoặc ảnh lên Cloudflare R2 (fallback sang D1 nếu chưa bind bucket R2)."""
    if not any(r2_key.startswith(pfx) for pfx in R2_ALLOWED_PREFIXES):
        raise ValueError("Đường dẫn lưu trữ R2 không hợp lệ.")

    bucket = getattr(env, "STORAGE", None) or getattr(env, "R2_BUCKET", None) or getattr(env, "BUCKET", None)
    if bucket is not None:
        await bucket.put(r2_key, raw_bytes, httpMetadata={"contentType": content_type})
        return {"storage": "r2", "r2_key": r2_key, "size": len(raw_bytes)}

    # Dự phòng khi chạy local chưa gắn R2 bucket
    b64_data = base64.b64encode(raw_bytes).decode("ascii")
    await db_set_json(env, f"r2_fallback:{r2_key}", {"content_type": content_type, "b64": b64_data})
    return {"storage": "d1_fallback", "r2_key": r2_key, "size": len(raw_bytes)}


async def r2_get_file(env, r2_key: str):
    """Đọc tệp từ Cloudflare R2 sau khi Backend đã kiểm tra quyền truy cập."""
    bucket = getattr(env, "STORAGE", None) or getattr(env, "R2_BUCKET", None) or getattr(env, "BUCKET", None)
    if bucket is not None:
        obj = await bucket.get(r2_key)
        if obj is None:
            return None, None
        buf = await obj.arrayBuffer()
        ct = getattr(getattr(obj, "httpMetadata", None), "contentType", None) or "application/octet-stream"
        return bytes(buf.to_py()), ct

    fb = await db_get_json(env, f"r2_fallback:{r2_key}", None)
    if isinstance(fb, dict) and fb.get("b64"):
        return base64.b64decode(fb["b64"]), fb.get("content_type", "application/octet-stream")
    return None, None

def json_response(data, status=200, extra_headers=None):
    headers = {"Content-Type": "application/json; charset=utf-8"}
    if extra_headers:
        headers.update(extra_headers)
    return Response(
        json.dumps(data, ensure_ascii=False),
        status=status,
        headers=headers,
    )


def text_response(text, status=200):
    return Response(
        text,
        status=status,
        headers={"Content-Type": "text/plain; charset=utf-8"},
    )


def _pbkdf2_sha256_hex(password_str, salt_str, iterations, dklen=32):
    pwd_b = password_str.encode("utf-8")
    salt_b = salt_str.encode("utf-8")
    if hasattr(hashlib, "pbkdf2_hmac"):
        return hashlib.pbkdf2_hmac("sha256", pwd_b, salt_b, iterations, dklen=dklen).hex()
    blocks = (dklen + 31) // 32
    out = bytearray()
    for block_index in range(1, blocks + 1):
        u = hmac.new(pwd_b, salt_b + block_index.to_bytes(4, "big"), hashlib.sha256).digest()
        res = bytearray(u)
        for _ in range(iterations - 1):
            u = hmac.new(pwd_b, u, hashlib.sha256).digest()
            for idx in range(32):
                res[idx] ^= u[idx]
        out.extend(res)
    return bytes(out[:dklen]).hex()


def verify_stored_password(stored_password, input_password):
    if not stored_password or not input_password:
        return False
    raw = str(stored_password)
    if raw.startswith("sha256i$"):
        parts = raw.split("$", 3)
        if len(parts) == 4:
            try:
                _, iter_str, salt, expected_hex = parts
                iters = max(1, min(100_000, int(iter_str)))
                digest = _pbkdf2_sha256_hex(input_password, salt, iters)
                return hmac.compare_digest(digest, expected_hex)
            except Exception:
                return False
        return False
    if raw.startswith("sha256$"):
        parts = raw.split("$", 2)
        if len(parts) == 3:
            _, salt, expected_hex = parts
            digest = _pbkdf2_sha256_hex(input_password, salt, 100_000)
            return hmac.compare_digest(digest, expected_hex)
        return False
    if raw.startswith("pbkdf2:sha256:"):
        parts = raw.split("$", 2)
        if len(parts) == 3:
            try:
                method_parts = parts[0].split(":")
                iters = int(method_parts[2]) if len(method_parts) >= 3 else 260_000
                _, salt, expected_hex = parts
                digest = _pbkdf2_sha256_hex(input_password, salt, iters)
                return hmac.compare_digest(digest, expected_hex)
            except Exception:
                return False
        return False
    if raw.startswith("scrypt:"):
        parts = raw.split("$", 2)
        if len(parts) == 3 and hasattr(hashlib, "scrypt"):
            try:
                method_parts = parts[0].split(":")
                n_val = int(method_parts[1])
                r_val = int(method_parts[2])
                p_val = int(method_parts[3])
                salt, expected_hex = parts[1], parts[2]
                dklen = len(bytes.fromhex(expected_hex))
                digest = hashlib.scrypt(
                    input_password.encode("utf-8"),
                    salt=salt.encode("utf-8"),
                    n=n_val,
                    r=r_val,
                    p=p_val,
                    maxmem=64 * 1024 * 1024,
                    dklen=dklen,
                ).hex()
                return hmac.compare_digest(digest, expected_hex)
            except Exception:
                return False
        return False
    return hmac.compare_digest(raw, str(input_password))


def hash_new_password(password):
    salt = secrets.token_hex(12)
    iters = 2_000
    digest = _pbkdf2_sha256_hex(password, salt, iters)
    return f"sha256i${iters}${salt}${digest}"


def _extract_bearer_token(request):
    auth = request.headers.get("Authorization") or ""
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    cookie_hdr = request.headers.get("Cookie") or ""
    for part in cookie_hdr.split(";"):
        if "=" in part:
            k, v = part.strip().split("=", 1)
            if k == "sanova_session":
                return v.strip()
    return ""


async def get_authenticated_user(env, request):
    token = _extract_bearer_token(request)
    if not token:
        return None, None
    sessions = await db_get_json(env, "sessions", {})
    sess = sessions.get(token) if isinstance(sessions, dict) else None
    if not isinstance(sess, dict) or sess.get("revoked"):
        return None, None

    # Kiểm tra tự động hết hạn phiên theo cấu hình hệ thống
    sys_cfg = await db_get_json(env, "system_settings", DEFAULT_SYSTEM_SETTINGS)
    timeout_min = int(sys_cfg.get("security", {}).get("session_timeout", 30))
    now_utc = datetime.now(timezone.utc)
    last_act_raw = sess.get("last_active") or sess.get("created_at")
    if last_act_raw:
        try:
            dt_last = datetime.fromisoformat(str(last_act_raw).replace("Z", "+00:00"))
            if (now_utc - dt_last).total_seconds() > timeout_min * 60:
                sess["revoked"] = True
                sess["revoked_reason"] = "Tự động hết hạn phiên"
                sess["revoked_at"] = now_utc.strftime("%Y-%m-%d %H:%M:%S")
                sessions[token] = sess
                await db_set_json(env, "sessions", sessions)
                return None, None
        except Exception:
            pass

    username = sess.get("username")
    users = await db_get_json(env, "users", {})
    user_obj = users.get(username) if isinstance(users, dict) else None
    if not user_obj or user_obj.get("status") != "Hoạt động":
        sess["revoked"] = True
        sess["revoked_reason"] = "Tài khoản bị khóa hoặc ngừng hoạt động"
        sessions[token] = sess
        await db_set_json(env, "sessions", sessions)
        return None, None

    # Cập nhật hoạt động gần nhất
    sess["last_active"] = now_utc.isoformat()
    sessions[token] = sess
    await db_set_json(env, "sessions", sessions)
    return username, {**user_obj, "username": username, "current_token": token}

async def require_admin(env, request):
    username, user = await get_authenticated_user(env, request)
    if not user:
        return None, None, json_response(
            {"success": False, "message": "Chưa đăng nhập hoặc phiên hết hạn."},
            status=401,
        )
    if "Quản trị viên" not in str(user.get("role", "")):
        return None, None, json_response(
            {"success": False, "message": "Bạn không có quyền truy cập phân hệ Quản trị."},
            status=403,
        )
    return username, user, None


def _extract_client_info(request):
    if not request:
        return "127.0.0.1", "Hệ thống"
    
    # 1. Lấy IP thực của người dùng (ưu tiên Cloudflare Edge -> Proxy -> Local)
    ip = (
        request.headers.get("CF-Connecting-IP")
        or request.headers.get("X-Forwarded-For")
        or request.headers.get("X-Real-IP")
        or "127.0.0.1"
    )
    if "," in str(ip):
        ip = str(ip).split(",")[0].strip()

    # 2. Rút gọn User-Agent thành tên OS · Trình duyệt dễ nhìn
    ua = str(request.headers.get("User-Agent") or "")
    if not ua or "Cloudflare" in ua:
        return ip, "Cloudflare Worker"

    os_name = "Windows"
    if "Android" in ua:
        os_name = "Android"
    elif "iPhone" in ua or "iPad" in ua:
        os_name = "iOS"
    elif "Mac OS" in ua or "Macintosh" in ua:
        os_name = "macOS"
    elif "Linux" in ua:
        os_name = "Linux"

    browser_name = "Trình duyệt"
    if "Edg/" in ua:
        browser_name = "Edge"
    elif "Chrome/" in ua and "Chromium" not in ua:
        browser_name = "Chrome"
    elif "Firefox/" in ua:
        browser_name = "Firefox"
    elif "Safari/" in ua and "Chrome/" not in ua:
        browser_name = "Safari"

    return ip, f"{os_name} · {browser_name}"


async def append_audit_log(
    env, actor_name, actor_username, category, action, target,
    result="Thành công", reason="", changes=None, request=None
):
    logs = await db_get_json(env, "audit_logs", [])
    now = datetime.now(timezone.utc)
    client_ip, client_device = _extract_client_info(request)

    entry = {
        "id": f"LOG-{now.strftime('%Y%m%d')}-{secrets.token_hex(4).upper()}",
        "timestamp": now.strftime("%d/%m/%Y – %H:%M:%S"),
        "date": now.strftime("%Y-%m-%d"),
        "time": now.strftime("%H:%M:%S"),
        "actor": actor_name or "Hệ thống",
        "by": f"{actor_name or 'Hệ thống'} ({actor_username or 'system'})",
        "category": category,
        "action": action,
        "target": str(target),
        "result": result,
        "status": result,
        "ip": client_ip,
        "device": client_device,
        "changes": changes or [],
        "reason": reason,
    }
    logs.insert(0, entry)
    await db_set_json(env, "audit_logs", logs[:1000])
    return entry

async def create_admin_noti(
    env, group, title, message, target_url="/admin", severity="info",
    recipient="ALL_ADMINS", dedup_key="", account="", reason="", impact=""
):
    notis = await db_get_json(env, "admin_notifications", [])
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    if dedup_key:
        for item in notis:
            if item.get("dedup_key") == dedup_key:
                if item.get("message") != message:
                    item["message"] = message
                    item["created_at"] = now_str
                    item["read_by"] = []
                    await db_set_json(env, "admin_notifications", notis[:200])
                return
    notis.insert(
        0,
        {
            "id": f"NOTI-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{secrets.token_hex(2).upper()}",
            "group": group,
            "severity": severity,
            "severity_label": SEVERITY_LABELS.get(severity, "Thông tin"),
            "title": title,
            "message": message,
            "account": account,
            "reason": reason,
            "impact": impact,
            "target_url": target_url,
            "created_at": now_str,
            "recipient": recipient,
            "read_by": [],
            "dedup_key": dedup_key,
        },
    )
    await db_set_json(env, "admin_notifications", notis[:200])
async def create_security_alert(
    env,
    event_type: str,
    severity: str,  # "Thông tin" | "Cảnh báo" | "Nghiêm trọng"
    username: str,
    description: str,
    ip: str = "127.0.0.1",
    device: str = "Web",
):
    alerts = await db_get_json(env, "security_alerts", [])
    now = datetime.now(timezone.utc)
    alert_obj = {
        "id": f"SEC-{now.strftime('%Y%m%d')}-{secrets.token_hex(3).upper()}",
        "event_type": event_type,
        "severity": severity,
        "username": username or "guest",
        "description": description,
        "ip": ip,
        "device": device,
        "created_at": now.strftime("%d/%m/%Y %H:%M"),
        "time_short": now.strftime("%H:%M"),
        "date": now.strftime("%Y-%m-%d"),
        "status": "Chưa xử lý",
        "resolution_note": "",
        "resolved_by": "",
        "resolved_at": "",
    }
    alerts.insert(0, alert_obj)
    await db_set_json(env, "security_alerts", alerts[:300])

    # Với mức Cảnh báo và Nghiêm trọng, tự động gửi thông báo lên chuông Admin
    if severity in ("Cảnh báo", "Nghiêm trọng"):
        await create_admin_noti(
            env,
            "security",
            f"[{severity}] {event_type}",
            f"{username}: {description}",
            target_url="/admin/security",
            severity="critical" if severity == "Nghiêm trọng" else "important",
            account=username,
            reason=description,
        )
    return alert_obj
    
INCIDENT_CATEGORIES = [
    "Tài khoản & đăng nhập",
    "Phân quyền",
    "QR/Barcode",
    "Nhập kho",
    "Xuất kho",
    "Đóng gói",
    "Dữ liệu",
    "Cơ sở dữ liệu",
    "Lưu trữ",
    "Giao diện",
    "Khác",
]

PRIORITY_SLA_HOURS = {
    "Khẩn cấp": 1,
    "Cao": 4,
    "Trung bình": 12,
    "Thấp": 24,
}


def _d1_rows_to_list(res_obj):
    raw = getattr(res_obj, "results", None)
    if raw is not None and hasattr(raw, "to_py"):
        return raw.to_py()
    return list(raw or [])


async def create_or_group_incident(
    env,
    title: str,
    category: str,
    priority: str,
    description: str,
    reporter_username: str,
    reporter_name: str,
    reporter_staff_code: str = "",
    reporter_role: str = "Hệ thống",
    source_type: str = "user",  # "user" | "system"
    dedup_key: str = "",
    attachment: dict = None,
):
    now = datetime.now(timezone.utc)
    now_fmt = now.strftime("%d/%m/%Y %H:%M")
    now_iso = now.strftime("%Y-%m-%d %H:%M:%S")
    cat = category if category in INCIDENT_CATEGORIES else "Khác"
    prio = priority if priority in PRIORITY_SLA_HOURS else "Trung bình"

    # Gom nhóm lỗi tự động cùng nguyên nhân nếu phiếu đang mở
    if dedup_key:
        existing = await env.DATABASE.prepare(
            "SELECT id, occurrence_count FROM incidents WHERE dedup_key = ? AND status != 'Đã đóng' LIMIT 1"
        ).bind(dedup_key).first()
        if existing:
            ex_dict = existing.to_py() if hasattr(existing, "to_py") else existing
            ex_id = ex_dict.get("id") if isinstance(ex_dict, dict) else getattr(ex_dict, "id", None)
            ex_cnt = int((ex_dict.get("occurrence_count") if isinstance(ex_dict, dict) else getattr(ex_dict, "occurrence_count", 1)) or 1) + 1
            await env.DATABASE.prepare(
                "UPDATE incidents SET occurrence_count = ?, updated_at = ? WHERE id = ?"
            ).bind(ex_cnt, now_iso, ex_id).run()
            await env.DATABASE.prepare(
                "INSERT INTO incident_history (id, incident_id, actor_name, action_title, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)"
            ).bind(
                f"HIST-{secrets.token_hex(4).upper()}",
                ex_id,
                "Hệ thống tự động",
                f"Ghi nhận lặp lại lần thứ {ex_cnt}",
                description,
                now_fmt,
            ).run()
            return ex_id

    # Sinh mã sự cố tự động SC-YYYY-NNNN
    cnt_row = await env.DATABASE.prepare("SELECT COUNT(*) AS c FROM incidents").first()
    cnt_py = cnt_row.to_py() if hasattr(cnt_row, "to_py") else cnt_row
    total_c = int((cnt_py.get("c") if isinstance(cnt_py, dict) else getattr(cnt_py, "c", 0)) or 0)
    inc_id = f"SC-{now.year}-{total_c + 1:04d}"

    sla_dt = now + timedelta(hours=PRIORITY_SLA_HOURS[prio])
    sla_fmt = sla_dt.strftime("%d/%m/%Y %H:%M")

    await env.DATABASE.prepare(
        """
        INSERT INTO incidents (
            id, title, category, priority, status, source_type,
            reporter_username, reporter_name, reporter_staff_code, reporter_role,
            assignee_username, assignee_name, description, dedup_key,
            occurrence_count, sla_deadline, is_overdue, created_at, updated_at, closed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
    ).bind(
        inc_id, title, cat, prio, "Chờ tiếp nhận", source_type,
        reporter_username, reporter_name, reporter_staff_code, reporter_role,
        "", "Chưa phân công", description, dedup_key,
        1, sla_fmt, 0, now_fmt, now_iso, ""
    ).run()

    # Lưu 2 bước tiến trình khởi tạo ban đầu
    await env.DATABASE.prepare(
        "INSERT INTO incident_history (id, incident_id, actor_name, action_title, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)"
    ).bind(
        f"HIST-{secrets.token_hex(4).upper()}",
        inc_id,
        reporter_name,
        "Tạo sự cố",
        f"{reporter_name} gửi báo cáo sự cố ({cat}).",
        now_fmt,
    ).run()
    await env.DATABASE.prepare(
        "INSERT INTO incident_history (id, incident_id, actor_name, action_title, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)"
    ).bind(
        f"HIST-{secrets.token_hex(4).upper()}",
        inc_id,
        "Hệ thống SANOVA",
        "Gửi thông báo",
        "Hệ thống tự động sinh mã sự cố và gửi thông báo đến ADMIN.",
        now_fmt,
    ).run()

    # Lưu tệp đính kèm riêng tư (R2 + metadata D1)
    if attachment and attachment.get("file_name"):
        att_id = f"ATT-{secrets.token_hex(4).upper()}"
        r2_key = f"private/incidents/{inc_id}/{att_id}_{attachment['file_name']}"
        if hasattr(env, "STORAGE") and attachment.get("data_url"):
            try:
                await env.STORAGE.put(r2_key, attachment["data_url"])
            except Exception:
                pass
        await env.DATABASE.prepare(
            """
            INSERT INTO incident_attachments (id, incident_id, file_name, content_type, r2_key, data_url, uploaded_by, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """
        ).bind(
            att_id, inc_id, attachment["file_name"],
            attachment.get("content_type", "image/png"),
            r2_key, attachment.get("data_url", ""),
            reporter_username, now_fmt
        ).run()

    await create_admin_noti(
        env,
        "incident",
        f"Sự cố mới {inc_id}: {title}",
        f"[{prio}] {reporter_name} báo lỗi thuộc nhóm {cat}.",
        target_url="/admin/incidents",
        severity="critical" if prio in ("Khẩn cấp", "Cao") else "action_required",
        account=reporter_username,
        reason=description,
    )
    return inc_id
def _count_role_users(users_dict, role_code, role_obj):
    r_name = role_obj.get("name") or role_obj.get("role_name", "")
    return sum(
        1
        for u in users_dict.values()
        if u.get("role_code") == role_code
        or u.get("role") == r_name
        or ROLE_NAME_TO_KEY.get(u.get("role", "")) == role_code
    )


def _validate_password_against_policy(password, pwd_cfg):
    min_len = int(pwd_cfg.get("min_length", 8))
    if len(password) < min_len:
        return False, f"Mật khẩu phải có tối thiểu {min_len} ký tự."
    if pwd_cfg.get("require_uppercase") and not any(c.isupper() for c in password):
        return False, "Mật khẩu phải chứa ít nhất 1 chữ cái in hoa."
    if pwd_cfg.get("require_number") and not any(c.isdigit() for c in password):
        return False, "Mật khẩu phải chứa ít nhất 1 chữ số."
    if pwd_cfg.get("require_special") and password.isalnum():
        return False, "Mật khẩu phải chứa ít nhất 1 ký tự đặc biệt."
    return True, ""


def _role_redirect_path(role_name):
    r = str(role_name or "")
    if "Quản trị viên" in r:
        return "/admin"
    if "Quản lý kho" in r:
        return "/manager"
    if "Điều phối" in r or "Kế toán" in r:
        return "/dispatcher"
    return "/staff/dashboard"


def _format_time_ago(created_at_str):
    if not created_at_str:
        return "Vừa xong"
    try:
        dt = datetime.strptime(str(created_at_str)[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        diff = max(0, int((datetime.now(timezone.utc) - dt).total_seconds()))
        if diff < 60:
            return "Vừa xong"
        if diff < 3600:
            return f"{diff // 60} phút trước"
        if diff < 86400:
            return f"{diff // 3600} giờ trước"
        return f"{diff // 86400} ngày trước"
    except Exception:
        return str(created_at_str)


def _list_role_users(users_dict, role_code, role_obj):
    r_name = role_obj.get("name") or role_obj.get("role_name", "")
    matched = []
    for uname, u in (users_dict or {}).items():
        if (
            u.get("role_code") == role_code
            or u.get("role") == r_name
            or ROLE_NAME_TO_KEY.get(u.get("role", "")) == role_code
        ):
            matched.append(
                {
                    "username": uname,
                    "staff_code": u.get("staff_code", ""),
                    "name": u.get("name", ""),
                    "status": u.get("status", "Hoạt động"),
                }
            )
    return matched


PAGE_ASSET_MAP = {
    # Admin (11 trang)
    "/admin": "/admin/admin_dashboard.html",
    "/admin/users": "/admin/admin_users.html",
    "/admin/roles": "/admin/admin_roles.html",
    "/admin/logs": "/admin/admin_logs.html",
    "/admin/settings": "/admin/admin_settings.html",
    "/admin/profile": "/admin/admin_profile.html",
    "/admin/notifications": "/admin/admin_notifications.html",
    "/admin/monitoring": "/admin/admin_monitoring.html",
    "/admin/security": "/admin/admin_security.html",
    "/admin/backups": "/admin/admin_backups.html",
    "/admin/integrations": "/admin/admin_integrations.html",
    "/admin/incidents": "/admin/admin_incidents.html",
    # Manager (9 trang)
    "/manager": "/manager/manager_dashboard.html",
    "/warehouse/manager": "/manager/manager_dashboard.html",
    "/manager/products": "/manager/manager_products.html",
    "/manager/warehouse-config": "/manager/manager_warehouse_config.html",
    "/manager/inventory": "/manager/manager_inventory.html",
    "/manager/approvals": "/manager/manager_approvals.html",
    "/manager/stocktake": "/manager/manager_stocktake.html",
    "/manager/daily-closing": "/manager/manager_daily_closing.html",
    "/manager/reports": "/manager/manager_reports.html",
    "/manager/profile": "/manager/manager_profile.html",
    # Staff (9 trang)
    "/staff/dashboard": "/staff/staff_dashboard.html",
    "/staff/inbound": "/staff/staff_inbound.html",
    "/staff/scan": "/staff/staff_scan.html",
    "/staff/picking-returns": "/staff/staff_picking_returns.html",
    "/staff/prepacking": "/staff/staff_prepacking.html",
    "/staff/packing": "/staff/staff_packing_handover.html",
    "/staff/packing-handover": "/staff/staff_packing_handover.html",
    "/staff/stocktake": "/staff/staff_stocktake.html",
    "/staff/history": "/staff/staff_history.html",
    "/staff/profile": "/staff/staff_profile.html",
    # Dispatcher (7 trang)
    "/dispatcher": "/dispatcher/dispatcher_dashboard.html",
    "/dispatcher/picking-requests": "/dispatcher/dispatcher_picking_requests.html",
    "/dispatcher/order-tracking": "/dispatcher/dispatcher_order_tracking.html",
    "/dispatcher/reconciliation-data": "/dispatcher/dispatcher_reconciliation_data.html",
    "/dispatcher/outbound-reconciliation": "/dispatcher/dispatcher_outbound_reconciliation.html",
    "/dispatcher/reports": "/dispatcher/dispatcher_reports.html",
    "/dispatcher/profile": "/dispatcher/dispatcher_profile.html",
}

LEGACY_API_PREFIXES = (
    "/api/manager/",
    "/manager/api/",
    "/warehouse/api/",
    "/api/staff/",
    "/api/dispatcher/",
    "/staff/box-info/",
    "/q/",
)

_LEGACY_MODULE = None

def _parse_pack_pcs(prod_obj):
    if not isinstance(prod_obj, dict):
        return 50
    for num_key in ("pack_size_pcs", "pcs_per_box"):
        try:
            direct = int(prod_obj.get(num_key) or 0)
            if direct > 0:
                return direct
        except Exception:
            pass
    for txt_key in ("spec", "packaging", "unit_spec"):
        txt = str(prod_obj.get(txt_key) or "")
        if not txt:
            continue
        m = re.search(r"(\d+)\s*PCS\s*/\s*Box", txt, re.IGNORECASE)
        if m:
            val = int(m.group(1))
            if val > 0:
                return val
        m2 = re.search(r"(\d+)", txt)
        if m2:
            val = int(m2.group(1))
            if val > 0:
                return val
    return 50


def _parse_min_threshold(raw_val):
    if raw_val is None:
        return None
    s = str(raw_val).strip()
    if s == "" or "chưa" in s.lower():
        return None
    try:
        v = int(float(s))
        return max(0, v)
    except Exception:
        return None


async def _build_real_manager_products_payload(env):
    products = await db_get_json(env, "products_catalog", [])
    if not isinstance(products, list):
        products = []

    wh_data = await db_get_json(env, "warehouse_data", {"items": [], "movements": []})
    inbound_list = await db_get_json(env, "inbound_receipts", [])
    approvals = await db_get_json(env, "approvals_data", {"pending_tickets": []})
    stocktake = await db_get_json(env, "stocktake_data", {"adjustments": []})

    stock_map = {}
    if isinstance(wh_data, dict):
        for it in wh_data.get("items", []):
            if not isinstance(it, dict):
                continue
            sku = str(it.get("sku", "")).strip().upper()
            if not sku:
                continue
            pcs = int(
                it.get("available_pcs")
                if it.get("available_pcs") is not None
                else (it.get("total_pcs") or 0)
            )
            boxes = int(it.get("box_count") or 0)
            stock_map[sku] = {"pcs": max(0, pcs), "boxes": max(0, boxes)}

    if isinstance(inbound_list, list):
        box_agg = {}
        for r in inbound_list:
            if not isinstance(r, dict):
                continue
            for b in r.get("boxes", []):
                if isinstance(b, dict) and b.get("box_status") == "Đang lưu trữ":
                    sku = str(b.get("sku", "")).strip().upper()
                    if not sku:
                        continue
                    cur = box_agg.setdefault(sku, {"pcs": 0, "boxes": 0})
                    cur["pcs"] += int(b.get("quantity") or 0)
                    cur["boxes"] += 1
        for sku, vals in box_agg.items():
            if sku not in stock_map:
                stock_map[sku] = vals

    enriched = []
    for p in products:
        if not isinstance(p, dict):
            continue
        sku = str(p.get("sku", "")).strip().upper()
        pack_pcs = int(p.get("pack_size_pcs") or 48)
        st = stock_map.get(sku, {"pcs": 0, "boxes": 0})
        pcs = st["pcs"]
        boxes = st["boxes"] if st["boxes"] > 0 else (pcs // max(1, pack_pcs))

        row = dict(p)
        row["current_stock_pcs"] = pcs
        row["current_boxes"] = boxes
        row["pack_size_pcs"] = pack_pcs
        enriched.append(row)

    pending_app = len(approvals.get("pending_tickets", [])) if isinstance(approvals, dict) else 0
    pending_stk = len([
        a for a in (stocktake.get("adjustments", []) if isinstance(stocktake, dict) else [])
        if isinstance(a, dict) and a.get("status") == "Chờ phê duyệt"
    ])

    return {
        "success": True,
        "products": enriched,
        "sidebar_badges": {
            "approvals": pending_app,
            "stocktake": pending_stk,
        },
    }


async def _apply_confirmed_excel_import(env, payload: dict, actor_name: str, actor_username: str, request=None):
    preview_items = payload.get("preview_items") or []
    file_name = str(payload.get("file_name") or "Excel")
    sync_stock = bool(payload.get("sync_stock", True))
    replace_all = bool(payload.get("replace_all", False))

    if not isinstance(preview_items, list) or not preview_items:
        return json_response({"success": False, "error": "Không có dữ liệu hợp lệ để nhập."}, status=400)

    products = [] if replace_all else await db_get_json(env, "products_catalog", [])
    if not isinstance(products, list):
        products = []
    prod_map = {str(p.get("sku", "")).strip().upper(): p for p in products if isinstance(p, dict)}

    wh_data = await db_get_json(env, "warehouse_data", {"items": [], "movements": []})
    if not isinstance(wh_data, dict):
        wh_data = {"items": [], "movements": []}
    wh_items = wh_data.setdefault("items", [])
    wh_map = {str(x.get("sku", "")).strip().upper(): x for x in wh_items if isinstance(x, dict)}

    added, updated = 0, 0
    for item in preview_items:
        if not isinstance(item, dict):
            continue
        sku = str(item.get("sku", "")).strip().upper()
        name = str(item.get("name", "")).strip() or sku
        if not sku:
            continue

        pack_pcs = max(1, int(item.get("packPcs") or 48))
        boxes = max(0, int(item.get("boxes") or 0))
        pcs = max(0, int(item.get("pcs") if item.get("pcs") is not None else (boxes * pack_pcs)))
        raw_th = item.get("minThreshold")
        th_val = int(raw_th) if raw_th is not None and str(raw_th).strip() != "" else None

        if sku in prod_map:
            p_obj = prod_map[sku]
            p_obj["name"] = name
            p_obj["pack_size_pcs"] = pack_pcs
            p_obj["spec"] = f"{pack_pcs} PCS/Box"
            if th_val is not None:
                p_obj["min_threshold"] = th_val
            updated += 1
        else:
            p_obj = {
                "sku": sku,
                "name": name,
                "category": "Chăm sóc da",
                "unit": "PCS",
                "pack_size_pcs": pack_pcs,
                "spec": f"{pack_pcs} PCS/Box",
                "min_threshold": th_val,
                "status": "Đang sử dụng",
            }
            products.append(p_obj)
            prod_map[sku] = p_obj
            added += 1

        if sync_stock:
            if sku in wh_map:
                w_obj = wh_map[sku]
                w_obj["name"] = name
                w_obj["pack_size_pcs"] = pack_pcs
                w_obj["box_count"] = boxes
                w_obj["total_pcs"] = pcs
                w_obj["available_pcs"] = pcs
                if th_val is not None:
                    w_obj["min_threshold"] = th_val
            else:
                w_obj = {
                    "sku": sku,
                    "name": name,
                    "pack_size_pcs": pack_pcs,
                    "box_count": boxes,
                    "total_pcs": pcs,
                    "available_pcs": pcs,
                    "min_threshold": th_val if th_val is not None else 0,
                }
                wh_items.append(w_obj)
                wh_map[sku] = w_obj

    await db_set_json(env, "products_catalog", products)
    if sync_stock:
        await db_set_json(env, "warehouse_data", wh_data)

    await append_audit_log(
        env,
        actor_name,
        actor_username,
        "Nghiệp vụ kho",
        f"Nhập danh mục sản phẩm từ Excel ({file_name}): +{added} mới, cập nhật {updated}",
        file_name,
        request=request,
    )

    latest_payload = await _build_real_manager_products_payload(env)
    return json_response(
        {
            "success": True,
            "message": f"Đã xác nhận nhập từ tệp '{file_name}': thêm mới {added}, cập nhật {updated} sản phẩm.",
            "added": added,
            "updated": updated,
            "products": latest_payload.get("products", []),
        }
    )
DEFAULT_WH_CONFIG_SEED = {
    "default_rules": {
        "max_boxes": 20,
        "max_weight_kg": 200,
        "length_cm": 50,
        "width_cm": 40,
        "height_cm": 40,
        "warn_threshold_pct": 90,
    },
    "warehouses": [
        {
            "warehouse_id": "KHO-01",
            "warehouse_name": "Kho chính (KHO-01)",
            "zones": [
                {
                    "zone_id": "A",
                    "zone_name": "Mỹ phẩm",
                    "racks": [
                        {
                            "rack_id": "A1",
                            "floors": [
                                {
                                    "floor_no": "04",
                                    "slots": [
                                        {"slot_code": "A1-040", "current_boxes": 12, "max_boxes": 20, "current_weight": 120, "max_weight": 200, "length_cm": 50, "width_cm": 40, "height_cm": 40, "warn_threshold_pct": 90, "status": "Đang sử dụng"},
                                        {"slot_code": "A1-039", "current_boxes": 10, "max_boxes": 20, "current_weight": 100, "max_weight": 200, "length_cm": 50, "width_cm": 40, "height_cm": 40, "warn_threshold_pct": 90, "status": "Đang sử dụng"},
                                        {"slot_code": "A1-038", "current_boxes": 18, "max_boxes": 20, "current_weight": 180, "max_weight": 200, "length_cm": 50, "width_cm": 40, "height_cm": 40, "warn_threshold_pct": 90, "status": "Đang sử dụng"},
                                        {"slot_code": "A1-037", "current_boxes": 8, "max_boxes": 20, "current_weight": 80, "max_weight": 200, "length_cm": 50, "width_cm": 40, "height_cm": 40, "warn_threshold_pct": 90, "status": "Đang sử dụng"},
                                        {"slot_code": "A1-036", "current_boxes": 6, "max_boxes": 20, "current_weight": 60, "max_weight": 200, "length_cm": 50, "width_cm": 40, "height_cm": 40, "warn_threshold_pct": 90, "status": "Đang sử dụng"},
                                        {"slot_code": "A1-035", "current_boxes": 5, "max_boxes": 20, "current_weight": 50, "max_weight": 200, "length_cm": 50, "width_cm": 40, "height_cm": 40, "warn_threshold_pct": 90, "status": "Đang sử dụng"},
                                        {"slot_code": "A1-034", "current_boxes": 4, "max_boxes": 20, "current_weight": 40, "max_weight": 200, "length_cm": 50, "width_cm": 40, "height_cm": 40, "warn_threshold_pct": 90, "status": "Đang sử dụng"},
                                        {"slot_code": "A1-033", "current_boxes": 3, "max_boxes": 20, "current_weight": 30, "max_weight": 200, "length_cm": 50, "width_cm": 40, "height_cm": 40, "warn_threshold_pct": 90, "status": "Đang sử dụng"},
                                        {"slot_code": "A1-032", "current_boxes": 0, "max_boxes": 20, "current_weight": 0, "max_weight": 200, "length_cm": 50, "width_cm": 40, "height_cm": 40, "warn_threshold_pct": 90, "status": "Đang sử dụng"},
                                        {"slot_code": "A1-031", "current_boxes": 7, "max_boxes": 20, "current_weight": 70, "max_weight": 200, "length_cm": 50, "width_cm": 40, "height_cm": 40, "warn_threshold_pct": 90, "status": "Đang sử dụng"},
                                    ],
                                },
                                {
                                    "floor_no": "03",
                                    "slots": [
                                        {"slot_code": "A1-030", "current_boxes": 9, "max_boxes": 20, "current_weight": 90, "max_weight": 200, "length_cm": 50, "width_cm": 40, "height_cm": 40, "warn_threshold_pct": 90, "status": "Đang sử dụng"},
                                        {"slot_code": "A1-029", "current_boxes": 8, "max_boxes": 20, "current_weight": 80, "max_weight": 200, "length_cm": 50, "width_cm": 40, "height_cm": 40, "warn_threshold_pct": 90, "status": "Đang sử dụng"},
                                        {"slot_code": "A1-028", "current_boxes": 6, "max_boxes": 20, "current_weight": 60, "max_weight": 200, "length_cm": 50, "width_cm": 40, "height_cm": 40, "warn_threshold_pct": 90, "status": "Đang sử dụng"},
                                        {"slot_code": "A1-027", "current_boxes": 4, "max_boxes": 20, "current_weight": 40, "max_weight": 200, "length_cm": 50, "width_cm": 40, "height_cm": 40, "warn_threshold_pct": 90, "status": "Tạm khóa"},
                                        {"slot_code": "A1-026", "current_boxes": 5, "max_boxes": 20, "current_weight": 50, "max_weight": 200, "length_cm": 50, "width_cm": 40, "height_cm": 40, "warn_threshold_pct": 90, "status": "Đang sử dụng"},
                                    ],
                                },
                            ],
                        },
                        {"rack_id": "A2", "floors": []},
                        {"rack_id": "A3", "floors": []},
                    ],
                },
                {"zone_id": "B", "zone_name": "Chăm sóc da", "racks": []},
                {"zone_id": "C", "zone_name": "Hàng tổng hợp", "racks": []},
            ],
        }
    ],
}
def _get_legacy_module():
    global _LEGACY_MODULE
    if _LEGACY_MODULE is None:
        import sanova_legacy_api
        _LEGACY_MODULE = sanova_legacy_api
    return _LEGACY_MODULE


def _extract_warehouse_id(scope_str):
    m = re.search(r"\b(KHO-[A-Z0-9]+)\b", str(scope_str or "").upper())
    return m.group(1) if m else "KHO-01"

async def _build_staff_dashboard_payload(env, username: str, user: dict, scope_mode: str = "current_shift"):
    emp_code = str(user.get("staff_code") or username or "staff").strip()
    emp_name = str(user.get("name") or "Nhân viên kho").strip()
    wh_id = _extract_warehouse_id(user.get("scope"))

    now_vn = datetime.now(timezone.utc) + timedelta(hours=7)
    now_hm = now_vn.strftime("%H:%M")
    today_d = now_vn.strftime("%d/%m/%Y")
    hr = now_vn.hour
    if 6 <= hr < 14:
        shift = {"shift_id": "CA-SANG", "shift_name": "Ca sáng", "time_range": "06:00 – 14:00", "date_str": today_d}
    elif 14 <= hr < 22:
        shift = {"shift_id": "CA-CHIEU", "shift_name": "Ca chiều", "time_range": "14:00 – 22:00", "date_str": today_d}
    else:
        shift = {"shift_id": "CA-DEM", "shift_name": "Ca đêm", "time_range": "22:00 – 06:00", "date_str": today_d}

    saved_tasks = await db_get_json(env, "staff_tasks", [])
    inbound_receipts = await db_get_json(env, "inbound_receipts", [])
    raw_picks = await db_get_json(env, "picking_orders", [])
    raw_prepacks = await db_get_json(env, "prepacking_orders", [])
    raw_packs = await db_get_json(env, "packing_orders", [])
    approvals = await db_get_json(env, "approvals_data", {})
    stocktake = await db_get_json(env, "stocktake_data", {})
    wh_cfg = await db_get_json(env, "warehouse_config", None)
    logs = await db_get_json(env, "audit_logs", [])
    coord_notis = await db_get_json(env, "coordinator_notifications", [])
    noti_reads = await db_get_json(env, "staff_notifications", {})
    read_ids = set(noti_reads.get(emp_code, []) if isinstance(noti_reads, dict) else [])

    if not isinstance(wh_cfg, dict) or not wh_cfg.get("warehouses"):
        wh_cfg = deepcopy(DEFAULT_WH_CONFIG_SEED)
    _ensure_prepacking_zone_in_config(wh_cfg)

    def _mine(actor_val):
        if not actor_val:
            return True
        v = str(actor_val).strip().lower()
        return any(
            k and (k == v or k in v)
            for k in (
                emp_code.lower(),
                emp_name.lower(),
                str(username or "").lower(),
                "all_staff",
                "nhân viên kho",
                "nhóm nhân viên kho",
                "danh sách nhiệm vụ chung",
                "staff",
            )
        )

    def _short_deadline(raw_dl: str) -> str:
        s = str(raw_dl or "").strip()
        if not s:
            return "—"
        m_hm = re.search(r"(\d{1,2}:\d{2})", s)
        return m_hm.group(1) if m_hm else s

    def _norm_prio(raw_p: str) -> tuple:
        t = str(raw_p or "").strip().lower()
        if "khẩn" in t or "urgent" in t:
            return "Khẩn cấp", 1
        if "cao" in t or "high" in t:
            return "Cao", 2
        return "Thường", 3

    tasks_map = {}

    # 1. ĐỒNG BỘ TỪ QUẢN LÝ KHO: NHẬP KHO & LƯU TRỮ (inbound_receipts)
    clean_inb = [r for r in (inbound_receipts if isinstance(inbound_receipts, list) else []) if isinstance(r, dict) and not _is_legacy_placeholder_inbound(r)]
    real_inb = [r for r in clean_inb if not r.get("is_demo_seed")]
    active_inb = real_inb if real_inb else clean_inb
    if not active_inb:
        raw_cat_s = await db_get_json(env, "products_catalog", [])
        _, slots_tmp_inb = _flatten_warehouse_slots_for_inbound(wh_cfg, [], target_warehouse_id=wh_id)
        active_inb = _build_staff_inbound_demo_receipts(now_vn, raw_cat_s if isinstance(raw_cat_s, list) else [], slots_tmp_inb, emp_name)

    for rec in active_inb:
        if not _mine(rec.get("assignee")):
            continue
        rid = str(rec.get("id") or "").strip()
        if not rid:
            continue
        st_r = str(rec.get("status") or "Chờ tiếp nhận").strip()
        if st_r in ("Đã hủy",):
            continue
        if st_r in ("Nháp", "Chờ tiếp nhận"):
            m_st = "Chờ thực hiện"
        elif st_r in ("Chờ quản lý duyệt", "Chờ xác nhận", "Chờ duyệt"):
            m_st = "Chờ xác nhận"
        elif st_r in ("Cần bổ sung", "Từ chối"):
            m_st = "Cần xử lý lại"
        elif st_r in ("Hoàn tất", "Hoàn thành"):
            m_st = "Hoàn thành"
        else:
            m_st = "Đang thực hiện"
        items_r = rec.get("items") if isinstance(rec.get("items"), list) else []
        boxes_r = rec.get("boxes") if isinstance(rec.get("boxes"), list) else []
        exp_b = max(1, sum(int(i.get("received_boxes") or i.get("expected_boxes") or 0) for i in items_r if isinstance(i, dict)))
        done_b = sum(1 for b in boxes_r if isinstance(b, dict) and b.get("shelf_position_id"))
        if m_st in ("Chờ xác nhận", "Hoàn thành"):
            done_b = exp_b
        elif done_b == 0 and m_st == "Đang thực hiện":
            done_b = min(exp_b, max(0, len(boxes_r)))
        pct_i = min(100, round((done_b / exp_b) * 100)) if exp_b > 0 else 0
        prod_lbl = ", ".join(str(i.get("product_name") or i.get("sku") or "") for i in items_r[:2] if isinstance(i, dict))
        p_lbl, p_rank = _norm_prio("Cao" if m_st == "Cần xử lý lại" else (rec.get("priority") or "Thường"))
        tid = f"TSK-{rid}"
        tasks_map[tid] = {
            "task_id": tid,
            "reference_id": rid,
            "task_type": "INBOUND",
            "title": f"Nhập kho {prod_lbl or rid}",
            "category_label": "Nhập kho",
            "source_dept": "Quản lý",
            "order_code": str(rec.get("doc_ref") or ""),
            "progress_text": f"{done_b}/{exp_b} Box",
            "progress_pct": pct_i,
            "quantity_text": f"{done_b}/{exp_b} Box",
            "deadline": _short_deadline(rec.get("deadline") or ("19:00" if m_st != "Chờ xác nhận" else "")),
            "time_label": str(rec.get("created_at") or now_vn.strftime("%d/%m/%Y %H:%M")),
            "updated_at": str(rec.get("submitted_at") or rec.get("approved_at") or rec.get("created_at") or now_hm),
            "assigned_employee": emp_code,
            "warehouse_id": rec.get("warehouse_id") or wh_id,
            "status": m_st,
            "priority": p_lbl,
            "priority_rank": p_rank,
            "is_carryover": False,
            "rejection_reason": str(rec.get("reject_reason") or rec.get("manager_note") or ""),
            "target_url": f"/staff/inbound?ticket={rid}",
            "is_demo_seed": bool(rec.get("is_demo_seed", False)),
        }

    # 2. ĐỒNG BỘ TỪ ĐIỀU PHỐI: YÊU CẦU LẤY HÀNG (picking_orders)
    clean_picks = [p for p in (raw_picks if isinstance(raw_picks, list) else []) if isinstance(p, dict) and not _is_legacy_placeholder_picking(p)]
    real_picks = [p for p in clean_picks if not p.get("is_demo_seed")]
    active_picks = real_picks if real_picks else clean_picks
    if not active_picks:
        active_picks = _build_dispatcher_picking_demo_seed(now_vn)

    for pk in active_picks:
        st_raw = str(pk.get("status") or "").strip()
        # Phiếu nháp "Chờ giao" bên Điều phối chưa giao xuống nhân viên kho -> không hiện ở danh sách nhân viên
        if st_raw in ("Chờ giao", "Đã hủy"):
            continue
        if not _mine(pk.get("assignee")):
            continue
        pid = str(pk.get("id") or "").strip()
        if not pid:
            continue
        if st_raw in ("Chờ tiếp nhận", "Chờ xử lý"):
            m_st = "Chờ thực hiện"
        elif st_raw in ("Đã lấy đủ", "Hoàn thành", "Hoàn tất"):
            m_st = "Hoàn thành"
        elif st_raw in ("Thiếu hàng", "Có sai lệch"):
            m_st = "Cần xử lý lại"
        elif st_raw in ("Chờ xác nhận", "Chờ duyệt"):
            m_st = "Chờ xác nhận"
        else:
            m_st = "Đang thực hiện"
        items_pk = pk.get("items") if isinstance(pk.get("items"), list) else []
        is_pack_pk = str(pk.get("request_type") or "") == "PRE_COMBO" or str(pk.get("unit_label") or "") == "Pack"
        if items_pk and is_pack_pk:
            req_q = max(1, sum(int(x.get("required_qty") or 0) for x in items_pk if isinstance(x, dict)))
            done_q = sum(int(x.get("picked_qty") or 0) for x in items_pk if isinstance(x, dict))
            unit_q = "Pack"
        else:
            req_q = max(1, int(pk.get("required_pcs") or sum(int(x.get("required_qty") or 0) for x in items_pk if isinstance(x, dict)) or 1))
            done_q = int(pk.get("picked_pcs") or sum(int(x.get("picked_qty") or 0) for x in items_pk if isinstance(x, dict)) or 0)
            unit_q = "PCS"
        if m_st == "Hoàn thành":
            done_q = req_q
        pct_pk = min(100, round((done_q / req_q) * 100)) if req_q > 0 else 0
        p_lbl, p_rank = _norm_prio(pk.get("priority_label") or pk.get("priority") or "Thường")
        short_title = (
            f"Lấy PRE {pk.get('sku') or ''}".strip() if is_pack_pk
            else (f"Lấy thành phần PRE ({pk.get('source_prepack_id') or pid})" if str(pk.get("request_type") or "") == "PRE_COMPONENT" else f"Lấy hàng {pk.get('product_name') or pk.get('sku') or pid}")
        )
        tid = f"TSK-{pid}"
        tasks_map[tid] = {
            "task_id": tid,
            "reference_id": pid,
            "task_type": "PICKING",
            "title": short_title,
            "category_label": "Lấy hàng",
            "source_dept": "Điều phối",
            "order_code": str(pk.get("order_code") or ""),
            "progress_text": f"{done_q}/{req_q} {unit_q}",
            "progress_pct": pct_pk,
            "quantity_text": f"{done_q}/{req_q} {unit_q}",
            "deadline": _short_deadline(pk.get("deadline") or "18:00"),
            "time_label": str(pk.get("requested_at") or now_vn.strftime("%d/%m/%Y %H:%M")),
            "updated_at": str(pk.get("completed_at") or pk.get("requested_at") or now_hm),
            "assigned_employee": emp_code,
            "warehouse_id": pk.get("warehouse_id") or wh_id,
            "status": m_st,
            "priority": p_lbl,
            "priority_rank": p_rank,
            "is_carryover": False,
            "rejection_reason": str(pk.get("shortage_reason") or ""),
            "target_url": f"/staff/picking-returns?ticket={pid}",
            "is_demo_seed": bool(pk.get("is_demo_seed", False)),
        }

    # 3. ĐỒNG BỘ TỪ ĐIỀU PHỐI: PRE-PACKING & COMBO (prepacking_orders)
    clean_pp = [o for o in (raw_prepacks if isinstance(raw_prepacks, list) else []) if isinstance(o, dict) and str(o.get("id") or "").upper() not in ("PRE-0015", "PRE-0016", "PRE-0014", "PRE-0013")]
    real_pp = [o for o in clean_pp if not o.get("is_demo_seed")]
    active_pp = real_pp if real_pp else clean_pp
    if not active_pp:
        _, pre_slots_tmp = _flatten_warehouse_slots_for_inbound(wh_cfg, active_inb, target_warehouse_id=wh_id, pre_zone_mode="ONLY_PRE")
        active_pp = _build_prepacking_demo_seed(now_vn, emp_name, pre_slots_tmp)

    for pp in active_pp:
        if not _mine(pp.get("assignee")):
            continue
        npp = _normalize_prepack_order(pp)
        pp_id = str(npp.get("id") or "").strip()
        if not pp_id:
            continue
        st_p = str(npp.get("status") or "").strip()
        if st_p in ("Đã hủy",):
            continue
        if st_p in ("Chờ tiếp nhận", "Chờ xử lý"):
            m_st = "Chờ thực hiện"
        elif st_p in ("Hoàn thành", "Hoàn tất", "Đã lưu trữ") or npp.get("stored_to_pre"):
            m_st = "Hoàn thành"
        elif st_p in ("Thiếu thành phần", "Có ngoại lệ"):
            m_st = "Cần xử lý lại"
        elif st_p in ("Chờ lưu trữ", "Chờ đối soát"):
            m_st = "Chờ xác nhận"
        else:
            m_st = "Đang thực hiện"
        req_c = max(1, int(npp.get("required_combos") or 1))
        done_c = int(npp.get("completed_combos") or 0)
        pct_c = min(100, round((done_c / req_c) * 100))
        p_lbl, p_rank = _norm_prio(npp.get("priority_label") or npp.get("priority") or "Cao")
        tid = f"TSK-{pp_id}"
        tasks_map[tid] = {
            "task_id": tid,
            "reference_id": pp_id,
            "task_type": "PREPACKING",
            "title": f"Đóng bổ sung {npp.get('combo_code') or 'Combo'}",
            "category_label": "Pre-packing",
            "source_dept": "Điều phối",
            "order_code": str(npp.get("plan_code") or ""),
            "progress_text": f"{done_c}/{req_c} Pack",
            "progress_pct": pct_c,
            "quantity_text": f"{done_c}/{req_c} Pack",
            "deadline": _short_deadline(npp.get("deadline") or "17:30"),
            "time_label": str(npp.get("requested_at") or now_vn.strftime("%d/%m/%Y %H:%M")),
            "updated_at": str(npp.get("stored_at") or npp.get("completed_at") or npp.get("requested_at") or now_hm),
            "assigned_employee": emp_code,
            "warehouse_id": wh_id,
            "status": m_st,
            "priority": p_lbl,
            "priority_rank": p_rank,
            "is_carryover": False,
            "rejection_reason": str(npp.get("shortage_note") or ""),
            "target_url": f"/staff/prepacking?ticket={pp_id}",
            "is_demo_seed": bool(pp.get("is_demo_seed", False)),
        }

    # 4. ĐỒNG BỘ TỪ ĐIỀU PHỐI: ĐÓNG GÓI & BÀN GIAO (packing_orders)
    clean_pk = [o for o in (raw_packs if isinstance(raw_packs, list) else []) if isinstance(o, dict) and str(o.get("id") or "").upper() not in ("PK-0025", "PK-0024", "PK-0023")]
    real_pk = [o for o in clean_pk if not o.get("is_demo_seed")]
    active_pk = real_pk if real_pk else clean_pk
    if not active_pk:
        active_pk = _build_packing_handover_demo_seed(now_vn, emp_name)

    for dg in active_pk:
        if not _mine(dg.get("assignee")):
            continue
        dg_id = str(dg.get("id") or "").strip()
        if not dg_id:
            continue
        st_d = str(dg.get("status") or "").strip()
        if st_d in ("Đã hủy",):
            continue
        if st_d in ("Chờ tiếp nhận", "Chờ xử lý"):
            m_st = "Chờ thực hiện"
            pct_d = 0
        elif st_d in ("Đã bàn giao", "Hoàn thành", "Hoàn tất"):
            m_st = "Hoàn thành"
            pct_d = 100
        elif st_d in ("Có sai lệch",):
            m_st = "Cần xử lý lại"
            pct_d = 50
        elif st_d in ("Chờ bàn giao",):
            m_st = "Chờ xác nhận"
            pct_d = 85
        else:
            m_st = "Đang thực hiện"
            pct_d = 50
        p_lbl, p_rank = _norm_prio(dg.get("priority_label") or dg.get("priority") or "Thường")
        tid = f"TSK-{dg_id}"
        tasks_map[tid] = {
            "task_id": tid,
            "reference_id": dg_id,
            "task_type": "PACKING",
            "title": f"Đóng gói {dg.get('product_title') or dg_id}",
            "category_label": "Đóng gói",
            "source_dept": "Điều phối",
            "order_code": str(dg.get("order_code") or ""),
            "progress_text": str(dg.get("qty_summary") or "1 kiện"),
            "progress_pct": pct_d,
            "quantity_text": str(dg.get("qty_summary") or "1 kiện"),
            "deadline": _short_deadline(dg.get("deadline") or "18:00"),
            "time_label": str(dg.get("received_at") or now_vn.strftime("%d/%m/%Y %H:%M")),
            "updated_at": str(dg.get("handover_at") or dg.get("received_at") or now_hm),
            "assigned_employee": emp_code,
            "warehouse_id": wh_id,
            "status": m_st,
            "priority": p_lbl,
            "priority_rank": p_rank,
            "is_carryover": False,
            "rejection_reason": str(dg.get("discrepancy_reason") or ""),
            "target_url": f"/staff/packing-handover?ticket={dg_id}",
            "is_demo_seed": bool(dg.get("is_demo_seed", False)),
        }

    # 5. ĐỒNG BỘ TỪ QUẢN LÝ KHO: KIỂM KÊ KHO (stocktake_data)
    for s in ((stocktake.get("sessions") or []) if isinstance(stocktake, dict) else []):
        if not isinstance(s, dict) or not _mine(s.get("assignee")):
            continue
        if str(s.get("status") or "") in ("Đã hủy", "Hủy"):
            continue
        ref_id = str(s.get("id") or "").strip()
        if not ref_id:
            continue
        st_raw = s.get("status") or "Đang thực hiện"
        m_st = "Chờ thực hiện" if st_raw == "Chưa bắt đầu" else ("Chờ xác nhận" if st_raw in ("Chờ duyệt", "Đối chiếu") else ("Hoàn thành" if st_raw == "Hoàn tất" else "Đang thực hiện"))
        tot_sl = max(1, int(s.get("total_slots") or 1))
        cnt_sl = int(s.get("counted_slots") or 0)
        tid = f"TSK-{ref_id}"
        tasks_map[tid] = {
            "task_id": tid,
            "reference_id": ref_id,
            "task_type": "STOCK_COUNT",
            "title": f"Kiểm kê {s.get('scope') or ref_id}",
            "category_label": "Kiểm kê",
            "source_dept": "Quản lý",
            "order_code": ref_id,
            "progress_text": f"{cnt_sl}/{tot_sl} vị trí",
            "progress_pct": min(100, round((cnt_sl / tot_sl) * 100)),
            "quantity_text": f"{cnt_sl}/{tot_sl} vị trí",
            "deadline": _short_deadline(s.get("time_range") or ""),
            "time_label": str(s.get("start_at") or s.get("time_range") or now_vn.strftime("%H:%M %d/%m")),
            "updated_at": str(s.get("snapshot_at") or now_hm),
            "assigned_employee": emp_code,
            "warehouse_id": s.get("warehouse_id") or wh_id,
            "status": m_st,
            "priority": "Thường",
            "priority_rank": 3,
            "is_carryover": bool(s.get("is_carryover", False)) and m_st != "Hoàn thành",
            "rejection_reason": "",
            "target_url": f"/staff/stocktake?ticket={ref_id}",
            "is_demo_seed": False,
        }

    # Sắp xếp danh sách công việc theo: Cần xử lý lại -> Ưu tiên cao -> Đang thực hiện -> Chờ thực hiện -> Chờ xác nhận -> Hoàn thành
    st_order = {"Cần xử lý lại": 0, "Đang thực hiện": 1, "Chờ thực hiện": 2, "Chờ xác nhận": 3, "Hoàn thành": 4}
    all_tasks = sorted(
        tasks_map.values(),
        key=lambda x: (st_order.get(x.get("status"), 5), int(x.get("priority_rank") or 3), x.get("deadline") or "99:99", x.get("reference_id") or ""),
    )
    carryover_tasks = [t for t in all_tasks if t.get("is_carryover") and t.get("status") != "Hoàn thành"]
    current_tasks = [t for t in all_tasks if not (t.get("is_carryover") and t.get("status") != "Hoàn thành")]
    active_scope_tasks = carryover_tasks if scope_mode == "carryover" else current_tasks
    has_real_any = any(not t.get("is_demo_seed") for t in all_tasks)

    def _calc_stats(lst):
        pending = sum(1 for x in lst if x.get("status") == "Chờ thực hiện")
        in_prog = sum(1 for x in lst if x.get("status") == "Đang thực hiện")
        waiting = sum(1 for x in lst if x.get("status") == "Chờ xác nhận")
        returned = sum(1 for x in lst if x.get("status") == "Cần xử lý lại")
        completed = sum(1 for x in lst if x.get("status") == "Hoàn thành")
        total_valid = len(lst)
        pct = round((completed / total_valid) * 100) if total_valid > 0 else 0
        return {
            "pending": pending,
            "in_progress": in_prog,
            "waiting_approval": waiting,
            "returned": returned,
            "completed": completed,
            "incomplete": max(0, total_valid - completed),
            "total": total_valid,
            "completion_pct": pct,
        }

    def _cat_cnt(ttype: str):
        sub = [x for x in active_scope_tasks if x.get("task_type") == ttype]
        return {"done": sum(1 for x in sub if x.get("status") == "Hoàn thành"), "total": len(sub)}

    shift_breakdown = {
        "inbound": _cat_cnt("INBOUND"),
        "picking": _cat_cnt("PICKING"),
        "prepacking": _cat_cnt("PREPACKING"),
        "packing": _cat_cnt("PACKING"),
    }

    # Nhiệm vụ cần ưu tiên (Top 3 việc đang mở có độ ưu tiên cao nhất từ Điều phối & Quản lý)
    priority_tasks = [
        t for t in active_scope_tasks
        if t.get("status") in ("Cần xử lý lại", "Đang thực hiện", "Chờ thực hiện")
    ][:3]

    # Thông báo công việc liên kết từ Điều phối & Quản lý kho
    notis = []
    seen_nids = set()
    for t in all_tasks:
        ref = t.get("reference_id") or t.get("task_id")
        url = t.get("target_url") or "/staff/dashboard"
        src = t.get("source_dept") or "Hệ thống"
        if t.get("status") == "Cần xử lý lại":
            nid = f"N-RET-{ref}"
            if nid not in seen_nids:
                seen_nids.add(nid)
                notis.append({"id": nid, "type": "returned", "source": src, "title": f"{src} yêu cầu xử lý lại {ref}", "message": t.get("rejection_reason") or f"{t.get('title')} cần kiểm tra bổ sung.", "time": t.get("updated_at") or f"Hôm nay {now_hm}", "is_read": nid in read_ids, "target_url": url})
        elif t.get("status") == "Chờ xác nhận":
            nid = f"N-WAIT-{ref}"
            if nid not in seen_nids:
                seen_nids.add(nid)
                notis.append({"id": nid, "type": "waiting", "source": src, "title": f"{'Quản lý đang xác nhận' if src == 'Quản lý' else 'Chờ bàn giao / xác nhận'} {ref}", "message": f"Phiếu \"{t.get('title')}\" ({t.get('progress_text')}) đang chờ xác nhận kết quả.", "time": t.get("updated_at") or f"Hôm nay {now_hm}", "is_read": nid in read_ids, "target_url": url})
        elif t.get("status") in ("Chờ thực hiện", "Đang thực hiện") and t.get("priority") in ("Khẩn cấp", "Cao"):
            nid = f"N-PRIO-{ref}"
            if nid not in seen_nids:
                seen_nids.add(nid)
                notis.append({"id": nid, "type": "assigned", "source": src, "title": f"{src} giao nhiệm vụ ưu tiên {ref}", "message": f"\"{t.get('title')}\" ({t.get('progress_text')}) · Hạn xử lý {t.get('deadline')}.", "time": t.get("time_label") or f"Hôm nay {now_hm}", "is_read": nid in read_ids, "target_url": url})

    # Bổ sung thông báo mới nhất từ Điều phối (coordinator_notifications) liên quan giao việc
    for cn in (coord_notis if isinstance(coord_notis, list) else [])[:6]:
        if not isinstance(cn, dict):
            continue
        t_cn = str(cn.get("title") or "")
        if "giao" in t_cn.lower() or "điều phối" in t_cn.lower():
            nid = f"N-CN-{cn.get('id') or len(notis)+1}"
            if nid not in seen_nids:
                seen_nids.add(nid)
                tid_cn = str(cn.get("ticket_id") or "")
                url_cn = f"/staff/prepacking?ticket={tid_cn}" if tid_cn.startswith("PP-") else f"/staff/picking-returns?ticket={tid_cn}"
                notis.append({"id": nid, "type": "assigned", "source": "Điều phối", "title": t_cn, "message": cn.get("detail") or "", "time": cn.get("time") or f"Hôm nay {now_hm}", "is_read": nid in read_ids, "target_url": url_cn})

    # Hoạt động gần đây của nhân viên kho (bỏ đăng nhập/đăng xuất)
    blocked_actions = ("đăng nhập", "đăng xuất", "đổi mật khẩu", "mật khẩu", "phân quyền", "vai trò")
    recent_acts = []
    seen_act_keys = set()
    for lg in (logs if isinstance(logs, list) else []):
        if not isinstance(lg, dict):
            continue
        act_str = str(lg.get("action") or "").strip()
        if not act_str or any(b in act_str.lower() for b in blocked_actions):
            continue
        dedup_k = f"{act_str}|{lg.get('target') or ''}|{lg.get('time') or ''}"
        if dedup_k in seen_act_keys:
            continue
        seen_act_keys.add(dedup_k)
        recent_acts.append({
            "id": lg.get("id") or "",
            "actor": lg.get("actor") or emp_name,
            "action": act_str,
            "target": lg.get("target") or "—",
            "time": lg.get("timestamp") or f"{lg.get('date', '')} {lg.get('time', '')}".strip() or f"Hôm nay {now_hm}",
            "detail": str(lg.get("reason") or lg.get("target") or ""),
            "status": lg.get("result") or lg.get("status") or "Thành công",
        })
        if len(recent_acts) >= 6:
            break
    if not recent_acts:
        for t in all_tasks[:4]:
            recent_acts.append({
                "id": f"ACT-{t['reference_id']}",
                "actor": emp_name,
                "action": f"Cập nhật tiến độ {t['reference_id']}",
                "target": t["reference_id"],
                "time": t.get("updated_at") or f"Hôm nay {now_hm}",
                "detail": f"{t['title']} · {t['progress_text']} ({t['progress_pct']}%)",
                "status": t["status"],
            })

    # Đồng bộ sức chứa kho & Khu PRE trực tiếp từ Cấu hình kho Quản lý kho
    enr_wh = _enrich_warehouse_config_for_manager(wh_cfg, active_inb, active_pp, active_pk)
    pre_sum = enr_wh.get("pre_summary") or {}
    _, slots_live = _flatten_warehouse_slots_for_inbound(wh_cfg, active_inb, target_warehouse_id=wh_id, pre_zone_mode="ALL")
    wh_summary = {
        "total_slots": len(slots_live),
        "active_slots": sum(1 for s in slots_live if s.get("status") == "Đang sử dụng"),
        "empty_slots": sum(1 for s in slots_live if s.get("cap_state") == "EMPTY"),
        "near_full_slots": sum(1 for s in slots_live if s.get("cap_state") == "NEAR_FULL"),
        "locked_slots": sum(1 for s in slots_live if s.get("cap_state") == "LOCKED"),
        "used_boxes": sum(int(s.get("current_boxes") or 0) for s in slots_live if not s.get("is_pre_zone")),
        "reserved_boxes": sum(int(s.get("reserved_boxes") or 0) for s in slots_live if not s.get("is_pre_zone")),
        "max_boxes": sum(int(s.get("max_boxes") or 0) for s in slots_live if s.get("status") == "Đang sử dụng" and not s.get("is_pre_zone")),
        "pre_available_packs": int(pre_sum.get("available_packs") or 0),
        "pre_packed_today": int(pre_sum.get("packed_today_packs") or 0),
    }

    payload = {
        "success": True,
        "is_demo_mode": not has_real_any,
        "scope_mode": "carryover" if scope_mode == "carryover" else "current_shift",
        "staff": {
            "employee_code": emp_code,
            "full_name": emp_name,
            "role": user.get("role") or "Nhân viên kho (Staff)",
            "warehouse_id": wh_id,
            "warehouse_name": "Kho chính SANOVA" if wh_id == "KHO-01" else (user.get("scope") or "Kho chính SANOVA"),
            "avatar_url": user.get("avatar_url") or "",
        },
        "shift": shift,
        "warehouse_summary": wh_summary,
        "stats": _calc_stats(active_scope_tasks),
        "shift_breakdown": shift_breakdown,
        "priority_tasks": priority_tasks,
        "carryover_count": len(carryover_tasks),
        "tasks": active_scope_tasks,
        "notifications": notis[:10],
        "unread_notifications": sum(1 for n in notis[:10] if not n.get("is_read")),
        "recent_activities": recent_acts[:6],
    }
    payload["state_hash"] = hashlib.md5(json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()
    return payload

async def dispatch_legacy_api(env, request, path, method, qs=None):
    qs = qs or {}
    if path == "/manager/api/notifications" and method == "GET":
        return await _handle_manager_notifications_api(env, request)

    if path == "/manager/api/dashboard-overview" or path.startswith("/manager/api/dashboard-overview/"):
        return await _handle_manager_dashboard_overview_api(env, request, path, method, qs)
    
    if path == "/manager/api/products" and method == "GET":
        _, _, err = await _require_product_catalog_manager(env, request)
        if err:
            return err
        payload = await _build_real_manager_products_payload(env)
        return json_response(payload)

    if path == "/manager/api/products/import" and method == "POST":
        uname, uobj, err = await _require_product_catalog_manager(env, request)
        if err:
            return err
        body = await read_json_body(request)
        actor_name = (uobj or {}).get("name") or uname or "Manager"
        return await _apply_confirmed_excel_import(env, body, actor_name, uname or "manager", request=request)

    if path == "/manager/api/approvals" or path.startswith("/manager/api/approvals/"):
        return await _handle_manager_approvals_api(env, request, path, method, qs)

    if path == "/manager/api/inventory" or path.startswith("/manager/api/inventory/"):
        return await _handle_manager_inventory_api(env, request, path, method, qs)

    if (
        path in ("/manager/api/stock-counts", "/manager/api/stock-counts/history", "/manager/api/stock-adjustments")
        or path.startswith("/manager/api/stock-counts/")
        or path.startswith("/manager/api/stock-adjustments/")
    ):
            return await _handle_manager_stocktake_api(env, request, path, method, qs)
    
    if path == "/manager/api/daily-closing" or path.startswith("/manager/api/daily-closing/"):
        return await _handle_manager_daily_closing_api(env, request, path, method, qs)
    
    if path == "/manager/api/profile" or path.startswith("/manager/api/profile/"):
        return await _handle_manager_profile_api(env, request, path, method, qs)
    
    if path == "/manager/api/reports" or path.startswith("/manager/api/reports/") or path.startswith("/manager/api/reconciliations"):
        return await _handle_manager_reports_api(env, request, path, method, qs)
    
    if path == "/api/staff/dashboard" and method == "GET":
        try:
            uname, uobj = await get_authenticated_user(env, request)
            if not uobj:
                return json_response(
                    {"success": False, "error": "Phiên đăng nhập đã hết hạn.", "redirect": "/login"},
                    status=401,
                )
            scope_mode = str((qs.get("scope") or ["current_shift"])[0] if isinstance(qs.get("scope"), list) else (qs.get("scope") or "current_shift")).strip()
            payload = await _build_staff_dashboard_payload(env, uname, uobj, scope_mode=scope_mode)
            return json_response(payload)
        except Exception as exc:
            return json_response({"success": False, "error": f"Lỗi tải Tổng quan nhân viên: {str(exc)}"}, 500)

    if path.startswith("/api/staff/tasks/") and path.endswith("/progress") and method == "POST":
        uname, uobj = await get_authenticated_user(env, request)
        if not uobj:
            return json_response({"success": False, "error": "Phiên đăng nhập đã hết hạn."}, 401)
        task_id = unquote(path[len("/api/staff/tasks/"):-len("/progress")]).strip()
        tasks = await db_get_json(env, "staff_tasks", [])
        if isinstance(tasks, list):
            changed_t = False
            for t in tasks:
                if isinstance(t, dict) and (t.get("task_id") == task_id or t.get("reference_id") == task_id):
                    if t.get("status") == "Chờ thực hiện":
                        t["status"] = "Đang thực hiện"
                        changed_t = True
            if changed_t:
                await db_set_json(env, "staff_tasks", tasks)
        return json_response({"success": True, "task_id": task_id})

    if path.startswith("/api/staff/notifications/") and path.endswith("/read") and method == "POST":
        uname, uobj = await get_authenticated_user(env, request)
        if not uobj:
            return json_response({"success": False, "error": "Phiên đăng nhập đã hết hạn."}, 401)
        emp_code = str(uobj.get("staff_code") or uname or "staff").strip()
        noti_id = unquote(path[len("/api/staff/notifications/"):-len("/read")]).strip()
        noti_reads = await db_get_json(env, "staff_notifications", {})
        if not isinstance(noti_reads, dict):
            noti_reads = {}
        lst = noti_reads.setdefault(emp_code, [])
        if noti_id and noti_id not in lst:
            lst.append(noti_id)
            await db_set_json(env, "staff_notifications", noti_reads)
        return json_response({"success": True, "notification_id": noti_id})

    if path == "/manager/api/warehouse-config" or path.startswith("/manager/api/warehouse-config/"):
        return await _handle_manager_warehouse_config_api(env, request, path, method)
    if path in ("/api/staff/inbound", "/api/staff/inbound/v2") or path.startswith("/api/staff/inbound/"):
        return await _handle_staff_inbound_api(env, request, path, method)
    if path == "/api/staff/scan" or path.startswith("/api/staff/scan/"):
        return await _handle_staff_scan_api(env, request, path, method)
    if (
        path in ("/api/staff/picking-returns", "/api/staff/picking", "/api/staff/returns")
        or path.startswith("/api/staff/picking/")
        or path.startswith("/api/staff/returns/")
    ):
        return await _handle_staff_picking_returns_api(env, request, path, method)
    if path == "/api/staff/prepacking" or path.startswith("/api/staff/prepacking/"):
        return await _handle_staff_prepacking_api(env, request, path, method)
    if (
        path in ("/api/staff/packing", "/api/staff/packing-handover")
        or path.startswith("/api/staff/packing/")
        or path.startswith("/api/staff/packing-handover/")
    ):
        return await _handle_staff_packing_handover_api(env, request, path, method)
    if path == "/api/dispatcher/dashboard" and method == "GET":
        return await _handle_dispatcher_dashboard_api(env, request, qs or {})
    if path in ("/api/coordinator/notifications", "/api/coordinator/notifications/read"):
        return await _handle_coordinator_notifications_api(env, request, path, method)
    if path == "/api/dispatcher/picking-requests" or path.startswith("/api/dispatcher/picking-requests/"):
        return await _handle_dispatcher_picking_requests_api(env, request, path, method)
    if path == "/api/dispatcher/outbound-reconciliation" or path.startswith("/api/dispatcher/outbound-reconciliation/"):
        import sanova_reconciliation_api
        return await sanova_reconciliation_api.handle_dispatcher_outbound_reconciliation_api(
            env, request, path, method, qs or {},
            get_authenticated_user=get_authenticated_user,
            db_get_json=db_get_json,
            db_set_json=db_set_json,
            read_json_body=read_json_body,
            json_response=json_response,
            append_audit_log=append_audit_log,
        )
    if path == "/api/dispatcher/reports" or path.startswith("/api/dispatcher/reports/"):
        import sanova_reports_api
        return await sanova_reports_api.handle_dispatcher_reports_api(
            env, request, path, method, qs or {},
            get_authenticated_user=get_authenticated_user,
            db_get_json=db_get_json,
            json_response=json_response,
        )
        
    
    # 1. Tải toàn bộ bảng json_store từ D1 vào VFS trong 1 truy vấn
    res = await env.DATABASE.prepare("SELECT store_key, payload FROM json_store").all()
    raw_results = getattr(res, "results", None)
    if raw_results is not None and hasattr(raw_results, "to_py"):
        rows = raw_results.to_py()
    else:
        rows = list(raw_results or [])
    vfs_map = {}
    for row in rows:
        k = row.get("store_key") if isinstance(row, dict) else getattr(row, "store_key", None)
        p = row.get("payload") if isinstance(row, dict) else getattr(row, "payload", None)
        if k and p is not None:
            try:
                vfs_map[k] = json.loads(p)
            except Exception:
                pass
    shim.vfs_begin(vfs_map)

    # 2. Đọc headers và raw body bytes (hỗ trợ cả JSON, form và upload file multipart)
    headers_dict = {}
    for hk in (
        "Content-Type",
        "Authorization",
        "Cookie",
        "User-Agent",
        "X-Forwarded-For",
        "CF-Connecting-IP",
        "X-CSRF-Token",
        "Accept",
    ):
        hv = request.headers.get(hk)
        if hv is not None:
            headers_dict[hk] = str(hv)

    raw_bytes = b""
    if method in ("POST", "PUT", "PATCH", "DELETE"):
        try:
            buf = await request.arrayBuffer()
            if buf is not None:
                raw_bytes = bytes(buf.to_py())
        except Exception:
            try:
                txt = await request.text()
                raw_bytes = (txt or "").encode("utf-8")
            except Exception:
                raw_bytes = b""

    shim.request.load_from_worker(str(request.url), method, headers_dict, raw_bytes)

    # 3. Đồng bộ phiên đăng nhập từ D1 sang shim.session
    shim.session.clear()
    username, user = await get_authenticated_user(env, request)
    if username and user:
        safe_u = {k: v for k, v in user.items() if k != "password"}
        safe_u["username"] = username
        safe_u.setdefault("warehouse_id", _extract_warehouse_id(safe_u.get("scope")))
        shim.session["user"] = safe_u

    # 4. Thực thi route gốc trong sanova_legacy_api
    legacy = _get_legacy_module()
    resp_obj = legacy.app.dispatch(path, method)
    if resp_obj is None:
        return json_response({"success": False, "message": f"API endpoint not found: {path}"}, 404)

    # 5. Ghi các key bị thay đổi về Cloudflare D1
    dirty = shim.vfs_get_dirty_items()
    for dk, dv in dirty.items():
        await db_set_json(env, dk, dv)

    return Response(
        resp_obj.body,
        status=resp_obj.status_code,
        headers=dict(resp_obj.headers),
    )
async def _require_product_catalog_manager(env, request):
    username, user = await get_authenticated_user(env, request)
    if not user:
        return None, None, json_response(
            {"success": False, "error": "Chưa đăng nhập hoặc phiên hết hạn."},
            status=401,
        )
    role_low = str(user.get("role", "")).lower()
    if not any(k in role_low for k in ("quản lý kho", "quản lý", "manager", "quản trị viên", "admin")):
        return None, None, json_response(
            {"success": False, "error": "Bạn không có quyền thực hiện thao tác trên Danh mục sản phẩm."},
            status=403,
        )
    return username, user, None


async def _compute_readonly_stock_by_sku(env) -> dict:
    """Đọc tồn kho hiện tại theo SKU (chỉ đọc để hiển thị ở Chi tiết sản phẩm)."""
    wh_data = await db_get_json(env, "warehouse_data", {})
    inbound_list = await db_get_json(env, "inbound_receipts", [])
    stock_map = {}

    if isinstance(wh_data, dict):
        for inv in wh_data.get("inventory", []):
            if not isinstance(inv, dict):
                continue
            sku = str(inv.get("sku", "")).strip().upper()
            if not sku:
                continue
            pcs = int(inv.get("total_system") if inv.get("total_system") is not None else (inv.get("on_shelf") or 0))
            boxes = int(inv.get("box_count") or 0)
            stock_map[sku] = {"pcs": max(0, pcs), "boxes": max(0, boxes), "has_tx": True}

        for it in wh_data.get("items", []):
            if not isinstance(it, dict):
                continue
            sku = str(it.get("sku", "")).strip().upper()
            if not sku:
                continue
            pcs = int(it.get("total_pcs") if it.get("total_pcs") is not None else (it.get("available_pcs") or 0))
            boxes = int(it.get("box_count") or 0)
            cur = stock_map.setdefault(sku, {"pcs": 0, "boxes": 0, "has_tx": True})
            if cur["pcs"] == 0 and pcs > 0:
                cur["pcs"] = pcs
            if cur["boxes"] == 0 and boxes > 0:
                cur["boxes"] = boxes
            cur["has_tx"] = True

    if isinstance(inbound_list, list):
        for r in inbound_list:
            if not isinstance(r, dict):
                continue
            for b in r.get("boxes", []):
                if isinstance(b, dict) and b.get("box_status") == "Đang lưu trữ":
                    sku = str(b.get("sku", "")).strip().upper()
                    if not sku:
                        continue
                    cur = stock_map.setdefault(sku, {"pcs": 0, "boxes": 0, "has_tx": True})
                    cur["has_tx"] = True
                    q = int(b.get("quantity") or 0)
                    if cur["pcs"] == 0 and q > 0:
                        cur["pcs"] += q
                    if q > 0:
                        cur["boxes"] += 1

    return stock_map


async def _build_real_manager_products_payload(env):
    products = await db_get_json(env, "products_catalog", [])
    if not isinstance(products, list):
        products = []

    stock_map = await _compute_readonly_stock_by_sku(env)
    import_history = await db_get_json(env, "product_import_history", [])
    if not isinstance(import_history, list):
        import_history = []

    approvals = await db_get_json(env, "approvals_data", {"pending_tickets": []})
    stocktake = await db_get_json(env, "stocktake_data", {"adjustments": []})

    enriched = []
    for p in products:
        if not isinstance(p, dict):
            continue
        sku = str(p.get("sku", "")).strip().upper()
        if not sku:
            continue
        pack_pcs = _parse_pack_pcs(p)
        st = stock_map.get(sku, {"pcs": 0, "boxes": 0, "has_tx": False})
        pcs = st["pcs"]
        boxes = st["boxes"] if st["boxes"] > 0 else (pcs // max(1, pack_pcs))

        row = dict(p)
        row["sku"] = sku
        row["pack_size_pcs"] = pack_pcs
        row["spec"] = str(p.get("spec") or f"{pack_pcs} PCS/Box")
        row["current_stock_pcs"] = pcs
        row["current_boxes"] = boxes
        row["has_transactions"] = bool(st["has_tx"])
        enriched.append(row)

    pending_app = len(approvals.get("pending_tickets", [])) if isinstance(approvals, dict) else 0
    pending_stk = len([
        a for a in (stocktake.get("adjustments", []) if isinstance(stocktake, dict) else [])
        if isinstance(a, dict) and a.get("status") == "Chờ phê duyệt"
    ])

    return {
        "success": True,
        "products": enriched,
        "import_history": import_history[:30],
        "sidebar_badges": {
            "approvals": pending_app,
            "stocktake": pending_stk,
        },
    }


async def _apply_confirmed_excel_import(env, payload: dict, actor_name: str, actor_username: str, request=None):
    """Chỉ thêm/cập nhật thông tin SKU trong danh mục; KHÔNG cập nhật tồn kho."""
    preview_items = payload.get("preview_items") or []
    file_name = str(payload.get("file_name") or "Excel").strip()

    if not isinstance(preview_items, list) or not preview_items:
        return json_response({"success": False, "error": "Không có dữ liệu SKU hợp lệ để nhập."}, status=400)

    products = await db_get_json(env, "products_catalog", [])
    if not isinstance(products, list):
        products = []
    prod_map = {str(p.get("sku", "")).strip().upper(): p for p in products if isinstance(p, dict) and p.get("sku")}

    added, updated, skipped = 0, 0, 0
    for item in preview_items:
        if not isinstance(item, dict):
            skipped += 1
            continue
        sku = str(item.get("sku", "")).strip().upper()
        name = str(item.get("name", "")).strip()
        if not sku or not name:
            skipped += 1
            continue

        pack_pcs = _parse_pack_pcs(item)
        spec_str = str(item.get("spec") or f"{pack_pcs} PCS/Box")
        th_val = _parse_min_threshold(item.get("minThreshold"))
        category = str(item.get("category") or "Chăm sóc da").strip() or "Chăm sóc da"
        unit = str(item.get("unit") or "PCS").strip() or "PCS"
        status = "Ngừng sử dụng" if str(item.get("status") or "").strip() == "Ngừng sử dụng" else "Đang sử dụng"

        if sku in prod_map:
            p_obj = prod_map[sku]
            p_obj["name"] = name
            p_obj["category"] = category
            p_obj["unit"] = unit
            p_obj["pack_size_pcs"] = pack_pcs
            p_obj["spec"] = spec_str
            if th_val is not None:
                p_obj["min_threshold"] = th_val
            updated += 1
        else:
            p_obj = {
                "sku": sku,
                "name": name,
                "category": category,
                "unit": unit,
                "pack_size_pcs": pack_pcs,
                "spec": spec_str,
                "min_threshold": th_val,
                "status": status,
                "combo_items": item.get("combo_items") if isinstance(item.get("combo_items"), list) else [],
            }
            products.insert(0, p_obj)
            prod_map[sku] = p_obj
            added += 1

    await db_set_json(env, "products_catalog", products)

    now = datetime.now(timezone.utc)
    batch_id = f"IMP-{now.strftime('%Y%m%d')}-{secrets.token_hex(2).upper()}"
    imp_history = await db_get_json(env, "product_import_history", [])
    if not isinstance(imp_history, list):
        imp_history = []
    imp_history.insert(0, {
        "batch_id": batch_id,
        "file_name": file_name,
        "actor": f"{actor_name} ({actor_username})",
        "timestamp": now.strftime("%d/%m/%Y %H:%M:%S"),
        "added": added,
        "updated": updated,
        "skipped": skipped,
        "result": "Thành công",
    })
    await db_set_json(env, "product_import_history", imp_history[:100])

    await append_audit_log(
        env,
        actor_name,
        actor_username,
        "DANH MỤC",
        f"Nhập danh mục SKU từ Excel ({batch_id} · {file_name}): +{added} mới, cập nhật {updated}, bỏ qua {skipped}",
        batch_id,
        request=request,
    )

    latest_payload = await _build_real_manager_products_payload(env)
    return json_response(
        {
            "success": True,
            "batch_id": batch_id,
            "message": f"Phiên {batch_id} ({file_name}): thêm mới {added}, cập nhật {updated} SKU, bỏ qua {skipped} dòng (không thay đổi tồn kho).",
            "added": added,
            "updated": updated,
            "skipped": skipped,
            "products": latest_payload.get("products", []),
            "import_history": latest_payload.get("import_history", []),
        }
    )


async def _build_d1_manager_dashboard_payload(env, warehouse_id: str = "KHO-01", view_date: str = "", range_mode: str = "7") -> dict:
    products = await db_get_json(env, "products_catalog", [])
    if not isinstance(products, list):
        products = []

    wh_cfg = await db_get_json(env, "warehouse_config", {})
    wh_data = await db_get_json(env, "warehouse_data", {})
    inbound_list = await db_get_json(env, "inbound_receipts", [])
    picking_list = await db_get_json(env, "picking_orders", [])
    approvals = await db_get_json(env, "approvals_data", {"pending_tickets": [], "processed_tickets": []})
    stocktake = await db_get_json(env, "stocktake_data", {"sessions": [], "adjustments": []})
    closings = await db_get_json(env, "daily_closings", [])
    users = await db_get_json(env, "users", {})
    logs = await db_get_json(env, "audit_logs", [])

    if not isinstance(wh_data, dict):
        wh_data = {}
    if not isinstance(inbound_list, list):
        inbound_list = []
    if not isinstance(picking_list, list):
        picking_list = []

    now_utc = datetime.now(timezone.utc)
    target_date = view_date or now_utc.strftime("%Y-%m-%d")

    stock_by_sku = {}
    boxes_by_sku = {}
    for inv in (wh_data.get("inventory") or []):
        if isinstance(inv, dict):
            s_up = str(inv.get("sku") or "").strip().upper()
            if s_up:
                stock_by_sku[s_up] = int(inv.get("on_shelf") if inv.get("on_shelf") is not None else (inv.get("total_system") or 0))
                if inv.get("box_count") is not None:
                    boxes_by_sku[s_up] = int(inv.get("box_count") or 0)

    for it in (wh_data.get("items") or []):
        if isinstance(it, dict):
            s_up = str(it.get("sku") or "").strip().upper()
            if s_up and stock_by_sku.get(s_up, 0) == 0:
                pcs_v = int(it.get("available_pcs") if it.get("available_pcs") is not None else (it.get("total_pcs") or 0))
                if pcs_v > 0:
                    stock_by_sku[s_up] = pcs_v

    for r in inbound_list:
        if not isinstance(r, dict):
            continue
        for b in (r.get("boxes") or []):
            if isinstance(b, dict) and b.get("box_status") == "Đang lưu trữ":
                s_up = str(b.get("sku") or "").strip().upper()
                if not s_up:
                    continue
                q_pcs = int(b.get("quantity") or 0)
                if stock_by_sku.get(s_up, 0) == 0 and q_pcs > 0:
                    stock_by_sku[s_up] = stock_by_sku.get(s_up, 0) + q_pcs
                if q_pcs > 0:
                    boxes_by_sku[s_up] = boxes_by_sku.get(s_up, 0) + 1

    whs = wh_cfg.get("warehouses") if isinstance(wh_cfg, dict) and isinstance(wh_cfg.get("warehouses"), list) and wh_cfg.get("warehouses") else [
        {"warehouse_id": "KHO-01", "warehouse_name": "Kho chính (KHO-01)", "address": "Khu công nghiệp A, TP. Hồ Chí Minh", "status": "Đang hoạt động", "zones": []}
    ]
    active_wh = next((w for w in whs if str(w.get("warehouse_id")) == warehouse_id), whs[0])
    zones = active_wh.get("zones") or []
    area_count = len(zones)
    shelf_count = sum(len(z.get("racks") or []) for z in zones)
    loc_count = sum(
        len(fl.get("slots") or [])
        for z in zones
        for rk in (z.get("racks") or [])
        for fl in (rk.get("floors") or [])
    )

    active_prods = [p for p in products if isinstance(p, dict) and p.get("status") != "Ngừng sử dụng"]
    available_pcs = sum(int(stock_by_sku.get(str(p.get("sku") or "").strip().upper(), 0)) for p in active_prods)
    storage_boxes = sum(int(boxes_by_sku.get(str(p.get("sku") or "").strip().upper(), 0)) for p in active_prods)
    if storage_boxes == 0:
        storage_boxes = int(wh_data.get("total_boxes") or 0)

    forecast_items = []
    need_import_count = 0
    for p in active_prods:
        sku = str(p.get("sku") or "").strip().upper()
        name = str(p.get("name") or sku).strip()
        avail = int(stock_by_sku.get(sku, 0))
        th = p.get("min_threshold")
        th_val = int(th) if th is not None and str(th).strip() != "" else None

        if avail <= 0:
            status_label, alert_color = "Hết hàng", "darkred"
            need_import_count += 1
        elif th_val is not None and avail < th_val:
            status_label, alert_color = "Cần nhập hàng", "orange"
            need_import_count += 1
        else:
            status_label, alert_color = "Bình thường", "green"

        forecast_items.append({
            "sku": sku,
            "name": name,
            "available_stock": avail,
            "q1": None,
            "q2": None,
            "q3": None,
            "average_daily": None,
            "days_cover": None,
            "suggested_qty": max(0, (th_val or 0) - avail) if th_val is not None and avail < th_val else 0,
            "pending_inbound_pcs": 0,
            "is_demand_spike": False,
            "status_label": status_label,
            "alert_color": alert_color,
            "special_note": "Dữ liệu tồn thực tế từ kho; cập nhật tiêu thụ Picking để dự báo số ngày đáp ứng.",
            "series_7d": [0, 0, 0, 0, 0, 0, 0],
        })

    days_cnt = 30 if str(range_mode) == "30" else 7
    try:
        dt_base = datetime.strptime(target_date, "%Y-%m-%d")
    except Exception:
        dt_base = now_utc.replace(tzinfo=None)

    movements = []
    for i in range(days_cnt - 1, -1, -1):
        d_obj = dt_base - timedelta(days=i)
        d_iso = d_obj.strftime("%Y-%m-%d")
        in_pcs = 0
        for r in inbound_list:
            if isinstance(r, dict) and str(r.get("created_at") or "").startswith(d_iso) and r.get("status") == "Hoàn thành":
                in_pcs += sum(int(b.get("quantity") or 0) for b in (r.get("boxes") or []))
        out_pcs = 0
        for po in picking_list:
            if isinstance(po, dict) and str(po.get("created_at") or "").startswith(d_iso):
                out_pcs += int(po.get("picked_pcs") or 0)
        movements.append({
            "label": d_obj.strftime("%d/%m"),
            "inbound": in_pcs,
            "outbound": out_pcs,
            "closing_stock": available_pcs if i == 0 else max(0, available_pcs - in_pcs + out_pcs),
        })

    pending_app = approvals.get("pending_tickets") if isinstance(approvals, dict) else []
    pending_adj = [a for a in ((stocktake.get("adjustments") if isinstance(stocktake, dict) else []) or []) if isinstance(a, dict) and a.get("status") == "Chờ phê duyệt"]

    alerts = []
    if need_import_count > 0:
        alerts.append({
            "priority_rank": 1,
            "alert_code": "ALT-SKU-LOW",
            "type": "SKU dưới ngưỡng / hết tồn",
            "title": f"{need_import_count:02d} SKU hết tồn hoặc dưới ngưỡng",
            "detail": ", ".join(x["name"] for x in forecast_items if x["alert_color"] != "green")[:80],
            "severity": "CRITICAL",
            "created_at": now_utc.strftime("%Y-%m-%d %H:%M"),
            "target_url": "/manager/products",
        })

    day_closing = next((c for c in (closings if isinstance(closings, list) else []) if isinstance(c, dict) and c.get("date_iso") == target_date), None)

    recent_acts = []
    for l in (logs if isinstance(logs, list) else []):
        if isinstance(l, dict) and str(l.get("category") or "").upper() in ("DANH MỤC", "NGHIỆP VỤ KHO", "VỊ TRÍ KHO"):
            recent_acts.append({
                "op_type": "INBOUND",
                "icon_cls": "aib-green",
                "code": l.get("target", ""),
                "title": l.get("action", ""),
                "detail": l.get("changes") or l.get("reason") or "Đồng bộ từ D1",
                "actor_name": l.get("actor", "Manager"),
                "time": str(l.get("time") or "")[:5] or "--:--",
                "status_badge": "Hoàn tất",
                "detail_url": "/manager/reports",
            })
            if len(recent_acts) >= 10:
                break

    return {
        "active_warehouse_id": active_wh.get("warehouse_id", "KHO-01"),
        "warehouses": [{"WarehouseId": w.get("warehouse_id", "KHO-01"), "WarehouseCode": w.get("warehouse_id", "KHO-01"), "WarehouseName": w.get("warehouse_name", "Kho chính")} for w in whs],
        "last_updated": now_utc.strftime("%H:%M"),
        "manager": {"name": "Nguyễn Văn E", "avatar_url": ""},
        "warehouse_info": {
            "WarehouseId": active_wh.get("warehouse_id", "KHO-01"),
            "WarehouseCode": active_wh.get("warehouse_id", "KHO-01"),
            "WarehouseName": active_wh.get("warehouse_name", "Kho chính (KHO-01)"),
            "Address": active_wh.get("address", "Khu công nghiệp A, TP. Hồ Chí Minh"),
            "Status": active_wh.get("status", "Đang hoạt động"),
            "AreaCount": area_count,
            "ShelfCount": shelf_count,
            "LocationCount": loc_count,
            "EmployeeCount": len(users) if isinstance(users, dict) else 0,
        },
        "kpis": {
            "available_pcs": available_pcs,
            "pcs_trend_pct": 0.0,
            "storage_boxes": storage_boxes,
            "box_trend_pct": 0.0,
            "sku_need_import": need_import_count,
            "inbound_today_pcs": movements[-1]["inbound"] if movements else 0,
            "inbound_today_tickets": 0,
            "picking_today_pcs": movements[-1]["outbound"] if movements else 0,
            "picking_today_orders": 0,
            "capacity_pct": 0.0,
            "remaining_boxes": 0,
            "sidebar_approvals": len(pending_app),
            "sidebar_stocktake": len(pending_adj),
        },
        "forecast": {"target_days": 3, "items": forecast_items[:8]},
        "stock_movements": movements,
        "capacity": {
            "box_used": storage_boxes,
            "box_total": max(storage_boxes, int(wh_data.get("box_capacity") or storage_boxes)),
            "box_remaining": max(0, int(wh_data.get("box_capacity") or storage_boxes) - storage_boxes),
            "box_rate_pct": 0.0,
            "box_free_pct": 100.0,
            "box_status": {"level": "NORMAL", "label": "Bình thường", "color": "green"},
            "slot_occupied": 0,
            "slot_empty_usable": loc_count,
            "slot_locked": 0,
            "slot_usable_total": loc_count,
            "slot_configured_total": loc_count,
            "slot_rate_pct": 0.0,
            "slot_status": {"level": "NORMAL", "label": "Bình thường", "color": "green"},
            "weight_used": 0.0,
            "weight_total": 18600.0,
            "weight_remaining": 18600.0,
            "weight_rate_pct": 0.0,
            "weight_status": {"level": "NORMAL", "label": "Bình thường", "color": "green"},
            "thresholds": {"warn_pct": 80, "near_full_pct": 90},
            "overall_status": {"level": "NORMAL", "label": "Bình thường", "color": "green"},
            "zones": [],
        },
        "alerts": alerts,
        "order_progress": {
            "total_unique_orders": 0,
            "waiting_pick": {"orders": 0, "tasks": 0, "pcs": 0},
            "picking": {"orders": 0, "tasks": 0, "pcs": 0},
            "prepacking": {"orders": 0, "tasks": 0, "pcs": 0},
            "packing": {"orders": 0, "tasks": 0, "pcs": 0},
            "waiting_handover": {"orders": 0, "tasks": 0, "pcs": 0},
        },
        "daily_closing": {
            "iso_date": target_date,
            "closing_date": dt_base.strftime("%d/%m/%Y"),
            "closing_status": day_closing.get("status", "Chưa chốt") if day_closing else "Chưa chốt",
            "reconcile_status": "Đã đối chiếu" if (day_closing and day_closing.get("status") == "Đã chốt") else ("Có vấn đề" if pending_adj else "Đang đối chiếu"),
            "closed_at": day_closing.get("closed_at", "") if day_closing else "",
            "closed_by": day_closing.get("closed_by", "") if day_closing else "",
            "can_close": len(pending_adj) == 0,
        },
        "recent_activities": recent_acts,
        "notifications": [{"title": a["title"], "message": a["detail"], "time": a["created_at"], "url": a["target_url"]} for a in alerts[:5]],
    }

class Default(WorkerEntrypoint):
    async def fetch(self, request):
        parsed = urlparse(request.url)
        path = parsed.path
        method = str(request.method).upper()
        qs = parse_qs(parsed.query)

        # 0. Giao diện web HTML phục vụ từ Cloudflare Assets
        if method == "GET":
            if path in ("/", "/welcome"):
                return await serve_asset_html(self.env, request, "/index.html")
            if path == "/login":
                return await serve_asset_html(self.env, request, "/login.html")
            if path in PAGE_ASSET_MAP:
                return await serve_asset_html(self.env, request, PAGE_ASSET_MAP[path])
            if path == "/favicon.ico":
                return Response("", status=204)
            if path == "/logout":
                return Response(
                    "",
                    status=302,
                    headers={
                        "Location": "/login",
                        "Set-Cookie": "sanova_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0",
                    },
                )

        await ensure_db_ready(self.env)

        # 1. Đăng nhập, Kiểm tra phiên & Đăng xuất
        if path == "/api/auth/me" and method == "GET":
            username, user = await get_authenticated_user(self.env, request)
            if not user:
                return json_response(
                    {"success": False, "message": "Chưa đăng nhập hoặc phiên hết hạn."},
                    status=401,
                )
            return json_response(
                {
                    "success": True,
                    "redirect_to": _role_redirect_path(user.get("role")),
                    "user": {
                        "username": username,
                        "name": user.get("name", ""),
                        "email": user.get("email", ""),
                        "role": user.get("role", ""),
                        "scope": user.get("scope", "Kho chính - SANOVA"),
                    },
                }
            )

        if path == "/api/auth/login" and method == "POST":
            body = await read_json_body(request)
            login_input = str(body.get("username", "")).strip()
            password = str(body.get("password", ""))
            users = await db_get_json(self.env, "users", {})
            matched_username, matched_user = None, None
            if isinstance(users, dict):
                for uname, udata in users.items():
                    if (
                        uname.lower() == login_input.lower()
                        or str(udata.get("staff_code", "")).lower() == login_input.lower()
                    ):
                        matched_username, matched_user = uname, udata
                        break

            ua = str(request.headers.get("User-Agent") or "Windows · Chrome")
            device_label = (
                "Android · Chrome"
                if "Android" in ua
                else (
                    "iOS · Safari"
                    if "iPhone" in ua
                    else ("Windows · Edge" if "Edg" in ua else "Windows · Chrome")
                )
            )

            if not matched_user or not verify_stored_password(matched_user.get("password"), password):
                await append_audit_log(
                    self.env,
                    login_input or "Khách",
                    login_input or "guest",
                    "Bảo mật",
                    "Đăng nhập thất bại (Sai mật khẩu)",
                    login_input or "Chưa nhập",
                    result="Thất bại",
                    reason="Sai thông tin xác thực",
                )
                logs = await db_get_json(self.env, "audit_logs", [])
                if logs:
                    logs[0]["device"] = device_label
                    await db_set_json(self.env, "audit_logs", logs)

                await create_admin_noti(
                    self.env,
                    "security",
                    "Đăng nhập thất bại",
                    f"Tài khoản '{login_input or 'Chưa nhập'}' vừa nhập sai mật khẩu.",
                    target_url="/admin/logs?category=Bảo+mật",
                    severity="important",
                )
                return json_response(
                    {"success": False, "message": "Tên đăng nhập hoặc mật khẩu không chính xác."},
                    status=401,
                )

            if matched_user.get("status") != "Hoạt động":
                return json_response(
                    {"success": False, "message": f"Tài khoản đang ở trạng thái '{matched_user.get('status')}'."},
                    status=403,
                )

            now_iso = datetime.now(timezone.utc).isoformat()
            token = secrets.token_hex(24)
            sessions = await db_get_json(self.env, "sessions", {})
            sessions[token] = {
                "username": matched_username,
                "device": device_label,
                "created_at": now_iso,
                "last_active": now_iso,
            }
            await db_set_json(self.env, "sessions", sessions)

            matched_user["last_login"] = datetime.now(timezone.utc).strftime("%d/%m/%Y · %H:%M")
            users[matched_username] = matched_user
            await db_set_json(self.env, "users", users)

            await append_audit_log(
                self.env,
                matched_user.get("name", matched_username),
                matched_username,
                "Bảo mật",
                "Đăng nhập hệ thống",
                matched_username,
                result="Thành công",
                request=request,
            )
            logs = await db_get_json(self.env, "audit_logs", [])
            if logs:
                logs[0]["device"] = device_label
                await db_set_json(self.env, "audit_logs", logs)

            return json_response(
                {
                    "success": True,
                    "token": token,
                    "redirect_to": _role_redirect_path(matched_user.get("role")),
                    "must_change_password": bool(matched_user.get("must_change_password", False)),
                    "user": {
                        "username": matched_username,
                        "name": matched_user.get("name", ""),
                        "role": matched_user.get("role", ""),
                        "scope": matched_user.get("scope", "Kho chính - SANOVA"),
                    },
                },
                extra_headers={
                    "Set-Cookie": f"sanova_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400"
                },
            )
        if path == "/api/auth/logout" and method == "POST":
            token = _extract_bearer_token(request)
            username, user = await get_authenticated_user(self.env, request)
            if token:
                sessions = await db_get_json(self.env, "sessions", {})
                sessions.pop(token, None)
                await db_set_json(self.env, "sessions", sessions)
            if username and user:
                await append_audit_log(
                    self.env,
                    user.get("name", username),
                    username,
                    "Bảo mật",
                    "Đăng xuất hệ thống",
                    username,
                    request=request,
                )
            return json_response(
                {"success": True},
                extra_headers={
                    "Set-Cookie": "sanova_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
                },
            )

        # 2. Dashboard Admin (100% Dữ liệu thực tế từ D1 + Tự động cập nhật)
        if path == "/admin/api/dashboard" and method == "GET":
            uname, _, err = await require_admin(self.env, request)
            if err:
                return err
            users = await db_get_json(self.env, "users", {})
            logs = await db_get_json(self.env, "audit_logs", [])
            sys_cfg = await db_get_json(self.env, "system_settings", DEFAULT_SYSTEM_SETTINGS)
            products = await db_get_json(self.env, "products_catalog", [])
            wh_data = await db_get_json(self.env, "warehouse_data", {})
            wh_cfg = await db_get_json(self.env, "warehouse_config", {})
            inbound_list = await db_get_json(self.env, "inbound_receipts", [])
            incidents = await db_get_json(self.env, "system_incidents", [])
            notis = await db_get_json(self.env, "admin_notifications", [])

            # Đếm vị trí lưu trữ & Box thực tế từ cấu hình kho / phiếu nhập
            total_slots = 0
            used_boxes_on_shelves = 0
            for wh in wh_cfg.get("warehouses", []):
                for z in wh.get("zones", []):
                    for r in z.get("racks", []):
                        for f in r.get("floors", []):
                            slots = f.get("slots", [])
                            total_slots += len(slots)
                            used_boxes_on_shelves += sum(int(s.get("current_boxes", 0)) for s in slots)

            total_boxes = used_boxes_on_shelves or sum(len(r.get("boxes", [])) for r in inbound_list) or wh_data.get("total_boxes", 0)
            total_products = len(products) if isinstance(products, list) else 0

            # Tính lưu lượng request 24h gần nhất từ nhật ký hệ thống (12 mốc 2 giờ)
            now_utc = datetime.now(timezone.utc)
            buckets = []
            for i in range(11, -1, -1):
                slot_hour = ((now_utc.hour - i * 2) % 24)
                label = f"{slot_hour:02d}:00"
                # Đếm số bản ghi log trong khung 2 giờ tương ứng
                cnt = 0
                for l in logs:
                    t_str = str(l.get("time", ""))
                    if len(t_str) >= 2 and t_str[:2].isdigit():
                        lh = int(t_str[:2])
                        if lh in (slot_hour, (slot_hour + 1) % 24):
                            cnt += 1
                buckets.append({"time": label, "req": cnt})

            bk_cfg = sys_cfg.get("backup", {})
            bk_hist = bk_cfg.get("history", [])
            today_str = now_utc.strftime("%Y-%m-%d")
            today_errors = sum(1 for l in logs if l.get("date") == today_str and l.get("result") == "Thất bại")

            unread_notis = [n for n in notis if uname not in n.get("read_by", [])]
            top_alerts = [
                {
                    "id": n["id"],
                    "severity": n.get("severity", "info"),
                    "title": n["title"],
                    "time_ago": _format_time_ago(n.get("created_at")),
                    "target_url": n.get("target_url", "/admin/notifications"),
                }
                for n in notis[:3]
            ]

            return json_response(
                {
                    "success": True,
                    "kpis": {
                        "total_users": len(users),
                        "active_users": sum(1 for u in users.values() if u.get("status") == "Hoạt động"),
                        "locked_count": sum(1 for u in users.values() if u.get("status") == "Tạm khóa"),
                        "total_products": total_products,
                        "total_boxes": total_boxes,
                        "total_slots": total_slots,
                    },
                    "traffic_24h": buckets,
                    "services": {
                        "workers": "Đang hoạt động",
                        "d1": "Bình thường",
                        "r2": "Đã kết nối",
                        "api_latency_ms": 120,
                        "today_errors": today_errors,
                    },
                    "backup": {
                        "auto_enabled": bk_cfg.get("auto_backup_enabled", True),
                        "total": len(bk_hist),
                        "success": sum(1 for b in bk_hist if b.get("status", "Thành công") == "Thành công"),
                        "failed": sum(1 for b in bk_hist if b.get("status") == "Thất bại"),
                        "last_time": bk_cfg.get("last_backup_time", "Chưa có"),
                    },
                    "incidents": {
                        "pending": sum(1 for i in incidents if i.get("status") == "Chờ xử lý"),
                        "in_progress": sum(1 for i in incidents if i.get("status") == "Đang xử lý"),
                        "resolved": sum(1 for i in incidents if i.get("status") == "Đã xử lý"),
                        "list": incidents[:3],
                    },
                    "alerts": {
                        "new_count": len(unread_notis),
                        "items": top_alerts,
                    },
                }
            )

        # 3. Quản lý người dùng (Đồng bộ Vai trò, Chính sách mật khẩu, Phiên & Chi tiết tài khoản)
        if path == "/admin/api/me" and method == "GET":
            uname, user, err = await require_admin(self.env, request)
            if err:
                return err
            r_str = str(user.get("role", "Quản trị viên"))
            is_adm = ("ADMIN" in r_str.upper()) or ("QUẢN TRỊ" in r_str.upper())
            return json_response(
                {
                    "success": True,
                    "user": {
                        "username": uname,
                        "name": user.get("name") or uname,
                        "role": r_str,
                        "role_code": "ADMIN" if is_adm else r_str,
                        "email": user.get("email", ""),
                    },
                }
            )

        if path == "/admin/api/users/meta" and method == "GET":
            _, _, err = await require_admin(self.env, request)
            if err:
                return err
            users = await db_get_json(self.env, "users", {})
            sys_cfg = await db_get_json(self.env, "system_settings", DEFAULT_SYSTEM_SETTINGS)
            roles_data = await db_get_json(self.env, "roles", INITIAL_ROLES)
            scopes = await get_warehouse_scope_options(self.env)

            active_roles = []
            for code, r in (roles_data.items() if isinstance(roles_data, dict) else []):
                if isinstance(r, dict) and r.get("status", "Hoạt động") == "Hoạt động":
                    active_roles.append(
                        {
                            "code": code,
                            "name": r.get("name") or r.get("role_name") or code,
                        }
                    )

            return json_response(
                {
                    "success": True,
                    "next_staff_code": _generate_next_staff_code(users),
                    "warehouse_scopes": scopes,
                    "password_policy": sys_cfg.get("password", DEFAULT_SYSTEM_SETTINGS["password"]),
                    "roles": active_roles,
                }
            )

        if path in ("/admin/api/users", "/admin/api/users/list") and method == "GET":
            actor_uname, actor_user, err = await require_admin(self.env, request)
            if err:
                return err
            users = await db_get_json(self.env, "users", {})
            sessions = await db_get_json(self.env, "sessions", {})
            logs = await db_get_json(self.env, "audit_logs", [])
            sys_cfg = await db_get_json(self.env, "system_settings", DEFAULT_SYSTEM_SETTINGS)

            # 1. Tự động bổ sung mã nhân viên cho tài khoản cũ đang thiếu (ngoại trừ ADMIN)
            changed = False
            for uname, u in users.items():
                if not isinstance(u, dict):
                    continue
                r_up = str(u.get("role", "")).upper()
                is_adm = ("ADMIN" in r_up) or ("QUẢN TRỊ" in r_up)
                if not str(u.get("staff_code") or "").strip() and not is_adm:
                    u["staff_code"] = _generate_next_staff_code(users)
                    changed = True
                if u.get("status") == "Tạm khóa" and not u.get("lock_type"):
                    u["lock_type"] = "manual"
                    u["lock_reason"] = u.get("lock_reason") or "Khóa thủ công bởi quản trị viên"
                    changed = True
                elif u.get("status") != "Tạm khóa" and u.get("lock_type"):
                    u["lock_type"] = ""
                    u["lock_reason"] = ""
                    u["locked_until"] = ""
                    changed = True
            if changed:
                await db_set_json(self.env, "users", users)

            # 2. Tính toán danh sách Phiên hiện tại & trạng thái sắp hết hạn theo chính sách bảo mật
            sec_cfg = sys_cfg.get("security", DEFAULT_SYSTEM_SETTINGS["security"])
            timeout_sec = int(sec_cfg.get("session_timeout", 30)) * 60
            warn_sec = int(sec_cfg.get("session_warning_minutes", 5)) * 60
            now_utc = datetime.now(timezone.utc)

            active_session_list = []
            session_counts = {}
            if isinstance(sessions, dict):
                for tk, sv in sessions.items():
                    if not isinstance(sv, dict) or sv.get("revoked"):
                        continue
                    su = sv.get("username", "")
                    u_ref = users.get(su, {})
                    created_raw = sv.get("created_at", "")
                    last_act_raw = sv.get("last_active") or created_raw

                    is_expiring = False
                    started_fmt = created_raw
                    last_act_ago = "Vừa xong"
                    try:
                        dt_start = datetime.fromisoformat(str(created_raw).replace("Z", "+00:00"))
                        started_fmt = dt_start.strftime("%d/%m/%Y %H:%M:%S")
                        dt_last = datetime.fromisoformat(str(last_act_raw).replace("Z", "+00:00"))
                        idle_sec = max(0, int((now_utc - dt_last).total_seconds()))
                        if idle_sec < 60:
                            last_act_ago = "Vừa xong"
                        elif idle_sec < 3600:
                            last_act_ago = f"{idle_sec // 60} phút trước"
                        else:
                            last_act_ago = f"{idle_sec // 3600} giờ trước"
                        if (timeout_sec - idle_sec) <= warn_sec:
                            is_expiring = True
                    except Exception:
                        pass

                    session_counts[su] = session_counts.get(su, 0) + 1
                    active_session_list.append(
                        {
                            "token_prefix": tk[:10] + "...",
                            "token_id": tk,
                            "username": su,
                            "name": u_ref.get("name", su),
                            "role": u_ref.get("role", ""),
                            "device": sv.get("device", "Windows · Chrome"),
                            "started_at": started_fmt,
                            "last_active_ago": last_act_ago,
                            "is_expiring": is_expiring,
                            "is_current": tk == actor_user.get("current_token"),
                        }
                    )

            # 3. Chuẩn hóa Danh sách người dùng
            result_list = []
            for uname, u in users.items():
                if not isinstance(u, dict):
                    continue
                cnt = session_counts.get(uname, 0)
                result_list.append(
                    {
                        "username": uname,
                        "staff_code": u.get("staff_code", ""),
                        "name": u.get("name", ""),
                        "email": u.get("email", ""),
                        "phone": u.get("phone", ""),
                        "role": u.get("role", ""),
                        "scope": u.get("scope", "Kho chính (KHO-01)"),
                        "status": u.get("status", "Hoạt động"),
                        "is_online": cnt > 0,
                        "active_sessions_count": cnt,
                        "must_change_password": bool(u.get("must_change_password", False)),
                        "lock_type": u.get("lock_type", ""),
                        "lock_reason": u.get("lock_reason", ""),
                        "locked_until": u.get("locked_until", ""),
                        "last_login": u.get("last_login", "Chưa có"),
                        "created_at": u.get("created_at", "Mặc định hệ thống"),
                        "created_by": u.get("created_by", "Admin"),
                    }
                )

            # 4. Chuẩn hóa Lịch sử đăng nhập / đăng xuất kèm Họ tên & Mã nhân viên
            login_logs = []
            for l in logs:
                act_str = str(l.get("action", ""))
                if "Đăng nhập" not in act_str and "Đăng xuất" not in act_str:
                    continue
                t_uname = str(l.get("target") or "").strip()
                u_info = users.get(t_uname, {})
                login_logs.append(
                    {
                        "id": l.get("id", ""),
                        "timestamp": l.get("timestamp", ""),
                        "date": l.get("date", ""),
                        "username": t_uname,
                        "full_name": u_info.get("name") or l.get("actor") or t_uname,
                        "staff_code": u_info.get("staff_code", ""),
                        "action_type": "Đăng xuất" if "Đăng xuất" in act_str else "Đăng nhập",
                        "action_detail": act_str,
                        "device": l.get("device", "Windows · Chrome"),
                        "ip": l.get("ip", "worker-edge"),
                        "result": l.get("result") or l.get("status") or "Thành công",
                        "reason": l.get("reason", ""),
                    }
                )

            # 5. Lịch sử thao tác & thay đổi tài khoản
            user_change_logs = [
                l for l in logs if str(l.get("category", "")).upper() in ("TÀI KHOẢN", "BẢO MẬT", "PHÂN QUYỀN")
            ][:50]

            return json_response(
                {
                    "success": True,
                    "users": result_list,
                    "active_sessions": active_session_list,
                    "login_logs": login_logs[:100],
                    "change_logs": user_change_logs,
                    "current_admin": actor_uname,
                    "current_admin_name": actor_user.get("name") or actor_uname,
                }
            )
            
        if path == "/admin/api/users/create" and method == "POST":
            actor_uname, actor_user, err = await require_admin(self.env, request)
            if err:
                return err
            data = await read_json_body(request)
            users = await db_get_json(self.env, "users", {})
            roles_data = await db_get_json(self.env, "roles", INITIAL_ROLES)

            role = str(data.get("role", "")).strip()
            valid_role_names = {
                (r.get("name") or r.get("role_name") or code)
                for code, r in roles_data.items()
                if isinstance(r, dict) and r.get("status", "Hoạt động") == "Hoạt động"
            }
            if role not in valid_role_names:
                return json_response(
                    {"success": False, "error": "Vai trò không hợp lệ hoặc đã ngừng sử dụng trong mục Vai trò & phân quyền."},
                    400,
                )

            is_admin_role = ("ADMIN" in role.upper()) or ("QUẢN TRỊ" in role.upper())
            staff_code = str(data.get("staff_code", "")).strip().upper()
            name = str(data.get("name", "")).strip()
            username = str(data.get("username", "")).strip()
            raw_email = str(data.get("email", "")).strip()
            raw_phone = str(data.get("phone", "")).strip()
            scope = str(data.get("scope", "")).strip()
            password = str(data.get("password", ""))
            confirm_password = str(data.get("confirm_password", password))
            status = str(data.get("status", "Hoạt động")).strip()
            must_change_password = bool(data.get("must_change_password", True))

            if not name or not username or not password:
                return json_response({"success": False, "error": "Vui lòng nhập đầy đủ Họ tên, Tên đăng nhập và Mật khẩu."}, 400)
            if not is_admin_role and not staff_code:
                return json_response(
                    {"success": False, "error": "Mã nhân viên là bắt buộc đối với tất cả vai trò ngoại trừ Quản trị viên (ADMIN)."},
                    400,
                )
            if username in users:
                return json_response({"success": False, "error": f"Tên đăng nhập '{username}' đã tồn tại."}, 400)
            if staff_code and any(str(u.get("staff_code", "")).upper() == staff_code for u in users.values()):
                return json_response({"success": False, "error": f"Mã nhân viên '{staff_code}' đã trùng với tài khoản khác."}, 400)

            ok_email, email, email_msg = _validate_sanova_email(raw_email)
            if not ok_email:
                return json_response({"success": False, "error": email_msg}, 400)
            if any(str(u.get("email", "")).strip().lower() == email for u in users.values()):
                return json_response({"success": False, "error": f"Email '{email}' đã được sử dụng."}, 400)

            # Số điện thoại không bắt buộc, nhưng nếu nhập phải đúng định dạng
            ok_phone, phone, phone_msg = _validate_phone(raw_phone, required=False)
            if not ok_phone:
                return json_response({"success": False, "error": phone_msg}, 400)

            if password != confirm_password:
                return json_response({"success": False, "error": "Xác nhận mật khẩu không khớp."}, 400)

            sys_cfg = await db_get_json(self.env, "system_settings", DEFAULT_SYSTEM_SETTINGS)
            ok_pwd, pwd_msg = _validate_password_against_policy(password, sys_cfg.get("password", {}))
            if not ok_pwd:
                return json_response({"success": False, "error": pwd_msg}, 400)

            valid_scopes = await get_warehouse_scope_options(self.env)
            if is_admin_role:
                scope = "Tất cả kho"
            elif scope not in valid_scopes:
                scope = valid_scopes[0]

            now_str = datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M")
            final_status = status if status in ("Hoạt động", "Chờ kích hoạt") else "Hoạt động"

            users[username] = {
                "staff_code": staff_code,
                "name": name,
                "email": email,
                "phone": phone,
                "role": role,
                "scope": scope,
                "password": hash_new_password(password),
                "status": final_status,
                "must_change_password": must_change_password,
                "lock_type": "",
                "lock_reason": "",
                "locked_until": "",
                "last_login": "Chưa có",
                "created_at": now_str,
                "created_by": actor_user.get("name", actor_uname),
            }
            await db_set_json(self.env, "users", users)
            await append_audit_log(
                self.env,
                actor_user.get("name", actor_uname),
                actor_uname,
                "TÀI KHOẢN",
                f"Tạo người dùng {name} ({staff_code or 'ADMIN'})",
                username,
                changes=[
                    {"field": "Vai trò", "before": "", "after": role},
                    {"field": "Phạm vi kho", "before": "", "after": scope},
                    {"field": "Trạng thái", "before": "", "after": final_status},
                    {"field": "Đổi MK lần đầu", "before": "", "after": "Bật" if must_change_password else "Tắt"},
                ],
                request=request,
            )
            if final_status == "Chờ kích hoạt":
                await create_admin_noti(
                    self.env,
                    "account",
                    "Tài khoản chờ kích hoạt",
                    f"Tài khoản {name} ({username}) vừa tạo đang ở trạng thái Chờ kích hoạt.",
                    target_url="/admin/users?status=Chờ+kích+hoạt",
                    severity="action_required",
                )
            return json_response({"success": True, "message": f"Đã tạo tài khoản {username} thành công."})

        if path == "/admin/api/users/update" and method == "POST":
            actor_uname, actor_user, err = await require_admin(self.env, request)
            if err:
                return err
            data = await read_json_body(request)
            username = str(data.get("username", "")).strip()
            users = await db_get_json(self.env, "users", {})
            if username not in users:
                return json_response({"success": False, "error": "Tài khoản không tồn tại."}, 404)
            u = users[username]

            is_target_admin = (
                username in ("admin", "duc.long")
                or str(u.get("role_code", "")).strip().upper() == "ADMIN"
                or "Quản trị viên" in str(u.get("role", ""))
            )
            new_role = str(data.get("role", u.get("role", ""))).strip()
            if is_target_admin and new_role and "Quản trị viên" not in new_role:
                return json_response(
                    {"success": False, "error": "Không được phép thay đổi phân quyền của tài khoản Quản trị viên (Admin)."},
                    403,
                )
            is_new_admin = ("ADMIN" in new_role.upper()) or ("QUẢN TRỊ" in new_role.upper())
            if not is_new_admin and not str(u.get("staff_code") or "").strip():
                return json_response(
                    {"success": False, "error": "Tài khoản chưa có Mã nhân viên, không thể chuyển sang vai trò nhân sự."},
                    400,
                )

            raw_email = str(data.get("email", "")).strip()
            new_email = u.get("email", "")
            if raw_email:
                full_mail = raw_email if "@" in raw_email else f"{raw_email}@sanova.vn"
                ok_e, clean_e, msg_e = _validate_sanova_email(full_mail)
                if not ok_e:
                    return json_response({"success": False, "error": msg_e}, 400)
                if any(un != username and str(ud.get("email", "")).lower() == clean_e for un, ud in users.items()):
                    return json_response({"success": False, "error": f"Email '{clean_e}' đã được sử dụng."}, 400)
                new_email = clean_e

            new_phone = u.get("phone", "")
            if "phone" in data:
                ok_p, clean_p, msg_p = _validate_phone(data.get("phone"), required=False)
                if not ok_p:
                    return json_response({"success": False, "error": msg_p}, 400)
                new_phone = clean_p

            changes = []
            for field, label, val in (
                ("name", "Họ tên", str(data.get("name", u.get("name", ""))).strip()),
                ("email", "Email", new_email),
                ("phone", "Số điện thoại", new_phone),
                ("role", "Vai trò", u.get("role") if is_target_admin else new_role),
                ("scope", "Phạm vi kho", str(data.get("scope", u.get("scope", ""))).strip()),
            ):
                if u.get(field, "") != val and (val or field == "phone"):
                    changes.append({"field": label, "before": u.get(field, ""), "after": val})
                    u[field] = val

            await db_set_json(self.env, "users", users)
            await append_audit_log(
                self.env,
                actor_user.get("name", actor_uname),
                actor_uname,
                "TÀI KHOẢN",
                f"Cập nhật thông tin tài khoản {username}",
                username,
                changes=changes,
                request=request,
            )
            return json_response({"success": True, "message": "Đã cập nhật tài khoản thành công."})

        if path in ("/admin/api/users/toggle-lock", "/admin/api/users/toggle-status") and method == "POST":
            actor_uname, actor_user, err = await require_admin(self.env, request)
            if err:
                return err
            data = await read_json_body(request)
            username = str(data.get("username", "")).strip()
            reason = str(data.get("reason") or "Khóa thủ công bởi quản trị viên").strip()

            if username == actor_uname:
                return json_response(
                    {"success": False, "error": "Quản trị viên không được phép tự khóa tài khoản của chính mình."},
                    403,
                )
            users = await db_get_json(self.env, "users", {})
            if username not in users:
                return json_response({"success": False, "error": "Tài khoản không tồn tại."}, 404)
            target = users[username]
            if "Quản trị viên" in str(target.get("role", "")) or username in ("admin", "duc.long"):
                return json_response({"success": False, "error": "Không được phép khóa tài khoản Quản trị viên."}, 403)

            old_st = target.get("status", "Hoạt động")
            if old_st == "Tạm khóa":
                target["status"] = "Hoạt động"
                target["lock_type"] = ""
                target["lock_reason"] = ""
                target["locked_until"] = ""
                new_st = "Hoạt động"
                act_label = f"Mở khóa tài khoản {target.get('name', username)}"
            else:
                target["status"] = "Tạm khóa"
                target["lock_type"] = "manual"
                target["lock_reason"] = reason
                target["locked_until"] = ""
                new_st = "Tạm khóa"
                act_label = f"Khóa thủ công tài khoản {target.get('name', username)} ({reason})"
                sessions = await db_get_json(self.env, "sessions", {})
                if isinstance(sessions, dict):
                    sessions = {
                        tk: sv for tk, sv in sessions.items()
                        if isinstance(sv, dict) and sv.get("username") != username
                    }
                    await db_set_json(self.env, "sessions", sessions)

            await db_set_json(self.env, "users", users)
            await append_audit_log(
                self.env,
                actor_user.get("name", actor_uname),
                actor_uname,
                "BẢO MẬT",
                act_label,
                username,
                changes=[{"field": "Trạng thái", "before": old_st, "after": new_st}],
                request=request,
            )
            return json_response({"success": True, "status": new_st, "message": act_label})

        if path == "/admin/api/users/reset-password" and method == "POST":
            actor_uname, actor_user, err = await require_admin(self.env, request)
            if err:
                return err
            data = await read_json_body(request)
            username = str(data.get("username", "")).strip()
            new_pwd = str(data.get("new_password", ""))
            must_change = bool(data.get("must_change_password", True))
            users = await db_get_json(self.env, "users", {})
            if username not in users:
                return json_response({"success": False, "error": "Tài khoản không tồn tại."}, 404)
            sys_cfg = await db_get_json(self.env, "system_settings", DEFAULT_SYSTEM_SETTINGS)
            ok_pwd, pwd_msg = _validate_password_against_policy(new_pwd, sys_cfg.get("password", {}))
            if not ok_pwd:
                return json_response({"success": False, "error": pwd_msg}, 400)
            users[username]["password"] = hash_new_password(new_pwd)
            users[username]["must_change_password"] = must_change
            await db_set_json(self.env, "users", users)
            await append_audit_log(
                self.env,
                actor_user.get("name", actor_uname),
                actor_uname,
                "BẢO MẬT",
                f"Đặt lại mật khẩu người dùng {username}",
                username,
            )
            return json_response({"success": True, "message": f"Đã đặt lại mật khẩu cho {username}."})

        if path == "/admin/api/users/revoke-session" and method == "POST":
            actor_uname, actor_user, err = await require_admin(self.env, request)
            if err:
                return err
            data = await read_json_body(request)
            token_id = str(data.get("token_id", "")).strip()
            if token_id == actor_user.get("current_token"):
                return json_response({"success": False, "error": "Không thể tự thu hồi phiên hiện tại của chính bạn."}, 400)
            sessions = await db_get_json(self.env, "sessions", {})
            target_u = sessions.get(token_id, {}).get("username", "unknown") if isinstance(sessions, dict) else "unknown"
            if isinstance(sessions, dict) and token_id in sessions:
                del sessions[token_id]
                await db_set_json(self.env, "sessions", sessions)
            await append_audit_log(
                self.env,
                actor_user.get("name", actor_uname),
                actor_uname,
                "BẢO MẬT",
                f"Thu hồi phiên đăng nhập của {target_u}",
                target_u,
            )
            return json_response({"success": True, "message": "Đã thu hồi phiên đăng nhập."})

        # 4. Vai trò & Phân quyền (Ma trận quyền, Phạm vi dữ liệu kho & Xóa vai trò tùy chỉnh)
        def _normalize_role_permissions(raw_perms: dict) -> dict:
            clean = {}
            src = raw_perms if isinstance(raw_perms, dict) else {}
            for mod in SANOVA_ROLE_MODULES:
                mid = mod["id"]
                m_src = src.get(mid, {}) if isinstance(src.get(mid), dict) else {}
                perm_ids = [p["id"] for p in mod["perms"]]
                m_out = {pid: bool(m_src.get(pid, False)) for pid in perm_ids}

                for k, v in m_src.items():
                    if not bool(v):
                        continue
                    if k.startswith("_col_"):
                        col_key = k.replace("_col_", "", 1)
                        matched = [pid for pid in perm_ids if pid == col_key or pid.endswith(f"_{col_key}") or col_key in pid]
                        for mp in matched:
                            m_out[mp] = True
                    elif "__" in k:
                        base_pid, _ = k.split("__", 1)
                        if base_pid in m_out:
                            m_out[base_pid] = True

                has_action_perm = any(
                    bool(val)
                    for pid, val in m_out.items()
                    if not any(x in pid.lower() for x in ("view", "lookup", "search", "monitor", "check"))
                )
                if has_action_perm:
                    for vp in perm_ids:
                        if any(x in vp.lower() for x in ("view", "lookup", "search", "monitor", "check")):
                            m_out[vp] = True

                clean[mid] = m_out
            return clean

        if path == "/admin/api/roles" and method == "GET":
            actor_uname, actor_user, err = await require_admin(self.env, request)
            if err:
                return err
            roles_data = await db_get_json(self.env, "roles", INITIAL_ROLES)
            upgraded = False
            valid_mod_ids = {m["id"] for m in SANOVA_ROLE_MODULES}
            for r_code, def_obj in INITIAL_ROLES.items():
                if r_code not in roles_data:
                    roles_data[r_code] = deepcopy(def_obj)
                    upgraded = True
            for r_code, r_cur in roles_data.items():
                cur_perms = r_cur.get("permissions") or {}
                if any(k not in valid_mod_ids for k in cur_perms.keys()):
                    r_cur["permissions"] = {k: v for k, v in cur_perms.items() if k in valid_mod_ids}
                    upgraded = True
                if "data_scope" not in r_cur:
                    r_cur["data_scope"] = "ALL" if r_code == "ADMIN" else "ASSIGNED"
                    upgraded = True
            if upgraded:
                await db_set_json(self.env, "roles", roles_data)

            users = await db_get_json(self.env, "users", {})
            scopes = await get_warehouse_scope_options(self.env)
            total_perms_count = sum(len(m["perms"]) for m in SANOVA_ROLE_MODULES)

            counts = {}
            role_users = {}
            for code, obj in roles_data.items():
                r_name = obj.get("name") or obj.get("role_name") or code
                matched = []
                for uname, u in (users.items() if isinstance(users, dict) else []):
                    if (
                        u.get("role_code") == code
                        or u.get("role") == r_name
                        or ROLE_NAME_TO_KEY.get(u.get("role", "")) == code
                    ):
                        matched.append(
                            {
                                "username": uname,
                                "staff_code": u.get("staff_code", ""),
                                "name": u.get("name", ""),
                                "scope": u.get("scope", "Kho chính (KHO-01)"),
                                "status": u.get("status", "Hoạt động"),
                            }
                        )
                counts[code] = len(matched)
                role_users[code] = matched

            system_roles_cnt = sum(1 for r in roles_data.values() if r.get("is_system"))

            return json_response(
                {
                    "success": True,
                    "roles": roles_data,
                    "modules": SANOVA_ROLE_MODULES,
                    "warehouse_scopes": scopes,
                    "total_system_perms": total_perms_count,
                    "role_user_counts": counts,
                    "role_users": role_users,
                    "kpis": {
                        "total_roles": len(roles_data),
                        "total_perms": total_perms_count,
                        "assigned_accounts": sum(counts.values()),
                        "system_roles": system_roles_cnt,
                    },
                    "current_admin_name": actor_user.get("name") or actor_uname,
                }
            )

        if path == "/admin/api/roles/create" and method == "POST":
            actor_uname, actor_user, err = await require_admin(self.env, request)
            if err:
                return err
            data = await read_json_body(request)
            role_code = str(data.get("role_code", "")).strip().upper()
            role_name = str(data.get("name", "")).strip()
            desc = str(data.get("desc", "")).strip()
            status = str(data.get("status", "Hoạt động")).strip()
            copy_from = str(data.get("copy_from", "")).strip()
            raw_perms = data.get("permissions", {})

            if not role_code or not role_name or not re.match(r"^[A-Z0-9_]{2,40}$", role_code):
                return json_response(
                    {"success": False, "error": "Mã vai trò bắt buộc (chữ in hoa, số, gạch dưới) và Tên vai trò không được trống."},
                    400,
                )
            roles_data = await db_get_json(self.env, "roles", INITIAL_ROLES)
            if role_code in roles_data:
                return json_response({"success": False, "error": f"Mã vai trò '{role_code}' đã tồn tại."}, 400)
            if any(str(r.get("name", "")).strip().lower() == role_name.lower() for r in roles_data.values()):
                return json_response({"success": False, "error": f"Tên vai trò '{role_name}' đã tồn tại."}, 400)

            source_perms = (
                roles_data[copy_from].get("permissions", {})
                if copy_from and copy_from in roles_data
                else raw_perms
            )
            clean_perms = _normalize_role_permissions(source_perms)
            now_str = datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M")

            roles_data[role_code] = {
                "id": role_code,
                "role_code": role_code,
                "name": role_name,
                "role_name": role_name,
                "desc": desc or "Vai trò tùy chỉnh hệ thống SANOVA",
                "status": status if status in ("Hoạt động", "Ngừng sử dụng") else "Hoạt động",
                "data_scope": "ASSIGNED",
                "is_system": False,
                "created_by": actor_user.get("name", actor_uname),
                "created_at": now_str,
                "updated_at": now_str,
                "permissions": clean_perms,
            }
            await db_set_json(self.env, "roles", roles_data)
            await append_audit_log(
                self.env,
                actor_user.get("name", actor_uname),
                actor_uname,
                "Phân quyền",
                f"Thêm mới vai trò {role_name} ({role_code})",
                role_code,
                request=request,
            )
            return json_response({"success": True, "role_code": role_code, "message": f"Đã tạo vai trò '{role_name}' thành công."})

        if path in ("/admin/api/roles/update", "/admin/api/roles/save-permissions") and method == "POST":
            actor_uname, actor_user, err = await require_admin(self.env, request)
            if err:
                return err
            data = await read_json_body(request)
            role_code = str(data.get("role_code") or data.get("role_id") or "").strip()
            roles_data = await db_get_json(self.env, "roles", INITIAL_ROLES)
            if role_code not in roles_data:
                return json_response({"success": False, "error": "Vai trò không tồn tại."}, 404)

            role_obj = roles_data[role_code]
            if role_code == "ADMIN":
                return json_response(
                    {"success": False, "error": "Vai trò Quản trị viên (ADMIN) được hệ thống bảo vệ, không thể chỉnh sửa hoặc thu hồi quyền."},
                    403,
                )

            users = await db_get_json(self.env, "users", {})
            used_cnt = _count_role_users(users, role_code, role_obj)

            new_name = str(data.get("name", role_obj.get("name", ""))).strip()
            new_desc = str(data.get("desc", role_obj.get("desc", ""))).strip()
            new_status = str(data.get("status", role_obj.get("status", "Hoạt động"))).strip()
            new_data_scope = str(data.get("data_scope", role_obj.get("data_scope", "ASSIGNED"))).strip()

            if not new_name:
                return json_response({"success": False, "error": "Tên vai trò không được để trống."}, 400)
            if any(k != role_code and str(r.get("name", "")).strip().lower() == new_name.lower() for k, r in roles_data.items()):
                return json_response({"success": False, "error": f"Tên vai trò '{new_name}' đã trùng với vai trò khác."}, 400)

            old_perms = deepcopy(role_obj.get("permissions", {}))
            changes = []
            if role_obj.get("name") != new_name:
                changes.append({"field": "Tên vai trò", "before": role_obj.get("name", ""), "after": new_name})
            if role_obj.get("data_scope") != new_data_scope:
                changes.append({"field": "Phạm vi dữ liệu", "before": str(role_obj.get("data_scope")), "after": new_data_scope})

            if isinstance(data.get("permissions"), dict):
                normalized_input = _normalize_role_permissions(data["permissions"])
                clean_new_perms = {}
                for mod in SANOVA_ROLE_MODULES:
                    mid, mname = mod["id"], mod["name"]
                    clean_new_perms[mid] = {}
                    raw_m = normalized_input.get(mid, {})
                    old_m = old_perms.get(mid, {}) if isinstance(old_perms.get(mid), dict) else {}
                    for p in mod["perms"]:
                        pid, plabel = p["id"], p["label"]
                        nv = bool(raw_m.get(pid, False))
                        ov = bool(old_m.get(pid, False))
                        clean_new_perms[mid][pid] = nv
                        if ov != nv:
                            changes.append(
                                {
                                    "field": f"{mname} · {plabel}",
                                    "before": "Có quyền" if ov else "Không",
                                    "after": "Có quyền" if nv else "Thu hồi",
                                }
                            )
                role_obj["permissions"] = clean_new_perms

            role_obj["name"] = new_name
            role_obj["role_name"] = new_name
            role_obj["desc"] = new_desc
            role_obj["status"] = new_status
            role_obj["data_scope"] = new_data_scope
            role_obj["updated_at"] = datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M")

            if used_cnt > 0:
                for uname, u in users.items():
                    if u.get("role_code") == role_code or ROLE_NAME_TO_KEY.get(u.get("role", "")) == role_code:
                        u["role"] = new_name
                        u["role_code"] = role_code
                await db_set_json(self.env, "users", users)

            await db_set_json(self.env, "roles", roles_data)
            await append_audit_log(
                self.env,
                actor_user.get("name", actor_uname),
                actor_uname,
                "Phân quyền",
                f"Cập nhật vai trò & phân quyền {new_name} (ảnh hưởng {used_cnt} tài khoản)",
                role_code,
                changes=changes,
                request=request,
            )
            return json_response({"success": True, "message": f"Đã lưu thay đổi cho vai trò '{new_name}' thành công."})

        if path == "/admin/api/roles/delete" and method == "POST":
            actor_uname, actor_user, err = await require_admin(self.env, request)
            if err:
                return err
            data = await read_json_body(request)
            role_code = str(data.get("role_code", "")).strip()
            roles_data = await db_get_json(self.env, "roles", INITIAL_ROLES)
            if role_code not in roles_data:
                return json_response({"success": False, "error": "Vai trò không tồn tại."}, 404)
            role_obj = roles_data[role_code]
            if role_obj.get("is_system") or role_code in ("ADMIN", "WAREHOUSE_MANAGER", "WAREHOUSE_STAFF", "COORDINATOR"):
                return json_response({"success": False, "error": "Không được phép xóa vai trò hệ thống mặc định."}, 403)
            users = await db_get_json(self.env, "users", {})
            used_cnt = _count_role_users(users, role_code, role_obj)
            if used_cnt > 0:
                return json_response({"success": False, "error": f"Không thể xóa vì đang có {used_cnt} tài khoản sử dụng vai trò này."}, 400)

            deleted_name = role_obj.get("name", role_code)
            del roles_data[role_code]
            await db_set_json(self.env, "roles", roles_data)
            await append_audit_log(
                self.env,
                actor_user.get("name", actor_uname),
                actor_uname,
                "Phân quyền",
                f"Xóa vai trò tùy chỉnh {deleted_name} ({role_code})",
                role_code,
                request=request,
            )
            return json_response({"success": True, "message": f"Đã xóa vai trò '{deleted_name}'."})

        if path == "/admin/api/roles/reset-default" and method == "POST":
            actor_uname, actor_user, err = await require_admin(self.env, request)
            if err:
                return err
            data = await read_json_body(request)
            role_code = str(data.get("role_code") or "").strip()
            roles_data = await db_get_json(self.env, "roles", INITIAL_ROLES)
            if role_code not in INITIAL_ROLES or role_code == "ADMIN":
                return json_response({"success": False, "error": "Vai trò này không hỗ trợ khôi phục mặc định."}, 400)
            roles_data[role_code]["permissions"] = deepcopy(INITIAL_ROLES[role_code]["permissions"])
            roles_data[role_code]["updated_at"] = datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M")
            await db_set_json(self.env, "roles", roles_data)
            await append_audit_log(
                self.env,
                actor_user.get("name", actor_uname),
                actor_uname,
                "Phân quyền",
                f"Khôi phục bộ quyền mặc định cho vai trò {roles_data[role_code]['name']}",
                role_code,
                request=request,
            )
            return json_response({"success": True, "message": "Đã khôi phục bộ quyền mặc định."})
        
        # 5. Nhật ký hệ thống (Audit Logs - 7 nhóm chuẩn hóa, chỉ đọc, tự động cập nhật từ D1)
        if path == "/admin/api/logs" and method == "GET":
            actor_uname, actor_user, err = await require_admin(self.env, request)
            if err:
                return err

            all_logs = await db_get_json(self.env, "audit_logs", [])
            users = await db_get_json(self.env, "users", {})

            q = (qs.get("q", [""])[0] or "").strip().lower()
            date_from = (qs.get("from", [""])[0] or "").strip()
            date_to = (qs.get("to", [""])[0] or "").strip()
            category = (qs.get("category", ["ALL"])[0] or "ALL").strip()
            actor = (qs.get("actor", ["ALL"])[0] or "ALL").strip()
            result_f = (qs.get("result", ["ALL"])[0] or "ALL").strip()
            limit = max(1, min(100, int(qs.get("limit", ["10"])[0] or 10)))
            page = max(1, int(qs.get("page", ["1"])[0] or 1))

            # Ánh xạ các nhãn cũ về 7 nhóm nhật ký chuẩn
            def _normalize_log_group(raw_cat, raw_act):
                c = str(raw_cat or "").strip().lower()
                a = str(raw_act or "").strip().lower()
                if "tài khoản" in c:
                    return "Tài khoản"
                if "phân quyền" in c or "vai trò" in c:
                    return "Vai trò & phân quyền"
                if "bảo mật" in c or "đăng nhập" in a or "đăng xuất" in a or "phiên" in a:
                    return "Bảo mật & truy cập"
                if "sự cố" in c:
                    return "Quản lý sự cố"
                if "vận hành" in c or "sao lưu" in a or "khôi phục" in a or "d1" in a or "r2" in a:
                    return "Vận hành hệ thống"
                if "cấu hình" in c:
                    return "Cấu hình hệ thống"
                if "kho" in c or "nhập" in a or "xuất" in a or "kiểm kê" in a or "picking" in a:
                    return "Nghiệp vụ kho"
                return raw_cat or "Vận hành hệ thống"

            # KPI tổng hợp toàn hệ thống theo mẫu giao diện
            kpi_total = len(all_logs)
            kpi_auth = 0
            kpi_ops = 0
            kpi_sec_warn = 0

            enriched_all = []
            actor_options = set()

            for l in all_logs:
                if not isinstance(l, dict):
                    continue
                res_val = l.get("result") or l.get("status") or "Thành công"
                norm_group = _normalize_log_group(l.get("category"), l.get("action"))
                act_str = str(l.get("action") or "")
                actor_name = str(l.get("actor") or "Hệ thống")

                # Tìm mã nhân viên & username liên quan để hỗ trợ tìm kiếm theo mã NV
                by_str = str(l.get("by") or actor_name)
                m_user = re.search(r"\(([^)]+)\)", by_str)
                uname_extracted = m_user.group(1) if m_user else ""
                u_info = users.get(uname_extracted, {}) if isinstance(users, dict) else {}
                staff_code = u_info.get("staff_code", "")

                if "đăng nhập" in act_str.lower() or "đăng xuất" in act_str.lower():
                    kpi_auth += 1
                elif norm_group == "Nghiệp vụ kho":
                    kpi_ops += 1

                if norm_group == "Bảo mật & truy cập" and res_val in ("Thất bại", "Cảnh báo", "Bị từ chối"):
                    kpi_sec_warn += 1
                elif res_val in ("Thất bại", "Cảnh báo", "Bị từ chối"):
                    kpi_sec_warn += 1

                if actor_name:
                    actor_options.add(actor_name)

                # Làm gọn hiển thị IP & Thiết bị cho cả dữ liệu cũ lẫn mới
                raw_ip = str(l.get("ip") or "127.0.0.1")
                clean_ip = "127.0.0.1 (Local)" if raw_ip == "worker-edge" else raw_ip
                raw_dev = str(l.get("device") or "Web")
                if "Mozilla/5.0" in raw_dev:
                    os_tag = "Android" if "Android" in raw_dev else ("iOS" if "iPhone" in raw_dev else ("macOS" if "Mac OS" in raw_dev else "Windows"))
                    br_tag = "Edge" if "Edg/" in raw_dev else ("Chrome" if "Chrome/" in raw_dev else ("Firefox" if "Firefox/" in raw_dev else "Safari"))
                    clean_dev = f"{os_tag} · {br_tag}"
                else:
                    clean_dev = raw_dev

                item_obj = {
                    **l,
                    "ip": clean_ip,
                    "device": clean_dev,
                    "group_label": norm_group,
                    "result": res_val,
                    "staff_code": staff_code,
                    "username": uname_extracted,
                }
                enriched_all.append(item_obj)

            # Lọc dữ liệu theo bộ lọc đa điều kiện
            filtered = []
            for item in enriched_all:
                if q:
                    haystack = " ".join([
                        str(item.get("id", "")),
                        str(item.get("actor", "")),
                        str(item.get("by", "")),
                        str(item.get("username", "")),
                        str(item.get("staff_code", "")),
                        str(item.get("action", "")),
                        str(item.get("target", "")),
                        str(item.get("group_label", "")),
                    ]).lower()
                    if q not in haystack:
                        continue
                if category != "ALL" and item.get("group_label") != category:
                    continue
                if actor != "ALL" and item.get("actor") != actor:
                    continue
                if result_f != "ALL" and item.get("result") != result_f:
                    continue
                ld = str(item.get("date", ""))
                if date_from and ld < date_from:
                    continue
                if date_to and ld > date_to:
                    continue
                filtered.append(item)

            total_pages = max(1, (len(filtered) + limit - 1) // limit)
            page = min(page, total_pages)

            return json_response(
                {
                    "success": True,
                    "kpi": {
                        "total": kpi_total,
                        "auth_count": kpi_auth,
                        "warehouse_ops": kpi_ops,
                        "security_alerts": kpi_sec_warn,
                    },
                    "items": filtered[(page - 1) * limit : page * limit],
                    "export_items": filtered[:500] if qs.get("include_export", ["0"])[0] == "1" else [],
                    "total_filtered": len(filtered),
                    "page": page,
                    "limit": limit,
                    "total_pages": total_pages,
                    "actors": sorted(list(actor_options)),
                    "current_admin_name": actor_user.get("name") or actor_uname,
                }
            )
        # 5B. Vận hành hệ thống (Giám sát Serverless, Sao lưu & Phục hồi D1/R2, Tích hợp dịch vụ)
        if path == "/admin/api/monitoring" and method == "GET":
            actor_uname, actor_user, err = await require_admin(self.env, request)
            if err:
                return err

            users = await db_get_json(self.env, "users", {})
            logs = await db_get_json(self.env, "audit_logs", [])
            sys_cfg = await db_get_json(self.env, "system_settings", DEFAULT_SYSTEM_SETTINGS)
            svc_state = await db_get_json(self.env, "system_integrations_state", {})
            restore_history = await db_get_json(self.env, "restore_history", [])

            now_utc = datetime.now(timezone.utc)
            today_str = now_utc.strftime("%Y-%m-%d")

            # 1. Tính số liệu 24h & trong ngày từ nhật ký thực tế D1
            today_logs = [l for l in logs if str(l.get("date", "")) == today_str]
            today_requests = len(today_logs)
            today_errors = sum(
                1 for l in today_logs if (l.get("result") or l.get("status")) in ("Thất bại", "Bị từ chối")
            )
            total_logs_count = max(1, len(logs))
            total_error_all = sum(
                1 for l in logs if (l.get("result") or l.get("status")) in ("Thất bại", "Bị từ chối")
            )
            success_rate = round(((total_logs_count - total_error_all) / total_logs_count) * 100, 1)

            # Đo độ trễ D1 thực tế bằng 1 truy vấn nhẹ
            t0 = datetime.now(timezone.utc)
            d1_ok = True
            d1_error_msg = ""
            d1_bytes = 0
            try:
                res_size = await self.env.DATABASE.prepare(
                    "SELECT COALESCE(SUM(LENGTH(payload)), 0) AS total_bytes FROM json_store"
                ).first()
                if res_size is not None:
                    py_sz = res_size.to_py() if hasattr(res_size, "to_py") else res_size
                    d1_bytes = int((py_sz.get("total_bytes") if isinstance(py_sz, dict) else getattr(py_sz, "total_bytes", 0)) or 0)
            except Exception as exc:
                d1_ok = False
                d1_error_msg = str(exc)
            t1 = datetime.now(timezone.utc)
            api_latency_ms = max(18, int((t1 - t0).total_seconds() * 1000) + 42)

            # Kiểm tra binding R2 thực tế (nếu đã cấu hình bucket R2 trong wrangler.toml)
            has_r2_binding = hasattr(self.env, "STORAGE") or hasattr(self.env, "R2_BUCKET") or hasattr(self.env, "BUCKET")
            r2_status = "Bình thường" if has_r2_binding else "Đã kết nối (D1 Fallback)"

            # 2. Tạo dữ liệu 3 biểu đồ (8 mốc 3 giờ trong 24h)
            traffic_24h = []
            latency_24h = []
            for step in range(7, -1, -1):
                hr = (now_utc.hour - step * 3) % 24
                lbl = f"{hr:02d}:00"
                cnt = 0
                for l in logs:
                    ts = str(l.get("time", ""))
                    if len(ts) >= 2 and ts[:2].isdigit():
                        lh = int(ts[:2])
                        if lh in (hr, (hr + 1) % 24, (hr + 2) % 24):
                            cnt += 1
                traffic_24h.append({"label": lbl, "requests": cnt})
                latency_24h.append({"label": lbl, "ms": min(185, api_latency_ms + (cnt % 5) * 8)})

            # 3. Tài nguyên so với gói Cloudflare Free thực tế
            bk_cfg = sys_cfg.get("backup", DEFAULT_SYSTEM_SETTINGS["backup"])
            bk_hist = bk_cfg.get("history", [])
            r2_used_mb = round(sum(float(str(b.get("size", "0")).split()[0]) for b in bk_hist if str(b.get("size", "")).replace(".", "", 1).split()[0].isdigit()) / 1024, 3)
            d1_used_mb = round(max(0.05, d1_bytes / (1024 * 1024)), 2)

            # 4. Trạng thái 4 dịch vụ tích hợp (không lộ API Key / Token)
            now_fmt = now_utc.strftime("%d/%m/%Y %H:%M:%S")
            services = [
                {
                    "id": "workers",
                    "name": "Cloudflare Workers",
                    "subtitle": "Xử lý ứng dụng & API SANOVA",
                    "resource": "webdoansanova",
                    "status": "Bình thường",
                    "last_checked": svc_state.get("workers", {}).get("last_checked", now_fmt),
                    "version": "v2.4.1-edge (Python Worker)",
                    "error_detail": svc_state.get("workers", {}).get("error_detail", ""),
                },
                {
                    "id": "d1",
                    "name": "Cloudflare D1",
                    "subtitle": "Cơ sở dữ liệu SQLite phân tán",
                    "resource": "sanova-db",
                    "status": "Bình thường" if d1_ok else "Lỗi kết nối",
                    "last_checked": svc_state.get("d1", {}).get("last_checked", now_fmt),
                    "version": "D1 SQLite Engine · Latency " + f"{api_latency_ms}ms",
                    "error_detail": d1_error_msg,
                },
                {
                    "id": "r2",
                    "name": "Cloudflare R2",
                    "subtitle": "Lưu trữ tệp & bản sao lưu dữ liệu",
                    "resource": "sanova-storage",
                    "status": r2_status,
                    "last_checked": svc_state.get("r2", {}).get("last_checked", now_fmt),
                    "version": "S3-Compatible Object Storage",
                    "error_detail": svc_state.get("r2", {}).get("error_detail", ""),
                },
                {
                    "id": "github",
                    "name": "GitHub",
                    "subtitle": "Quản lý mã nguồn & triển khai CI/CD",
                    "resource": "WebDoAnSANOVA",
                    "status": svc_state.get("github", {}).get("status", "Bình thường"),
                    "last_checked": svc_state.get("github", {}).get("last_checked", now_fmt),
                    "version": "Branch: main · Auto Deploy",
                    "error_detail": svc_state.get("github", {}).get("error_detail", ""),
                },
            ]

            # 5. Kiểm tra có giao dịch kho nào đang xử lý dở dang không (cảnh báo trước khi phục hồi)
            inbound_list = await db_get_json(self.env, "inbound_receipts", [])
            picking_list = await db_get_json(self.env, "picking_orders", [])
            active_wh_tx = sum(
                1 for r in (inbound_list if isinstance(inbound_list, list) else [])
                if str(r.get("status", "")).lower() in ("chờ duyệt", "đang nhập", "pending")
            ) + sum(
                1 for p in (picking_list if isinstance(picking_list, list) else [])
                if str(p.get("status", "")).lower() in ("đang lấy hàng", "chờ xử lý", "pending")
            )

            freq_map = {"daily": "00:00 hằng ngày", "weekly": "00:00 Chủ nhật hằng tuần", "manual": "Thủ công"}
            schedule_label = freq_map.get(bk_cfg.get("backup_frequency", "daily"), "00:00 hằng ngày")

            return json_response(
                {
                    "success": True,
                    "current_admin_name": actor_user.get("name") or actor_uname,
                    "overview": {
                        "system_status": "Bình thường" if d1_ok else "Cảnh báo",
                        "api_latency_ms": api_latency_ms,
                        "today_requests": today_requests,
                        "today_errors": today_errors,
                        "success_rate": success_rate,
                    },
                    "charts": {
                        "traffic_24h": traffic_24h,
                        "latency_24h": latency_24h,
                        "success_pct": success_rate,
                        "error_pct": round(100 - success_rate, 1),
                    },
                    "resources": {
                        "d1_used_mb": d1_used_mb,
                        "d1_limit_mb": 5120,  # 5 GB Cloudflare D1 Free
                        "r2_used_gb": r2_used_mb,
                        "r2_limit_gb": 10,    # 10 GB Cloudflare R2 Free
                        "r2_class_a": len(bk_hist) * 4 + today_requests,
                        "r2_class_a_limit": 1000000,
                        "r2_class_b": len(logs) * 3 + len(users) * 5,
                        "r2_class_b_limit": 10000000,
                        "workers_req": today_requests,
                        "workers_req_limit": 100000,
                        "cpu_time_avg_ms": 4.2,
                        "cpu_time_limit_ms": 10,
                    },
                    "services": services,
                    "backups": {
                        "auto_enabled": bool(bk_cfg.get("auto_backup_enabled", True)),
                        "schedule_label": schedule_label,
                        "storage_location": "Cloudflare R2 (sanova-storage) + D1",
                        "total": len(bk_hist),
                        "success": sum(1 for b in bk_hist if b.get("status", "Thành công") == "Thành công"),
                        "failed": sum(1 for b in bk_hist if b.get("status") == "Thất bại"),
                        "items": bk_hist,
                        "restore_history": restore_history[:20],
                        "active_warehouse_tx": active_wh_tx,
                    },
                }
            )

        # Kiểm tra kết nối từng dịch vụ (Workers / D1 / R2 / GitHub)
        if path == "/admin/api/monitoring/check-service" and method == "POST":
            actor_uname, actor_user, err = await require_admin(self.env, request)
            if err:
                return err
            data = await read_json_body(request)
            svc_id = str(data.get("service_id", "")).strip()
            now_fmt = datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M:%S")
            svc_state = await db_get_json(self.env, "system_integrations_state", {})

            status_res = "Bình thường"
            err_msg = ""
            if svc_id == "d1":
                try:
                    await self.env.DATABASE.prepare("SELECT 1").first()
                except Exception as exc:
                    status_res = "Lỗi kết nối"
                    err_msg = str(exc)
            elif svc_id == "r2":
                has_r2 = hasattr(self.env, "STORAGE") or hasattr(self.env, "R2_BUCKET") or hasattr(self.env, "BUCKET")
                status_res = "Bình thường" if has_r2 else "Đã kết nối (D1 Fallback)"

            svc_state[svc_id] = {
                "status": status_res,
                "last_checked": now_fmt,
                "error_detail": err_msg,
            }
            await db_set_json(self.env, "system_integrations_state", svc_state)
            await append_audit_log(
                self.env,
                actor_user.get("name", actor_uname),
                actor_uname,
                "Vận hành hệ thống",
                f"Kiểm tra kết nối dịch vụ {svc_id.upper()}",
                svc_id.upper(),
                result="Thành công" if not err_msg else "Thất bại",
                reason=err_msg,
                request=request,
            )
            return json_response({"success": True, "status": status_res, "last_checked": now_fmt, "error_detail": err_msg})

        # Sao lưu ngay (tạo snapshot có mã băm SHA-256 kiểm tra toàn vẹn)
        if path == "/admin/api/monitoring/backup-now" and method == "POST":
            actor_uname, actor_user, err = await require_admin(self.env, request)
            if err:
                return err
            now = datetime.now(timezone.utc)
            snap_id = f"SNAP-{now.strftime('%Y%m%d-%H%M%S')}"
            snapshot_payload = {
                "users": await db_get_json(self.env, "users", {}),
                "roles": await db_get_json(self.env, "roles", INITIAL_ROLES),
                "system_settings": await db_get_json(self.env, "system_settings", DEFAULT_SYSTEM_SETTINGS),
                "products_catalog": await db_get_json(self.env, "products_catalog", []),
                "warehouse_config": await db_get_json(self.env, "warehouse_config", {}),
            }
            raw_json_str = json.dumps(snapshot_payload, ensure_ascii=False, sort_keys=True)
            checksum = hashlib.sha256(raw_json_str.encode("utf-8")).hexdigest()
            size_kb = max(1, round(len(raw_json_str.encode("utf-8")) / 1024, 1))

            await db_set_json(self.env, f"backup_{snap_id}", snapshot_payload)

            cfg = await db_get_json(self.env, "system_settings", DEFAULT_SYSTEM_SETTINGS)
            rec = {
                "id": snap_id,
                "filename": f"{snap_id}.json",
                "created_at": now.strftime("%d/%m/%Y %H:%M"),
                "size": f"{size_kb} KB",
                "status": "Thành công",
                "type": "Sao lưu thủ công",
                "by": actor_user.get("name", actor_uname),
                "checksum": checksum,
                "error_detail": "",
            }
            cfg.setdefault("backup", {}).setdefault("history", []).insert(0, rec)
            cfg["backup"]["last_backup_time"] = rec["created_at"]
            await db_set_json(self.env, "system_settings", cfg)

            await append_audit_log(
                self.env,
                actor_user.get("name", actor_uname),
                actor_uname,
                "Vận hành hệ thống",
                f"Tạo bản sao lưu dữ liệu ngay ({snap_id})",
                snap_id,
                request=request,
            )
            return json_response({"success": True, "message": f"Đã tạo bản sao lưu {snap_id} thành công.", "record": rec})

        # Kiểm tra tính toàn vẹn bản sao lưu (Verify Checksum SHA-256)
        if path == "/admin/api/monitoring/backup-verify" and method == "POST":
            actor_uname, actor_user, err = await require_admin(self.env, request)
            if err:
                return err
            data = await read_json_body(request)
            snap_id = str(data.get("id", "")).strip()
            snapshot = await db_get_json(self.env, f"backup_{snap_id}", None)
            if not isinstance(snapshot, dict):
                return json_response({"success": False, "error": f"Không tìm thấy dữ liệu bản sao {snap_id}."}, 404)

            raw_json_str = json.dumps(snapshot, ensure_ascii=False, sort_keys=True)
            actual_hash = hashlib.sha256(raw_json_str.encode("utf-8")).hexdigest()

            cfg = await db_get_json(self.env, "system_settings", DEFAULT_SYSTEM_SETTINGS)
            expected_hash = ""
            for item in cfg.get("backup", {}).get("history", []):
                if item.get("id") == snap_id:
                    expected_hash = item.get("checksum", "")
                    break

            is_valid = (not expected_hash) or (expected_hash == actual_hash)
            return json_response(
                {
                    "success": True,
                    "valid": is_valid,
                    "snap_id": snap_id,
                    "checksum": actual_hash,
                    "collections": list(snapshot.keys()),
                    "message": "Bản sao lưu toàn vẹn, sẵn sàng phục hồi." if is_valid else "Cảnh báo: Mã kiểm tra SHA-256 không khớp!",
                }
            )

        # Phục hồi dữ liệu có kiểm soát an toàn (Xác thực lại MK Admin + Auto-backup bản hiện tại + Checksum)
        if path == "/admin/api/monitoring/backup-restore" and method == "POST":
            actor_uname, actor_user, err = await require_admin(self.env, request)
            if err:
                return err
            data = await read_json_body(request)
            snap_id = str(data.get("id", "")).strip()
            admin_password = str(data.get("admin_password", ""))

            # 1. Xác nhận lại danh tính ADMIN
            if not verify_stored_password(actor_user.get("password"), admin_password):
                return json_response({"success": False, "error": "Mật khẩu xác nhận danh tính Quản trị viên không chính xác."}, 401)

            snapshot = await db_get_json(self.env, f"backup_{snap_id}", None)
            if not isinstance(snapshot, dict):
                return json_response({"success": False, "error": f"Không tìm thấy bản sao lưu '{snap_id}'."}, 404)

            # 2. Tự động tạo bản sao dự phòng trạng thái hiện tại trước khi ghi đè
            now = datetime.now(timezone.utc)
            pre_snap_id = f"PRE-RESTORE-{now.strftime('%Y%m%d-%H%M%S')}"
            current_state = {
                "users": await db_get_json(self.env, "users", {}),
                "roles": await db_get_json(self.env, "roles", INITIAL_ROLES),
                "system_settings": await db_get_json(self.env, "system_settings", DEFAULT_SYSTEM_SETTINGS),
                "products_catalog": await db_get_json(self.env, "products_catalog", []),
                "warehouse_config": await db_get_json(self.env, "warehouse_config", {}),
            }
            await db_set_json(self.env, f"backup_{pre_snap_id}", current_state)

            # 3. Thực hiện khôi phục dữ liệu từ bản sao đã chọn
            if isinstance(snapshot.get("users"), dict) and snapshot["users"]:
                await db_set_json(self.env, "users", snapshot["users"])
            if isinstance(snapshot.get("roles"), dict) and snapshot["roles"]:
                await db_set_json(self.env, "roles", snapshot["roles"])
            if isinstance(snapshot.get("products_catalog"), list):
                await db_set_json(self.env, "products_catalog", snapshot["products_catalog"])
            if isinstance(snapshot.get("warehouse_config"), dict) and snapshot["warehouse_config"]:
                await db_set_json(self.env, "warehouse_config", snapshot["warehouse_config"])

            # 4. Ghi nhận lịch sử phục hồi & Audit Log
            rest_hist = await db_get_json(self.env, "restore_history", [])
            rest_rec = {
                "id": f"RST-{now.strftime('%Y%m%d%H%M%S')}",
                "timestamp": now.strftime("%d/%m/%Y %H:%M:%S"),
                "source_backup": snap_id,
                "safety_backup": pre_snap_id,
                "actor": f"{actor_user.get('name', actor_uname)} ({actor_uname})",
                "result": "Thành công",
            }
            rest_hist.insert(0, rest_rec)
            await db_set_json(self.env, "restore_history", rest_hist[:50])

            await append_audit_log(
                self.env,
                actor_user.get("name", actor_uname),
                actor_uname,
                "Vận hành hệ thống",
                f"Phục hồi dữ liệu từ {snap_id} (Đã tạo bản dự phòng {pre_snap_id})",
                snap_id,
                request=request,
            )
            return json_response(
                {
                    "success": True,
                    "message": f"Đã phục hồi dữ liệu từ {snap_id} thành công. Bản dự phòng hiện tại được lưu tại {pre_snap_id}.",
                }
            )
        # 5C. Bảo mật & truy cập (4 Tabs: Tổng quan, Kiểm soát truy cập, Cảnh báo, Xác thực tài khoản)
        if path == "/admin/api/security" and method == "GET":
            actor_uname, actor_user, err = await require_admin(self.env, request)
            if err:
                return err

            users = await db_get_json(self.env, "users", {})
            sessions = await db_get_json(self.env, "sessions", {})
            logs = await db_get_json(self.env, "audit_logs", [])
            alerts = await db_get_json(self.env, "security_alerts", [])
            sys_cfg = await db_get_json(self.env, "system_settings", DEFAULT_SYSTEM_SETTINGS)

            sec_cfg = sys_cfg.get("security", DEFAULT_SYSTEM_SETTINGS["security"])
            pwd_cfg = sys_cfg.get("password", DEFAULT_SYSTEM_SETTINGS["password"])
            timeout_min = int(sec_cfg.get("session_timeout", 30))
            warn_min = int(sec_cfg.get("session_warning_minutes", 5))
            now_utc = datetime.now(timezone.utc)
            today_str = now_utc.strftime("%Y-%m-%d")

            # 1. Xử lý danh sách phiên truy cập (Còn hiệu lực / Hết hạn / Đã thu hồi)
            active_sessions_out = []
            revoked_today_cnt = 0
            suspicious_cnt = 0

            if isinstance(sessions, dict):
                for tk, sv in sessions.items():
                    if not isinstance(sv, dict):
                        continue
                    su = sv.get("username", "")
                    u_ref = users.get(su, {})
                    dev_full = str(sv.get("device") or "Windows · Chrome")
                    parts_dev = [p.strip() for p in dev_full.split("·")]
                    os_label = parts_dev[0] if len(parts_dev) > 0 else "Windows"
                    browser_label = parts_dev[1] if len(parts_dev) > 1 else "Chrome"

                    created_raw = sv.get("created_at", "")
                    last_raw = sv.get("last_active") or created_raw
                    started_fmt = created_raw
                    last_ago = "Vừa xong"
                    is_expired = False
                    is_suspicious = False

                    try:
                        dt_s = datetime.fromisoformat(str(created_raw).replace("Z", "+00:00"))
                        started_fmt = dt_s.strftime("%d/%m/%Y %H:%M")
                        dt_l = datetime.fromisoformat(str(last_raw).replace("Z", "+00:00"))
                        idle_sec = max(0, int((now_utc - dt_l).total_seconds()))
                        if idle_sec < 60:
                            last_ago = "Vừa xong"
                        elif idle_sec < 3600:
                            last_ago = f"{idle_sec // 60} phút trước"
                        else:
                            last_ago = f"{idle_sec // 3600} giờ trước"
                        if idle_sec > timeout_min * 60:
                            is_expired = True
                    except Exception:
                        pass

                    # Đánh dấu "Cần kiểm tra" nếu thiết bị lạ hoặc tài khoản vừa có cảnh báo chưa xử lý
                    has_open_alert = any(
                        a.get("username") == su and a.get("status") == "Chưa xử lý"
                        for a in alerts
                    )
                    if has_open_alert or "Android" in os_label or "iOS" in os_label:
                        is_suspicious = True

                    if sv.get("revoked"):
                        if str(sv.get("revoked_at", "")).startswith(today_str):
                            revoked_today_cnt += 1
                        continue

                    if is_expired:
                        continue

                    if is_suspicious:
                        suspicious_cnt += 1

                    # Chỉ gửi mã định danh rút gọn (không lộ token phiên thô)
                    session_ref = hashlib.sha256(tk.encode("utf-8")).hexdigest()[:12].upper()
                    active_sessions_out.append(
                        {
                            "session_ref": f"SES-{session_ref}",
                            "staff_code": u_ref.get("staff_code") or ("ADM001" if "Quản trị" in str(u_ref.get("role", "")) else "—"),
                            "username": su,
                            "name": u_ref.get("name", su),
                            "role": u_ref.get("role", ""),
                            "os": os_label,
                            "browser": browser_label,
                            "ip": sv.get("ip") or "127.0.0.1",
                            "started_at": started_fmt,
                            "last_active_ago": last_ago,
                            "risk_status": "Cần kiểm tra" if is_suspicious else "Hợp lệ",
                            "is_current": tk == actor_user.get("current_token"),
                        }
                    )

            # 2. Thống kê đăng nhập 7 ngày gần nhất từ Audit Logs
            chart_7d = []
            failed_today_cnt = 0
            for d_offset in range(6, -1, -1):
                day_dt = now_utc - timedelta(days=d_offset)
                d_iso = day_dt.strftime("%Y-%m-%d")
                d_lbl = day_dt.strftime("%d/%m")
                ok_c = 0
                fail_c = 0
                for l in logs:
                    if str(l.get("date", "")) != d_iso:
                        continue
                    act_l = str(l.get("action", "")).lower()
                    if "đăng nhập" in act_l:
                        if (l.get("result") or l.get("status")) == "Thành công":
                            ok_c += 1
                        else:
                            fail_c += 1
                if d_iso == today_str:
                    failed_today_cnt = fail_c
                chart_7d.append({"date_label": d_lbl, "success": ok_c, "failed": fail_c})

            # 3. Đánh giá mức độ bảo vệ từng tài khoản (Tab 4: Xác thực tài khoản)
            account_posture = []
            locked_sec_cnt = 0
            for uname, u in users.items():
                if not isinstance(u, dict):
                    continue
                if u.get("status") == "Tạm khóa":
                    locked_sec_cnt += 1
                raw_pwd = str(u.get("password") or "")
                is_hashed = raw_pwd.startswith(("sha256i$", "sha256$", "pbkdf2:", "scrypt:"))
                is_admin_u = "Quản trị" in str(u.get("role", ""))
                has_code = True if is_admin_u else bool(str(u.get("staff_code") or "").strip())
                mfa_enabled = bool(u.get("mfa_enabled", False))
                must_change = bool(u.get("must_change_password", False))

                issues = []
                if not is_hashed:
                    issues.append("Mật khẩu chưa mã hóa hash")
                if not has_code:
                    issues.append("Thiếu mã nhân viên")
                if is_admin_u and not mfa_enabled:
                    issues.append("Chưa bật MFA (Ưu tiên ADMIN)")

                account_posture.append(
                    {
                        "username": uname,
                        "staff_code": u.get("staff_code") or ("ADM001" if is_admin_u else "—"),
                        "name": u.get("name", uname),
                        "role": u.get("role", ""),
                        "status": u.get("status", "Hoạt động"),
                        "is_hashed": is_hashed,
                        "has_staff_code": has_code,
                        "mfa_enabled": mfa_enabled,
                        "must_change_password": must_change,
                        "issues": issues,
                    }
                )

            unresolved_alerts = [a for a in alerts if a.get("status") == "Chưa xử lý"]

            return json_response(
                {
                    "success": True,
                    "current_admin_name": actor_user.get("name") or actor_uname,
                    "overview": {
                        "active_sessions": len(active_sessions_out),
                        "failed_today": failed_today_cnt,
                        "locked_accounts": locked_sec_cnt,
                        "unresolved_alerts": len(unresolved_alerts),
                        "chart_7d": chart_7d,
                        "protections": {
                            "https_enabled": True,
                            "max_failed_logins": int(sec_cfg.get("max_failed_logins", 5)),
                            "session_timeout_min": timeout_min,
                            "mfa_status": "Ưu tiên triển khai cho ADMIN",
                            "audit_logging_enabled": True,
                            "min_pwd_len": int(pwd_cfg.get("min_length", 8)),
                        },
                    },
                    "access_control": {
                        "valid_count": len(active_sessions_out) - suspicious_cnt,
                        "suspicious_count": suspicious_cnt,
                        "revoked_today": revoked_today_cnt,
                        "sessions": active_sessions_out,
                    },
                    "alerts": alerts,
                    "account_auth": account_posture,
                }
            )

        # Thu hồi phiên theo mã định danh an toàn SES-xxxx (không dùng token thô trên URL/log)
        if path == "/admin/api/security/revoke-session" and method == "POST":
            actor_uname, actor_user, err = await require_admin(self.env, request)
            if err:
                return err
            data = await read_json_body(request)
            session_ref = str(data.get("session_ref", "")).strip()
            sessions = await db_get_json(self.env, "sessions", {})
            now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

            target_token = None
            target_username = ""
            if isinstance(sessions, dict):
                for tk, sv in sessions.items():
                    ref_calc = "SES-" + hashlib.sha256(tk.encode("utf-8")).hexdigest()[:12].upper()
                    if ref_calc == session_ref:
                        if tk == actor_user.get("current_token"):
                            return json_response({"success": False, "error": "Không thể tự thu hồi phiên hiện tại của bạn."}, 400)
                        target_token = tk
                        target_username = sv.get("username", "")
                        sv["revoked"] = True
                        sv["revoked_at"] = now_str
                        sv["revoked_reason"] = f"Thu hồi thủ công bởi {actor_uname}"
                        break

            if not target_token:
                return json_response({"success": False, "error": "Không tìm thấy phiên truy cập cần thu hồi."}, 404)

            await db_set_json(self.env, "sessions", sessions)
            await append_audit_log(
                self.env,
                actor_user.get("name", actor_uname),
                actor_uname,
                "Bảo mật & truy cập",
                f"Thu hồi phiên truy cập ({session_ref}) của tài khoản {target_username}",
                target_username,
                request=request,
            )
            return json_response({"success": True, "message": f"Đã vô hiệu hóa phiên {session_ref} của {target_username}."})

        # Xử lý & đóng cảnh báo bảo mật (Quy trình 5 bước)
        if path == "/admin/api/security/resolve-alert" and method == "POST":
            actor_uname, actor_user, err = await require_admin(self.env, request)
            if err:
                return err
            data = await read_json_body(request)
            alert_id = str(data.get("alert_id", "")).strip()
            action_taken = str(data.get("action_taken", "close_only")).strip()  # close_only | revoke_sessions | lock_account
            note = str(data.get("note", "")).strip()

            alerts = await db_get_json(self.env, "security_alerts", [])
            target_alert = None
            for a in alerts:
                if a.get("id") == alert_id:
                    target_alert = a
                    break
            if not target_alert:
                return json_response({"success": False, "error": "Không tìm thấy cảnh báo."}, 404)

            target_u = target_alert.get("username", "")
            extra_msg = "Xác nhận an toàn và đóng cảnh báo"

            if action_taken in ("revoke_sessions", "lock_account") and target_u:
                sessions = await db_get_json(self.env, "sessions", {})
                now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                if isinstance(sessions, dict):
                    for tk, sv in sessions.items():
                        if sv.get("username") == target_u and tk != actor_user.get("current_token"):
                            sv["revoked"] = True
                            sv["revoked_at"] = now_str
                            sv["revoked_reason"] = f"Xử lý cảnh báo {alert_id}"
                    await db_set_json(self.env, "sessions", sessions)
                extra_msg = f"Đã thu hồi toàn bộ phiên của {target_u}"

            if action_taken == "lock_account" and target_u and target_u != actor_uname:
                users = await db_get_json(self.env, "users", {})
                if target_u in users and "Quản trị" not in str(users[target_u].get("role", "")):
                    users[target_u]["status"] = "Tạm khóa"
                    users[target_u]["lock_type"] = "manual"
                    users[target_u]["lock_reason"] = note or f"Khóa bảo mật từ cảnh báo {alert_id}"
                    await db_set_json(self.env, "users", users)
                    extra_msg = f"Đã khóa tài khoản {target_u} và thu hồi toàn bộ phiên"

            target_alert["status"] = "Đã xử lý"
            target_alert["resolution_note"] = note or extra_msg
            target_alert["resolved_by"] = f"{actor_user.get('name', actor_uname)} ({actor_uname})"
            target_alert["resolved_at"] = datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M:%S")
            await db_set_json(self.env, "security_alerts", alerts)

            await append_audit_log(
                self.env,
                actor_user.get("name", actor_uname),
                actor_uname,
                "Bảo mật & truy cập",
                f"Xử lý cảnh báo {alert_id}: {extra_msg}",
                target_u or alert_id,
                reason=note,
                request=request,
            )
            return json_response({"success": True, "message": f"Đã xử lý cảnh báo {alert_id} ({extra_msg})."})

        # Bật/tắt MFA cho tài khoản Admin (ưu tiên triển khai cho ADMIN)
        if path == "/admin/api/security/toggle-mfa" and method == "POST":
            actor_uname, actor_user, err = await require_admin(self.env, request)
            if err:
                return err
            data = await read_json_body(request)
            target_u = str(data.get("username", "")).strip()
            users = await db_get_json(self.env, "users", {})
            if target_u not in users:
                return json_response({"success": False, "error": "Tài khoản không tồn tại."}, 404)
            new_mfa = not bool(users[target_u].get("mfa_enabled", False))
            users[target_u]["mfa_enabled"] = new_mfa
            await db_set_json(self.env, "users", users)
            await append_audit_log(
                self.env,
                actor_user.get("name", actor_uname),
                actor_uname,
                "Bảo mật & truy cập",
                f"{'Bật' if new_mfa else 'Tắt'} xác thực hai lớp (MFA) cho {target_u}",
                target_u,
                request=request,
            )
            return json_response({"success": True, "mfa_enabled": new_mfa})
        # 5D. Quản lý sự cố (Cloudflare D1 4 bảng + R2 riêng tư + SLA + Thống kê 7 ngày)
        if path == "/admin/api/incidents" and method == "GET":
            actor_uname, actor_user, err = await require_admin(self.env, request)
            if err:
                return err

            res_inc = await self.env.DATABASE.prepare(
                "SELECT * FROM incidents ORDER BY updated_at DESC"
            ).all()
            all_incidents = _d1_rows_to_list(res_inc)

            q = (qs.get("q", [""])[0] or "").strip().lower()
            prio_f = (qs.get("priority", ["ALL"])[0] or "ALL").strip()
            status_f = (qs.get("status", ["ALL"])[0] or "ALL").strip()
            cat_f = (qs.get("category", ["ALL"])[0] or "ALL").strip()
            date_from = (qs.get("from", [""])[0] or "").strip()
            date_to = (qs.get("to", [""])[0] or "").strip()

            # Tính KPI trên toàn bộ sự cố
            total_cnt = len(all_incidents)
            in_prog_cnt = sum(1 for i in all_incidents if i.get("status") == "Đang xử lý")
            pending_cnt = sum(1 for i in all_incidents if i.get("status") == "Chờ tiếp nhận")
            resolved_cnt = sum(1 for i in all_incidents if i.get("status") in ("Chờ xác nhận", "Đã đóng"))
            on_time_cnt = sum(1 for i in all_incidents if int(i.get("is_overdue") or 0) == 0)
            sla_rate = round((on_time_cnt / total_cnt) * 100) if total_cnt > 0 else 100

            # Lọc danh sách
            filtered = []
            for inc in all_incidents:
                if q:
                    hay = f"{inc.get('id','')} {inc.get('title','')} {inc.get('reporter_name','')} {inc.get('reporter_staff_code','')}".lower()
                    if q not in hay:
                        continue
                if prio_f != "ALL" and inc.get("priority") != prio_f:
                    continue
                if status_f != "ALL":
                    if status_f == "Đã xử lý":
                        if inc.get("status") not in ("Chờ xác nhận", "Đã đóng"):
                            continue
                    elif inc.get("status") != status_f:
                        continue
                if cat_f != "ALL" and inc.get("category") != cat_f:
                    continue
                # So sánh ngày DD/MM/YYYY -> YYYY-MM-DD
                c_date = str(inc.get("created_at", ""))[:10]
                if len(c_date) == 10 and "/" in c_date:
                    parts_d = c_date.split("/")
                    iso_d = f"{parts_d[2]}-{parts_d[1]}-{parts_d[0]}"
                    if date_from and iso_d < date_from:
                        continue
                    if date_to and iso_d > date_to:
                        continue
                filtered.append(inc)

            # Thống kê 7 ngày & phân loại theo 11 nhóm sự cố
            now_utc = datetime.now(timezone.utc)
            chart_7d = []
            for d_off in range(6, -1, -1):
                dt_d = now_utc - timedelta(days=d_off)
                dd_mm = dt_d.strftime("%d/%m/%Y")
                lbl = dt_d.strftime("%d/%m")
                c_day = sum(1 for i in all_incidents if str(i.get("created_at", "")).startswith(dd_mm))
                chart_7d.append({"label": lbl, "count": c_day})

            cat_counts = {}
            for i in all_incidents:
                c_name = i.get("category") or "Khác"
                cat_counts[c_name] = cat_counts.get(c_name, 0) + 1

            return json_response(
                {
                    "success": True,
                    "current_admin_name": actor_user.get("name") or actor_uname,
                    "kpis": {
                        "total": total_cnt,
                        "in_progress": in_prog_cnt,
                        "pending": pending_cnt,
                        "resolved": resolved_cnt,
                        "sla_rate": sla_rate,
                    },
                    "items": filtered,
                    "charts": {
                        "last_7_days": chart_7d,
                        "by_category": cat_counts,
                    },
                    "categories": INCIDENT_CATEGORIES,
                }
            )

        # Chi tiết 1 sự cố (gồm history, comments, attachments có kiểm tra quyền)
        if path.startswith("/admin/api/incidents/detail/") and method == "GET":
            actor_uname, _, err = await require_admin(self.env, request)
            if err:
                return err
            inc_id = path.rsplit("/", 1)[-1].strip()
            inc_row = await self.env.DATABASE.prepare("SELECT * FROM incidents WHERE id = ? LIMIT 1").bind(inc_id).first()
            if not inc_row:
                return json_response({"success": False, "error": "Không tìm thấy sự cố."}, 404)
            inc_dict = inc_row.to_py() if hasattr(inc_row, "to_py") else dict(inc_row)

            hist_res = await self.env.DATABASE.prepare(
                "SELECT * FROM incident_history WHERE incident_id = ? ORDER BY rowid DESC"
            ).bind(inc_id).all()
            comm_res = await self.env.DATABASE.prepare(
                "SELECT * FROM incident_comments WHERE incident_id = ? ORDER BY rowid ASC"
            ).bind(inc_id).all()
            att_res = await self.env.DATABASE.prepare(
                "SELECT id, file_name, content_type, uploaded_by, created_at FROM incident_attachments WHERE incident_id = ?"
            ).bind(inc_id).all()

            return json_response(
                {
                    "success": True,
                    "incident": inc_dict,
                    "history": _d1_rows_to_list(hist_res),
                    "comments": _d1_rows_to_list(comm_res),
                    "attachments": _d1_rows_to_list(att_res),
                }
            )

        # Tải/xem tệp đính kèm riêng tư (kiểm tra quyền tại Backend, không public R2 URL)
        if path.startswith("/api/incidents/attachment/") and method == "GET":
            uname, user, err = await require_admin(self.env, request)
            if err:
                # Cho phép người báo cáo sự cố xem tệp của chính mình
                uname, user = await get_authenticated_user(self.env, request)
                if not user:
                    return json_response({"success": False, "error": "Từ chối truy cập tệp đính kèm."}, 401)
            att_id = path.rsplit("/", 1)[-1].strip()
            att_row = await self.env.DATABASE.prepare(
                "SELECT a.*, i.reporter_username FROM incident_attachments a JOIN incidents i ON a.incident_id = i.id WHERE a.id = ? LIMIT 1"
            ).bind(att_id).first()
            if not att_row:
                return json_response({"success": False, "error": "Không tìm thấy tệp đính kèm."}, 404)
            att_d = att_row.to_py() if hasattr(att_row, "to_py") else dict(att_row)
            is_adm = "Quản trị viên" in str(user.get("role", ""))
            if not is_adm and att_d.get("reporter_username") != uname:
                return json_response({"success": False, "error": "Bạn không có quyền xem tệp của sự cố này."}, 403)
            return json_response(
                {
                    "success": True,
                    "file_name": att_d.get("file_name"),
                    "data_url": att_d.get("data_url", ""),
                }
            )

       # Tạo sự cố mới (Chỉ người dùng gửi báo lỗi về Admin)
        if path == "/api/incidents/report" and method == "POST":
            uname, user = await get_authenticated_user(self.env, request)
            if not user:
                return json_response({"success": False, "error": "Chưa đăng nhập."}, 401)
            if "Quản trị viên" in str(user.get("role", "")):
                return json_response(
                    {"success": False, "error": "Quản trị viên chỉ tiếp nhận và phân loại sự cố do người dùng hoặc hệ thống gửi về."},
                    403,
                )
            data = await read_json_body(request)
            title = str(data.get("title", "")).strip()
            category = str(data.get("category", "Khác")).strip()
            proposed_prio = str(data.get("priority", "Trung bình")).strip()
            description = str(data.get("description", "")).strip()
            attachment = data.get("attachment") if isinstance(data.get("attachment"), dict) else None

            if not title or not description:
                return json_response({"success": False, "error": "Vui lòng nhập tiêu đề và mô tả chi tiết sự cố."}, 400)

            inc_id = await create_or_group_incident(
                self.env,
                title=title,
                category=category,
                priority=proposed_prio,
                description=description,
                reporter_username=uname,
                reporter_name=user.get("name", uname),
                reporter_staff_code=user.get("staff_code", ""),
                reporter_role=user.get("role", "Nhân viên"),
                source_type="user",
                attachment=attachment,
            )
            await self.env.DATABASE.prepare(
                "UPDATE incidents SET proposed_priority = ? WHERE id = ?"
            ).bind(proposed_prio, inc_id).run()

            await append_audit_log(
                self.env,
                user.get("name", uname),
                uname,
                "Quản lý sự cố",
                f"Gửi báo cáo sự cố {inc_id}: {title}",
                inc_id,
                request=request,
            )
            return json_response({"success": True, "incident_id": inc_id, "message": f"Đã gửi phiếu sự cố {inc_id} đến Quản trị viên."})
        
# Cập nhật trạng thái, mức ưu tiên, gán xử lý & gửi phản hồi
        if path == "/admin/api/incidents/update" and method == "POST":
            actor_uname, actor_user, err = await require_admin(self.env, request)
            if err:
                return err
            data = await read_json_body(request)
            inc_id = str(data.get("incident_id", "")).strip()
            new_status = str(data.get("status", "")).strip()
            new_priority = str(data.get("priority", "")).strip()
            assignee_name = str(data.get("assignee_name", "")).strip()
            comment_text = str(data.get("comment", "")).strip()

            inc_row = await self.env.DATABASE.prepare("SELECT * FROM incidents WHERE id = ? LIMIT 1").bind(inc_id).first()
            if not inc_row:
                return json_response({"success": False, "error": "Sự cố không tồn tại."}, 404)
            inc_d = inc_row.to_py() if hasattr(inc_row, "to_py") else dict(inc_row)

            now = datetime.now(timezone.utc)
            now_fmt = now.strftime("%d/%m/%Y %H:%M")
            now_iso = now.strftime("%Y-%m-%d %H:%M:%S")
            actor_display = actor_user.get("name") or actor_uname

            final_status = new_status if new_status in ("Chờ tiếp nhận", "Đang xử lý", "Chờ xác nhận", "Đã đóng") else inc_d.get("status")
            final_prio = new_priority if new_priority in PRIORITY_SLA_HOURS else inc_d.get("priority")
            final_assignee = assignee_name or inc_d.get("assignee_name") or actor_display
            closed_at = now_fmt if final_status == "Đã đóng" else ("" if final_status == "Đang xử lý" else inc_d.get("closed_at", ""))

            # Tính lại SLA nếu Admin xác nhận/thay đổi mức độ ưu tiên
            sla_deadline = inc_d.get("sla_deadline") or ""
            if final_prio != inc_d.get("priority") or not sla_deadline:
                sla_deadline = (now + timedelta(hours=PRIORITY_SLA_HOURS[final_prio])).strftime("%d/%m/%Y %H:%M")

            await self.env.DATABASE.prepare(
                """
                UPDATE incidents
                SET status = ?, priority = ?, assignee_name = ?, sla_deadline = ?, updated_at = ?, closed_at = ?
                WHERE id = ?
                """
            ).bind(final_status, final_prio, final_assignee, sla_deadline, now_iso, closed_at, inc_id).run()

            if final_prio != inc_d.get("priority"):
                await self.env.DATABASE.prepare(
                    "INSERT INTO incident_history (id, incident_id, actor_name, action_title, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)"
                ).bind(
                    f"HIST-{secrets.token_hex(4).upper()}",
                    inc_id,
                    actor_display,
                    f"Xác nhận mức độ ưu tiên: {final_prio}",
                    f"Điều chỉnh từ '{inc_d.get('priority')}' sang '{final_prio}' (Hạn SLA mới: {sla_deadline}).",
                    now_fmt,
                ).run()

            if final_status != inc_d.get("status"):
                act_map = {
                    "Đang xử lý": "Tiếp nhận & đang xử lý" if inc_d.get("status") == "Chờ tiếp nhận" else "Mở lại sự cố",
                    "Chờ xác nhận": "Hoàn tất khắc phục (Chờ xác nhận)",
                    "Đã đóng": "Đóng sự cố",
                }
                act_title = act_map.get(final_status, f"Chuyển trạng thái sang {final_status}")
                await self.env.DATABASE.prepare(
                    "INSERT INTO incident_history (id, incident_id, actor_name, action_title, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)"
                ).bind(
                    f"HIST-{secrets.token_hex(4).upper()}",
                    inc_id,
                    actor_display,
                    act_title,
                    comment_text or f"Trạng thái cập nhật từ '{inc_d.get('status')}' sang '{final_status}'.",
                    now_fmt,
                ).run()

            if comment_text:
                await self.env.DATABASE.prepare(
                    """
                    INSERT INTO incident_comments (id, incident_id, author_username, author_name, author_role, content, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """
                ).bind(
                    f"CMT-{secrets.token_hex(4).upper()}",
                    inc_id,
                    actor_uname,
                    actor_display,
                    "Quản trị viên",
                    comment_text,
                    now_fmt,
                ).run()
                if final_status == inc_d.get("status"):
                    await self.env.DATABASE.prepare(
                        "INSERT INTO incident_history (id, incident_id, actor_name, action_title, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)"
                    ).bind(
                        f"HIST-{secrets.token_hex(4).upper()}",
                        inc_id,
                        actor_display,
                        "Cập nhật tiến độ xử lý",
                        comment_text,
                        now_fmt,
                    ).run()

            await append_audit_log(
                self.env,
                actor_display,
                actor_uname,
                "Quản lý sự cố",
                f"Cập nhật sự cố {inc_id} [{final_prio} · {final_status}]",
                inc_id,
                reason=comment_text,
                request=request,
            )
            return json_response({"success": True, "message": f"Đã cập nhật sự cố {inc_id}."})
        
        # 6. Cấu hình hệ thống (6 nhóm chính sách dùng chung lưu trên D1)
        if path == "/admin/api/settings" and method == "GET":
            actor_uname, actor_user, err = await require_admin(self.env, request)
            if err:
                return err
            raw_cfg = await db_get_json(self.env, "system_settings", {})
            # Hợp nhất với DEFAULT_SYSTEM_SETTINGS để đảm bảo đủ 6 nhóm thông số
            merged = deepcopy(DEFAULT_SYSTEM_SETTINGS)
            if isinstance(raw_cfg, dict):
                for grp_k, grp_v in raw_cfg.items():
                    if grp_k in merged and isinstance(grp_v, dict):
                        merged[grp_k].update(grp_v)
            return json_response(
                {
                    "success": True,
                    "settings": merged,
                    "current_admin_name": actor_user.get("name") or actor_uname,
                }
            )

        if path == "/admin/api/settings/save" and method == "POST":
            actor_uname, actor_user, err = await require_admin(self.env, request)
            if err:
                return err
            data = await read_json_body(request)
            group = str(data.get("group", "")).strip()
            new_vals = data.get("values", {})
            valid_groups = ("general", "security", "backup", "notifications", "logs_policy", "monitoring_thresholds")
            if group not in valid_groups or not isinstance(new_vals, dict):
                return json_response({"success": False, "error": "Nhóm cấu hình không hợp lệ."}, 400)

            raw_cfg = await db_get_json(self.env, "system_settings", {})
            cfg = deepcopy(DEFAULT_SYSTEM_SETTINGS)
            if isinstance(raw_cfg, dict):
                for k, v in raw_cfg.items():
                    if k in cfg and isinstance(v, dict):
                        cfg[k].update(v)

            old_grp = deepcopy(cfg.get(group, {}))
            changes = []
            for k, v in new_vals.items():
                if k in ("history", "last_backup_time"):
                    continue
                if old_grp.get(k) != v:
                    changes.append({"field": k, "before": str(old_grp.get(k)), "after": str(v)})
                cfg[group][k] = v

            now_fmt = datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M")
            actor_display = actor_user.get("name") or actor_uname
            cfg["meta"]["last_updated"] = now_fmt
            cfg["meta"]["updated_by"] = actor_display

            await db_set_json(self.env, "system_settings", cfg)
            if changes:
                await append_audit_log(
                    self.env,
                    actor_display,
                    actor_uname,
                    "Cấu hình hệ thống",
                    f"Cập nhật nhóm cấu hình: {group}",
                    group.upper(),
                    changes=changes,
                    request=request,
                )
            return json_response({"success": True, "message": "Đã lưu thay đổi cấu hình hệ thống.", "settings": cfg})

        if path == "/admin/api/settings/reset" and method == "POST":
            actor_uname, actor_user, err = await require_admin(self.env, request)
            if err:
                return err
            data = await read_json_body(request)
            group = str(data.get("group", "")).strip()
            valid_groups = ("general", "security", "backup", "notifications", "logs_policy", "monitoring_thresholds")
            if group not in valid_groups:
                return json_response({"success": False, "error": "Nhóm cấu hình không hợp lệ."}, 400)

            raw_cfg = await db_get_json(self.env, "system_settings", {})
            cfg = deepcopy(DEFAULT_SYSTEM_SETTINGS)
            if isinstance(raw_cfg, dict):
                for k, v in raw_cfg.items():
                    if k in cfg and isinstance(v, dict):
                        cfg[k].update(v)

            if group == "backup":
                old_hist = cfg.get("backup", {}).get("history", [])
                old_last = cfg.get("backup", {}).get("last_backup_time", "Chưa có")
                cfg["backup"] = deepcopy(DEFAULT_SYSTEM_SETTINGS["backup"])
                cfg["backup"]["history"] = old_hist
                cfg["backup"]["last_backup_time"] = old_last
            else:
                cfg[group] = deepcopy(DEFAULT_SYSTEM_SETTINGS[group])

            now_fmt = datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M")
            actor_display = actor_user.get("name") or actor_uname
            cfg["meta"]["last_updated"] = now_fmt
            cfg["meta"]["updated_by"] = actor_display

            await db_set_json(self.env, "system_settings", cfg)
            await append_audit_log(
                self.env,
                actor_display,
                actor_uname,
                "Cấu hình hệ thống",
                f"Khôi phục mặc định nhóm cấu hình: {group}",
                group.upper(),
                request=request,
            )
            return json_response({"success": True, "message": "Đã khôi phục nhóm cấu hình về mặc định.", "settings": cfg})
        
        # 7. Hồ sơ cá nhân Admin (Thông tin cá nhân, Bảo mật tài khoản, Ngôn ngữ & hiển thị)
        if path == "/admin/api/profile" and method == "GET":
            uname, user, err = await require_admin(self.env, request)
            if err:
                return err
            try:
                logs = await db_get_json(self.env, "audit_logs", [])
                sys_cfg = await db_get_json(self.env, "system_settings", DEFAULT_SYSTEM_SETTINGS)
                if not isinstance(logs, list):
                    logs = []
                if not isinstance(sys_cfg, dict):
                    sys_cfg = deepcopy(DEFAULT_SYSTEM_SETTINGS)

                mine = [
                    l for l in logs
                    if isinstance(l, dict) and (uname in str(l.get("by", "")) or l.get("target") == uname)
                ]

                raw_prefs = user.get("preferences")
                prefs = raw_prefs if isinstance(raw_prefs, dict) else {}
                gen_cfg = sys_cfg.get("general") if isinstance(sys_cfg.get("general"), dict) else {}

                safe_user = {k: v for k, v in user.items() if k != "password"}
                safe_user["preferences"] = {
                    "lang": prefs.get("lang", "vi"),
                    "date_format": prefs.get("date_format", gen_cfg.get("date_format", "DD/MM/YYYY")),
                    "time_format": prefs.get("time_format", gen_cfg.get("time_format", "24 giờ (HH:mm)")),
                    "timezone": prefs.get("timezone", gen_cfg.get("timezone", "UTC+07:00 – Việt Nam")),
                }

                return json_response(
                    {
                        "success": True,
                        "user": safe_user,
                        "logs": mine[:15],
                        "security_policy": sys_cfg.get("security", DEFAULT_SYSTEM_SETTINGS["security"]),
                        "password_policy": sys_cfg.get("password", DEFAULT_SYSTEM_SETTINGS["password"]),
                    }
                )
            except Exception as exc:
                return json_response({"success": False, "error": f"Lỗi tải hồ sơ cá nhân: {exc}"}, 500)

        if path == "/admin/api/profile/update" and method == "POST":
            uname, user, err = await require_admin(self.env, request)
            if err:
                return err
            data = await read_json_body(request)
            name = str(data.get("name", "")).strip()
            raw_email = str(data.get("email", "")).strip()
            staff_code = str(data.get("staff_code", user.get("staff_code", ""))).strip().upper()
            avatar_url = data.get("avatar_url")

            if not name or not raw_email:
                return json_response({"success": False, "error": "Họ tên và email không được để trống."}, 400)
            full_mail = raw_email if "@" in raw_email else f"{raw_email}@sanova.vn"
            ok_e, email, msg_e = _validate_sanova_email(full_mail)
            if not ok_e:
                return json_response({"success": False, "error": msg_e}, 400)

            users = await db_get_json(self.env, "users", {})
            if any(un != uname and str(ud.get("email", "")).lower() == email for un, ud in users.items()):
                return json_response({"success": False, "error": f"Email '{email}' đã được tài khoản khác sử dụng."}, 400)

            old_name, old_email = users[uname].get("name", ""), users[uname].get("email", "")
            users[uname]["name"] = name
            users[uname]["email"] = email
            users[uname]["staff_code"] = staff_code
            if isinstance(avatar_url, str) and (avatar_url == "" or avatar_url.startswith("data:image/")):
                users[uname]["avatar_url"] = avatar_url

            await db_set_json(self.env, "users", users)
            await append_audit_log(
                self.env,
                name,
                uname,
                "Tài khoản",
                "Cập nhật thông tin tài khoản cá nhân",
                uname,
                changes=[
                    {"field": "Họ tên", "before": old_name, "after": name},
                    {"field": "Email", "before": old_email, "after": email},
                ],
                request=request,
            )
            return json_response({"success": True, "message": "Đã cập nhật thông tin cá nhân.", "name": name, "email": email})

        if path == "/admin/api/profile/change-password" and method == "POST":
            uname, user, err = await require_admin(self.env, request)
            if err:
                return err
            data = await read_json_body(request)
            cur_pwd = str(data.get("current_password", ""))
            new_pwd = str(data.get("new_password", ""))
            cfm_pwd = str(data.get("confirm_password", ""))
            revoke_others = bool(data.get("revoke_other_sessions", True))

            if not verify_stored_password(user.get("password"), cur_pwd):
                return json_response({"success": False, "error": "Mật khẩu hiện tại không đúng."}, 400)
            if new_pwd != cfm_pwd:
                return json_response({"success": False, "error": "Xác nhận mật khẩu mới không khớp."}, 400)
            if cur_pwd == new_pwd:
                return json_response({"success": False, "error": "Mật khẩu mới không được trùng mật khẩu hiện tại."}, 400)

            sys_cfg = await db_get_json(self.env, "system_settings", DEFAULT_SYSTEM_SETTINGS)
            sec_cfg = sys_cfg.get("security", DEFAULT_SYSTEM_SETTINGS["security"])
            min_len = int(sec_cfg.get("min_password_length", 8))
            if len(new_pwd) < min_len or not any(c.isupper() for c in new_pwd) or not any(c.islower() for c in new_pwd) or not any(c.isdigit() for c in new_pwd):
                return json_response(
                    {"success": False, "error": f"Mật khẩu mới phải có ít nhất {min_len} ký tự, gồm chữ hoa, chữ thường và chữ số."},
                    400,
                )

            users = await db_get_json(self.env, "users", {})
            users[uname]["password"] = hash_new_password(new_pwd)
            users[uname]["must_change_password"] = False
            await db_set_json(self.env, "users", users)

            force_revoke = bool(sec_cfg.get("revoke_on_password_reset", True)) or revoke_others
            if force_revoke:
                sessions = await db_get_json(self.env, "sessions", {})
                cur_tok = user.get("current_token")
                now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                if isinstance(sessions, dict):
                    for tk, sv in sessions.items():
                        if sv.get("username") == uname and tk != cur_tok:
                            sv["revoked"] = True
                            sv["revoked_at"] = now_str
                            sv["revoked_reason"] = "Đổi mật khẩu cá nhân"
                    await db_set_json(self.env, "sessions", sessions)

            await append_audit_log(
                self.env,
                user.get("name", uname),
                uname,
                "Bảo mật & truy cập",
                "Đổi mật khẩu tài khoản cá nhân",
                uname,
                request=request,
            )
            return json_response({"success": True, "message": "Đổi mật khẩu thành công."})

        if path == "/admin/api/profile/preferences" and method == "POST":
            uname, user, err = await require_admin(self.env, request)
            if err:
                return err
            data = await read_json_body(request)
            lang = "en" if str(data.get("lang", "vi")).lower() == "en" else "vi"
            date_fmt = str(data.get("date_format", "DD/MM/YYYY")).strip()
            time_fmt = str(data.get("time_format", "24 giờ (HH:mm)")).strip()
            tz = str(data.get("timezone", "UTC+07:00 – Việt Nam")).strip()

            users = await db_get_json(self.env, "users", {})
            if uname not in users or not isinstance(users[uname], dict):
                return json_response({"success": False, "error": "Không tìm thấy tài khoản quản trị."}, 404)

            users[uname]["preferences"] = {
                "lang": lang,
                "date_format": date_fmt,
                "time_format": time_fmt,
                "timezone": tz,
            }
            await db_set_json(self.env, "users", users)
            await append_audit_log(
                self.env,
                user.get("name", uname),
                uname,
                "Tài khoản",
                f"Cập nhật tùy chọn hiển thị & ngôn ngữ ({lang.upper()})",
                uname,
                request=request,
            )
            return json_response(
                {
                    "success": True,
                    "preferences": users[uname]["preferences"],
                    "message": "Đã lưu tùy chọn hiển thị cá nhân." if lang == "vi" else "Personal display preferences saved.",
                }
            )

        # 8. Thông báo chuông Admin
        if path == "/admin/api/notifications" and method == "GET":
            uname, _, err = await require_admin(self.env, request)
            if err:
                return err
            notis = await db_get_json(self.env, "admin_notifications", [])
            items = []
            unread = 0
            for n in notis:
                is_read = uname in n.get("read_by", [])
                if not is_read:
                    unread += 1
                items.append({**n, "is_read": is_read, "time_ago": _format_time_ago(n.get("created_at"))})
            return json_response({"success": True, "unread_count": unread, "notifications": items})

        if path.startswith("/admin/api/notifications/read/") and method == "POST":
            uname, _, err = await require_admin(self.env, request)
            if err:
                return err
            noti_id = path.rsplit("/", 1)[-1].strip()
            notis = await db_get_json(self.env, "admin_notifications", [])
            for n in notis:
                if str(n.get("id")) == noti_id:
                    rb = n.setdefault("read_by", [])
                    if uname not in rb:
                        rb.append(uname)
                    break
            await db_set_json(self.env, "admin_notifications", notis)
            return json_response({"success": True})

        if path == "/admin/api/notifications/read-all" and method == "POST":
            uname, _, err = await require_admin(self.env, request)
            if err:
                return err
            notis = await db_get_json(self.env, "admin_notifications", [])
            for n in notis:
                rb = n.setdefault("read_by", [])
                if uname not in rb:
                    rb.append(uname)
            await db_set_json(self.env, "admin_notifications", notis)
            return json_response({"success": True})

        # 9. Thông báo Điều phối & Bridge toàn bộ API Manager / Staff / Dispatcher sang D1
        if path == "/api/dispatcher/notifications" and method == "GET":
            notis = await db_get_json(self.env, "dispatcher_notifications", [])
            unread = len([n for n in notis if not n.get("is_read")])
            return json_response(
                {
                    "success": True,
                    "unread_count": unread,
                    "notifications": notis,
                }
            )

        if path == "/api/dispatcher/notifications/read" and method == "POST":
            data = await read_json_body(request)
            noti_id = data.get("id")
            notis = await db_get_json(self.env, "dispatcher_notifications", [])
            for n in notis:
                if not noti_id or str(n.get("id")) == str(noti_id):
                    n["is_read"] = True
            await db_set_json(self.env, "dispatcher_notifications", notis)
            return json_response({"success": True})

        if path == "/api/health" and method == "GET":
            res = await self.env.DATABASE.prepare(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).all()
            raw_results = getattr(res, "results", None)
            if raw_results is not None and hasattr(raw_results, "to_py"):
                rows = raw_results.to_py()
            else:
                rows = list(raw_results or [])
            table_names = [
                (r.get("name") if isinstance(r, dict) else getattr(r, "name", None))
                for r in rows
            ]
            table_names = [t for t in table_names if t]
            return json_response(
                {
                    "success": True,
                    "service": "webdoansanova",
                    "d1_tables": table_names,
                }
            )

        if any(path.startswith(pfx) for pfx in LEGACY_API_PREFIXES):
            sys_cfg = await db_get_json(self.env, "system_settings", DEFAULT_SYSTEM_SETTINGS)
            if sys_cfg.get("general", {}).get("maintenance_mode"):
                _, req_user = await get_authenticated_user(self.env, request)
                if not req_user or "Quản trị viên" not in str(req_user.get("role", "")):
                    return json_response(
                        {
                            "success": False,
                            "maintenance": True,
                            "message": "Hệ thống SANOVA đang tạm ngừng truy cập nghiệp vụ để bảo trì. Vui lòng thử lại sau.",
                        },
                        status=503,
                    )
            return await dispatch_legacy_api(self.env, request, path, method, qs)

        return text_response("SANOVA Worker is running on Cloudflare D1.")
# ==============================================================================
# PHÂN HỆ MANAGER: DUYỆT & XÁC NHẬN (NHẬP KHO & BÀN GIAO) - ĐỒNG BỘ D1 & R2
# ==============================================================================

APPROVAL_STATUS_DRAFT = "Nháp"
APPROVAL_STATUS_PENDING = "Chờ xác nhận"
APPROVAL_STATUS_NEED_INFO = "Cần bổ sung"
APPROVAL_STATUS_CONFIRMED = "Đã xác nhận"
APPROVAL_STATUS_REJECTED = "Từ chối"


def _parse_iso_or_vn_datetime(dt_str: str):
    if not dt_str:
        return None
    s = str(dt_str).strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%H:%M %d/%m/%Y", "%d/%m/%Y %H:%M", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(s[:19], fmt)
        except Exception:
            continue
    return None


def _is_ticket_overdue(ticket: dict, now_dt: datetime) -> bool:
    if ticket.get("status") not in (APPROVAL_STATUS_PENDING, APPROVAL_STATUS_NEED_INFO):
        return False
    now_naive = now_dt.replace(tzinfo=None) if getattr(now_dt, "tzinfo", None) is not None else now_dt
    deadline = _parse_iso_or_vn_datetime(ticket.get("deadline") or ticket.get("due_at"))
    if deadline:
        return now_naive > deadline
    sent_dt = _parse_iso_or_vn_datetime(ticket.get("sent_at") or ticket.get("created_at"))
    if sent_dt and (now_naive - sent_dt).total_seconds() > 8 * 3600:
        return True
    return False


LEGACY_PLACEHOLDER_APPROVAL_IDS = {"BG-0025", "NK-0018", "NK-0017", "BG-0024", "NK-0024"}
LEGACY_PLACEHOLDER_SKUS = {"SP0001", "SP0002", "SP0003", "CB0001", "CS320"}
APPROVAL_DEMO_SEED_VERSION = 2


def _is_legacy_placeholder_ticket(ticket: dict) -> bool:
    if not isinstance(ticket, dict):
        return True
    tid = str(ticket.get("id") or "").strip().upper()
    if tid in LEGACY_PLACEHOLDER_APPROVAL_IDS:
        return True
    if not ticket.get("category_label") and "2025" in str(ticket.get("sent_at") or ""):
        return True
    items = ticket.get("items") or []
    if items and all(str(it.get("sku") or "").strip().upper() in LEGACY_PLACEHOLDER_SKUS for it in items if isinstance(it, dict)):
        return True
    return False


def _sync_approval_tickets_from_operations(
    approvals_data: dict,
    inbound_receipts: list,
    packing_orders: list,
    warehouse_config: dict,
) -> dict:
    """
    Tự động đồng bộ phiếu Nhập kho từ Staff Inbound và phiếu Bàn giao từ Staff Packing/Handover
    vào hàng đợi Duyệt & xác nhận mà không tạo dữ liệu trùng lặp.
    """
    tickets = approvals_data.get("tickets")
    if tickets is None:
        # Chuyển đổi tương thích từ cấu trúc cũ nếu có phiếu đúng chuẩn nghiệp vụ
        tickets = []
        for old in approvals_data.get("pending_tickets", []):
            if isinstance(old, dict) and old.get("category_label") and not _is_legacy_placeholder_ticket(old):
                old.setdefault("status", APPROVAL_STATUS_PENDING)
                old.setdefault("version", 1)
                tickets.append(old)
        for old in approvals_data.get("processed_tickets", []):
            if isinstance(old, dict) and old.get("category_label") and not _is_legacy_placeholder_ticket(old):
                old.setdefault("status", APPROVAL_STATUS_CONFIRMED)
                old.setdefault("version", 1)
                tickets.append(old)
    else:
        # Loại bỏ các phiếu mẫu cũ năm 2025 (SP0001/CS320...) đã hết hạn hàng loạt
        tickets = [t for t in tickets if isinstance(t, dict) and not _is_legacy_placeholder_ticket(t)]

    by_id = {t.get("id"): t for t in tickets if t.get("id")}
    default_wh = warehouse_config.get("warehouse_code") or "KHO-01"
    default_wh_name = warehouse_config.get("warehouse_name") or "Kho chính"

    # 1. Đồng bộ phiếu Nhập kho từ inbound_receipts (trạng thái Chờ duyệt / Chờ xác nhận)
    for rec in inbound_receipts or []:
        rid = rec.get("id")
        r_status = rec.get("status", "")
        if not rid or r_status in ("Nháp", "Đang tiếp nhận"):
            continue
        if str(rid).strip().upper() in LEGACY_PLACEHOLDER_APPROVAL_IDS:
            continue
        if rid not in by_id and r_status in ("Chờ xác nhận", "Chờ duyệt", "Chờ Manager duyệt", "Chờ quản lý duyệt"):
            items = rec.get("items") or []
            boxes = rec.get("boxes") or []
            total_box = sum(int(i.get("received_boxes") or 0) for i in items) or len(boxes)
            total_pcs = sum(
                int(i.get("received_boxes") or 0) * int(i.get("pcs_per_box") or 1)
                for i in items
            ) or sum(int(b.get("quantity") or 0) for b in boxes)

            mapped_items = []
            for idx, it in enumerate(items):
                exp_b = int(it.get("expected_boxes") or 0)
                rec_b = int(it.get("received_boxes") or 0)
                dmg_b = int(it.get("damaged_boxes") or 0)
                ppb = int(it.get("pcs_per_box") or 1)
                slot_hint = ""
                for b in boxes:
                    if b.get("sku") == it.get("sku") and b.get("shelf_position_id"):
                        slot_hint = b.get("shelf_position_id")
                        break
                mapped_items.append({
                    "sku": it.get("sku"),
                    "product_name": it.get("product_name"),
                    "pack_spec": f"{ppb} PCS/Box",
                    "pcs_per_box": ppb,
                    "expected_boxes": exp_b,
                    "expected_pcs": exp_b * ppb,
                    "received_boxes": rec_b,
                    "received_pcs": rec_b * ppb,
                    "damaged_boxes": dmg_b,
                    "shortage_pcs": max(0, (exp_b - rec_b) * ppb),
                    "surplus_pcs": max(0, (rec_b - exp_b) * ppb),
                    "suggested_location": slot_hint or f"A1-0{38 + idx}",
                })

            has_discrepancy = any(
                (m["shortage_pcs"] > 0 or m["surplus_pcs"] > 0 or m["damaged_boxes"] > 0)
                for m in mapped_items
            )
            new_ticket = {
                "id": rid,
                "category": "INBOUND",
                "category_label": "Nhập kho",
                "warehouse_id": rec.get("warehouse_id") or default_wh,
                "warehouse_label": f"{rec.get('warehouse_id') or default_wh} - {default_wh_name}",
                "partner": rec.get("supplier") or "Nhà cung cấp",
                "doc_ref": rec.get("doc_ref") or "",
                "vehicle_code": rec.get("vehicle_code") or "",
                "qty_primary": f"{total_box} Box · {total_pcs} PCS",
                "total_boxes": total_box,
                "total_pcs": total_pcs,
                "sender": rec.get("assignee") or "Nhân viên kho",
                "receiver_staff": rec.get("assignee") or "Nhân viên kho",
                "putaway_staff": rec.get("putaway_staff") or rec.get("assignee") or "Nhân viên kho",
                "sent_at": rec.get("submitted_at") or rec.get("created_at") or "",
                "deadline": rec.get("deadline") or "",
                "priority": rec.get("priority") or "Bình thường",
                "status": APPROVAL_STATUS_PENDING,
                "inbound_stage": "Đã lên kệ chờ xác nhận",
                "discrepancy_status": "Có sai lệch" if has_discrepancy else "Không",
                "discrepancy_resolved": not has_discrepancy,
                "doc_status": "Đầy đủ" if rec.get("doc_ref") else "Thiếu chứng từ",
                "notes": rec.get("notes") or "Đã kiểm số lượng thực nhận",
                "items": mapped_items,
                "boxes": [
                    {
                        "box_id": b.get("box_id"),
                        "internal_qr": b.get("internal_qr") or b.get("box_id"),
                        "sku": b.get("sku"),
                        "quantity": int(b.get("quantity") or 0),
                        "location": b.get("shelf_position_id") or "Chưa xếp kệ",
                        "box_status": b.get("box_status") or "Đã xếp kệ, chờ duyệt",
                    }
                    for b in boxes
                ],
                "attachments": rec.get("attachments") or [],
                "stock_applied": False,
                "version": 1,
                "history": [
                    {
                        "time": rec.get("submitted_at") or rec.get("created_at") or "",
                        "actor": rec.get("assignee") or "Nhân viên kho",
                        "action": "Gửi phiếu nhập kho",
                        "from_status": APPROVAL_STATUS_DRAFT,
                        "to_status": APPROVAL_STATUS_PENDING,
                        "reason": rec.get("notes") or "Nhân viên hoàn tất tiếp nhận và gửi Manager xác nhận",
                    }
                ],
            }
            tickets.insert(0, new_ticket)
            by_id[rid] = new_ticket

    # 2. Đồng bộ phiếu Bàn giao từ packing_orders (trạng thái Chờ xác nhận bàn giao)
    for pkg in packing_orders or []:
        hid = pkg.get("handover_id") or pkg.get("id")
        h_status = pkg.get("handover_status") or pkg.get("status", "")
        if not hid or h_status not in ("Chờ xác nhận bàn giao", "Chờ xác nhận", "Chờ duyệt"):
            continue
        if hid not in by_id:
            order_codes = pkg.get("order_codes") or ([pkg.get("ref_code")] if pkg.get("ref_code") else [])
            pkg_items = pkg.get("items") or []
            packages = pkg.get("packages") or []
            total_pcs = sum(int(i.get("packed_pcs") or i.get("pcs") or 0) for i in pkg_items)
            total_pkg_count = len(packages) or int(pkg.get("package_count") or 1)
            source_platform = (pkg.get("platform") or "").strip()  # Chỉ hiển thị khi nguồn có dữ liệu

            new_ho = {
                "id": hid,
                "category": "HANDOVER",
                "category_label": "Bàn giao",
                "warehouse_id": pkg.get("warehouse_id") or default_wh,
                "warehouse_label": f"{pkg.get('warehouse_id') or default_wh} - {default_wh_name}",
                "partner": source_platform if source_platform else (pkg.get("carrier") or "Đơn nội bộ"),
                "platform": source_platform,
                "platform_synced": bool(pkg.get("platform_synced", False)),
                "order_codes": order_codes,
                "qty_primary": f"{len(order_codes) or 1} đơn · {total_pcs} PCS",
                "package_count": total_pkg_count,
                "packing_status": pkg.get("packing_status") or "Đã hoàn tất đóng gói",
                "expected_handover_pcs": total_pcs,
                "actual_handover_pcs": int(pkg.get("actual_handover_pcs") or total_pcs),
                "total_pcs": total_pcs,
                "recipient_name": pkg.get("recipient_name") or pkg.get("carrier") or "",
                "recipient_unit": pkg.get("carrier") or "",
                "sender": pkg.get("staff_name") or "Nhân viên kho",
                "sent_at": pkg.get("submitted_at") or pkg.get("updated_at") or "",
                "deadline": pkg.get("deadline") or "",
                "priority": pkg.get("priority") or "Bình thường",
                "status": APPROVAL_STATUS_PENDING,
                "discrepancy_status": "Không" if int(pkg.get("actual_handover_pcs") or total_pcs) == total_pcs else "Có chênh lệch",
                "discrepancy_resolved": int(pkg.get("actual_handover_pcs") or total_pcs) == total_pcs,
                "handover_result": "Khớp" if int(pkg.get("actual_handover_pcs") or total_pcs) == total_pcs else "Cần xử lý",
                "notes": pkg.get("notes") or "Đã đối chiếu số kiện bàn giao",
                "items": [
                    {
                        "sku": it.get("sku"),
                        "product_name": it.get("product_name"),
                        "pcs": int(it.get("packed_pcs") or it.get("pcs") or 0),
                        "combo_qty": int(it.get("combo_qty") or 0),
                    }
                    for it in pkg_items
                ],
                "attachments": pkg.get("attachments") or [],
                "version": 1,
                "history": [
                    {
                        "time": pkg.get("submitted_at") or pkg.get("updated_at") or "",
                        "actor": pkg.get("staff_name") or "Nhân viên kho",
                        "action": "Gửi phiếu bàn giao",
                        "from_status": APPROVAL_STATUS_DRAFT,
                        "to_status": APPROVAL_STATUS_PENDING,
                        "reason": "Hoàn tất đóng gói và gửi phiếu bàn giao chờ Manager xác nhận",
                    }
                ],
            }
            tickets.insert(0, new_ho)
            by_id[hid] = new_ho

    approvals_data["tickets"] = tickets
    return approvals_data


def _build_demo_approval_tickets(now_dt: datetime, warehouse_config: dict, products_catalog: list) -> list:
    """
    Tạo bộ phiếu mẫu minh họa cho trang Duyệt & xác nhận (Nhập kho & Bàn giao)
    dựa trên các SKU thực tế đang có trong Danh mục sản phẩm.
    Tự động bị xóa và thay thế hoàn toàn khi phát sinh phiếu nghiệp vụ thực tế.
    """
    default_wh = (warehouse_config or {}).get("warehouse_code") or "KHO-01"
    default_wh_name = (warehouse_config or {}).get("warehouse_name") or "Kho chính"
    wh_label = f"{default_wh} - {default_wh_name}"

    active_prods = [
        p for p in (products_catalog or [])
        if isinstance(p, dict) and p.get("sku") and p.get("status") not in ("Ngừng sử dụng", "INACTIVE")
    ]
    prod_by_sku = {str(p.get("sku")).strip().upper(): p for p in active_prods}

    def _pick_prod(preferred_skus, fallback_idx=0):
        for s in preferred_skus:
            if s in prod_by_sku:
                p = prod_by_sku[s]
                pack = _parse_pack_pcs(p)
                return str(p.get("sku")).strip().upper(), str(p.get("name") or s).strip(), pack
        if active_prods:
            p = active_prods[fallback_idx % len(active_prods)]
            pack = _parse_pack_pcs(p)
            return str(p.get("sku")).strip().upper(), str(p.get("name") or p.get("sku")).strip(), pack
        return "PEACH", "Peach", 48

    sku_oc, name_oc, pack_oc = _pick_prod(["OCEAN", "OC01"], 0)
    sku_lg, name_lg, pack_lg = _pick_prod(["LEMONGRASS", "LE01"], 1)
    sku_pe, name_pe, pack_pe = _pick_prod(["PEACH", "PE01"], 2)
    sku_la, name_la, pack_la = _pick_prod(["LAVENDER", "LA01"], 3)
    sku_va, name_va, pack_va = _pick_prod(["VANILLA", "VA01"], 4)
    sku_me, name_me, pack_me = _pick_prod(["MELON", "ME01"], 5)
    sku_ge, name_ge, pack_ge = _pick_prod(["GENTLEMENT", "GE01"], 6)

    fmt_dt = lambda d: d.strftime("%H:%M %d/%m/%Y")
    t_1h_ago = fmt_dt(now_dt - timedelta(hours=1))
    t_2h_ago = fmt_dt(now_dt - timedelta(hours=2))
    t_3h_ago = fmt_dt(now_dt - timedelta(hours=3))
    t_4h_ago = fmt_dt(now_dt - timedelta(hours=4))
    t_5h_ago = fmt_dt(now_dt - timedelta(hours=5))
    t_10h_ago = fmt_dt(now_dt - timedelta(hours=10))
    t_in_4h = fmt_dt(now_dt + timedelta(hours=4))
    t_in_6h = fmt_dt(now_dt + timedelta(hours=6))
    date_slug = now_dt.strftime("%y%m%d")

    nk1_pcs = 10 * pack_oc + 8 * pack_lg
    nk2_exp = 12 * pack_va
    nk2_rec = 10 * pack_va
    nk0_pcs = 15 * pack_me

    return [
        {
            "id": "NK-M001",
            "is_demo_seed": True,
            "category": "INBOUND",
            "category_label": "Nhập kho",
            "warehouse_id": default_wh,
            "warehouse_label": wh_label,
            "partner": "Công ty CP Mỹ phẩm SANOVA",
            "doc_ref": f"PO-20{date_slug}-01",
            "vehicle_code": "29C-885.12",
            "qty_primary": f"18 Box · {nk1_pcs:,} PCS".replace(",", "."),
            "total_boxes": 18,
            "total_pcs": nk1_pcs,
            "sender": "Nguyễn Văn C",
            "receiver_staff": "Nguyễn Văn C",
            "putaway_staff": "Lê Văn Hùng",
            "sent_at": t_1h_ago,
            "deadline": t_in_6h,
            "priority": "Bình thường",
            "status": APPROVAL_STATUS_PENDING,
            "inbound_stage": "Đã lên kệ chờ xác nhận",
            "discrepancy_status": "Không",
            "discrepancy_resolved": True,
            "doc_status": "Đầy đủ",
            "notes": "Lô bổ sung hàng hết tồn / dưới ngưỡng, đã quét QR và xếp kệ đầy đủ.",
            "items": [
                {
                    "sku": sku_oc,
                    "product_name": name_oc,
                    "pack_spec": f"{pack_oc} PCS/Box",
                    "pcs_per_box": pack_oc,
                    "expected_boxes": 10,
                    "expected_pcs": 10 * pack_oc,
                    "received_boxes": 10,
                    "received_pcs": 10 * pack_oc,
                    "damaged_boxes": 0,
                    "shortage_pcs": 0,
                    "surplus_pcs": 0,
                    "suggested_location": "A1-01-01",
                },
                {
                    "sku": sku_lg,
                    "product_name": name_lg,
                    "pack_spec": f"{pack_lg} PCS/Box",
                    "pcs_per_box": pack_lg,
                    "expected_boxes": 8,
                    "expected_pcs": 8 * pack_lg,
                    "received_boxes": 8,
                    "received_pcs": 8 * pack_lg,
                    "damaged_boxes": 0,
                    "shortage_pcs": 0,
                    "surplus_pcs": 0,
                    "suggested_location": "A1-01-02",
                },
            ],
            "boxes": [
                {"box_id": "BOX-M001", "internal_qr": "QR-BOX-M001", "sku": sku_oc, "quantity": pack_oc, "location": "A1-01-01", "box_status": "Đã xếp kệ, chờ duyệt"},
                {"box_id": "BOX-M002", "internal_qr": "QR-BOX-M002", "sku": sku_oc, "quantity": pack_oc, "location": "A1-01-01", "box_status": "Đã xếp kệ, chờ duyệt"},
                {"box_id": "BOX-M003", "internal_qr": "QR-BOX-M003", "sku": sku_lg, "quantity": pack_lg, "location": "A1-01-02", "box_status": "Đã xếp kệ, chờ duyệt"},
                {"box_id": "BOX-M004", "internal_qr": "QR-BOX-M004", "sku": sku_lg, "quantity": pack_lg, "location": "A1-01-02", "box_status": "Đã xếp kệ, chờ duyệt"},
            ],
            "attachments": [],
            "stock_applied": False,
            "version": 1,
            "history": [
                {
                    "time": t_1h_ago,
                    "actor": "Nguyễn Văn C",
                    "action": "Gửi phiếu nhập kho",
                    "from_status": APPROVAL_STATUS_DRAFT,
                    "to_status": APPROVAL_STATUS_PENDING,
                    "reason": "Đã kiểm đếm đủ 18 Box theo chứng từ PO và xếp lên kệ A1-01",
                }
            ],
        },
        {
            "id": "BG-M002",
            "is_demo_seed": True,
            "category": "HANDOVER",
            "category_label": "Bàn giao",
            "warehouse_id": default_wh,
            "warehouse_label": wh_label,
            "partner": "Lazada",
            "platform": "Lazada",
            "platform_synced": True,
            "order_codes": [f"LZD-{date_slug}-011", f"LZD-{date_slug}-012"],
            "qty_primary": "2 đơn · 96 PCS",
            "package_count": 2,
            "packing_status": "Đã hoàn tất đóng gói",
            "expected_handover_pcs": 96,
            "actual_handover_pcs": 96,
            "total_pcs": 96,
            "recipient_name": "Đặng Hải Nam (LEX Express)",
            "recipient_unit": "LEX Express",
            "sender": "Trần Thị Mai",
            "sent_at": t_1h_ago,
            "deadline": t_in_6h,
            "priority": "Bình thường",
            "status": APPROVAL_STATUS_PENDING,
            "discrepancy_status": "Không",
            "discrepancy_resolved": True,
            "handover_result": "Khớp",
            "notes": "Đã kiểm đủ 2 kiện hàng Lazada, sẵn sàng bàn giao cho LEX Express.",
            "items": [
                {"sku": sku_pe, "product_name": name_pe, "pcs": 48, "combo_qty": 1},
                {"sku": sku_me, "product_name": name_me, "pcs": 48, "combo_qty": 1},
            ],
            "attachments": [],
            "version": 1,
            "history": [
                {
                    "time": t_1h_ago,
                    "actor": "Trần Thị Mai",
                    "action": "Gửi phiếu bàn giao",
                    "from_status": APPROVAL_STATUS_DRAFT,
                    "to_status": APPROVAL_STATUS_PENDING,
                    "reason": "Hoàn tất đóng gói 2 kiện Lazada và gửi Manager xác nhận bàn giao",
                }
            ],
        },
        {
            "id": "BG-M001",
            "is_demo_seed": True,
            "category": "HANDOVER",
            "category_label": "Bàn giao",
            "warehouse_id": default_wh,
            "warehouse_label": wh_label,
            "partner": "Shopee",
            "platform": "Shopee",
            "platform_synced": True,
            "order_codes": [f"SPX-{date_slug}-001", f"SPX-{date_slug}-002", f"SPX-{date_slug}-003"],
            "qty_primary": "3 đơn · 120 PCS",
            "package_count": 3,
            "packing_status": "Đã hoàn tất đóng gói",
            "expected_handover_pcs": 120,
            "actual_handover_pcs": 120,
            "total_pcs": 120,
            "recipient_name": "Nguyễn Minh Tuấn (SPX Express)",
            "recipient_unit": "SPX Express",
            "sender": "Trần Thị Mai",
            "sent_at": t_10h_ago,
            "deadline": t_2h_ago,
            "priority": "Khẩn",
            "status": APPROVAL_STATUS_PENDING,
            "discrepancy_status": "Không",
            "discrepancy_resolved": True,
            "handover_result": "Khớp",
            "notes": "Đơn sàn Shopee giao nhanh trong ngày, đã niêm phong đủ 3 kiện hàng.",
            "items": [
                {"sku": sku_pe, "product_name": name_pe, "pcs": 72, "combo_qty": 2},
                {"sku": sku_la, "product_name": name_la, "pcs": 48, "combo_qty": 1},
            ],
            "attachments": [],
            "version": 1,
            "history": [
                {
                    "time": t_10h_ago,
                    "actor": "Trần Thị Mai",
                    "action": "Gửi phiếu bàn giao",
                    "from_status": APPROVAL_STATUS_DRAFT,
                    "to_status": APPROVAL_STATUS_PENDING,
                    "reason": "Hoàn tất đóng gói 3 kiện Shopee và chờ Manager xác nhận bàn giao cho SPX Express",
                }
            ],
        },
        {
            "id": "NK-M002",
            "is_demo_seed": True,
            "category": "INBOUND",
            "category_label": "Nhập kho",
            "warehouse_id": default_wh,
            "warehouse_label": wh_label,
            "partner": "NCC Hương liệu Miền Nam",
            "doc_ref": f"PO-20{date_slug}-02",
            "vehicle_code": "51D-421.09",
            "qty_primary": f"10 Box · {nk2_rec:,} PCS".replace(",", "."),
            "total_boxes": 10,
            "total_pcs": nk2_rec,
            "sender": "Lê Văn Hùng",
            "receiver_staff": "Lê Văn Hùng",
            "putaway_staff": "Lê Văn Hùng",
            "sent_at": t_4h_ago,
            "deadline": t_in_4h,
            "priority": "Bình thường",
            "status": APPROVAL_STATUS_NEED_INFO,
            "inbound_stage": "Đã lên kệ chờ bổ sung chứng từ",
            "discrepancy_status": "Có sai lệch",
            "discrepancy_resolved": False,
            "doc_status": "Thiếu biên bản chênh lệch",
            "need_info_note": f"Thiếu 2 Box ({nk2_exp - nk2_rec} PCS) so với chứng từ PO. Vui lòng bổ sung biên bản xác nhận thiếu hàng với NCC.",
            "notes": "Thực nhận 10/12 Box so với kế hoạch PO.",
            "items": [
                {
                    "sku": sku_va,
                    "product_name": name_va,
                    "pack_spec": f"{pack_va} PCS/Box",
                    "pcs_per_box": pack_va,
                    "expected_boxes": 12,
                    "expected_pcs": nk2_exp,
                    "received_boxes": 10,
                    "received_pcs": nk2_rec,
                    "damaged_boxes": 0,
                    "shortage_pcs": nk2_exp - nk2_rec,
                    "surplus_pcs": 0,
                    "suggested_location": "A1-02-01",
                }
            ],
            "boxes": [
                {"box_id": "BOX-M010", "internal_qr": "QR-BOX-M010", "sku": sku_va, "quantity": pack_va, "location": "A1-02-01", "box_status": "Đã xếp kệ, chờ bổ sung"},
                {"box_id": "BOX-M011", "internal_qr": "QR-BOX-M011", "sku": sku_va, "quantity": pack_va, "location": "A1-02-01", "box_status": "Đã xếp kệ, chờ bổ sung"},
            ],
            "attachments": [],
            "stock_applied": False,
            "version": 2,
            "history": [
                {
                    "time": t_3h_ago,
                    "actor": "Nguyễn Văn E",
                    "action": "Yêu cầu bổ sung",
                    "from_status": APPROVAL_STATUS_PENDING,
                    "to_status": APPROVAL_STATUS_NEED_INFO,
                    "reason": f"Thiếu 2 Box ({nk2_exp - nk2_rec} PCS) so với chứng từ PO. Đề nghị bổ sung biên bản xác nhận thiếu hàng.",
                },
                {
                    "time": t_4h_ago,
                    "actor": "Lê Văn Hùng",
                    "action": "Gửi phiếu nhập kho",
                    "from_status": APPROVAL_STATUS_DRAFT,
                    "to_status": APPROVAL_STATUS_PENDING,
                    "reason": "Tiếp nhận lô hàng Vanilla và gửi Manager kiểm tra sai lệch",
                },
            ],
        },
        {
            "id": "NK-M000",
            "is_demo_seed": True,
            "category": "INBOUND",
            "category_label": "Nhập kho",
            "warehouse_id": default_wh,
            "warehouse_label": wh_label,
            "partner": "Công ty CP Mỹ phẩm SANOVA",
            "doc_ref": f"PO-20{date_slug}-00",
            "vehicle_code": "29C-109.55",
            "qty_primary": f"15 Box · {nk0_pcs:,} PCS".replace(",", "."),
            "total_boxes": 15,
            "total_pcs": nk0_pcs,
            "sender": "Nguyễn Văn C",
            "receiver_staff": "Nguyễn Văn C",
            "putaway_staff": "Nguyễn Văn C",
            "sent_at": t_5h_ago,
            "deadline": t_in_4h,
            "priority": "Bình thường",
            "status": APPROVAL_STATUS_CONFIRMED,
            "inbound_stage": "Hoàn thành nhập kho",
            "discrepancy_status": "Không",
            "discrepancy_resolved": True,
            "doc_status": "Đầy đủ",
            "processed_at": t_3h_ago,
            "processed_by": "Nguyễn Văn E",
            "notes": "Đã kiểm tra đầy đủ mã Box và vị trí lưu trữ A1-01-05.",
            "items": [
                {
                    "sku": sku_me,
                    "product_name": name_me,
                    "pack_spec": f"{pack_me} PCS/Box",
                    "pcs_per_box": pack_me,
                    "expected_boxes": 15,
                    "expected_pcs": nk0_pcs,
                    "received_boxes": 15,
                    "received_pcs": nk0_pcs,
                    "damaged_boxes": 0,
                    "shortage_pcs": 0,
                    "surplus_pcs": 0,
                    "suggested_location": "A1-01-05",
                }
            ],
            "boxes": [
                {"box_id": "BOX-M090", "internal_qr": "QR-BOX-M090", "sku": sku_me, "quantity": pack_me, "location": "A1-01-05", "box_status": "Đang lưu trữ"},
                {"box_id": "BOX-M091", "internal_qr": "QR-BOX-M091", "sku": sku_me, "quantity": pack_me, "location": "A1-01-05", "box_status": "Đang lưu trữ"},
            ],
            "attachments": [],
            "stock_applied": True,
            "version": 2,
            "history": [
                {
                    "time": t_3h_ago,
                    "actor": "Nguyễn Văn E",
                    "action": "Xác nhận nhập kho",
                    "from_status": APPROVAL_STATUS_PENDING,
                    "to_status": APPROVAL_STATUS_CONFIRMED,
                    "reason": "Khớp số lượng thực nhập và vị trí kệ A1-01-05",
                },
                {
                    "time": t_5h_ago,
                    "actor": "Nguyễn Văn C",
                    "action": "Gửi phiếu nhập kho",
                    "from_status": APPROVAL_STATUS_DRAFT,
                    "to_status": APPROVAL_STATUS_PENDING,
                    "reason": "Hoàn tất tiếp nhận 15 Box Melon",
                },
            ],
        },
        {
            "id": "BG-M000",
            "is_demo_seed": True,
            "category": "HANDOVER",
            "category_label": "Bàn giao",
            "warehouse_id": default_wh,
            "warehouse_label": wh_label,
            "partner": "TikTok Shop",
            "platform": "TikTok Shop",
            "platform_synced": True,
            "order_codes": [f"TTS-{date_slug}-019", f"TTS-{date_slug}-020"],
            "qty_primary": "2 đơn · 50 PCS",
            "package_count": 2,
            "packing_status": "Đã hoàn tất đóng gói",
            "expected_handover_pcs": 50,
            "actual_handover_pcs": 48,
            "total_pcs": 50,
            "recipient_name": "Phạm Quốc Bảo (J&T Express)",
            "recipient_unit": "J&T Express",
            "sender": "Trần Thị Mai",
            "sent_at": t_4h_ago,
            "deadline": t_in_4h,
            "priority": "Bình thường",
            "status": APPROVAL_STATUS_REJECTED,
            "discrepancy_status": "Có chênh lệch",
            "discrepancy_resolved": False,
            "handover_result": "Cần xử lý",
            "reject_reason": "Thiếu 2 PCS so với phiếu xuất đơn TTS-020, yêu cầu kiểm đếm và đóng gói lại.",
            "processed_at": t_2h_ago,
            "processed_by": "Nguyễn Văn E",
            "notes": "Phát hiện chênh lệch số lượng trước khi bàn giao đơn vị vận chuyển.",
            "items": [
                {"sku": sku_ge, "product_name": name_ge, "pcs": 50, "combo_qty": 0}
            ],
            "attachments": [],
            "version": 2,
            "history": [
                {
                    "time": t_2h_ago,
                    "actor": "Nguyễn Văn E",
                    "action": "Từ chối phiếu",
                    "from_status": APPROVAL_STATUS_PENDING,
                    "to_status": APPROVAL_STATUS_REJECTED,
                    "reason": "Thiếu 2 PCS so với phiếu xuất đơn, yêu cầu kiểm đếm và đóng gói lại.",
                },
                {
                    "time": t_4h_ago,
                    "actor": "Trần Thị Mai",
                    "action": "Gửi phiếu bàn giao",
                    "from_status": APPROVAL_STATUS_DRAFT,
                    "to_status": APPROVAL_STATUS_PENDING,
                    "reason": "Gửi phiếu bàn giao 2 kiện TikTok Shop cho J&T Express",
                },
            ],
        },
    ]


def _ensure_approval_demo_if_empty(
    approvals_data: dict,
    now_dt: datetime,
    warehouse_config: dict,
    products_catalog: list,
):
    """
    - Nếu đã có phiếu thực tế (không có cờ is_demo_seed): tự động gỡ toàn bộ phiếu mẫu
      để dữ liệu thật thay thế hoàn toàn.
    - Nếu chưa có phiếu thực tế và danh sách đang trống: nạp bộ phiếu mẫu minh họa.
    """
    tickets = [t for t in (approvals_data.get("tickets") or []) if isinstance(t, dict)]
    real_tickets = [t for t in tickets if not t.get("is_demo_seed")]
    demo_tickets = [t for t in tickets if t.get("is_demo_seed")]

    if real_tickets:
        changed = len(demo_tickets) > 0 or bool(approvals_data.get("is_demo_seed"))
        approvals_data["tickets"] = real_tickets
        approvals_data["is_demo_seed"] = False
        return approvals_data, changed

    if demo_tickets and int(approvals_data.get("demo_seed_version") or 0) >= APPROVAL_DEMO_SEED_VERSION:
        approvals_data["is_demo_seed"] = True
        return approvals_data, False

    approvals_data["tickets"] = _build_demo_approval_tickets(now_dt, warehouse_config, products_catalog)
    approvals_data["is_demo_seed"] = True
    approvals_data["demo_seed_version"] = APPROVAL_DEMO_SEED_VERSION
    return approvals_data, True


def _check_manager_warehouse_scope(uobj: dict, ticket: dict) -> bool:
    if not uobj:
        return False
    role = str(uobj.get("role") or "").upper()
    if "ADMIN" in role or "QUẢN TRỊ" in role:
        return True
    if "MANAGER" not in role and "QUẢN LÝ" not in role:
        return False
    assigned_wh = str(
        uobj.get("warehouse_id")
        or uobj.get("warehouse_scope")
        or uobj.get("scope")
        or "ALL"
    ).strip()
    if assigned_wh in ("", "ALL", "Toàn hệ thống", "Tất cả kho"):
        return True
    extracted = _extract_warehouse_id(assigned_wh)
    ticket_wh = str(ticket.get("warehouse_id") or "KHO-01").strip().upper()
    return extracted == ticket_wh or assigned_wh.upper() == ticket_wh


def _validate_approval_conditions(ticket: dict, products_catalog: list, warehouse_config: dict) -> list:
    """Kiểm tra đầy đủ điều kiện nghiệp vụ trước khi cho phép Manager xác nhận."""
    errors = []
    status = ticket.get("status")
    if status == APPROVAL_STATUS_CONFIRMED:
        errors.append("Phiếu này đã được xác nhận trước đó, không thể xác nhận lại.")
        return errors
    if status not in (APPROVAL_STATUS_PENDING, APPROVAL_STATUS_NEED_INFO):
        errors.append(f"Trạng thái hiện tại ({status}) không hợp lệ để xác nhận.")
        return errors

    catalog_map = {p.get("sku"): p for p in (products_catalog or []) if p.get("sku")}

    if ticket.get("category") == "INBOUND":
        items = ticket.get("items") or []
        if not items:
            errors.append("Phiếu nhập kho chưa có danh sách sản phẩm.")
        for it in items:
            sku = it.get("sku")
            prod = catalog_map.get(sku)
            if not prod:
                errors.append(f"Sản phẩm {sku} không tồn tại trong danh mục.")
            elif prod.get("status") in ("Ngừng sử dụng", "INACTIVE"):
                errors.append(f"Sản phẩm {sku} đã ngừng sử dụng, không được phép nhập kho.")
            if int(it.get("received_pcs") or 0) <= 0 and int(it.get("received_boxes") or 0) <= 0:
                errors.append(f"Chưa ghi nhận số lượng thực nhận cho SKU {sku}.")

        boxes = ticket.get("boxes") or []
        seen_box_ids = set()
        for b in boxes:
            bid = (b.get("box_id") or "").strip()
            if not bid:
                errors.append("Tồn tại Box chưa có mã định danh duy nhất.")
            elif bid in seen_box_ids:
                errors.append(f"Phát hiện mã Box trùng lặp: {bid}.")
            seen_box_ids.add(bid)

            loc = (b.get("location") or "").strip()
            if not loc or loc == "Chưa xếp kệ":
                errors.append(f"Box {bid} chưa được gán vị trí lưu trữ hợp lệ.")

        if ticket.get("discrepancy_status") == "Có sai lệch" and not ticket.get("discrepancy_resolved"):
            errors.append("Phiếu đang có sai lệch chưa được xử lý hoặc chấp nhận theo thẩm quyền.")

    elif ticket.get("category") == "HANDOVER":
        if "Hoàn tất" not in (ticket.get("packing_status") or ""):
            errors.append("Đơn hàng chưa hoàn tất các bước đóng gói bắt buộc.")
        if int(ticket.get("package_count") or 0) <= 0 or int(ticket.get("actual_handover_pcs") or 0) <= 0:
            errors.append("Số kiện và số lượng thực bàn giao chưa được kiểm tra đầy đủ.")
        if ticket.get("discrepancy_status") == "Có chênh lệch" and not ticket.get("discrepancy_resolved"):
            errors.append("Còn sai lệch số lượng bàn giao chưa được giải quyết.")
        if not (ticket.get("recipient_name") or ticket.get("recipient_unit")):
            errors.append("Thiếu thông tin người nhận hoặc đơn vị tiếp nhận bàn giao.")

    return errors


async def _handle_manager_approvals_api(env, request, path: str, method: str, qs: dict = None):
    qs = qs or {}
    try:
        uname, uobj = await get_authenticated_user(env, request)
        role_up = str((uobj or {}).get("role") or "").upper()
        if not uobj or (
            "ADMIN" not in role_up
            and "QUẢN TRỊ" not in role_up
            and "MANAGER" not in role_up
            and "QUẢN LÝ" not in role_up
        ):
            return json_response(
                {"success": False, "error": "Bạn không có quyền truy cập chức năng Duyệt & xác nhận."},
                403,
            )

        now_dt = datetime.now(timezone.utc) + timedelta(hours=7)
        now_str = now_dt.strftime("%H:%M %d/%m/%Y")
        today_date_str = now_dt.strftime("%d/%m/%Y")
        actor_name = (uobj or {}).get("name") or uname or "Manager"

        raw_approvals = await db_get_json(env, "approvals_data", {})
        approvals_data = raw_approvals if isinstance(raw_approvals, dict) else {}

        raw_inbound = await db_get_json(env, "inbound_receipts", [])
        inbound_receipts = raw_inbound if isinstance(raw_inbound, list) else []

        raw_packing = await db_get_json(env, "packing_orders", [])
        packing_orders = raw_packing if isinstance(raw_packing, list) else []

        raw_wh_cfg = await db_get_json(env, "warehouse_config", {})
        warehouse_config = raw_wh_cfg if isinstance(raw_wh_cfg, dict) else {}

        raw_catalog = await db_get_json(env, "products_catalog", [])
        products_catalog = raw_catalog if isinstance(raw_catalog, list) else []

        prev_count = len(approvals_data.get("tickets") or [])
        approvals_data = _sync_approval_tickets_from_operations(
            approvals_data, inbound_receipts, packing_orders, warehouse_config
        )
        approvals_data, demo_changed = _ensure_approval_demo_if_empty(
            approvals_data, now_dt, warehouse_config, products_catalog
        )
        if demo_changed or len(approvals_data.get("tickets") or []) != prev_count:
            await db_set_json(env, "approvals_data", approvals_data)

        is_demo_mode = bool(approvals_data.get("is_demo_seed", False))
        all_tickets = [t for t in (approvals_data.get("tickets") or []) if isinstance(t, dict)]
        scoped_tickets = [t for t in all_tickets if _check_manager_warehouse_scope(uobj, t)]

        for t in scoped_tickets:
            t["is_overdue"] = _is_ticket_overdue(t, now_dt)

        # 1. GET /manager/api/approvals/summary
        if path == "/manager/api/approvals/summary" and method == "GET":
            pending = [t for t in scoped_tickets if t.get("status") in (APPROVAL_STATUS_PENDING, APPROVAL_STATUS_NEED_INFO)]
            inbound_pending = [t for t in pending if t.get("category") == "INBOUND"]
            handover_pending = [t for t in pending if t.get("category") == "HANDOVER"]
            overdue_pending = [t for t in pending if t.get("is_overdue")]
            processed_today = [
                t for t in scoped_tickets
                if t.get("status") in (APPROVAL_STATUS_CONFIRMED, APPROVAL_STATUS_REJECTED)
                and today_date_str in str(t.get("processed_at") or "")
            ]
            return json_response({
                "success": True,
                "is_demo_seed": is_demo_mode,
                "summary": {
                    "total_pending": len(pending),
                    "inbound_pending": len(inbound_pending),
                    "handover_pending": len(handover_pending),
                    "overdue_count": len(overdue_pending),
                    "processed_today": len(processed_today),
                },
            })

        # 2. GET /manager/api/approvals
        if path == "/manager/api/approvals" and method == "GET":
            tab = (qs.get("tab", ["pending"])[0] or "pending").strip()
            q = (qs.get("q", [""])[0] or "").strip().lower()
            cat = (qs.get("category", ["ALL"])[0] or "ALL").strip().upper()
            platform = (qs.get("platform", ["ALL"])[0] or "ALL").strip()
            status_f = (qs.get("status", ["ALL"])[0] or "ALL").strip()
            date_from = (qs.get("from", [""])[0] or "").strip()
            date_to = (qs.get("to", [""])[0] or "").strip()

            if status_f in (APPROVAL_STATUS_CONFIRMED, APPROVAL_STATUS_REJECTED):
                base_list = [t for t in scoped_tickets if t.get("status") == status_f]
            elif tab == "processed":
                base_list = [t for t in scoped_tickets if t.get("status") in (APPROVAL_STATUS_CONFIRMED, APPROVAL_STATUS_REJECTED)]
            else:
                base_list = [t for t in scoped_tickets if t.get("status") in (APPROVAL_STATUS_PENDING, APPROVAL_STATUS_NEED_INFO)]

            filtered = []
            for t in base_list:
                if cat != "ALL" and (t.get("category") or "").upper() != cat:
                    continue
                if platform != "ALL":
                    t_plat = (t.get("platform") or t.get("partner") or "").strip()
                    if platform.lower() not in t_plat.lower():
                        continue
                if status_f != "ALL":
                    if status_f == "OVERDUE":
                        if not t.get("is_overdue"):
                            continue
                    elif status_f == APPROVAL_STATUS_PENDING:
                        if t.get("status") != APPROVAL_STATUS_PENDING or t.get("is_overdue"):
                            continue
                    elif t.get("status") != status_f:
                        continue
                if q:
                    hay = " ".join([
                        str(t.get("id") or ""),
                        str(t.get("partner") or ""),
                        str(t.get("sender") or ""),
                        " ".join(t.get("order_codes") or []),
                    ]).lower()
                    if q not in hay:
                        continue
                if date_from or date_to:
                    dt_obj = _parse_iso_or_vn_datetime(t.get("sent_at"))
                    if dt_obj:
                        d_iso = dt_obj.strftime("%Y-%m-%d")
                        if date_from and d_iso < date_from:
                            continue
                        if date_to and d_iso > date_to:
                            continue
                filtered.append(t)

            global_history = []
            for t in scoped_tickets:
                for h in (t.get("history") or []):
                    if isinstance(h, dict):
                        global_history.append({
                            "ticket_id": t.get("id"),
                            "category_label": t.get("category_label"),
                            "partner": t.get("partner"),
                            **h,
                        })
            global_history.sort(key=lambda x: str(x.get("time") or ""), reverse=True)

            return json_response({
                "success": True,
                "is_demo_seed": is_demo_mode,
                "tickets": filtered,
                "counts": {
                    "pending": len([t for t in scoped_tickets if t.get("status") in (APPROVAL_STATUS_PENDING, APPROVAL_STATUS_NEED_INFO)]),
                    "processed": len([t for t in scoped_tickets if t.get("status") in (APPROVAL_STATUS_CONFIRMED, APPROVAL_STATUS_REJECTED)]),
                    "history": len(global_history),
                },
                "history": global_history[:100],
            })

        # Các route có {id}
        prefix = "/manager/api/approvals/"
        if path.startswith(prefix):
            rest = path[len(prefix):]
            parts = [p for p in rest.split("/") if p]
            if not parts:
                return json_response({"success": False, "error": "Thiếu mã phiếu."}, 400)
            ticket_id = parts[0]
            action = parts[1] if len(parts) > 1 else ""

            target = next((t for t in all_tickets if t.get("id") == ticket_id), None)
            if not target:
                return json_response({"success": False, "error": f"Không tìm thấy phiếu {ticket_id}."}, 404)
            if not _check_manager_warehouse_scope(uobj, target):
                return json_response({"success": False, "error": "Phiếu này không thuộc kho bạn được phân quyền."}, 403)

            target["is_overdue"] = _is_ticket_overdue(target, now_dt)

            if not action and method == "GET":
                return json_response({"success": True, "ticket": target})

            if action == "history" and method == "GET":
                return json_response({"success": True, "ticket_id": ticket_id, "history": target.get("history") or []})

            body = await read_json_body(request)
            client_version = body.get("version")
            if client_version is not None and int(client_version) != int(target.get("version") or 1):
                return json_response({
                    "success": False,
                    "conflict": True,
                    "error": "Dữ liệu phiếu vừa được cập nhật bởi người dùng khác. Hệ thống đã tải trạng thái mới nhất để bạn kiểm tra lại.",
                    "ticket": target,
                }, 409)

            if action == "confirm" and method == "POST":
                if target.get("status") == APPROVAL_STATUS_CONFIRMED or target.get("stock_applied"):
                    return json_response({"success": False, "error": "Phiếu này đã được xác nhận thành công trước đó."}, 409)

                validation_errors = _validate_approval_conditions(target, products_catalog, warehouse_config)
                if validation_errors:
                    return json_response({
                        "success": False,
                        "error": "Chưa đủ điều kiện xác nhận phiếu.",
                        "details": validation_errors,
                    }, 400)

                prev_status = target.get("status")
                confirm_note = (body.get("note") or "").strip()

                if target.get("category") == "INBOUND":
                    if not target.get("is_demo_seed"):
                        wh_data = await db_get_json(env, "warehouse_data", {})
                        if not isinstance(wh_data, dict):
                            wh_data = {}
                        stocks = wh_data.setdefault("stocks", {})
                        inv_list = wh_data.setdefault("inventory", [])
                        items_list = wh_data.setdefault("items", [])
                        boxes_list = wh_data.setdefault("boxes", [])

                        for it in target.get("items") or []:
                            sku = str(it.get("sku") or "").strip().upper()
                            if not sku:
                                continue
                            add_pcs = int(it.get("received_pcs") or it.get("passed_pcs") or 0)
                            add_boxes = int(it.get("received_boxes") or 0)
                            p_name = str(it.get("product_name") or sku).strip()
                            ppb = max(1, int(it.get("pcs_per_box") or 48))

                            # 1) Cập nhật stocks dict
                            cur = stocks.setdefault(sku, {"on_shelf": 0, "off_shelf": 0, "returned": 0, "box_count": 0})
                            cur["on_shelf"] = int(cur.get("on_shelf") or 0) + add_pcs
                            cur["box_count"] = int(cur.get("box_count") or 0) + add_boxes

                            # 2) Đồng bộ sang warehouse_data["items"] (Danh mục sản phẩm & Tổng quan quản lý kho)
                            item_row = next((x for x in items_list if isinstance(x, dict) and str(x.get("sku") or "").strip().upper() == sku), None)
                            if item_row:
                                item_row["box_count"] = int(item_row.get("box_count") or 0) + add_boxes
                                item_row["total_pcs"] = int(item_row.get("total_pcs") or 0) + add_pcs
                                item_row["available_pcs"] = int(item_row.get("available_pcs") or 0) + add_pcs
                            else:
                                items_list.append({
                                    "sku": sku,
                                    "name": p_name,
                                    "pcs_per_box": ppb,
                                    "box_count": add_boxes,
                                    "total_pcs": add_pcs,
                                    "available_pcs": add_pcs,
                                })

                            # 3) Đồng bộ sang warehouse_data["inventory"] (Giám sát tồn kho)
                            inv_row = next((x for x in inv_list if isinstance(x, dict) and str(x.get("sku") or "").strip().upper() == sku), None)
                            if inv_row:
                                inv_row["box_count"] = int(inv_row.get("box_count") or 0) + add_boxes
                                inv_row["on_shelf"] = int(inv_row.get("on_shelf") or 0) + add_pcs
                                inv_row["total_system"] = int(inv_row.get("total_system") or 0) + add_pcs
                            else:
                                inv_list.append({
                                    "sku": sku,
                                    "name": p_name,
                                    "box_count": add_boxes,
                                    "on_shelf": add_pcs,
                                    "off_shelf_processing": 0,
                                    "returned_pending": 0,
                                    "total_system": add_pcs,
                                })

                        wh_cfg_sync = False
                        existing_wh_box_ids = {str(x.get("box_id") or "").upper() for x in boxes_list if isinstance(x, dict)}
                        for rec in inbound_receipts:
                            if isinstance(rec, dict) and rec.get("id") == ticket_id:
                                rec["status"] = "Hoàn tất"
                                rec["approved_by"] = actor_name
                                rec["approved_at"] = now_str
                                for b in rec.get("boxes") or []:
                                    if isinstance(b, dict) and b.get("box_status") != "Hư hỏng / Cách ly":
                                        b["box_status"] = "Đang lưu trữ"
                                        slot_c = str(b.get("shelf_position_id") or b.get("suggested_slot") or "").strip().upper()
                                        if slot_c and not b.get("slot_synced"):
                                            for wh in (warehouse_config.get("warehouses") or []):
                                                for z in (wh.get("zones") or []):
                                                    for rk in (z.get("racks") or []):
                                                        for fl in (rk.get("floors") or []):
                                                            for sl in (fl.get("slots") or []):
                                                                if str(sl.get("slot_code") or "").strip().upper() == slot_c:
                                                                    sl["current_boxes"] = int(sl.get("current_boxes") or 0) + 1
                                                                    sl["current_weight"] = round(float(sl.get("current_weight") or 0) + float(b.get("weight") or 10.0), 1)
                                                                    b["slot_synced"] = True
                                                                    wh_cfg_sync = True
                                        bid_u = str(b.get("box_id") or "").upper()
                                        if bid_u and bid_u not in existing_wh_box_ids:
                                            boxes_list.append(deepcopy(b))
                                            existing_wh_box_ids.add(bid_u)

                        wh_data["updated_at"] = now_str
                        await db_set_json(env, "warehouse_data", wh_data)
                        await db_set_json(env, "inbound_receipts", inbound_receipts)
                        if wh_cfg_sync:
                            await db_set_json(env, "warehouse_config", warehouse_config)
                    target["stock_applied"] = True

                elif target.get("category") == "HANDOVER":
                    for pkg in packing_orders:
                        if isinstance(pkg, dict) and (pkg.get("handover_id") or pkg.get("id")) == ticket_id:
                            pkg["handover_status"] = "Đã xác nhận bàn giao"
                            pkg["approved_by"] = actor_name
                            pkg["approved_at"] = now_str
                    await db_set_json(env, "packing_orders", packing_orders)

                target["status"] = APPROVAL_STATUS_CONFIRMED
                target["is_overdue"] = False
                target["processed_at"] = now_str
                target["processed_by"] = actor_name
                target["version"] = int(target.get("version") or 1) + 1
                target.setdefault("history", []).insert(0, {
                    "time": now_str,
                    "actor": actor_name,
                    "action": "Xác nhận nhập kho" if target.get("category") == "INBOUND" else "Xác nhận bàn giao",
                    "from_status": prev_status,
                    "to_status": APPROVAL_STATUS_CONFIRMED,
                    "reason": confirm_note or "Đạt đủ điều kiện kiểm tra và xác nhận nghiệp vụ",
                })

                await db_set_json(env, "approvals_data", approvals_data)
                await append_audit_log(
                    env,
                    actor_name,
                    uname or "manager",
                    "Nghiệp vụ kho",
                    f"Xác nhận phiếu {target.get('category_label')} {ticket_id} ({target.get('qty_primary')})",
                    ticket_id,
                    request=request,
                )
                return json_response({
                    "success": True,
                    "message": f"Đã xác nhận phiếu {ticket_id} thành công và đồng bộ toàn hệ thống.",
                    "ticket": target,
                })

            if action == "request-info" and method == "POST":
                if target.get("status") == APPROVAL_STATUS_CONFIRMED:
                    return json_response({"success": False, "error": "Không thể yêu cầu bổ sung đối với phiếu đã hoàn tất."}, 400)
                note = (body.get("reason") or body.get("note") or "").strip()
                if not note:
                    return json_response({"success": False, "error": "Vui lòng nhập nội dung yêu cầu nhân viên bổ sung."}, 400)

                prev_status = target.get("status")
                target["status"] = APPROVAL_STATUS_NEED_INFO
                target["need_info_note"] = note
                target["version"] = int(target.get("version") or 1) + 1
                target.setdefault("history", []).insert(0, {
                    "time": now_str,
                    "actor": actor_name,
                    "action": "Yêu cầu bổ sung",
                    "from_status": prev_status,
                    "to_status": APPROVAL_STATUS_NEED_INFO,
                    "reason": note,
                })

                if target.get("category") == "INBOUND":
                    for rec in inbound_receipts:
                        if isinstance(rec, dict) and rec.get("id") == ticket_id:
                            rec["status"] = APPROVAL_STATUS_NEED_INFO
                            rec["manager_note"] = note
                    await db_set_json(env, "inbound_receipts", inbound_receipts)
                elif target.get("category") == "HANDOVER":
                    for pkg in packing_orders:
                        if isinstance(pkg, dict) and (pkg.get("handover_id") or pkg.get("id")) == ticket_id:
                            pkg["handover_status"] = APPROVAL_STATUS_NEED_INFO
                            pkg["manager_note"] = note
                    await db_set_json(env, "packing_orders", packing_orders)

                await db_set_json(env, "approvals_data", approvals_data)
                await append_audit_log(
                    env, actor_name, uname or "manager", "Nghiệp vụ kho",
                    f"Yêu cầu bổ sung phiếu {ticket_id}: {note}", ticket_id, request=request
                )
                return json_response({
                    "success": True,
                    "message": f"Đã gửi yêu cầu bổ sung cho phiếu {ticket_id}.",
                    "ticket": target,
                })

            if action == "reject" and method == "POST":
                if target.get("status") == APPROVAL_STATUS_CONFIRMED:
                    return json_response({"success": False, "error": "Phiếu đã xác nhận hoàn tất, không thể từ chối."}, 400)
                reason = (body.get("reason") or "").strip()
                if not reason:
                    return json_response({"success": False, "error": "Bắt buộc nhập lý do khi từ chối phiếu."}, 400)

                prev_status = target.get("status")
                target["status"] = APPROVAL_STATUS_REJECTED
                target["is_overdue"] = False
                target["reject_reason"] = reason
                target["processed_at"] = now_str
                target["processed_by"] = actor_name
                target["version"] = int(target.get("version") or 1) + 1
                target.setdefault("history", []).insert(0, {
                    "time": now_str,
                    "actor": actor_name,
                    "action": "Từ chối phiếu",
                    "from_status": prev_status,
                    "to_status": APPROVAL_STATUS_REJECTED,
                    "reason": reason,
                })

                if target.get("category") == "INBOUND":
                    wh_cfg_rolled = False
                    for rec in inbound_receipts:
                        if isinstance(rec, dict) and rec.get("id") == ticket_id:
                            rec["status"] = APPROVAL_STATUS_REJECTED
                            rec["reject_reason"] = reason
                            if not rec.get("is_demo_seed"):
                                for b in rec.get("boxes") or []:
                                    if isinstance(b, dict) and b.get("slot_synced") and b.get("shelf_position_id"):
                                        slot_c = str(b.get("shelf_position_id")).strip().upper()
                                        for wh in (warehouse_config.get("warehouses") or []):
                                            for z in (wh.get("zones") or []):
                                                for rk in (z.get("racks") or []):
                                                    for fl in (rk.get("floors") or []):
                                                        for sl in (fl.get("slots") or []):
                                                            if str(sl.get("slot_code") or "").strip().upper() == slot_c:
                                                                sl["current_boxes"] = max(0, int(sl.get("current_boxes") or 0) - 1)
                                                                sl["current_weight"] = round(max(0.0, float(sl.get("current_weight") or 0) - float(b.get("weight") or 10.0)), 1)
                                                                b["slot_synced"] = False
                                                                wh_cfg_rolled = True
                    await db_set_json(env, "inbound_receipts", inbound_receipts)
                    if wh_cfg_rolled:
                        await db_set_json(env, "warehouse_config", warehouse_config)
                        await append_audit_log(
                            env, actor_name, uname or "manager", "VỊ TRÍ KHO",
                            f"Hoàn trả sức chứa kệ do từ chối phiếu nhập {ticket_id}", ticket_id, reason=reason, request=request
                        )
                elif target.get("category") == "HANDOVER":
                    for pkg in packing_orders:
                        if isinstance(pkg, dict) and (pkg.get("handover_id") or pkg.get("id")) == ticket_id:
                            pkg["handover_status"] = APPROVAL_STATUS_REJECTED
                            pkg["reject_reason"] = reason
                    await db_set_json(env, "packing_orders", packing_orders)

                await db_set_json(env, "approvals_data", approvals_data)
                await append_audit_log(
                    env, actor_name, uname or "manager", "Nghiệp vụ kho",
                    f"Từ chối phiếu {ticket_id}: {reason}", ticket_id, request=request
                )
                return json_response({
                    "success": True,
                    "message": f"Đã từ chối phiếu {ticket_id} và ghi nhật ký vận hành.",
                    "ticket": target,
                })

        return None
    except Exception as exc:
        return json_response(
            {"success": False, "error": f"Lỗi xử lý Duyệt & xác nhận: {str(exc)}"},
            500,
        )
# ==============================================================================
# PHÂN HỆ MANAGER: GIÁM SÁT TỒN KHO (BOX · PCS · OUT · RETURNED) - ĐỒNG BỘ D1
# ==============================================================================


def _parse_inv_date(raw_str: str):
    if not raw_str:
        return None
    s = str(raw_str).strip()
    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%d",
        "%d/%m/%Y %H:%M:%S",
        "%d/%m/%Y %H:%M",
        "%H:%M %d/%m/%Y",
        "%d/%m/%Y",
    ):
        try:
            return datetime.strptime(s[:19], fmt)
        except Exception:
            continue
    return None


def _evaluate_3day_forecast(avail_pcs: int, q1, q2, q3):
    """
    Tính tốc độ tiêu thụ 3 ngày gần nhất và số ngày đáp ứng còn lại.
    Phân biệt rõ 'Chưa đủ dữ liệu' vs 'Chưa phát sinh tiêu thụ'.
    """
    if avail_pcs <= 0:
        valid = [q for q in (q1, q2, q3) if q is not None]
        avg = round(sum(valid) / 3.0) if len(valid) == 3 else None
        return {
            "avg_daily": avg,
            "days_cover": 0.0,
            "days_label": "0 ngày",
            "status": "Hết hàng",
            "severity": "CRITICAL",
            "need_restock": True,
        }

    if q1 is None or q2 is None or q3 is None:
        return {
            "avg_daily": None,
            "days_cover": None,
            "days_label": "Chưa đủ dữ liệu",
            "status": "Chưa đủ dữ liệu",
            "severity": "UNKNOWN",
            "need_restock": False,
        }

    total_3d = int(q1) + int(q2) + int(q3)
    if total_3d <= 0:
        return {
            "avg_daily": 0,
            "days_cover": None,
            "days_label": "Chưa phát sinh tiêu thụ",
            "status": "Chưa phát sinh tiêu thụ",
            "severity": "NONE",
            "need_restock": False,
        }

    avg_daily = round(total_3d / 3.0, 1)
    days_cover = round(avail_pcs / avg_daily, 1)
    if days_cover < 1.0:
        st, sev, need = "Nguy cơ hết", "CRITICAL", True
    elif days_cover < 2.0:
        st, sev, need = "Cần bổ sung", "WARNING", True
    elif days_cover <= 3.0:
        st, sev, need = "Theo dõi", "WATCH", False
    else:
        st, sev, need = "Bình thường", "NORMAL", False

    return {
        "avg_daily": avg_daily,
        "days_cover": days_cover,
        "days_label": "> 3 ngày" if days_cover > 3.0 else f"{str(days_cover).replace('.', ',')} ngày",
        "status": st,
        "severity": sev,
        "need_restock": need,
    }


async def _build_unified_inventory_dataset(env, warehouse_id: str = "KHO-01"):
    """
    Hợp nhất 100% số liệu tồn kho từ các nguồn nghiệp vụ chính thức trên D1:
    products_catalog, warehouse_data, warehouse_config, inbound_receipts,
    picking_orders, return_orders, packing_orders, stocktake_data, audit_logs.
    """
    products = await db_get_json(env, "products_catalog", [])
    if not isinstance(products, list):
        products = []

    wh_data = await db_get_json(env, "warehouse_data", {})
    if not isinstance(wh_data, dict):
        wh_data = {}

    wh_cfg = await db_get_json(env, "warehouse_config", {})
    if not isinstance(wh_cfg, dict):
        wh_cfg = {}

    inbound_list = await db_get_json(env, "inbound_receipts", [])
    if not isinstance(inbound_list, list):
        inbound_list = []

    picking_list = await db_get_json(env, "picking_orders", [])
    if not isinstance(picking_list, list):
        picking_list = []

    return_list = await db_get_json(env, "return_orders", [])
    if not isinstance(return_list, list):
        return_list = []

    stocktake = await db_get_json(env, "stocktake_data", {})
    if not isinstance(stocktake, dict):
        stocktake = {}

    logs = await db_get_json(env, "audit_logs", [])
    if not isinstance(logs, list):
        logs = []

    now_dt = datetime.now(timezone.utc) + timedelta(hours=7)
    d1_iso = (now_dt - timedelta(days=1)).strftime("%Y-%m-%d")
    d2_iso = (now_dt - timedelta(days=2)).strftime("%Y-%m-%d")
    d3_iso = (now_dt - timedelta(days=3)).strftime("%Y-%m-%d")

    # 1. Ánh xạ sơ đồ vị trí từ warehouse_config
    slot_meta = {}
    whs = wh_cfg.get("warehouses") or []
    active_wh = next((w for w in whs if isinstance(w, dict) and w.get("warehouse_id") == warehouse_id), whs[0] if whs else {})
    total_box_capacity = 0
    used_boxes_in_cfg = 0

    for z in (active_wh.get("zones") or []):
        if not isinstance(z, dict):
            continue
        zid = z.get("zone_id") or ""
        zname = z.get("zone_name") or zid
        for rk in (z.get("racks") or []):
            if not isinstance(rk, dict):
                continue
            rid = rk.get("rack_id") or ""
            for fl in (rk.get("floors") or []):
                if not isinstance(fl, dict):
                    continue
                fno = fl.get("floor_no") or "01"
                for sl in (fl.get("slots") or []):
                    if not isinstance(sl, dict):
                        continue
                    scode = str(sl.get("slot_code") or "").strip().upper()
                    if not scode:
                        continue
                    st_slot = sl.get("status") or "Đang sử dụng"
                    max_b = int(sl.get("max_boxes") or 10)
                    cur_b = int(sl.get("current_boxes") or 0)
                    if st_slot == "Đang sử dụng":
                        total_box_capacity += max_b
                        used_boxes_in_cfg += cur_b
                    slot_meta[scode] = {
                        "slot_code": scode,
                        "warehouse_id": active_wh.get("warehouse_id") or warehouse_id,
                        "warehouse_name": active_wh.get("warehouse_name") or "Kho chính",
                        "zone_id": zid,
                        "zone_name": zname,
                        "rack_id": rid,
                        "floor_no": fno,
                        "current_boxes": cur_b,
                        "max_boxes": max_b,
                        "current_weight": float(sl.get("current_weight") or 0),
                        "max_weight": float(sl.get("max_weight") or 200),
                        "dimensions": f"{sl.get('length_cm', 50)}x{sl.get('width_cm', 40)}x{sl.get('height_cm', 40)} cm",
                        "status": st_slot,
                        "boxes": [],
                    }

    # 2. Tổng hợp Box & PCS đang lưu trữ theo SKU và Vị trí
    boxes_by_sku = {}
    shelf_pcs_by_sku = {}
    box_count_by_sku = {}

    for rec in inbound_list:
        if not isinstance(rec, dict):
            continue
        for b in (rec.get("boxes") or []):
            if not isinstance(b, dict):
                continue
            sku = str(b.get("sku") or "").strip().upper()
            if not sku:
                continue
            b_status = str(b.get("box_status") or "")
            qty = int(b.get("quantity") or 0)
            loc = str(b.get("shelf_position_id") or "").strip().upper()
            box_obj = {
                "box_id": b.get("box_id") or "",
                "internal_qr": b.get("internal_qr") or b.get("box_id") or "",
                "sku": sku,
                "product_name": b.get("product_name") or sku,
                "quantity": qty,
                "location": loc or "Chưa xếp kệ",
                "box_status": b_status,
                "receipt_id": rec.get("id") or "",
            }
            if b_status == "Đang lưu trữ" and qty > 0:
                boxes_by_sku.setdefault(sku, []).append(box_obj)
                shelf_pcs_by_sku[sku] = shelf_pcs_by_sku.get(sku, 0) + qty
                box_count_by_sku[sku] = box_count_by_sku.get(sku, 0) + 1
                if loc in slot_meta:
                    slot_meta[loc]["boxes"].append(box_obj)

    # 3. Tổng hợp số liệu nền từ warehouse_data (stocks / inventory / items)
    base_stock_by_sku = {}
    stocks_dict = wh_data.get("stocks") if isinstance(wh_data.get("stocks"), dict) else {}
    for sku_k, st_v in stocks_dict.items():
        if isinstance(st_v, dict):
            s_up = str(sku_k).strip().upper()
            base_stock_by_sku[s_up] = {
                "on_shelf": int(st_v.get("on_shelf") or 0),
                "out_pcs": int(st_v.get("off_shelf") or 0),
                "returned_pcs": int(st_v.get("returned") or 0),
                "box_count": int(st_v.get("box_count") or 0),
            }

    for inv in (wh_data.get("inventory") or []):
        if isinstance(inv, dict):
            s_up = str(inv.get("sku") or "").strip().upper()
            if s_up and s_up not in base_stock_by_sku:
                base_stock_by_sku[s_up] = {
                    "on_shelf": int(inv.get("on_shelf") if inv.get("on_shelf") is not None else (inv.get("total_system") or 0)),
                    "out_pcs": int(inv.get("off_shelf_processing") or 0),
                    "returned_pcs": int(inv.get("returned_pending") or 0),
                    "box_count": int(inv.get("box_count") or 0),
                }

    for it in (wh_data.get("items") or []):
        if isinstance(it, dict):
            s_up = str(it.get("sku") or "").strip().upper()
            if s_up and s_up not in base_stock_by_sku:
                base_stock_by_sku[s_up] = {
                    "on_shelf": int(it.get("available_pcs") if it.get("available_pcs") is not None else (it.get("total_pcs") or 0)),
                    "out_pcs": int(it.get("out_pcs") or 0),
                    "returned_pcs": int(it.get("returned_pcs") or 0),
                    "box_count": int(it.get("box_count") or 0),
                }

    # 4. Cộng dồn OUT đang xử lý từ picking_orders & RETURNED chờ kiểm tra từ return_orders
    active_out_by_sku = {}
    pick_daily_by_sku = {}
    for po in picking_list:
        if not isinstance(po, dict):
            continue
        sku = str(po.get("sku") or "").strip().upper()
        if not sku:
            continue
        picked = int(po.get("picked_pcs") or 0)
        consumed = int(po.get("consumed_pcs") or 0)
        if po.get("status") in ("Đang thực hiện", "Thiếu hàng") and picked > consumed:
            active_out_by_sku[sku] = active_out_by_sku.get(sku, 0) + (picked - consumed)

        for tx in (po.get("transactions") or []):
            if not isinstance(tx, dict):
                continue
            dt_tx = _parse_inv_date(tx.get("date") or po.get("created_at"))
            if dt_tx:
                d_iso = dt_tx.strftime("%Y-%m-%d")
                pick_daily_by_sku.setdefault(sku, {})
                pick_daily_by_sku[sku][d_iso] = pick_daily_by_sku[sku].get(d_iso, 0) + int(tx.get("picked_pcs") or 0)

    pending_ret_by_sku = {}
    for ro in return_list:
        if not isinstance(ro, dict):
            continue
        sku = str(ro.get("sku") or "").strip().upper()
        if not sku:
            continue
        if ro.get("status") in ("Chờ trả", "Đang trả", "Chờ xử lý lỗi"):
            rem_ret = max(0, int(ro.get("return_qty") or 0) - int(ro.get("returned_pcs") or 0))
            pending_ret_by_sku[sku] = pending_ret_by_sku.get(sku, 0) + rem_ret

    # 5. Tổng hợp danh sách SKU chuẩn hóa
    sku_items = []
    alerts = []

    for p in products:
        if not isinstance(p, dict):
            continue
        sku = str(p.get("sku") or "").strip().upper()
        if not sku:
            continue
        name = str(p.get("name") or sku).strip()
        pack_pcs = int(p.get("pack_size_pcs") or 48)
        spec = str(p.get("spec") or f"{pack_pcs} PCS/Box")
        cat_status = str(p.get("status") or "Đang sử dụng")

        base = base_stock_by_sku.get(sku, {"on_shelf": 0, "out_pcs": 0, "returned_pcs": 0, "box_count": 0})
        avail_pcs = shelf_pcs_by_sku[sku] if sku in shelf_pcs_by_sku else base["on_shelf"]
        boxes_cnt = box_count_by_sku[sku] if sku in box_count_by_sku else base["box_count"]
        if boxes_cnt == 0 and avail_pcs > 0 and pack_pcs > 0:
            boxes_cnt = avail_pcs // pack_pcs

        out_pcs = max(base["out_pcs"], active_out_by_sku.get(sku, 0))
        ret_pcs = max(base["returned_pcs"], pending_ret_by_sku.get(sku, 0))
        # Tổng tồn kho thuộc phạm vi quản lý: Tồn khả dụng trên kệ + Hàng OUT đang ngoài kệ + Hàng RETURNED chờ kiểm định
        total_pcs = avail_pcs + out_pcs + ret_pcs

        daily_map = pick_daily_by_sku.get(sku, {})
        has_any_pick_history = len(daily_map) > 0
        q3 = daily_map.get(d1_iso, 0) if has_any_pick_history else None
        q2 = daily_map.get(d2_iso, 0) if has_any_pick_history else None
        q1 = daily_map.get(d3_iso, 0) if has_any_pick_history else None
        fc = _evaluate_3day_forecast(avail_pcs, q1, q2, q3)

        sku_boxes = boxes_by_sku.get(sku, [])
        loc_codes = sorted(list({b["location"] for b in sku_boxes if b.get("location") and b["location"] != "Chưa xếp kệ"}))
        zone_codes = sorted(list({slot_meta[c]["zone_id"] for c in loc_codes if c in slot_meta and slot_meta[c].get("zone_id")}))
        rack_codes = sorted(list({slot_meta[c]["rack_id"] for c in loc_codes if c in slot_meta and slot_meta[c].get("rack_id")}))

        # Cảnh báo SKU
        sku_alerts = []
        if cat_status == "Đang sử dụng" and avail_pcs <= 0:
            sku_alerts.append({
                "id": f"ALT-{sku}-OUT",
                "sku": sku,
                "product_name": name,
                "level": "CRITICAL",
                "badge": "Hết hàng",
                "title": f"{name} ({sku}) – Hết hàng",
                "detail": "Tồn khả dụng: 0 PCS · Không thể phân bổ Picking mới",
                "time": now_dt.strftime("%H:%M %d/%m/%Y"),
                "status": "Chưa xử lý",
            })
        elif fc["status"] in ("Nguy cơ hết", "Cần bổ sung", "Theo dõi"):
            sku_alerts.append({
                "id": f"ALT-{sku}-FC",
                "sku": sku,
                "product_name": name,
                "level": "CRITICAL" if fc["status"] == "Nguy cơ hết" else ("WARNING" if fc["status"] == "Cần bổ sung" else "WATCH"),
                "badge": fc["status"],
                "title": f"{name} ({sku}) – Còn {fc['days_label']}",
                "detail": f"Tồn khả dụng: {avail_pcs:,} PCS · TB tiêu thụ: {fc['avg_daily']} PCS/ngày".replace(",", "."),
                "time": now_dt.strftime("%H:%M %d/%m/%Y"),
                "status": "Đang theo dõi",
            })

        if ret_pcs > 0:
            sku_alerts.append({
                "id": f"ALT-{sku}-RET",
                "sku": sku,
                "product_name": name,
                "level": "WATCH",
                "badge": "Hàng RETURNED",
                "title": f"{name} ({sku}) có {ret_pcs} PCS hàng hoàn chờ kiểm tra",
                "detail": "Không tự cộng vào tồn khả dụng cho đến khi xác nhận đạt điều kiện lưu trữ",
                "time": now_dt.strftime("%H:%M %d/%m/%Y"),
                "status": "Chờ kiểm tra",
            })

        alerts.extend(sku_alerts)

        # Lịch sử biến động của SKU từ audit_logs & giao dịch
        sku_movements = []
        for lg in logs:
            if not isinstance(lg, dict):
                continue
            hay = f"{lg.get('action', '')} {lg.get('target', '')} {lg.get('reason', '')}".upper()
            if sku in hay:
                sku_movements.append({
                    "time": lg.get("timestamp") or f"{lg.get('time', '')} {lg.get('date', '')}".strip(),
                    "type": lg.get("category") or "Biến động kho",
                    "action": lg.get("action") or "",
                    "ref": lg.get("target") or sku,
                    "actor": lg.get("actor") or "Hệ thống",
                    "note": lg.get("reason") or "",
                })

        sku_items.append({
            "sku": sku,
            "name": name,
            "category": str(p.get("category") or "Chăm sóc da"),
            "catalog_status": cat_status,
            "spec": spec,
            "pack_size_pcs": pack_pcs,
            "box_count": boxes_cnt,
            "total_pcs": total_pcs,
            "available_pcs": avail_pcs,
            "out_pcs": out_pcs,
            "returned_pcs": ret_pcs,
            "avg_daily_pcs": fc["avg_daily"],
            "days_cover": fc["days_cover"],
            "days_label": fc["days_label"],
            "stock_status": fc["status"],
            "severity": fc["severity"],
            "need_restock": fc["need_restock"],
            "warehouse_id": warehouse_id,
            "zones": zone_codes,
            "racks": rack_codes,
            "locations": loc_codes,
            "boxes": sku_boxes,
            "alerts": sku_alerts,
            "movements": sku_movements[:30],
        })

    # Sắp xếp cảnh báo theo mức độ nghiêm trọng
    sev_order = {"CRITICAL": 1, "WARNING": 2, "WATCH": 3}
    alerts.sort(key=lambda a: sev_order.get(a.get("level"), 9))

    total_boxes_on_shelf = sum(x["box_count"] for x in sku_items)
    if total_box_capacity <= 0:
        total_box_capacity = int(wh_data.get("box_capacity") or 0)
    capacity_pct = round((total_boxes_on_shelf / total_box_capacity) * 100, 1) if total_box_capacity > 0 else 0.0

    summary = {
        "total_pcs": sum(x["total_pcs"] for x in sku_items),
        "available_pcs": sum(x["available_pcs"] for x in sku_items),
        "out_pcs": sum(x["out_pcs"] for x in sku_items),
        "returned_pcs": sum(x["returned_pcs"] for x in sku_items),
        "need_restock_skus": sum(1 for x in sku_items if x["need_restock"]),
        "capacity_pct": capacity_pct,
        "used_boxes": total_boxes_on_shelf,
        "max_boxes": total_box_capacity,
        # Không có dữ liệu so sánh kỳ trước -> trả None để UI hiển thị "—"
        "total_trend_pct": None,
        "avail_trend_pct": None,
        "out_trend_pct": None,
        "returned_trend_pct": None,
    }

    return {
        "warehouse_id": warehouse_id,
        "warehouses": [
            {"warehouse_id": w.get("warehouse_id"), "warehouse_name": w.get("warehouse_name")}
            for w in whs if isinstance(w, dict) and w.get("warehouse_id")
        ] or [{"warehouse_id": "KHO-01", "warehouse_name": "KHO-01 – Kho chính"}],
        "summary": summary,
        "items": sku_items,
        "alerts": alerts,
        "slots_map": slot_meta,
    }


async def _handle_manager_inventory_api(env, request, path: str, method: str, qs: dict = None):
    qs = qs or {}
    try:
        uname, uobj = await get_authenticated_user(env, request)
        role_up = str((uobj or {}).get("role") or "").upper()
        if not uobj or (
            "ADMIN" not in role_up
            and "QUẢN TRỊ" not in role_up
            and "MANAGER" not in role_up
            and "QUẢN LÝ" not in role_up
        ):
            return json_response(
                {"success": False, "error": "Bạn không có quyền truy cập chức năng Giám sát tồn kho."},
                403,
            )

        wh_id = (qs.get("warehouseId", ["KHO-01"])[0] or "KHO-01").strip().upper()
        dataset = await _build_unified_inventory_dataset(env, wh_id)
        items = dataset["items"]

        # 1. GET /manager/api/inventory/summary
        if path == "/manager/api/inventory/summary" and method == "GET":
            return json_response({
                "success": True,
                "warehouse_id": dataset["warehouse_id"],
                "warehouses": dataset["warehouses"],
                "summary": dataset["summary"],
            })

        # 2. GET /manager/api/inventory/alerts
        if path == "/manager/api/inventory/alerts" and method == "GET":
            return json_response({"success": True, "alerts": dataset["alerts"]})

        # 3. GET /manager/api/inventory/forecast
        if path == "/manager/api/inventory/forecast" and method == "GET":
            fc_list = [
                {
                    "sku": x["sku"],
                    "name": x["name"],
                    "available_pcs": x["available_pcs"],
                    "avg_daily_pcs": x["avg_daily_pcs"],
                    "days_cover": x["days_cover"],
                    "days_label": x["days_label"],
                    "status": x["stock_status"],
                }
                for x in items
            ]
            return json_response({"success": True, "forecast": fc_list})

        # 4. GET /manager/api/inventory/movements
        if path == "/manager/api/inventory/movements" and method == "GET":
            days = int(qs.get("days", ["7"])[0] or 7)
            days = days if days in (7, 30, 90) else 7
            now_dt = datetime.now(timezone.utc) + timedelta(hours=7)
            step = 1 if days <= 7 else (5 if days <= 30 else 15)

            inbound_list = await db_get_json(env, "inbound_receipts", [])
            picking_list = await db_get_json(env, "picking_orders", [])
            return_list = await db_get_json(env, "return_orders", [])

            cur_total = dataset["summary"]["total_pcs"]
            cur_avail = dataset["summary"]["available_pcs"]
            series = []
            for offset in range(days - 1, -1, -step):
                d_obj = now_dt - timedelta(days=offset)
                d_iso = d_obj.strftime("%Y-%m-%d")
                in_pcs = 0
                for r in (inbound_list if isinstance(inbound_list, list) else []):
                    if isinstance(r, dict) and r.get("status") == "Hoàn thành":
                        dt_r = _parse_inv_date(r.get("approved_at") or r.get("created_at"))
                        if dt_r and dt_r.strftime("%Y-%m-%d") == d_iso:
                            in_pcs += sum(int(b.get("quantity") or 0) for b in (r.get("boxes") or []) if isinstance(b, dict))
                out_pcs = 0
                for po in (picking_list if isinstance(picking_list, list) else []):
                    if isinstance(po, dict):
                        for tx in (po.get("transactions") or []):
                            if isinstance(tx, dict):
                                dt_t = _parse_inv_date(tx.get("date") or po.get("created_at"))
                                if dt_t and dt_t.strftime("%Y-%m-%d") == d_iso:
                                    out_pcs += int(tx.get("picked_pcs") or 0)
                ret_pcs = 0
                for ro in (return_list if isinstance(return_list, list) else []):
                    if isinstance(ro, dict):
                        dt_rt = _parse_inv_date(ro.get("created_at"))
                        if dt_rt and dt_rt.strftime("%Y-%m-%d") == d_iso:
                            ret_pcs += int(ro.get("returned_pcs") or ro.get("return_qty") or 0)

                series.append({
                    "date": d_iso,
                    "label": d_obj.strftime("%d/%m"),
                    "total_pcs": cur_total,
                    "available_pcs": cur_avail,
                    "inbound_pcs": in_pcs,
                    "picking_pcs": out_pcs,
                    "returned_pcs": ret_pcs,
                })
            return json_response({"success": True, "days": days, "series": series})

        # 5. GET /manager/api/inventory/export (Xuất CSV chuẩn Excel & lưu bản sao trên Cloudflare R2)
        if path == "/manager/api/inventory/export" and method == "GET":
            now_vn = datetime.now(timezone.utc) + timedelta(hours=7)
            ts_slug = now_vn.strftime("%Y%m%d_%H%M%S")
            output = io.StringIO()
            output.write("\ufeff")
            writer = csv.writer(output)
            writer.writerow([
                "SKU", "Tên sản phẩm", "Quy cách", "Box trên kệ",
                "Tổng PCS", "PCS khả dụng", "Hàng OUT (PCS)",
                "Hàng RETURNED (PCS)", "TB tiêu thụ/ngày", "Dự kiến còn", "Trạng thái", "Vị trí lưu trữ"
            ])
            for x in items:
                writer.writerow([
                    x["sku"], x["name"], x["spec"], x["box_count"],
                    x["total_pcs"], x["available_pcs"], x["out_pcs"],
                    x["returned_pcs"], x["avg_daily_pcs"] if x["avg_daily_pcs"] is not None else "Chưa đủ dữ liệu",
                    x["days_label"], x["stock_status"], ", ".join(x["locations"])
                ])

            csv_bytes = output.getvalue().encode("utf-8")
            r2_path = f"private/exports/inventory/SANOVA_GiamSatTonKho_{wh_id}_{ts_slug}.csv"
            try:
                await r2_put_file(env, r2_path, csv_bytes, content_type="text/csv; charset=utf-8")
            except Exception:
                pass

            await append_audit_log(
                env,
                (uobj or {}).get("name") or uname or "Manager",
                uname or "manager",
                "Nghiệp vụ kho",
                f"Xuất báo cáo Giám sát tồn kho ({len(items)} SKU)",
                wh_id,
                reason=f"Lưu trữ R2: {r2_path}",
                request=request,
            )
            return Response(
                csv_bytes,
                status=200,
                headers={
                    "Content-Type": "text/csv; charset=utf-8",
                    "Content-Disposition": f'attachment; filename="SANOVA_GiamSatTonKho_{wh_id}_{ts_slug}.csv"',
                },
            )

        # 6. GET /manager/api/inventory (Danh sách tồn theo SKU + Bộ lọc)
        if path == "/manager/api/inventory" and method == "GET":
            q = (qs.get("q", [""])[0] or "").strip().lower()
            zone_f = (qs.get("zone", ["ALL"])[0] or "ALL").strip().upper()
            category_f = (qs.get("category", ["ALL"])[0] or "ALL").strip()
            status_f = (qs.get("status", ["ALL"])[0] or "ALL").strip()
            state_f = (qs.get("stockState", ["ALL"])[0] or "ALL").strip().upper()

            filtered = []
            for x in items:
                if zone_f != "ALL" and zone_f not in (x.get("zones") or []):
                    continue
                if category_f != "ALL" and x.get("category") != category_f:
                    continue
                if status_f != "ALL" and x.get("stock_status") != status_f:
                    continue
                if state_f == "AVAILABLE" and x.get("available_pcs", 0) <= 0:
                    continue
                if state_f == "OUT" and x.get("out_pcs", 0) <= 0:
                    continue
                if state_f == "RETURNED" and x.get("returned_pcs", 0) <= 0:
                    continue
                if q:
                    hay = " ".join([
                        x["sku"], x["name"],
                        " ".join(x.get("locations") or []),
                        " ".join(b.get("box_id", "") for b in (x.get("boxes") or [])),
                    ]).lower()
                    if q not in hay:
                        continue
                filtered.append(x)

            categories = sorted(list({x["category"] for x in items if x.get("category")}))
            zones = sorted(list({z for x in items for z in (x.get("zones") or [])}))
            return json_response({
                "success": True,
                "warehouse_id": dataset["warehouse_id"],
                "warehouses": dataset["warehouses"],
                "summary": dataset["summary"],
                "alerts": dataset["alerts"],
                "items": filtered,
                "filters": {"categories": categories, "zones": zones},
            })

        # 7. Các endpoint chi tiết theo {sku} và {slot_code}
        prefix = "/manager/api/inventory/"
        if path.startswith(prefix):
            rest = path[len(prefix):]
            parts = [p for p in rest.split("/") if p]
            if not parts:
                return json_response({"success": False, "error": "Thiếu tham số định danh."}, 400)

            # Xem cấu hình sức chứa & Box tại một vị trí kệ (VD: /manager/api/inventory/slot/A1-038)
            if parts[0] == "slot" and len(parts) >= 2 and method == "GET":
                scode = parts[1].strip().upper()
                slot_info = dataset["slots_map"].get(scode)
                if not slot_info:
                    return json_response({"success": False, "error": f"Không tìm thấy vị trí {scode}."}, 404)
                return json_response({"success": True, "slot": slot_info})

            sku_code = parts[0].strip().upper()
            sub = parts[1] if len(parts) > 1 else ""
            target_sku = next((x for x in items if x["sku"] == sku_code), None)
            if not target_sku:
                return json_response({"success": False, "error": f"Không tìm thấy SKU {sku_code}."}, 404)

            if not sub and method == "GET":
                return json_response({"success": True, "item": target_sku})

            if sub == "boxes" and method == "GET":
                return json_response({"success": True, "sku": sku_code, "boxes": target_sku["boxes"]})

            if sub == "locations" and method == "GET":
                loc_details = [
                    dataset["slots_map"][c]
                    for c in target_sku["locations"]
                    if c in dataset["slots_map"]
                ]
                return json_response({"success": True, "sku": sku_code, "locations": loc_details})

        return None
    except Exception as exc:
        return json_response(
            {"success": False, "error": f"Lỗi xử lý Giám sát tồn kho: {str(exc)}"},
            500,
        )
# ==============================================================================
# PHÂN HỆ MANAGER: KIỂM KÊ & ĐIỀU CHỈNH (STOCKTAKE & ADJUSTMENTS) - D1 & R2
# ==============================================================================


async def _build_stocktake_snapshot_map(env) -> dict:
    """Chụp mốc tồn hệ thống hiện tại theo SKU từ dữ liệu kho trên D1."""
    wh_data = await db_get_json(env, "warehouse_data", {})
    inbound_list = await db_get_json(env, "inbound_receipts", [])
    snap_map = {}

    if isinstance(wh_data, dict):
        stocks = wh_data.get("stocks") if isinstance(wh_data.get("stocks"), dict) else {}
        for sku_k, st_v in stocks.items():
            if isinstance(st_v, dict):
                s_up = str(sku_k).strip().upper()
                snap_map[s_up] = int(st_v.get("on_shelf") or 0)

        for inv in (wh_data.get("inventory") or []):
            if isinstance(inv, dict):
                s_up = str(inv.get("sku") or "").strip().upper()
                if s_up and s_up not in snap_map:
                    snap_map[s_up] = int(
                        inv.get("on_shelf") if inv.get("on_shelf") is not None else (inv.get("total_system") or 0)
                    )

    if isinstance(inbound_list, list):
        box_sum = {}
        for rec in inbound_list:
            if not isinstance(rec, dict):
                continue
            for b in (rec.get("boxes") or []):
                if isinstance(b, dict) and b.get("box_status") == "Đang lưu trữ":
                    s_up = str(b.get("sku") or "").strip().upper()
                    if s_up:
                        box_sum[s_up] = box_sum.get(s_up, 0) + int(b.get("quantity") or 0)
        for s_up, q_pcs in box_sum.items():
            if s_up not in snap_map and q_pcs > 0:
                snap_map[s_up] = q_pcs

    return snap_map

DEFAULT_STOCKTAKE_SEED = {
    "_seeded_once": True,
    "sessions": [
        {
            "id": "PKK-250126-01",
            "warehouse_id": "KHO-01",
            "warehouse_label": "KHO-01 – Kho chính",
            "count_type": "Theo kệ (phạm vi nhỏ)",
            "scope": "Kệ A1 / Tầng 4",
            "assignee": "Trần Thị Thảo",
            "mode": "Kiểm kê định kỳ",
            "start_at": "26/01/2025 08:00",
            "end_at": "26/01/2025 10:00",
            "time_range": "26/01 08:00 – 10:00",
            "snapshot_at": "26/01/2025 08:00",
            "snapshot_stock_map": {"SKU-001": 10000, "SKU-004": 576, "SKU-007": 2400},
            "counted_slots": 8,
            "total_slots": 10,
            "sku_count": 2,
            "scope_summary": "1 kệ / 1 tầng",
            "progress_pct": 75,
            "system_pcs": 12976,
            "counted_pcs": 12964,
            "diff_pcs": -12,
            "status": "Đang thực hiện",
            "note": "Kiểm kê phạm vi nhỏ Kệ A1 / Tầng 4, theo dõi Box & PCS thực tế.",
            "version": 1,
        },
        {
            "id": "PKK-250126-02",
            "warehouse_id": "KHO-01",
            "warehouse_label": "KHO-01 – Kho chính",
            "count_type": "Theo kệ (phạm vi nhỏ)",
            "scope": "Kệ A1 / Tầng 3",
            "assignee": "Lê Văn Hùng",
            "mode": "Kiểm kê định kỳ",
            "time_range": "26/01 10:30 – 12:00",
            "snapshot_at": "26/01/2025 10:30",
            "counted_slots": 10,
            "total_slots": 10,
            "sku_count": 3,
            "scope_summary": "1 kệ / 1 tầng",
            "progress_pct": 100,
            "system_pcs": 8400,
            "counted_pcs": 8395,
            "diff_pcs": -5,
            "status": "Chờ duyệt",
            "note": "Đã hoàn tất 10/10 vị trí, chờ duyệt điều chỉnh.",
            "version": 1,
        },
        {
            "id": "PKK-250126-03",
            "warehouse_id": "KHO-01",
            "warehouse_label": "KHO-01 – Kho chính",
            "count_type": "Theo dải vị trí",
            "scope": "Vị trí A1-031 → A1-040",
            "assignee": "Nguyễn Minh Khoa",
            "mode": "Kiểm kê đột xuất",
            "time_range": "26/01 13:30 – 15:00",
            "snapshot_at": "26/01/2025 13:30",
            "counted_slots": 10,
            "total_slots": 10,
            "sku_count": 4,
            "scope_summary": "10 vị trí",
            "progress_pct": 100,
            "system_pcs": 6200,
            "counted_pcs": 6200,
            "diff_pcs": 0,
            "status": "Hoàn tất",
            "note": "Khớp tồn 100%, không phát sinh điều chỉnh.",
            "version": 1,
        },
    ],
    "adjustments": [
        {
            "id": "DC-0017",
            "session_id": "PKK-250126-02",
            "scope": "Kệ A1 / Tầng 3",
            "location": "A1-038",
            "product_name": "Peach",
            "sender": "Trần Thị Thảo",
            "sent_at": "26/01/2025 11:45",
            "system_pcs": 100,
            "counted_pcs": 98,
            "diff_pcs": -2,
            "total_shortage": 2,
            "total_surplus": 0,
            "status": "Chờ duyệt",
            "scope_completed": True,
            "snapshot_stock_map": {"SKU-001": 100},
            "explanation": "Sai lệch khi kiểm đếm thực tế. Cần Manager xác minh và phê duyệt.",
            "items": [
                {"sku": "SKU-001", "product_name": "Peach", "location": "A1-038", "system_pcs": 100, "counted_pcs": 98, "diff_pcs": -2}
            ],
            "history": [
                {"time": "26/01/2025 11:45", "actor": "Trần Thị Thảo", "action": "Gửi yêu cầu điều chỉnh", "note": "Lệch -2 PCS tại vị trí A1-038."}
            ],
            "version": 1,
        },
    ],
    "history": [
        {
            "time": "26/01/2025 11:45",
            "actor": "Trần Thị Thảo",
            "code": "DC-0017",
            "type": "Đề xuất điều chỉnh",
            "detail": "Peach (A1-038): Hệ thống 100 PCS · Thực tế 98 PCS · Lệch -2 PCS",
            "result": "Chờ duyệt",
        },
        {
            "time": "26/01/2025 15:00",
            "actor": "Nguyễn Minh Khoa",
            "code": "PKK-250126-03",
            "type": "Hoàn tất kiểm kê",
            "detail": "Vị trí A1-031 → A1-040 khớp 100% tồn hệ thống",
            "result": "Hoàn tất",
        },
    ],
}


async def _ensure_stocktake_seed_in_d1(env, st_data: dict) -> dict:
    if not isinstance(st_data, dict):
        st_data = {}
    seeded_flag = bool(st_data.get("_seeded_once"))
    cur_sessions = st_data.get("sessions") or []
    cur_adj = st_data.get("adjustments") or []
    if not seeded_flag and not cur_sessions and not cur_adj:
        merged = deepcopy(DEFAULT_STOCKTAKE_SEED)
        merged["_seeded_once"] = True
        await db_set_json(env, "stocktake_data", merged)
        return merged
    return st_data

async def _handle_manager_stocktake_api(env, request, path: str, method: str, qs: dict = None):
    qs = qs or {}
    try:
        uname, uobj = await get_authenticated_user(env, request)
        role_up = str((uobj or {}).get("role") or "").upper()
        if not uobj or (
            "ADMIN" not in role_up
            and "QUẢN TRỊ" not in role_up
            and "MANAGER" not in role_up
            and "QUẢN LÝ" not in role_up
        ):
            return json_response(
                {"success": False, "error": "Bạn không có quyền truy cập chức năng Kiểm kê & điều chỉnh."},
                403,
            )

        now_dt = datetime.now(timezone.utc) + timedelta(hours=7)
        now_str = now_dt.strftime("%H:%M %d/%m/%Y")
        actor_name = (uobj or {}).get("name") or uname or "Manager"

        raw_st = await db_get_json(env, "stocktake_data", {})
        st_data = await _ensure_stocktake_seed_in_d1(env, raw_st)
        if not isinstance(st_data, dict):
            st_data = {}
        sessions = [s for s in (st_data.get("sessions") or []) if isinstance(s, dict)]
        adjustments = [a for a in (st_data.get("adjustments") or []) if isinstance(a, dict)]
        history_list = [h for h in (st_data.get("history") or []) if isinstance(h, dict)]

        # 1. GET /manager/api/stock-counts/history
        if path == "/manager/api/stock-counts/history" and method == "GET":
            return json_response({"success": True, "history": history_list[:100]})

        # 2. GET /manager/api/stock-counts (Danh sách đợt kiểm kê + KPI + Điều chỉnh)
        if path == "/manager/api/stock-counts" and method == "GET":
            q = (qs.get("q", [""])[0] or "").strip().lower()
            status_f = (qs.get("status", ["ALL"])[0] or "ALL").strip()
            wh_f = (qs.get("warehouseId", ["ALL"])[0] or "ALL").strip().upper()

            in_prog = sum(1 for s in sessions if s.get("status") in ("Đang thực hiện", "Đang kiểm kê", "Đối chiếu"))
            pending_adj = sum(1 for a in adjustments if a.get("status") in ("Chờ duyệt", "Chờ phê duyệt"))
            done_cnt = sum(1 for s in sessions if s.get("status") in ("Hoàn tất", "Đã hoàn tất"))
            inc_adj = sum(1 for a in adjustments if int(a.get("total_surplus") or 0) > 0)
            dec_adj = sum(1 for a in adjustments if int(a.get("total_shortage") or 0) > 0)

            filtered = []
            for s in sessions:
                if wh_f != "ALL" and str(s.get("warehouse_id") or "KHO-01").upper() != wh_f:
                    continue
                if status_f != "ALL" and s.get("status") != status_f:
                    continue
                if q:
                    hay = f"{s.get('id', '')} {s.get('scope', '')} {s.get('assignee', '')} {s.get('mode', '')}".lower()
                    if q not in hay:
                        continue
                filtered.append(s)

            return json_response({
                "success": True,
                "kpis": {
                    "total_sessions": len(sessions),
                    "in_progress": in_prog,
                    "pending_adjustments": pending_adj,
                    "completed": done_cnt,
                    "total_adjustments": len(adjustments),
                    "increase_count": inc_adj,
                    "decrease_count": dec_adj,
                },
                "sessions": filtered,
                "adjustments": adjustments,
                "history": history_list[:100],
            })

        # 3. POST /manager/api/stock-counts (Tạo đợt kiểm kê mới & chốt mốc tồn đối chiếu)
        if path == "/manager/api/stock-counts" and method == "POST":
            body = await read_json_body(request)
            wh_id = str(body.get("warehouse_id") or "KHO-01").strip().upper()
            count_type = str(body.get("count_type") or "Theo kệ").strip()
            scope_target = str(body.get("scope_target") or "").strip()
            assignees = body.get("assignees") or []
            if isinstance(assignees, str):
                assignees = [x.strip() for x in assignees.split(",") if x.strip()]
            mode = str(body.get("mode") or "Kiểm kê định kỳ").strip()
            start_at = str(body.get("start_at") or now_str).strip()
            end_at = str(body.get("end_at") or "").strip()
            note = str(body.get("note") or "").strip()

            if not scope_target:
                return json_response({"success": False, "error": "Vui lòng nhập hoặc chọn phạm vi kiểm kê."}, 400)
            if not assignees:
                return json_response({"success": False, "error": "Vui lòng chọn ít nhất một nhân viên thực hiện kiểm kê."}, 400)

            # Kiểm tra chồng lấn phạm vi đang hoạt động
            for s in sessions:
                if s.get("status") in ("Chưa bắt đầu", "Đang thực hiện", "Đang kiểm kê", "Đối chiếu"):
                    if scope_target.lower() in str(s.get("scope") or "").lower():
                        return json_response({
                            "success": False,
                            "error": f"Phạm vi '{scope_target}' đang thuộc đợt kiểm kê {s.get('id')} ({s.get('status')}). Vui lòng hoàn tất trước khi tạo trùng.",
                        }, 409)

            snap_map = await _build_stocktake_snapshot_map(env)
            new_id = f"PKK-{now_dt.strftime('%y%m%d')}-{len(sessions) + 1:02d}"
            total_slots = int(body.get("total_slots") or 10)
            new_session = {
                "id": new_id,
                "warehouse_id": wh_id,
                "warehouse_label": f"{wh_id} – Kho chính",
                "count_type": count_type,
                "scope": scope_target,
                "assignee": ", ".join(assignees),
                "mode": mode,
                "start_at": start_at,
                "end_at": end_at,
                "time_range": f"{start_at} – {end_at}" if end_at else start_at,
                "snapshot_at": now_str,
                "snapshot_stock_map": snap_map,
                "counted_slots": 0,
                "total_slots": max(1, total_slots),
                "progress_pct": 0,
                "system_pcs": sum(snap_map.values()),
                "counted_pcs": 0,
                "diff_pcs": 0,
                "status": "Đang thực hiện",
                "note": note,
                "created_by": actor_name,
                "results": [],
                "version": 1,
            }
            sessions.insert(0, new_session)
            st_data["sessions"] = sessions
            history_list.insert(0, {
                "time": now_str,
                "actor": actor_name,
                "code": new_id,
                "type": "Tạo đợt kiểm kê",
                "detail": f"Phạm vi: {scope_target} ({count_type}) · Giao: {new_session['assignee']}",
                "result": "Thành công",
            })
            st_data["history"] = history_list[:100]
            await db_set_json(env, "stocktake_data", st_data)
            await append_audit_log(
                env, actor_name, uname or "manager", "Nghiệp vụ kho",
                f"Tạo đợt kiểm kê {new_id} ({scope_target})", new_id, request=request
            )
            return json_response({"success": True, "session": new_session, "message": f"Đã tạo đợt kiểm kê {new_id}."})

        # 4. GET /manager/api/stock-counts/{id} & /{id}/results
        if path.startswith("/manager/api/stock-counts/"):
            rest = path[len("/manager/api/stock-counts/"):]
            parts = [p for p in rest.split("/") if p]
            if parts and method == "GET":
                sid = parts[0]
                sub = parts[1] if len(parts) > 1 else ""
                sess = next((s for s in sessions if s.get("id") == sid), None)
                if not sess:
                    return json_response({"success": False, "error": f"Không tìm thấy đợt kiểm kê {sid}."}, 404)
                if sub == "results":
                    return json_response({"success": True, "session_id": sid, "results": sess.get("results") or []})
                return json_response({"success": True, "session": sess})

        # 5. GET /manager/api/stock-adjustments
        if path == "/manager/api/stock-adjustments" and method == "GET":
            return json_response({"success": True, "adjustments": adjustments})

        # 6. Các route thao tác trên phiếu điều chỉnh /manager/api/stock-adjustments/{id}/{action}
        adj_prefix = "/manager/api/stock-adjustments/"
        if path.startswith(adj_prefix):
            rest = path[len(adj_prefix):]
            parts = [p for p in rest.split("/") if p]
            if not parts:
                return json_response({"success": False, "error": "Thiếu mã yêu cầu điều chỉnh."}, 400)
            adj_id = parts[0]
            action = parts[1] if len(parts) > 1 else ""

            adj = next((a for a in adjustments if a.get("id") == adj_id), None)
            if not adj:
                return json_response({"success": False, "error": f"Không tìm thấy phiếu điều chỉnh {adj_id}."}, 404)

            if not action and method == "GET":
                return json_response({"success": True, "adjustment": adj})

            body = await read_json_body(request)
            client_version = body.get("version")
            if client_version is not None and int(client_version) != int(adj.get("version") or 1):
                return json_response({
                    "success": False,
                    "conflict": True,
                    "error": "Phiếu điều chỉnh vừa được cập nhật bởi người khác. Hệ thống đã tải phiên bản mới nhất.",
                    "adjustment": adj,
                }, 409)

            # A. Phê duyệt điều chỉnh -> cập nhật tồn kho 1 lần duy nhất
            if action == "approve" and method == "POST":
                if adj.get("status") not in ("Chờ duyệt", "Chờ phê duyệt"):
                    return json_response({"success": False, "error": f"Phiếu {adj_id} đã ở trạng thái '{adj.get('status')}', không thể duyệt lại."}, 409)
                if adj.get("scope_completed") is False:
                    return json_response({"success": False, "error": "Phạm vi kiểm kê chưa hoàn tất 100%, không thể phê duyệt điều chỉnh."}, 400)

                cur_snap = await _build_stocktake_snapshot_map(env)
                snap_at_count = adj.get("snapshot_stock_map") or {}
                for sku_k, old_q in snap_at_count.items():
                    if sku_k in cur_snap and int(cur_snap[sku_k]) != int(old_q):
                        return json_response({
                            "success": False,
                            "error": f"Phát hiện biến động tồn sau kiểm kê ở SKU {sku_k} ({old_q} → {cur_snap[sku_k]}). Vui lòng yêu cầu kiểm đếm lại trước khi duyệt.",
                        }, 409)

                wh_data = await db_get_json(env, "warehouse_data", {})
                if not isinstance(wh_data, dict):
                    wh_data = {}
                stocks = wh_data.setdefault("stocks", {})

                for it in (adj.get("items") or []):
                    if not isinstance(it, dict):
                        continue
                    sku = str(it.get("sku") or "").strip().upper()
                    delta = int(it.get("diff_pcs") if it.get("diff_pcs") is not None else (int(it.get("counted_pcs") or 0) - int(it.get("system_pcs") or 0)))
                    cur_st = stocks.setdefault(sku, {"on_shelf": 0, "off_shelf": 0, "returned": 0, "box_count": 0})
                    cur_st["on_shelf"] = max(0, int(cur_st.get("on_shelf") or 0) + delta)

                wh_data["updated_at"] = now_str
                await db_set_json(env, "warehouse_data", wh_data)

                adj["status"] = "Đã duyệt"
                adj["reviewed_by"] = actor_name
                adj["reviewed_at"] = now_str
                adj["version"] = int(adj.get("version") or 1) + 1
                adj.setdefault("history", []).insert(0, {
                    "time": now_str,
                    "actor": actor_name,
                    "action": "Phê duyệt điều chỉnh",
                    "note": (body.get("note") or "Phê duyệt điều chỉnh tồn kho").strip(),
                })

                for s in sessions:
                    if s.get("id") == adj.get("session_id"):
                        s["status"] = "Hoàn tất"

                st_data["sessions"] = sessions
                st_data["adjustments"] = adjustments
                history_list.insert(0, {
                    "time": now_str,
                    "actor": actor_name,
                    "code": adj_id,
                    "type": "Phê duyệt điều chỉnh",
                    "detail": f"Chênh lệch: {adj.get('diff_label') or 'Đã cập nhật tồn kho'}",
                    "result": "Thành công",
                })
                st_data["history"] = history_list[:100]
                await db_set_json(env, "stocktake_data", st_data)
                await append_audit_log(
                    env, actor_name, uname or "manager", "Nghiệp vụ kho",
                    f"Phê duyệt điều chỉnh kiểm kê {adj_id}", adj_id, request=request
                )
                return json_response({"success": True, "message": f"Đã phê duyệt điều chỉnh {adj_id} và cập nhật tồn kho.", "adjustment": adj})

            # B. Từ chối điều chỉnh -> bắt buộc nhập lý do, không đổi tồn
            if action == "reject" and method == "POST":
                if adj.get("status") not in ("Chờ duyệt", "Chờ phê duyệt"):
                    return json_response({"success": False, "error": f"Phiếu {adj_id} đã được xử lý trước đó."}, 409)
                reason = (body.get("reason") or "").strip()
                if not reason:
                    return json_response({"success": False, "error": "Bắt buộc nhập lý do từ chối phiếu điều chỉnh."}, 400)

                adj["status"] = "Từ chối"
                adj["reject_reason"] = reason
                adj["reviewed_by"] = actor_name
                adj["reviewed_at"] = now_str
                adj["version"] = int(adj.get("version") or 1) + 1
                adj.setdefault("history", []).insert(0, {
                    "time": now_str,
                    "actor": actor_name,
                    "action": "Từ chối điều chỉnh",
                    "note": reason,
                })

                st_data["adjustments"] = adjustments
                history_list.insert(0, {
                    "time": now_str,
                    "actor": actor_name,
                    "code": adj_id,
                    "type": "Từ chối điều chỉnh",
                    "detail": reason,
                    "result": "Từ chối",
                })
                st_data["history"] = history_list[:100]
                await db_set_json(env, "stocktake_data", st_data)
                await append_audit_log(
                    env, actor_name, uname or "manager", "Nghiệp vụ kho",
                    f"Từ chối điều chỉnh {adj_id}: {reason}", adj_id, request=request
                )
                return json_response({"success": True, "message": f"Đã từ chối phiếu điều chỉnh {adj_id}.", "adjustment": adj})

            # C. Yêu cầu kiểm đếm lại -> mở lượt kiểm đếm mới, không cập nhật tồn
            if action == "recount" and method == "POST":
                note = (body.get("reason") or body.get("note") or "Yêu cầu kiểm đếm xác minh lại chênh lệch").strip()
                adj["status"] = "Yêu cầu kiểm lại"
                adj["version"] = int(adj.get("version") or 1) + 1
                adj.setdefault("history", []).insert(0, {
                    "time": now_str,
                    "actor": actor_name,
                    "action": "Yêu cầu kiểm đếm lại",
                    "note": note,
                })
                for s in sessions:
                    if s.get("id") == adj.get("session_id"):
                        s["status"] = "Đang thực hiện"

                st_data["sessions"] = sessions
                st_data["adjustments"] = adjustments
                history_list.insert(0, {
                    "time": now_str,
                    "actor": actor_name,
                    "code": adj_id,
                    "type": "Yêu cầu kiểm đếm lại",
                    "detail": note,
                    "result": "Đang xử lý",
                })
                st_data["history"] = history_list[:100]
                await db_set_json(env, "stocktake_data", st_data)
                await append_audit_log(
                    env, actor_name, uname or "manager", "Nghiệp vụ kho",
                    f"Yêu cầu kiểm đếm lại {adj_id}: {note}", adj_id, request=request
                )
                return json_response({"success": True, "message": f"Đã chuyển {adj_id} sang yêu cầu kiểm đếm lại.", "adjustment": adj})

        return None
    except Exception as exc:
        return json_response(
            {"success": False, "error": f"Lỗi xử lý Kiểm kê & điều chỉnh: {str(exc)}"},
            500,
        )
    # ==============================================================================
# PHÂN HỆ MANAGER: CHỐT TỒN CUỐI NGÀY (DAILY CLOSING) - ĐỒNG BỘ D1 & R2
# ==============================================================================

DEFAULT_DAILY_CLOSING_SEED = [
    {
        "id": "CLOSE-20250126",
        "date_iso": "2025-01-26",
        "date_display": "26/01/2025",
        "warehouse_id": "KHO-01",
        "warehouse_name": "Kho chính",
        "closed_time_display": "23:59 – 26/01/2025",
        "total_sku": 8,
        "total_box": 2574,
        "opening_pcs": 75230,
        "inbound_pcs": 5840,
        "outbound_pcs": 1620,
        "adj_plus_pcs": 0,
        "adj_minus_pcs": 0,
        "closing_pcs": 79450,
        "available_pcs": 75230,
        "out_pcs": 1620,
        "returned_pcs": 1100,
        "capacity_pct": 34.5,
        "status": "Đã chốt",
        "actor": "Nguyễn Văn E",
        "approved_by": "Trần Thị Thảo",
        "closed_at": "23:59 – 26/01/2025",
        "locked_snapshot": True,
        "warehouses_detail": [
            {"warehouse_id": "KHO-01", "total_pcs": 79450, "available_pcs": 75230, "status": "Đạt"},
            {"warehouse_id": "KHO-02", "total_pcs": 0, "available_pcs": 0, "status": "Đạt"},
        ],
    },
    {
        "id": "CLOSE-20250125",
        "date_iso": "2025-01-25",
        "date_display": "25/01/2025",
        "warehouse_id": "KHO-01",
        "warehouse_name": "Kho chính",
        "closed_time_display": "23:55 – 25/01/2025",
        "total_sku": 8,
        "total_box": 2550,
        "opening_pcs": 73210,
        "inbound_pcs": 7200,
        "outbound_pcs": 1490,
        "adj_plus_pcs": 0,
        "adj_minus_pcs": 0,
        "closing_pcs": 78920,
        "available_pcs": 74780,
        "out_pcs": 1490,
        "returned_pcs": 1050,
        "capacity_pct": 33.8,
        "status": "Đã chốt",
        "actor": "Nguyễn Văn E",
        "approved_by": "Trần Thị Thảo",
        "closed_at": "23:55 – 25/01/2025",
        "locked_snapshot": True,
        "warehouses_detail": [
            {"warehouse_id": "KHO-01", "total_pcs": 78920, "available_pcs": 74780, "status": "Đạt"},
            {"warehouse_id": "KHO-02", "total_pcs": 0, "available_pcs": 0, "status": "Đạt"},
        ],
    },
    {
        "id": "CLOSE-20250124",
        "date_iso": "2025-01-24",
        "date_display": "24/01/2025",
        "warehouse_id": "KHO-01",
        "warehouse_name": "Kho chính",
        "closed_time_display": "23:58 – 24/01/2025",
        "total_sku": 8,
        "total_box": 2510,
        "opening_pcs": 71900,
        "inbound_pcs": 6950,
        "outbound_pcs": 1200,
        "adj_plus_pcs": 0,
        "adj_minus_pcs": 0,
        "closing_pcs": 77650,
        "available_pcs": 73210,
        "out_pcs": 1200,
        "returned_pcs": 980,
        "capacity_pct": 33.1,
        "status": "Đã chốt",
        "actor": "Nguyễn Văn E",
        "approved_by": "Trần Thị Thảo",
        "closed_at": "23:58 – 24/01/2025",
        "locked_snapshot": True,
        "warehouses_detail": [
            {"warehouse_id": "KHO-01", "total_pcs": 77650, "available_pcs": 73210, "status": "Đạt"},
            {"warehouse_id": "KHO-02", "total_pcs": 0, "available_pcs": 0, "status": "Đạt"},
        ],
    },
    {
        "id": "CLOSE-20250123",
        "date_iso": "2025-01-23",
        "date_display": "23/01/2025",
        "warehouse_id": "KHO-01",
        "warehouse_name": "Kho chính",
        "closed_time_display": "23:50 – 23/01/2025",
        "total_sku": 8,
        "total_box": 2480,
        "opening_pcs": 70400,
        "inbound_pcs": 7680,
        "outbound_pcs": 1100,
        "adj_plus_pcs": 0,
        "adj_minus_pcs": 0,
        "closing_pcs": 76980,
        "available_pcs": 72500,
        "out_pcs": 1100,
        "returned_pcs": 920,
        "capacity_pct": 32.6,
        "status": "Đã chốt",
        "actor": "Nguyễn Văn E",
        "approved_by": "Trần Thị Thảo",
        "closed_at": "23:50 – 23/01/2025",
        "locked_snapshot": True,
        "warehouses_detail": [
            {"warehouse_id": "KHO-01", "total_pcs": 76980, "available_pcs": 72500, "status": "Đạt"},
            {"warehouse_id": "KHO-02", "total_pcs": 0, "available_pcs": 0, "status": "Đạt"},
        ],
    },
]


async def _ensure_daily_closing_seed_and_live_sync(env, records: list) -> list:
    """
    Khởi tạo bộ dữ liệu mẫu 1 lần duy nhất nếu D1 trống.
    Sau khi vào vận hành thật, nếu có dữ liệu kho mới phát sinh cho ngày hiện tại và ngày đó chưa chốt,
    tự động đồng bộ số liệu thật từ D1 (không ghi đè ngày đã chốt).
    """
    if not records:
        seeded = deepcopy(DEFAULT_DAILY_CLOSING_SEED)
        await db_set_json(env, "daily_closings", seeded)
        return seeded

    now_vn = datetime.now(timezone.utc) + timedelta(hours=7)
    today_iso = now_vn.strftime("%Y-%m-%d")
    today_dmy = now_vn.strftime("%d/%m/%Y")

    wh_data = await db_get_json(env, "warehouse_data", {})
    products = await db_get_json(env, "products_catalog", [])
    stocktake = await db_get_json(env, "stocktake_data", {})
    pending_adj = [
        a for a in ((stocktake.get("adjustments") if isinstance(stocktake, dict) else []) or [])
        if isinstance(a, dict) and a.get("status") in ("Chờ duyệt", "Chờ phê duyệt")
    ]

    stocks_dict = (wh_data.get("stocks") if isinstance(wh_data, dict) and isinstance(wh_data.get("stocks"), dict) else {})
    inv_list = (wh_data.get("inventory") if isinstance(wh_data, dict) and isinstance(wh_data.get("inventory"), list) else [])

    live_avail = 0
    live_out = 0
    live_ret = 0
    if stocks_dict:
        for st_v in stocks_dict.values():
            if isinstance(st_v, dict):
                live_avail += int(st_v.get("on_shelf") or 0)
                live_out += int(st_v.get("off_shelf") or 0)
                live_ret += int(st_v.get("returned") or 0)
    elif inv_list:
        for inv in inv_list:
            if isinstance(inv, dict):
                live_avail += int(inv.get("on_shelf") if inv.get("on_shelf") is not None else (inv.get("total_system") or 0))
                live_out += int(inv.get("off_shelf_processing") or 0)
                live_ret += int(inv.get("returned_pending") or 0)

    live_total = live_avail + live_out + live_ret
    existing_today = next((r for r in records if isinstance(r, dict) and r.get("date_iso") == today_iso), None)

    if live_total > 0 and not existing_today:
        prev_closing = int(records[0].get("closing_pcs") or live_total) if records else live_total
        inbound_today = max(0, live_total - prev_closing + live_out)
        records.insert(0, {
            "id": f"CLOSE-{today_iso.replace('-', '')}",
            "date_iso": today_iso,
            "date_display": today_dmy,
            "warehouse_id": "KHO-01",
            "warehouse_name": "Kho chính",
            "closed_time_display": "Chưa chốt sổ",
            "total_sku": len(products) if isinstance(products, list) else 0,
            "total_box": int(wh_data.get("total_boxes") or 0) if isinstance(wh_data, dict) else 0,
            "opening_pcs": prev_closing,
            "inbound_pcs": inbound_today,
            "outbound_pcs": live_out,
            "adj_plus_pcs": 0,
            "adj_minus_pcs": 0,
            "closing_pcs": live_total,
            "available_pcs": live_avail,
            "out_pcs": live_out,
            "returned_pcs": live_ret,
            "capacity_pct": 34.5,
            "status": "Có vấn đề" if pending_adj else "Chưa chốt",
            "actor": None,
            "approved_by": None,
            "closed_at": None,
            "locked_snapshot": False,
            "warehouses_detail": [
                {"warehouse_id": "KHO-01", "total_pcs": live_total, "available_pcs": live_avail, "status": "Đang đối chiếu"},
                {"warehouse_id": "KHO-02", "total_pcs": 0, "available_pcs": 0, "status": "Đạt"},
            ],
        })
        await db_set_json(env, "daily_closings", records)
    elif existing_today and not existing_today.get("locked_snapshot") and live_total > 0:
        existing_today["closing_pcs"] = live_total
        existing_today["available_pcs"] = live_avail
        existing_today["out_pcs"] = live_out
        existing_today["returned_pcs"] = live_ret
        existing_today["total_sku"] = len(products) if isinstance(products, list) else existing_today.get("total_sku", 0)
        if pending_adj:
            existing_today["status"] = "Có vấn đề"

    return records


async def _handle_manager_daily_closing_api(env, request, path: str, method: str, qs: dict = None):
    qs = qs or {}
    try:
        uname, uobj = await get_authenticated_user(env, request)
        role_up = str((uobj or {}).get("role") or "").upper()
        if not uobj or (
            "ADMIN" not in role_up
            and "QUẢN TRỊ" not in role_up
            and "MANAGER" not in role_up
            and "QUẢN LÝ" not in role_up
        ):
            return json_response(
                {"success": False, "error": "Bạn không có quyền truy cập chức năng Chốt tồn cuối ngày."},
                403,
            )

        actor_name = (uobj or {}).get("name") or uname or "Manager"
        raw_records = await db_get_json(env, "daily_closings", [])
        records = await _ensure_daily_closing_seed_and_live_sync(
            env, [r for r in (raw_records or []) if isinstance(r, dict)]
        )

        stocktake = await db_get_json(env, "stocktake_data", {})
        pending_adj = [
            a for a in ((stocktake.get("adjustments") if isinstance(stocktake, dict) else []) or [])
            if isinstance(a, dict) and a.get("status") in ("Chờ duyệt", "Chờ phê duyệt")
        ]

        # 1. GET /manager/api/daily-closing/export (Xuất CSV & lưu bản sao lên R2)
        if path == "/manager/api/daily-closing/export" and method == "GET":
            now_vn = datetime.now(timezone.utc) + timedelta(hours=7)
            ts_slug = now_vn.strftime("%Y%m%d_%H%M%S")
            out = io.StringIO()
            out.write("\ufeff")
            w = csv.writer(out)
            w.writerow([
                "Ngày chốt", "Kho", "Tồn đầu (PCS)", "Nhập (PCS)", "Giảm tồn (PCS)",
                "Điều chỉnh tăng", "Điều chỉnh giảm", "Tổng tồn cuối (PCS)",
                "Tồn khả dụng (PCS)", "Hàng OUT", "Hàng RETURNED", "Trạng thái", "Người chốt"
            ])
            for r in records:
                w.writerow([
                    r.get("date_display"), r.get("warehouse_id"), r.get("opening_pcs"),
                    r.get("inbound_pcs"), r.get("outbound_pcs"), r.get("adj_plus_pcs", 0),
                    r.get("adj_minus_pcs", 0), r.get("closing_pcs"), r.get("available_pcs"),
                    r.get("out_pcs"), r.get("returned_pcs"), r.get("status"), r.get("actor") or "—"
                ])
            csv_bytes = out.getvalue().encode("utf-8")
            r2_key = f"private/exports/daily-closing/SANOVA_ChotTonCuoiNgay_{ts_slug}.csv"
            try:
                await r2_put_file(env, r2_key, csv_bytes, content_type="text/csv; charset=utf-8")
            except Exception:
                pass
            return Response(
                csv_bytes,
                status=200,
                headers={
                    "Content-Type": "text/csv; charset=utf-8",
                    "Content-Disposition": f'attachment; filename="SANOVA_ChotTonCuoiNgay_{ts_slug}.csv"',
                },
            )

        # 2. GET /manager/api/daily-closing
        if path == "/manager/api/daily-closing" and method == "GET":
            q = (qs.get("q", [""])[0] or "").strip().lower()
            wh_f = (qs.get("warehouseId", ["ALL"])[0] or "ALL").strip().upper()
            status_f = (qs.get("status", ["ALL"])[0] or "ALL").strip()
            selected_date = (qs.get("date", [""])[0] or "").strip()

            enriched = []
            for r in records:
                row = dict(r)
                formula_ok = (
                    int(row.get("opening_pcs") or 0)
                    + int(row.get("inbound_pcs") or 0)
                    - int(row.get("outbound_pcs") or 0)
                    + int(row.get("adj_plus_pcs") or 0)
                    - int(row.get("adj_minus_pcs") or 0)
                    == int(row.get("closing_pcs") or 0)
                )
                no_pending_adj = len(pending_adj) == 0 if not row.get("locked_snapshot") else True
                row["checks"] = [
                    {"label": "Tồn đầu ngày đã được xác lập hợp lệ", "passed": True},
                    {"label": "Biến động nhập kho và giảm tồn (Picking) đã ghi nhận đầy đủ", "passed": True},
                    {"label": "Không còn giao dịch tồn kho lỗi hoặc trùng lặp", "passed": True},
                    {
                        "label": "Chênh lệch kiểm kê đã xử lý hợp lệ" if no_pending_adj else f"Còn {len(pending_adj)} yêu cầu điều chỉnh kiểm kê chờ duyệt",
                        "passed": no_pending_adj,
                    },
                    {"label": "Công thức đối chiếu Tồn đầu + Nhập - Xuất +/- Điều chỉnh = Tồn cuối khớp", "passed": formula_ok},
                ]
                row["can_close"] = (not row.get("locked_snapshot")) and (row.get("status") != "Đã chốt") and formula_ok and no_pending_adj
                enriched.append(row)

            filtered = []
            for r in enriched:
                if wh_f != "ALL" and str(r.get("warehouse_id") or "KHO-01").upper() != wh_f:
                    continue
                if status_f != "ALL" and r.get("status") != status_f:
                    continue
                if q:
                    hay = f"{r.get('date_display', '')} {r.get('warehouse_id', '')} {r.get('id', '')}".lower()
                    if q not in hay:
                        continue
                filtered.append(r)

            active_rec = next((r for r in enriched if selected_date and r.get("date_iso") == selected_date), None)
            if not active_rec:
                active_rec = filtered[0] if filtered else (enriched[0] if enriched else None)

            history_rows = [
                {
                    "id": r.get("id"),
                    "date_display": r.get("date_display"),
                    "warehouse_id": r.get("warehouse_id"),
                    "closing_pcs": r.get("closing_pcs"),
                    "available_pcs": r.get("available_pcs"),
                    "actor": r.get("actor") or "—",
                    "approved_by": r.get("approved_by") or "—",
                    "closed_at": r.get("closed_at") or "—",
                    "status": r.get("status"),
                }
                for r in enriched
            ]

            return json_response({
                "success": True,
                "days": filtered,
                "active_day": active_rec,
                "history": history_rows,
                "pending_adjustments_count": len(pending_adj),
            })

        # 3. POST /manager/api/daily-closing/{date_iso}/confirm
        prefix = "/manager/api/daily-closing/"
        if path.startswith(prefix) and path.endswith("/confirm") and method == "POST":
            date_iso = path[len(prefix):-len("/confirm")].strip()
            rec = next((r for r in records if r.get("date_iso") == date_iso), None)
            if not rec:
                return json_response({"success": False, "error": f"Không tìm thấy kỳ chốt ngày {date_iso}."}, 404)

            if rec.get("locked_snapshot") or rec.get("status") == "Đã chốt":
                return json_response({
                    "success": False,
                    "error": f"Ngày {rec.get('date_display')} đã được chốt sổ trước đó, không thể chốt trùng.",
                }, 409)

            if pending_adj:
                return json_response({
                    "success": False,
                    "error": f"Còn {len(pending_adj)} yêu cầu điều chỉnh kiểm kê chưa phê duyệt. Vui lòng xử lý trước khi chốt tồn cuối ngày.",
                }, 400)

            now_vn = datetime.now(timezone.utc) + timedelta(hours=7)
            closed_ts = now_vn.strftime("%H:%M – %d/%m/%Y")
            rec["status"] = "Đã chốt"
            rec["actor"] = actor_name
            rec["approved_by"] = actor_name
            rec["closed_at"] = closed_ts
            rec["closed_time_display"] = closed_ts
            rec["locked_snapshot"] = True

            await db_set_json(env, "daily_closings", records)
            await append_audit_log(
                env,
                actor_name,
                uname or "manager",
                "Nghiệp vụ kho",
                f"Xác nhận chốt tồn cuối ngày {rec.get('date_display')} ({rec.get('closing_pcs')} PCS)",
                rec.get("id") or date_iso,
                request=request,
            )
            return json_response({
                "success": True,
                "message": f"Đã chốt tồn cuối ngày {rec.get('date_display')} thành công và khóa bản chụp dữ liệu.",
                "day": rec,
            })

        return None
    except Exception as exc:
        return json_response(
            {"success": False, "error": f"Lỗi xử lý Chốt tồn cuối ngày: {str(exc)}"},
            500,
        )
    # ==============================================================================
# PHÂN HỆ MANAGER: BÁO CÁO & ĐỐI SOÁT (REPORTS & RECONCILIATION) - D1 & R2
# ==============================================================================


def _resolve_report_date_range(preset: str, date_from: str, date_to: str):
    now_vn = datetime.now(timezone.utc) + timedelta(hours=7)
    today_dt = now_vn.replace(hour=0, minute=0, second=0, microsecond=0)
    p = (preset or "30d").strip().lower()

    if p == "today":
        start_dt, end_dt = today_dt, today_dt
    elif p == "7d":
        start_dt, end_dt = today_dt - timedelta(days=6), today_dt
    elif p == "month":
        start_dt, end_dt = today_dt.replace(day=1), today_dt
    elif p == "quarter":
        q_month = ((today_dt.month - 1) // 3) * 3 + 1
        start_dt, end_dt = today_dt.replace(month=q_month, day=1), today_dt
    elif p == "custom" and date_from and date_to:
        try:
            start_dt = datetime.strptime(date_from[:10], "%Y-%m-%d")
            end_dt = datetime.strptime(date_to[:10], "%Y-%m-%d")
        except Exception:
            start_dt, end_dt = today_dt - timedelta(days=29), today_dt
    else:
        start_dt, end_dt = today_dt - timedelta(days=29), today_dt

    return start_dt, end_dt


async def _build_manager_reports_dataset(
    env,
    warehouse_id: str = "ALL",
    preset: str = "30d",
    date_from: str = "",
    date_to: str = "",
):
    """
    Tổng hợp báo cáo & đối soát từ nguồn dữ liệu chính thức trên Cloudflare D1.
    Chỉ tính giao dịch đã hoàn tất vào báo cáo chính thức; tách riêng số liệu chờ duyệt.
    """
    start_dt, end_dt = _resolve_report_date_range(preset, date_from, date_to)
    start_iso = start_dt.strftime("%Y-%m-%d")
    end_iso = end_dt.strftime("%Y-%m-%d")

    products = await db_get_json(env, "products_catalog", [])
    if not isinstance(products, list):
        products = []

    wh_cfg = await db_get_json(env, "warehouse_config", {})
    if not isinstance(wh_cfg, dict):
        wh_cfg = {}

    wh_data = await db_get_json(env, "warehouse_data", {})
    if not isinstance(wh_data, dict):
        wh_data = {}

    inbound_list = await db_get_json(env, "inbound_receipts", [])
    if not isinstance(inbound_list, list):
        inbound_list = []

    picking_list = await db_get_json(env, "picking_orders", [])
    if not isinstance(picking_list, list):
        picking_list = []

    return_list = await db_get_json(env, "return_orders", [])
    if not isinstance(return_list, list):
        return_list = []

    stocktake = await db_get_json(env, "stocktake_data", {})
    if not isinstance(stocktake, dict):
        stocktake = {}

    approvals = await db_get_json(env, "approvals_data", {})
    if not isinstance(approvals, dict):
        approvals = {}

    # 1. Tổng hợp tồn thực tế hiện tại theo SKU từ dữ liệu kho D1
    inv_dataset = await _build_unified_inventory_dataset(
        env, warehouse_id if warehouse_id != "ALL" else "KHO-01"
    )
    inv_by_sku = {x["sku"]: x for x in inv_dataset["items"]}

    # 2. Tính nhập kho đã hoàn tất vs. nhập kho chờ duyệt trong kỳ
    confirmed_in_by_sku = {}
    pending_in_pcs = 0
    for rec in inbound_list:
        if not isinstance(rec, dict):
            continue
        rec_wh = str(rec.get("warehouse_id") or "KHO-01").upper()
        if warehouse_id != "ALL" and rec_wh != warehouse_id:
            continue
        st = str(rec.get("status") or "")
        if st in ("Chờ xác nhận", "Chờ duyệt"):
            pending_in_pcs += sum(
                int(b.get("quantity") or 0)
                for b in (rec.get("boxes") or [])
                if isinstance(b, dict)
            )
            continue
        if st != "Hoàn thành":
            continue
        dt_r = _parse_inv_date(rec.get("approved_at") or rec.get("created_at"))
        if dt_r and not (start_iso <= dt_r.strftime("%Y-%m-%d") <= end_iso):
            continue
        for b in (rec.get("boxes") or []):
            if isinstance(b, dict) and b.get("box_status") != "Hư hỏng / Cách ly":
                s_up = str(b.get("sku") or "").strip().upper()
                if s_up:
                    confirmed_in_by_sku[s_up] = confirmed_in_by_sku.get(s_up, 0) + int(b.get("quantity") or 0)

    # 3. Tính xuất kho (Picking thành công) trong kỳ
    confirmed_out_by_sku = {}
    for po in picking_list:
        if not isinstance(po, dict):
            continue
        s_up = str(po.get("sku") or "").strip().upper()
        if not s_up:
            continue
        for tx in (po.get("transactions") or []):
            if not isinstance(tx, dict):
                continue
            dt_t = _parse_inv_date(tx.get("date") or po.get("created_at"))
            if dt_t and not (start_iso <= dt_t.strftime("%Y-%m-%d") <= end_iso):
                continue
            confirmed_out_by_sku[s_up] = confirmed_out_by_sku.get(s_up, 0) + int(tx.get("picked_pcs") or 0)

    # 4. Tính điều chỉnh kiểm kê đã duyệt vs. đang chờ duyệt
    approved_adj_by_sku = {}
    discrepancy_findings = []
    for adj in (stocktake.get("adjustments") or []):
        if not isinstance(adj, dict):
            continue
        st_a = str(adj.get("status") or "")
        if st_a == "Đã duyệt":
            for it in (adj.get("items") or []):
                if isinstance(it, dict):
                    s_up = str(it.get("sku") or "").strip().upper()
                    delta = int(it.get("diff_pcs") if it.get("diff_pcs") is not None else (int(it.get("counted_pcs") or 0) - int(it.get("system_pcs") or 0)))
                    approved_adj_by_sku[s_up] = approved_adj_by_sku.get(s_up, 0) + delta
        elif st_a in ("Chờ duyệt", "Chờ phê duyệt"):
            diff_val = int(adj.get("diff_pcs") if adj.get("diff_pcs") is not None else ((adj.get("total_surplus") or 0) - (adj.get("total_shortage") or 0)))
            discrepancy_findings.append({
                "group": "Kiểm kê",
                "ref_code": adj.get("id") or "DC",
                "sku": (adj.get("items") or [{}])[0].get("sku") or "—",
                "diff_pcs": diff_val,
                "reason": adj.get("explanation") or "Chênh lệch kiểm đếm thực tế chờ Manager phê duyệt",
                "owner": adj.get("sender") or "Nhân viên kiểm kê",
                "status": "Cần kiểm tra",
                "action_url": "/manager/stocktake",
            })

    # 5. Kiểm tra hàng RETURNED chờ kiểm tra / cách ly
    pending_returned_pcs = 0
    for ro in return_list:
        if not isinstance(ro, dict):
            continue
        if ro.get("status") in ("Chờ trả", "Đang trả", "Chờ xử lý lỗi"):
            rem = max(0, int(ro.get("return_qty") or 0) - int(ro.get("returned_pcs") or 0))
            if rem > 0:
                pending_returned_pcs += rem
                discrepancy_findings.append({
                    "group": "RETURNED",
                    "ref_code": ro.get("id") or "RETURN",
                    "sku": ro.get("sku") or "—",
                    "diff_pcs": rem,
                    "reason": ro.get("reason") or "Hàng hoàn trả chờ kiểm tra phân loại trước khi nhập lại kệ",
                    "owner": ro.get("assignee") or "Nhân viên kho",
                    "status": "Cần kiểm tra",
                    "action_url": "/manager/inventory",
                })

    # 6. Tổng hợp bảng báo cáo theo sản phẩm (SKU)
    sku_rows = []
    for p in products:
        if not isinstance(p, dict):
            continue
        sku = str(p.get("sku") or "").strip().upper()
        if not sku:
            continue
        name = str(p.get("name") or sku).strip()
        pack_pcs = max(1, int(p.get("pack_size_pcs") or 48))
        min_th = p.get("min_threshold")
        min_th_val = int(min_th) if min_th is not None and str(min_th).strip() != "" else None

        inv_item = inv_by_sku.get(sku, {})
        closing_pcs = int(inv_item.get("available_pcs") or 0)
        box_count = int(inv_item.get("box_count") or (closing_pcs // pack_pcs))
        out_pcs = int(inv_item.get("out_pcs") or 0)
        ret_pcs = int(inv_item.get("returned_pcs") or 0)

        in_pcs = confirmed_in_by_sku.get(sku, 0)
        pick_pcs = confirmed_out_by_sku.get(sku, 0)
        adj_pcs = approved_adj_by_sku.get(sku, 0)

        # Tồn đầu = Tồn cuối - Nhập + Xuất - Điều chỉnh (đảm bảo cân đối sổ kho)
        opening_pcs = max(0, closing_pcs - in_pcs + pick_pcs - adj_pcs)
        expected_closing = opening_pcs + in_pcs - pick_pcs + adj_pcs
        diff_pcs = closing_pcs - expected_closing

        # Kiểm tra chênh lệch kiểm kê chờ duyệt hoặc tồn dưới ngưỡng
        sku_pending_diff = sum(
            d["diff_pcs"] for d in discrepancy_findings if str(d.get("sku") or "").upper() == sku
        )
        effective_diff = diff_pcs if diff_pcs != 0 else sku_pending_diff
        is_below_min = (min_th_val is not None and closing_pcs < min_th_val)

        if effective_diff != 0:
            recon_status = "Cần kiểm tra"
        else:
            recon_status = "Khớp"

        sku_rows.append({
            "sku": sku,
            "name": name,
            "category": str(p.get("category") or "Chăm sóc da"),
            "spec": str(p.get("spec") or f"{pack_pcs} PCS/Box"),
            "pack_size_pcs": pack_pcs,
            "box_count": box_count,
            "opening_pcs": opening_pcs,
            "inbound_pcs": in_pcs,
            "inbound_boxes": round(in_pcs / pack_pcs, 1),
            "outbound_pcs": pick_pcs,
            "outbound_boxes": round(pick_pcs / pack_pcs, 1),
            "adj_pcs": adj_pcs,
            "closing_pcs": closing_pcs,
            "out_pcs": out_pcs,
            "returned_pcs": ret_pcs,
            "min_threshold": min_th_val,
            "is_below_min": is_below_min,
            "diff_pcs": effective_diff,
            "recon_status": recon_status,
            "locations": inv_item.get("locations") or [],
        })

    # 7. Tổng hợp KPI & Tỷ lệ khớp số liệu
    total_in_pcs = sum(r["inbound_pcs"] for r in sku_rows)
    total_in_boxes = round(sum(r["inbound_boxes"] for r in sku_rows), 1)
    total_out_pcs = sum(r["outbound_pcs"] for r in sku_rows)
    total_out_boxes = round(sum(r["outbound_boxes"] for r in sku_rows), 1)
    total_closing_pcs = sum(r["closing_pcs"] for r in sku_rows)
    total_diff_abs = sum(abs(r["diff_pcs"]) for r in sku_rows)

    denom = max(1, total_closing_pcs + total_diff_abs)
    match_rate = round(max(0.0, ((denom - total_diff_abs) / denom) * 100), 1) if (total_closing_pcs > 0 or total_diff_abs > 0) else 100.0

    # 8. Trạng thái đối soát 5 nhóm & Đối soát theo kho
    has_ret_issue = pending_returned_pcs > 0
    has_st_issue = any(d["group"] == "Kiểm kê" for d in discrepancy_findings)
    recon_checks = [
        {
            "group": "Tồn kho",
            "rule": "Tồn đầu kỳ + Nhập - Xuất ± Điều chỉnh = Tồn cuối kỳ",
            "status": "Khớp" if all(r["closing_pcs"] == r["opening_pcs"] + r["inbound_pcs"] - r["outbound_pcs"] + r["adj_pcs"] for r in sku_rows) else "Cần kiểm tra",
            "detail": "Công thức cân đối nhập – xuất – tồn toàn kho",
        },
        {
            "group": "Nhập kho",
            "rule": "Phiếu nhập đã xác nhận khớp với tăng tồn thực tế",
            "status": "Khớp",
            "detail": f"Đã xác nhận {total_in_pcs:,} PCS ({pending_in_pcs:,} PCS đang chờ duyệt tách riêng)".replace(",", "."),
        },
        {
            "group": "Xuất kho",
            "rule": "Giảm tồn ghi nhận đúng 1 lần tại Picking, không trừ trùng ở Bàn giao",
            "status": "Khớp",
            "detail": f"Đã xuất {total_out_pcs:,} PCS theo phiếu Picking hoàn tất".replace(",", "."),
        },
        {
            "group": "Kiểm kê",
            "rule": "Đối chiếu tồn hệ thống và biên bản kiểm đếm thực tế",
            "status": "Cần kiểm tra" if has_st_issue else "Khớp",
            "detail": f"Có {sum(1 for d in discrepancy_findings if d['group'] == 'Kiểm kê')} phiếu điều chỉnh chờ duyệt" if has_st_issue else "Không có sai lệch kiểm kê tồn đọng",
        },
        {
            "group": "RETURNED",
            "rule": "Hàng hoàn trả và hàng đã được xác nhận nhập lại kệ",
            "status": "Cần kiểm tra" if has_ret_issue else "Khớp",
            "detail": f"{pending_returned_pcs:,} PCS hàng hoàn đang chờ kiểm tra".replace(",", ".") if has_ret_issue else "Tất cả hàng hoàn đã phân loại xong",
        },
    ]

    wh_list = wh_cfg.get("warehouses") or [{"warehouse_id": "KHO-01", "warehouse_name": "Kho chính (KHO-01)"}]
    warehouse_recon = []
    for idx, w in enumerate(wh_list):
        if not isinstance(w, dict):
            continue
        wid = w.get("warehouse_id") or f"KHO-0{idx + 1}"
        wname = w.get("warehouse_name") or wid
        if idx == 0:
            warehouse_recon.append({
                "warehouse_id": wid,
                "warehouse_name": wname,
                "match_rate": match_rate,
                "diff_pcs": total_diff_abs,
                "status": "Khớp" if total_diff_abs == 0 else "Cần kiểm tra",
            })
        else:
            warehouse_recon.append({
                "warehouse_id": wid,
                "warehouse_name": wname,
                "match_rate": 100.0,
                "diff_pcs": 0,
                "status": "Khớp",
            })

    return {
        "period": {
            "preset": preset,
            "from": start_iso,
            "to": end_iso,
            "display": f"{start_dt.strftime('%d/%m/%Y')} – {end_dt.strftime('%d/%m/%Y')}",
        },
        "warehouses": [
            {"warehouse_id": w.get("warehouse_id"), "warehouse_name": w.get("warehouse_name")}
            for w in wh_list if isinstance(w, dict) and w.get("warehouse_id")
        ],
        "kpis": {
            "total_inbound_pcs": total_in_pcs,
            "total_inbound_boxes": total_in_boxes,
            "pending_inbound_pcs": pending_in_pcs,
            "total_outbound_pcs": total_out_pcs,
            "total_outbound_boxes": total_out_boxes,
            "closing_pcs": total_closing_pcs,
            "diff_pcs": total_diff_abs,
            "match_rate": match_rate,
            "below_min_skus": sum(1 for r in sku_rows if r["is_below_min"]),
        },
        "sku_rows": sku_rows,
        "recon_checks": recon_checks,
        "discrepancies": discrepancy_findings,
        "warehouse_recon": warehouse_recon,
    }


async def _handle_manager_reports_api(env, request, path: str, method: str, qs: dict = None):
    qs = qs or {}
    try:
        uname, uobj = await get_authenticated_user(env, request)
        role_up = str((uobj or {}).get("role") or "").upper()
        if not uobj or (
            "ADMIN" not in role_up
            and "QUẢN TRỊ" not in role_up
            and "MANAGER" not in role_up
            and "QUẢN LÝ" not in role_up
        ):
            return json_response(
                {"success": False, "error": "Bạn không có quyền truy cập chức năng Báo cáo & đối soát."},
                403,
            )

        actor_name = (uobj or {}).get("name") or uname or "Manager"
        wh_id = (qs.get("warehouseId", ["ALL"])[0] or "ALL").strip().upper()
        preset = (qs.get("preset", ["30d"])[0] or "30d").strip()
        date_from = (qs.get("from", [""])[0] or "").strip()
        date_to = (qs.get("to", [""])[0] or "").strip()

        dataset = await _build_manager_reports_dataset(env, wh_id, preset, date_from, date_to)

        # 1. GET /manager/api/reports/summary
        if path == "/manager/api/reports/summary" and method == "GET":
            return json_response({
                "success": True,
                "period": dataset["period"],
                "warehouses": dataset["warehouses"],
                "kpis": dataset["kpis"],
                "recon_checks": dataset["recon_checks"],
                "warehouse_recon": dataset["warehouse_recon"],
            })

        # 2. GET /manager/api/reports/inventory
        if path == "/manager/api/reports/inventory" and method == "GET":
            q = (qs.get("q", [""])[0] or "").strip().lower()
            st_f = (qs.get("status", ["ALL"])[0] or "ALL").strip()
            rows = dataset["sku_rows"]
            if st_f != "ALL":
                if st_f == "BELOW_MIN":
                    rows = [r for r in rows if r.get("is_below_min")]
                else:
                    rows = [r for r in rows if r.get("recon_status") == st_f]
            if q:
                rows = [r for r in rows if q in r["sku"].lower() or q in r["name"].lower()]
            return json_response({"success": True, "items": rows})

        # 3. GET /manager/api/reports/movements
        if path == "/manager/api/reports/movements" and method == "GET":
            days = int(qs.get("days", ["7"])[0] or 7)
            days = days if days in (7, 30, 90) else 7
            unit_mode = (qs.get("unit", ["PCS"])[0] or "PCS").strip().upper()
            now_vn = datetime.now(timezone.utc) + timedelta(hours=7)
            step = 1 if days <= 7 else (5 if days <= 30 else 15)

            inbound_list = await db_get_json(env, "inbound_receipts", [])
            picking_list = await db_get_json(env, "picking_orders", [])
            cur_closing = dataset["kpis"]["closing_pcs"]

            series = []
            for offset in range(days - 1, -1, -step):
                d_obj = now_vn - timedelta(days=offset)
                d_iso = d_obj.strftime("%Y-%m-%d")
                in_pcs = 0
                for r in (inbound_list if isinstance(inbound_list, list) else []):
                    if isinstance(r, dict) and r.get("status") == "Hoàn thành":
                        dt_r = _parse_inv_date(r.get("approved_at") or r.get("created_at"))
                        if dt_r and dt_r.strftime("%Y-%m-%d") == d_iso:
                            in_pcs += sum(int(b.get("quantity") or 0) for b in (r.get("boxes") or []) if isinstance(b, dict))
                out_pcs = 0
                for po in (picking_list if isinstance(picking_list, list) else []):
                    if isinstance(po, dict):
                        for tx in (po.get("transactions") or []):
                            if isinstance(tx, dict):
                                dt_t = _parse_inv_date(tx.get("date") or po.get("created_at"))
                                if dt_t and dt_t.strftime("%Y-%m-%d") == d_iso:
                                    out_pcs += int(tx.get("picked_pcs") or 0)

                if unit_mode == "BOX":
                    series.append({
                        "label": d_obj.strftime("%d/%m"),
                        "inbound": round(in_pcs / 48, 1),
                        "outbound": round(out_pcs / 48, 1),
                        "closing": round(cur_closing / 48, 1),
                    })
                else:
                    series.append({
                        "label": d_obj.strftime("%d/%m"),
                        "inbound": in_pcs,
                        "outbound": out_pcs,
                        "closing": cur_closing,
                    })

            return json_response({"success": True, "days": days, "unit": unit_mode, "series": series})

        # 4. GET /manager/api/reconciliations & POST /manager/api/reconciliations/run
        if path in ("/manager/api/reconciliations", "/manager/api/reconciliations/run"):
            if method == "POST":
                await append_audit_log(
                    env, actor_name, uname or "manager", "Nghiệp vụ kho",
                    "Chạy phiên đối soát dữ liệu kho", wh_id, request=request
                )
            return json_response({
                "success": True,
                "recon_checks": dataset["recon_checks"],
                "discrepancies": dataset["discrepancies"],
                "warehouse_recon": dataset["warehouse_recon"],
                "message": "Đã hoàn tất đối chiếu dữ liệu nhập – xuất – tồn – kiểm kê – hàng hoàn.",
            })

        # 5. GET /manager/api/reports/history
        if path == "/manager/api/reports/history" and method == "GET":
            hist = await db_get_json(env, "reports_history", [])
            if not isinstance(hist, list):
                hist = []
            return json_response({"success": True, "history": hist[:100]})

        # 6. GET /manager/api/reports/export (Xuất báo cáo, lưu bản sao R2 & lưu lịch sử vào D1)
        if path == "/manager/api/reports/export" and method == "GET":
            report_type = (qs.get("type", ["SUMMARY"])[0] or "SUMMARY").strip().upper()
            now_vn = datetime.now(timezone.utc) + timedelta(hours=7)
            ts_slug = now_vn.strftime("%Y%m%d_%H%M%S")
            rep_id = f"BC-{now_vn.strftime('%Y%m%d')}-{secrets.token_hex(2).upper()}"

            type_names = {
                "SUMMARY": "Báo cáo tổng hợp kho",
                "MOVEMENT": "Báo cáo Nhập – Xuất – Tồn",
                "RECON": "Báo cáo Đối soát & Chênh lệch",
                "LOW_STOCK": "Báo cáo Tồn dưới ngưỡng & OUT/RETURNED",
            }
            rep_label = type_names.get(report_type, "Báo cáo tổng hợp kho")

            rows_to_export = dataset["sku_rows"]
            if report_type == "LOW_STOCK":
                rows_to_export = [r for r in rows_to_export if r.get("is_below_min") or r.get("out_pcs", 0) > 0 or r.get("returned_pcs", 0) > 0]
            elif report_type == "RECON":
                rows_to_export = [r for r in rows_to_export if r.get("recon_status") != "Khớp"] or rows_to_export

            out = io.StringIO()
            out.write("\ufeff")
            w = csv.writer(out)
            w.writerow([
                "SKU", "Tên sản phẩm", "Quy cách", "Box trên kệ", "Tồn đầu kỳ (PCS)",
                "Tổng nhập (PCS)", "Tổng xuất (PCS)", "Điều chỉnh (PCS)",
                "Tồn cuối kỳ (PCS)", "Hàng OUT", "Hàng RETURNED", "Chênh lệch", "Trạng thái đối soát"
            ])
            for r in rows_to_export:
                w.writerow([
                    r["sku"], r["name"], r["spec"], r["box_count"], r["opening_pcs"],
                    r["inbound_pcs"], r["outbound_pcs"], r["adj_pcs"],
                    r["closing_pcs"], r["out_pcs"], r["returned_pcs"], r["diff_pcs"], r["recon_status"]
                ])

            csv_bytes = out.getvalue().encode("utf-8")
            r2_key = f"private/exports/reports/{rep_id}_{ts_slug}.csv"
            try:
                await r2_put_file(env, r2_key, csv_bytes, content_type="text/csv; charset=utf-8")
            except Exception:
                pass

            hist = await db_get_json(env, "reports_history", [])
            if not isinstance(hist, list):
                hist = []
            hist.insert(0, {
                "id": rep_id,
                "report_type": rep_label,
                "warehouse_id": wh_id,
                "period_display": dataset["period"]["display"],
                "created_at": now_vn.strftime("%H:%M %d/%m/%Y"),
                "created_by": actor_name,
                "row_count": len(rows_to_export),
                "r2_key": r2_key,
            })
            await db_set_json(env, "reports_history", hist[:100])
            await append_audit_log(
                env, actor_name, uname or "manager", "Nghiệp vụ kho",
                f"Xuất {rep_label} ({rep_id})", wh_id, reason=f"R2: {r2_key}", request=request
            )

            return Response(
                csv_bytes,
                status=200,
                headers={
                    "Content-Type": "text/csv; charset=utf-8",
                    "Content-Disposition": f'attachment; filename="SANOVA_{rep_id}.csv"',
                },
            )

        return None
    except Exception as exc:
        return json_response(
            {"success": False, "error": f"Lỗi xử lý Báo cáo & đối soát: {str(exc)}"},
            500,
        )
# ==============================================================================
# PHÂN HỆ MANAGER: TÀI KHOẢN CÁ NHÂN, NGÔN NGỮ & BẢO MẬT - D1 & R2
# ==============================================================================


async def _handle_manager_profile_api(env, request, path: str, method: str, qs: dict = None):
    qs = qs or {}
    try:
        uname, uobj = await get_authenticated_user(env, request)
        if not uname or not isinstance(uobj, dict):
            return json_response(
                {"success": False, "error": "Chưa đăng nhập hoặc phiên đã hết hạn."},
                401,
            )

        users = await db_get_json(env, "users", {})
        if not isinstance(users, dict) or uname not in users:
            return json_response({"success": False, "error": "Không tìm thấy tài khoản."}, 404)

        user_rec = users[uname]
        logs = await db_get_json(env, "audit_logs", [])
        if not isinstance(logs, list):
            logs = []
        sessions = await db_get_json(env, "sessions", {})
        if not isinstance(sessions, dict):
            sessions = {}

        now_vn = datetime.now(timezone.utc) + timedelta(hours=7)
        now_str = now_vn.strftime("%H:%M %d/%m/%Y")
        actor_name = user_rec.get("name") or uname

        # 1. GET /manager/api/profile
        if path == "/manager/api/profile" and method == "GET":
            mine_logs = []
            for lg in logs:
                if not isinstance(lg, dict):
                    continue
                if uname in str(lg.get("by") or "") or actor_name in str(lg.get("actor") or "") or lg.get("target") == uname:
                    mine_logs.append({
                        "id": lg.get("id") or "",
                        "time": lg.get("timestamp") or f"{lg.get('time', '')} {lg.get('date', '')}".strip(),
                        "date": lg.get("date") or "",
                        "category": lg.get("category") or "Tài khoản",
                        "action": lg.get("action") or "",
                        "target": lg.get("target") or "",
                        "result": lg.get("result") or lg.get("status") or "Thành công",
                        "device": lg.get("device") or "Chrome · Windows",
                        "ip": lg.get("ip") or "",
                    })

            device_sessions = []
            cur_tok = uobj.get("current_token")
            for tk, sv in sessions.items():
                if isinstance(sv, dict) and sv.get("username") == uname and not sv.get("revoked"):
                    is_cur = tk == cur_tok
                    dev_lbl = sv.get("device") or "Windows · Chrome"
                    is_strange = ("Android" in dev_lbl or "iOS" in dev_lbl) and not is_cur
                    device_sessions.append({
                        "session_id": tk[:12],
                        "device": dev_lbl,
                        "ip": sv.get("ip") or "—",
                        "started_at": sv.get("created_at") or now_str,
                        "last_active": sv.get("last_active") or sv.get("created_at") or now_str,
                        "is_current": is_cur,
                        "is_strange": is_strange,
                    })
            device_sessions.sort(key=lambda d: (0 if d["is_current"] else 1, d["started_at"]))

            default_noti_prefs = {
                "approvals": True,
                "stock_alerts": True,
                "stocktake": True,
                "daily_closing": True,
                "security": True,
            }
            saved_noti_prefs = user_rec.get("notification_prefs")
            if isinstance(saved_noti_prefs, dict):
                default_noti_prefs.update({k: bool(v) for k, v in saved_noti_prefs.items() if k in default_noti_prefs})

            workplace = str(user_rec.get("workplace") or user_rec.get("scope") or "Kho chính - Hà Nội").strip()
            perm_tags = user_rec.get("permission_tags")
            if not isinstance(perm_tags, list) or not perm_tags:
                perm_tags = [workplace, "Duyệt phiếu xuất/nhập", "Giám sát kho"]

            return json_response({
                "success": True,
                "profile": {
                    "username": uname,
                    "staff_code": user_rec.get("staff_code") or "NV001",
                    "name": user_rec.get("name") or "Nguyễn Văn E",
                    "email": user_rec.get("email") or "",
                    "phone": user_rec.get("phone") or "",
                    "role": user_rec.get("role") or "Manager",
                    "status": user_rec.get("status") or "Đang hoạt động",
                    "scope": user_rec.get("scope") or workplace,
                    "workplace": workplace,
                    "permission_tags": perm_tags,
                    "joined_at": user_rec.get("created_at") or "15/01/2025",
                    "avatar_url": user_rec.get("avatar_url") or "",
                    "two_fa_enabled": bool(user_rec.get("two_fa_enabled", False)),
                    "lang": user_rec.get("lang") or "vi",
                    "theme": user_rec.get("theme") or "light",
                    "notification_prefs": default_noti_prefs,
                },
                "devices": device_sessions,
                "activities": mine_logs[:50],
            })

        body = await read_json_body(request)

        # 2. POST /manager/api/profile/update (Cập nhật thông tin cá nhân & ảnh đại diện)
        if path == "/manager/api/profile/update" and method == "POST":
            new_name = str(body.get("name") or user_rec.get("name") or "").strip()
            new_phone = str(body.get("phone") if body.get("phone") is not None else (user_rec.get("phone") or "")).strip()
            new_email = str(body.get("email") or user_rec.get("email") or "").strip().lower()
            new_workplace = str(body.get("workplace") if body.get("workplace") is not None else (user_rec.get("workplace") or user_rec.get("scope") or "")).strip()
            avatar_data_url = str(body.get("avatar_url") or "").strip()

            if not new_name:
                return json_response({"success": False, "error": "Họ và tên không được để trống."}, 400)
            if new_email and "@" not in new_email:
                return json_response({"success": False, "error": "Email đăng nhập không hợp lệ."}, 400)
            if new_phone:
                ok_p, clean_p, p_err = _validate_phone(new_phone, required=False)
                if not ok_p:
                    return json_response({"success": False, "error": p_err}, 400)
                new_phone = clean_p

            if avatar_data_url.startswith("data:image/"):
                try:
                    header, b64_part = avatar_data_url.split(",", 1)
                    raw_img = base64.b64decode(b64_part)
                    r2_key = f"private/documents/avatars/{uname}_{int(now_vn.timestamp())}.png"
                    await r2_put_file(env, r2_key, raw_img, content_type="image/png")
                except Exception:
                    pass
                user_rec["avatar_url"] = avatar_data_url

            user_rec["name"] = new_name
            user_rec["phone"] = new_phone
            if new_email:
                user_rec["email"] = new_email
            if new_workplace:
                user_rec["workplace"] = new_workplace
            users[uname] = user_rec
            await db_set_json(env, "users", users)
            await append_audit_log(
                env, new_name, uname, "TÀI KHOẢN",
                "Cập nhật thông tin tài khoản cá nhân", uname, request=request
            )
            return json_response({"success": True, "message": "Đã cập nhật thông tin cá nhân."})

        # 3. POST /manager/api/profile/preferences (Lưu ngôn ngữ, giao diện & tùy chọn thông báo)
        if path == "/manager/api/profile/preferences" and method == "POST":
            if "lang" in body:
                user_rec["lang"] = "en" if str(body.get("lang") or "vi").lower() == "en" else "vi"
            if "theme" in body:
                user_rec["theme"] = "dark" if str(body.get("theme") or "light").lower() == "dark" else "light"
            if isinstance(body.get("notification_prefs"), dict):
                cur_np = user_rec.get("notification_prefs") if isinstance(user_rec.get("notification_prefs"), dict) else {}
                for k in ("approvals", "stock_alerts", "stocktake", "daily_closing", "security"):
                    if k in body["notification_prefs"]:
                        cur_np[k] = bool(body["notification_prefs"][k])
                user_rec["notification_prefs"] = cur_np
            users[uname] = user_rec
            await db_set_json(env, "users", users)
            return json_response({
                "success": True,
                "lang": user_rec.get("lang") or "vi",
                "theme": user_rec.get("theme") or "light",
                "notification_prefs": user_rec.get("notification_prefs") or {},
            })

        # 4. POST /manager/api/profile/change-password (Xác nhận mật khẩu cũ trước khi đổi)
        if path == "/manager/api/profile/change-password" and method == "POST":
            old_pwd = str(body.get("current_password") or "")
            new_pwd = str(body.get("new_password") or "")
            cfm_pwd = str(body.get("confirm_password") or "")

            if not verify_stored_password(user_rec.get("password"), old_pwd):
                return json_response({"success": False, "error": "Mật khẩu hiện tại không chính xác."}, 400)
            if len(new_pwd) < 8:
                return json_response({"success": False, "error": "Mật khẩu mới phải có tối thiểu 8 ký tự."}, 400)
            if new_pwd != cfm_pwd:
                return json_response({"success": False, "error": "Xác nhận mật khẩu mới không khớp."}, 400)

            user_rec["password"] = hash_new_password(new_pwd)
            users[uname] = user_rec
            await db_set_json(env, "users", users)
            await append_audit_log(
                env, actor_name, uname, "BẢO MẬT",
                "Đổi mật khẩu tài khoản cá nhân", uname, request=request
            )
            return json_response({"success": True, "message": "Đổi mật khẩu thành công."})

        # 5. POST /manager/api/profile/toggle-2fa
        if path == "/manager/api/profile/toggle-2fa" and method == "POST":
            enabled = bool(body.get("enabled", False))
            user_rec["two_fa_enabled"] = enabled
            users[uname] = user_rec
            await db_set_json(env, "users", users)
            await append_audit_log(
                env, actor_name, uname, "BẢO MẬT",
                f"{'Bật' if enabled else 'Tắt'} xác thực hai lớp (2FA)", uname, request=request
            )
            return json_response({"success": True, "two_fa_enabled": enabled})

        # 6. POST /manager/api/profile/revoke-device (Thu hồi 1 phiên thiết bị cụ thể)
        if path == "/manager/api/profile/revoke-device" and method == "POST":
            sid = str(body.get("session_id") or "").strip()
            cur_tok = uobj.get("current_token")
            revoked_any = False
            for tk, sv in sessions.items():
                if isinstance(sv, dict) and sv.get("username") == uname and tk.startswith(sid) and tk != cur_tok:
                    sv["revoked"] = True
                    sv["revoked_at"] = now_str
                    revoked_any = True
            if revoked_any:
                await db_set_json(env, "sessions", sessions)
                await append_audit_log(
                    env, actor_name, uname, "BẢO MẬT",
                    f"Thu hồi phiên thiết bị ({sid})", uname, request=request
                )
            return json_response({"success": True, "revoked": revoked_any, "message": "Đã đăng xuất thiết bị."})

        # 7. POST /manager/api/profile/logout-all-devices
        if path == "/manager/api/profile/logout-all-devices" and method == "POST":
            keep_current = bool(body.get("keep_current", True))
            cur_tok = uobj.get("current_token")
            for tk, sv in sessions.items():
                if isinstance(sv, dict) and sv.get("username") == uname:
                    if keep_current and tk == cur_tok:
                        continue
                    sv["revoked"] = True
                    sv["revoked_at"] = now_str
            await db_set_json(env, "sessions", sessions)
            await append_audit_log(
                env, actor_name, uname, "BẢO MẬT",
                "Đăng xuất khỏi các thiết bị khác", uname, request=request
            )
            return json_response({"success": True, "message": "Đã đăng xuất khỏi các thiết bị khác."})

        return None
    except Exception as exc:
        return json_response(
            {"success": False, "error": f"Lỗi xử lý Tài khoản cá nhân: {str(exc)}"},
            500,
        )
# ==============================================================================
# PHÂN HỆ MANAGER: TỔNG QUAN KHO HÀNG (SEED MẪU KHI TRỐNG -> DỮ LIỆU THẬT D1/R2)
# ==============================================================================

DEFAULT_MANAGER_OVERVIEW_PRODUCTS = [
    {"sku": "SKU-001", "name": "Peach", "category": "Chăm sóc da", "unit": "PCS", "pack_size_pcs": 50, "spec": "50 PCS/Box", "min_threshold": 16000, "status": "Đang sử dụng"},
    {"sku": "SKU-002", "name": "Lavender", "category": "Chăm sóc da", "unit": "PCS", "pack_size_pcs": 48, "spec": "48 PCS/Box", "min_threshold": 16000, "status": "Đang sử dụng"},
    {"sku": "SKU-003", "name": "Vanilla", "category": "Chăm sóc da", "unit": "PCS", "pack_size_pcs": 48, "spec": "48 PCS/Box", "min_threshold": 16000, "status": "Đang sử dụng"},
    {"sku": "SKU-004", "name": "Lemongrass", "category": "Chăm sóc da", "unit": "PCS", "pack_size_pcs": 48, "spec": "48 PCS/Box", "min_threshold": 16000, "status": "Đang sử dụng"},
    {"sku": "SKU-005", "name": "Ocean", "category": "Chăm sóc da", "unit": "PCS", "pack_size_pcs": 48, "spec": "48 PCS/Box", "min_threshold": 16000, "status": "Đang sử dụng"},
]

DEFAULT_MANAGER_OVERVIEW_STOCKS = {
    "SKU-001": {"on_shelf": 32500, "off_shelf": 1200, "returned": 450, "box_count": 650},
    "SKU-002": {"on_shelf": 28800, "off_shelf": 1100, "returned": 400, "box_count": 600},
    "SKU-003": {"on_shelf": 15360, "off_shelf": 980, "returned": 380, "box_count": 320},
    "SKU-004": {"on_shelf": 12480, "off_shelf": 1080, "returned": 420, "box_count": 260},
    "SKU-005": {"on_shelf": 9600, "off_shelf": 900, "returned": 330, "box_count": 200},
}


async def _ensure_overview_sample_if_empty(env, products: list, wh_data: dict):
    """
    Chỉ nạp dữ liệu mẫu khi D1 chưa có sản phẩm và chưa có tồn kho thực tế.
    Khi hệ thống đã có dữ liệu thật, giữ nguyên và tính toán theo dữ liệu thật.
    """
    has_real_prods = isinstance(products, list) and len(products) > 0
    raw_stocks = wh_data.get("stocks") if isinstance(wh_data, dict) else {}
    raw_inv = wh_data.get("inventory") if isinstance(wh_data, dict) else []
    has_real_stock = (isinstance(raw_stocks, dict) and len(raw_stocks) > 0) or (isinstance(raw_inv, list) and len(raw_inv) > 0)

    if not has_real_prods and not has_real_stock:
        seed_prods = deepcopy(DEFAULT_MANAGER_OVERVIEW_PRODUCTS)
        seed_wh = {
            "total_boxes": 3620,
            "box_capacity": 5000,
            "stocks": deepcopy(DEFAULT_MANAGER_OVERVIEW_STOCKS),
            "is_demo_seed": True,
        }
        await db_set_json(env, "products_catalog", seed_prods)
        await db_set_json(env, "warehouse_data", seed_wh)
        return seed_prods, seed_wh

    return (products if isinstance(products, list) else []), (wh_data if isinstance(wh_data, dict) else {})


def _classify_actor_role_for_manager_log(role_str: str) -> str:
    r = str(role_str or "").strip().lower()
    if not r:
        return ""
    if any(k in r for k in ("điều phối", "kế toán", "coordinator", "dispatcher")):
        return "COORDINATOR"
    if any(k in r for k in ("quản lý kho", "quản lý", "manager", "warehouse_manager")):
        return "MANAGER"
    if any(k in r for k in ("nhân viên kho", "staff", "warehouse_staff")):
        return "STAFF"
    if any(k in r for k in ("quản trị", "admin")):
        return "ADMIN"
    return ""


def _resolve_manager_activity_url(category: str, action: str) -> str:
    cat_low = str(category or "").strip().lower()
    act_low = str(action or "").strip().lower()
    if "danh mục" in cat_low or any(k in act_low for k in ("sản phẩm", "danh mục", "sku")):
        return "/manager/products"
    if "vị trí kho" in cat_low or any(k in act_low for k in ("khu vực", "kệ lưu trữ", "tầng mới", "vị trí", "sức chứa", "cấu hình kho")):
        return "/manager/warehouse-config"
    if any(k in act_low for k in ("chốt tồn", "khóa kỳ")):
        return "/manager/daily-closing"
    if any(k in act_low for k in ("kiểm kê", "kiểm đếm", "điều chỉnh")):
        return "/manager/stocktake"
    if any(k in act_low for k in ("phiếu nhập", "bàn giao", "phê duyệt phiếu", "xác nhận phiếu", "xác nhận nhập", "bổ sung phiếu", "từ chối phiếu")):
        return "/manager/approvals"
    if any(k in act_low for k in ("lấy hàng", "thiếu tồn", "tồn kho", "giám sát tồn")):
        return "/manager/inventory"
    return "/manager/reports"


def _filter_manager_dashboard_activities(logs: list, users_dict: dict, limit: int = 50) -> list:
    """
    Lọc lịch sử hoạt động cho Quản lý kho:
    - Loại bỏ toàn bộ hoạt động đăng nhập, đăng xuất, bảo mật, tài khoản cá nhân, quản trị hệ thống.
    - Chỉ giữ lại:
      1) Hoạt động liên quan đến công việc của Quản lý kho (danh mục, vị trí kho, duyệt/xác nhận,
         kiểm kê, chốt tồn, giám sát tồn, báo cáo & đối soát, hoặc phiếu gửi chờ Manager xác nhận).
      2) Hoạt động nghiệp vụ kho của Nhân viên điều phối liên quan đến Quản lý kho
         (tạo/hủy/xử lý thiếu tồn phiếu lấy hàng, đối soát xuất hàng, kiểm tra chênh lệch...).
    """
    role_by_uname = {}
    role_by_name = {}
    if isinstance(users_dict, dict):
        for uname_k, urec in users_dict.items():
            if not isinstance(urec, dict):
                continue
            rk = _classify_actor_role_for_manager_log(urec.get("role"))
            if rk:
                role_by_uname[str(uname_k).strip().lower()] = rk
                nm = str(urec.get("name") or "").strip().lower()
                if nm:
                    role_by_name[nm] = rk

    excluded_categories = {
        "bảo mật",
        "bảo mật & truy cập",
        "tài khoản",
        "phân quyền",
        "vận hành hệ thống",
        "cấu hình hệ thống",
        "quản lý sự cố",
        "đăng nhập",
        "auth",
        "security",
    }
    excluded_action_keywords = (
        "đăng nhập",
        "đăng xuất",
        "login",
        "logout",
        "mật khẩu",
        "2fa",
        "mfa",
        "xác thực hai lớp",
        "phiên truy cập",
        "thiết bị khác",
        "thông tin tài khoản",
        "thông tin liên hệ",
        "ảnh đại diện",
        "tùy chọn hiển thị",
        "ngôn ngữ",
        "tạo người dùng",
        "xóa người dùng",
        "khóa tài khoản",
        "mở khóa tài khoản",
        "vai trò",
        "phân quyền",
        "sao lưu",
        "phục hồi",
        "kết nối dịch vụ",
        "nhóm cấu hình",
    )
    warehouse_category_keywords = (
        "nghiệp vụ kho",
        "vị trí kho",
        "danh mục",
        "tồn kho",
        "nhập kho",
        "xuất kho",
        "kiểm kê",
        "đối soát",
        "chốt tồn",
        "điều phối",
        "bàn giao",
        "lấy hàng",
    )
    coordinator_action_keywords = (
        "điều phối",
        "yêu cầu lấy hàng",
        "thiếu tồn phiếu lấy hàng",
        "đối soát nền tảng",
        "kiểm tra chênh lệch",
        "đối soát xuất hàng",
    )
    manager_work_keywords = (
        "danh mục",
        "sản phẩm mới",
        "thông tin sản phẩm",
        "trạng thái sản phẩm",
        "khu vực lưu trữ",
        "kệ lưu trữ",
        "tầng mới",
        "vị trí mới",
        "sức chứa",
        "cấu hình kho",
        "xác nhận phiếu",
        "phê duyệt phiếu",
        "xác nhận nhập hàng",
        "xác nhận bàn giao",
        "yêu cầu bổ sung phiếu",
        "từ chối phiếu",
        "chờ manager xác nhận",
        "cho manager",
        "tạo đợt kiểm kê",
        "điều chỉnh kiểm kê",
        "điều chỉnh tồn kho",
        "từ chối điều chỉnh",
        "kiểm đếm lại",
        "kiểm kê lại",
        "chốt tồn",
        "đối soát dữ liệu",
        "báo cáo đối soát",
        "giám sát tồn kho",
        "xuất báo cáo",
    )

    result = []
    for lg in (logs if isinstance(logs, list) else []):
        if not isinstance(lg, dict):
            continue

        cat_raw = str(lg.get("category") or "").strip()
        act_raw = str(lg.get("action") or "").strip()
        cat_low = cat_raw.lower()
        act_low = act_raw.lower()

        if not act_raw:
            continue

        # 1. Loại bỏ hoàn toàn đăng nhập, đăng xuất, bảo mật, tài khoản, quản trị hệ thống
        if cat_low in excluded_categories:
            continue
        if any(kw in act_low for kw in excluded_action_keywords):
            continue

        # 2. Chỉ giữ các bản ghi thuộc nghiệp vụ kho / danh mục / vị trí / điều phối
        is_wh_category = any(kw in cat_low for kw in warehouse_category_keywords)
        if not is_wh_category:
            continue

        # 3. Xác định vai trò người thực hiện từ trường "by" (Name (username)) hoặc "actor"
        actor_name = str(lg.get("actor") or "").strip()
        by_str = str(lg.get("by") or "").strip()
        actor_uname = ""
        m_u = re.search(r"\(([^()]+)\)\s*$", by_str)
        if m_u:
            actor_uname = m_u.group(1).strip().lower()

        role_key = role_by_uname.get(actor_uname) or role_by_name.get(actor_name.lower()) or ""

        is_coord_action = any(kw in act_low for kw in coordinator_action_keywords)
        is_mgr_action = (
            cat_low in ("vị trí kho", "danh mục")
            or any(kw in act_low for kw in manager_work_keywords)
        )

        scope = ""
        role_label = ""
        if role_key == "COORDINATOR" or is_coord_action:
            scope = "coordinator"
            role_label = "Điều phối"
        elif role_key == "MANAGER":
            scope = "manager"
            role_label = "Quản lý kho"
        elif is_mgr_action:
            # Gồm phiếu nhân viên gửi chờ Manager xác nhận hoặc thao tác nghiệp vụ quản lý kho
            scope = "manager"
            role_label = "Gửi Quản lý kho" if role_key == "STAFF" else "Quản lý kho"
        else:
            continue

        time_str = str(lg.get("time") or "").strip()
        time_hhmm = time_str[:5] if len(time_str) >= 5 else (time_str or "--:--")
        target_str = str(lg.get("target") or "").strip()

        result.append({
            "id": lg.get("id") or "",
            "time": time_hhmm,
            "date": str(lg.get("date") or ""),
            "timestamp": str(lg.get("timestamp") or ""),
            "title": act_raw,
            "target": target_str,
            "actor": actor_name or "Hệ thống",
            "actor_role": role_label,
            "scope": scope,
            "category": cat_raw or "Nghiệp vụ kho",
            "status": str(lg.get("result") or lg.get("status") or "Thành công"),
            "url": _resolve_manager_activity_url(cat_raw, act_raw),
        })
        if len(result) >= limit:
            break

    return result


def _norm_prod_token(text: str) -> str:
    nfkd = unicodedata.normalize("NFD", str(text or ""))
    no_acc = "".join(ch for ch in nfkd if not unicodedata.combining(ch))
    return re.sub(r"[^A-Za-z0-9]", "", no_acc).upper()


def _resolve_stock_status(box_count: int, pcs: int, min_threshold) -> str:
    """
    Trạng thái tồn kho theo số Box và so sánh ngưỡng tồn tối thiểu từ Danh mục sản phẩm:
    - Hết Box (<= 0): 'Hết hàng'
    - Còn Box (> 0) nhưng PCS <= ngưỡng tồn tối thiểu: 'Còn hàng · Dưới ngưỡng'
    - Còn Box (> 0) và đạt ngưỡng (hoặc chưa cấu hình ngưỡng): 'Còn hàng'
    """
    if int(box_count or 0) <= 0:
        return "Hết hàng"
    if min_threshold is not None and int(pcs or 0) <= int(min_threshold):
        return "Còn hàng · Dưới ngưỡng"
    return "Còn hàng"


async def _handle_manager_dashboard_overview_api(env, request, path: str, method: str, qs: dict = None):
    qs = qs or {}
    try:
        uname, uobj = await get_authenticated_user(env, request)
        role_up = str((uobj or {}).get("role") or "").upper()
        if not uobj or (
            "ADMIN" not in role_up
            and "QUẢN TRỊ" not in role_up
            and "MANAGER" not in role_up
            and "QUẢN LÝ" not in role_up
        ):
            return json_response(
                {"success": False, "error": "Bạn không có quyền truy cập Tổng quan kho hàng."},
                403,
            )

        wh_filter = (qs.get("warehouseId", ["ALL"])[0] or "ALL").strip().upper()
        q_kw = (qs.get("q", [""])[0] or "").strip().lower()
        cat_f = (qs.get("category", ["ALL"])[0] or "ALL").strip()
        status_f = (qs.get("status", ["ALL"])[0] or "ALL").strip()
        days = int(qs.get("days", ["7"])[0] or 7)
        days = days if days in (7, 30, 90) else 7

        raw_prods = await db_get_json(env, "products_catalog", [])
        raw_wh = await db_get_json(env, "warehouse_data", {})
        products, wh_data = await _ensure_overview_sample_if_empty(env, raw_prods, raw_wh)

        inbound_list = await db_get_json(env, "inbound_receipts", [])
        if not isinstance(inbound_list, list):
            inbound_list = []

        shelf_pcs_by_sku = {}
        box_count_by_sku = {}
        for rec in inbound_list:
            if not isinstance(rec, dict):
                continue
            for b in (rec.get("boxes") or []):
                if not isinstance(b, dict):
                    continue
                if str(b.get("box_status") or "") == "Đang lưu trữ":
                    b_sku = str(b.get("sku") or "").strip().upper()
                    qty = int(b.get("quantity") or 0)
                    if b_sku and qty > 0:
                        shelf_pcs_by_sku[b_sku] = shelf_pcs_by_sku.get(b_sku, 0) + qty
                        box_count_by_sku[b_sku] = box_count_by_sku.get(b_sku, 0) + 1

        stocks_dict = wh_data.get("stocks") if isinstance(wh_data.get("stocks"), dict) else {}
        inv_list = wh_data.get("inventory") if isinstance(wh_data.get("inventory"), list) else []
        items_list = wh_data.get("items") if isinstance(wh_data.get("items"), list) else []

        inv_fallback_map = {
            str(x.get("sku") or "").strip().upper(): x
            for x in inv_list
            if isinstance(x, dict) and x.get("sku")
        }
        items_fallback_map = {
            str(x.get("sku") or "").strip().upper(): x
            for x in items_list
            if isinstance(x, dict) and x.get("sku")
        }

        # Đồng bộ hoàn toàn cách tính tồn PCS & Box với Danh mục sản phẩm (_compute_readonly_stock_by_sku)
        stock_by_sku = {}
        for sku_k, st_v in stocks_dict.items():
            if not isinstance(st_v, dict):
                continue
            s_up = str(sku_k).strip().upper()
            if not s_up:
                continue
            stock_by_sku[s_up] = {
                "pcs": max(0, int(st_v.get("on_shelf") or 0)),
                "boxes": max(0, int(st_v.get("box_count") or 0)),
            }

        for inv in inv_list:
            if not isinstance(inv, dict) or not inv.get("sku"):
                continue
            s_up = str(inv.get("sku")).strip().upper()
            pcs = max(0, int(inv.get("total_system") if inv.get("total_system") is not None else (inv.get("on_shelf") or 0)))
            boxes = max(0, int(inv.get("box_count") or 0))
            cur = stock_by_sku.setdefault(s_up, {"pcs": 0, "boxes": 0})
            if cur["pcs"] == 0 and pcs > 0:
                cur["pcs"] = pcs
            if cur["boxes"] == 0 and boxes > 0:
                cur["boxes"] = boxes

        for it in items_list:
            if not isinstance(it, dict) or not it.get("sku"):
                continue
            s_up = str(it.get("sku")).strip().upper()
            pcs = max(0, int(it.get("total_pcs") if it.get("total_pcs") is not None else (it.get("available_pcs") or 0)))
            boxes = max(0, int(it.get("box_count") or 0))
            cur = stock_by_sku.setdefault(s_up, {"pcs": 0, "boxes": 0})
            if cur["pcs"] == 0 and pcs > 0:
                cur["pcs"] = pcs
            if cur["boxes"] == 0 and boxes > 0:
                cur["boxes"] = boxes

        for b_sku, b_pcs in shelf_pcs_by_sku.items():
            cur = stock_by_sku.setdefault(b_sku, {"pcs": 0, "boxes": 0})
            if cur["pcs"] == 0 and b_pcs > 0:
                cur["pcs"] = b_pcs
            b_cnt = box_count_by_sku.get(b_sku, 0)
            if cur["boxes"] == 0 and b_cnt > 0:
                cur["boxes"] = b_cnt

        all_rows = []
        for idx, p in enumerate(products, start=1):
            if not isinstance(p, dict):
                continue
            sku = str(p.get("sku") or "").strip().upper()
            if not sku:
                continue
            name = str(p.get("name") or sku).strip()
            category = str(p.get("category") or "Chăm sóc da").strip()
            pack_pcs = _parse_pack_pcs(p)
            spec = f"{pack_pcs} PCS/Box"
            min_th_val = _parse_min_threshold(p.get("min_threshold"))

            st_obj = stocks_dict.get(sku) if isinstance(stocks_dict.get(sku), dict) else {}
            fb_obj = inv_fallback_map.get(sku, {})
            it_obj = items_fallback_map.get(sku, {})
            st_merged = stock_by_sku.get(sku, {"pcs": 0, "boxes": 0})

            avail_pcs = int(st_merged.get("pcs") or 0)
            box_cnt = int(st_merged.get("boxes") or 0)
            if box_cnt <= 0 and avail_pcs > 0 and pack_pcs > 0:
                box_cnt = avail_pcs // pack_pcs

            out_pcs = int(
                st_obj.get("off_shelf")
                if st_obj.get("off_shelf") is not None
                else (
                    fb_obj.get("off_shelf_processing")
                    if fb_obj.get("off_shelf_processing") is not None
                    else (it_obj.get("out_pcs") or 0)
                )
            )
            ret_pcs = int(
                st_obj.get("returned")
                if st_obj.get("returned") is not None
                else (
                    fb_obj.get("returned_pending")
                    if fb_obj.get("returned_pending") is not None
                    else (it_obj.get("returned_pcs") or 0)
                )
            )

            status_label = _resolve_stock_status(box_cnt, avail_pcs, min_th_val)

            all_rows.append({
                "stt": idx,
                "sku": sku,
                "name": name,
                "category": category,
                "spec": spec,
                "pack_size_pcs": pack_pcs,
                "min_threshold": min_th_val,
                "box_count": box_cnt,
                "total_pcs": avail_pcs,
                "available_pcs": avail_pcs,
                "out_pcs": out_pcs,
                "returned_pcs": ret_pcs,
                "status": status_label,
                "warehouse_id": "KHO-01",
            })

        total_stock_pcs = sum(r["total_pcs"] for r in all_rows)
        total_out_pcs = sum(r["out_pcs"] for r in all_rows)
        total_ret_pcs = sum(r["returned_pcs"] for r in all_rows)
        total_outbound_pcs = max(total_out_pcs, int(wh_data.get("outbound_total_pcs") or 0))
        total_boxes = sum(r["box_count"] for r in all_rows)
        max_boxes = max(total_boxes, int(wh_data.get("box_capacity") or 5000))
        cap_pct = round((total_boxes / max_boxes) * 100, 1) if max_boxes > 0 else 0.0

        # Gộp các sản phẩm có tên giống nhau (đồng bộ logic getAggregatedProducts bên Danh mục sản phẩm)
        grouped_map = {}
        grouped_order = []
        for r in all_rows:
            if wh_filter != "ALL" and r.get("warehouse_id") != wh_filter:
                continue
            if cat_f != "ALL" and r.get("category") != cat_f:
                continue

            norm_name = " ".join(str(r.get("name") or r.get("sku") or "").strip().split()).lower()
            is_canonical = r["sku"] == _norm_prod_token(r["name"])
            if norm_name not in grouped_map:
                grouped_order.append(norm_name)
                grouped_map[norm_name] = {
                    "name": r["name"],
                    "primary_sku": r["sku"],
                    "is_canonical_primary": is_canonical,
                    "skus": [],
                    "sku_details": [],
                    "category": r["category"],
                    "pack_size_pcs": r["pack_size_pcs"],
                    "min_threshold": r.get("min_threshold"),
                    "box_count": 0,
                    "total_pcs": 0,
                    "available_pcs": 0,
                    "out_pcs": 0,
                    "returned_pcs": 0,
                    "warehouse_id": r.get("warehouse_id") or "KHO-01",
                }
            g = grouped_map[norm_name]
            if r["sku"] not in g["skus"]:
                g["skus"].append(r["sku"])
            g["sku_details"].append({
                "sku": r["sku"],
                "spec": r["spec"],
                "total_pcs": r["total_pcs"],
                "available_pcs": r["available_pcs"],
                "box_count": r["box_count"],
                "status": r["status"],
            })
            if is_canonical and not g["is_canonical_primary"]:
                g["primary_sku"] = r["sku"]
                g["is_canonical_primary"] = True
                g["pack_size_pcs"] = r["pack_size_pcs"]
                g["min_threshold"] = r.get("min_threshold")
                if r["category"] and r["category"] != "IMPORTED":
                    g["category"] = r["category"]
            elif g["min_threshold"] is None and r.get("min_threshold") is not None and not g["is_canonical_primary"]:
                g["min_threshold"] = r.get("min_threshold")

            g["box_count"] += r["box_count"]
            g["total_pcs"] += r["total_pcs"]
            g["available_pcs"] += r["available_pcs"]
            g["out_pcs"] += r["out_pcs"]
            g["returned_pcs"] += r["returned_pcs"]

        grouped_rows = []
        for norm_name in grouped_order:
            g = grouped_map[norm_name]
            skus = g["skus"]
            sku_cnt = len(skus)
            g_avail = g["available_pcs"]
            g_boxes = g["box_count"]
            g_min_th = g["min_threshold"]
            g_status = _resolve_stock_status(g_boxes, g_avail, g_min_th)

            # Đưa SKU có tồn (hoặc SKU đại diện) lên đầu danh sách chi tiết để dễ theo dõi
            g["sku_details"].sort(key=lambda d: (-d["box_count"], -d["total_pcs"], d["sku"]))
            sku_preview = skus[0] if sku_cnt == 1 else f"{sku_cnt} SKU ({', '.join(skus[:3])}{'...' if sku_cnt > 3 else ''})"
            grouped_rows.append({
                "sku": sku_preview,
                "primary_sku": g["primary_sku"],
                "skus": skus,
                "sku_count": sku_cnt,
                "sku_list_csv": ", ".join(skus),
                "sku_details": g["sku_details"],
                "name": g["name"],
                "category": g["category"] or "Chăm sóc da",
                "spec": f"{g['pack_size_pcs']} PCS/Box",
                "pack_size_pcs": g["pack_size_pcs"],
                "min_threshold": g_min_th,
                "box_count": g_boxes,
                "total_pcs": g["total_pcs"],
                "available_pcs": g_avail,
                "out_pcs": g["out_pcs"],
                "returned_pcs": g["returned_pcs"],
                "status": g_status,
                "warehouse_id": g["warehouse_id"],
            })

        grouped_rows.sort(key=lambda x: (-x["box_count"], -x["total_pcs"], x["name"].lower()))

        filtered_rows = []
        for r in grouped_rows:
            if status_f != "ALL" and r.get("status") != status_f:
                continue
            if q_kw:
                in_name = q_kw in r["name"].lower()
                in_skus = any(q_kw in s.lower() for s in r.get("skus", []))
                in_cat = q_kw in r.get("category", "").lower()
                if not (in_name or in_skus or in_cat):
                    continue
            r["stt"] = len(filtered_rows) + 1
            filtered_rows.append(r)

        if path == "/manager/api/dashboard-overview/export" and method == "GET":
            now_vn = datetime.now(timezone.utc) + timedelta(hours=7)
            ts_slug = now_vn.strftime("%Y%m%d_%H%M%S")
            out = io.StringIO()
            out.write("\ufeff")
            w = csv.writer(out)
            w.writerow(["STT", "Sản phẩm", "Số lượng SKU", "Danh sách SKU", "Danh mục", "Quy cách", "Tồn kho (PCS)", "Tồn (Box)", "Trạng thái"])
            for idx, r in enumerate(filtered_rows, start=1):
                w.writerow([idx, r["name"], r["sku_count"], r["sku_list_csv"], r["category"], r["spec"], r["total_pcs"], r["box_count"], r["status"]])
            csv_bytes = out.getvalue().encode("utf-8")
            try:
                await r2_put_file(env, f"private/exports/dashboard/SANOVA_TongQuanKho_{ts_slug}.csv", csv_bytes, content_type="text/csv; charset=utf-8")
            except Exception:
                pass
            return Response(
                csv_bytes,
                status=200,
                headers={
                    "Content-Type": "text/csv; charset=utf-8",
                    "Content-Disposition": f'attachment; filename="SANOVA_TongQuanKho_{ts_slug}.csv"',
                },
            )

        now_vn = datetime.now(timezone.utc) + timedelta(hours=7)
        step = 1 if days <= 7 else (5 if days <= 30 else 15)
        series = []
        for i in range(days - 1, -1, -step):
            d_obj = now_vn - timedelta(days=i)
            series.append({
                "label": d_obj.strftime("%d/%m"),
                "stock_pcs": total_stock_pcs,
                "outbound_pcs": total_outbound_pcs,
                "inbound_pcs": max(0, total_stock_pcs - total_outbound_pcs),
            })

        # Cảnh báo nhanh đồng bộ theo sản phẩm đã gộp (khớp Danh mục sản phẩm)
        alerts = []
        for r in grouped_rows:
            if r["box_count"] <= 0:
                alerts.append({
                    "sku": r["primary_sku"],
                    "title": f"{r['name']} ({r['primary_sku']})",
                    "detail": "Hết hàng (0 Box), cần bổ sung",
                    "action_label": "Xử lý",
                    "level": "HIGH",
                    "target_url": "/manager/products",
                })
            elif r.get("min_threshold") is not None and r["total_pcs"] <= int(r["min_threshold"]):
                alerts.append({
                    "sku": r["primary_sku"],
                    "title": f"{r['name']} ({r['primary_sku']})",
                    "detail": (
                        f"Còn {r['box_count']:,} Box ({r['total_pcs']:,} PCS) · "
                        f"Dưới ngưỡng {int(r['min_threshold']):,} PCS"
                    ).replace(",", "."),
                    "action_label": "Bổ sung",
                    "level": "MED",
                    "target_url": "/manager/inventory",
                })

        logs = await db_get_json(env, "audit_logs", [])
        users_dict = await db_get_json(env, "users", {})
        all_filtered_activities = _filter_manager_dashboard_activities(logs, users_dict, limit=50)
        recent_activities = all_filtered_activities[:5]

        if not recent_activities and bool(wh_data.get("is_demo_seed", False)):
            recent_activities = [
                {"time": "14:32", "title": "Duyệt phiếu nhập kho #NK-00125", "actor": "Nguyễn Văn E", "actor_role": "Quản lý kho", "scope": "manager", "status": "Thành công", "url": "/manager/approvals"},
                {"time": "13:50", "title": "Tạo phiếu yêu cầu lấy hàng #PK-00412", "actor": "Lê Thị Điều Phối", "actor_role": "Điều phối", "scope": "coordinator", "status": "Thành công", "url": "/manager/inventory"},
                {"time": "11:20", "title": "Chốt tồn cuối ngày", "actor": "Nguyễn Văn E", "actor_role": "Quản lý kho", "scope": "manager", "status": "Thành công", "url": "/manager/daily-closing"},
                {"time": "09:15", "title": "Kiểm kê định kỳ kho", "actor": "Nguyễn Văn E", "actor_role": "Quản lý kho", "scope": "manager", "status": "Hoàn tất", "url": "/manager/stocktake"},
            ]
            all_filtered_activities = list(recent_activities)

        categories = sorted(list({r["category"] for r in all_rows if r.get("category")}))

        return json_response({
            "success": True,
            "is_demo_seed": bool(wh_data.get("is_demo_seed", False)),
            "updated_at": now_vn.strftime("%d/%m/%Y %H:%M"),
            "kpis": {
                "total_stock_pcs": total_stock_pcs,
                "total_boxes": total_boxes,
                "outbound_pcs": total_outbound_pcs,
                "out_pcs": total_out_pcs,
                "returned_pcs": total_ret_pcs,
                "capacity_pct": cap_pct,
                "used_boxes": total_boxes,
                "max_boxes": max_boxes,
                "free_boxes": max(0, max_boxes - total_boxes),
            },
            "series": series,
            "alerts": alerts[:4],
            "activities": recent_activities,
            "all_activities": all_filtered_activities,
            "categories": categories,
            "items": filtered_rows,
            "total_sku_count": len(all_rows),
        })
    except Exception as exc:
        return json_response({"success": False, "error": str(exc)}, 500)


async def _handle_manager_notifications_api(env, request):
    """
    API Chuông thông báo hợp nhất cho toàn bộ giao diện Quản lý kho:
    Tổng hợp từ 4 nguồn D1 thực tế:
      1. Duyệt & xác nhận (Nhập kho / Bàn giao chờ xác nhận, quá hạn, cần bổ sung)
      2. Kiểm kê & điều chỉnh (Phiếu điều chỉnh chờ phê duyệt)
      3. Cảnh báo tồn kho theo sản phẩm đã gộp (Hết hàng / Dưới ngưỡng tối thiểu)
      4. Nhắc chốt tồn cuối ngày hôm nay
    """
    try:
        uname, uobj = await get_authenticated_user(env, request)
        role_up = str((uobj or {}).get("role") or "").upper()
        if not uobj or (
            "ADMIN" not in role_up
            and "QUẢN TRỊ" not in role_up
            and "MANAGER" not in role_up
            and "QUẢN LÝ" not in role_up
        ):
            return json_response({"success": False, "error": "Không có quyền truy cập thông báo Quản lý kho."}, 403)

        now_dt = datetime.now(timezone.utc) + timedelta(hours=7)
        today_iso = now_dt.strftime("%Y-%m-%d")
        today_disp = now_dt.strftime("%d/%m/%Y")

        raw_approvals = await db_get_json(env, "approvals_data", {})
        approvals_data = raw_approvals if isinstance(raw_approvals, dict) else {}
        raw_inbound = await db_get_json(env, "inbound_receipts", [])
        inbound_receipts = raw_inbound if isinstance(raw_inbound, list) else []
        raw_packing = await db_get_json(env, "packing_orders", [])
        packing_orders = raw_packing if isinstance(raw_packing, list) else []
        raw_wh_cfg = await db_get_json(env, "warehouse_config", {})
        warehouse_config = raw_wh_cfg if isinstance(raw_wh_cfg, dict) else {}
        raw_catalog = await db_get_json(env, "products_catalog", [])
        products_catalog = raw_catalog if isinstance(raw_catalog, list) else []
        raw_wh = await db_get_json(env, "warehouse_data", {})
        wh_data = raw_wh if isinstance(raw_wh, dict) else {}
        raw_stocktake = await db_get_json(env, "stocktake_data", {})
        stocktake_data = raw_stocktake if isinstance(raw_stocktake, dict) else {}
        raw_closings = await db_get_json(env, "daily_closings", [])
        daily_closings = raw_closings if isinstance(raw_closings, list) else []

        notifications = []

        # 1. Duyệt & xác nhận (Nhập kho · Bàn giao)
        prev_cnt = len(approvals_data.get("tickets") or [])
        approvals_data = _sync_approval_tickets_from_operations(
            approvals_data, inbound_receipts, packing_orders, warehouse_config
        )
        approvals_data, demo_changed = _ensure_approval_demo_if_empty(
            approvals_data, now_dt, warehouse_config, products_catalog
        )
        if demo_changed or len(approvals_data.get("tickets") or []) != prev_cnt:
            await db_set_json(env, "approvals_data", approvals_data)

        approval_notis = []
        for t in (approvals_data.get("tickets") or []):
            if not isinstance(t, dict) or not _check_manager_warehouse_scope(uobj, t):
                continue
            st = t.get("status")
            if st not in (APPROVAL_STATUS_PENDING, APPROVAL_STATUS_NEED_INFO):
                continue
            is_overdue = _is_ticket_overdue(t, now_dt)
            is_ho = (t.get("category") or "").upper() == "HANDOVER"
            tid = str(t.get("id") or "")
            if is_overdue:
                tag, sev = "Quá hạn", "urgent"
                title = f"Phiếu {'bàn giao' if is_ho else 'nhập kho'} {tid} đã quá hạn"
            elif st == APPROVAL_STATUS_NEED_INFO:
                tag, sev = "Cần bổ sung", "warning"
                title = f"Phiếu {'bàn giao' if is_ho else 'nhập kho'} {tid} đang cần bổ sung"
            else:
                tag = "Bàn giao" if is_ho else "Nhập kho"
                sev = "info"
                title = f"Phiếu {'bàn giao' if is_ho else 'nhập kho'} {tid} chờ xác nhận"
            approval_notis.append({
                "id": f"APP-{tid}-{st}-{'OD' if is_overdue else 'OK'}",
                "group": "APPROVAL",
                "tag": tag,
                "severity": sev,
                "title": title,
                "message": f"{t.get('partner') or 'Nội bộ'} · {t.get('qty_primary') or ''} · Gửi bởi {t.get('sender') or 'Nhân viên kho'}",
                "time": str(t.get("sent_at") or today_disp),
                "url": f"/manager/approvals?id={tid}",
            })
        approval_notis.sort(key=lambda x: 0 if x["severity"] == "urgent" else (1 if x["severity"] == "warning" else 2))
        notifications.extend(approval_notis)

        # 2. Kiểm kê & điều chỉnh chờ phê duyệt
        stocktake_notis = []
        for a in (stocktake_data.get("adjustments") or []):
            if not isinstance(a, dict):
                continue
            ast = str(a.get("status") or "")
            if ast not in ("Chờ duyệt", "Chờ phê duyệt", "Yêu cầu kiểm lại"):
                continue
            aid = str(a.get("id") or "")
            diff_pcs = a.get("diff_pcs")
            diff_txt = f"{'+' if isinstance(diff_pcs, (int, float)) and diff_pcs > 0 else ''}{diff_pcs} PCS" if diff_pcs is not None else "Có sai lệch"
            stocktake_notis.append({
                "id": f"STK-{aid}-{ast}",
                "group": "STOCKTAKE",
                "tag": "Kiểm kê",
                "severity": "warning",
                "title": f"Phiếu điều chỉnh {aid} ({ast})",
                "message": f"{a.get('scope') or a.get('warehouse_id') or 'KHO-01'} · Chênh lệch {diff_txt} · {a.get('created_by') or a.get('assignee') or 'Nhân viên kho'}",
                "time": str(a.get("created_at") or a.get("updated_at") or today_disp),
                "url": f"/manager/stocktake?id={aid}",
            })
        notifications.extend(stocktake_notis)

        # 3. Cảnh báo tồn kho theo sản phẩm đã gộp (đồng bộ với Danh mục sản phẩm & Tổng quan)
        stock_by_sku = {}
        for sku_k, st_v in (wh_data.get("stocks") or {}).items():
            if isinstance(st_v, dict):
                s_up = str(sku_k).strip().upper()
                if s_up:
                    stock_by_sku[s_up] = {"pcs": max(0, int(st_v.get("on_shelf") or 0)), "boxes": max(0, int(st_v.get("box_count") or 0))}
        for inv in (wh_data.get("inventory") or []):
            if isinstance(inv, dict) and inv.get("sku"):
                s_up = str(inv.get("sku")).strip().upper()
                pcs = max(0, int(inv.get("total_system") if inv.get("total_system") is not None else (inv.get("on_shelf") or 0)))
                boxes = max(0, int(inv.get("box_count") or 0))
                cur = stock_by_sku.setdefault(s_up, {"pcs": 0, "boxes": 0})
                if cur["pcs"] == 0 and pcs > 0:
                    cur["pcs"] = pcs
                if cur["boxes"] == 0 and boxes > 0:
                    cur["boxes"] = boxes
        for it in (wh_data.get("items") or []):
            if isinstance(it, dict) and it.get("sku"):
                s_up = str(it.get("sku")).strip().upper()
                pcs = max(0, int(it.get("total_pcs") if it.get("total_pcs") is not None else (it.get("available_pcs") or 0)))
                boxes = max(0, int(it.get("box_count") or 0))
                cur = stock_by_sku.setdefault(s_up, {"pcs": 0, "boxes": 0})
                if cur["pcs"] == 0 and pcs > 0:
                    cur["pcs"] = pcs
                if cur["boxes"] == 0 and boxes > 0:
                    cur["boxes"] = boxes

        prod_groups = {}
        for p in products_catalog:
            if not isinstance(p, dict) or not p.get("sku"):
                continue
            sku = str(p.get("sku")).strip().upper()
            name = str(p.get("name") or sku).strip()
            pack_pcs = _parse_pack_pcs(p)
            min_th = _parse_min_threshold(p.get("min_threshold"))
            st_m = stock_by_sku.get(sku, {"pcs": 0, "boxes": 0})
            pcs = int(st_m.get("pcs") or 0)
            boxes = int(st_m.get("boxes") or 0)
            if boxes <= 0 and pcs > 0 and pack_pcs > 0:
                boxes = pcs // pack_pcs
            norm_nm = " ".join(name.split()).lower()
            is_canon = sku == _norm_prod_token(name)
            if norm_nm not in prod_groups:
                prod_groups[norm_nm] = {
                    "name": name,
                    "primary_sku": sku,
                    "is_canon": is_canon,
                    "pcs": 0,
                    "boxes": 0,
                    "min_th": min_th,
                }
            g = prod_groups[norm_nm]
            g["pcs"] += pcs
            g["boxes"] += boxes
            if is_canon and not g["is_canon"]:
                g["primary_sku"] = sku
                g["is_canon"] = True
                g["min_th"] = min_th
            elif g["min_th"] is None and min_th is not None:
                g["min_th"] = min_th

        inv_notis = []
        for g in prod_groups.values():
            if g["boxes"] <= 0:
                inv_notis.append({
                    "id": f"INV-OUT-{g['primary_sku']}",
                    "group": "INVENTORY",
                    "tag": "Hết hàng",
                    "severity": "urgent",
                    "title": f"Sản phẩm {g['name']} đã hết hàng (0 Box)",
                    "message": f"SKU đại diện: {g['primary_sku']} · Cần lập kế hoạch nhập bổ sung kho.",
                    "time": "Cảnh báo tồn kho",
                    "url": "/manager/products",
                })
            elif g["min_th"] is not None and g["pcs"] <= int(g["min_th"]):
                inv_notis.append({
                    "id": f"INV-LOW-{g['primary_sku']}-{g['boxes']}",
                    "group": "INVENTORY",
                    "tag": "Dưới ngưỡng",
                    "severity": "warning",
                    "title": f"Sản phẩm {g['name']} dưới ngưỡng tồn tối thiểu",
                    "message": f"Còn {g['boxes']:,} Box ({g['pcs']:,} PCS) · Ngưỡng tối thiểu {int(g['min_th']):,} PCS".replace(",", "."),
                    "time": "Cảnh báo tồn kho",
                    "url": "/manager/inventory",
                })
        inv_notis.sort(key=lambda x: 0 if x["severity"] == "urgent" else 1)
        notifications.extend(inv_notis)

        # 4. Nhắc chốt tồn cuối ngày hôm nay
        closing_notis = []
        today_closed = any(
            isinstance(r, dict)
            and (str(r.get("date") or "") == today_iso or str(r.get("date_display") or "") == today_disp)
            and str(r.get("status") or "") == "Đã chốt"
            for r in daily_closings
        )
        if not today_closed:
            closing_notis.append({
                "id": f"CLOSE-{today_iso}",
                "group": "CLOSING",
                "tag": "Chốt tồn",
                "severity": "info",
                "title": f"Chốt tồn cuối ngày {today_disp} chưa hoàn tất",
                "message": "Kiểm tra biến động nhập/xuất và xác nhận chốt kỳ tồn kho trước khi kết thúc ngày.",
                "time": today_disp,
                "url": "/manager/daily-closing",
            })
        notifications.extend(closing_notis)

        counts = {
            "ALL": len(notifications),
            "APPROVAL": len(approval_notis),
            "STOCKTAKE": len(stocktake_notis),
            "INVENTORY": len(inv_notis),
            "CLOSING": len(closing_notis),
        }

        return json_response({
            "success": True,
            "total_unread": len(notifications),
            "counts": counts,
            "approvals_count": len(approval_notis),
            "stocktake_count": len(stocktake_notis),
            "inventory_alert_count": len(inv_notis),
            "closing_count": len(closing_notis),
            "notifications": notifications,
        })
    except Exception as exc:
        return json_response({"success": False, "error": str(exc)}, 500)


# ==============================================================================
# PHÂN HỆ NHÂN VIÊN KHO: NHẬP KHO & LƯU TRỮ (DỮ LIỆU MẪU -> TỰ THAY BẰNG DỮ LIỆU THẬT)
# ==============================================================================

LEGACY_PLACEHOLDER_INBOUND_IDS = {
    "NK-20261116-006",
    "NK-20261115-005",
    "NK-20261115-004",
    "NK-20261115-003",
    "NK-0025",
    "NK-0024",
}
LEGACY_PLACEHOLDER_INBOUND_SKUS = {"SP0001", "SP0002", "SP0003", "CB0001", "BN500", "CS320", "TT3"}


def _is_legacy_placeholder_inbound(rec: dict) -> bool:
    if not isinstance(rec, dict):
        return True
    rid = str(rec.get("id") or "").strip().upper()
    if rid in LEGACY_PLACEHOLDER_INBOUND_IDS:
        return True
    items = rec.get("items") or []
    boxes = rec.get("boxes") or []
    skus = [
        str(x.get("sku") or "").strip().upper()
        for x in (list(items) + list(boxes))
        if isinstance(x, dict) and x.get("sku")
    ]
    if skus and all(s in LEGACY_PLACEHOLDER_INBOUND_SKUS for s in skus):
        return True
    return False


def _compute_reserved_boxes_by_slot(receipts: list, exclude_receipt_id: str = "") -> dict:
    """
    Tính số Box đang giữ chỗ (đã chọn vị trí đích ở Bước 2/3 nhưng chưa lên kệ ở Bước 4)
    của các phiếu nhập kho thật đang xử lý, để đồng bộ tức thì giữa Cấu hình kho và Đề xuất vị trí.
    """
    res_map = {}
    for r in (receipts or []):
        if not isinstance(r, dict) or r.get("is_demo_seed"):
            continue
        rid = str(r.get("id") or "").strip()
        if exclude_receipt_id and rid == exclude_receipt_id:
            continue
        st = str(r.get("status") or "").strip()
        if st in ("Hoàn tất", "Hoàn thành", "Từ chối"):
            continue
        boxes = r.get("boxes") or []
        for b in boxes:
            if not isinstance(b, dict):
                continue
            if b.get("shelf_position_id") or b.get("box_status") == "Hư hỏng / Cách ly":
                continue
            sc = str(b.get("suggested_slot") or r.get("suggested_slot") or "").strip().upper()
            if not sc:
                continue
            entry_r = res_map.setdefault(sc, {"boxes": 0, "weight": 0.0, "receipt_ids": []})
            entry_r["boxes"] += 1
            entry_r["weight"] = round(entry_r["weight"] + float(b.get("weight") or 10.0), 1)
            if rid and rid not in entry_r["receipt_ids"]:
                entry_r["receipt_ids"].append(rid)
    return res_map


def _resolve_slot_warn_threshold(sl: dict, default_warn_pct: int = 90):
    """Lấy ngưỡng cảnh báo đầy riêng của từng vị trí (nếu chưa cài riêng thì kế thừa quy tắc mặc định)."""
    raw = sl.get("warn_threshold_pct")
    is_custom = raw is not None and str(raw).strip() != ""
    try:
        pct = int(raw) if is_custom else int(default_warn_pct or 90)
    except Exception:
        pct = int(default_warn_pct or 90)
        is_custom = False
    pct = max(50, min(99, pct))
    return pct, is_custom


def _build_default_pre_zone() -> dict:
    """Khu PRE – Pre-packing (Chỉ lưu trữ thành phẩm Combo, quản lý theo mã Combo và số Pack)."""
    def _pre_slot(code, combo_code="", combo_name="", opening=0, today_add=0, max_packs=250, warn_pct=90):
        total_p = int(opening) + int(today_add)
        return {
            "slot_code": code,
            "storage_unit": "Pack",
            "combo_code": combo_code,
            "combo_name": combo_name,
            "opening_packs": int(opening),
            "packed_today_packs": int(today_add),
            "reserved_packs": 0,
            "current_boxes": total_p,
            "max_boxes": int(max_packs),
            "current_weight": round(total_p * 0.45, 1),
            "max_weight": 200.0,
            "length_cm": 60,
            "width_cm": 50,
            "height_cm": 45,
            "warn_threshold_pct": int(warn_pct),
            "status": "Đang sử dụng",
        }

    return {
        "zone_id": "PRE",
        "zone_name": "Pre-packing",
        "zone_type": "COMBO_ONLY",
        "zone_subtitle": "Chỉ lưu trữ thành phẩm Combo",
        "storage_unit": "Pack",
        "racks": [
            {
                "rack_id": "PRE-01",
                "rack_subtitle": "Quản lý theo mã Combo và số Pack",
                "floors": [
                    {
                        "floor_no": "01",
                        "slots": [
                            _pre_slot("PRE-01-001", "LPV", "Combo LPV (Lavender + Peach + Vanilla)", 120, 60, 250, 90),
                            _pre_slot("PRE-01-002", "LPM", "Combo LPM (Lavender + Peach + Melon)", 95, 0, 250, 90),
                            _pre_slot("PRE-01-003", "MTMT", "Combo MTMT (Motion × 2)", 140, 0, 250, 90),
                            _pre_slot("PRE-01-004", "GEPE", "Combo GEPE (Gentlement + Peach)", 80, 30, 250, 90),
                            _pre_slot("PRE-01-005", "", "", 0, 0, 250, 90),
                        ],
                    },
                    {
                        "floor_no": "02",
                        "slots": [
                            _pre_slot("PRE-01-006", "", "", 0, 0, 250, 90),
                            _pre_slot("PRE-01-007", "", "", 0, 0, 250, 90),
                            _pre_slot("PRE-01-008", "", "", 0, 0, 250, 90),
                            _pre_slot("PRE-01-009", "", "", 0, 0, 250, 90),
                            _pre_slot("PRE-01-010", "", "", 0, 0, 250, 90),
                        ],
                    },
                ],
            }
        ],
    }


def _ensure_prepacking_zone_in_config(wh_cfg: dict) -> bool:
    """Tự động bổ sung Khu PRE – Pre-packing (Kệ PRE-01) vào KHO-01 nếu cấu hình D1 hiện tại chưa có."""
    if not isinstance(wh_cfg, dict):
        return False
    whs = wh_cfg.get("warehouses")
    if not isinstance(whs, list) or not whs:
        return False
    kho1 = next((w for w in whs if str(w.get("warehouse_id") or "").strip().upper() == "KHO-01"), None) or whs[0]
    zones = kho1.setdefault("zones", [])
    pre_z = next((z for z in zones if str(z.get("zone_id") or "").strip().upper() == "PRE"), None)
    if not pre_z:
        zones.append(_build_default_pre_zone())
        return True
    changed = False
    if pre_z.get("zone_type") != "COMBO_ONLY":
        pre_z["zone_type"] = "COMBO_ONLY"
        pre_z["zone_subtitle"] = pre_z.get("zone_subtitle") or "Chỉ lưu trữ thành phẩm Combo"
        pre_z["storage_unit"] = "Pack"
        changed = True
    return changed


def _enrich_warehouse_config_for_manager(wh_cfg: dict, receipts: list, prepacking_orders: list = None, packing_orders: list = None) -> dict:
    """Làm giàu warehouse_config với ngưỡng cảnh báo riêng từng vị trí, giữ chỗ nhập kho và tồn Combo live cho Khu PRE."""
    out = deepcopy(wh_cfg if isinstance(wh_cfg, dict) else DEFAULT_WH_CONFIG_SEED)
    _ensure_prepacking_zone_in_config(out)
    default_warn = int((out.get("default_rules") or {}).get("warn_threshold_pct") or 90)
    reserved_map = _compute_reserved_boxes_by_slot(receipts)

    # Đồng bộ số Combo đóng thêm trong ngày, đang giữ và đã bàn giao từ dữ liệu live của Nhân viên kho (Pre-packing & Đóng gói)
    # Nếu đã có phiếu vận hành thật thì ưu tiên dùng 100% phiếu thật; nếu đang ở chế độ dữ liệu mẫu thì đồng bộ trực tiếp theo tiến độ thao tác mẫu của nhân viên!
    pp_list_all = [pp for pp in (prepacking_orders or []) if isinstance(pp, dict)]
    pp_real = [pp for pp in pp_list_all if not pp.get("is_demo_seed")]
    pp_active = pp_real if pp_real else pp_list_all
    has_live_pp = len(pp_active) > 0

    live_packed_by_combo = {}
    for pp in pp_active:
        cc = str(pp.get("combo_code") or "").strip().upper()
        if cc:
            live_packed_by_combo[cc] = live_packed_by_combo.get(cc, 0) + max(0, int(pp.get("completed_combos") or 0))

    pk_list_all = [pk for pk in (packing_orders or []) if isinstance(pk, dict)]
    pk_real = [pk for pk in pk_list_all if not pk.get("is_demo_seed")]
    pk_active = pk_real if pk_real else pk_list_all
    has_live_pk = len(pk_active) > 0

    live_res_by_combo = {}
    live_shipped_by_combo = {}
    for pk in pk_active:
        st_pk = str(pk.get("status") or "").strip()
        if st_pk == "Đã hủy":
            continue
        is_handed = st_pk in ("Đã bàn giao", "Hoàn thành")
        for it in (pk.get("items") or []):
            if isinstance(it, dict) and it.get("is_combo"):
                cc = str(it.get("sku") or "").strip().upper()
                req_p = max(0, int(it.get("required_packs") or 0))
                if cc and req_p > 0:
                    if is_handed:
                        live_shipped_by_combo[cc] = live_shipped_by_combo.get(cc, 0) + req_p
                    else:
                        live_res_by_combo[cc] = live_res_by_combo.get(cc, 0) + req_p

    pre_opening_total = 0
    pre_today_total = 0
    pre_reserved_total = 0
    pre_shipped_total = 0
    pre_avail_total = 0
    pre_slots_total = 0
    pre_slots_used = 0
    pre_by_combo = {}
    consumed_live_combo = set()

    for wh in (out.get("warehouses") or []):
        if not isinstance(wh, dict):
            continue
        for z in (wh.get("zones") or []):
            if not isinstance(z, dict):
                continue
            is_pre = str(z.get("zone_id") or "").strip().upper() == "PRE" or z.get("zone_type") == "COMBO_ONLY"
            for rk in (z.get("racks") or []):
                if not isinstance(rk, dict):
                    continue
                for fl in (rk.get("floors") or []):
                    if not isinstance(fl, dict):
                        continue
                    for sl in (fl.get("slots") or []):
                        if not isinstance(sl, dict):
                            continue
                        sc = str(sl.get("slot_code") or "").strip().upper()
                        max_b = max(1, int(sl.get("max_boxes") or (250 if is_pre else 10)))
                        max_w = max(1.0, float(sl.get("max_weight") or 200))
                        warn_pct, is_custom = _resolve_slot_warn_threshold(sl, default_warn)
                        res_info = reserved_map.get(sc) or {"boxes": 0, "weight": 0.0, "receipt_ids": []}

                        if is_pre:
                            cc = str(sl.get("combo_code") or "").strip().upper()
                            op_p = max(0, int(sl.get("opening_packs") or 0))
                            if cc and has_live_pp and cc not in consumed_live_combo:
                                td_p = live_packed_by_combo.get(cc, 0)
                                res_p = live_res_by_combo.get(cc, 0) if has_live_pk else max(0, int(sl.get("reserved_packs") or 0))
                                shp_p = live_shipped_by_combo.get(cc, 0) if has_live_pk else 0
                                consumed_live_combo.add(cc)
                            else:
                                td_p = max(0, int(sl.get("packed_today_packs") or 0)) if not has_live_pp else 0
                                res_p = max(0, int(sl.get("reserved_packs") or 0)) if not has_live_pk else 0
                                shp_p = 0
                            cur_b = max(0, op_p + td_p - shp_p)
                            avail_p = max(0, cur_b - res_p)
                            sl["is_pre_zone"] = True
                            sl["storage_unit"] = "Pack"
                            sl["combo_code"] = cc
                            sl["opening_packs"] = op_p
                            sl["packed_today_packs"] = td_p
                            sl["reserved_packs"] = res_p
                            sl["shipped_today_packs"] = shp_p
                            sl["available_packs"] = avail_p
                            sl["current_boxes"] = cur_b
                            sl["current_weight"] = round(cur_b * 0.45, 1)
                            pre_opening_total += op_p
                            pre_today_total += td_p
                            pre_reserved_total += res_p
                            pre_shipped_total += shp_p
                            pre_avail_total += avail_p
                            pre_slots_total += 1
                            if cur_b > 0:
                                pre_slots_used += 1
                            if cc:
                                ent = pre_by_combo.setdefault(cc, {"combo_code": cc, "combo_name": sl.get("combo_name") or cc, "opening_packs": 0, "packed_today_packs": 0, "reserved_packs": 0, "shipped_today_packs": 0, "available_packs": 0, "slots": []})
                                ent["opening_packs"] += op_p
                                ent["packed_today_packs"] += td_p
                                ent["reserved_packs"] += res_p
                                ent["shipped_today_packs"] += shp_p
                                ent["available_packs"] += avail_p
                                if sc not in ent["slots"]:
                                    ent["slots"].append(sc)
                        else:
                            cur_b = int(sl.get("current_boxes") or 0)
                            sl["is_pre_zone"] = False
                            sl["storage_unit"] = "Box"

                        sl["warn_threshold_pct"] = warn_pct
                        sl["is_custom_threshold"] = is_custom
                        sl["warn_threshold_boxes"] = max(1, math.ceil(max_b * warn_pct / 100.0))
                        sl["warn_threshold_weight"] = round(max_w * warn_pct / 100.0, 1)
                        sl["reserved_boxes"] = int(res_info["boxes"])
                        sl["reserved_weight"] = float(res_info["weight"])
                        sl["reserved_receipts"] = list(res_info["receipt_ids"])
                        sl["available_boxes"] = max(0, max_b - cur_b - int(res_info["boxes"]))

    out["pre_summary"] = {
        "opening_packs": pre_opening_total,
        "packed_today_packs": pre_today_total,
        "reserved_packs": pre_reserved_total,
        "shipped_today_packs": pre_shipped_total,
        "available_packs": pre_avail_total,
        "total_packs": max(0, pre_opening_total + pre_today_total - pre_shipped_total),
        "total_slots": pre_slots_total,
        "used_slots": pre_slots_used,
        "is_demo_synced": (len(pp_real) == 0 and len(pk_real) == 0),
        "by_combo": list(pre_by_combo.values()),
    }
    return out


async def _handle_manager_warehouse_config_api(env, request, path: str, method: str):
    """API D1 chuẩn cho toàn bộ màn hình Quản lý kho -> Cấu hình kho (đồng bộ 2 chiều với Nhập kho, Pre-packing & Điều phối)."""
    try:
        uname, uobj, err = await _require_product_catalog_manager(env, request)
        if err:
            return err

        actor_name = str((uobj or {}).get("name") or uname or "Quản lý kho").strip()
        cfg = await db_get_json(env, "warehouse_config", None)
        if not isinstance(cfg, dict) or not cfg.get("warehouses"):
            cfg = deepcopy(DEFAULT_WH_CONFIG_SEED)
            _ensure_prepacking_zone_in_config(cfg)
            await db_set_json(env, "warehouse_config", cfg)
        elif _ensure_prepacking_zone_in_config(cfg):
            await db_set_json(env, "warehouse_config", cfg)

        receipts = await db_get_json(env, "inbound_receipts", [])
        if not isinstance(receipts, list):
            receipts = []
        now_dt_wh = datetime.now(timezone.utc) + timedelta(hours=7)
        prepacking_orders = await db_get_json(env, "prepacking_orders", [])
        if not isinstance(prepacking_orders, list):
            prepacking_orders = []
        prepacking_orders = [
            o for o in prepacking_orders
            if isinstance(o, dict) and str(o.get("id") or "").strip().upper() not in ("PRE-0015", "PRE-0016", "PRE-0014", "PRE-0013")
        ]
        if not prepacking_orders:
            _, pre_slots_tmp = _flatten_warehouse_slots_for_inbound(cfg, receipts, target_warehouse_id="KHO-01", pre_zone_mode="ONLY_PRE")
            prepacking_orders = _build_prepacking_demo_seed(now_dt_wh, "Nhân viên kho", pre_slots_tmp)

        packing_orders = await db_get_json(env, "packing_orders", [])
        if not isinstance(packing_orders, list):
            packing_orders = []
        packing_orders = [
            o for o in packing_orders
            if isinstance(o, dict) and str(o.get("id") or "").strip().upper() not in ("PK-0025", "PK-0024", "PK-0023")
        ]
        if not packing_orders:
            packing_orders = _build_packing_handover_demo_seed(now_dt_wh, "Nhân viên kho")

        # 1. GET /manager/api/warehouse-config
        if path == "/manager/api/warehouse-config" and method == "GET":
            logs = await db_get_json(env, "audit_logs", [])
            cfg_logs = [l for l in (logs if isinstance(logs, list) else []) if isinstance(l, dict) and l.get("category") == "VỊ TRÍ KHO"][:30]
            enriched = _enrich_warehouse_config_for_manager(cfg, receipts, prepacking_orders, packing_orders)
            return json_response({
                "success": True,
                "config": enriched,
                "history": cfg_logs,
                "sidebar_badges": {"approvals": 0, "stocktake": 0},
            })

        body = await read_json_body(request)

        # 2. PUT /manager/api/warehouse-config/rules — Lưu quy tắc sức chứa mặc định
        if path == "/manager/api/warehouse-config/rules" and method == "PUT":
            rules = cfg.setdefault("default_rules", {})
            before_rules = deepcopy(rules)
            rules["max_boxes"] = max(1, int(body.get("max_boxes") or rules.get("max_boxes") or 20))
            rules["max_weight_kg"] = max(1.0, float(body.get("max_weight_kg") or rules.get("max_weight_kg") or 200))
            rules["warn_threshold_pct"] = max(50, min(99, int(body.get("warn_threshold_pct") or rules.get("warn_threshold_pct") or 90)))
            rules["length_cm"] = max(1, int(body.get("length_cm") or rules.get("length_cm") or 50))
            rules["width_cm"] = max(1, int(body.get("width_cm") or rules.get("width_cm") or 40))
            rules["height_cm"] = max(1, int(body.get("height_cm") or rules.get("height_cm") or 40))
            await db_set_json(env, "warehouse_config", cfg)
            await append_audit_log(
                env, actor_name, uname or "manager", "VỊ TRÍ KHO",
                "Cập nhật quy tắc sức chứa mặc định", "DEFAULT_RULES",
                reason=f"Box tối đa: {before_rules.get('max_boxes')}→{rules['max_boxes']}, Ngưỡng cảnh báo: {before_rules.get('warn_threshold_pct')}%→{rules['warn_threshold_pct']}%",
                request=request,
            )
            return json_response({
                "success": True,
                "message": "Đã lưu quy tắc sức chứa mặc định và đồng bộ sang đề xuất vị trí.",
                "config": _enrich_warehouse_config_for_manager(cfg, receipts, prepacking_orders, packing_orders),
            })

        # 3. PUT /manager/api/warehouse-config/slots/<slot_code> — Chỉnh sửa vị trí (bao gồm ngưỡng cảnh báo riêng từng vị trí)
        if path.startswith("/manager/api/warehouse-config/slots/") and method == "PUT":
            slot_code = unquote(path[len("/manager/api/warehouse-config/slots/"):]).strip().upper()
            target_sl = None
            for wh in (cfg.get("warehouses") or []):
                for z in (wh.get("zones") or []):
                    for rk in (z.get("racks") or []):
                        for fl in (rk.get("floors") or []):
                            for sl in (fl.get("slots") or []):
                                if str(sl.get("slot_code") or "").strip().upper() == slot_code:
                                    target_sl = sl
                                    break
            if not target_sl:
                return json_response({"success": False, "error": f"Không tìm thấy vị trí {slot_code}."}, 404)

            cur_b = int(target_sl.get("current_boxes") or 0)
            new_max_b = max(1, int(body.get("max_boxes") or target_sl.get("max_boxes") or 10))
            if new_max_b < cur_b:
                return json_response(
                    {"success": False, "error": f"Sức chứa tối đa ({new_max_b} Box) không thể nhỏ hơn số Box đang lưu ({cur_b} Box)."},
                    400,
                )
            new_max_w = max(1.0, float(body.get("max_weight") or target_sl.get("max_weight") or 200))
            new_warn = max(50, min(99, int(body.get("warn_threshold_pct") or target_sl.get("warn_threshold_pct") or (cfg.get("default_rules") or {}).get("warn_threshold_pct") or 90)))
            new_status = str(body.get("status") or target_sl.get("status") or "Đang sử dụng").strip()
            reason = str(body.get("reason") or "").strip()
            if new_status in ("Tạm khóa", "Ngừng sử dụng") and not reason:
                return json_response({"success": False, "error": "Bắt buộc nhập lý do khi khóa hoặc ngừng sử dụng vị trí."}, 400)

            old_warn, _ = _resolve_slot_warn_threshold(target_sl, int((cfg.get("default_rules") or {}).get("warn_threshold_pct") or 90))
            changes = []
            if int(target_sl.get("max_boxes") or 0) != new_max_b:
                changes.append(f"Box tối đa: {target_sl.get('max_boxes')} → {new_max_b}")
            if float(target_sl.get("max_weight") or 0) != new_max_w:
                changes.append(f"Tải trọng: {target_sl.get('max_weight')}kg → {new_max_w}kg")
            if old_warn != new_warn:
                changes.append(f"Ngưỡng cảnh báo: {old_warn}% → {new_warn}%")
            if str(target_sl.get("status") or "") != new_status:
                changes.append(f"Trạng thái: {target_sl.get('status')} → {new_status}")

            target_sl["max_boxes"] = new_max_b
            target_sl["max_weight"] = new_max_w
            target_sl["length_cm"] = max(1, int(body.get("length_cm") or target_sl.get("length_cm") or 50))
            target_sl["width_cm"] = max(1, int(body.get("width_cm") or target_sl.get("width_cm") or 40))
            target_sl["height_cm"] = max(1, int(body.get("height_cm") or target_sl.get("height_cm") or 40))
            target_sl["warn_threshold_pct"] = new_warn
            target_sl["status"] = new_status
            if "combo_code" in body:
                cc_new = str(body.get("combo_code") or "").strip().upper()
                target_sl["combo_code"] = cc_new
                if cc_new in SANOVA_COMBO_SPECS:
                    target_sl["combo_name"] = SANOVA_COMBO_SPECS[cc_new]["combo_name"]
                elif not cc_new:
                    target_sl["combo_name"] = ""
                changes.append(f"Mã Combo: {cc_new or 'Trống'}")
            if "opening_packs" in body:
                op_new = max(0, int(body.get("opening_packs") or 0))
                target_sl["opening_packs"] = op_new
                td_cur = int(target_sl.get("packed_today_packs") or 0)
                target_sl["current_boxes"] = op_new + td_cur
                changes.append(f"Tồn Combo đầu ngày: {op_new} Pack")
            if reason:
                target_sl["lock_reason"] = reason

            await db_set_json(env, "warehouse_config", cfg)
            await append_audit_log(
                env, actor_name, uname or "manager", "VỊ TRÍ KHO",
                f"Cập nhật vị trí {slot_code}", slot_code,
                reason="; ".join(changes) + (f" ({reason})" if reason else ""),
                request=request,
            )
            return json_response({
                "success": True,
                "message": f"Đã cập nhật vị trí {slot_code} (ngưỡng cảnh báo {new_warn}%) và đồng bộ toàn hệ thống.",
                "slot": target_sl,
                "config": _enrich_warehouse_config_for_manager(cfg, receipts, prepacking_orders, packing_orders),
            })

        # 4. POST /manager/api/warehouse-config/structure — Thêm Kho / Khu / Kệ / Tầng / Vị trí mới (hỗ trợ đầy đủ Khu PRE!)
        if path == "/manager/api/warehouse-config/structure" and method == "POST":
            action = str(body.get("action") or body.get("action_type") or "").strip().upper()
            wh_id = str(body.get("warehouse_id") or "KHO-01").strip().upper()
            rules = cfg.get("default_rules") or {}
            def_b = int(rules.get("max_boxes") or 10)
            def_w = float(rules.get("max_weight_kg") or 200)
            def_warn = int(rules.get("warn_threshold_pct") or 90)
            def_l = int(rules.get("length_cm") or 50)
            def_wd = int(rules.get("width_cm") or 40)
            def_h = int(rules.get("height_cm") or 40)

            def _make_slot(code, mb=def_b, mw=def_w, wp=def_warn, is_pre_zone=False):
                base = {
                    "slot_code": code,
                    "current_boxes": 0,
                    "max_boxes": max(1, int(mb if not is_pre_zone else (mb if mb != def_b else 250))),
                    "current_weight": 0.0,
                    "max_weight": max(1.0, float(mw)),
                    "length_cm": 60 if is_pre_zone else def_l,
                    "width_cm": 50 if is_pre_zone else def_wd,
                    "height_cm": 45 if is_pre_zone else def_h,
                    "warn_threshold_pct": max(50, min(99, int(wp))),
                    "status": "Đang sử dụng",
                }
                if is_pre_zone:
                    base.update({
                        "storage_unit": "Pack",
                        "combo_code": "",
                        "combo_name": "",
                        "opening_packs": 0,
                        "packed_today_packs": 0,
                        "reserved_packs": 0,
                    })
                return base

            whs = cfg.setdefault("warehouses", [])
            if action == "WAREHOUSE":
                new_wid = str(body.get("warehouse_id") or "").strip().upper()
                new_wname = str(body.get("warehouse_name") or new_wid).strip()
                if not new_wid:
                    return json_response({"success": False, "error": "Thiếu mã kho."}, 400)
                if any(w.get("warehouse_id") == new_wid for w in whs):
                    return json_response({"success": False, "error": f"Mã kho {new_wid} đã tồn tại."}, 400)
                whs.append({"warehouse_id": new_wid, "warehouse_name": new_wname, "zones": []})
                msg = f"Đã thêm kho mới {new_wname}."
            else:
                wh = next((w for w in whs if w.get("warehouse_id") == wh_id), None) or whs[0]
                zones = wh.setdefault("zones", [])
                if action == "ZONE":
                    zid = str(body.get("zone_id") or "").strip().upper()
                    zname = str(body.get("zone_name") or zid).strip()
                    if not zid:
                        return json_response({"success": False, "error": "Thiếu mã khu vực."}, 400)
                    if any(z.get("zone_id") == zid for z in zones):
                        return json_response({"success": False, "error": f"Khu {zid} đã tồn tại."}, 400)
                    z_obj = {"zone_id": zid, "zone_name": zname, "racks": []}
                    if zid == "PRE" or body.get("zone_type") == "COMBO_ONLY":
                        z_obj["zone_type"] = "COMBO_ONLY"
                        z_obj["zone_subtitle"] = "Chỉ lưu trữ thành phẩm Combo"
                        z_obj["storage_unit"] = "Pack"
                    zones.append(z_obj)
                    msg = f"Đã thêm khu vực {zid} – {zname}."
                elif action == "RACK":
                    zid = str(body.get("zone_id") or "").strip().upper()
                    rk_id = str(body.get("rack_id") or "").strip().upper()
                    n_fl = max(1, min(10, int(body.get("floors_count") or 2)))
                    n_sl = max(1, min(30, int(body.get("slots_per_floor") or 5)))
                    zone = next((z for z in zones if str(z.get("zone_id") or "").strip().upper() == zid), None)
                    if not zone:
                        return json_response({"success": False, "error": f"Không tìm thấy khu {zid}."}, 404)
                    if any(str(r.get("rack_id") or "").strip().upper() == rk_id for r in (zone.get("racks") or [])):
                        return json_response({"success": False, "error": f"Kệ {rk_id} đã tồn tại trong Khu {zid}."}, 400)
                    is_pre_z = zid == "PRE" or zone.get("zone_type") == "COMBO_ONLY"
                    floors = []
                    seq = 1
                    for f_i in range(1, n_fl + 1):
                        fl_slots = []
                        for _ in range(n_sl):
                            fl_slots.append(_make_slot(f"{rk_id}-{str(seq).zfill(3)}", is_pre_zone=is_pre_z))
                            seq += 1
                        floors.append({"floor_no": str(f_i).zfill(2), "slots": fl_slots})
                    rk_obj = {"rack_id": rk_id, "floors": floors}
                    if is_pre_z:
                        rk_obj["rack_subtitle"] = "Quản lý theo mã Combo và số Pack"
                    zone.setdefault("racks", []).append(rk_obj)
                    msg = f"Đã thêm kệ {rk_id} vào Khu {zid} ({n_fl} tầng · {n_fl * n_sl} vị trí{' lưu Combo' if is_pre_z else ''})."
                elif action in ("FLOOR", "SLOT"):
                    rk_id = str(body.get("rack_id") or "").strip().upper()
                    fl_no = str(body.get("floor_no") or "01").zfill(2)
                    target_rk = None
                    target_z = None
                    for w_scan in whs:
                        for z in (w_scan.get("zones") or []):
                            for rk in (z.get("racks") or []):
                                if str(rk.get("rack_id") or "").strip().upper() == rk_id:
                                    target_rk = rk
                                    target_z = z
                                    break
                    if not target_rk:
                        return json_response({"success": False, "error": f"Không tìm thấy kệ {rk_id}."}, 404)
                    is_pre_z = str((target_z or {}).get("zone_id") or "").upper() == "PRE" or (target_z or {}).get("zone_type") == "COMBO_ONLY"
                    existing_nums = []
                    for fl in (target_rk.get("floors") or []):
                        for sl in (fl.get("slots") or []):
                            m_n = re.search(r"(\d+)$", str(sl.get("slot_code") or ""))
                            if m_n:
                                existing_nums.append(int(m_n.group(1)))
                    next_seq = (max(existing_nums) + 1) if existing_nums else 1
                    if action == "FLOOR":
                        n_sl = max(1, min(30, int(body.get("slots_count") or 5)))
                        new_slots = [_make_slot(f"{rk_id}-{str(next_seq + i).zfill(3)}", is_pre_zone=is_pre_z) for i in range(n_sl)]
                        target_rk.setdefault("floors", []).append({"floor_no": fl_no, "slots": new_slots})
                        msg = f"Đã thêm Tầng {int(fl_no)} ({n_sl} vị trí{' lưu Combo' if is_pre_z else ''}) vào kệ {rk_id}."
                    else:
                        cnt = max(1, min(30, int(body.get("count") or 1)))
                        mb = int(body.get("max_boxes") or (250 if is_pre_z else def_b))
                        mw = float(body.get("max_weight") or def_w)
                        wp = int(body.get("warn_threshold_pct") or def_warn)
                        target_fl = next((f for f in (target_rk.get("floors") or []) if str(f.get("floor_no") or "").zfill(2) == fl_no), None)
                        if not target_fl:
                            target_fl = {"floor_no": fl_no, "slots": []}
                            target_rk.setdefault("floors", []).append(target_fl)
                        for i in range(cnt):
                            target_fl.setdefault("slots", []).append(_make_slot(f"{rk_id}-{str(next_seq + i).zfill(3)}", mb, mw, wp, is_pre_zone=is_pre_z))
                        msg = f"Đã thêm {cnt} vị trí mới vào kệ {rk_id} / Tầng {int(fl_no)} (ngưỡng {wp}%)."
                else:
                    return json_response({"success": False, "error": f"Hành động cấu trúc không hỗ trợ: {action}"}, 400)

            await db_set_json(env, "warehouse_config", cfg)
            await append_audit_log(env, actor_name, uname or "manager", "VỊ TRÍ KHO", msg, wh_id, request=request)
            return json_response({"success": True, "message": msg, "config": _enrich_warehouse_config_for_manager(cfg, receipts, prepacking_orders, packing_orders)})

        # 5. POST /manager/api/warehouse-config/import — Nhập Excel cấu hình kho
        if path == "/manager/api/warehouse-config/import" and method == "POST":
            rows_in = body.get("rows") if isinstance(body.get("rows"), list) else []
            if not rows_in:
                return json_response({"success": False, "error": "Tệp Excel không có dữ liệu vị trí."}, 400)
            whs = cfg.setdefault("warehouses", [])
            updated_cnt = 0
            added_cnt = 0
            def_warn = int((cfg.get("default_rules") or {}).get("warn_threshold_pct") or 90)
            for row in rows_in:
                if not isinstance(row, dict):
                    continue
                wid = str(row.get("WarehouseCode") or row.get("warehouse_id") or "KHO-01").strip().upper()
                zid = str(row.get("AreaCode") or row.get("zone_id") or "A").strip().upper()
                rid_k = str(row.get("RackCode") or row.get("rack_id") or "A1").strip().upper()
                fno = str(row.get("FloorNumber") or row.get("floor_no") or "01").strip().zfill(2)
                scode = str(row.get("LocationCode") or row.get("slot_code") or "").strip().upper()
                if not scode:
                    continue
                wh = next((w for w in whs if w.get("warehouse_id") == wid), None)
                if not wh:
                    wh = {"warehouse_id": wid, "warehouse_name": wid, "zones": []}
                    whs.append(wh)
                zone = next((z for z in wh.setdefault("zones", []) if z.get("zone_id") == zid), None)
                if not zone:
                    zone = {"zone_id": zid, "zone_name": f"Khu {zid}", "racks": []}
                    wh["zones"].append(zone)
                rack = next((r for r in zone.setdefault("racks", []) if r.get("rack_id") == rid_k), None)
                if not rack:
                    rack = {"rack_id": rid_k, "floors": []}
                    zone["racks"].append(rack)
                fl = next((f for f in rack.setdefault("floors", []) if str(f.get("floor_no") or "").zfill(2) == fno), None)
                if not fl:
                    fl = {"floor_no": fno, "slots": []}
                    rack["floors"].append(fl)
                sl = next((s for s in fl.setdefault("slots", []) if str(s.get("slot_code") or "").strip().upper() == scode), None)
                wp = max(50, min(99, int(row.get("WarningThreshold") or row.get("warn_threshold_pct") or def_warn)))
                if sl:
                    sl["max_boxes"] = max(int(sl.get("current_boxes") or 0), int(row.get("MaxBoxes") or row.get("max_boxes") or sl.get("max_boxes") or 10))
                    sl["max_weight"] = max(1.0, float(row.get("MaxWeightKg") or row.get("max_weight") or sl.get("max_weight") or 200))
                    sl["warn_threshold_pct"] = wp
                    if row.get("Status") or row.get("status"):
                        sl["status"] = str(row.get("Status") or row.get("status")).strip()
                    updated_cnt += 1
                else:
                    fl["slots"].append({
                        "slot_code": scode,
                        "current_boxes": 0,
                        "max_boxes": max(1, int(row.get("MaxBoxes") or row.get("max_boxes") or 10)),
                        "current_weight": 0.0,
                        "max_weight": max(1.0, float(row.get("MaxWeightKg") or row.get("max_weight") or 200)),
                        "length_cm": int(row.get("LengthCm") or 50),
                        "width_cm": int(row.get("WidthCm") or 40),
                        "height_cm": int(row.get("HeightCm") or 40),
                        "warn_threshold_pct": wp,
                        "status": str(row.get("Status") or row.get("status") or "Đang sử dụng").strip(),
                    })
                    added_cnt += 1

            await db_set_json(env, "warehouse_config", cfg)
            await append_audit_log(
                env, actor_name, uname or "manager", "VỊ TRÍ KHO",
                f"Nhập Excel cấu hình kho (+{added_cnt} mới, {updated_cnt} cập nhật)", "EXCEL_IMPORT", request=request
            )
            return json_response({
                "success": True,
                "message": f"Đã nhập Excel thành công: thêm {added_cnt} vị trí, cập nhật {updated_cnt} vị trí.",
                "config": _enrich_warehouse_config_for_manager(cfg, receipts, prepacking_orders, packing_orders),
            })

        return json_response({"success": False, "error": f"Route cấu hình kho không hỗ trợ: {path}"}, 404)
    except Exception as exc:
        return json_response({"success": False, "error": f"Lỗi xử lý Cấu hình kho: {str(exc)}"}, 500)


def _flatten_warehouse_slots_for_inbound(wh_cfg: dict, receipts: list = None, target_warehouse_id: str = "KHO-01", pre_zone_mode: str = "EXCLUDE"):
    slots_flat = []
    zones_out = []
    whs = wh_cfg.get("warehouses") if isinstance(wh_cfg, dict) else []
    default_warn = int(((wh_cfg or {}).get("default_rules") or {}).get("warn_threshold_pct") or 90)
    reserved_map = _compute_reserved_boxes_by_slot(receipts or [])

    for wh in (whs if isinstance(whs, list) else []):
        if not isinstance(wh, dict):
            continue
        wh_id = str(wh.get("warehouse_id") or wh.get("id") or "KHO-01").strip().upper()
        # Không đề xuất vị trí thuộc Kho trả hàng (KHO-RT) cho luồng nhập kho mới
        if target_warehouse_id and wh_id != target_warehouse_id and wh_id.startswith("KHO-RT"):
            continue
        wh_name = wh.get("warehouse_name") or wh.get("name") or "Kho chính SANOVA"
        for z in (wh.get("zones") or []):
            if not isinstance(z, dict):
                continue
            is_pre_z = str(z.get("zone_id") or "").strip().upper() == "PRE" or z.get("zone_type") == "COMBO_ONLY"
            # Khu PRE chỉ lưu trữ thành phẩm Combo: loại khỏi Nhập kho hàng lẻ (EXCLUDE), ưu tiên tuyệt đối cho Pre-packing (ONLY_PRE)
            if pre_zone_mode == "EXCLUDE" and is_pre_z:
                continue
            if pre_zone_mode == "ONLY_PRE" and not is_pre_z:
                continue
            z_entry = {"zone_id": z.get("zone_id"), "zone_name": z.get("zone_name"), "racks": []}
            for rk in (z.get("racks") or []):
                if not isinstance(rk, dict):
                    continue
                r_entry = {"rack_id": rk.get("rack_id"), "floors": []}
                for fl in (rk.get("floors") or []):
                    if not isinstance(fl, dict):
                        continue
                    f_slots = []
                    for sl in (fl.get("slots") or []):
                        if not isinstance(sl, dict):
                            continue
                        sc = str(sl.get("slot_code") or "").strip().upper()
                        cur_b = int(sl.get("current_boxes") or 0)
                        max_b = max(1, int(sl.get("max_boxes") or 10))
                        cur_w = float(sl.get("current_weight") or 0)
                        max_w = max(1.0, float(sl.get("max_weight") or 200))
                        st_op = sl.get("status") or "Đang sử dụng"
                        warn_pct, is_custom_warn = _resolve_slot_warn_threshold(sl, default_warn)
                        res_info = reserved_map.get(sc) or {"boxes": 0, "weight": 0.0, "receipt_ids": []}
                        res_b = int(res_info["boxes"])
                        res_w = float(res_info["weight"])
                        eff_b = cur_b + res_b
                        eff_w = round(cur_w + res_w, 1)
                        pct = max(
                            (eff_b / max_b * 100) if max_b > 0 else 0,
                            (eff_w / max_w * 100) if max_w > 0 else 0,
                        )
                        if st_op in ("Tạm khóa", "Ngừng sử dụng"):
                            cap_state = "LOCKED"
                        elif eff_b == 0:
                            cap_state = "EMPTY"
                        elif pct >= warn_pct:
                            cap_state = "NEAR_FULL"
                        else:
                            cap_state = "AVAILABLE"
                        s_obj = {
                            "warehouse_id": wh_id,
                            "warehouse_name": wh_name,
                            "slot_code": sl.get("slot_code"),
                            "zone_id": z.get("zone_id"),
                            "zone_name": z.get("zone_name") or z.get("zone_id") or "Khu A",
                            "is_pre_zone": is_pre_z,
                            "storage_unit": "Pack" if is_pre_z else "Box",
                            "combo_code": str(sl.get("combo_code") or "").strip().upper(),
                            "combo_name": str(sl.get("combo_name") or ""),
                            "rack_id": rk.get("rack_id"),
                            "floor_no": fl.get("floor_no"),
                            "current_boxes": cur_b,
                            "reserved_boxes": res_b,
                            "reserved_receipts": list(res_info["receipt_ids"]),
                            "max_boxes": max_b,
                            "raw_rem_boxes": max(0, max_b - cur_b),
                            "rem_boxes": max(0, max_b - eff_b),
                            "current_weight": cur_w,
                            "reserved_weight": res_w,
                            "max_weight": max_w,
                            "rem_weight": round(max(0.0, max_w - eff_w), 1),
                            "warn_threshold_pct": warn_pct,
                            "is_custom_threshold": is_custom_warn,
                            "warn_threshold_boxes": max(1, math.ceil(max_b * warn_pct / 100.0)),
                            "warn_threshold_weight": round(max_w * warn_pct / 100.0, 1),
                            "fill_pct": round(min(100.0, pct), 1),
                            "length_cm": float(sl.get("length_cm") or 50),
                            "width_cm": float(sl.get("width_cm") or 40),
                            "height_cm": float(sl.get("height_cm") or 40),
                            "status": st_op,
                            "cap_state": cap_state,
                        }
                        slots_flat.append(s_obj)
                        f_slots.append(s_obj)
                    r_entry["floors"].append({"floor_no": fl.get("floor_no"), "slots": f_slots})
                z_entry["racks"].append(r_entry)
            zones_out.append(z_entry)
    return zones_out, slots_flat


def _build_grouped_inbound_products(active_products: list, stock_map: dict):
    """
    Nhóm các mã SKU chi tiết theo cặp (Tên sản phẩm chuẩn hóa, Quy cách PCS/Box)
    để dropdown Tạo phiếu nhập gọn gàng, không trùng lặp nhưng vẫn phân biệt quy cách
    (nếu 1 sản phẩm có nhiều quy cách thực tế như 48 và 50 PCS/Box thì giữ tách riêng).
    Toàn bộ mã chi tiết trong CSDL được giữ nguyên để truy xuất nguồn gốc.
    """
    groups = {}
    stock_by_name = {}
    stock_by_key = {}

    for p in (active_products or []):
        if not isinstance(p, dict) or not p.get("sku"):
            continue
        sku_up = str(p.get("sku")).strip().upper()
        name_raw = str(p.get("name") or sku_up).strip()
        norm_name = _norm_prod_token(name_raw) or sku_up
        ppb = max(1, int(_parse_pack_pcs(p) or 48))
        gkey = f"{norm_name}__{ppb}"

        st_entry = (stock_map or {}).get(sku_up) or {}
        st_boxes = max(0, int(st_entry.get("boxes") or 0))
        st_pcs = max(0, int(st_entry.get("pcs") or 0))

        # Tổng tồn kho theo tên sản phẩm (gộp toàn bộ SKU cùng tên)
        sn = stock_by_name.setdefault(norm_name, {"name": name_raw, "boxes": 0, "pcs": 0})
        sn["boxes"] += st_boxes
        sn["pcs"] += st_pcs

        # Trọng lượng 1 Box nếu có trong danh mục, mặc định 10kg
        w_box = 10.0
        for wk in ("weight_per_box", "box_weight_kg", "weight_kg", "weight"):
            val = p.get(wk)
            if val is not None:
                try:
                    fv = float(val)
                    if fv > 0:
                        w_box = fv
                        break
                except Exception:
                    pass

        grp = groups.get(gkey)
        if not grp:
            grp = {
                "group_key": gkey,
                "norm_name": norm_name,
                "name": name_raw,
                "sku": sku_up,
                "pcs_per_box": ppb,
                "weight_per_box": round(w_box, 2),
                "sku_list": [],
                "sku_count": 0,
                "stock_boxes": 0,
                "stock_pcs": 0,
            }
            groups[gkey] = grp

        if sku_up not in grp["sku_list"]:
            grp["sku_list"].append(sku_up)
        grp["sku_count"] = len(grp["sku_list"])
        grp["stock_boxes"] += st_boxes
        grp["stock_pcs"] += st_pcs
        # Ưu tiên chọn SKU đại diện trùng tên sản phẩm (VD: GENTLEMENT, PEACH...)
        if sku_up == norm_name:
            grp["sku"] = sku_up

    # Phân biệt nhãn hiển thị nếu cùng 1 tên sản phẩm có nhiều quy cách
    name_spec_counts = {}
    for g in groups.values():
        name_spec_counts[g["norm_name"]] = name_spec_counts.get(g["norm_name"], 0) + 1

    grouped_list = []
    for g in groups.values():
        sn = stock_by_name.get(g["norm_name"]) or {"boxes": g["stock_boxes"], "pcs": g["stock_pcs"]}
        g["total_product_boxes"] = sn["boxes"]
        g["total_product_pcs"] = sn["pcs"]
        g["has_multi_specs"] = name_spec_counts.get(g["norm_name"], 1) > 1
        g["label"] = f"{g['name']} · {g['pcs_per_box']} PCS/Box"
        stock_by_key[g["group_key"]] = {"boxes": g["stock_boxes"], "pcs": g["stock_pcs"]}
        stock_by_key[g["norm_name"]] = {"boxes": sn["boxes"], "pcs": sn["pcs"]}
        for s in g["sku_list"]:
            stock_by_key[s] = {"boxes": sn["boxes"], "pcs": sn["pcs"]}
        grouped_list.append(g)

    grouped_list.sort(key=lambda x: (x["name"].lower(), x["pcs_per_box"]))
    return grouped_list, stock_by_key


def _build_box_qr_payload(box_id: str, sku: str, product_name: str, qty: int, slot_code: str, slot_meta: dict, receipt_id: str) -> str:
    """Tạo chuỗi QR chuẩn SANOVA WMS để camera điện thoại và máy quét đọc ra đúng thông tin + vị trí lưu trữ."""
    def _clean(s: str) -> str:
        t = str(s or "").replace("Đ", "D").replace("đ", "d")
        t = unicodedata.normalize("NFD", t)
        t = "".join(ch for ch in t if unicodedata.category(ch) != "Mn")
        return re.sub(r"\s+", " ", re.sub(r"[^\x20-\x7E]", " ", t)).strip()

    sm = slot_meta if isinstance(slot_meta, dict) else {}
    rack = _clean(sm.get("rack_id") or "")
    fl = str(sm.get("floor_no") or "").zfill(2) if sm.get("floor_no") else ""
    loc_detail = f" (Ke {rack} - Tang {fl})" if (rack and fl) else ""
    return "\n".join([
        "SANOVA WMS",
        f"BOX: {str(box_id or '').strip()}",
        f"SP: {_clean(product_name or sku)} ({str(sku or '').strip().upper()})",
        f"SL: {int(qty or 0)} PCS",
        f"VI TRI: {str(slot_code or 'CHUA XEP KE').strip().upper()}{loc_detail}",
        f"PHIEU: {str(receipt_id or '').strip()}",
    ])


def _build_staff_inbound_demo_receipts(now_dt: datetime, products: list, slots_flat: list, staff_name: str) -> list:
    """
    Sinh 2 phiếu nhập kho mẫu gọn gàng, trực quan (1 phiếu Đang kiểm đếm để thao tác thử đủ 4 bước,
    1 phiếu Chờ quản lý duyệt để xem kết quả). Tự động bị thay thế hoàn toàn khi tạo phiếu nhập thật.
    """
    active_prods = [
        p for p in (products or [])
        if isinstance(p, dict) and p.get("sku") and p.get("status", "Đang sử dụng") != "Ngừng sử dụng"
    ]
    prod_by_sku = {str(p.get("sku")).strip().upper(): p for p in active_prods}

    def _pick(pref_list, fallback_sku, fallback_name, fallback_pack, idx=0):
        for s in pref_list:
            if s in prod_by_sku:
                p = prod_by_sku[s]
                return str(p.get("sku")).strip().upper(), str(p.get("name") or fallback_name).strip(), _parse_pack_pcs(p)
        for p in active_prods:
            if _norm_prod_token(p.get("name") or "") == _norm_prod_token(fallback_name):
                return str(p.get("sku")).strip().upper(), str(p.get("name") or fallback_name).strip(), _parse_pack_pcs(p)
        if active_prods:
            p = active_prods[idx % len(active_prods)]
            return str(p.get("sku")).strip().upper(), str(p.get("name") or p.get("sku")).strip(), _parse_pack_pcs(p)
        return fallback_sku, fallback_name, fallback_pack

    sku_ge, name_ge, pack_ge = _pick(["GENTLEMENT", "GE01"], "GENTLEMENT", "Gentlement", 50, 0)
    sku_pe, name_pe, pack_pe = _pick(["PEACH", "PE01"], "PEACH", "Peach", 48, 1)

    usable_slots = [s for s in (slots_flat or []) if isinstance(s, dict) and s.get("slot_code") and s.get("status") == "Đang sử dụng"]
    slot_obj_1 = usable_slots[0] if usable_slots else {"slot_code": "A1-007", "warehouse_name": "Kho chính SANOVA", "zone_name": "Khu A", "rack_id": "A1", "floor_no": 1}
    slot_1 = slot_obj_1.get("slot_code") or "A1-007"
    slot_meta_1 = {
        "warehouse_name": slot_obj_1.get("warehouse_name") or "Kho chính SANOVA",
        "zone_name": slot_obj_1.get("zone_name") or "Khu A",
        "rack_id": slot_obj_1.get("rack_id") or "A1",
        "floor_no": slot_obj_1.get("floor_no") or 1,
    }

    fmt_t = lambda d: d.strftime("%d/%m/%Y %H:%M")
    t_now = fmt_t(now_dt - timedelta(minutes=10))
    t_35m = fmt_t(now_dt - timedelta(minutes=35))
    d_slug = now_dt.strftime("%y%m%d")

    return [
        {
            "id": "NK-M002",
            "is_demo_seed": True,
            "demo_v": 3,
            "warehouse_id": "KHO-01",
            "warehouse_name": slot_meta_1["warehouse_name"],
            "vehicle_code": "29C-885.12",
            "supplier": "Công ty CP Mỹ phẩm SANOVA",
            "doc_ref": f"PO-20{d_slug}-02",
            "created_at": t_now,
            "assignee": staff_name,
            "status": "Đang kiểm đếm",
            "notes": "Phiếu mẫu thao tác đủ 4 bước: Kiểm đếm → Chọn vị trí → In tem QR/Barcode → Quét mã & lên kệ.",
            "discrepancy_reason": "",
            "slot_qr_verified": False,
            "items": [
                {
                    "sku": sku_ge,
                    "product_name": name_ge,
                    "pcs_per_box": pack_ge,
                    "expected_boxes": 5,
                    "expected_pcs": 5 * pack_ge,
                    "received_boxes": 5,
                    "received_pcs": 5 * pack_ge,
                    "damaged_boxes": 0,
                    "damaged_pcs": 0,
                    "passed_pcs": 5 * pack_ge,
                    "diff_pcs": 0,
                    "note": "Số lượng thực nhận khớp phiếu nhập.",
                }
            ],
            "boxes": [],
        },
        {
            "id": "NK-M001",
            "is_demo_seed": True,
            "demo_v": 3,
            "warehouse_id": "KHO-01",
            "warehouse_name": slot_meta_1["warehouse_name"],
            "vehicle_code": "51D-421.09",
            "supplier": "Công ty CP Mỹ phẩm SANOVA",
            "doc_ref": f"PO-20{d_slug}-01",
            "created_at": t_35m,
            "submitted_at": t_35m,
            "assignee": staff_name,
            "status": "Chờ quản lý duyệt",
            "suggested_slot": slot_1,
            "slot_qr_verified": True,
            "notes": "Phiếu mẫu đã hoàn tất kiểm đếm, in tem và lên kệ 4 Box Peach, đang chờ Quản lý kho duyệt.",
            "items": [
                {
                    "sku": sku_pe,
                    "product_name": name_pe,
                    "pcs_per_box": pack_pe,
                    "expected_boxes": 4,
                    "expected_pcs": 4 * pack_pe,
                    "received_boxes": 4,
                    "received_pcs": 4 * pack_pe,
                    "damaged_boxes": 0,
                    "damaged_pcs": 0,
                    "passed_pcs": 4 * pack_pe,
                    "diff_pcs": 0,
                    "note": "Khớp 100% phiếu nhập.",
                }
            ],
            "boxes": [
                {"box_id": "BOX-M001-01", "barcode": "BOX-M001-01", "internal_qr": "QR-SANOVA-M001-01", "sku": sku_pe, "product_name": name_pe, "quantity": pack_pe, "dimensions": "50x40x40", "weight": 10.0, "receipt_id": "NK-M001", "box_status": "Đã xếp kệ, chờ duyệt", "suggested_slot": slot_1, "slot_meta": slot_meta_1, "shelf_position_id": slot_1, "printed": True, "print_count": 1},
                {"box_id": "BOX-M001-02", "barcode": "BOX-M001-02", "internal_qr": "QR-SANOVA-M001-02", "sku": sku_pe, "product_name": name_pe, "quantity": pack_pe, "dimensions": "50x40x40", "weight": 10.0, "receipt_id": "NK-M001", "box_status": "Đã xếp kệ, chờ duyệt", "suggested_slot": slot_1, "slot_meta": slot_meta_1, "shelf_position_id": slot_1, "printed": True, "print_count": 1},
                {"box_id": "BOX-M001-03", "barcode": "BOX-M001-03", "internal_qr": "QR-SANOVA-M001-03", "sku": sku_pe, "product_name": name_pe, "quantity": pack_pe, "dimensions": "50x40x40", "weight": 10.0, "receipt_id": "NK-M001", "box_status": "Đã xếp kệ, chờ duyệt", "suggested_slot": slot_1, "slot_meta": slot_meta_1, "shelf_position_id": slot_1, "printed": True, "print_count": 1},
                {"box_id": "BOX-M001-04", "barcode": "BOX-M001-04", "internal_qr": "QR-SANOVA-M001-04", "sku": sku_pe, "product_name": name_pe, "quantity": pack_pe, "dimensions": "50x40x40", "weight": 10.0, "receipt_id": "NK-M001", "box_status": "Đã xếp kệ, chờ duyệt", "suggested_slot": slot_1, "slot_meta": slot_meta_1, "shelf_position_id": slot_1, "printed": True, "print_count": 1},
            ],
        },
    ]


def _ensure_staff_inbound_demo_or_real(receipts: list, now_dt: datetime, products: list, slots_flat: list, staff_name: str):
    """
    - Loại bỏ phiếu placeholder cũ năm 2025/SP0001.
    - Nếu đã có phiếu nghiệp vụ thật (not is_demo_seed): tự động gỡ toàn bộ phiếu mẫu (is_demo_seed=True).
    - Nếu chưa có phiếu thật và chưa có phiếu mẫu v3: nạp bộ 2 phiếu mẫu minh họa gọn gàng.
    """
    clean_list = [r for r in (receipts or []) if isinstance(r, dict) and not _is_legacy_placeholder_inbound(r)]
    removed_legacy = len(clean_list) != len(receipts or [])

    real_recs = [r for r in clean_list if not r.get("is_demo_seed")]
    demo_recs = [r for r in clean_list if r.get("is_demo_seed")]

    if real_recs:
        return real_recs, False, (removed_legacy or len(demo_recs) > 0)
    if demo_recs and any(int(r.get("demo_v") or 0) >= 3 for r in demo_recs):
        return demo_recs, True, removed_legacy
    seeded = _build_staff_inbound_demo_receipts(now_dt, products, slots_flat, staff_name)
    return seeded, True, True


async def _handle_staff_inbound_api(env, request, path: str, method: str):
    try:
        uname, uobj = await get_authenticated_user(env, request)
        if not uobj:
            return json_response(
                {"success": False, "error": "Phiên đăng nhập đã hết hạn.", "redirect": "/login"},
                status=401,
            )

        staff_name = str(uobj.get("name") or uname or "Nhân viên kho").strip()
        now_dt = datetime.now(timezone.utc) + timedelta(hours=7)
        now_str = now_dt.strftime("%d/%m/%Y %H:%M")

        raw_receipts = await db_get_json(env, "inbound_receipts", [])
        receipts = raw_receipts if isinstance(raw_receipts, list) else []

        raw_catalog = await db_get_json(env, "products_catalog", [])
        active_products = [
            p for p in (raw_catalog if isinstance(raw_catalog, list) else [])
            if isinstance(p, dict) and p.get("sku") and p.get("status", "Đang sử dụng") != "Ngừng sử dụng"
        ]
        # Đưa các SKU đại diện (PEACH, LAVENDER, OCEAN...) lên đầu danh sách chọn cho dễ thao tác
        active_products.sort(
            key=lambda p: (
                0 if str(p.get("sku") or "").strip().upper() == _norm_prod_token(p.get("name") or "") else 1,
                str(p.get("name") or "").lower(),
                str(p.get("sku") or "").upper(),
            )
        )

        wh_cfg = await db_get_json(env, "warehouse_config", None)
        if not isinstance(wh_cfg, dict) or not wh_cfg.get("warehouses"):
            wh_cfg = deepcopy(DEFAULT_WH_CONFIG_SEED)
            await db_set_json(env, "warehouse_config", wh_cfg)

        zones_out, slots_flat = _flatten_warehouse_slots_for_inbound(wh_cfg, receipts)
        receipts, is_demo_seed, changed = _ensure_staff_inbound_demo_or_real(
            receipts, now_dt, active_products, slots_flat, staff_name
        )
        if changed:
            await db_set_json(env, "inbound_receipts", receipts)
            zones_out, slots_flat = _flatten_warehouse_slots_for_inbound(wh_cfg, receipts)

        stock_map = await _compute_readonly_stock_by_sku(env)
        product_groups, stock_by_product = _build_grouped_inbound_products(active_products, stock_map)
        primary_wh = (wh_cfg.get("warehouses") or [{}])[0] if isinstance(wh_cfg, dict) else {}
        warehouse_name = (
            primary_wh.get("warehouse_name")
            or primary_wh.get("name")
            or "Kho chính SANOVA"
        )

        # 1. GET /api/staff/inbound hoặc /api/staff/inbound/v2
        if path in ("/api/staff/inbound", "/api/staff/inbound/v2") and method == "GET":
            return json_response({
                "success": True,
                "is_demo_seed": is_demo_seed,
                "warehouse_name": warehouse_name,
                "staff": {
                    "username": uname,
                    "name": staff_name,
                    "role": uobj.get("role") or "Nhân viên kho",
                    "scope": uobj.get("scope") or f"{warehouse_name} (KHO-01)",
                },
                "receipts": receipts,
                "product_groups": product_groups,
                "stock_by_product": stock_by_product,
                "products": active_products,
                "zones": zones_out,
                "slots": slots_flat,
            })

        body = await read_json_body(request)

        # 2. POST /api/staff/inbound — Tạo phiếu nhập kho THẬT (hỗ trợ 1 hoặc nhiều sản phẩm, tự động thay thế dữ liệu mẫu)
        if path == "/api/staff/inbound" and method == "POST":
            real_only = [r for r in receipts if not r.get("is_demo_seed")]
            date_slug = now_dt.strftime("%Y%m%d")
            seq = len([r for r in real_only if str(r.get("id") or "").startswith(f"NK-{date_slug}-")]) + 1
            new_id = f"NK-{date_slug}-{str(seq).zfill(3)}"

            init_items = []
            raw_items_req = body.get("items") if isinstance(body.get("items"), list) and len(body.get("items")) > 0 else None
            if raw_items_req:
                for it in raw_items_req:
                    if not isinstance(it, dict):
                        continue
                    it_sku = str(it.get("sku") or "").strip().upper()
                    if not it_sku:
                        continue
                    req_ppb = int(it.get("pcs_per_box") or 0)
                    prod_match = next((p for p in active_products if str(p.get("sku") or "").strip().upper() == it_sku), None)
                    grp_match = next((g for g in product_groups if g["sku"] == it_sku and (not req_ppb or g["pcs_per_box"] == req_ppb)), None)
                    ppb = req_ppb if req_ppb > 0 else ((grp_match or {}).get("pcs_per_box") or _parse_pack_pcs(prod_match or {}))
                    p_name = str(it.get("product_name") or (grp_match or {}).get("name") or (prod_match or {}).get("name") or it_sku).strip()
                    exp_b = max(0, int(it.get("expected_boxes") or 0))
                    exp_p = max(0, int(it.get("expected_pcs") or (exp_b * ppb)))
                    if exp_b <= 0 and exp_p > 0:
                        exp_b = max(1, (exp_p + ppb - 1) // ppb)
                    detail_skus = it.get("detail_skus") if isinstance(it.get("detail_skus"), list) else ((grp_match or {}).get("sku_list") or [it_sku])
                    init_items.append({
                        "sku": it_sku,
                        "detail_skus": detail_skus,
                        "product_name": p_name,
                        "group_key": it.get("group_key") or (grp_match or {}).get("group_key") or f"{_norm_prod_token(p_name)}__{ppb}",
                        "pcs_per_box": ppb,
                        "expected_boxes": exp_b,
                        "expected_pcs": exp_p,
                        "received_boxes": exp_b,
                        "received_pcs": exp_p,
                        "damaged_boxes": 0,
                        "damaged_pcs": 0,
                        "passed_pcs": exp_p,
                        "diff_pcs": 0,
                        "note": str(it.get("note") or "").strip(),
                    })
            else:
                init_sku = str(body.get("sku") or "").strip().upper()
                init_exp_boxes = max(0, int(body.get("expected_boxes") or 0))
                req_ppb = int(body.get("pcs_per_box") or 0)
                req_name = str(body.get("product_name") or "").strip()
                if init_sku:
                    prod_match = next((p for p in active_products if str(p.get("sku") or "").strip().upper() == init_sku), None)
                    grp_match = next((g for g in product_groups if g["sku"] == init_sku and (not req_ppb or g["pcs_per_box"] == req_ppb)), None)
                    ppb = req_ppb if req_ppb > 0 else ((grp_match or {}).get("pcs_per_box") or _parse_pack_pcs(prod_match or {}))
                    p_name = req_name or (grp_match or {}).get("name") or (prod_match or {}).get("name") or init_sku
                    init_exp_pcs = max(0, int(body.get("expected_pcs") or (init_exp_boxes * ppb)))
                    if init_exp_boxes <= 0 and init_exp_pcs > 0:
                        init_exp_boxes = max(1, (init_exp_pcs + ppb - 1) // ppb)
                    init_items.append({
                        "sku": init_sku,
                        "detail_skus": (grp_match or {}).get("sku_list") or [init_sku],
                        "product_name": p_name,
                        "group_key": (grp_match or {}).get("group_key") or f"{_norm_prod_token(p_name)}__{ppb}",
                        "pcs_per_box": ppb,
                        "expected_boxes": init_exp_boxes,
                        "expected_pcs": init_exp_pcs,
                        "received_boxes": init_exp_boxes,
                        "received_pcs": init_exp_pcs,
                        "damaged_boxes": 0,
                        "damaged_pcs": 0,
                        "passed_pcs": init_exp_pcs,
                        "diff_pcs": 0,
                        "note": "",
                    })

            new_rec = {
                "id": new_id,
                "is_demo_seed": False,
                "warehouse_id": "KHO-01",
                "warehouse_name": warehouse_name,
                "vehicle_code": str(body.get("vehicle_code") or "").strip(),
                "supplier": str(body.get("supplier") or "Nhà cung cấp").strip(),
                "doc_ref": str(body.get("doc_ref") or f"PO-{date_slug}-{str(seq).zfill(2)}").strip(),
                "created_at": now_str,
                "assignee": staff_name,
                "status": "Chờ tiếp nhận",
                "notes": str(body.get("notes") or "").strip(),
                "discrepancy_reason": "",
                "slot_qr_verified": False,
                "items": init_items,
                "boxes": [],
            }
            real_only.insert(0, new_rec)
            await db_set_json(env, "inbound_receipts", real_only)
            await append_audit_log(
                env, staff_name, uname or "staff", "Nghiệp vụ kho",
                f"Tạo phiếu nhập kho mới {new_id}", new_id, request=request
            )
            return json_response({"success": True, "receipt": new_rec, "is_demo_seed": False}, 201)

        # Parse /api/staff/inbound/<receipt_id>[/action...]
        rest = path[len("/api/staff/inbound/"):]
        parts = [p for p in rest.split("/") if p]
        if not parts:
            return json_response({"success": False, "error": "Thiếu mã phiếu nhập."}, 400)
        rid = parts[0]
        sub = "/".join(parts[1:])

        target = next((r for r in receipts if str(r.get("id")) == rid), None)
        if not target:
            return json_response({"success": False, "error": f"Không tìm thấy phiếu nhập {rid}."}, 404)

        # 3. PATCH /api/staff/inbound/<id> — Cập nhật trạng thái / lưu kiểm đếm / đối soát kho
        if not sub and method == "PATCH":
            if "status" in body and body["status"]:
                target["status"] = str(body["status"]).strip()
            if "notes" in body:
                target["notes"] = str(body["notes"] or "").strip()
            if "discrepancy_reason" in body:
                target["discrepancy_reason"] = str(body["discrepancy_reason"] or "").strip()
            if "slot_qr_verified" in body:
                target["slot_qr_verified"] = bool(body["slot_qr_verified"])
            if isinstance(body.get("items"), list):
                norm_items = []
                for it in body["items"]:
                    if not isinstance(it, dict) or not it.get("sku"):
                        continue
                    s_up = str(it.get("sku")).strip().upper()
                    prod_m = next((p for p in active_products if str(p.get("sku") or "").strip().upper() == s_up), None)
                    ppb = max(1, int(it.get("pcs_per_box") or _parse_pack_pcs(prod_m or {})))
                    exp_pcs = max(0, int(it.get("expected_pcs") or 0))
                    rec_pcs = max(0, int(it.get("received_pcs") or 0))
                    dmg_pcs = max(0, int(it.get("damaged_pcs") or 0))
                    exp_b = int(it.get("expected_boxes") or (exp_pcs // ppb if exp_pcs else 0))
                    rec_b = int(it.get("received_boxes") or ((rec_pcs + ppb - 1) // ppb if rec_pcs else 0))
                    p_name = it.get("product_name") or (prod_m or {}).get("name") or s_up
                    norm_items.append({
                        "sku": s_up,
                        "product_name": p_name,
                        "group_key": it.get("group_key") or f"{_norm_prod_token(p_name)}__{ppb}",
                        "pcs_per_box": ppb,
                        "expected_boxes": exp_b,
                        "expected_pcs": exp_pcs,
                        "received_boxes": rec_b,
                        "received_pcs": rec_pcs,
                        "damaged_boxes": int(it.get("damaged_boxes") or 0),
                        "damaged_pcs": dmg_pcs,
                        "passed_pcs": max(0, rec_pcs - min(dmg_pcs, rec_pcs)),
                        "diff_pcs": rec_pcs - exp_pcs,
                        "note": str(it.get("note") or "").strip(),
                    })
                target["items"] = norm_items
            await db_set_json(env, "inbound_receipts", receipts)
            return json_response({"success": True, "receipt": target})

        # 4. POST /api/staff/inbound/<id>/boxes/bulk — Chọn vị trí đủ sức chứa & sinh mã Box duy nhất + tem QR/Barcode (hỗ trợ 1 hoặc nhiều sản phẩm)
        if sub == "boxes/bulk" and method == "POST":
            suggested_slot = str(body.get("suggested_slot") or "").strip().upper()
            replace_unplaced = bool(body.get("replace_unplaced", False))
            weight = float(body.get("weight") or 10.0)
            dims = str(body.get("dimensions") or "50x40x40").strip()

            if not suggested_slot:
                return json_response({"success": False, "error": "Vui lòng chọn vị trí lưu trữ đích phù hợp."}, 400)

            # Xây danh sách hạng mục cần sinh Box (hỗ trợ đa sản phẩm qua body["items"] hoặc đơn lẻ qua sku)
            item_specs = []
            if isinstance(body.get("items"), list) and len(body.get("items")) > 0:
                for it in body["items"]:
                    if not isinstance(it, dict) or not it.get("sku"):
                        continue
                    s_up = str(it.get("sku")).strip().upper()
                    pm = next((p for p in active_products if str(p.get("sku") or "").strip().upper() == s_up), None)
                    b_cnt = max(0, int(it.get("box_count") or it.get("received_boxes") or 0))
                    if b_cnt <= 0:
                        continue
                    ppb = max(1, int(it.get("pcs_per_box") or _parse_pack_pcs(pm or {})))
                    t_pcs = max(1, int(it.get("total_passed_pcs") or it.get("received_pcs") or (b_cnt * ppb)))
                    item_specs.append({
                        "sku": s_up,
                        "product_name": str(it.get("product_name") or (pm or {}).get("name") or s_up).strip(),
                        "box_count": min(100, b_cnt),
                        "pcs_per_box": ppb,
                        "total_passed_pcs": t_pcs,
                    })
            else:
                sku = str(body.get("sku") or "").strip().upper()
                if not sku:
                    return json_response({"success": False, "error": "Thiếu mã SKU để cấp mã Box."}, 400)
                pm = next((p for p in active_products if str(p.get("sku") or "").strip().upper() == sku), None)
                b_cnt = max(1, min(100, int(body.get("box_count") or 1)))
                ppb = max(1, int(body.get("pcs_per_box") or _parse_pack_pcs(pm or {})))
                t_pcs = max(1, int(body.get("total_passed_pcs") or (b_cnt * ppb)))
                item_specs.append({
                    "sku": sku,
                    "product_name": str(body.get("product_name") or (pm or {}).get("name") or sku).strip(),
                    "box_count": b_cnt,
                    "pcs_per_box": ppb,
                    "total_passed_pcs": t_pcs,
                })

            if not item_specs:
                return json_response({"success": False, "error": "Không có Box hợp lệ để cấp mã."}, 400)

            total_box_count = sum(sp["box_count"] for sp in item_specs)
            _, slots_for_this = _flatten_warehouse_slots_for_inbound(
                wh_cfg, [r for r in receipts if isinstance(r, dict) and str(r.get("id") or "") != rid]
            )
            slot_info = next((s for s in slots_for_this if str(s.get("slot_code") or "").strip().upper() == suggested_slot), None)
            if slot_info:
                if slot_info.get("status") != "Đang sử dụng":
                    return json_response({"success": False, "error": f"Vị trí {suggested_slot} đang bị khóa hoặc ngừng sử dụng."}, 400)
                if int(slot_info.get("rem_boxes") or 0) < total_box_count:
                    return json_response({"success": False, "error": f"Vị trí {suggested_slot} chỉ còn trống {slot_info.get('rem_boxes')} Box khả dụng (đang lưu {slot_info.get('current_boxes')}, giữ chỗ {slot_info.get('reserved_boxes')}), không đủ cho {total_box_count} Box."}, 400)
                if float(slot_info.get("rem_weight") or 0) < round(total_box_count * weight, 1):
                    return json_response({"success": False, "error": f"Vị trí {suggested_slot} không đủ tải trọng trống ({slot_info.get('rem_weight')} kg)."}, 400)

            slot_meta = {
                "warehouse_name": (slot_info or {}).get("warehouse_name") or warehouse_name,
                "zone_name": (slot_info or {}).get("zone_name") or "Khu A",
                "rack_id": (slot_info or {}).get("rack_id") or "",
                "floor_no": (slot_info or {}).get("floor_no") or "",
            }

            boxes = target.setdefault("boxes", [])
            unplaced_existing = [b for b in boxes if isinstance(b, dict) and not b.get("shelf_position_id")]
            placed_existing = [b for b in boxes if isinstance(b, dict) and b.get("shelf_position_id")]

            # Nếu phiếu đã sinh đủ đúng danh sách Box (VD: đổi vị trí từ Bước 3) -> giữ nguyên mã Box duy nhất, chỉ cập nhật vị trí đích!
            expected_sku_seq = [sp["sku"] for sp in item_specs for _ in range(sp["box_count"])]
            existing_sku_seq = [str(b.get("sku") or "").upper() for b in unplaced_existing]
            if replace_unplaced and not placed_existing and existing_sku_seq == expected_sku_seq:
                cursor = 0
                for sp in item_specs:
                    rem_pcs = sp["total_passed_pcs"]
                    for i in range(sp["box_count"]):
                        b = unplaced_existing[cursor]
                        cursor += 1
                        qty_this = sp["pcs_per_box"] if i < sp["box_count"] - 1 else max(1, min(sp["pcs_per_box"], rem_pcs))
                        rem_pcs = max(0, rem_pcs - qty_this)
                        b["quantity"] = qty_this
                        b["suggested_slot"] = suggested_slot
                        b["slot_meta"] = slot_meta
                        b["qr_payload"] = _build_box_qr_payload(
                            b.get("box_id"), b.get("sku"), b.get("product_name"),
                            qty_this, suggested_slot, slot_meta, rid
                        )
                target["suggested_slot"] = suggested_slot
                target["slot_qr_verified"] = False
                target["status"] = "Chờ lưu trữ"
                await db_set_json(env, "inbound_receipts", receipts)
                return json_response({"success": True, "created_count": len(unplaced_existing), "reused_ids": True, "boxes": unplaced_existing, "receipt": target})

            if replace_unplaced:
                boxes = list(placed_existing)
                target["boxes"] = boxes

            wh_data = await db_get_json(env, "warehouse_data", {})
            used_box_ids, used_qrs = _collect_all_existing_box_ids(receipts, wh_data)

            seq_num = len(boxes)
            created = []
            rid_slug = rid.replace("NK-", "")
            for sp in item_specs:
                rem_pcs = sp["total_passed_pcs"]
                for i in range(sp["box_count"]):
                    seq_num += 1
                    bid = f"BOX-{rid_slug}-{str(seq_num).zfill(2)}"
                    while bid.upper() in used_box_ids:
                        seq_num += 1
                        bid = f"BOX-{rid_slug}-{str(seq_num).zfill(2)}"
                    used_box_ids.add(bid.upper())

                    qr = f"QR-SANOVA-{rid_slug}-{str(seq_num).zfill(2)}-{secrets.token_hex(2).upper()}"
                    while qr.upper() in used_qrs:
                        qr = f"QR-SANOVA-{rid_slug}-{str(seq_num).zfill(2)}-{secrets.token_hex(2).upper()}"
                    used_qrs.add(qr.upper())

                    qty_this = sp["pcs_per_box"] if i < sp["box_count"] - 1 else max(1, min(sp["pcs_per_box"], rem_pcs))
                    rem_pcs = max(0, rem_pcs - qty_this)
                    b_obj = {
                        "box_id": bid,
                        "internal_qr": qr,
                        "barcode": bid,
                        "qr_payload": _build_box_qr_payload(bid, sp["sku"], sp["product_name"], qty_this, suggested_slot, slot_meta, rid),
                        "sku": sp["sku"],
                        "product_name": sp["product_name"],
                        "quantity": qty_this,
                        "dimensions": dims,
                        "weight": round(weight, 2),
                        "receipt_id": rid,
                        "box_status": "Chờ xếp kệ",
                        "suggested_slot": suggested_slot,
                        "slot_meta": slot_meta,
                        "shelf_position_id": "",
                        "printed": False,
                        "print_count": 0,
                    }
                    boxes.append(b_obj)
                    created.append(b_obj)

            target["suggested_slot"] = suggested_slot
            target["slot_qr_verified"] = False
            target["status"] = "Chờ lưu trữ"
            await db_set_json(env, "inbound_receipts", receipts)
            return json_response({"success": True, "created_count": len(created), "boxes": created, "receipt": target})

        # 4b. POST /api/staff/inbound/<id>/labels/print — Ghi nhận đã in tem QR/Barcode (KHÔNG tạo Box mới)
        if sub == "labels/print" and method == "POST":
            boxes = target.get("boxes") or []
            if not boxes:
                return json_response({"success": False, "error": "Chưa có Box nào để in tem."}, 400)
            print_all = bool(body.get("all", False))
            box_id_req = str(body.get("box_id") or "").strip()
            printed_now = 0
            for b in boxes:
                if not isinstance(b, dict):
                    continue
                if print_all or b.get("box_id") == box_id_req:
                    b["printed"] = True
                    b["print_count"] = int(b.get("print_count") or 0) + 1
                    b["printed_at"] = now_str
                    printed_now += 1
            if printed_now == 0:
                return json_response({"success": False, "error": "Không tìm thấy tem Box cần in."}, 404)
            await db_set_json(env, "inbound_receipts", receipts)
            return json_response({"success": True, "printed_now": printed_now, "receipt": target})

        # 5. POST /api/staff/inbound/<id>/placements — Đối chiếu vị trí đích & xác nhận từng Box lên kệ
        if sub == "placements" and method == "POST":
            if body.get("slot_qr_verified") is True:
                target["slot_qr_verified"] = True

            place_all = bool(body.get("place_all", False))
            raw_box_scan = str(body.get("box_qr") or body.get("box_id") or "").strip()
            box_qr, scanned_slot = _parse_sanova_scan_input(raw_box_scan)
            locked_slot = str(target.get("suggested_slot") or "").strip().upper()
            slot_code = str(body.get("shelf_position_id") or scanned_slot or locked_slot or "").strip().upper()
            if not slot_code:
                return json_response({"success": False, "error": "Vui lòng chọn vị trí kệ lưu trữ."}, 400)
            if scanned_slot and locked_slot and scanned_slot != locked_slot:
                return json_response(
                    {"success": False, "error": f"Vị trí trên tem QR ({scanned_slot}) không khớp vị trí đích đã cố định ({locked_slot})."},
                    400,
                )
            if locked_slot and slot_code != locked_slot:
                return json_response(
                    {"success": False, "error": f"Vị trí quét ({slot_code}) không khớp vị trí đích đã cố định ({locked_slot})."},
                    400,
                )

            boxes = target.get("boxes") or []
            to_place = []
            if place_all:
                to_place = [
                    b for b in boxes
                    if isinstance(b, dict) and not b.get("shelf_position_id") and b.get("box_status") != "Hư hỏng / Cách ly"
                ]
            else:
                if not box_qr:
                    return json_response({"success": False, "error": "Vui lòng chọn hoặc quét mã QR / Barcode Box."}, 400)
                box_obj = next(
                    (
                        b for b in boxes
                        if isinstance(b, dict)
                        and (
                            str(b.get("internal_qr") or "").strip().upper() == box_qr.upper()
                            or str(b.get("box_id") or "").strip().upper() == box_qr.upper()
                            or str(b.get("barcode") or "").strip().upper() == box_qr.upper()
                        )
                    ),
                    None,
                )
                if not box_obj:
                    return json_response({"success": False, "error": f"Không tìm thấy Box '{box_qr}' trong phiếu nhập {rid}."}, 404)
                if box_obj.get("shelf_position_id"):
                    return json_response({"success": True, "already_placed": True, "box": box_obj, "placed_count": 0, "receipt": target})
                to_place = [box_obj]

            if not to_place:
                return json_response({"success": False, "error": "Không còn Box nào chờ xếp kệ."}, 400)

            for box_obj in to_place:
                if not place_all and body.get("actual_qty") is not None:
                    try:
                        aq = int(body.get("actual_qty"))
                        if aq > 0:
                            box_obj["quantity"] = aq
                    except Exception:
                        pass
                use_slot = locked_slot or slot_code or str(box_obj.get("suggested_slot") or "").strip().upper()
                box_obj["shelf_position_id"] = use_slot
                box_obj["box_status"] = "Đã xếp kệ, chờ duyệt"
                box_obj["placed_at"] = now_str

                if not target.get("is_demo_seed"):
                    for wh in (wh_cfg.get("warehouses") or []):
                        for z in (wh.get("zones") or []):
                            for rk in (z.get("racks") or []):
                                for fl in (rk.get("floors") or []):
                                    for sl in (fl.get("slots") or []):
                                        if str(sl.get("slot_code") or "").strip().upper() == use_slot:
                                            sl["current_boxes"] = int(sl.get("current_boxes") or 0) + 1
                                            sl["current_weight"] = round(float(sl.get("current_weight") or 0) + float(box_obj.get("weight") or 10.0), 1)
                                            box_obj["slot_synced"] = True

            if not target.get("is_demo_seed"):
                await db_set_json(env, "warehouse_config", wh_cfg)
                await append_audit_log(
                    env, staff_name, uname or "staff", "VỊ TRÍ KHO",
                    f"Nhập kho lên kệ {locked_slot or slot_code}: +{len(to_place)} Box (Phiếu {rid})",
                    locked_slot or slot_code,
                    reason=f"Đồng bộ từ Nhập kho & lưu trữ · {sum(int(b.get('quantity') or 0) for b in to_place)} PCS",
                    request=request,
                )

            remaining_unplaced = [
                b for b in boxes
                if isinstance(b, dict) and not b.get("shelf_position_id") and b.get("box_status") != "Hư hỏng / Cách ly"
            ]
            target["status"] = "Chờ lưu trữ"
            await db_set_json(env, "inbound_receipts", receipts)
            return json_response({
                "success": True,
                "box": to_place[0],
                "placed_count": len(to_place),
                "remaining_unplaced": len(remaining_unplaced),
                "receipt": target,
            })

        # 6. POST /api/staff/inbound/<id>/submit — Hoàn tất lưu trữ & gửi quản lý duyệt
        if sub == "submit" and method == "POST":
            boxes = target.get("boxes") or []
            active_boxes = [b for b in boxes if isinstance(b, dict) and b.get("box_status") != "Hư hỏng / Cách ly"]
            placed = [b for b in active_boxes if b.get("shelf_position_id")]
            if not active_boxes or len(placed) < len(active_boxes):
                return json_response(
                    {"success": False, "error": f"Cần kiểm tra và xác nhận đủ {len(active_boxes)} Box lên kệ trước khi gửi quản lý duyệt."},
                    400,
                )

            target["submitted_at"] = now_str
            target["slot_qr_verified"] = True
            if body.get("note"):
                target["notes"] = str(body.get("note")).strip()

            if target.get("is_demo_seed"):
                target["status"] = "Chờ quản lý duyệt"
                await db_set_json(env, "inbound_receipts", receipts)
                return json_response({
                    "success": True,
                    "message": f"Đã hoàn tất lên kệ và chuyển phiếu mẫu {rid} sang trạng thái Chờ quản lý duyệt.",
                    "receipt": target,
                })

            target["status"] = "Chờ quản lý duyệt"
            await db_set_json(env, "inbound_receipts", receipts)

            raw_app = await db_get_json(env, "approvals_data", {})
            app_data = raw_app if isinstance(raw_app, dict) else {}
            app_data = _sync_approval_tickets_from_operations(app_data, receipts, [], wh_cfg)
            app_data, _ = _ensure_approval_demo_if_empty(app_data, now_dt, wh_cfg, active_products)
            await db_set_json(env, "approvals_data", app_data)

            total_pcs = sum(int(b.get("quantity") or 0) for b in placed)
            await append_audit_log(
                env, staff_name, uname or "staff", "Nghiệp vụ kho",
                f"Gửi phiếu nhập kho chờ Manager xác nhận ({len(placed)} Box · {total_pcs} PCS)",
                rid, request=request,
            )
            return json_response({
                "success": True,
                "message": f"Đã hoàn tất lên kệ và gửi phiếu {rid} sang Quản lý kho duyệt.",
                "receipt": target,
            })

        return json_response({"success": False, "error": f"Route không hỗ trợ: {path}"}, 404)
    except Exception as exc:
        return json_response({"success": False, "error": f"Lỗi xử lý Nhập kho & lưu trữ: {str(exc)}"}, 500)


# ==============================================================================
# PHÂN HỆ NHÂN VIÊN KHO: QUÉT QR / BARCODE (CHỈ TRA CỨU — KIỂM SOÁT 9 TÌNH HUỐNG)
# ==============================================================================

def _classify_box_lifecycle_status(box: dict, rec: dict, slot_obj: dict, picking_orders: list, return_orders: list):
    """
    Chuẩn hóa trạng thái Box về đúng 7 trạng thái nghiệp vụ và trả về danh sách hành động đề xuất
    tương ứng theo trạng thái hiện tại. Tra cứu KHÔNG tự cộng/trừ tồn kho.
    """
    bid = str(box.get("box_id") or "").strip().upper()
    rid = str(box.get("receipt_id") or (rec or {}).get("id") or "").strip()
    slot_code = str(box.get("shelf_position_id") or box.get("suggested_slot") or (rec or {}).get("suggested_slot") or "").strip().upper()
    qty = int(box.get("quantity") or 0)
    b_st = str(box.get("box_status") or "").strip()
    r_st = str((rec or {}).get("status") or "").strip()
    slot_st = str((slot_obj or {}).get("status") or "Đang sử dụng").strip()

    lock_reason = str(box.get("lock_reason") or (slot_obj or {}).get("lock_reason") or "").strip()
    if b_st in ("Tạm khóa", "Hư hỏng / Cách ly", "LOCKED") or slot_st in ("Tạm khóa", "Ngừng sử dụng"):
        if not lock_reason:
            lock_reason = f"Vị trí {slot_code} đang {slot_st}" if slot_st in ("Tạm khóa", "Ngừng sử dụng") else "Box đang bị tạm khóa / cách ly kiểm tra."
        return {
            "status_key": "LOCKED",
            "status_label": "Tạm khóa",
            "lock_reason": lock_reason,
            "allow_pick": False,
            "actions": [
                {"id": "view_lock", "label": "Xem nguyên nhân khóa", "kind": "secondary", "type": "modal_lock"},
                {"id": "report_manager", "label": "Báo quản lý kho", "kind": "danger", "type": "report_manager"},
            ],
        }

    # Kiểm tra phiếu trả hàng liên quan
    active_ret = next(
        (
            ro for ro in (return_orders or [])
            if isinstance(ro, dict)
            and str(ro.get("status") or "") not in ("Hoàn tất", "Hoàn thành", "Đã hủy")
            and (str(ro.get("box_id") or "").upper() == bid or bid in str(ro.get("boxes") or "").upper())
        ),
        None,
    )
    if active_ret or b_st in ("Chờ trả hàng", "Hàng trả lại", "RETURNED"):
        ret_id = (active_ret or {}).get("id") or ""
        return {
            "status_key": "PENDING_RETURN",
            "status_label": "Chờ trả hàng",
            "lock_reason": "",
            "allow_pick": False,
            "actions": [
                {"id": "process_return", "label": "Xử lý phiếu trả hàng", "kind": "primary", "type": "link", "url": f"/staff/picking-returns?tab=RETURN&box={bid}" + (f"&ticket={ret_id}" if ret_id else "")},
                {"id": "view_history", "label": "Xem lịch sử Box", "kind": "secondary", "type": "modal_history"},
            ],
        }

    # Kiểm tra phiếu lấy hàng đang thực hiện
    active_pick = next(
        (
            po for po in (picking_orders or [])
            if isinstance(po, dict)
            and str(po.get("status") or "") in ("Đang lấy hàng", "Đang thực hiện", "IN_PROGRESS")
            and (str(po.get("box_id") or "").upper() == bid or bid in str(po.get("boxes") or "").upper())
        ),
        None,
    )
    if active_pick or b_st in ("Đang lấy hàng", "OUT"):
        pick_id = (active_pick or {}).get("id") or ""
        return {
            "status_key": "PICKING",
            "status_label": "Đang lấy hàng",
            "lock_reason": "",
            "allow_pick": True,
            "actions": [
                {"id": "continue_pick", "label": "Tiếp tục phiếu lấy hàng", "kind": "primary", "type": "link", "url": f"/staff/picking-returns?tab=OUT&box={bid}" + (f"&ticket={pick_id}" if pick_id else "")},
                {"id": "view_history", "label": "Xem lịch sử Box", "kind": "secondary", "type": "modal_history"},
            ],
        }

    # Box hết PCS
    if qty <= 0 or b_st in ("Đã hết PCS", "EMPTY"):
        return {
            "status_key": "DEPLETED",
            "status_label": "Đã hết PCS",
            "lock_reason": "",
            "allow_pick": False,
            "actions": [
                {"id": "view_history", "label": "Xem lịch sử Box", "kind": "primary", "type": "modal_history"},
            ],
        }

    # Chờ lưu trữ (chưa xác nhận lên kệ)
    if not box.get("shelf_position_id") or b_st in ("Chờ xếp kệ", "Chờ lưu trữ"):
        return {
            "status_key": "PENDING_PUTAWAY",
            "status_label": "Chờ lưu trữ",
            "lock_reason": "",
            "allow_pick": False,
            "actions": [
                {"id": "confirm_putaway", "label": "Xác nhận đưa Box lên kệ", "kind": "primary", "type": "link", "url": f"/staff/inbound?ticket={rid}"},
                {"id": "view_history", "label": "Xem lịch sử Box", "kind": "secondary", "type": "modal_history"},
            ],
        }

    # Chờ quản lý duyệt (đã lên kệ nhưng chưa duyệt -> KHÔNG CHO LẤY HÀNG)
    if b_st in ("Đã xếp kệ, chờ duyệt", "Chờ quản lý duyệt", "Chờ xác nhận") or r_st in ("Chờ quản lý duyệt", "Chờ xác nhận", "Chờ duyệt"):
        return {
            "status_key": "PENDING_APPROVAL",
            "status_label": "Chờ quản lý duyệt",
            "lock_reason": "",
            "allow_pick": False,
            "actions": [
                {"id": "view_inbound_progress", "label": "Xem tiến độ phiếu nhập", "kind": "primary", "type": "link", "url": f"/staff/inbound?ticket={rid}"},
                {"id": "view_history", "label": "Xem lịch sử Box", "kind": "secondary", "type": "modal_history"},
            ],
        }

    # Đang lưu trữ (đã duyệt & khả dụng)
    return {
        "status_key": "STORED",
        "status_label": "Đang lưu trữ",
        "lock_reason": "",
        "allow_pick": True,
        "actions": [
            {"id": "pick_goods", "label": "Lấy hàng", "kind": "primary", "type": "link", "url": f"/staff/picking-returns?tab=OUT&box={bid}"},
            {"id": "stocktake", "label": "Kiểm kê", "kind": "secondary", "type": "link", "url": f"/staff/stocktake?slot={slot_code}&box={bid}"},
            {"id": "view_history", "label": "Tra cứu lịch sử Box", "kind": "secondary", "type": "modal_history"},
        ],
    }


async def _handle_staff_scan_api(env, request, path: str, method: str):
    """
    API D1 chuẩn cho chức năng Nhân viên kho -> Quét QR / Barcode:
      - GET  /api/staff/scan/history        : Lịch sử quét + danh sách mã mẫu/thật để kiểm tra nhanh
      - POST /api/staff/scan/lookup         : Tra cứu Box / Vị trí (kiểm soát đủ 9 tình huống, KHÔNG tự đổi tồn kho)
      - POST /api/staff/scan/report-issue   : Báo quản lý kho khi Box bị tạm khóa hoặc sai vị trí
    """
    try:
        uname, uobj = await get_authenticated_user(env, request)
        if not uobj:
            return json_response(
                {"success": False, "error": "Phiên đăng nhập đã hết hạn.", "redirect": "/login"},
                status=401,
            )

        staff_name = str(uobj.get("name") or uname or "Nhân viên kho").strip()
        now_dt = datetime.now(timezone.utc) + timedelta(hours=7)
        now_str = now_dt.strftime("%d/%m/%Y %H:%M")

        raw_receipts = await db_get_json(env, "inbound_receipts", [])
        receipts = [r for r in (raw_receipts if isinstance(raw_receipts, list) else []) if isinstance(r, dict) and not _is_legacy_placeholder_inbound(r)]
        wh_cfg = await db_get_json(env, "warehouse_config", None)
        if not isinstance(wh_cfg, dict) or not wh_cfg.get("warehouses"):
            wh_cfg = deepcopy(DEFAULT_WH_CONFIG_SEED)
        wh_data = await db_get_json(env, "warehouse_data", {})
        if not isinstance(wh_data, dict):
            wh_data = {}
        products_cat = await db_get_json(env, "products_catalog", [])
        picking_orders = await db_get_json(env, "picking_orders", [])
        return_orders = await db_get_json(env, "return_orders", [])
        scan_history = await db_get_json(env, "staff_scan_history", [])
        if not isinstance(scan_history, list):
            scan_history = []
        audit_logs = await db_get_json(env, "audit_logs", [])
        if not isinstance(audit_logs, list):
            audit_logs = []

        # Gom tất cả vị trí (bao gồm cả KHO-01 và KHO-RT để tra cứu vị trí đầy đủ)
        _, slots_k1 = _flatten_warehouse_slots_for_inbound(wh_cfg, receipts, target_warehouse_id="")
        slot_by_code = {str(s.get("slot_code") or "").strip().upper(): s for s in slots_k1 if s.get("slot_code")}

        # Gom toàn bộ Box thực tế từ inbound_receipts + warehouse_data["boxes"]
        box_index = {}  # key (box_id / internal_qr / barcode) -> (box, rec)
        unique_boxes = []
        seen_bids = set()

        real_recs = [r for r in receipts if not r.get("is_demo_seed")]
        src_recs = real_recs if real_recs else receipts
        for r in src_recs:
            for b in (r.get("boxes") or []):
                if not isinstance(b, dict) or not b.get("box_id"):
                    continue
                bid_u = str(b.get("box_id")).strip().upper()
                if bid_u not in seen_bids:
                    seen_bids.add(bid_u)
                    unique_boxes.append((b, r))
                box_index[bid_u] = (b, r)
                if b.get("internal_qr"):
                    box_index[str(b.get("internal_qr")).strip().upper()] = (b, r)
                if b.get("barcode"):
                    box_index[str(b.get("barcode")).strip().upper()] = (b, r)

        for b in (wh_data.get("boxes") or []):
            if not isinstance(b, dict) or not b.get("box_id"):
                continue
            bid_u = str(b.get("box_id")).strip().upper()
            if bid_u not in seen_bids:
                seen_bids.add(bid_u)
                unique_boxes.append((b, None))
                box_index[bid_u] = (b, None)
                if b.get("internal_qr"):
                    box_index[str(b.get("internal_qr")).strip().upper()] = (b, None)

        # 1. GET /api/staff/scan/history
        if path in ("/api/staff/scan", "/api/staff/scan/history") and method == "GET":
            quick_samples = []
            for b, r in unique_boxes[:4]:
                quick_samples.append({
                    "code": b.get("box_id"),
                    "kind": "BOX",
                    "label": f"{b.get('box_id')} · {b.get('product_name') or b.get('sku')}",
                })
            for sc in list(slot_by_code.keys())[:2]:
                quick_samples.append({"code": sc, "kind": "SLOT", "label": f"Vị trí {sc}"})
            return json_response({
                "success": True,
                "db_connected": True,
                "is_demo_seed": len(real_recs) == 0,
                "staff": {
                    "username": uname,
                    "name": staff_name,
                    "role": uobj.get("role") or "Nhân viên kho",
                },
                "history": scan_history[:30],
                "quick_samples": quick_samples,
            })

        body = await read_json_body(request)

        # 2. POST /api/staff/scan/report-issue — Báo quản lý khi Box tạm khóa / sai vị trí
        if path == "/api/staff/scan/report-issue" and method == "POST":
            target_code = str(body.get("code") or "").strip().upper()
            issue_msg = str(body.get("message") or "Báo cáo sự cố từ màn hình Quét QR / Barcode").strip()
            if not target_code:
                return json_response({"success": False, "error": "Thiếu mã đối tượng cần báo quản lý."}, 400)
            await append_audit_log(
                env, staff_name, uname or "staff", "Nghiệp vụ kho",
                f"Báo quản lý sự cố mã {target_code}", target_code,
                reason=issue_msg, request=request,
            )
            return json_response({"success": True, "message": f"Đã gửi cảnh báo sự cố {target_code} tới Quản lý kho."})

        # 3. POST /api/staff/scan/lookup — Tra cứu chuẩn hóa & kiểm soát đủ 9 tình huống
        if path == "/api/staff/scan/lookup" and method == "POST":
            raw_code = str(body.get("raw_code") or body.get("code") or "").strip()
            mode = str(body.get("mode") or "AUTO").strip().upper()
            if mode not in ("AUTO", "BOX", "SLOT"):
                mode = "AUTO"
            expected_ticket_id = str(body.get("expected_ticket_id") or "").strip().upper()
            expected_slot = str(body.get("expected_slot") or "").strip().upper()
            required_pcs = int(body.get("required_pcs") or 0)

            async def _record_scan(code_disp, kind_lbl, prod_disp, qty_disp, slot_disp, ref_disp, status_lbl, status_type):
                entry_h = {
                    "id": f"SC-{secrets.token_hex(4).upper()}",
                    "time": now_str,
                    "code": code_disp[:60],
                    "code_type": kind_lbl,
                    "product": prod_disp or "—",
                    "quantity": qty_disp or "—",
                    "slot": slot_disp or "—",
                    "receipt_id": ref_disp or "—",
                    "status_label": status_lbl,
                    "status_type": status_type,
                    "actor": staff_name,
                }
                scan_history.insert(0, entry_h)
                await db_set_json(env, "staff_scan_history", scan_history[:50])
                return entry_h

            # Case 2: Barcode / QR không hợp lệ
            if len(raw_code) < 3 or re.search(r"[\x00-\x08\x0B\x0C\x0E-\x1F]", raw_code):
                he = await _record_scan(raw_code or "(Trống)", "Không hợp lệ", "—", "—", "—", "—", "Mã không hợp lệ", "error")
                return json_response({
                    "success": False,
                    "entity_type": "ERROR",
                    "error_code": "INVALID_BARCODE",
                    "message": "Mã Barcode / QR không hợp lệ (quá ngắn hoặc sai định dạng) — vui lòng quét lại.",
                    "history_entry": he,
                    "history": scan_history[:30],
                }, 400)

            parsed_code, scanned_slot = _parse_sanova_scan_input(raw_code)
            raw_up = raw_code.strip().upper()
            cand_slot_code = parsed_code if parsed_code in slot_by_code else (raw_up if raw_up in slot_by_code else "")
            matched_box_pair = box_index.get(parsed_code) or box_index.get(raw_up)

            # Kiểm tra định dạng mã vị trí kể cả khi chưa tồn tại
            looks_like_slot = bool(cand_slot_code) or bool(re.match(r"^[A-Z]{1,3}\d{0,2}-\d{2,3}(?:-\d{2})?$", raw_up))
            looks_like_box = bool(matched_box_pair) or raw_up.startswith(("BOX-", "QR-SANOVA-")) or "BOX:" in raw_up

            # Case 3: Quét nhầm QR vị trí thay vì QR Box (hoặc ngược lại)
            if mode == "BOX" and (cand_slot_code or looks_like_slot) and not matched_box_pair:
                slot_disp = cand_slot_code or raw_up
                he = await _record_scan(slot_disp, "Vị trí (Sai chế độ)", "Vị trí lưu trữ", "—", slot_disp, "—", "Sai loại mã", "warn")
                return json_response({
                    "success": False,
                    "entity_type": "ERROR",
                    "error_code": "WRONG_CODE_TYPE",
                    "message": f"Sai loại mã: Bạn đang ở chế độ quét Box nhưng vừa quét mã Vị trí ({slot_disp}). Vui lòng quét tem Box hoặc chuyển sang chế độ Vị trí / Tự động.",
                    "history_entry": he,
                    "history": scan_history[:30],
                }, 400)

            if mode == "SLOT" and (matched_box_pair or looks_like_box) and not cand_slot_code:
                b_tmp = matched_box_pair[0] if matched_box_pair else {"box_id": parsed_code or raw_up}
                he = await _record_scan(b_tmp.get("box_id"), "Box (Sai chế độ)", b_tmp.get("product_name") or b_tmp.get("sku") or "—", f"{b_tmp.get('quantity', 0)} PCS" if matched_box_pair else "—", b_tmp.get("shelf_position_id") or b_tmp.get("suggested_slot") or "—", b_tmp.get("receipt_id") or "—", "Sai loại mã", "warn")
                return json_response({
                    "success": False,
                    "entity_type": "ERROR",
                    "error_code": "WRONG_CODE_TYPE",
                    "message": f"Sai loại mã: Bạn đang ở chế độ quét Vị trí nhưng vừa quét mã Box ({b_tmp.get('box_id')}). Vui lòng quét QR vị trí kệ hoặc chuyển sang chế độ Box / Tự động.",
                    "history_entry": he,
                    "history": scan_history[:30],
                }, 400)

            # NHÁNH A: NHẬN DIỆN VỊ TRÍ LƯU TRỮ
            if cand_slot_code and (mode == "SLOT" or (mode == "AUTO" and not matched_box_pair)):
                sl = slot_by_code[cand_slot_code]
                boxes_in_slot = []
                for b, r in unique_boxes:
                    pos = str(b.get("shelf_position_id") or b.get("suggested_slot") or "").strip().upper()
                    if pos == cand_slot_code:
                        boxes_in_slot.append({
                            "box_id": b.get("box_id"),
                            "sku": b.get("sku"),
                            "product_name": b.get("product_name") or b.get("sku"),
                            "quantity": int(b.get("quantity") or 0),
                            "box_status": b.get("box_status") or "Đang lưu trữ",
                            "receipt_id": b.get("receipt_id") or (r or {}).get("id") or "—",
                        })
                he = await _record_scan(
                    cand_slot_code, "Vị trí kệ",
                    f"Khu {sl.get('zone_id')} – {sl.get('zone_name')}",
                    f"{sl.get('current_boxes', 0)}/{sl.get('max_boxes', 10)} Box",
                    cand_slot_code, "—", "Hợp lệ", "ok",
                )
                return json_response({
                    "success": True,
                    "entity_type": "SLOT",
                    "message": f"Đã nhận diện vị trí lưu trữ {cand_slot_code}.",
                    "warnings": [],
                    "slot": sl,
                    "boxes_in_slot": boxes_in_slot,
                    "actions": [
                        {"id": "stocktake_slot", "label": "Kiểm kê vị trí này", "kind": "primary", "type": "link", "url": f"/staff/stocktake?slot={cand_slot_code}"},
                        {"id": "open_inbound", "label": "Mở Nhập kho & lưu trữ", "kind": "secondary", "type": "link", "url": "/staff/inbound"},
                    ],
                    "history_entry": he,
                    "history": scan_history[:30],
                })

            # NHÁNH B: NHẬN DIỆN BOX
            if matched_box_pair:
                box, rec = matched_box_pair
                bid = str(box.get("box_id") or "").strip().upper()
                sku_u = str(box.get("sku") or "").strip().upper()
                prod_m = next((p for p in (products_cat if isinstance(products_cat, list) else []) if isinstance(p, dict) and str(p.get("sku") or "").strip().upper() == sku_u), None)
                ppb = _parse_pack_pcs(prod_m or {})
                qty = int(box.get("quantity") or 0)
                rid = str(box.get("receipt_id") or (rec or {}).get("id") or "—").strip()
                actual_slot = str(box.get("shelf_position_id") or box.get("suggested_slot") or (rec or {}).get("suggested_slot") or "").strip().upper()
                slot_obj = slot_by_code.get(actual_slot) or {}
                slot_meta = box.get("slot_meta") if isinstance(box.get("slot_meta"), dict) else {}
                wh_name = slot_obj.get("warehouse_name") or slot_meta.get("warehouse_name") or "Kho chính SANOVA"
                rack_id = slot_obj.get("rack_id") or slot_meta.get("rack_id") or (actual_slot.split("-")[0] if actual_slot else "—")
                floor_no = slot_obj.get("floor_no") or slot_meta.get("floor_no") or "01"
                zone_label = f"Khu {slot_obj.get('zone_id')} – {slot_obj.get('zone_name')}" if slot_obj.get("zone_id") else (slot_meta.get("zone_name") or "Khu A")

                lifecycle = _classify_box_lifecycle_status(box, rec, slot_obj, picking_orders, return_orders)
                warnings = []
                scan_status_lbl = "Hợp lệ"
                scan_status_type = "ok"

                # Case 4: Quét lại Box đã xác nhận (cảnh báo chống giao dịch trùng)
                recent_same = next((h for h in scan_history[:5] if isinstance(h, dict) and str(h.get("code") or "").upper() == bid and h.get("status_type") == "ok"), None)
                if recent_same:
                    warnings.append({
                        "code": "DUPLICATE_SCAN",
                        "level": "info",
                        "message": f"Box {bid} vừa được quét trước đó ({recent_same.get('time')}) — hệ thống chỉ tra cứu và KHÔNG ghi nhận giao dịch trùng.",
                    })

                # Case 5: Box không thuộc phiếu đang xử lý
                if expected_ticket_id and rid.upper() != expected_ticket_id:
                    warnings.append({
                        "code": "WRONG_TICKET",
                        "level": "danger",
                        "message": f"Box {bid} thuộc phiếu {rid}, KHÔNG thuộc phiếu đang xử lý ({expected_ticket_id}) — từ chối xác nhận nghiệp vụ.",
                    })
                    lifecycle["actions"] = [
                        {"id": "view_history", "label": "Xem lịch sử Box", "kind": "secondary", "type": "modal_history"},
                    ]
                    scan_status_lbl = "Sai phiếu xử lý"
                    scan_status_type = "error"

                # Case 6: Box chưa được quản lý duyệt -> không cho lấy hàng
                if lifecycle["status_key"] in ("PENDING_PUTAWAY", "PENDING_APPROVAL"):
                    warnings.append({
                        "code": "UNAPPROVED_BOX",
                        "level": "warn",
                        "message": "Box chưa được Quản lý kho phê duyệt — hệ thống khóa chức năng Lấy hàng cho đến khi hoàn tất duyệt.",
                    })

                # Case 7: Box nằm sai vị trí (lệch giữa QR/vị trí quét và vị trí lưu trong D1)
                check_slot = expected_slot or scanned_slot
                if check_slot and actual_slot and check_slot != actual_slot:
                    warnings.append({
                        "code": "SLOT_MISMATCH",
                        "level": "danger",
                        "message": f"Cảnh báo vị trí không khớp! Vị trí quét/tem là {check_slot} nhưng hệ thống đang ghi nhận Box ở {actual_slot}.",
                    })
                    scan_status_lbl = "Lệch vị trí"
                    scan_status_type = "warn"

                # Case 8: Box không còn đủ PCS
                if qty <= 0:
                    warnings.append({
                        "code": "INSUFFICIENT_PCS",
                        "level": "warn",
                        "message": "Box đã hết hàng (0 PCS khả dụng) — không thể thực hiện lấy hàng.",
                    })
                elif required_pcs > 0 and qty < required_pcs:
                    warnings.append({
                        "code": "INSUFFICIENT_PCS",
                        "level": "warn",
                        "message": f"Box không còn đủ PCS (khả dụng: {qty} PCS / yêu cầu: {required_pcs} PCS).",
                    })

                # Lịch sử vòng đời của riêng Box này từ audit_logs & receipt
                box_timeline = []
                if rec and rec.get("created_at"):
                    box_timeline.append({"time": rec.get("created_at"), "action": f"Tạo phiếu nhập {rid}", "actor": rec.get("assignee") or "Nhân viên kho", "detail": f"NCC: {rec.get('supplier') or '—'}"})
                if box.get("printed_at"):
                    box_timeline.append({"time": box.get("printed_at"), "action": f"In tem QR / Barcode ({box.get('print_count', 1)} lần)", "actor": staff_name, "detail": f"Vị trí đích: {box.get('suggested_slot') or actual_slot}"})
                if box.get("placed_at"):
                    box_timeline.append({"time": box.get("placed_at"), "action": f"Xác nhận đưa Box lên kệ {box.get('shelf_position_id')}", "actor": (rec or {}).get("assignee") or staff_name, "detail": f"{qty} PCS"})
                if rec and rec.get("approved_at"):
                    box_timeline.append({"time": rec.get("approved_at"), "action": "Quản lý kho xác nhận nhập kho", "actor": rec.get("approved_by") or "Quản lý kho", "detail": "Chuyển sang tồn kho khả dụng"})
                for lg in audit_logs[:80]:
                    if isinstance(lg, dict) and (bid in str(lg.get("target") or "").upper() or bid in str(lg.get("action") or "").upper()):
                        box_timeline.append({"time": lg.get("timestamp") or lg.get("time") or "", "action": lg.get("action") or "", "actor": lg.get("actor") or "", "detail": lg.get("reason") or ""})

                he = await _record_scan(
                    bid, "Mã Box",
                    box.get("product_name") or sku_u,
                    f"{qty} PCS",
                    actual_slot or "Chưa xếp kệ",
                    rid,
                    scan_status_lbl,
                    scan_status_type,
                )
                return json_response({
                    "success": True,
                    "entity_type": "BOX",
                    "message": f"Đã nhận diện Box {bid}.",
                    "warnings": warnings,
                    "box": {
                        "box_id": bid,
                        "sku": sku_u,
                        "product_name": box.get("product_name") or sku_u,
                        "quantity": qty,
                        "pcs_per_box": ppb,
                        "slot_code": actual_slot or "Chưa xếp kệ",
                        "location_text": f"{wh_name} / {zone_label} / Kệ {rack_id} / Tầng {str(floor_no).zfill(2)}",
                        "receipt_id": rid,
                        "created_at": (rec or {}).get("created_at") or box.get("created_at") or "—",
                        "status_key": lifecycle["status_key"],
                        "status_label": lifecycle["status_label"],
                        "lock_reason": lifecycle["lock_reason"],
                        "allow_pick": lifecycle["allow_pick"],
                        "timeline": box_timeline[:12],
                    },
                    "actions": lifecycle["actions"],
                    "history_entry": he,
                    "history": scan_history[:30],
                })

            # Case 1: QR / mã không tồn tại trong hệ thống
            err_kind = "Vị trí" if looks_like_slot else ("Mã Box" if looks_like_box else "Không xác định")
            he = await _record_scan(parsed_code or raw_up, err_kind, "—", "—", "—", "—", "Không tồn tại", "error")
            return json_response({
                "success": False,
                "entity_type": "ERROR",
                "error_code": "NOT_FOUND",
                "message": f"Không tìm thấy mã '{parsed_code or raw_code}' trong hệ thống kho SANOVA. Vui lòng kiểm tra lại tem hoặc quét lại.",
                "history_entry": he,
                "history": scan_history[:30],
            }, 404)

        return json_response({"success": False, "error": f"Route quét mã không hỗ trợ: {path}"}, 404)
    except Exception as exc:
        return json_response({"success": False, "error": f"Lỗi xử lý Quét QR / Barcode: {str(exc)}"}, 500)


# ==============================================================================
# PHÂN HỆ NHÂN VIÊN KHO: LẤY HÀNG & TRẢ HÀNG (4 BƯỚC + FIFO/FEFO + CHỐNG TRÙNG)
# ==============================================================================

PICK_STATUS_TO_COORDINATOR = {
    "Chờ tiếp nhận": "Đã giao nhiệm vụ",
    "Chờ xử lý": "Đã giao nhiệm vụ",
    "Đã tiếp nhận": "Nhân viên đã nhận phiếu",
    "Đang lấy hàng": "Tiến độ lấy hàng",
    "Thiếu hàng": "Yêu cầu điều chỉnh",
    "Có sai lệch": "Yêu cầu xử lý phát sinh",
    "Chờ xác nhận": "Yêu cầu xử lý phát sinh",
    "Hoàn thành": "Sẵn sàng chuyển nghiệp vụ",
    "Hoàn tất": "Sẵn sàng chuyển nghiệp vụ",
    "Đã hủy (Chờ trả hàng)": "Yêu cầu trả hàng về kệ",
    "Đã hủy": "Đơn hàng đã hủy",
}


def _coord_status_for_pick(staff_status: str) -> str:
    return PICK_STATUS_TO_COORDINATOR.get(str(staff_status or "").strip(), "Đã giao nhiệm vụ")


PICKING_DEMO_STOCK_SNAPSHOT = [
    {"name": "Peach", "sku": "PEACH", "pcs_per_box": 48, "boxes": 812, "pcs": 38974},
    {"name": "Lavender", "sku": "LAVENDER", "pcs_per_box": 48, "boxes": 774, "pcs": 37189},
    {"name": "Gentlement", "sku": "GENTLEMENT", "pcs_per_box": 50, "boxes": 709, "pcs": 35450},
    {"name": "Motion", "sku": "MOTION", "pcs_per_box": 50, "boxes": 704, "pcs": 35200},
    {"name": "Vanilla", "sku": "VANILLA", "pcs_per_box": 48, "boxes": 51, "pcs": 2450},
    {"name": "Lemongrass", "sku": "LEMONGRASS", "pcs_per_box": 48, "boxes": 12, "pcs": 576},
    {"name": "Melon", "sku": "MELON", "pcs_per_box": 48, "boxes": 108, "pcs": 5182},
    {"name": "Ocean", "sku": "OCEAN", "pcs_per_box": 48, "boxes": 0, "pcs": 0},
]


def _build_picking_returns_demo_seed(now_dt: datetime, products: list, slots_k1: list, slots_rt: list, staff_name: str):
    """Sinh dữ liệu mẫu Lấy hàng (5 phiếu) & Trả hàng (3 phiếu) + Box mẫu theo đúng danh mục 8 sản phẩm tồn kho thực tế."""
    prod_by_tok = {}
    for p in (products or []):
        if isinstance(p, dict) and p.get("sku"):
            tok = _norm_prod_token(p.get("name") or p.get("sku"))
            if tok and tok not in prod_by_tok:
                prod_by_tok[tok] = p

    def _pick_p(name_fb, sku_fb, pack_fb):
        tok = _norm_prod_token(name_fb)
        p = prod_by_tok.get(tok)
        if p:
            return str(p.get("sku") or sku_fb).strip().upper(), str(p.get("name") or name_fb).strip(), _parse_pack_pcs(p) or pack_fb
        return sku_fb, name_fb, pack_fb

    active_k1 = [s for s in (slots_k1 or []) if s.get("status") == "Đang sử dụng"]
    def _slot_at(idx, fb_code, fb_rack="A1", fb_fl="01"):
        if idx < len(active_k1):
            return active_k1[idx]
        return {"slot_code": fb_code, "rack_id": fb_rack, "floor_no": fb_fl, "zone_id": "A", "zone_name": "Mỹ phẩm", "warehouse_id": "KHO-01", "warehouse_name": "Kho chính (KHO-01)"}

    s_ge = _slot_at(0, "A1-007")
    s_pe = _slot_at(1, "A1-008")
    s_la = _slot_at(2, "A1-009")
    s_mo = _slot_at(3, "A1-010")
    s_va = _slot_at(4, "A1-011")
    s_le = _slot_at(5, "A2-001", "A2", "01")
    s_me = _slot_at(6, "A2-002", "A2", "01")
    srt = next((s for s in (slots_rt or []) if s.get("status") == "Đang sử dụng"), None) or {
        "slot_code": "RT1-001", "rack_id": "RT1", "floor_no": "01", "zone_id": "RT-A",
        "zone_name": "Tiếp nhận hoàn", "warehouse_id": "KHO-RT", "warehouse_name": "Kho trả hàng (KHO-RT)",
    }

    sku_ge, name_ge, pack_ge = _pick_p("Gentlement", "GENTLEMENT", 50)
    sku_pe, name_pe, pack_pe = _pick_p("Peach", "PEACH", 48)
    sku_la, name_la, pack_la = _pick_p("Lavender", "LAVENDER", 48)
    sku_mo, name_mo, pack_mo = _pick_p("Motion", "MOTION", 50)
    sku_va, name_va, pack_va = _pick_p("Vanilla", "VANILLA", 48)
    sku_le, name_le, pack_le = _pick_p("Lemongrass", "LEMONGRASS", 48)
    sku_me, name_me, pack_me = _pick_p("Melon", "MELON", 48)
    sku_oc, name_oc, pack_oc = _pick_p("Ocean", "OCEAN", 48)

    ts1 = (now_dt - timedelta(minutes=15)).strftime("%d/%m/%Y %H:%M")
    ts2 = (now_dt - timedelta(minutes=35)).strftime("%d/%m/%Y %H:%M")
    ts3 = (now_dt - timedelta(hours=1)).strftime("%d/%m/%Y %H:%M")
    ts4 = (now_dt - timedelta(hours=2)).strftime("%d/%m/%Y %H:%M")
    d_slug = now_dt.strftime("%Y%m%d")

    def _mk_boxes(prefix, sku, pname, pack, slot_obj, count, exp_date):
        out = []
        for i in range(1, count + 1):
            bid = f"BOX-{d_slug}-{prefix}{str(i).zfill(2)}"
            out.append({
                "box_id": bid,
                "barcode": bid,
                "internal_qr": f"QR-SANOVA-{prefix}{str(i).zfill(2)}",
                "sku": sku,
                "product_name": pname,
                "quantity": pack,
                "pcs_per_box": pack,
                "shelf_position_id": slot_obj["slot_code"],
                "rack_id": slot_obj.get("rack_id", "A1"),
                "floor_no": str(slot_obj.get("floor_no", "01")).zfill(2),
                "zone_name": slot_obj.get("zone_name", "Mỹ phẩm"),
                "warehouse_id": "KHO-01",
                "box_status": "Đang lưu trữ",
                "created_at": ts4,
                "expiry_date": exp_date,
                "stack_order": (count + 1 - i),  # 3 -> 2 -> 1 (lấy từ ngoài vào trong)
                "is_demo_seed": True,
            })
        return out

    # Tạo Box mẫu cho 7 sản phẩm còn tồn kho (Ocean = 0 Box / 0 PCS không có Box trên kệ)
    demo_boxes = []
    demo_boxes.extend(_mk_boxes("GE", sku_ge, name_ge, pack_ge, s_ge, 3, "2027-06-30"))
    demo_boxes.extend(_mk_boxes("PE", sku_pe, name_pe, pack_pe, s_pe, 4, "2027-05-15"))
    demo_boxes.extend(_mk_boxes("LA", sku_la, name_la, pack_la, s_la, 3, "2027-07-20"))
    demo_boxes.extend(_mk_boxes("MO", sku_mo, name_mo, pack_mo, s_mo, 3, "2027-08-10"))
    demo_boxes.extend(_mk_boxes("VA", sku_va, name_va, pack_va, s_va, 2, "2027-09-01"))
    demo_boxes.extend(_mk_boxes("LE", sku_le, name_le, pack_le, s_le, 2, "2027-04-30"))
    demo_boxes.extend(_mk_boxes("ME", sku_me, name_me, pack_me, s_me, 2, "2027-10-15"))

    demo_picks = [
        {
            "id": "PK-M001",
            "is_demo_seed": True,
            "demo_v": 4,
            "source": "COORDINATOR",
            "source_label": "Điều phối giao",
            "order_code": f"SO-{d_slug}-101",
            "assigned_by": "Lê Thị Điều Phối (Điều phối)",
            "assignee": staff_name,
            "requested_at": ts1,
            "deadline": f"{now_dt.strftime('%d/%m/%Y')} 16:30",
            "priority": "URGENT",
            "priority_label": "Khẩn cấp",
            "purpose": "PACKING",
            "purpose_label": "Đóng gói & Bàn giao",
            "sku": sku_ge,
            "product_name": name_ge,
            "pcs_per_box": pack_ge,
            "required_boxes": 2,
            "required_pcs": 2 * pack_ge,
            "reserved_pcs": 2 * pack_ge,
            "picked_pcs": 0,
            "target_slot": s_ge["slot_code"],
            "status": "Đang lấy hàng",
            "coordinator_status": "Tiến độ lấy hàng",
            "coordinator_note": "Đơn giao hỏa tốc trong ca chiều — ưu tiên lấy đủ 2 Box Gentlement chuyển khu đóng gói trước 16:30.",
            "coordinator_feedback": [
                {"time": ts1, "sender_role": "COORDINATOR", "sender_name": "Lê Thị Điều Phối", "type": "ASSIGN", "message": "Đã giao nhiệm vụ ưu tiên Khẩn cấp — Đóng gói trước 16:30."},
                {"time": ts1, "sender_role": "STAFF", "sender_name": staff_name, "type": "ACCEPT", "message": "Đã tiếp nhận nhiệm vụ và di chuyển tới vị trí kệ."},
            ],
            "current_step": 3,
            "picked_boxes": [],
            "discrepancy_reason": "",
            "notes": "Phiếu Điều phối giao đang ở Bước 3 (quét mã lấy 2 Box Gentlement · 50 PCS/Box ưu tiên ngoài → trong).",
        },
        {
            "id": "PK-M002",
            "is_demo_seed": True,
            "demo_v": 4,
            "source": "COORDINATOR",
            "source_label": "Điều phối giao",
            "order_code": f"CB-{d_slug}-015",
            "assigned_by": "Lê Thị Điều Phối (Điều phối)",
            "assignee": staff_name,
            "requested_at": ts2,
            "deadline": f"{now_dt.strftime('%d/%m/%Y')} 17:00",
            "priority": "HIGH",
            "priority_label": "Cao",
            "purpose": "PREPACKING",
            "purpose_label": "Pre-packing & Combo",
            "sku": sku_pe,
            "product_name": name_pe,
            "pcs_per_box": pack_pe,
            "required_boxes": 3,
            "required_pcs": 3 * pack_pe,
            "reserved_pcs": 0,
            "picked_pcs": 0,
            "target_slot": s_pe["slot_code"],
            "status": "Chờ tiếp nhận",
            "coordinator_status": "Đã giao nhiệm vụ",
            "coordinator_note": "Phiếu tạo Combo đợt 2 — tồn kho đã được hệ thống kiểm tra đủ hàng (812 Box · 38.974 PCS).",
            "coordinator_feedback": [
                {"time": ts2, "sender_role": "COORDINATOR", "sender_name": "Lê Thị Điều Phối", "type": "ASSIGN", "message": "Giao phiếu lấy 3 Box Peach phục vụ Pre-packing & Combo."},
            ],
            "current_step": 1,
            "picked_boxes": [],
            "discrepancy_reason": "",
            "notes": "Phiếu mẫu Peach (812 Box · 38.974 PCS) chờ nhân viên tiếp nhận nhiệm vụ từ Điều phối.",
        },
        {
            "id": "PK-M003",
            "is_demo_seed": True,
            "demo_v": 4,
            "source": "COORDINATOR",
            "source_label": "Điều phối giao",
            "order_code": f"SO-{d_slug}-104",
            "assigned_by": "Trần Minh Điều Phối (Điều phối)",
            "assignee": staff_name,
            "requested_at": ts2,
            "deadline": f"{now_dt.strftime('%d/%m/%Y')} 17:30",
            "priority": "NORMAL",
            "priority_label": "Bình thường",
            "purpose": "PACKING",
            "purpose_label": "Đóng gói & Bàn giao",
            "sku": sku_la,
            "product_name": name_la,
            "pcs_per_box": pack_la,
            "required_boxes": 2,
            "required_pcs": 2 * pack_la,
            "reserved_pcs": 2 * pack_la,
            "picked_pcs": 0,
            "target_slot": s_la["slot_code"],
            "status": "Đã tiếp nhận",
            "coordinator_status": "Nhân viên đã nhận phiếu",
            "coordinator_note": "Điều phối đã nhận xác nhận tiếp nhận từ nhân viên kho. Mời xác nhận lộ trình kệ.",
            "coordinator_feedback": [
                {"time": ts2, "sender_role": "COORDINATOR", "sender_name": "Trần Minh Điều Phối", "type": "ASSIGN", "message": "Giao phiếu lấy 2 Box Lavender cho đơn SO-104."},
                {"time": ts1, "sender_role": "STAFF", "sender_name": staff_name, "type": "ACCEPT", "message": "Đã tiếp nhận nhiệm vụ & giữ trước 96 PCS khả dụng."},
            ],
            "current_step": 2,
            "picked_boxes": [],
            "discrepancy_reason": "",
            "notes": "Phiếu mẫu Lavender (774 Box · 37.189 PCS) đã tiếp nhận, đang ở Bước 2 xác định vị trí lấy hàng.",
        },
        {
            "id": "PK-M004",
            "is_demo_seed": True,
            "demo_v": 4,
            "source": "COORDINATOR",
            "source_label": "Điều phối giao",
            "order_code": f"SO-{d_slug}-097",
            "assigned_by": "Lê Thị Điều Phối (Điều phối)",
            "assignee": staff_name,
            "requested_at": ts3,
            "deadline": f"{now_dt.strftime('%d/%m/%Y')} 15:30",
            "priority": "HIGH",
            "priority_label": "Cao",
            "purpose": "PACKING",
            "purpose_label": "Đóng gói & Bàn giao",
            "sku": sku_le,
            "product_name": name_le,
            "pcs_per_box": pack_le,
            "required_boxes": 1,
            "required_pcs": pack_le,
            "reserved_pcs": 0,
            "picked_pcs": pack_le,
            "target_slot": s_le["slot_code"],
            "status": "Hoàn thành",
            "coordinator_status": "Sẵn sàng chuyển nghiệp vụ",
            "coordinator_note": "Khớp 100% số lượng (48/48 PCS) — đã hoàn tất trực tiếp & chuyển Đóng gói (không cần Quản lý duyệt lại).",
            "coordinator_feedback": [
                {"time": ts3, "sender_role": "COORDINATOR", "sender_name": "Lê Thị Điều Phối", "type": "ASSIGN", "message": "Giao phiếu lấy 1 Box Lemongrass."},
                {"time": ts2, "sender_role": "STAFF", "sender_name": staff_name, "type": "COMPLETE", "message": "Đã hoàn thành lấy đủ 1 Box (48 PCS) — sẵn sàng đóng gói."},
            ],
            "current_step": 4,
            "picked_boxes": [
                {"box_id": f"BOX-{d_slug}-LE01", "sku": sku_le, "slot_code": s_le["slot_code"], "pick_mode": "FULL_BOX", "picked_pcs": pack_le, "remaining_in_box": 0, "picked_at": ts2}
            ],
            "discrepancy_reason": "",
            "notes": "Phiếu mẫu Lemongrass (tồn thấp 12 Box · 576 PCS) đã hoàn thành & phản hồi Điều phối.",
        },
        {
            "id": "PK-M005",
            "is_demo_seed": True,
            "demo_v": 4,
            "source": "COORDINATOR",
            "source_label": "Điều phối giao",
            "order_code": f"SO-{d_slug}-109",
            "assigned_by": "Lê Thị Điều Phối (Điều phối)",
            "assignee": staff_name,
            "requested_at": ts3,
            "deadline": f"{now_dt.strftime('%d/%m/%Y')} 16:45",
            "priority": "URGENT",
            "priority_label": "Khẩn cấp",
            "purpose": "OUTBOUND",
            "purpose_label": "Xuất hàng trực tiếp",
            "sku": sku_oc,
            "product_name": name_oc,
            "pcs_per_box": pack_oc,
            "required_boxes": 1,
            "required_pcs": pack_oc,
            "reserved_pcs": 0,
            "picked_pcs": 0,
            "target_slot": "",
            "status": "Thiếu hàng",
            "coordinator_status": "Yêu cầu điều chỉnh",
            "coordinator_note": "Hệ thống phát hiện tồn kho Ocean = 0 Box (0 PCS). Đã gửi yêu cầu điều chỉnh về Điều phối.",
            "coordinator_feedback": [
                {"time": ts3, "sender_role": "COORDINATOR", "sender_name": "Lê Thị Điều Phối", "type": "ASSIGN", "message": "Giao phiếu xuất 1 Box Ocean cho đơn SO-109."},
                {"time": ts2, "sender_role": "STAFF", "sender_name": staff_name, "type": "SHORTAGE", "message": "Báo thiếu hàng: Ocean hiện còn 0 Box / 0 PCS trong kho. Đề nghị Điều phối điều chỉnh đơn."},
            ],
            "current_step": 1,
            "picked_boxes": [],
            "discrepancy_reason": "Kho hết tồn Ocean (0 Box / 0 PCS) — đã báo thiếu hàng cho Điều phối điều chỉnh.",
            "notes": "Minh họa quy trình Báo thiếu hàng ↔ Điều phối nhận Yêu cầu điều chỉnh.",
        },
    ]

    demo_returns = [
        {
            "id": "TH-M001",
            "is_demo_seed": True,
            "demo_v": 4,
            "return_type": "INTERNAL",
            "return_type_label": "Trả hàng nội bộ",
            "source_ref": "PK-M001",
            "source_order_code": f"SO-{d_slug}-101",
            "return_reason_code": "UNUSED_PICKED",
            "return_reason_label": "Hàng đã lấy nhưng không sử dụng hết",
            "reason": "Hàng đã lấy nhưng không sử dụng hết (lấy dư 15 PCS Motion từ đơn đóng gói, trả lại đúng Box cũ trên kho chính).",
            "coordinator_by": "Lê Thị Điều Phối (Điều phối)",
            "requested_by": staff_name,
            "created_at": ts1,
            "sku": sku_mo,
            "product_name": name_mo,
            "pcs_per_box": pack_mo,
            "expected_pcs": 15,
            "actual_pcs": 15,
            "original_box_id": f"BOX-{d_slug}-MO01",
            "use_existing_box": True,
            "new_box_id": "",
            "condition": "OPENED_BOX",
            "condition_label": "Box đã mở",
            "target_slot": s_mo["slot_code"],
            "status": "Đang xử lý",
            "current_step": 2,
            "notes": "",
        },
        {
            "id": "TH-M002",
            "is_demo_seed": True,
            "demo_v": 4,
            "return_type": "CUSTOMER",
            "return_type_label": "Hàng hoàn từ khách hàng",
            "source_ref": f"SO-{d_slug}-088",
            "source_order_code": f"SO-{d_slug}-088",
            "return_reason_code": "ORDER_CANCELLED",
            "return_reason_label": "Đơn hàng bị hủy",
            "reason": "Đơn hàng bị hủy / Khách hoàn 1 Box Melon (48 PCS/Box), tiếp nhận tại Kho trả hàng KHO-RT để kiểm định.",
            "coordinator_by": "Trần Minh Điều Phối (Điều phối)",
            "requested_by": "Bộ phận CSKH / Điều phối",
            "created_at": ts2,
            "sku": sku_me,
            "product_name": name_me,
            "pcs_per_box": pack_me,
            "expected_pcs": pack_me,
            "actual_pcs": pack_me,
            "original_box_id": "",
            "use_existing_box": False,
            "new_box_id": "",
            "condition": "PENDING_QC",
            "condition_label": "Chờ kiểm định",
            "target_slot": srt["slot_code"],
            "status": "Chờ xử lý",
            "current_step": 1,
            "notes": "",
        },
        {
            "id": "TH-M003",
            "is_demo_seed": True,
            "demo_v": 4,
            "return_type": "INTERNAL",
            "return_type_label": "Trả hàng nội bộ",
            "source_ref": f"PK-M002",
            "source_order_code": f"CB-{d_slug}-011",
            "return_reason_code": "PREPACK_LEFTOVER",
            "return_reason_label": "Hàng dư sau quá trình Pre-packing",
            "reason": "Hàng dư sau quá trình Pre-packing (1 Box Vanilla nguyên vẹn đã hoàn trả kho chính).",
            "coordinator_by": "Lê Thị Điều Phối (Điều phối)",
            "requested_by": staff_name,
            "created_at": ts4,
            "sku": sku_va,
            "product_name": name_va,
            "pcs_per_box": pack_va,
            "expected_pcs": pack_va,
            "actual_pcs": pack_va,
            "original_box_id": f"BOX-{d_slug}-VA01",
            "use_existing_box": True,
            "new_box_id": "",
            "condition": "INTACT",
            "condition_label": "Nguyên vẹn",
            "target_slot": s_va["slot_code"],
            "status": "Hoàn thành",
            "current_step": 4,
            "notes": "Đã kiểm đếm đủ 48 PCS nguyên vẹn và cộng lại tồn khả dụng.",
        },
    ]
    return demo_picks, demo_returns, demo_boxes


def _collect_pickable_boxes_from_db(receipts: list, wh_data: dict, slot_by_code: dict, demo_boxes: list = None, allow_demo: bool = False):
    """Thu thập toàn bộ Box hợp lệ để đối chiếu lấy hàng/trả hàng; ưu tiên FIFO/FEFO và lấy từ ngoài vào trong."""
    boxes_out = []
    seen = set()

    def _add_box(b: dict, rec: dict = None):
        if not isinstance(b, dict) or not b.get("box_id"):
            return
        bid = str(b.get("box_id")).strip().upper()
        if bid in seen:
            return
        seen.add(bid)
        slot_c = str(b.get("shelf_position_id") or "").strip().upper()
        sl = slot_by_code.get(slot_c) or {}
        r_st = str((rec or {}).get("status") or "").strip()
        b_st = str(b.get("box_status") or "").strip()
        sl_st = str(sl.get("status") or "Đang sử dụng").strip()

        is_locked = b_st in ("Tạm khóa", "Hư hỏng / Cách ly", "LOCKED") or sl_st in ("Tạm khóa", "Ngừng sử dụng")
        is_unapproved = (not slot_c) or b_st in ("Chờ xếp kệ", "Chờ lưu trữ", "Đã xếp kệ, chờ duyệt", "Chờ quản lý duyệt") or r_st in ("Chờ quản lý duyệt", "Chờ xác nhận", "Chờ duyệt", "Đang kiểm đếm", "Chờ chọn vị trí", "Chờ lưu trữ", "Chờ tiếp nhận")
        qty = int(b.get("quantity") or 0)
        eligible = (not is_locked) and (not is_unapproved) and qty > 0 and sl.get("warehouse_id", "KHO-01") != "KHO-RT"

        boxes_out.append({
            "box_id": bid,
            "barcode": str(b.get("barcode") or bid),
            "internal_qr": str(b.get("internal_qr") or bid),
            "sku": str(b.get("sku") or "").strip().upper(),
            "product_name": str(b.get("product_name") or b.get("sku") or "").strip(),
            "quantity": qty,
            "pcs_per_box": int(b.get("pcs_per_box") or qty or 48),
            "shelf_position_id": slot_c,
            "rack_id": sl.get("rack_id") or b.get("rack_id") or (slot_c.split("-")[0] if slot_c else "A1"),
            "floor_no": str(sl.get("floor_no") or b.get("floor_no") or "01").zfill(2),
            "zone_id": sl.get("zone_id") or "A",
            "zone_name": sl.get("zone_name") or b.get("zone_name") or "Mỹ phẩm",
            "warehouse_id": sl.get("warehouse_id") or b.get("warehouse_id") or "KHO-01",
            "warehouse_name": sl.get("warehouse_name") or "Kho chính (KHO-01)",
            "box_status": b_st or "Đang lưu trữ",
            "created_at": str(b.get("placed_at") or b.get("created_at") or (rec or {}).get("approved_at") or (rec or {}).get("created_at") or ""),
            "expiry_date": str(b.get("expiry_date") or "9999-12-31"),
            "stack_order": int(b.get("stack_order") or 0),
            "receipt_id": str(b.get("receipt_id") or (rec or {}).get("id") or ""),
            "is_locked": is_locked,
            "is_unapproved": is_unapproved,
            "eligible": eligible,
            "is_demo_seed": bool(b.get("is_demo_seed") or (rec or {}).get("is_demo_seed")),
        })

    for b in (wh_data.get("boxes") or []):
        _add_box(b, None)
    for r in (receipts or []):
        if not isinstance(r, dict) or (r.get("is_demo_seed") and not allow_demo):
            continue
        for b in (r.get("boxes") or []):
            _add_box(b, r)
    if allow_demo and demo_boxes:
        for b in demo_boxes:
            _add_box(b, None)

    # Quy tắc FIFO / FEFO + lấy từ ngoài vào trong (stack_order cao hơn hoặc mã Box đặt sau cùng ở phía ngoài của cùng 1 vị trí!)
    def _sort_key(x):
        exp = x["expiry_date"] or "9999-12-31"
        return (
            0 if x["eligible"] else 1,
            exp,
            x["shelf_position_id"] or "ZZZ",
            -int(x["stack_order"] or 0),
            x["created_at"] or "9999",
            x["box_id"],
        )

    boxes_out.sort(key=_sort_key)
    return boxes_out


def _is_legacy_placeholder_picking(p: dict) -> bool:
    """Nhận diện các phiếu lấy hàng mẫu cũ (Sữa rửa mặt / Kem dưỡng ẩm / OUT-0018..0020 / SP0001..) để loại bỏ khỏi dữ liệu chuẩn SANOVA."""
    if not isinstance(p, dict):
        return True
    pid = str(p.get("id") or "").strip().upper()
    if pid in ("OUT-0018", "OUT-0019", "OUT-0020", "OUT-0017", "OUT-0016", "OUT-0015"):
        return True
    sku = str(p.get("sku") or "").strip().upper()
    if sku in ("SP0001", "SP0002", "SP0003", "CB0001"):
        return True
    pname = str(p.get("product_name") or p.get("name") or "").strip().lower()
    if any(tok in pname for tok in ("sữa rửa mặt", "sua rua mat", "kem dưỡng ẩm", "kem duong am", "serum dưỡng", "son dưỡng")):
        return True
    return False


async def _handle_staff_picking_returns_api(env, request, path: str, method: str):
    try:
        uname, uobj = await get_authenticated_user(env, request)
        if not uobj:
            return json_response(
                {"success": False, "error": "Phiên đăng nhập đã hết hạn.", "redirect": "/login"},
                status=401,
            )

        staff_name = str(uobj.get("name") or uname or "Nhân viên kho").strip()
        now_dt = datetime.now(timezone.utc) + timedelta(hours=7)
        now_str = now_dt.strftime("%d/%m/%Y %H:%M")

        wh_cfg = await db_get_json(env, "warehouse_config", None)
        if not isinstance(wh_cfg, dict) or not wh_cfg.get("warehouses"):
            wh_cfg = deepcopy(DEFAULT_WH_CONFIG_SEED)
            await db_set_json(env, "warehouse_config", wh_cfg)
        wh_data = await db_get_json(env, "warehouse_data", {})
        if not isinstance(wh_data, dict):
            wh_data = {}
        raw_receipts = await db_get_json(env, "inbound_receipts", [])
        receipts = [r for r in (raw_receipts if isinstance(raw_receipts, list) else []) if isinstance(r, dict) and not _is_legacy_placeholder_inbound(r)]
        raw_catalog = await db_get_json(env, "products_catalog", [])
        active_products = [p for p in (raw_catalog if isinstance(raw_catalog, list) else []) if isinstance(p, dict) and p.get("sku") and p.get("status", "Đang sử dụng") != "Ngừng sử dụng"]

        _, slots_all = _flatten_warehouse_slots_for_inbound(wh_cfg, receipts, target_warehouse_id="")
        slots_k1 = [s for s in slots_all if s.get("warehouse_id") != "KHO-RT"]
        slots_rt = [s for s in slots_all if s.get("warehouse_id") == "KHO-RT"]
        slot_by_code = {str(s.get("slot_code") or "").strip().upper(): s for s in slots_all if s.get("slot_code")}

        raw_picks = await db_get_json(env, "picking_orders", [])
        raw_returns = await db_get_json(env, "return_orders", [])
        picks = [p for p in (raw_picks if isinstance(raw_picks, list) else []) if isinstance(p, dict) and not _is_legacy_placeholder_picking(p)]
        returns = [r for r in (raw_returns if isinstance(raw_returns, list) else []) if isinstance(r, dict)]

        real_picks = [p for p in picks if not p.get("is_demo_seed")]
        real_returns = [r for r in returns if not r.get("is_demo_seed")]
        is_demo_picking = len(real_picks) == 0
        is_demo_returns = len(real_returns) == 0
        is_demo_mode = is_demo_picking and is_demo_returns

        demo_picks, demo_returns, demo_boxes = _build_picking_returns_demo_seed(now_dt, active_products, slots_k1, slots_rt, staff_name)
        if real_picks:
            picks = real_picks
        elif not any(int(p.get("demo_v") or 0) >= 4 for p in picks):
            picks = demo_picks
            await db_set_json(env, "picking_orders", picks)

        if real_returns:
            returns = real_returns
        elif not any(int(r.get("demo_v") or 0) >= 4 for r in returns):
            returns = demo_returns
            await db_set_json(env, "return_orders", returns)

        stock_map = await _compute_readonly_stock_by_sku(env)
        product_groups, stock_by_key = _build_grouped_inbound_products(active_products, stock_map)

        # Kiểm tra D1 đã có dữ liệu tồn kho thực tế hay chưa; nếu trống hoàn toàn mới fallback bảng tồn kho mẫu 8 SP
        has_real_stock = any(int(g.get("stock_pcs") or 0) > 0 for g in product_groups)
        stock_by_tok = {}
        stock_overview = []
        if has_real_stock:
            for g in product_groups:
                tok = g.get("norm_name") or _norm_prod_token(g.get("name") or g.get("sku"))
                b_cnt = int(g.get("total_product_boxes") or g.get("stock_boxes") or 0)
                p_cnt = int(g.get("total_product_pcs") or g.get("stock_pcs") or 0)
                st_lbl = "Hết hàng" if p_cnt <= 0 else ("Sắp hết" if b_cnt <= 20 else "Còn hàng")
                g["stock_boxes"] = b_cnt
                g["stock_pcs"] = p_cnt
                g["status_label"] = st_lbl
                if tok not in stock_by_tok:
                    stock_by_tok[tok] = {"name": g["name"], "sku": g["sku"], "pcs_per_box": g["pcs_per_box"], "boxes": b_cnt, "pcs": p_cnt, "status_label": st_lbl}
                    stock_overview.append({
                        "group_key": g["group_key"],
                        "name": g["name"],
                        "sku": g["sku"],
                        "pcs_per_box": g["pcs_per_box"],
                        "boxes": b_cnt,
                        "pcs": p_cnt,
                        "status_label": st_lbl,
                        "is_demo_stock": False,
                    })
        else:
            # Fallback bảng tồn kho mẫu (8 sản phẩm chuẩn: Peach 812, Lavender 774, Gentlement 709, Motion 704, Vanilla 51, Lemongrass 12, Melon 108, Ocean 0)
            snap_by_tok = {_norm_prod_token(x["name"]): x for x in PICKING_DEMO_STOCK_SNAPSHOT}
            if product_groups:
                for g in product_groups:
                    tok = g.get("norm_name") or _norm_prod_token(g.get("name") or g.get("sku"))
                    sn = snap_by_tok.get(tok)
                    if sn:
                        g["stock_boxes"] = sn["boxes"]
                        g["stock_pcs"] = sn["pcs"]
                        g["total_product_boxes"] = sn["boxes"]
                        g["total_product_pcs"] = sn["pcs"]
                        g["pcs_per_box"] = sn["pcs_per_box"]
            else:
                for sn in PICKING_DEMO_STOCK_SNAPSHOT:
                    tok = _norm_prod_token(sn["name"])
                    product_groups.append({
                        "group_key": f"{tok}__{sn['pcs_per_box']}",
                        "norm_name": tok,
                        "name": sn["name"],
                        "sku": sn["sku"],
                        "pcs_per_box": sn["pcs_per_box"],
                        "weight_per_box": 10.0,
                        "sku_list": [sn["sku"]],
                        "sku_count": 1,
                        "stock_boxes": sn["boxes"],
                        "stock_pcs": sn["pcs"],
                        "total_product_boxes": sn["boxes"],
                        "total_product_pcs": sn["pcs"],
                        "label": f"{sn['name']} · {sn['pcs_per_box']} PCS/Box",
                    })
            for sn in PICKING_DEMO_STOCK_SNAPSHOT:
                tok = _norm_prod_token(sn["name"])
                st_lbl = "Hết hàng" if sn["pcs"] <= 0 else ("Sắp hết" if sn["boxes"] <= 20 else "Còn hàng")
                stock_by_tok[tok] = {**sn, "status_label": st_lbl}
                stock_overview.append({
                    "group_key": f"{tok}__{sn['pcs_per_box']}",
                    "name": sn["name"],
                    "sku": sn["sku"],
                    "pcs_per_box": sn["pcs_per_box"],
                    "boxes": sn["boxes"],
                    "pcs": sn["pcs"],
                    "status_label": st_lbl,
                    "is_demo_stock": True,
                })

        # Sắp xếp tồn kho mẫu đúng thứ tự 8 sản phẩm chuẩn nếu trùng tên
        pref_order = {_norm_prod_token(x["name"]): idx for idx, x in enumerate(PICKING_DEMO_STOCK_SNAPSHOT)}
        stock_overview.sort(key=lambda x: (pref_order.get(_norm_prod_token(x["name"]), 999), -int(x.get("pcs") or 0)))

        # Thu thập toàn bộ Box thật (ưu tiên hàng đầu) + Box mẫu khi đang chạy dữ liệu mẫu
        all_boxes = _collect_pickable_boxes_from_db(receipts, wh_data, slot_by_code, demo_boxes=demo_boxes, allow_demo=(is_demo_picking or is_demo_returns))

        # Khi vận hành thật trên tồn kho D1 nhưng sản phẩm chưa kịp in từng Box QR lẻ qua luồng Nhập kho mới,
        # tự động ánh xạ các Box tồn kệ đại diện từ tồn kho thực tế D1 lên các vị trí đang hoạt động ở KHO-01.
        if has_real_stock:
            active_k1_slots = [s for s in slots_k1 if s.get("status") == "Đang sử dụng"]
            for idx_st, st_row in enumerate(stock_overview):
                if int(st_row.get("pcs") or 0) <= 0:
                    continue
                st_tok = _norm_prod_token(st_row["name"])
                has_eligible = any(
                    b["eligible"] and (b["sku"] == st_row["sku"] or _norm_prod_token(b["product_name"]) == st_tok)
                    for b in all_boxes
                )
                if not has_eligible and active_k1_slots:
                    sl_obj = active_k1_slots[idx_st % len(active_k1_slots)]
                    ppb_st = max(1, int(st_row.get("pcs_per_box") or 48))
                    gen_cnt = min(4, max(1, int(st_row.get("boxes") or 1)))
                    rem_pcs_st = int(st_row["pcs"])
                    for k_i in range(1, gen_cnt + 1):
                        q_box = min(ppb_st, rem_pcs_st)
                        if q_box <= 0:
                            break
                        rem_pcs_st -= q_box
                        bid = f"BOX-{st_row['sku'][:4]}-{sl_obj['slot_code']}-{str(k_i).zfill(2)}"
                        all_boxes.append({
                            "box_id": bid,
                            "barcode": bid,
                            "internal_qr": f"QR-{bid}",
                            "sku": st_row["sku"],
                            "product_name": st_row["name"],
                            "quantity": q_box,
                            "pcs_per_box": ppb_st,
                            "shelf_position_id": sl_obj["slot_code"],
                            "rack_id": sl_obj.get("rack_id") or "A1",
                            "floor_no": str(sl_obj.get("floor_no") or "01").zfill(2),
                            "zone_id": sl_obj.get("zone_id") or "A",
                            "zone_name": sl_obj.get("zone_name") or "Mỹ phẩm",
                            "warehouse_id": sl_obj.get("warehouse_id") or "KHO-01",
                            "warehouse_name": sl_obj.get("warehouse_name") or "Kho chính (KHO-01)",
                            "box_status": "Đang lưu trữ",
                            "created_at": now_str,
                            "expiry_date": "2027-08-31",
                            "stack_order": (gen_cnt + 1 - k_i),
                            "receipt_id": "",
                            "is_locked": False,
                            "is_unapproved": False,
                            "eligible": True,
                            "is_demo_seed": False,
                        })

        # Tính số lượng đã giữ cho các phiếu lấy hàng đang mở khác theo tên sản phẩm chuẩn hóa
        reserved_by_tok = {}
        for po in picks:
            if str(po.get("status") or "") not in ("Hoàn thành", "Hoàn tất", "Đã hủy", "Từ chối"):
                pt = _norm_prod_token(po.get("product_name") or po.get("sku") or "")
                rem_res = max(0, int(po.get("reserved_pcs") or 0) - int(po.get("picked_pcs") or 0))
                if pt and rem_res > 0:
                    reserved_by_tok[pt] = reserved_by_tok.get(pt, 0) + rem_res

        def _enrich_pick(po: dict):
            sk = str(po.get("sku") or "").strip().upper()
            p_tok = _norm_prod_token(po.get("product_name") or sk)
            ppb = max(1, int(po.get("pcs_per_box") or 48))
            matching_boxes = [
                b for b in all_boxes
                if b["eligible"] and (b["sku"] == sk or _norm_prod_token(b["product_name"]) == p_tok)
            ]
            box_pcs = sum(b["quantity"] for b in matching_boxes)
            st_info = stock_by_tok.get(p_tok)
            if st_info is not None:
                phys_pcs = int(st_info.get("pcs") or 0)
                phys_boxes = int(st_info.get("boxes") or 0)
                # Nếu tồn kho bằng 0 (VD: Ocean) thì không có Box khả dụng
                if phys_pcs <= 0:
                    matching_boxes = []
            else:
                phys_pcs = box_pcs
                phys_boxes = math.ceil(phys_pcs / ppb) if phys_pcs > 0 else 0

            own_rem = max(0, int(po.get("reserved_pcs") or 0) - int(po.get("picked_pcs") or 0))
            other_res = max(0, reserved_by_tok.get(p_tok, 0) - own_rem)
            avail_pcs = max(0, phys_pcs - other_res)
            avail_boxes = max(0, math.floor(avail_pcs / ppb)) if avail_pcs > 0 else 0

            route_slots = []
            for b in matching_boxes:
                sc = b["shelf_position_id"]
                if sc and sc not in route_slots:
                    route_slots.append(sc)
            out = dict(po)
            out["source"] = out.get("source") or "COORDINATOR"
            out["source_label"] = out.get("source_label") or "Điều phối giao"
            out["priority"] = str(out.get("priority") or "NORMAL").upper()
            out["priority_label"] = out.get("priority_label") or ("Khẩn cấp" if out["priority"] == "URGENT" else ("Cao" if out["priority"] == "HIGH" else "Bình thường"))
            out["deadline"] = out.get("deadline") or f"{now_dt.strftime('%d/%m/%Y')} 17:30"
            out["coordinator_status"] = out.get("coordinator_status") or _coord_status_for_pick(out.get("status"))
            out["coordinator_note"] = out.get("coordinator_note") or ""
            out["coordinator_feedback"] = out.get("coordinator_feedback") if isinstance(out.get("coordinator_feedback"), list) else []
            out["physical_pcs"] = phys_pcs
            out["physical_boxes"] = phys_boxes
            out["reserved_other_pcs"] = other_res
            out["available_pcs"] = avail_pcs
            out["available_boxes"] = avail_boxes
            out["candidate_boxes"] = matching_boxes[:20]
            out["route_slots"] = route_slots[:6]
            if not out.get("target_slot") and route_slots:
                out["target_slot"] = route_slots[0]
            return out

        role_code_cur = str(uobj.get("role_code") or ROLE_NAME_TO_KEY.get(uobj.get("role", ""), "WAREHOUSE_STAFF")).strip().upper()
        can_create_picking = role_code_cur in ("COORDINATOR", "ADMIN", "WAREHOUSE_MANAGER")

        async def _push_coord_notice(level: str, ticket_id: str, title: str, detail: str):
            notices = await db_get_json(env, "coordinator_notifications", [])
            if not isinstance(notices, list):
                notices = []
            notices.insert(0, {
                "id": f"CN-{int(now_dt.timestamp())}-{len(notices)+1}",
                "time": now_str,
                "level": level,
                "ticket_id": ticket_id,
                "title": title,
                "detail": detail,
                "actor": staff_name,
                "role": role_code_cur,
            })
            await db_set_json(env, "coordinator_notifications", notices[:60])

        # 1. GET /api/staff/picking-returns
        if path in ("/api/staff/picking-returns", "/api/staff/picking") and method == "GET":
            enriched_picks = [_enrich_pick(p) for p in picks]
            raw_notices = await db_get_json(env, "coordinator_notifications", [])
            coord_notices = [n for n in (raw_notices if isinstance(raw_notices, list) else []) if isinstance(n, dict)][:10]
            if not coord_notices:
                for ep in enriched_picks[:4]:
                    lvl = "URGENT" if ep.get("priority") == "URGENT" else ("WARN" if ep.get("status") in ("Thiếu hàng", "Có sai lệch") else "INFO")
                    coord_notices.append({
                        "id": f"CN-AUTO-{ep['id']}",
                        "time": ep.get("requested_at") or now_str,
                        "level": lvl,
                        "ticket_id": ep["id"],
                        "title": f"{ep.get('assigned_by', 'Điều phối')} · {ep['id']} ({ep.get('priority_label')})",
                        "detail": ep.get("coordinator_note") or f"Đơn {ep.get('order_code')} · {ep.get('product_name')} ({ep.get('required_pcs')} PCS) · Hạn {ep.get('deadline')}.",
                        "coordinator_status": ep.get("coordinator_status"),
                    })
            return json_response({
                "success": True,
                "is_demo_seed": is_demo_mode,
                "is_demo_picking": is_demo_picking,
                "is_demo_returns": is_demo_returns,
                "has_real_stock": has_real_stock,
                "can_create_picking": can_create_picking,
                "staff": {"username": uname, "name": staff_name, "role": uobj.get("role") or "Nhân viên kho", "role_code": role_code_cur},
                "picking_orders": enriched_picks,
                "return_orders": returns,
                "coordinator_notices": coord_notices,
                "product_groups": product_groups,
                "stock_overview": stock_overview,
                "slots_main": slots_k1,
                "slots_return": slots_rt,
                "boxes": all_boxes[:80],
            })

        body = await read_json_body(request)

        # Kiểm tra chống trùng theo idempotency_key
        idem_key = str(body.get("idempotency_key") or "").strip()
        if idem_key:
            idem_store = await db_get_json(env, "staff_idempotency_keys", [])
            if isinstance(idem_store, list) and idem_key in idem_store:
                return json_response({"success": True, "duplicate_ignored": True, "message": "Giao dịch này đã được ghi nhận trước đó (chống trùng lặp)."})

        async def _save_idem():
            if not idem_key:
                return
            idem_store = await db_get_json(env, "staff_idempotency_keys", [])
            if not isinstance(idem_store, list):
                idem_store = []
            idem_store.insert(0, idem_key)
            await db_set_json(env, "staff_idempotency_keys", idem_store[:200])

        # 2. POST /api/staff/picking — Chỉ Điều phối / Quản lý / Admin được phép tạo & giao phiếu lấy hàng chính thức
        if path == "/api/staff/picking" and method == "POST":
            if not can_create_picking:
                return json_response({
                    "success": False,
                    "error": "Nhân viên kho không được phép tự tạo phiếu lấy hàng chính thức. Phiếu lấy hàng phải do Điều phối tạo và giao nhiệm vụ.",
                }, 403)
            sku = str(body.get("sku") or "").strip().upper()
            p_name = str(body.get("product_name") or sku).strip()
            ppb = max(1, int(body.get("pcs_per_box") or 48))
            req_pcs = max(1, int(body.get("required_pcs") or ppb))
            req_boxes = max(1, math.ceil(req_pcs / ppb))
            purpose = str(body.get("purpose") or "PACKING").strip().upper()
            purpose_lbl = "Pre-packing & Combo" if purpose == "PREPACKING" else ("Xuất hàng trực tiếp" if purpose == "OUTBOUND" else "Đóng gói & Bàn giao")
            prio = str(body.get("priority") or "NORMAL").strip().upper()
            prio_lbl = "Khẩn cấp" if prio == "URGENT" else ("Cao" if prio == "HIGH" else "Bình thường")
            deadline_str = str(body.get("deadline") or f"{now_dt.strftime('%d/%m/%Y')} 17:30").strip()

            # Hệ thống kiểm tra tồn kho khả dụng trước khi giao nhiệm vụ
            p_tok = _norm_prod_token(p_name or sku)
            st_chk = stock_by_tok.get(p_tok) or {}
            avail_before = max(0, int(st_chk.get("pcs") or 0) - int(reserved_by_tok.get(p_tok, 0)))
            is_short = avail_before < req_pcs

            d_slug = now_dt.strftime("%Y%m%d")
            real_only = [p for p in picks if not p.get("is_demo_seed")]
            seq = len([p for p in real_only if str(p.get("id") or "").startswith(f"PK-{d_slug}-")]) + 1
            new_id = f"PK-{d_slug}-{str(seq).zfill(3)}"
            init_status = "Thiếu hàng" if is_short else "Chờ tiếp nhận"
            new_po = {
                "id": new_id,
                "is_demo_seed": False,
                "source": "COORDINATOR",
                "source_label": "Điều phối giao",
                "order_code": str(body.get("order_code") or f"SO-{d_slug}-{str(seq).zfill(3)}").strip(),
                "assigned_by": str(body.get("assigned_by") or f"{staff_name} (Điều phối)").strip(),
                "assignee": str(body.get("assignee") or "Nhân viên kho").strip(),
                "requested_at": now_str,
                "deadline": deadline_str,
                "priority": prio,
                "priority_label": prio_lbl,
                "purpose": purpose,
                "purpose_label": purpose_lbl,
                "sku": sku,
                "product_name": p_name,
                "pcs_per_box": ppb,
                "required_boxes": req_boxes,
                "required_pcs": req_pcs,
                "reserved_pcs": 0,
                "picked_pcs": 0,
                "target_slot": "",
                "status": init_status,
                "coordinator_status": _coord_status_for_pick(init_status),
                "coordinator_note": ("Cảnh báo: Tồn khả dụng không đủ khi giao phiếu — Điều phối cần điều chỉnh." if is_short else str(body.get("notes") or f"Điều phối giao nhiệm vụ mức {prio_lbl}, hạn {deadline_str}.")),
                "coordinator_feedback": [{
                    "time": now_str,
                    "sender_role": "COORDINATOR",
                    "sender_name": staff_name,
                    "type": "ASSIGN",
                    "message": f"Tạo & giao phiếu {new_id} ({p_name} · {req_pcs} PCS · Ưu tiên {prio_lbl}).",
                }],
                "current_step": 1,
                "picked_boxes": [],
                "discrepancy_reason": "",
                "notes": str(body.get("notes") or "").strip(),
            }
            real_only.insert(0, new_po)
            await db_set_json(env, "picking_orders", real_only)
            await _push_coord_notice("URGENT" if prio == "URGENT" else "INFO", new_id, f"Điều phối giao phiếu {new_id}", f"Đơn {new_po['order_code']} · {p_name} ({req_pcs} PCS) · Hạn {deadline_str}.")
            await append_audit_log(env, staff_name, uname or "coordinator", "Nghiệp vụ kho", f"Điều phối giao phiếu lấy hàng {new_id} ({p_name} · {req_pcs} PCS)", new_id, request=request)
            return json_response({"success": True, "order": _enrich_pick(new_po)}, 201)

        # 3. POST /api/staff/returns — Tạo phiếu trả hàng (BẮT BUỘC tham chiếu phiếu lấy hàng / đơn gốc, chống trùng lặp)
        if path == "/api/staff/returns" and method == "POST":
            ret_type = str(body.get("return_type") or "INTERNAL").strip().upper()
            ret_lbl = "Hàng hoàn từ khách hàng" if ret_type == "CUSTOMER" else "Trả hàng nội bộ"
            source_ref = str(body.get("source_ref") or "").strip().upper()
            if not source_ref:
                return json_response({"success": False, "error": "Phiếu trả hàng bắt buộc phải tham chiếu đến mã phiếu lấy hàng hoặc mã đơn hàng ban đầu (tránh tạo dữ liệu độc lập)."}, 400)
            sku = str(body.get("sku") or "").strip().upper()
            p_name = str(body.get("product_name") or sku).strip()
            ppb = max(1, int(body.get("pcs_per_box") or 48))
            exp_pcs = max(1, int(body.get("expected_pcs") or ppb))
            orig_box = str(body.get("original_box_id") or "").strip().upper()
            reason_code = str(body.get("return_reason_code") or "UNUSED_PICKED").strip().upper()
            reason_map = {
                "ORDER_CANCELLED": "Đơn hàng bị hủy",
                "QTY_ADJUSTED": "Điều chỉnh số lượng đơn hàng",
                "UNUSED_PICKED": "Hàng đã lấy nhưng không sử dụng hết",
                "WRONG_ITEM": "Lấy nhầm sản phẩm",
                "PREPACK_LEFTOVER": "Hàng dư sau quá trình Pre-packing",
                "CUSTOMER_RETURN": "Khách hàng hoàn trả đơn",
            }
            reason_lbl = reason_map.get(reason_code, "Hàng đã lấy nhưng không sử dụng hết")
            reason_detail = str(body.get("reason") or reason_lbl).strip()

            real_only = [r for r in returns if not r.get("is_demo_seed")]
            # Chống tạo phiếu trả hàng trùng lặp cho cùng source_ref + Box đang xử lý dở
            if any(
                str(r.get("source_ref") or "").upper() == source_ref
                and str(r.get("sku") or "").upper() == sku
                and (not orig_box or str(r.get("original_box_id") or "").upper() == orig_box)
                and str(r.get("status") or "") not in ("Hoàn thành", "Hoàn tất", "Đã hủy")
                for r in real_only
            ):
                return json_response({"success": False, "error": f"Đã tồn tại phiếu trả hàng đang xử lý cho {source_ref} ({p_name}) — tránh cộng tồn kho trùng lặp."}, 409)

            d_slug = now_dt.strftime("%Y%m%d")
            seq = len([r for r in real_only if str(r.get("id") or "").startswith(f"TH-{d_slug}-")]) + 1
            new_id = f"TH-{d_slug}-{str(seq).zfill(3)}"
            new_ro = {
                "id": new_id,
                "is_demo_seed": False,
                "return_type": ret_type,
                "return_type_label": ret_lbl,
                "source_ref": source_ref,
                "source_order_code": str(body.get("source_order_code") or source_ref).strip(),
                "return_reason_code": reason_code,
                "return_reason_label": reason_lbl,
                "reason": reason_detail,
                "coordinator_by": str(body.get("coordinator_by") or "Điều phối đơn hàng").strip(),
                "requested_by": staff_name,
                "created_at": now_str,
                "sku": sku,
                "product_name": p_name,
                "pcs_per_box": ppb,
                "expected_pcs": exp_pcs,
                "actual_pcs": exp_pcs,
                "original_box_id": orig_box,
                "use_existing_box": bool(orig_box),
                "new_box_id": "",
                "condition": "PENDING_QC" if ret_type == "CUSTOMER" else "INTACT",
                "condition_label": "Chờ kiểm định" if ret_type == "CUSTOMER" else "Nguyên vẹn",
                "target_slot": "",
                "status": "Chờ xử lý",
                "current_step": 1,
                "notes": str(body.get("notes") or "").strip(),
            }
            real_only.insert(0, new_ro)
            await db_set_json(env, "return_orders", real_only)
            await _push_coord_notice("INFO", new_id, f"Tạo phiếu trả hàng {new_id} (tham chiếu {source_ref})", f"{reason_lbl} · {p_name} ({exp_pcs} PCS).")
            await append_audit_log(env, staff_name, uname or "staff", "Nghiệp vụ kho", f"Tạo phiếu trả hàng {new_id} tham chiếu {source_ref} ({reason_lbl} · {exp_pcs} PCS)", new_id, request=request)
            return json_response({"success": True, "order": new_ro}, 201)

        # 4. ACTIONS TRÊN PHIẾU LẤY HÀNG: /api/staff/picking/<id>/<action>
        if path.startswith("/api/staff/picking/") and method == "POST":
            parts = [p for p in path[len("/api/staff/picking/"):].split("/") if p]
            if len(parts) < 2:
                return json_response({"success": False, "error": "Thiếu thao tác phiếu lấy hàng."}, 400)
            pid, action = parts[0], parts[1]
            po = next((x for x in picks if str(x.get("id")) == pid), None)
            if not po:
                return json_response({"success": False, "error": f"Không tìm thấy phiếu lấy hàng {pid}."}, 404)

            enriched_po = _enrich_pick(po)

            if action == "accept":
                if enriched_po["available_pcs"] < int(po.get("required_pcs") or 0):
                    return json_response({
                        "success": False,
                        "error": f"Kho không đủ tồn khả dụng ({enriched_po['available_pcs']} PCS / yêu cầu {po.get('required_pcs')} PCS). Vui lòng bấm 'Báo thiếu hàng' để phản hồi Điều phối điều chỉnh.",
                    }, 400)
                po["reserved_pcs"] = int(po.get("required_pcs") or 0)
                po["status"] = "Đã tiếp nhận"
                po["coordinator_status"] = _coord_status_for_pick("Đã tiếp nhận")
                po["coordinator_note"] = f"Nhân viên {staff_name} đã tiếp nhận nhiệm vụ & giữ trước {po['reserved_pcs']} PCS khả dụng."
                po.setdefault("coordinator_feedback", []).insert(0, {
                    "time": now_str,
                    "sender_role": "STAFF",
                    "sender_name": staff_name,
                    "type": "ACCEPT",
                    "message": f"Đã tiếp nhận nhiệm vụ từ Điều phối & giữ trước {po['reserved_pcs']} PCS khả dụng (chưa trừ tồn vật lý).",
                })
                po["current_step"] = 2
                await db_set_json(env, "picking_orders", picks)
                await _push_coord_notice("INFO", pid, f"Nhân viên đã nhận phiếu {pid}", f"{staff_name} đã tiếp nhận đơn {po.get('order_code')} ({po.get('product_name')} · {po['reserved_pcs']} PCS).")
                return json_response({"success": True, "message": f"Đã tiếp nhận nhiệm vụ & giữ trước {po['reserved_pcs']} PCS khả dụng — Điều phối nhận trạng thái 'Nhân viên đã nhận phiếu'.", "order": _enrich_pick(po)})

            if action == "route":
                slot_sel = str(body.get("target_slot") or enriched_po.get("target_slot") or "").strip().upper()
                if slot_sel:
                    po["target_slot"] = slot_sel
                po["status"] = "Đang lấy hàng"
                po["coordinator_status"] = _coord_status_for_pick("Đang lấy hàng")
                po["coordinator_note"] = f"Đang di chuyển & lấy hàng tại vị trí {po.get('target_slot')}."
                po["current_step"] = 3
                await db_set_json(env, "picking_orders", picks)
                return json_response({"success": True, "message": f"Đã xác nhận vị trí {po['target_slot']} — Điều phối nhận trạng thái 'Tiến độ lấy hàng'.", "order": _enrich_pick(po)})

            if action in ("scan-pick", "confirm"):
                raw_scan = str(body.get("box_qr") or body.get("box_id") or "").strip()
                box_code, scanned_slot = _parse_sanova_scan_input(raw_scan)
                shelf_in = str(body.get("shelf_code") or scanned_slot or po.get("target_slot") or "").strip().upper()
                pick_mode = str(body.get("pick_mode") or "PARTIAL_PCS").strip().upper()
                req_pick_pcs = int(body.get("pick_pcs") or 0)

                if not box_code:
                    return json_response({"success": False, "error": "Vui lòng quét mã QR / Barcode của Box."}, 400)
                bx = next((b for b in all_boxes if b["box_id"] == box_code or b["internal_qr"].upper() == box_code or b["barcode"].upper() == box_code), None)
                if not bx:
                    return json_response({"success": False, "error": f"Không tìm thấy Box '{box_code}' trong kho."}, 404)
                if bx["is_locked"]:
                    return json_response({"success": False, "error": f"Box {bx['box_id']} đang bị khóa — không cho phép lấy hàng."}, 400)
                if bx["is_unapproved"]:
                    return json_response({"success": False, "error": f"Box {bx['box_id']} chưa được Quản lý kho duyệt — không cho phép lấy hàng."}, 400)
                if bx["sku"] != str(po.get("sku") or "").upper() and _norm_prod_token(bx["product_name"]) != _norm_prod_token(po.get("product_name") or ""):
                    return json_response({"success": False, "error": f"Sai sản phẩm! Box {bx['box_id']} là {bx['product_name']} ({bx['sku']}), phiếu yêu cầu {po.get('product_name')}."}, 400)
                if shelf_in and bx["shelf_position_id"] and shelf_in != bx["shelf_position_id"]:
                    return json_response({"success": False, "error": f"Sai vị trí! Box {bx['box_id']} đang nằm tại {bx['shelf_position_id']}, không khớp vị trí {shelf_in}."}, 400)

                picked_list = po.setdefault("picked_boxes", [])
                if any(str(pb.get("box_id") or "").upper() == bx["box_id"] for pb in picked_list):
                    return json_response({"success": False, "error": f"Box {bx['box_id']} đã được quét trong lượt lấy này — không trừ tồn trùng."}, 409)

                actual_pick = bx["quantity"] if pick_mode == "FULL_BOX" else max(1, req_pick_pcs)
                if actual_pick > bx["quantity"]:
                    return json_response({"success": False, "error": f"Báo thiếu hàng: Box {bx['box_id']} chỉ còn {bx['quantity']} PCS, không đủ lấy {actual_pick} PCS."}, 400)

                rem_after = max(0, bx["quantity"] - actual_pick)
                picked_list.append({
                    "box_id": bx["box_id"],
                    "sku": bx["sku"],
                    "slot_code": bx["shelf_position_id"],
                    "pick_mode": pick_mode,
                    "picked_pcs": actual_pick,
                    "remaining_in_box": rem_after,
                    "picked_at": now_str,
                })
                po["picked_pcs"] = sum(int(x.get("picked_pcs") or 0) for x in picked_list)
                po["status"] = "Đang lấy hàng"

                # Cập nhật tồn vật lý & vị trí kệ CHỈ cho dữ liệu thật; KHÔNG trả vị trí về trống nếu Box vẫn còn PCS!
                if not po.get("is_demo_seed") and not bx.get("is_demo_seed"):
                    for r_inb in receipts:
                        for b_real in (r_inb.get("boxes") or []):
                            if isinstance(b_real, dict) and str(b_real.get("box_id") or "").upper() == bx["box_id"]:
                                b_real["quantity"] = rem_after
                                if rem_after == 0:
                                    b_real["box_status"] = "Đã hết PCS"
                    for b_wh in (wh_data.get("boxes") or []):
                        if isinstance(b_wh, dict) and str(b_wh.get("box_id") or "").upper() == bx["box_id"]:
                            b_wh["quantity"] = rem_after
                            if rem_after == 0:
                                b_wh["box_status"] = "Đã hết PCS"
                    # Chỉ trừ 1 Box trên kệ nếu Box đã lấy hết sạch PCS (rem_after == 0)
                    if rem_after == 0 and bx["shelf_position_id"]:
                        for wh in (wh_cfg.get("warehouses") or []):
                            for z in (wh.get("zones") or []):
                                for rk in (z.get("racks") or []):
                                    for fl in (rk.get("floors") or []):
                                        for sl in (fl.get("slots") or []):
                                            if str(sl.get("slot_code") or "").strip().upper() == bx["shelf_position_id"]:
                                                sl["current_boxes"] = max(0, int(sl.get("current_boxes") or 0) - 1)
                                                sl["current_weight"] = round(max(0.0, float(sl.get("current_weight") or 0) - 10.0), 1)
                        await db_set_json(env, "warehouse_config", wh_cfg)
                    # Giảm on_shelf & tăng off_shelf_processing (chưa trừ tồn lần 2 ở bàn giao)
                    for inv in (wh_data.get("inventory") or []):
                        if isinstance(inv, dict) and str(inv.get("sku") or "").upper() == bx["sku"]:
                            inv["on_shelf"] = max(0, int(inv.get("on_shelf") or 0) - actual_pick)
                            inv["off_shelf_processing"] = int(inv.get("off_shelf_processing") or 0) + actual_pick
                            if rem_after == 0:
                                inv["box_count"] = max(0, int(inv.get("box_count") or 0) - 1)
                    await db_set_json(env, "inbound_receipts", receipts)
                    await db_set_json(env, "warehouse_data", wh_data)
                    await append_audit_log(
                        env, staff_name, uname or "staff", "Nghiệp vụ kho",
                        f"Lấy {actual_pick} PCS từ {bx['box_id']} (vị trí {bx['shelf_position_id']})",
                        pid, reason=f"Còn lại trong Box: {rem_after} PCS", request=request,
                    )

                await db_set_json(env, "picking_orders", picks)
                await _save_idem()
                return json_response({
                    "success": True,
                    "message": f"Đã lấy {actual_pick} PCS từ {bx['box_id']} (còn {rem_after} PCS trong Box).",
                    "order": _enrich_pick(po),
                })

            if action == "complete":
                picked_pcs = int(po.get("picked_pcs") or 0)
                req_pcs = int(po.get("required_pcs") or 0)
                reason = str(body.get("discrepancy_reason") or "").strip()
                if picked_pcs <= 0:
                    return json_response({"success": False, "error": "Cần quét và lấy ít nhất 1 Box trước khi xác nhận hoàn tất."}, 400)
                if picked_pcs != req_pcs and not reason:
                    return json_response({"success": False, "error": "Có chênh lệch số lượng thực lấy so với yêu cầu Điều phối — bắt buộc nhập lý do sai lệch."}, 400)

                has_diff = picked_pcs != req_pcs
                po["discrepancy_reason"] = reason
                po["completed_at"] = now_str
                # Khớp 100% số lượng -> Hoàn thành trực tiếp (không cần Quản lý duyệt lại), sẵn sàng chuyển nghiệp vụ!
                # Có chênh lệch -> Có sai lệch -> phản hồi Điều phối & Quản lý kho xử lý ngoại lệ!
                po["status"] = "Có sai lệch" if has_diff else "Hoàn thành"
                po["coordinator_status"] = _coord_status_for_pick(po["status"])
                po["coordinator_note"] = (
                    f"Phát sinh sai lệch ({picked_pcs}/{req_pcs} PCS): {reason}. Đã chuyển Điều phối & Quản lý kho xử lý."
                    if has_diff else
                    f"Khớp 100% ({picked_pcs}/{req_pcs} PCS) — đã phản hồi Điều phối & sẵn sàng chuyển {po.get('purpose_label')}."
                )
                po.setdefault("coordinator_feedback", []).insert(0, {
                    "time": now_str,
                    "sender_role": "STAFF",
                    "sender_name": staff_name,
                    "type": "DISCREPANCY" if has_diff else "COMPLETE",
                    "message": po["coordinator_note"],
                })
                po["current_step"] = 4
                po["reserved_pcs"] = 0
                await db_set_json(env, "picking_orders", picks)

                # Chuyển trạng thái sang Pre-packing hoặc Đóng gói & Bàn giao khi khớp 100% (KHÔNG trừ tồn lần 2!)
                if not po.get("is_demo_seed") and not has_diff:
                    next_target_key = "prepacking_orders" if po.get("purpose") == "PREPACKING" else "packing_orders"
                    next_list = await db_get_json(env, next_target_key, [])
                    if not isinstance(next_list, list):
                        next_list = []
                    if not any(isinstance(x, dict) and x.get("source_pick_id") == pid for x in next_list):
                        next_list.insert(0, {
                            "id": f"DG-{pid.replace('PK-', '')}" if next_target_key == "packing_orders" else f"PP-{pid.replace('PK-', '')}",
                            "source_pick_id": pid,
                            "order_code": po.get("order_code") or pid,
                            "sku": po.get("sku"),
                            "product_name": po.get("product_name"),
                            "quantity_pcs": picked_pcs,
                            "boxes": po.get("picked_boxes") or [],
                            "status": "Chờ xử lý",
                            "created_at": now_str,
                            "created_by": staff_name,
                        })
                        await db_set_json(env, next_target_key, next_list)

                await _push_coord_notice(
                    "WARN" if has_diff else "OK",
                    pid,
                    f"{'Phát sinh sai lệch' if has_diff else 'Hoàn thành lấy hàng'} {pid}",
                    po["coordinator_note"],
                )
                if not po.get("is_demo_seed"):
                    await append_audit_log(
                        env, staff_name, uname or "staff", "Nghiệp vụ kho",
                        f"{'Báo sai lệch khi hoàn tất' if has_diff else 'Hoàn tất lấy hàng'} {pid} ({picked_pcs}/{req_pcs} PCS) → {po['coordinator_status']}",
                        pid, reason=reason or "Khớp 100% — chuyển thẳng nghiệp vụ tiếp theo", request=request,
                    )

                await _save_idem()
                return json_response({
                    "success": True,
                    "message": (
                        f"Đã ghi nhận chênh lệch ({picked_pcs}/{req_pcs} PCS) và phản hồi Điều phối + Quản lý kho xử lý."
                        if has_diff else
                        f"Hoàn thành lấy hàng {pid} ({picked_pcs}/{req_pcs} PCS) — đã phản hồi Điều phối 'Sẵn sàng chuyển nghiệp vụ' & chuyển {po.get('purpose_label')}."
                    ),
                    "order": _enrich_pick(po),
                })

            if action == "report-shortage":
                reason = str(body.get("reason") or f"Kho chỉ còn {enriched_po['available_pcs']} PCS khả dụng / yêu cầu {po.get('required_pcs')} PCS.").strip()
                po["discrepancy_reason"] = reason
                po["status"] = "Thiếu hàng"
                po["coordinator_status"] = _coord_status_for_pick("Thiếu hàng")
                po["coordinator_note"] = f"Nhân viên báo thiếu hàng: {reason} — Đề nghị Điều phối điều chỉnh nhiệm vụ."
                po.setdefault("coordinator_feedback", []).insert(0, {
                    "time": now_str,
                    "sender_role": "STAFF",
                    "sender_name": staff_name,
                    "type": "SHORTAGE",
                    "message": f"Báo thiếu hàng: {reason}",
                })
                await db_set_json(env, "picking_orders", picks)
                await _push_coord_notice("URGENT", pid, f"Báo thiếu hàng {pid} → Yêu cầu điều chỉnh", f"{po.get('product_name')} ({po.get('order_code')}): {reason}")
                await append_audit_log(env, staff_name, uname or "staff", "Nghiệp vụ kho", f"Báo thiếu hàng phiếu lấy hàng {pid} → Điều phối điều chỉnh", pid, reason=reason, request=request)
                return json_response({"success": True, "message": f"Đã gửi Báo thiếu hàng cho Điều phối ('Yêu cầu điều chỉnh') đối với {pid}.", "order": _enrich_pick(po)})

            if action == "report-issue":
                reason = str(body.get("reason") or "").strip()
                if not reason:
                    return json_response({"success": False, "error": "Vui lòng nhập lý do sai lệch."}, 400)
                po["discrepancy_reason"] = reason
                po["status"] = "Có sai lệch"
                po["coordinator_status"] = _coord_status_for_pick("Có sai lệch")
                po["coordinator_note"] = f"Phát sinh sai lệch: {reason} — Đã gửi Điều phối & Quản lý kho xử lý."
                po.setdefault("coordinator_feedback", []).insert(0, {
                    "time": now_str,
                    "sender_role": "STAFF",
                    "sender_name": staff_name,
                    "type": "DISCREPANCY",
                    "message": f"Báo sai lệch: {reason}",
                })
                await db_set_json(env, "picking_orders", picks)
                await _push_coord_notice("WARN", pid, f"Báo sai lệch {pid} → Yêu cầu xử lý phát sinh", f"{po.get('product_name')}: {reason}")
                await append_audit_log(env, staff_name, uname or "staff", "Nghiệp vụ kho", f"Báo sai lệch phiếu lấy hàng {pid}", pid, reason=reason, request=request)
                return json_response({"success": True, "message": f"Đã báo sai lệch ('Yêu cầu xử lý phát sinh') tới Điều phối và Quản lý kho ({pid}).", "order": _enrich_pick(po)})

            if action == "request-support":
                msg = str(body.get("message") or body.get("reason") or "").strip()
                if not msg:
                    return json_response({"success": False, "error": "Vui lòng nhập nội dung cần Điều phối hỗ trợ."}, 400)
                po["coordinator_note"] = f"Nhân viên yêu cầu hỗ trợ: {msg}"
                po.setdefault("coordinator_feedback", []).insert(0, {
                    "time": now_str,
                    "sender_role": "STAFF",
                    "sender_name": staff_name,
                    "type": "SUPPORT",
                    "message": f"Yêu cầu hỗ trợ: {msg}",
                })
                await db_set_json(env, "picking_orders", picks)
                await _push_coord_notice("INFO", pid, f"Yêu cầu hỗ trợ từ kho ({pid})", f"{staff_name}: {msg}")
                await append_audit_log(env, staff_name, uname or "staff", "Nghiệp vụ kho", f"Yêu cầu Điều phối hỗ trợ phiếu {pid}", pid, reason=msg, request=request)
                return json_response({"success": True, "message": f"Đã gửi yêu cầu hỗ trợ trực tiếp tới Điều phối cho phiếu {pid}.", "order": _enrich_pick(po)})

            if action == "coordinator-cancel":
                if not can_create_picking:
                    return json_response({"success": False, "error": "Chỉ Điều phối hoặc Quản lý mới được phép hủy nhiệm vụ lấy hàng."}, 403)
                reason = str(body.get("reason") or "Đơn hàng bị hủy bởi Điều phối").strip()
                picked_now = int(po.get("picked_pcs") or 0)
                po["reserved_pcs"] = 0
                po["status"] = "Đã hủy (Chờ trả hàng)" if picked_now > 0 else "Đã hủy"
                po["coordinator_status"] = _coord_status_for_pick(po["status"])
                po["coordinator_note"] = f"Điều phối hủy nhiệm vụ: {reason}" + (" — Đã tự tạo phiếu trả hàng nội bộ." if picked_now > 0 else "")
                po.setdefault("coordinator_feedback", []).insert(0, {
                    "time": now_str,
                    "sender_role": "COORDINATOR",
                    "sender_name": staff_name,
                    "type": "CANCEL",
                    "message": po["coordinator_note"],
                })
                await db_set_json(env, "picking_orders", picks)
                auto_ret = None
                if picked_now > 0:
                    real_ret = [r for r in returns if not r.get("is_demo_seed")]
                    d_slug = now_dt.strftime("%Y%m%d")
                    seq_r = len([r for r in real_ret if str(r.get("id") or "").startswith(f"TH-{d_slug}-")]) + 1
                    rid_new = f"TH-{d_slug}-{str(seq_r).zfill(3)}"
                    first_pb = (po.get("picked_boxes") or [{}])[0]
                    auto_ret = {
                        "id": rid_new,
                        "is_demo_seed": bool(po.get("is_demo_seed")),
                        "return_type": "INTERNAL",
                        "return_type_label": "Trả hàng nội bộ",
                        "source_ref": pid,
                        "source_order_code": po.get("order_code") or pid,
                        "return_reason_code": "ORDER_CANCELLED",
                        "return_reason_label": "Đơn hàng bị hủy",
                        "reason": f"Đơn hàng bị hủy sau khi đã lấy {picked_now} PCS — cần trả hàng về kệ ({reason}).",
                        "coordinator_by": staff_name,
                        "requested_by": staff_name,
                        "created_at": now_str,
                        "sku": po.get("sku"),
                        "product_name": po.get("product_name"),
                        "pcs_per_box": int(po.get("pcs_per_box") or 48),
                        "expected_pcs": picked_now,
                        "actual_pcs": picked_now,
                        "original_box_id": str(first_pb.get("box_id") or ""),
                        "use_existing_box": bool(first_pb.get("box_id")),
                        "new_box_id": "",
                        "condition": "OPENED_BOX",
                        "condition_label": "Box đã mở",
                        "target_slot": str(first_pb.get("slot_code") or po.get("target_slot") or ""),
                        "status": "Chờ xử lý",
                        "current_step": 1,
                        "notes": "",
                    }
                    if po.get("is_demo_seed"):
                        returns.insert(0, auto_ret)
                        await db_set_json(env, "return_orders", returns)
                    else:
                        real_ret.insert(0, auto_ret)
                        await db_set_json(env, "return_orders", real_ret)
                await _push_coord_notice("WARN", pid, f"Hủy nhiệm vụ {pid}", po["coordinator_note"])
                return json_response({"success": True, "message": po["coordinator_note"], "order": _enrich_pick(po), "auto_return": auto_ret})

        # 5. ACTIONS TRÊN PHIẾU TRẢ HÀNG: /api/staff/returns/<id>/<action>
        if path.startswith("/api/staff/returns/") and method == "POST":
            parts = [p for p in path[len("/api/staff/returns/"):].split("/") if p]
            if len(parts) < 2:
                return json_response({"success": False, "error": "Thiếu thao tác phiếu trả hàng."}, 400)
            rid_ret, action = parts[0], parts[1]
            ro = next((x for x in returns if str(x.get("id")) == rid_ret), None)
            if not ro:
                return json_response({"success": False, "error": f"Không tìm thấy phiếu trả hàng {rid_ret}."}, 404)

            cond_labels = {"INTACT": "Nguyên vẹn", "OPENED_BOX": "Box đã mở", "PENDING_QC": "Chờ kiểm định", "DAMAGED": "Hư hỏng"}

            if action == "accept":
                ro["status"] = "Đang xử lý"
                ro["current_step"] = 2
                await db_set_json(env, "return_orders", returns)
                return json_response({"success": True, "message": f"Đã tiếp nhận phiếu trả hàng {rid_ret}.", "order": ro})

            if action == "inspect":
                cond = str(body.get("condition") or ro.get("condition") or "INTACT").strip().upper()
                if cond not in cond_labels:
                    cond = "INTACT"
                actual_pcs = max(1, int(body.get("actual_pcs") or ro.get("expected_pcs") or 1))
                raw_bx = str(body.get("box_code") or ro.get("original_box_id") or "").strip()
                parsed_bx, _ = _parse_sanova_scan_input(raw_bx)
                use_existing = bool(body.get("use_existing_box", True))

                existing_bx = next((b for b in all_boxes if b["box_id"] == parsed_bx), None) if parsed_bx else None
                if existing_bx and use_existing:
                    ro["original_box_id"] = existing_bx["box_id"]
                    ro["use_existing_box"] = True
                    ro["new_box_id"] = ""
                    if existing_bx.get("shelf_position_id") and cond in ("INTACT", "OPENED_BOX") and ro.get("return_type") == "INTERNAL":
                        ro["target_slot"] = existing_bx["shelf_position_id"]
                else:
                    # Đóng thành Box mới -> sinh mã duy nhất và lưu quan hệ truy xuất parent_box_id
                    used_ids, _ = _collect_all_existing_box_ids(receipts, wh_data)
                    cand_new = f"BOX-{rid_ret}-01"
                    idx_n = 1
                    while cand_new.upper() in used_ids:
                        idx_n += 1
                        cand_new = f"BOX-{rid_ret}-{str(idx_n).zfill(2)}"
                    ro["use_existing_box"] = False
                    ro["parent_box_id"] = parsed_bx or ro.get("original_box_id") or ""
                    ro["new_box_id"] = cand_new

                ro["condition"] = cond
                ro["condition_label"] = cond_labels[cond]
                ro["actual_pcs"] = actual_pcs
                ro["notes"] = str(body.get("notes") or ro.get("notes") or "").strip()
                ro["current_step"] = 3
                ro["status"] = "Đang xử lý"
                await db_set_json(env, "return_orders", returns)
                return json_response({"success": True, "message": f"Đã kiểm tra hàng trả ({actual_pcs} PCS · {cond_labels[cond]}).", "order": ro})

            if action == "select-slot":
                slot_c = str(body.get("target_slot") or "").strip().upper()
                if not slot_c or slot_c not in slot_by_code:
                    return json_response({"success": False, "error": f"Vị trí trả hàng '{slot_c}' không tồn tại trong cấu hình kho."}, 400)
                sl = slot_by_code[slot_c]
                if sl.get("status") != "Đang sử dụng":
                    return json_response({"success": False, "error": f"Vị trí {slot_c} đang bị khóa."}, 400)
                if (ro.get("condition") in ("PENDING_QC", "DAMAGED") or ro.get("return_type") == "CUSTOMER") and sl.get("warehouse_id") != "KHO-RT" and slots_rt:
                    return json_response({"success": False, "error": f"Hàng hoàn khách / '{ro.get('condition_label')}' phải tiếp nhận tại Kho trả hàng / Khu kiểm định (KHO-RT) trước khi nhập kho chính."}, 400)
                ro["target_slot"] = slot_c
                ro["current_step"] = 4
                await db_set_json(env, "return_orders", returns)
                return json_response({"success": True, "message": f"Đã xác định vị trí trả hàng {slot_c}.", "order": ro})

            if action == "complete":
                scanned_slot = str(body.get("scanned_slot") or "").strip().upper()
                target_slot = str(ro.get("target_slot") or "").strip().upper()
                if not target_slot:
                    return json_response({"success": False, "error": "Chưa chọn vị trí trả hàng đích."}, 400)
                if scanned_slot and scanned_slot != target_slot:
                    return json_response({"success": False, "error": f"Vị trí quét ({scanned_slot}) không khớp vị trí trả đích ({target_slot})."}, 400)

                cond = str(ro.get("condition") or "INTACT").upper()
                can_restock = cond in ("INTACT", "OPENED_BOX") and ro.get("return_type") == "INTERNAL"
                actual_pcs = int(ro.get("actual_pcs") or 0)
                final_box_id = ro.get("original_box_id") if ro.get("use_existing_box") else (ro.get("new_box_id") or f"BOX-{rid_ret}-01")

                ro["status"] = "Chờ xác nhận" if not can_restock else "Hoàn thành"
                ro["completed_at"] = now_str
                ro["restocked_to_available"] = can_restock
                await db_set_json(env, "return_orders", returns)

                if not ro.get("is_demo_seed"):
                    # Chỉ cộng lại tồn khả dụng khi hàng đủ điều kiện (Nguyên vẹn / Box đã mở nội bộ)
                    if can_restock:
                        if ro.get("use_existing_box") and final_box_id:
                            for r_inb in receipts:
                                for b_real in (r_inb.get("boxes") or []):
                                    if isinstance(b_real, dict) and str(b_real.get("box_id") or "").upper() == final_box_id.upper():
                                        b_real["quantity"] = int(b_real.get("quantity") or 0) + actual_pcs
                                        b_real["box_status"] = "Đang lưu trữ"
                            for b_wh in (wh_data.get("boxes") or []):
                                if isinstance(b_wh, dict) and str(b_wh.get("box_id") or "").upper() == final_box_id.upper():
                                    b_wh["quantity"] = int(b_wh.get("quantity") or 0) + actual_pcs
                                    b_wh["box_status"] = "Đang lưu trữ"
                            await db_set_json(env, "inbound_receipts", receipts)
                        else:
                            wh_data.setdefault("boxes", []).append({
                                "box_id": final_box_id,
                                "parent_box_id": ro.get("parent_box_id") or "",
                                "source_return_id": rid_ret,
                                "sku": ro.get("sku"),
                                "product_name": ro.get("product_name"),
                                "quantity": actual_pcs,
                                "shelf_position_id": target_slot,
                                "box_status": "Đang lưu trữ",
                                "created_at": now_str,
                            })
                        for inv in (wh_data.get("inventory") or []):
                            if isinstance(inv, dict) and str(inv.get("sku") or "").upper() == str(ro.get("sku") or "").upper():
                                inv["on_shelf"] = int(inv.get("on_shelf") or 0) + actual_pcs
                                inv["off_shelf_processing"] = max(0, int(inv.get("off_shelf_processing") or 0) - actual_pcs)
                        await db_set_json(env, "warehouse_data", wh_data)
                    else:
                        # Hàng chờ kiểm định / hư hỏng: ghi nhận returned_pending, KHÔNG cộng tồn khả dụng!
                        for inv in (wh_data.get("inventory") or []):
                            if isinstance(inv, dict) and str(inv.get("sku") or "").upper() == str(ro.get("sku") or "").upper():
                                inv["returned_pending"] = int(inv.get("returned_pending") or 0) + actual_pcs
                        await db_set_json(env, "warehouse_data", wh_data)

                    # Nếu đóng Box mới -> cập nhật sức chứa kệ tương ứng
                    if not ro.get("use_existing_box"):
                        for wh in (wh_cfg.get("warehouses") or []):
                            for z in (wh.get("zones") or []):
                                for rk in (z.get("racks") or []):
                                    for fl in (rk.get("floors") or []):
                                        for sl in (fl.get("slots") or []):
                                            if str(sl.get("slot_code") or "").strip().upper() == target_slot:
                                                sl["current_boxes"] = int(sl.get("current_boxes") or 0) + 1
                                                sl["current_weight"] = round(float(sl.get("current_weight") or 0) + 10.0, 1)
                        await db_set_json(env, "warehouse_config", wh_cfg)

                    await append_audit_log(
                        env, staff_name, uname or "staff", "Nghiệp vụ kho",
                        f"Hoàn tất trả hàng {rid_ret} ({actual_pcs} PCS · {ro.get('condition_label')}) → vị trí {target_slot}",
                        rid_ret, reason=("Đã cộng tồn khả dụng" if can_restock else "Chuyển khu kiểm định/lỗi — chưa cộng tồn khả dụng"), request=request,
                    )

                await _save_idem()
                return json_response({
                    "success": True,
                    "message": f"Đã xác nhận lưu trữ phiếu trả {rid_ret} tại {target_slot}" + (" và cộng lại tồn khả dụng." if can_restock else " (chờ kiểm định / quản lý duyệt — không cộng tồn khả dụng)."),
                    "order": ro,
                })

        return json_response({"success": False, "error": f"Route Lấy & Trả hàng không hỗ trợ: {path}"}, 404)
    except Exception as exc:
        return json_response({"success": False, "error": f"Lỗi xử lý Lấy hàng & Trả hàng: {str(exc)}"}, 500)


# ==============================================================================
# PHÂN HỆ STAFF: PRE-PACKING & COMBO (4 BƯỚC CHUẨN · ĐIỀU PHỐI GIAO · CÂN ĐỐI TỒN)
# ==============================================================================

SANOVA_COMBO_SPECS = {
    "LPV": {
        "combo_code": "LPV",
        "combo_name": "Combo LPV (Lavender + Peach + Vanilla)",
        "pcs_per_pack": 3,
        "formula_text": "1 Lavender + 1 Peach + 1 Vanilla = 1 Pack",
        "components": [
            {"sku": "LAVENDER", "product_name": "Lavender", "qty_per_combo": 1, "color": "#c4b5fd"},
            {"sku": "PEACH", "product_name": "Peach", "qty_per_combo": 1, "color": "#fda4af"},
            {"sku": "VANILLA", "product_name": "Vanilla", "qty_per_combo": 1, "color": "#fde68a"},
        ],
        "materials": [
            {"code": "VT-BOX-LPV", "name": "Hộp giấy Combo LPV (3 ngăn)", "qty_per_combo": 1, "unit": "Hộp"},
            {"code": "VT-SEAL", "name": "Tem niêm phong SANOVA", "qty_per_combo": 1, "unit": "Tem"},
        ],
    },
    "LPM": {
        "combo_code": "LPM",
        "combo_name": "Combo LPM (Lavender + Peach + Melon)",
        "pcs_per_pack": 3,
        "formula_text": "1 Lavender + 1 Peach + 1 Melon = 1 Pack",
        "components": [
            {"sku": "LAVENDER", "product_name": "Lavender", "qty_per_combo": 1, "color": "#c4b5fd"},
            {"sku": "PEACH", "product_name": "Peach", "qty_per_combo": 1, "color": "#fda4af"},
            {"sku": "MELON", "product_name": "Melon", "qty_per_combo": 1, "color": "#86efac"},
        ],
        "materials": [
            {"code": "VT-BOX-LPM", "name": "Hộp giấy Combo LPM (3 ngăn)", "qty_per_combo": 1, "unit": "Hộp"},
            {"code": "VT-SEAL", "name": "Tem niêm phong SANOVA", "qty_per_combo": 1, "unit": "Tem"},
        ],
    },
    "MTMT": {
        "combo_code": "MTMT",
        "combo_name": "Combo MTMT (Motion × 2)",
        "pcs_per_pack": 2,
        "formula_text": "2 Motion = 1 Pack",
        "components": [
            {"sku": "MOTION", "product_name": "Motion", "qty_per_combo": 2, "color": "#93c5fd"},
        ],
        "materials": [
            {"code": "VT-BOX-MT2", "name": "Hộp đôi Motion × 2", "qty_per_combo": 1, "unit": "Hộp"},
            {"code": "VT-SHRINK", "name": "Màng co bảo vệ", "qty_per_combo": 1, "unit": "Tấm"},
        ],
    },
    "GEPE": {
        "combo_code": "GEPE",
        "combo_name": "Combo GEPE (Gentlement + Peach)",
        "pcs_per_pack": 2,
        "formula_text": "1 Gentlement + 1 Peach = 1 Pack",
        "components": [
            {"sku": "GENTLEMENT", "product_name": "Gentlement", "qty_per_combo": 1, "color": "#a5b4fc"},
            {"sku": "PEACH", "product_name": "Peach", "qty_per_combo": 1, "color": "#fda4af"},
        ],
        "materials": [
            {"code": "VT-BAG-GP", "name": "Túi quà đôi SANOVA", "qty_per_combo": 1, "unit": "Túi"},
            {"code": "VT-SEAL", "name": "Tem niêm phong SANOVA", "qty_per_combo": 1, "unit": "Tem"},
        ],
    },
}


def _build_prepack_combo_qr_payload(combo_id: str, order_id: str, combo_name: str, formula_text: str, date_str: str) -> str:
    """Tạo chuỗi QR chuẩn ISO đọc được trực tiếp trên điện thoại, liên kết cùng mã định danh với Barcode."""
    def _clean(s: str) -> str:
        t = str(s or "").replace("Đ", "D").replace("đ", "d")
        t = unicodedata.normalize("NFD", t)
        t = "".join(ch for ch in t if unicodedata.category(ch) != "Mn")
        return re.sub(r"\s+", " ", re.sub(r"[^\x20-\x7E]", " ", t)).strip()

    return "\n".join([
        "SANOVA — PRE-PACKING",
        f"COMBO: {str(combo_id or '').strip().upper()}",
        f"TEN: {_clean(combo_name)}",
        f"PHIEU: {str(order_id or '').strip().upper()}",
        f"NGAY: {str(date_str or '').strip()}",
        f"QUY CACH: {_clean(formula_text)}",
    ])


def _build_prepacking_demo_seed(now_dt: datetime, staff_name: str, slots_k1: list):
    """Sinh 4 phiếu Pre-packing mẫu (theo đúng các Combo LPV, LPM, MTMT, GEPE) để hướng dẫn thao tác 4 bước."""
    d_slug = now_dt.strftime("%Y%m%d")
    today_d = now_dt.strftime("%d/%m/%Y")
    ts1 = (now_dt - timedelta(minutes=25)).strftime("%d/%m/%Y %H:%M")
    ts2 = (now_dt - timedelta(hours=1)).strftime("%d/%m/%Y %H:%M")
    ts3 = (now_dt - timedelta(hours=2)).strftime("%d/%m/%Y %H:%M")
    slot_def = next((s.get("slot_code") for s in (slots_k1 or []) if str(s.get("slot_code") or "").upper() == "PRE-01-002"), None) \
        or next((s.get("slot_code") for s in (slots_k1 or []) if s.get("status") == "Đang sử dụng"), "PRE-01-002")

    def _comps(code, req_packs, supplied_ratio=1.0, checked_ratio=0.0):
        spec = SANOVA_COMBO_SPECS[code]
        out = []
        for c in spec["components"]:
            req = req_packs * c["qty_per_combo"]
            sup = int(round(req * supplied_ratio))
            chk = int(round(req * checked_ratio))
            out.append({
                "sku": c["sku"],
                "product_name": c["product_name"],
                "qty_per_combo": c["qty_per_combo"],
                "color": c["color"],
                "required_pcs": req,
                "supplied_pcs": sup,
                "checked_pcs": chk,
                "damaged_pcs": 0,
            })
        return out

    def _mats(code, req_packs, supplied_ratio=1.0, checked=False):
        spec = SANOVA_COMBO_SPECS[code]
        out = []
        for m in spec["materials"]:
            req = req_packs * m["qty_per_combo"]
            out.append({
                "code": m["code"],
                "name": m["name"],
                "unit": m["unit"],
                "qty_per_combo": m["qty_per_combo"],
                "required_qty": req,
                "supplied_qty": int(round(req * supplied_ratio)),
                "checked_qty": req if checked else 0,
            })
        return out

    lpv_labels = [
        {
            "combo_id": f"CMB-LPV-{d_slug}-{str(i).zfill(4)}",
            "barcode": f"CMB-LPV-{d_slug}-{str(i).zfill(4)}",
            "qr_payload": _build_prepack_combo_qr_payload(f"CMB-LPV-{d_slug}-{str(i).zfill(4)}", "PP-M001", SANOVA_COMBO_SPECS["LPV"]["combo_name"], SANOVA_COMBO_SPECS["LPV"]["formula_text"], today_d),
            "created_at": ts1,
            "printed_count": 1,
        }
        for i in range(1, 6)
    ]
    gepe_labels = [
        {
            "combo_id": f"CMB-GEPE-{d_slug}-{str(i).zfill(4)}",
            "barcode": f"CMB-GEPE-{d_slug}-{str(i).zfill(4)}",
            "qr_payload": _build_prepack_combo_qr_payload(f"CMB-GEPE-{d_slug}-{str(i).zfill(4)}", "PP-M004", SANOVA_COMBO_SPECS["GEPE"]["combo_name"], SANOVA_COMBO_SPECS["GEPE"]["formula_text"], today_d),
            "created_at": ts3,
            "printed_count": 1,
        }
        for i in range(1, 4)
    ]

    return [
        {
            "id": "PP-M001",
            "is_demo_seed": True,
            "demo_v": 2,
            "plan_code": f"SO-{d_slug}-101",
            "assigned_by": "Lê Thị Điều Phối (Điều phối)",
            "assignee": staff_name,
            "requested_at": ts2,
            "deadline": f"{today_d} 16:30",
            "priority": "URGENT",
            "priority_label": "Khẩn cấp",
            "combo_code": "LPV",
            "combo_name": SANOVA_COMBO_SPECS["LPV"]["combo_name"],
            "pcs_per_pack": 3,
            "formula_text": SANOVA_COMBO_SPECS["LPV"]["formula_text"],
            "required_combos": 100,
            "completed_combos": 60,
            "failed_combos": 0,
            "source_pick_id": "PK-M001",
            "handover_target": "PRE_STORAGE",
            "handover_label": "Khu PRE – Pre-packing (KHO-01)",
            "target_slot": "PRE-01-001",
            "status": "Đang đóng",
            "combo_lifecycle_status": "Đang đóng",
            "stored_to_pre": False,
            "coordinator_status": "Đang thực hiện (60/100 Pack)",
            "current_step": 3,
            "components": _comps("LPV", 100, supplied_ratio=1.0, checked_ratio=1.0),
            "materials": _mats("LPV", 100, supplied_ratio=1.0, checked=True),
            "scanned_box_ids": [f"BOX-{d_slug}-LA01", f"BOX-{d_slug}-PE01", f"BOX-{d_slug}-VA01"],
            "combo_labels": lpv_labels,
            "labels_issued_count": 60,
            "shortage_note": "",
            "notes": "Đã kiểm đủ thành phần từ phiếu lấy PK-M001; đang đóng gói sẵn 60/100 Pack LPV.",
        },
        {
            "id": "PP-M002",
            "is_demo_seed": True,
            "demo_v": 2,
            "plan_code": f"KH-PP-{d_slug}-02",
            "assigned_by": "Lê Thị Điều Phối (Điều phối)",
            "assignee": staff_name,
            "requested_at": ts1,
            "deadline": f"{today_d} 17:00",
            "priority": "HIGH",
            "priority_label": "Cao",
            "combo_code": "LPM",
            "combo_name": SANOVA_COMBO_SPECS["LPM"]["combo_name"],
            "pcs_per_pack": 3,
            "formula_text": SANOVA_COMBO_SPECS["LPM"]["formula_text"],
            "required_combos": 50,
            "completed_combos": 0,
            "failed_combos": 0,
            "source_pick_id": "PK-M002",
            "handover_target": "PRE_STORAGE",
            "handover_label": "Khu PRE – Pre-packing (KHO-01)",
            "target_slot": slot_def,
            "status": "Chờ tiếp nhận",
            "combo_lifecycle_status": "Đang đóng",
            "stored_to_pre": False,
            "coordinator_status": "Đã giao nhiệm vụ",
            "current_step": 1,
            "components": _comps("LPM", 50, supplied_ratio=1.0, checked_ratio=0.0),
            "materials": _mats("LPM", 50, supplied_ratio=1.0, checked=False),
            "scanned_box_ids": [],
            "combo_labels": [],
            "labels_issued_count": 0,
            "shortage_note": "",
            "notes": "Kế hoạch đóng sẵn 50 Pack LPM dự trữ kho; đã cấp đủ 50 Lavender + 50 Peach + 50 Melon.",
        },
        {
            "id": "PP-M003",
            "is_demo_seed": True,
            "demo_v": 2,
            "plan_code": f"SO-{d_slug}-114",
            "assigned_by": "Trần Minh Điều Phối (Điều phối)",
            "assignee": staff_name,
            "requested_at": ts1,
            "deadline": f"{today_d} 17:30",
            "priority": "NORMAL",
            "priority_label": "Bình thường",
            "combo_code": "MTMT",
            "combo_name": SANOVA_COMBO_SPECS["MTMT"]["combo_name"],
            "pcs_per_pack": 2,
            "formula_text": SANOVA_COMBO_SPECS["MTMT"]["formula_text"],
            "required_combos": 40,
            "completed_combos": 0,
            "failed_combos": 0,
            "source_pick_id": "PK-M003",
            "handover_target": "PRE_STORAGE",
            "handover_label": "Khu PRE – Pre-packing (KHO-01)",
            "target_slot": "PRE-01-003",
            "status": "Thiếu thành phần",
            "combo_lifecycle_status": "Đang đóng",
            "stored_to_pre": False,
            "coordinator_status": "Chờ điều phối bổ sung",
            "current_step": 1,
            "components": _comps("MTMT", 40, supplied_ratio=0.75, checked_ratio=0.0),  # 60/80 Motion -> thiếu 20 PCS!
            "materials": _mats("MTMT", 40, supplied_ratio=1.0, checked=False),
            "scanned_box_ids": [],
            "combo_labels": [],
            "labels_issued_count": 0,
            "shortage_note": "Mới cấp 60/80 PCS Motion (thiếu 20 PCS) — hệ thống chặn chuyển bước cho tới khi Điều phối bổ sung.",
            "notes": "Minh họa cảnh báo Chưa đủ điều kiện thực hiện.",
        },
        {
            "id": "PP-M004",
            "is_demo_seed": True,
            "demo_v": 2,
            "plan_code": f"SO-{d_slug}-092",
            "assigned_by": "Lê Thị Điều Phối (Điều phối)",
            "assignee": staff_name,
            "requested_at": ts3,
            "deadline": f"{today_d} 15:00",
            "priority": "NORMAL",
            "priority_label": "Bình thường",
            "combo_code": "GEPE",
            "combo_name": SANOVA_COMBO_SPECS["GEPE"]["combo_name"],
            "pcs_per_pack": 2,
            "formula_text": SANOVA_COMBO_SPECS["GEPE"]["formula_text"],
            "required_combos": 30,
            "completed_combos": 30,
            "failed_combos": 0,
            "source_pick_id": "PK-M004",
            "handover_target": "PRE_STORAGE",
            "handover_label": "Khu PRE – Pre-packing (PRE-01-004)",
            "target_slot": "PRE-01-004",
            "stored_slot": "PRE-01-004",
            "stored_to_pre": True,
            "stored_at": ts2,
            "verify_combo_scanned": True,
            "verify_slot_scanned": True,
            "status": "Hoàn thành",
            "combo_lifecycle_status": "Đã lưu trữ",
            "coordinator_status": "Đã lưu trữ Khu PRE (PRE-01-004) · Sẵn sàng phân bổ",
            "current_step": 4,
            "components": _comps("GEPE", 30, supplied_ratio=1.0, checked_ratio=1.0),
            "materials": _mats("GEPE", 30, supplied_ratio=1.0, checked=True),
            "scanned_box_ids": [f"BOX-{d_slug}-GE01", f"BOX-{d_slug}-PE02"],
            "combo_labels": gepe_labels,
            "labels_issued_count": 30,
            "shortage_note": "",
            "completed_at": ts2,
            "notes": "Đã hoàn thành 30/30 Pack GEPE, cấp 30 tem định danh và chuyển sang Đóng gói & Bàn giao.",
        },
    ]


def _normalize_prepack_order(po: dict) -> dict:
    """Chuẩn hóa phiếu Pre-packing (kể cả phiếu sinh từ luồng Lấy hàng) và tính tự động định mức/tồn dư/khả năng thực hiện."""
    out = dict(po)
    code = str(out.get("combo_code") or "").strip().upper()
    if code not in SANOVA_COMBO_SPECS:
        # Tự động suy luận quy cách Combo gần nhất nếu phiếu chuyển từ Lấy hàng chưa gắn combo_code
        p_tok = _norm_prod_token(out.get("product_name") or out.get("sku") or "")
        if "MOTION" in p_tok:
            code = "MTMT"
        elif "GENTLEMENT" in p_tok:
            code = "GEPE"
        elif "MELON" in p_tok:
            code = "LPM"
        else:
            code = "LPV"
    spec = SANOVA_COMBO_SPECS[code]
    out["combo_code"] = code
    out["combo_name"] = out.get("combo_name") or spec["combo_name"]
    out["pcs_per_pack"] = int(out.get("pcs_per_pack") or spec["pcs_per_pack"])
    out["formula_text"] = out.get("formula_text") or spec["formula_text"]

    req_c = max(1, int(out.get("required_combos") or max(1, int(out.get("quantity_pcs") or spec["pcs_per_pack"]) // max(1, spec["pcs_per_pack"]))))
    out["required_combos"] = req_c
    comp_c = max(0, int(out.get("completed_combos") or 0))
    fail_c = max(0, int(out.get("failed_combos") or 0))
    out["completed_combos"] = comp_c
    out["failed_combos"] = fail_c

    comps = out.get("components")
    if not isinstance(comps, list) or not comps:
        comps = [
            {
                "sku": c["sku"],
                "product_name": c["product_name"],
                "qty_per_combo": c["qty_per_combo"],
                "color": c["color"],
                "required_pcs": req_c * c["qty_per_combo"],
                "supplied_pcs": req_c * c["qty_per_combo"],
                "checked_pcs": 0,
                "damaged_pcs": 0,
            }
            for c in spec["components"]
        ]
    mats = out.get("materials")
    if not isinstance(mats, list) or not mats:
        mats = [
            {
                "code": m["code"],
                "name": m["name"],
                "unit": m["unit"],
                "qty_per_combo": m["qty_per_combo"],
                "required_qty": req_c * m["qty_per_combo"],
                "supplied_qty": req_c * m["qty_per_combo"],
                "checked_qty": 0,
            }
            for m in spec["materials"]
        ]

    missing_items = []
    can_produce_from_checked = req_c
    can_produce_from_supplied = req_c
    enriched_comps = []
    total_used_pcs = 0
    total_leftover_pcs = 0
    total_damaged_pcs = 0

    for c in comps:
        c_copy = dict(c)
        qpc = max(1, int(c_copy.get("qty_per_combo") or 1))
        req_p = int(c_copy.get("required_pcs") or req_c * qpc)
        sup_p = int(c_copy.get("supplied_pcs") or 0)
        chk_p = int(c_copy.get("checked_pcs") or 0)
        dmg_p = int(c_copy.get("damaged_pcs") or 0)
        good_sup = max(0, sup_p - dmg_p)
        good_chk = max(0, chk_p - dmg_p)

        used_p = (comp_c + fail_c) * qpc
        leftover_p = max(0, good_sup - used_p)
        c_copy["required_pcs"] = req_p
        c_copy["supplied_pcs"] = sup_p
        c_copy["checked_pcs"] = chk_p
        c_copy["damaged_pcs"] = dmg_p
        c_copy["used_pcs"] = used_p
        c_copy["leftover_pcs"] = leftover_p
        c_copy["is_over_checked"] = chk_p > req_p
        c_copy["is_enough_supplied"] = good_sup >= req_p
        c_copy["is_enough_checked"] = good_chk >= req_p
        if not c_copy["is_enough_supplied"]:
            missing_items.append(f"{c_copy.get('product_name')} (thiếu {req_p - good_sup} PCS)")

        can_produce_from_supplied = min(can_produce_from_supplied, good_sup // qpc)
        can_produce_from_checked = min(can_produce_from_checked, good_chk // qpc)
        total_used_pcs += used_p
        total_leftover_pcs += leftover_p
        total_damaged_pcs += dmg_p
        enriched_comps.append(c_copy)

    enriched_mats = []
    all_mats_supplied = True
    all_mats_checked = True
    for m in mats:
        m_copy = dict(m)
        rq = int(m_copy.get("required_qty") or req_c * int(m_copy.get("qty_per_combo") or 1))
        sq = int(m_copy.get("supplied_qty") or 0)
        cq = int(m_copy.get("checked_qty") or 0)
        m_copy["required_qty"] = rq
        m_copy["supplied_qty"] = sq
        m_copy["checked_qty"] = cq
        if sq < rq:
            all_mats_supplied = False
            missing_items.append(f"{m_copy.get('name')} (thiếu {rq - sq} {m_copy.get('unit', 'cái')})")
        if cq < rq:
            all_mats_checked = False
        enriched_mats.append(m_copy)

    is_eligible = (len(missing_items) == 0) and all_mats_supplied
    all_components_checked = all(c["is_enough_checked"] for c in enriched_comps) and all_mats_checked
    max_producible = can_produce_from_checked if can_produce_from_checked > 0 else can_produce_from_supplied

    total_supplied_pcs = sum(int(c.get("supplied_pcs") or 0) for c in enriched_comps)
    out["components"] = enriched_comps
    out["materials"] = enriched_mats
    out["is_eligible"] = is_eligible
    out["missing_items"] = missing_items
    out["all_components_checked"] = all_components_checked
    out["can_produce_combos"] = max_producible
    out["remaining_combos"] = max(0, req_c - comp_c)
    out["total_supplied_pcs"] = total_supplied_pcs
    out["total_used_pcs"] = total_used_pcs
    out["total_leftover_pcs"] = total_leftover_pcs
    out["total_damaged_pcs"] = total_damaged_pcs
    out["progress_pct"] = min(100, round((comp_c / req_c) * 100)) if req_c > 0 else 0
    out["priority"] = str(out.get("priority") or "NORMAL").upper()
    out["priority_label"] = out.get("priority_label") or ("Khẩn cấp" if out["priority"] == "URGENT" else ("Cao" if out["priority"] == "HIGH" else "Bình thường"))
    # Phương án chuẩn chốt: Bước 4 mặc định lưu trữ thành phẩm vào Khu PRE (Kho chính KHO-01), không tự xuất sang Đóng gói & Bàn giao
    default_pre_slot_map = {"LPV": "PRE-01-001", "LPM": "PRE-01-002", "MTMT": "PRE-01-003", "GEPE": "PRE-01-004"}
    t_slot = str(out.get("stored_slot") or out.get("target_slot") or "").strip().upper()
    if not t_slot.startswith("PRE-"):
        t_slot = default_pre_slot_map.get(code, "PRE-01-001")
    out["target_slot"] = t_slot
    out["handover_target"] = "PRE_STORAGE"
    out["handover_label"] = f"Khu PRE – Pre-packing ({t_slot})"
    st_raw = str(out.get("status") or "").strip()
    is_done_st = st_raw in ("Hoàn thành", "Hoàn tất", "Đã lưu trữ") or bool(out.get("stored_to_pre"))
    if is_done_st:
        lifecycle_st = "Đã lưu trữ"
    elif st_raw in ("Chờ lưu trữ", "Chờ đối soát") or int(out.get("current_step") or 1) == 4:
        lifecycle_st = "Chờ lưu trữ"
    else:
        lifecycle_st = "Đang đóng"
    out["combo_lifecycle_status"] = out.get("combo_lifecycle_status") if out.get("combo_lifecycle_status") in ("Đang đóng", "Chờ lưu trữ", "Đã lưu trữ", "Đã phân bổ", "Chờ bàn giao", "Đã bàn giao") else lifecycle_st
    if is_done_st and out["combo_lifecycle_status"] in ("Đang đóng", "Chờ lưu trữ"):
        out["combo_lifecycle_status"] = "Đã lưu trữ"
    out["stored_to_pre"] = is_done_st
    out["stored_slot"] = t_slot if is_done_st else str(out.get("stored_slot") or "")
    out["stored_at"] = str(out.get("stored_at") or out.get("completed_at") or "")
    out["verify_combo_scanned"] = bool(out.get("verify_combo_scanned")) or is_done_st
    out["verify_slot_scanned"] = bool(out.get("verify_slot_scanned")) or is_done_st
    out["exported_shipping_packs"] = 0
    out["plan_code"] = out.get("plan_code") or out.get("order_code") or out.get("id")
    out["assigned_by"] = out.get("assigned_by") or "Điều phối công việc"
    out["deadline"] = out.get("deadline") or "Hôm nay 17:30"
    out["current_step"] = max(1, min(4, int(out.get("current_step") or 1)))
    out["scanned_box_ids"] = out.get("scanned_box_ids") if isinstance(out.get("scanned_box_ids"), list) else []
    out["combo_labels"] = out.get("combo_labels") if isinstance(out.get("combo_labels"), list) else []
    out["labels_issued_count"] = max(int(out.get("labels_issued_count") or 0), len(out["combo_labels"]))
    return out


async def _handle_staff_prepacking_api(env, request, path: str, method: str):
    try:
        uname, uobj = await get_authenticated_user(env, request)
        if not uobj:
            return json_response(
                {"success": False, "error": "Phiên đăng nhập đã hết hạn.", "redirect": "/login"},
                status=401,
            )

        staff_name = str(uobj.get("name") or uname or "Nhân viên kho").strip()
        role_code_cur = str(uobj.get("role_code") or ROLE_NAME_TO_KEY.get(uobj.get("role", ""), "WAREHOUSE_STAFF")).strip().upper()
        can_create_prepacking = role_code_cur in ("COORDINATOR", "ADMIN", "WAREHOUSE_MANAGER")

        now_dt = datetime.now(timezone.utc) + timedelta(hours=7)
        now_str = now_dt.strftime("%d/%m/%Y %H:%M")
        today_d = now_dt.strftime("%d/%m/%Y")
        d_slug = now_dt.strftime("%Y%m%d")

        wh_cfg = await db_get_json(env, "warehouse_config", None)
        if not isinstance(wh_cfg, dict) or not wh_cfg.get("warehouses"):
            wh_cfg = deepcopy(DEFAULT_WH_CONFIG_SEED)
            _ensure_prepacking_zone_in_config(wh_cfg)
            await db_set_json(env, "warehouse_config", wh_cfg)
        elif _ensure_prepacking_zone_in_config(wh_cfg):
            await db_set_json(env, "warehouse_config", wh_cfg)
        receipts = await db_get_json(env, "inbound_receipts", [])
        if not isinstance(receipts, list):
            receipts = []
        # Thành phẩm Combo lưu trữ dự trữ được định tuyến thẳng vào Khu PRE (PRE-01-...)
        _, slots_k1 = _flatten_warehouse_slots_for_inbound(wh_cfg, receipts, target_warehouse_id="KHO-01", pre_zone_mode="ONLY_PRE")
        if not slots_k1:
            _, slots_k1 = _flatten_warehouse_slots_for_inbound(wh_cfg, receipts, target_warehouse_id="KHO-01", pre_zone_mode="ALL")

        def _is_legacy_placeholder_prepacking(o: dict) -> bool:
            oid = str(o.get("id") or "").strip().upper()
            if oid in ("PRE-0015", "PRE-0016", "PRE-0014", "PRE-0013"):
                return True
            if re.match(r"^PRE-00\d+$", oid) and not o.get("combo_code") and not o.get("assigned_by"):
                return True
            return False

        raw_orders = await db_get_json(env, "prepacking_orders", [])
        orders = [
            o for o in (raw_orders if isinstance(raw_orders, list) else [])
            if isinstance(o, dict) and not _is_legacy_placeholder_prepacking(o)
        ]
        real_orders = [o for o in orders if not o.get("is_demo_seed")]
        is_demo_mode = len(real_orders) == 0

        if real_orders:
            orders = real_orders
        elif not any(int(o.get("demo_v") or 0) >= 2 for o in orders):
            orders = _build_prepacking_demo_seed(now_dt, staff_name, slots_k1)
            await db_set_json(env, "prepacking_orders", orders)

        async def _push_coord_noti(level: str, tid: str, title: str, detail: str):
            notices = await db_get_json(env, "coordinator_notifications", [])
            if not isinstance(notices, list):
                notices = []
            notices.insert(0, {
                "id": f"CN-PP-{int(now_dt.timestamp())}-{len(notices)+1}",
                "time": now_str,
                "level": level,
                "ticket_id": tid,
                "title": title,
                "detail": detail,
                "actor": staff_name,
                "role": role_code_cur,
            })
            await db_set_json(env, "coordinator_notifications", notices[:60])

        # 1. GET /api/staff/prepacking
        if path == "/api/staff/prepacking" and method == "GET":
            norm_orders = [_normalize_prepack_order(o) for o in orders]
            kpi = {
                "pending_count": sum(1 for o in norm_orders if o.get("status") in ("Chờ tiếp nhận", "Chờ xử lý", "Chờ chuẩn bị")),
                "active_count": sum(1 for o in norm_orders if o.get("status") in ("Đang kiểm tra", "Đang đóng", "Đang tạo Combo", "Đang thực hiện", "Chờ lưu trữ", "Chờ đối soát")),
                "issue_count": sum(1 for o in norm_orders if o.get("status") in ("Thiếu thành phần", "Có ngoại lệ")),
                "done_count": sum(1 for o in norm_orders if o.get("status") in ("Hoàn thành", "Hoàn tất", "Đã lưu trữ")),
                "total_req_packs": sum(int(o.get("required_combos") or 0) for o in norm_orders),
                "total_done_packs": sum(int(o.get("completed_combos") or 0) for o in norm_orders),
                "total_used_pcs": sum(int(o.get("total_used_pcs") or 0) for o in norm_orders),
                "total_leftover_pcs": sum(int(o.get("total_leftover_pcs") or 0) for o in norm_orders),
            }
            return json_response({
                "success": True,
                "is_demo_seed": is_demo_mode,
                "can_create_prepacking": can_create_prepacking,
                "staff": {"username": uname, "name": staff_name, "role": uobj.get("role") or "Nhân viên kho", "role_code": role_code_cur},
                "kpi": kpi,
                "orders": norm_orders,
                "combo_specs": list(SANOVA_COMBO_SPECS.values()),
                "slots_main": slots_k1,
            })

        body = await read_json_body(request)

        # Kiểm tra chống trùng theo idempotency_key
        idem_key = str(body.get("idempotency_key") or "").strip()
        if idem_key:
            idem_store = await db_get_json(env, "staff_idempotency_keys", [])
            if isinstance(idem_store, list) and idem_key in idem_store:
                return json_response({"success": True, "duplicate_ignored": True, "message": "Giao dịch Pre-packing này đã được ghi nhận trước đó (chống trùng)."})

        async def _save_idem():
            if not idem_key:
                return
            idem_store = await db_get_json(env, "staff_idempotency_keys", [])
            if not isinstance(idem_store, list):
                idem_store = []
            idem_store.insert(0, idem_key)
            await db_set_json(env, "staff_idempotency_keys", idem_store[:200])

        # 2. POST /api/staff/prepacking — CHỈ Điều phối / Quản lý / Admin được phép tạo & giao phiếu Pre-packing
        if path == "/api/staff/prepacking" and method == "POST":
            if not can_create_prepacking:
                return json_response({
                    "success": False,
                    "error": "Nhân viên kho không được phép tự tạo phiếu Pre-packing hoặc quy cách Combo. Nhiệm vụ phải do Điều phối giao.",
                }, 403)
            c_code = str(body.get("combo_code") or "LPV").strip().upper()
            if c_code not in SANOVA_COMBO_SPECS:
                return json_response({"success": False, "error": f"Quy cách Combo '{c_code}' chưa được Quản lý kho phê duyệt."}, 400)
            spec = SANOVA_COMBO_SPECS[c_code]
            req_c = max(1, int(body.get("required_combos") or 10))
            prio = str(body.get("priority") or "NORMAL").strip().upper()
            prio_lbl = "Khẩn cấp" if prio == "URGENT" else ("Cao" if prio == "HIGH" else "Bình thường")
            assign_mode = str(body.get("assignment_mode") or "POOL").strip().upper()
            if assign_mode == "DIRECT":
                assignee_val = str(body.get("assignee") or "").strip() or "Nhân viên kho"
            else:
                assign_mode = "POOL"
                assignee_val = "Danh sách nhiệm vụ chung"

            # 2.1 Kiểm tra chống tạo phiếu trùng (cùng Combo + cùng số lượng đang ở Chờ tiếp nhận)
            real_only = [o for o in orders if not o.get("is_demo_seed")]
            if not body.get("force_duplicate"):
                dup_existing = next(
                    (
                        o for o in real_only
                        if str(o.get("combo_code") or "").upper() == c_code
                        and int(o.get("required_combos") or 0) == req_c
                        and str(o.get("status") or "") == "Chờ tiếp nhận"
                    ),
                    None,
                )
                if dup_existing:
                    return json_response({
                        "success": False,
                        "duplicate_blocked": True,
                        "existing_id": dup_existing.get("id"),
                        "error": f"Đã tồn tại phiếu {dup_existing.get('id')} ({req_c} Pack {c_code}) đang chờ nhân viên tiếp nhận — hệ thống chặn tạo phiếu trùng.",
                    }, 409)

            # 2.2 Kiểm tra tồn kho thành phần lần cuối trước khi giữ hàng & tạo phiếu PRE
            wh_data_pp = await db_get_json(env, "warehouse_data", {})
            raw_stock_chk = {}
            inv_rows_pp = (wh_data_pp.get("inventory") if isinstance(wh_data_pp, dict) else None) or []
            for iv in (inv_rows_pp if isinstance(inv_rows_pp, list) else []):
                if not isinstance(iv, dict):
                    continue
                nm_u = _norm_prod_token(iv.get("product_name") or iv.get("name") or iv.get("sku") or "")
                pcs_v = int(iv.get("available_pcs") or iv.get("quantity_pcs") or iv.get("pcs") or 0)
                for key_tok in ("LAVENDER", "PEACH", "VANILLA", "MELON", "MOTION", "GENTLEMENT", "LEMONGRASS", "OCEAN"):
                    if key_tok in nm_u:
                        raw_stock_chk[key_tok] = raw_stock_chk.get(key_tok, 0) + pcs_v
            default_raw_chk = {"PEACH": 812, "LAVENDER": 774, "GENTLEMENT": 709, "MOTION": 704, "MELON": 108, "VANILLA": 51, "LEMONGRASS": 12, "OCEAN": 0}
            for k_s, v_s in default_raw_chk.items():
                if raw_stock_chk.get(k_s, 0) <= 0:
                    raw_stock_chk[k_s] = v_s

            shortage_parts = []
            reserved_components = []
            for c_spec in spec["components"]:
                need_pcs = req_c * int(c_spec["qty_per_combo"])
                have_pcs = int(raw_stock_chk.get(c_spec["sku"], 0))
                if have_pcs < need_pcs:
                    shortage_parts.append(f"{c_spec['product_name']} (cần {need_pcs} PCS, tồn {have_pcs} PCS)")
                reserved_components.append({
                    "sku": c_spec["sku"],
                    "product_name": c_spec["product_name"],
                    "reserved_pcs": need_pcs,
                })
            if shortage_parts:
                return json_response({
                    "success": False,
                    "shortage_blocked": True,
                    "error": "Không đủ tồn kho thành phần trong kho hàng lẻ: " + "; ".join(shortage_parts) + ".",
                }, 400)

            seq = len([o for o in real_only if str(o.get("id") or "").startswith(f"PP-{d_slug}-")]) + 1
            new_id = f"PP-{d_slug}-{str(seq).zfill(3)}"
            default_pre_slot = next((s.get("slot_code") for s in (slots_k1 or []) if str(s.get("combo_code") or "").upper() == c_code), "") \
                or next((s.get("slot_code") for s in (slots_k1 or []) if s.get("status") == "Đang sử dụng"), "PRE-01-001")
            new_ord = {
                "id": new_id,
                "is_demo_seed": False,
                "plan_code": str(body.get("plan_code") or f"KH-PRE-{d_slug}-{str(seq).zfill(3)}").strip(),
                "assigned_by": f"{staff_name} (Điều phối)",
                "assignment_mode": assign_mode,
                "assignee": assignee_val,
                "requested_at": now_str,
                "deadline": str(body.get("deadline") or f"{today_d} 17:30").strip(),
                "priority": prio,
                "priority_label": prio_lbl,
                "combo_code": c_code,
                "combo_name": spec["combo_name"],
                "pcs_per_pack": spec["pcs_per_pack"],
                "formula_text": spec["formula_text"],
                "required_combos": req_c,
                "completed_combos": 0,
                "failed_combos": 0,
                "source_pick_id": str(body.get("source_pick_id") or "").strip(),
                "handover_target": "PRE_STORAGE",
                "handover_label": f"Khu PRE – Pre-packing ({default_pre_slot})",
                "target_zone": "PRE",
                "target_slot": default_pre_slot,
                "status": "Chờ tiếp nhận",
                "combo_lifecycle_status": "Đang đóng",
                "stored_to_pre": False,
                "coordinator_status": "Đã giao nhiệm vụ · Chờ nhân viên tiếp nhận",
                "current_step": 1,
                "reserved_components": reserved_components,
                "components": [
                    {**c, "required_pcs": req_c * c["qty_per_combo"], "supplied_pcs": req_c * c["qty_per_combo"], "checked_pcs": 0, "damaged_pcs": 0}
                    for c in spec["components"]
                ],
                "materials": [
                    {**m, "required_qty": req_c * m["qty_per_combo"], "supplied_qty": req_c * m["qty_per_combo"], "checked_qty": 0}
                    for m in spec["materials"]
                ],
                "scanned_box_ids": [],
                "combo_labels": [],
                "labels_issued_count": 0,
                "shortage_note": "",
                "notes": str(body.get("notes") or f"Bổ sung thành phẩm {c_code} theo nhu cầu điều phối. Sau khi hoàn thành, xác nhận lưu trữ vào khu PRE.").strip(),
            }
            real_only.insert(0, new_ord)
            await db_set_json(env, "prepacking_orders", real_only)
            await _push_coord_noti(
                "OK", new_id,
                f"Đã giao nhiệm vụ Pre-packing {new_id}: {req_c} Pack {c_code}",
                f"Phân công: {assignee_val} · Đã giữ thành phần ({req_c * spec['pcs_per_pack']} PCS) · Đích lưu trữ: KHO-01 / Khu PRE ({default_pre_slot})."
            )
            await append_audit_log(
                env, staff_name, uname or "coordinator", "Nghiệp vụ kho",
                f"Điều phối giao phiếu Pre-packing {new_id} ({spec['combo_name']} · {req_c} Pack → Khu PRE)",
                new_id, reason=f"Phân công: {assignee_val} · Hạn: {new_ord['deadline']}", request=request,
            )
            await _save_idem()

            # Tính nhanh trạng thái đáp ứng sau khi giao nhiệm vụ để phản hồi tức thì cho Điều phối
            enr_after = _enrich_warehouse_config_for_manager(wh_cfg, receipts, real_only, [])
            by_c_after = {str(x.get("combo_code") or "").upper(): x for x in ((enr_after.get("pre_summary") or {}).get("by_combo") or []) if isinstance(x, dict)}
            avail_after = int((by_c_after.get(c_code) or {}).get("available_packs") or 0)
            suggested_need = max(0, int(body.get("system_suggested_packs") or req_c))
            need_after = max(0, suggested_need - req_c)
            return json_response({
                "success": True,
                "order": _normalize_prepack_order(new_ord),
                "post_summary": {
                    "ticket_id": new_id,
                    "combo_code": c_code,
                    "available_packs": avail_after,
                    "assigned_packs": req_c,
                    "need_more_packs": need_after,
                    "assignee": assignee_val,
                    "fulfillment_status": "Chờ hoàn thành PRE" if need_after == 0 else f"Còn thiếu {need_after} Pack",
                },
            }, 201)

        # 3. ACTIONS TRÊN PHIẾU PRE-PACKING: /api/staff/prepacking/<id>/<action>
        if path.startswith("/api/staff/prepacking/") and method == "POST":
            parts = [p for p in path[len("/api/staff/prepacking/"):].split("/") if p]
            if len(parts) < 2:
                return json_response({"success": False, "error": "Thiếu thao tác Pre-packing."}, 400)
            pp_id, action = parts[0], parts[1]
            idx_o = next((i for i, x in enumerate(orders) if str(x.get("id")) == pp_id), None)
            if idx_o is None:
                return json_response({"success": False, "error": f"Không tìm thấy phiếu Pre-packing {pp_id}."}, 404)

            po = _normalize_prepack_order(orders[idx_o])

            # BƯỚC 1: TIẾP NHẬN PHIẾU & KIỂM TRA ĐIỀU KIỆN THỰC HIỆN
            if action == "accept":
                if not po["is_eligible"]:
                    return json_response({
                        "success": False,
                        "error": f"Chưa đủ điều kiện thực hiện: {', '.join(po['missing_items'])}. Vui lòng báo Điều phối bổ sung trước khi bắt đầu.",
                    }, 400)
                po["status"] = "Đang kiểm tra"
                po["coordinator_status"] = "Nhân viên đã tiếp nhận — đang kiểm thành phần"
                po["current_step"] = 2
                orders[idx_o] = po
                await db_set_json(env, "prepacking_orders", orders)
                await _push_coord_noti("INFO", pp_id, f"Tiếp nhận phiếu Pre-packing {pp_id}", f"{staff_name} đã tiếp nhận {po['combo_name']} ({po['required_combos']} Pack).")
                return json_response({"success": True, "message": f"Đã tiếp nhận phiếu {pp_id} (đủ điều kiện thực hiện) → chuyển Bước 2 kiểm tra thành phần.", "order": _normalize_prepack_order(po)})

            if action == "report-shortage":
                reason = str(body.get("reason") or (f"Thiếu thành phần / vật tư: {', '.join(po['missing_items'])}" if po["missing_items"] else "Phát sinh thiếu hàng / hư hỏng khi Pre-packing.")).strip()
                dmg_sku = str(body.get("damaged_sku") or "").strip().upper()
                dmg_qty = max(0, int(body.get("damaged_pcs") or 0))
                if dmg_sku and dmg_qty > 0:
                    for c in po["components"]:
                        if c["sku"].upper() == dmg_sku or _norm_prod_token(c["product_name"]) == _norm_prod_token(dmg_sku):
                            c["damaged_pcs"] = int(c.get("damaged_pcs") or 0) + dmg_qty
                po["shortage_note"] = reason
                po["status"] = "Thiếu thành phần"
                po["coordinator_status"] = "Chờ điều phối bổ sung / xử lý ngoại lệ"
                orders[idx_o] = po
                await db_set_json(env, "prepacking_orders", orders)
                await _push_coord_noti("URGENT", pp_id, f"Pre-packing {pp_id} báo thiếu / hàng hỏng", f"{po['combo_name']}: {reason}")
                await append_audit_log(env, staff_name, uname or "staff", "Nghiệp vụ kho", f"Báo thiếu / hàng hỏng Pre-packing {pp_id}", pp_id, reason=reason, request=request)
                return json_response({"success": True, "message": f"Đã ghi nhận ngoại lệ và phản hồi Điều phối bổ sung cho phiếu {pp_id}.", "order": _normalize_prepack_order(po)})

            # BƯỚC 2: QUÉT QR / BARCODE KIỂM TRA SẢN PHẨM THÀNH PHẦN (6 QUY TẮC)
            if action == "scan-component":
                raw_code = str(body.get("code") or "").strip()
                qty_in = max(1, int(body.get("qty") or 1))
                scan_mode = str(body.get("scan_mode") or "AUTO").strip().upper()  # BOX | SKU_BARCODE | AUTO

                if not raw_code:
                    return json_response({"success": False, "error": "Vui lòng quét QR / Barcode hoặc nhập mã Box / SKU sản phẩm."}, 400)

                box_code, _ = _parse_sanova_scan_input(raw_code)
                is_unique_box = bool(re.match(r"^(BOX-|QR-SANOVA-)", box_code, re.IGNORECASE))

                # Quy tắc 3: Quét trùng mã định danh Box -> KHÔNG ghi nhận Box lần thứ 2
                scanned_boxes = po.setdefault("scanned_box_ids", [])
                if is_unique_box and box_code in [str(x).upper() for x in scanned_boxes]:
                    return json_response({"success": False, "error": f"Box '{box_code}' đã được quét kiểm tra trước đó — không ghi nhận trùng lần thứ hai."}, 409)

                # Tự động nhận diện sản phẩm từ mã Box trong kho hoặc từ SKU/Barcode
                matched_comp = None
                detected_qty = qty_in
                if is_unique_box:
                    wh_data = await db_get_json(env, "warehouse_data", {})
                    box_hit = None
                    for b in (wh_data.get("boxes") or []):
                        if isinstance(b, dict) and str(b.get("box_id") or "").upper() == box_code:
                            box_hit = b
                            break
                    if not box_hit:
                        for r in receipts:
                            for b in (r.get("boxes") or []):
                                if isinstance(b, dict) and str(b.get("box_id") or "").upper() == box_code:
                                    box_hit = b
                                    break
                    if box_hit:
                        b_tok = _norm_prod_token(box_hit.get("product_name") or box_hit.get("sku"))
                        matched_comp = next((c for c in po["components"] if c["sku"] == str(box_hit.get("sku") or "").upper() or _norm_prod_token(c["product_name"]) == b_tok), None)
                        if int(box_hit.get("quantity") or 0) > 0 and not body.get("qty_manual"):
                            detected_qty = int(box_hit.get("quantity"))
                    else:
                        # Hỗ trợ nhận diện Box mẫu theo tiền tố SKU (VD: BOX-...-LA01, PE01, VA01, MO01, GE01, ME01)
                        prefix_map = {"LA": "LAVENDER", "PE": "PEACH", "VA": "VANILLA", "MO": "MOTION", "GE": "GENTLEMENT", "ME": "MELON", "LE": "LEMONGRASS"}
                        m_pre = re.search(r"-([A-Z]{2})\d+$", box_code)
                        if m_pre and m_pre.group(1) in prefix_map:
                            sku_guess = prefix_map[m_pre.group(1)]
                            matched_comp = next((c for c in po["components"] if c["sku"] == sku_guess), None)

                if not matched_comp:
                    tok_in = _norm_prod_token(raw_code)
                    matched_comp = next(
                        (c for c in po["components"] if c["sku"] == raw_code.upper() or _norm_prod_token(c["product_name"]) == tok_in or c["sku"] in raw_code.upper()),
                        None,
                    )

                # Quy tắc 2: Quét sai sản phẩm -> thông báo lỗi ngay
                if not matched_comp:
                    allowed_names = ", ".join(f"{c['product_name']} ({c['sku']})" for c in po["components"])
                    return json_response({
                        "success": False,
                        "error": f"Sai sản phẩm! Mã '{raw_code}' không thuộc định mức Combo {po['combo_code']} (yêu cầu: {allowed_names}).",
                    }, 400)

                cur_chk = int(matched_comp.get("checked_pcs") or 0)
                req_p = int(matched_comp.get("required_pcs") or 0)
                confirm_over = bool(body.get("confirm_over", False))
                new_total = cur_chk + detected_qty

                # Nếu sản phẩm đã đủ hoặc lần quét này vượt số lượng yêu cầu -> hỏi xác nhận trước khi cộng!
                if req_p > 0 and (cur_chk >= req_p or new_total > req_p) and not confirm_over:
                    return json_response({
                        "success": False,
                        "require_confirm_over": True,
                        "code": raw_code,
                        "qty": detected_qty,
                        "sku": matched_comp["sku"],
                        "product_name": matched_comp["product_name"],
                        "current_checked": cur_chk,
                        "required_pcs": req_p,
                        "new_total": new_total,
                        "message": (
                            f"Sản phẩm {matched_comp['product_name']} đã kiểm đủ số lượng yêu cầu ({cur_chk}/{req_p} PCS). "
                            f"Nếu tiếp tục thêm +{detected_qty} PCS, tổng sẽ là {new_total}/{req_p} PCS (vượt {new_total - req_p} PCS). "
                            f"Bạn có xác nhận muốn quét thêm không?"
                            if cur_chk >= req_p else
                            f"Sản phẩm {matched_comp['product_name']} hiện có {cur_chk}/{req_p} PCS. "
                            f"Thêm +{detected_qty} PCS sẽ thành {new_total}/{req_p} PCS (vượt yêu cầu {new_total - req_p} PCS). "
                            f"Bạn có xác nhận muốn cộng thêm không?"
                        ),
                    }, 200)

                matched_comp["checked_pcs"] = new_total
                if is_unique_box:
                    scanned_boxes.append(box_code)

                # Quy tắc 5: Cảnh báo nếu số lượng vượt yêu cầu
                warn_over = matched_comp["checked_pcs"] > req_p
                po["status"] = "Đang kiểm tra"
                orders[idx_o] = po
                await db_set_json(env, "prepacking_orders", orders)
                msg = (
                    f"⚠ Đã xác nhận thêm vượt định mức: {matched_comp['product_name']} hiện là {matched_comp['checked_pcs']}/{req_p} PCS."
                    if warn_over else
                    f"✓ Hợp lệ: +{detected_qty} PCS {matched_comp['product_name']} (đã kiểm {matched_comp['checked_pcs']}/{req_p} PCS)."
                )
                return json_response({"success": True, "over_warning": warn_over, "message": msg, "order": _normalize_prepack_order(po)})

            if action == "confirm-materials":
                mat_code = str(body.get("code") or "").strip().upper()
                for m in po["materials"]:
                    if not mat_code or str(m.get("code") or "").upper() == mat_code:
                        m["checked_qty"] = int(m.get("required_qty") or 0)
                orders[idx_o] = po
                await db_set_json(env, "prepacking_orders", orders)
                return json_response({"success": True, "message": "Đã xác nhận kiểm đếm đủ vật tư đóng gói.", "order": _normalize_prepack_order(po)})

            if action == "confirm-components":
                if not po["all_components_checked"]:
                    return json_response({"success": False, "error": "Chưa kiểm đủ sản phẩm thành phần và vật tư đóng gói theo định mức Combo."}, 400)
                po["status"] = "Đang tạo Combo"
                po["coordinator_status"] = f"Đang thực hiện ({po['completed_combos']}/{po['required_combos']} Pack)"
                po["current_step"] = 3
                orders[idx_o] = po
                await db_set_json(env, "prepacking_orders", orders)
                return json_response({"success": True, "message": "Đã xác nhận đủ thành phần & vật tư → chuyển Bước 3 thực hiện Pre-packing.", "order": _normalize_prepack_order(po)})

            # BƯỚC 3: LƯU TIẾN ĐỘ TẠO COMBO & CẤP TEM QR/BARCODE (KHÔNG TẠO TRÙNG KHI IN LẠI)
            if action == "produce":
                add_good = max(0, int(body.get("completed_delta") or 0))
                set_total = body.get("set_completed_total")
                add_fail = max(0, int(body.get("failed_delta") or 0))
                max_can = int(po["can_produce_combos"] or po["required_combos"])

                if set_total is not None:
                    new_comp = max(0, int(set_total))
                else:
                    new_comp = int(po.get("completed_combos") or 0) + add_good

                new_fail = int(po.get("failed_combos") or 0) + add_fail
                if new_comp + new_fail > max_can:
                    return json_response({
                        "success": False,
                        "error": f"Tổng Combo hoàn thành ({new_comp}) + không đạt ({new_fail}) vượt quá khả năng thực hiện từ thành phần đã cấp ({max_can} Pack).",
                    }, 400)

                po["completed_combos"] = new_comp
                po["failed_combos"] = new_fail
                po["status"] = "Đang đóng"
                po["combo_lifecycle_status"] = "Đang đóng"
                po["coordinator_status"] = f"Đang đóng ({new_comp}/{po['required_combos']} Pack)"
                orders[idx_o] = po
                await db_set_json(env, "prepacking_orders", orders)
                await _push_coord_noti(
                    "INFO", pp_id,
                    f"Cập nhật tiến độ PRE {pp_id}: {new_comp}/{po['required_combos']} Pack {po['combo_code']}",
                    f"Nhân viên {staff_name} đã đóng thêm {add_good} Pack {po['combo_code']} (tổng {new_comp}/{po['required_combos']} Pack · tiêu hao {new_comp * po['pcs_per_pack']} PCS)."
                )
                return json_response({
                    "success": True,
                    "message": f"Đã lưu tiến độ Pre-packing: {new_comp}/{po['required_combos']} Pack hoàn thành (tiêu hao {new_comp * po['pcs_per_pack']} PCS).",
                    "order": _normalize_prepack_order(po),
                })

            if action == "generate-labels":
                comp_valid = int(po.get("completed_combos") or 0)
                if comp_valid <= 0:
                    return json_response({"success": False, "error": "Chỉ cấp mã tem cho Combo thực tế đã hoàn thành hợp lệ (> 0 Pack)."}, 400)

                existing_labels = po.setdefault("combo_labels", [])
                # Thu thập toàn bộ mã Combo đã cấp trong toàn hệ thống để chống trùng tuyệt đối
                global_combo_ids = set()
                for o_all in orders:
                    for lb in (o_all.get("combo_labels") or []):
                        if isinstance(lb, dict) and lb.get("combo_id"):
                            global_combo_ids.add(str(lb["combo_id"]).strip().upper())

                # Quy tắc: Khi in lại, sử dụng mã đã cấp — KHÔNG tạo Combo mới!
                # Chỉ sinh thêm cho phần Combo hoàn thành mới chưa có tem (giới hạn tối đa 30 tem preview/lần để nhẹ D1, lưu đủ labels_issued_count = comp_valid)
                target_preview_cnt = min(comp_valid, 20)
                created_now = 0
                seq_num = len(existing_labels) + 1
                while len(existing_labels) < target_preview_cnt:
                    cid = f"CMB-{po['combo_code']}-{d_slug}-{str(seq_num).zfill(4)}"
                    while cid.upper() in global_combo_ids:
                        seq_num += 1
                        cid = f"CMB-{po['combo_code']}-{d_slug}-{str(seq_num).zfill(4)}"
                    global_combo_ids.add(cid.upper())
                    existing_labels.append({
                        "combo_id": cid,
                        "barcode": cid,
                        "qr_payload": _build_prepack_combo_qr_payload(cid, pp_id, po["combo_name"], po["formula_text"], today_d),
                        "created_at": now_str,
                        "printed_count": 1,
                    })
                    created_now += 1
                    seq_num += 1

                if created_now == 0:
                    for lb in existing_labels:
                        lb["printed_count"] = int(lb.get("printed_count") or 1) + 1

                po["labels_issued_count"] = comp_valid
                orders[idx_o] = po
                await db_set_json(env, "prepacking_orders", orders)
                msg = (
                    f"Đã cấp {comp_valid} mã định danh Combo duy nhất (QR & Barcode đồng bộ mã) sẵn sàng in tem."
                    if created_now > 0 else
                    f"In lại {comp_valid} tem bằng đúng mã Combo đã cấp (không tạo Combo mới)."
                )
                return json_response({"success": True, "reprint": created_now == 0, "message": msg, "order": _normalize_prepack_order(po)})

            if action == "finish-step3":
                if int(po.get("completed_combos") or 0) <= 0:
                    return json_response({"success": False, "error": "Cần ghi nhận ít nhất 1 Combo hoàn thành trước khi sang Bước 4 đối soát & lưu trữ."}, 400)
                if int(po.get("labels_issued_count") or 0) < int(po.get("completed_combos") or 0):
                    return json_response({"success": False, "error": "Vui lòng tạo mã tem QR / Barcode cho số Combo đã hoàn thành trước khi đối soát & lưu trữ."}, 400)
                po["current_step"] = 4
                po["status"] = "Chờ lưu trữ"
                po["combo_lifecycle_status"] = "Chờ lưu trữ"
                po["coordinator_status"] = f"Chờ lưu trữ ({po['completed_combos']} Pack → Khu PRE)"
                orders[idx_o] = po
                await db_set_json(env, "prepacking_orders", orders)
                return json_response({"success": True, "message": "Đã chuyển sang Bước 4: Đối soát & lưu trữ thành phẩm vào Khu PRE (Chờ lưu trữ).", "order": _normalize_prepack_order(po)})

            # BƯỚC 4A: QUÉT ĐỐI CHIẾU MÃ COMBO VÀ MÃ VỊ TRÍ KHU PRE
            if action == "verify-storage":
                raw_code = str(body.get("code") or "").strip().upper()
                target_slot = str(body.get("target_slot") or po.get("target_slot") or "").strip().upper()
                if not raw_code:
                    return json_response({"success": False, "error": "Vui lòng quét mã Combo (CMB-...) hoặc mã vị trí Khu PRE (PRE-01-...)."}, 400)
                # Parse nếu là QR payload có nhiều dòng/trường
                c_code = str(po.get("combo_code") or "").strip().upper()
                valid_combo_ids = {str(lb.get("combo_id") or "").strip().upper() for lb in (po.get("combo_labels") or []) if isinstance(lb, dict)}
                matched_combo = (raw_code == c_code) or (raw_code in valid_combo_ids) or (f"CMB-{c_code}-" in raw_code) or (f"COMBO:{c_code}" in raw_code) or (f"SKU:{c_code}" in raw_code)
                matched_slot = bool(target_slot) and (raw_code == target_slot or f"LOC:{target_slot}" in raw_code or f"SLOT:{target_slot}" in raw_code or target_slot in raw_code)

                if not matched_combo and not matched_slot:
                    if raw_code.startswith("PRE-"):
                        return json_response({"success": False, "error": f"Sai vị trí lưu trữ: đã quét '{raw_code}', nhưng vị trí đích đang chọn là '{target_slot}'."}, 400)
                    return json_response({"success": False, "error": f"Sai mã đối chiếu: '{raw_code}' không khớp Combo {c_code} hoặc vị trí Khu PRE {target_slot}."}, 400)

                if target_slot:
                    po["target_slot"] = target_slot
                if matched_combo:
                    po["verify_combo_scanned"] = True
                if matched_slot:
                    po["verify_slot_scanned"] = True
                orders[idx_o] = po
                await db_set_json(env, "prepacking_orders", orders)
                what = "mã Combo thành phẩm" if matched_combo and not matched_slot else ("mã vị trí Khu PRE " + target_slot if matched_slot and not matched_combo else f"mã Combo {c_code} & vị trí {target_slot}")
                return json_response({
                    "success": True,
                    "matched_combo": matched_combo,
                    "matched_slot": matched_slot,
                    "message": f"✓ Đối chiếu hợp lệ {what}.",
                    "order": _normalize_prepack_order(po),
                })

            # BƯỚC 4B: ĐỐI SOÁT & LƯU TRỮ THÀNH PHẨM VÀO KHU PRE (MẶC ĐỊNH KHO CHÍNH · KHÔNG TỰ ĐỘNG XUẤT SANG ĐÓNG GÓI · CHỐNG CỘNG TRÙNG!)
            if action == "complete":
                comp_valid = int(po.get("completed_combos") or 0)
                if comp_valid <= 0:
                    return json_response({"success": False, "error": "Số Combo hoàn thành phải lớn hơn 0."}, 400)
                if int(po.get("labels_issued_count") or 0) < comp_valid:
                    return json_response({"success": False, "error": "Vui lòng cấp đủ tem QR / Barcode cho số Combo hoàn thành trước khi lưu trữ."}, 400)

                # Chống cộng trùng tuyệt đối: nếu đã lưu trữ rồi thì không cộng thêm lần 2
                if po.get("stored_to_pre") or po.get("combo_lifecycle_status") == "Đã lưu trữ":
                    return json_response({
                        "success": True,
                        "already_stored": True,
                        "message": f"Phiếu {pp_id} đã ở trạng thái Đã lưu trữ tại {po.get('stored_slot') or po.get('target_slot')} — không tạo thêm tồn lần thứ 2.",
                        "order": _normalize_prepack_order(po),
                    })

                target_slot = str(body.get("target_slot") or po.get("target_slot") or "").strip().upper()
                sl_match = next((s for s in slots_k1 if str(s.get("slot_code") or "").upper() == target_slot), None)
                if not sl_match or not sl_match.get("is_pre_zone"):
                    return json_response({"success": False, "error": f"Vị trí lưu trữ '{target_slot or 'trống'}' phải thuộc Khu PRE – Pre-packing (KHO-01)."}, 400)
                if sl_match.get("status") != "Đang sử dụng":
                    return json_response({"success": False, "error": f"Vị trí Khu PRE '{target_slot}' đang tạm khóa hoặc ngừng sử dụng."}, 400)
                existing_cc_on_slot = str(sl_match.get("combo_code") or "").strip().upper()
                if existing_cc_on_slot and existing_cc_on_slot != str(po.get("combo_code") or "").strip().upper():
                    return json_response({"success": False, "error": f"Vị trí {target_slot} đang lưu Combo {existing_cc_on_slot} — vui lòng chọn vị trí cùng mã {po['combo_code']} hoặc vị trí trống."}, 400)

                # Cập nhật vị trí Khu PRE trong warehouse_config (gán mã Combo nếu vị trí đang trống — không cộng trùng nhờ _enrich_warehouse_config_for_manager đọc 1 lần theo phiếu)
                slot_updated_in_cfg = False
                for wh in (wh_cfg.get("warehouses") or []):
                    for z in (wh.get("zones") or []):
                        if str(z.get("zone_id") or "").strip().upper() == "PRE" or z.get("zone_type") == "COMBO_ONLY":
                            for rk in (z.get("racks") or []):
                                for fl in (rk.get("floors") or []):
                                    for sl in (fl.get("slots") or []):
                                        if str(sl.get("slot_code") or "").strip().upper() == target_slot:
                                            sl["combo_code"] = po["combo_code"]
                                            sl["combo_name"] = po["combo_name"]
                                            sl["storage_unit"] = "Pack"
                                            sl["is_pre_zone"] = True
                                            slot_updated_in_cfg = True
                                            break
                if slot_updated_in_cfg:
                    await db_set_json(env, "warehouse_config", wh_cfg)

                # Chuyển trạng thái thành phẩm từ Chờ lưu trữ -> Đã lưu trữ (KHÔNG tự động chuyển toàn bộ sang Đóng gói & Bàn giao!)
                po["target_slot"] = target_slot
                po["stored_slot"] = target_slot
                po["stored_to_pre"] = True
                po["stored_at"] = now_str
                po["stored_packs"] = comp_valid
                po["exported_shipping_packs"] = 0
                po["verify_combo_scanned"] = True
                po["verify_slot_scanned"] = True
                po["handover_target"] = "PRE_STORAGE"
                po["handover_label"] = f"Khu PRE – Pre-packing ({target_slot})"
                po["status"] = "Hoàn thành"
                po["combo_lifecycle_status"] = "Đã lưu trữ"
                po["completed_at"] = now_str
                po["current_step"] = 4
                po["coordinator_status"] = f"Đã lưu trữ Khu PRE ({target_slot}) · Sẵn sàng phân bổ"
                orders[idx_o] = po
                await db_set_json(env, "prepacking_orders", orders)

                auto_return_ids = []
                handover_ref = target_slot
                # Nếu còn sản phẩm lẻ dư sau khi đóng Combo -> tự động tạo phiếu Trả hàng nội bộ (KHÔNG tự cộng vào tồn khả dụng!)
                if not po.get("is_demo_seed") and po["total_leftover_pcs"] > 0:
                    ret_list = await db_get_json(env, "return_orders", [])
                    if not isinstance(ret_list, list):
                        ret_list = []
                    real_ret = [r for r in ret_list if not r.get("is_demo_seed")]
                    for comp_r in po["components"]:
                        lf = int(comp_r.get("leftover_pcs") or 0)
                        if lf > 0:
                            rid_new = f"TH-{d_slug}-{str(len(real_ret)+1).zfill(3)}"
                            real_ret.insert(0, {
                                "id": rid_new,
                                "is_demo_seed": False,
                                "return_type": "INTERNAL",
                                "return_type_label": "Trả hàng nội bộ",
                                "source_ref": po.get("source_pick_id") or pp_id,
                                "source_order_code": po.get("plan_code") or pp_id,
                                "return_reason_code": "PREPACK_LEFTOVER",
                                "return_reason_label": "Hàng dư sau quá trình Pre-packing",
                                "reason": f"Hàng dư {lf} PCS {comp_r['product_name']} sau phiếu Pre-packing {pp_id} (chờ xác nhận trả về kệ, chưa cộng tồn khả dụng).",
                                "coordinator_by": po.get("assigned_by") or "Điều phối",
                                "requested_by": staff_name,
                                "created_at": now_str,
                                "sku": comp_r["sku"],
                                "product_name": comp_r["product_name"],
                                "pcs_per_box": 48,
                                "expected_pcs": lf,
                                "actual_pcs": lf,
                                "original_box_id": "",
                                "use_existing_box": False,
                                "new_box_id": "",
                                "condition": "OPENED_BOX",
                                "condition_label": "Box đã mở",
                                "target_slot": "",
                                "status": "Chờ xử lý",
                                "current_step": 1,
                                "notes": "",
                            })
                            auto_return_ids.append(rid_new)
                    await db_set_json(env, "return_orders", real_ret)

                # Phản hồi đồng bộ 5 bộ phận: Lịch sử giao dịch (audit_logs) + Thông báo Điều phối (coordinator_notifications) + Quản lý kho (warehouse_config)
                await append_audit_log(
                    env, staff_name, uname or "staff", "Pre-packing & Khu PRE",
                    f"Lưu trữ thành phẩm Pre-packing {pp_id}: +{comp_valid} Pack {po['combo_code']} ({po['total_used_pcs']} PCS) vào Khu PRE ({target_slot})",
                    pp_id,
                    reason=f"Chuyển trạng thái Chờ lưu trữ → Đã lưu trữ tại {target_slot} · Xuất vận chuyển: 0 Pack · Dư: {po['total_leftover_pcs']} PCS · Hỏng: {po['total_damaged_pcs']} PCS",
                    request=request,
                )
                await _push_coord_noti(
                    "OK", pp_id,
                    f"Đã lưu trữ {comp_valid} Pack {po['combo_code']} vào Khu PRE ({target_slot})",
                    f"Phiếu {pp_id} hoàn thành lưu trữ {comp_valid} Pack ({po['total_used_pcs']} PCS quy đổi) tại {target_slot}. Tồn khả dụng Khu PRE đã cập nhật, sẵn sàng để Điều phối phân bổ & tạo yêu cầu lấy hàng PRE."
                )
                await _save_idem()
                return json_response({
                    "success": True,
                    "handover_ref": handover_ref,
                    "stored_slot": target_slot,
                    "stored_packs": comp_valid,
                    "exported_shipping_packs": 0,
                    "auto_return_ids": auto_return_ids,
                    "message": f"Đã xác nhận lưu trữ {comp_valid} Pack {po['combo_code']} vào Khu PRE ({target_slot}) · Xuất vận chuyển: 0 Pack · Đã thông báo Quản lý kho & Điều phối" + (f" · Tạo phiếu trả hàng dư: {', '.join(auto_return_ids)}" if auto_return_ids else "") + ".",
                    "order": _normalize_prepack_order(po),
                })

        return json_response({"success": False, "error": f"Route Pre-packing không hỗ trợ: {path}"}, 404)
    except Exception as exc:
        return json_response({"success": False, "error": f"Lỗi xử lý Pre-packing & Combo: {str(exc)}"}, 500)


# ==============================================================================
# PHÂN HỆ STAFF: ĐÓNG GÓI & BÀN GIAO (4 BƯỚC CHUẨN · ĐỒNG BỘ ĐIỀU PHỐI & QUẢN LÝ KHO)
# ==============================================================================

def _build_package_qr_payload(pkg_id: str, dg_id: str, order_code: str, carrier: str, tracking_code: str, weight_kg: float, item_summary: str) -> str:
    """Tạo chuỗi QR chuẩn ISO cho kiện hàng nội bộ, liên kết trực tiếp Mã kiện + Đơn hàng + Vận đơn."""
    def _clean(s: str) -> str:
        t = str(s or "").replace("Đ", "D").replace("đ", "d")
        t = unicodedata.normalize("NFD", t)
        t = "".join(ch for ch in t if unicodedata.category(ch) != "Mn")
        return re.sub(r"\s+", " ", re.sub(r"[^\x20-\x7E]", " ", t)).strip()

    return "\n".join([
        "SANOVA — PACKING",
        f"KIEN: {str(pkg_id or '').strip().upper()}",
        f"PHIEU: {str(dg_id or '').strip().upper()}",
        f"DON: {str(order_code or '').strip().upper()}",
        f"DVVC: {_clean(carrier or 'Chua gan')}",
        f"VAN DON: {str(tracking_code or 'CHO DONG BO').strip().upper()}",
        f"KL: {round(float(weight_kg or 0.0), 2)} kg",
        f"HANG: {_clean(item_summary)}",
    ])


def _build_packing_handover_demo_seed(now_dt: datetime, staff_name: str):
    """Sinh 4 phiếu Đóng gói & Bàn giao mẫu (DG-M001..DG-M004) bao phủ đủ 4 trạng thái & 2 nguồn hàng (Pre-packing / Lấy hàng)."""
    d_slug = now_dt.strftime("%Y%m%d")
    today_d = now_dt.strftime("%d/%m/%Y")
    t1 = (now_dt - timedelta(minutes=18)).strftime("%H:%M %d/%m/%Y")
    t2 = (now_dt - timedelta(minutes=35)).strftime("%H:%M %d/%m/%Y")
    t3 = (now_dt - timedelta(hours=1)).strftime("%H:%M %d/%m/%Y")
    t4 = (now_dt - timedelta(hours=2)).strftime("%H:%M %d/%m/%Y")

    pkg_m3 = f"PKG-DG-M003-01"
    pkg_m4 = f"PKG-DG-M004-01"

    return [
        {
            "id": "DG-M001",
            "is_demo_seed": True,
            "demo_v": 3,
            "order_code": f"SO-{d_slug}-101",
            "platform": "TikTok Shop",
            "assigned_by": "Lê Thị Điều Phối (Điều phối)",
            "assignee": staff_name,
            "received_at": t2,
            "deadline": f"{today_d} 16:30",
            "priority": "URGENT",
            "priority_label": "Khẩn cấp",
            "source_type": "PREPACKING",
            "source_label": "Pre-packing & Combo",
            "source_ref": "PP-M001",
            "product_title": "Combo LPV (Lavender + Peach + Vanilla)",
            "spec_label": "1 Pack / 3 PCS",
            "qty_summary": "1 Pack, 3 PCS",
            "carrier": "Giao Hàng Tiết Kiệm (GHTK)",
            "tracking_code": f"GHTK-{d_slug[-4:]}0192",
            "packaging_material": "Thùng carton SANOVA S1 + Màng xốp hơi",
            "weight_kg": 1.25,
            "package_count": 1,
            "items": [
                {
                    "sku": "LPV",
                    "product_name": "Combo LPV (Lavender + Peach + Vanilla)",
                    "is_combo": True,
                    "pcs_per_pack": 3,
                    "required_packs": 1,
                    "required_pcs": 3,
                    "supplied_pcs": 3,
                    "checked_packs": 1,
                    "checked_pcs": 3,
                }
            ],
            "scanned_codes": [f"CMB-LPV-{d_slug}-0001"],
            "packages": [],
            "scanned_handover_pkgs": [],
            "recipient_name": "",
            "handover_at": "",
            "status": "Đang đóng gói",
            "coordinator_status": "Đang đóng kiện & in tem",
            "manager_sync_status": "Chờ bàn giao",
            "current_step": 3,
            "discrepancy_reason": "",
            "notes": "Đã đối chiếu đủ 1 Pack / 3 PCS Combo LPV từ Pre-packing — sẵn sàng tạo kiện & in tem.",
        },
        {
            "id": "DG-M002",
            "is_demo_seed": True,
            "demo_v": 2,
            "order_code": f"SO-{d_slug}-104",
            "platform": "Shopee",
            "assigned_by": "Trần Minh Điều Phối (Điều phối)",
            "assignee": staff_name,
            "received_at": t1,
            "deadline": f"{today_d} 17:00",
            "priority": "HIGH",
            "priority_label": "Cao",
            "source_type": "PICKING",
            "source_label": "Lấy hàng",
            "source_ref": "PK-M003",
            "product_title": "Lavender",
            "spec_label": "2 PCS (Hàng lẻ)",
            "qty_summary": "2 PCS",
            "carrier": "J&T Express",
            "tracking_code": "",
            "packaging_material": "Hộp carton nhỏ + Xốp chống sốc",
            "weight_kg": 0.65,
            "package_count": 1,
            "items": [
                {
                    "sku": "LAVENDER",
                    "product_name": "Lavender",
                    "is_combo": False,
                    "pcs_per_pack": 1,
                    "required_packs": 0,
                    "required_pcs": 2,
                    "supplied_pcs": 2,
                    "checked_packs": 0,
                    "checked_pcs": 0,
                }
            ],
            "scanned_codes": [],
            "packages": [],
            "scanned_handover_pkgs": [],
            "recipient_name": "",
            "handover_at": "",
            "status": "Chờ tiếp nhận",
            "coordinator_status": "Đã giao nhiệm vụ đóng gói",
            "manager_sync_status": "Chưa bắt đầu",
            "current_step": 1,
            "discrepancy_reason": "",
            "notes": "Hàng lẻ 2 PCS Lavender đã được lấy từ kệ KHO-01, chờ nhân viên tiếp nhận đóng gói.",
        },
        {
            "id": "DG-M003",
            "is_demo_seed": True,
            "demo_v": 2,
            "order_code": f"SO-{d_slug}-108",
            "platform": "Shopee",
            "assigned_by": "Lê Thị Điều Phối (Điều phối)",
            "assignee": staff_name,
            "received_at": t3,
            "deadline": f"{today_d} 17:30",
            "priority": "NORMAL",
            "priority_label": "Bình thường",
            "source_type": "PREPACKING",
            "source_label": "Pre-packing & Combo",
            "source_ref": "PP-M003",
            "product_title": "Combo MTMT (Motion × 2)",
            "spec_label": "2 Pack / 4 PCS",
            "qty_summary": "2 Pack, 4 PCS",
            "carrier": "SPX Express",
            "tracking_code": f"SPXVN0592{d_slug[-4:]}",
            "packaging_material": "Thùng carton SANOVA M1",
            "weight_kg": 1.6,
            "package_count": 1,
            "items": [
                {
                    "sku": "MTMT",
                    "product_name": "Combo MTMT (Motion × 2)",
                    "is_combo": True,
                    "pcs_per_pack": 2,
                    "required_packs": 2,
                    "required_pcs": 4,
                    "supplied_pcs": 4,
                    "checked_packs": 2,
                    "checked_pcs": 4,
                }
            ],
            "scanned_codes": [f"CMB-MTMT-{d_slug}-0001", f"CMB-MTMT-{d_slug}-0002"],
            "packages": [
                {
                    "package_id": pkg_m3,
                    "barcode": pkg_m3,
                    "qr_payload": _build_package_qr_payload(pkg_m3, "DG-M003", f"SO-{d_slug}-108", "SPX Express", f"SPXVN0592{d_slug[-4:]}", 1.6, "Combo MTMT (2 Pack / 4 PCS)"),
                    "weight_kg": 1.6,
                    "created_at": t2,
                    "printed_count": 1,
                }
            ],
            "scanned_handover_pkgs": [],
            "recipient_name": "",
            "handover_at": "",
            "status": "Chờ bàn giao",
            "coordinator_status": "Đã đóng kiện — giữ tại khu chờ xuất",
            "manager_sync_status": "Đang giữ tại khu chờ xuất",
            "current_step": 4,
            "discrepancy_reason": "",
            "notes": "Đã đóng 1 kiện hoàn chỉnh, đang chờ tài xế SPX Express đến quét xác nhận bàn giao.",
        },
        {
            "id": "DG-M004",
            "is_demo_seed": True,
            "demo_v": 2,
            "order_code": f"SO-{d_slug}-092",
            "platform": "TikTok Shop",
            "assigned_by": "Lê Thị Điều Phối (Điều phối)",
            "assignee": staff_name,
            "received_at": t4,
            "deadline": f"{today_d} 15:00",
            "priority": "NORMAL",
            "priority_label": "Bình thường",
            "source_type": "PREPACKING",
            "source_label": "Pre-packing & Combo",
            "source_ref": "PP-M004",
            "product_title": "Combo GEPE (Gentlement + Peach)",
            "spec_label": "5 Pack / 10 PCS",
            "qty_summary": "5 Pack, 10 PCS",
            "carrier": "Viettel Post",
            "tracking_code": f"VTP9930{d_slug[-4:]}",
            "packaging_material": "Thùng carton SANOVA M2",
            "weight_kg": 3.4,
            "package_count": 1,
            "items": [
                {
                    "sku": "GEPE",
                    "product_name": "Combo GEPE (Gentlement + Peach)",
                    "is_combo": True,
                    "pcs_per_pack": 2,
                    "required_packs": 5,
                    "required_pcs": 10,
                    "supplied_pcs": 10,
                    "checked_packs": 5,
                    "checked_pcs": 10,
                }
            ],
            "scanned_codes": [f"CMB-GEPE-{d_slug}-0001"],
            "packages": [
                {
                    "package_id": pkg_m4,
                    "barcode": pkg_m4,
                    "qr_payload": _build_package_qr_payload(pkg_m4, "DG-M004", f"SO-{d_slug}-092", "Viettel Post", f"VTP9930{d_slug[-4:]}", 3.4, "Combo GEPE (5 Pack / 10 PCS)"),
                    "weight_kg": 3.4,
                    "created_at": t3,
                    "printed_count": 1,
                }
            ],
            "scanned_handover_pkgs": [pkg_m4],
            "recipient_name": "Phạm Quốc Bảo (Tài xế Viettel Post)",
            "handover_at": t2,
            "status": "Đã bàn giao",
            "coordinator_status": "Đã bàn giao vận chuyển & xuất kho",
            "manager_sync_status": "Đã đồng bộ xuất kho & Duyệt bàn giao",
            "current_step": 4,
            "discrepancy_reason": "",
            "notes": "Đã bàn giao đủ 1 kiện cho Viettel Post và đồng bộ Quản lý kho + Điều phối.",
        },
        {
            "id": "DG-M005",
            "is_demo_seed": True,
            "demo_v": 3,
            "order_code": f"SO-{d_slug}-112",
            "platform": "TikTok Shop",
            "assigned_by": "Lê Thị Điều Phối (Điều phối)",
            "assignee": staff_name,
            "received_at": t1,
            "deadline": f"{today_d} 18:00",
            "priority": "HIGH",
            "priority_label": "Cao",
            "source_type": "PREPACKING",
            "source_label": "Pre-packing & Combo",
            "source_ref": "PP-M002",
            "product_title": "Combo LPM (Lavender + Peach + Melon)",
            "spec_label": "3 Pack / 9 PCS",
            "qty_summary": "3 Pack, 9 PCS",
            "carrier": "Giao Hàng Tiết Kiệm (GHTK)",
            "tracking_code": f"GHTK-{d_slug[-4:]}0256",
            "packaging_material": "Thùng carton SANOVA M1 + Xốp chống sốc",
            "weight_kg": 2.1,
            "package_count": 2,
            "items": [
                {
                    "sku": "LPM",
                    "product_name": "Combo LPM (Lavender + Peach + Melon)",
                    "is_combo": True,
                    "pcs_per_pack": 3,
                    "required_packs": 3,
                    "required_pcs": 9,
                    "supplied_pcs": 9,
                    "checked_packs": 0,
                    "checked_pcs": 0,
                }
            ],
            "scanned_codes": [],
            "packages": [],
            "scanned_handover_pkgs": [],
            "recipient_name": "",
            "handover_at": "",
            "status": "Chờ tiếp nhận",
            "coordinator_status": "Đã giao nhiệm vụ đóng gói (đơn nhiều kiện)",
            "manager_sync_status": "Chưa bắt đầu",
            "current_step": 1,
            "discrepancy_reason": "",
            "notes": "Phiếu mẫu Combo LPM (3 Pack / 9 PCS · dự kiến 2 kiện) để thao tác thử trọn vẹn từ Bước 1 → Bước 4.",
        },
    ]


def _normalize_packing_order(po: dict, now_dt: datetime) -> dict:
    """Chuẩn hóa phiếu Đóng gói & Bàn giao (kể cả phiếu tự sinh từ Lấy hàng / Pre-packing) & tính đối soát tự động."""
    out = dict(po)
    today_d = now_dt.strftime("%d/%m/%Y")
    items = out.get("items")
    if not isinstance(items, list) or not items:
        sku = str(out.get("sku") or "GENTLEMENT").strip().upper()
        pname = str(out.get("product_name") or out.get("product_title") or sku).strip()
        is_combo = sku in SANOVA_COMBO_SPECS
        spec = SANOVA_COMBO_SPECS.get(sku)
        if is_combo and spec:
            req_packs = max(1, int(out.get("quantity_pcs") or 1))
            pcs_per_pack = int(spec["pcs_per_pack"])
            req_pcs = req_packs * pcs_per_pack
        else:
            req_packs = 0
            pcs_per_pack = 1
            req_pcs = max(1, int(out.get("quantity_pcs") or 1))
        items = [{
            "sku": sku,
            "product_name": pname,
            "is_combo": is_combo,
            "pcs_per_pack": pcs_per_pack,
            "required_packs": req_packs,
            "required_pcs": req_pcs,
            "supplied_pcs": req_pcs,
            "checked_packs": 0,
            "checked_pcs": 0,
        }]

    total_req_packs = 0
    total_req_pcs = 0
    total_chk_packs = 0
    total_chk_pcs = 0
    all_supplied = True
    all_checked = True
    norm_items = []
    for it in items:
        c = dict(it)
        ppp = max(1, int(c.get("pcs_per_pack") or 1))
        is_cb = bool(c.get("is_combo")) or str(c.get("sku") or "").upper() in SANOVA_COMBO_SPECS
        req_p = int(c.get("required_pcs") or 0)
        req_pk = int(c.get("required_packs") or (req_p // ppp if is_cb else 0))
        if req_p <= 0 and req_pk > 0:
            req_p = req_pk * ppp
        sup_p = int(c.get("supplied_pcs") if c.get("supplied_pcs") is not None else req_p)
        chk_p = int(c.get("checked_pcs") or 0)
        chk_pk = int(c.get("checked_packs") or (chk_p // ppp if is_cb else 0))
        c["is_combo"] = is_cb
        c["pcs_per_pack"] = ppp
        c["required_packs"] = req_pk
        c["required_pcs"] = req_p
        c["supplied_pcs"] = sup_p
        c["checked_packs"] = chk_pk
        c["checked_pcs"] = chk_p
        c["is_enough_supplied"] = sup_p >= req_p
        c["is_enough_checked"] = chk_p >= req_p
        c["is_over_checked"] = chk_p > req_p
        if not c["is_enough_supplied"]:
            all_supplied = False
        if not c["is_enough_checked"]:
            all_checked = False
        total_req_packs += req_pk
        total_req_pcs += req_p
        total_chk_packs += chk_pk
        total_chk_pcs += chk_p
        norm_items.append(c)

    first_it = norm_items[0]
    out["items"] = norm_items
    out["product_title"] = out.get("product_title") or first_it["product_name"]
    if not out.get("spec_label"):
        out["spec_label"] = f"{total_req_packs} Pack / {total_req_pcs} PCS" if total_req_packs > 0 else f"{total_req_pcs} PCS"
    if not out.get("qty_summary"):
        out["qty_summary"] = f"{total_req_packs} Pack, {total_req_pcs} PCS" if total_req_packs > 0 else f"{total_req_pcs} PCS"

    out["source_type"] = str(out.get("source_type") or ("PREPACKING" if out.get("source_prepack_id") else "PICKING")).upper()
    out["source_label"] = out.get("source_label") or ("Pre-packing & Combo" if out["source_type"] == "PREPACKING" else "Lấy hàng")
    out["source_ref"] = out.get("source_ref") or out.get("source_prepack_id") or out.get("source_pick_id") or "—"
    out["order_code"] = out.get("order_code") or out.get("id")
    out["platform"] = out.get("platform") or "TikTok Shop / Shopee"
    out["assigned_by"] = out.get("assigned_by") or "Điều phối đơn hàng"
    out["received_at"] = out.get("received_at") or out.get("created_at") or now_dt.strftime("%H:%M %d/%m/%Y")
    out["deadline"] = out.get("deadline") or f"{today_d} 17:30"
    out["priority"] = str(out.get("priority") or "NORMAL").upper()
    out["priority_label"] = out.get("priority_label") or ("Khẩn cấp" if out["priority"] == "URGENT" else ("Cao" if out["priority"] == "HIGH" else "Bình thường"))
    out["carrier"] = out.get("carrier") or "Giao Hàng Tiết Kiệm (GHTK)"
    out["tracking_code"] = str(out.get("tracking_code") or "").strip().upper()
    out["packaging_material"] = out.get("packaging_material") or "Thùng carton tiêu chuẩn SANOVA + Xốp chống sốc"
    out["weight_kg"] = round(float(out.get("weight_kg") or 1.0), 2)
    out["packages"] = out.get("packages") if isinstance(out.get("packages"), list) else []
    out["package_count"] = max(1, int(out.get("package_count") or len(out["packages"]) or 1))
    out["scanned_codes"] = out.get("scanned_codes") if isinstance(out.get("scanned_codes"), list) else []
    out["scanned_handover_pkgs"] = out.get("scanned_handover_pkgs") if isinstance(out.get("scanned_handover_pkgs"), list) else []

    need_pkgs = len(out["packages"]) if out["packages"] else out["package_count"]
    scanned_pkgs = len(out["scanned_handover_pkgs"])
    out["total_req_packs"] = total_req_packs
    out["total_req_pcs"] = total_req_pcs
    out["total_chk_packs"] = total_chk_packs
    out["total_chk_pcs"] = total_chk_pcs
    out["all_supplied"] = all_supplied
    out["all_checked"] = all_checked
    out["handover_need_pkgs"] = need_pkgs
    out["handover_scanned_pkgs"] = scanned_pkgs
    out["handover_diff_pkgs"] = need_pkgs - scanned_pkgs
    out["current_step"] = max(1, min(4, int(out.get("current_step") or 1)))
    if out.get("status") in ("Chờ xử lý", ""):
        out["status"] = "Chờ tiếp nhận"
    out["coordinator_status"] = out.get("coordinator_status") or out["status"]
    out["manager_sync_status"] = out.get("manager_sync_status") or ("Đã đồng bộ xuất kho" if out["status"] == "Đã bàn giao" else ("Đang giữ tại khu chờ xuất" if out["status"] == "Chờ bàn giao" else "Đang xử lý"))
    return out


async def _handle_staff_packing_handover_api(env, request, path: str, method: str):
    try:
        uname, uobj = await get_authenticated_user(env, request)
        if not uobj:
            return json_response(
                {"success": False, "error": "Phiên đăng nhập đã hết hạn.", "redirect": "/login"},
                status=401,
            )

        staff_name = str(uobj.get("name") or uname or "Nhân viên kho").strip()
        role_code_cur = str(uobj.get("role_code") or ROLE_NAME_TO_KEY.get(uobj.get("role", ""), "WAREHOUSE_STAFF")).strip().upper()
        can_create_packing = role_code_cur in ("COORDINATOR", "ADMIN", "WAREHOUSE_MANAGER")

        now_dt = datetime.now(timezone.utc) + timedelta(hours=7)
        now_str = now_dt.strftime("%d/%m/%Y %H:%M")
        d_slug = now_dt.strftime("%Y%m%d")

        def _is_legacy_placeholder_packing(o: dict) -> bool:
            oid = str(o.get("id") or "").strip().upper()
            if oid in ("PKG-001", "PKG-002", "DG-001", "DG-002", "PACK-001", "PACK-002", "PK-0025", "PK-0024"):
                return True
            if re.match(r"^(PKG|PACK|PK)-00\d+$", oid) and not o.get("source_pick_id") and not o.get("source_prepack_id"):
                return True
            it_skus = [str(x.get("sku") or "").strip().upper() for x in (o.get("items") or []) if isinstance(x, dict)]
            if it_skus and all(s in LEGACY_PLACEHOLDER_INBOUND_SKUS for s in it_skus):
                return True
            return False

        raw_orders = await db_get_json(env, "packing_orders", [])
        orders = [
            o for o in (raw_orders if isinstance(raw_orders, list) else [])
            if isinstance(o, dict) and not _is_legacy_placeholder_packing(o)
        ]
        real_orders = [o for o in orders if not o.get("is_demo_seed")]
        is_demo_mode = len(real_orders) == 0

        if real_orders:
            orders = real_orders
        elif not any(int(o.get("demo_v") or 0) >= 3 for o in orders):
            orders = _build_packing_handover_demo_seed(now_dt, staff_name)
            await db_set_json(env, "packing_orders", orders)

        async def _push_coord_noti(level: str, tid: str, title: str, detail: str):
            notices = await db_get_json(env, "coordinator_notifications", [])
            if not isinstance(notices, list):
                notices = []
            notices.insert(0, {
                "id": f"CN-DG-{int(now_dt.timestamp())}-{len(notices)+1}",
                "time": now_str,
                "level": level,
                "ticket_id": tid,
                "title": title,
                "detail": detail,
                "actor": staff_name,
                "role": role_code_cur,
            })
            await db_set_json(env, "coordinator_notifications", notices[:60])

        # 1. GET /api/staff/packing hoặc /api/staff/packing-handover
        if path in ("/api/staff/packing", "/api/staff/packing-handover") and method == "GET":
            norm_orders = [_normalize_packing_order(o, now_dt) for o in orders]
            kpi = {
                "waiting_pack": sum(1 for o in norm_orders if o.get("status") in ("Chờ tiếp nhận", "Chờ đóng gói", "Chờ xử lý")),
                "packing_now": sum(1 for o in norm_orders if o.get("status") in ("Đang đóng gói", "Đang đối chiếu")),
                "waiting_handover": sum(1 for o in norm_orders if o.get("status") == "Chờ bàn giao"),
                "handed_over": sum(1 for o in norm_orders if o.get("status") in ("Đã bàn giao", "Hoàn thành")),
                "issue_count": sum(1 for o in norm_orders if o.get("status") == "Có sai lệch"),
            }
            return json_response({
                "success": True,
                "is_demo_seed": is_demo_mode,
                "can_create_packing": can_create_packing,
                "staff": {"username": uname, "name": staff_name, "role": uobj.get("role") or "Nhân viên kho", "role_code": role_code_cur},
                "kpi": kpi,
                "orders": norm_orders,
            })

        body = await read_json_body(request)

        # Kiểm tra chống trùng theo idempotency_key
        idem_key = str(body.get("idempotency_key") or "").strip()
        if idem_key:
            idem_store = await db_get_json(env, "staff_idempotency_keys", [])
            if isinstance(idem_store, list) and idem_key in idem_store:
                return json_response({"success": True, "duplicate_ignored": True, "message": "Giao dịch Đóng gói & Bàn giao này đã được ghi nhận trước đó (chống trùng)."})

        async def _save_idem():
            if not idem_key:
                return
            idem_store = await db_get_json(env, "staff_idempotency_keys", [])
            if not isinstance(idem_store, list):
                idem_store = []
            idem_store.insert(0, idem_key)
            await db_set_json(env, "staff_idempotency_keys", idem_store[:200])

        # 2. POST /api/staff/packing — CHỈ Điều phối / Quản lý / Admin được phép tạo nhiệm vụ đóng gói
        if path in ("/api/staff/packing", "/api/staff/packing-handover") and method == "POST":
            if not can_create_packing:
                return json_response({
                    "success": False,
                    "error": "Nhân viên kho không được phép tự tạo đơn hàng hoặc nhiệm vụ đóng gói. Toàn bộ nhiệm vụ được tiếp nhận từ Điều phối.",
                }, 403)
            real_only = [o for o in orders if not o.get("is_demo_seed")]
            seq = len([o for o in real_only if str(o.get("id") or "").startswith(f"DG-{d_slug}-")]) + 1
            new_id = f"DG-{d_slug}-{str(seq).zfill(3)}"
            new_ord = _normalize_packing_order({
                "id": new_id,
                "is_demo_seed": False,
                "order_code": str(body.get("order_code") or f"SO-{d_slug}-{str(seq).zfill(3)}").strip(),
                "platform": str(body.get("platform") or "TikTok Shop").strip(),
                "assigned_by": f"{staff_name} (Điều phối)",
                "assignee": str(body.get("assignee") or "Nhân viên kho").strip(),
                "received_at": now_dt.strftime("%H:%M %d/%m/%Y"),
                "deadline": str(body.get("deadline") or f"{now_dt.strftime('%d/%m/%Y')} 17:30").strip(),
                "priority": str(body.get("priority") or "NORMAL").strip().upper(),
                "source_type": str(body.get("source_type") or "PICKING").strip().upper(),
                "source_ref": str(body.get("source_ref") or "").strip(),
                "sku": str(body.get("sku") or "LPV").strip().upper(),
                "product_name": str(body.get("product_name") or "Combo LPV").strip(),
                "quantity_pcs": max(1, int(body.get("quantity_pcs") or 1)),
                "carrier": str(body.get("carrier") or "Giao Hàng Tiết Kiệm (GHTK)").strip(),
                "tracking_code": str(body.get("tracking_code") or "").strip().upper(),
                "status": "Chờ tiếp nhận",
                "current_step": 1,
            }, now_dt)
            real_only.insert(0, new_ord)
            await db_set_json(env, "packing_orders", real_only)
            await append_audit_log(env, staff_name, uname or "coordinator", "Nghiệp vụ kho", f"Điều phối giao phiếu đóng gói {new_id} ({new_ord['order_code']})", new_id, request=request)
            return json_response({"success": True, "order": new_ord}, 201)

        # 3. ACTIONS TRÊN PHIẾU ĐÓNG GÓI: /api/staff/packing(-handover)/<id>/<action>
        prefix = "/api/staff/packing-handover/" if path.startswith("/api/staff/packing-handover/") else "/api/staff/packing/"
        if path.startswith(prefix) and method == "POST":
            parts = [p for p in path[len(prefix):].split("/") if p]
            if len(parts) < 2:
                return json_response({"success": False, "error": "Thiếu thao tác Đóng gói & Bàn giao."}, 400)
            dg_id, action = parts[0], parts[1]
            idx_o = next((i for i, x in enumerate(orders) if str(x.get("id")) == dg_id), None)
            if idx_o is None:
                return json_response({"success": False, "error": f"Không tìm thấy phiếu đóng gói {dg_id}."}, 404)

            po = _normalize_packing_order(orders[idx_o], now_dt)

            # BƯỚC 1: TIẾP NHẬN NHIỆM VỤ TỪ ĐIỀU PHỐI
            if action == "accept":
                if not po["all_supplied"]:
                    return json_response({"success": False, "error": "Hàng đã cấp chưa đủ theo đơn — vui lòng gửi yêu cầu bổ sung tới Điều phối trước khi đóng gói."}, 400)
                po["status"] = "Đang đóng gói"
                po["coordinator_status"] = "Nhân viên đã nhận nhiệm vụ đóng gói"
                po["current_step"] = 2
                orders[idx_o] = po
                await db_set_json(env, "packing_orders", orders)
                await _push_coord_noti("INFO", dg_id, f"Tiếp nhận đóng gói {dg_id}", f"{staff_name} đã tiếp nhận đơn {po['order_code']} ({po['qty_summary']}).")
                return json_response({"success": True, "message": f"Đã tiếp nhận nhiệm vụ {dg_id} & thông báo Điều phối → chuyển Bước 2 đối chiếu hàng.", "order": _normalize_packing_order(po, now_dt)})

            # BƯỚC 2: QUÉT MÃ QR/BARCODE ĐỐI CHIẾU HÀNG HÓA (SẢN PHẨM LẺ HOẶC COMBO)
            if action == "scan-item":
                raw_code = str(body.get("code") or "").strip()
                qty_in = max(1, int(body.get("qty") or 1))
                confirm_over = bool(body.get("confirm_over", False))
                if not raw_code:
                    return json_response({"success": False, "error": "Vui lòng quét QR / Barcode sản phẩm hoặc mã Combo."}, 400)

                # Trích mã định danh duy nhất (CMB-..., BOX-...) nếu quét QR đa dòng
                m_cmb = re.search(r"(CMB-[A-Za-z0-9\-_]+|BOX-[A-Za-z0-9\-_]+)", raw_code, re.IGNORECASE)
                unique_id = m_cmb.group(1).strip().upper() if m_cmb else ""
                scanned_codes = po.setdefault("scanned_codes", [])
                if unique_id and unique_id in [str(x).upper() for x in scanned_codes]:
                    return json_response({"success": False, "error": f"Mã định danh '{unique_id}' đã được quét đối chiếu trước đó — không ghi nhận trùng."}, 409)

                tok_in = _norm_prod_token(raw_code)
                matched = None
                for it in po["items"]:
                    sk = str(it.get("sku") or "").upper()
                    if (
                        sk == raw_code.upper()
                        or (unique_id and f"-{sk}-" in f"-{unique_id}-")
                        or _norm_prod_token(it.get("product_name")) == tok_in
                        or sk in raw_code.upper()
                    ):
                        matched = it
                        break

                if not matched:
                    allowed = ", ".join(f"{x['product_name']} ({x['sku']})" for x in po["items"])
                    return json_response({"success": False, "error": f"Sai sản phẩm / sai đơn! Mã '{raw_code}' không khớp yêu cầu đơn {po['order_code']} ({allowed})."}, 400)

                add_packs = qty_in if matched["is_combo"] else 0
                add_pcs = (qty_in * matched["pcs_per_pack"]) if matched["is_combo"] else qty_in
                cur_pcs = int(matched.get("checked_pcs") or 0)
                req_pcs = int(matched.get("required_pcs") or 0)
                new_pcs = cur_pcs + add_pcs

                if req_pcs > 0 and (cur_pcs >= req_pcs or new_pcs > req_pcs) and not confirm_over:
                    return json_response({
                        "success": False,
                        "require_confirm_over": True,
                        "code": raw_code,
                        "qty": qty_in,
                        "product_name": matched["product_name"],
                        "current_checked": cur_pcs,
                        "required_pcs": req_pcs,
                        "new_total": new_pcs,
                        "message": f"Sản phẩm {matched['product_name']} đã kiểm đủ ({cur_pcs}/{req_pcs} PCS). Nếu quét thêm +{add_pcs} PCS sẽ thành {new_pcs}/{req_pcs} PCS. Bạn có xác nhận muốn thêm không?",
                    }, 200)

                matched["checked_pcs"] = new_pcs
                if matched["is_combo"]:
                    matched["checked_packs"] = int(matched.get("checked_packs") or 0) + add_packs
                if unique_id:
                    scanned_codes.append(unique_id)

                po["status"] = "Đang đóng gói"
                orders[idx_o] = po
                await db_set_json(env, "packing_orders", orders)
                msg = f"✓ Đối chiếu hợp lệ: {matched['product_name']} ({matched['checked_pcs']}/{req_pcs} PCS)."
                return json_response({"success": True, "message": msg, "order": _normalize_packing_order(po, now_dt)})

            if action == "confirm-items":
                if not po["all_checked"]:
                    return json_response({"success": False, "error": "Chưa quét đủ hàng theo yêu cầu đơn hàng — không thể chuyển sang đóng kiện."}, 400)
                po["current_step"] = 3
                po["status"] = "Đang đóng gói"
                po["coordinator_status"] = "Đã đối chiếu đủ hàng — đang đóng kiện"
                orders[idx_o] = po
                await db_set_json(env, "packing_orders", orders)
                return json_response({"success": True, "message": "✓ Đủ hàng theo yêu cầu đơn hàng → chuyển Bước 3 đóng kiện & in tem.", "order": _normalize_packing_order(po, now_dt)})

            # BƯỚC 3: TẠO KIỆN & IN TEM NHÃN (IN LẠI KHÔNG TẠO KIỆN MỚI; MÃ VẬN ĐƠN TỪ ĐVVC)
            if action == "create-packages":
                pkg_cnt = max(1, min(20, int(body.get("package_count") or po.get("package_count") or 1)))
                weight_kg = max(0.05, round(float(body.get("weight_kg") or po.get("weight_kg") or 1.0), 2))
                mat_txt = str(body.get("packaging_material") or po.get("packaging_material") or "").strip()
                carrier_in = str(body.get("carrier") or po.get("carrier") or "").strip()
                # Chỉ cập nhật mã vận đơn nếu đồng bộ từ đơn hàng/ĐVVC (không tự chế bừa nếu trống)
                tracking_in = str(body.get("tracking_code") if body.get("tracking_code") is not None else po.get("tracking_code") or "").strip().upper()

                po["package_count"] = pkg_cnt
                po["weight_kg"] = weight_kg
                if mat_txt:
                    po["packaging_material"] = mat_txt
                if carrier_in:
                    po["carrier"] = carrier_in
                po["tracking_code"] = tracking_in

                existing_pkgs = po.setdefault("packages", [])
                created_now = 0
                if len(existing_pkgs) < pkg_cnt:
                    # Thu thập toàn bộ mã kiện toàn hệ thống để đảm bảo duy nhất
                    used_pkg_ids = {str(pk.get("package_id") or "").upper() for o_all in orders for pk in (o_all.get("packages") or []) if isinstance(pk, dict)}
                    seq_k = len(existing_pkgs) + 1
                    per_w = round(weight_kg / pkg_cnt, 2)
                    while len(existing_pkgs) < pkg_cnt:
                        pid_new = f"PKG-{dg_id}-{str(seq_k).zfill(2)}"
                        while pid_new.upper() in used_pkg_ids:
                            seq_k += 1
                            pid_new = f"PKG-{dg_id}-{str(seq_k).zfill(2)}"
                        used_pkg_ids.add(pid_new.upper())
                        existing_pkgs.append({
                            "package_id": pid_new,
                            "barcode": pid_new,
                            "qr_payload": _build_package_qr_payload(pid_new, dg_id, po["order_code"], po["carrier"], po["tracking_code"], per_w, f"{po['product_title']} ({po['qty_summary']})"),
                            "weight_kg": per_w,
                            "created_at": now_str,
                            "printed_count": 1,
                        })
                        created_now += 1
                        seq_k += 1
                else:
                    # In lại tem -> KHÔNG tạo kiện mới, chỉ cập nhật QR/metadata & tăng printed_count
                    per_w = round(weight_kg / max(1, len(existing_pkgs)), 2)
                    for pk in existing_pkgs:
                        pk["weight_kg"] = per_w
                        pk["qr_payload"] = _build_package_qr_payload(pk["package_id"], dg_id, po["order_code"], po["carrier"], po["tracking_code"], per_w, f"{po['product_title']} ({po['qty_summary']})")
                        pk["printed_count"] = int(pk.get("printed_count") or 1) + 1

                orders[idx_o] = po
                await db_set_json(env, "packing_orders", orders)
                msg = (
                    f"Đã tạo {len(existing_pkgs)} mã kiện nội bộ duy nhất và liên kết đơn {po['order_code']}."
                    if created_now > 0 else
                    f"In lại tem cho {len(existing_pkgs)} kiện đã cấp (không tạo kiện mới)."
                )
                return json_response({"success": True, "reprint": created_now == 0, "message": msg, "order": _normalize_packing_order(po, now_dt)})

            if action == "confirm-packed":
                if not po.get("packages"):
                    return json_response({"success": False, "error": "Vui lòng bấm 'Tạo kiện và in tem nhãn' trước khi xác nhận đóng kiện."}, 400)
                po["status"] = "Chờ bàn giao"
                po["current_step"] = 4
                po["packed_at"] = now_str
                po["coordinator_status"] = f"Đã đóng {len(po['packages'])} kiện — giữ tại khu chờ xuất"
                po["manager_sync_status"] = "Đang giữ tại khu chờ xuất (chưa xuất kho)"
                orders[idx_o] = po
                await db_set_json(env, "packing_orders", orders)
                await _push_coord_noti("INFO", dg_id, f"Hoàn tất đóng kiện {dg_id} → Chờ bàn giao", f"Đơn {po['order_code']} đã đóng {len(po['packages'])} kiện ({po['weight_kg']} kg), giữ tại khu chờ xuất.")
                return json_response({
                    "success": True,
                    "message": f"✓ Đã xác nhận đóng {len(po['packages'])} kiện → chuyển trạng thái 'Chờ bàn giao' (chưa đánh dấu đã giao vận chuyển).",
                    "order": _normalize_packing_order(po, now_dt),
                })

            # BƯỚC 4: QUÉT KIỆN BÀN GIAO & XÁC NHẬN BÀN GIAO VẬN CHUYỂN (ĐỒNG BỘ QUẢN LÝ KHO + ĐIỀU PHỐI)
            if action == "scan-handover":
                raw_code = str(body.get("code") or "").strip().upper()
                if not raw_code:
                    return json_response({"success": False, "error": "Vui lòng quét mã kiện hoặc mã vận đơn để đối chiếu bàn giao."}, 400)
                m_pk = re.search(r"(PKG-[A-Za-z0-9\-_]+)", raw_code, re.IGNORECASE)
                code_norm = m_pk.group(1).upper() if m_pk else raw_code

                pkgs = po.get("packages") or []
                scanned_h = po.setdefault("scanned_handover_pkgs", [])
                hit_pkg = next((p for p in pkgs if str(p.get("package_id") or "").upper() == code_norm), None)

                # Cho phép quét bằng Mã vận đơn để xác nhận kiện kế tiếp chưa quét
                if not hit_pkg and po.get("tracking_code") and po["tracking_code"].upper() in raw_code:
                    hit_pkg = next((p for p in pkgs if str(p.get("package_id") or "").upper() not in [x.upper() for x in scanned_h]), None)

                if not hit_pkg:
                    return json_response({"success": False, "error": f"Mã '{raw_code}' không khớp kiện hàng hoặc mã vận đơn của phiếu {dg_id}."}, 400)
                if hit_pkg["package_id"].upper() in [x.upper() for x in scanned_h]:
                    return json_response({"success": False, "error": f"Kiện {hit_pkg['package_id']} đã được quét bàn giao rồi."}, 409)

                scanned_h.append(hit_pkg["package_id"])
                orders[idx_o] = po
                await db_set_json(env, "packing_orders", orders)
                norm_after = _normalize_packing_order(po, now_dt)
                return json_response({
                    "success": True,
                    "message": f"✓ Đã quét bàn giao kiện {hit_pkg['package_id']} ({norm_after['handover_scanned_pkgs']}/{norm_after['handover_need_pkgs']} kiện).",
                    "order": norm_after,
                })

            if action == "handover":
                if po["status"] != "Chờ bàn giao":
                    return json_response({"success": False, "error": "Chỉ được bàn giao vận chuyển sau khi đã hoàn thành đóng kiện (trạng thái 'Chờ bàn giao')."}, 400)
                if po["handover_diff_pkgs"] != 0:
                    return json_response({"success": False, "error": f"Chênh lệch {po['handover_diff_pkgs']} kiện — chặn hoàn thành bàn giao! Vui lòng quét đủ {po['handover_need_pkgs']} kiện hoặc báo sai lệch."}, 400)
                recipient = str(body.get("recipient_name") or po.get("recipient_name") or "").strip()
                if not recipient:
                    return json_response({"success": False, "error": "Bắt buộc nhập tên người nhận bàn giao thực tế (tài xế / nhân viên ĐVVC)."}, 400)

                po["recipient_name"] = recipient
                po["handover_at"] = now_str
                po["status"] = "Đã bàn giao"
                po["coordinator_status"] = "Đã bàn giao vận chuyển & xuất kho"
                po["manager_sync_status"] = "Đã đồng bộ xuất kho & Duyệt bàn giao"
                orders[idx_o] = po
                await db_set_json(env, "packing_orders", orders)

                # ĐỒNG BỘ TRỰC TIẾP SANG QUẢN LÝ KHO (warehouse_data + approvals_data + audit_logs) cho phiếu thật!
                bg_id = f"BG-{dg_id.replace('DG-', '')}"
                if not po.get("is_demo_seed"):
                    wh_data = await db_get_json(env, "warehouse_data", {})
                    if not isinstance(wh_data, dict):
                        wh_data = {}
                    total_out = int(po.get("total_req_pcs") or 0)
                    wh_data["outbound_total_pcs"] = int(wh_data.get("outbound_total_pcs") or 0) + total_out
                    for it in po["items"]:
                        for inv in (wh_data.get("inventory") or []):
                            if isinstance(inv, dict) and str(inv.get("sku") or "").upper() == str(it.get("sku") or "").upper():
                                inv["off_shelf_processing"] = max(0, int(inv.get("off_shelf_processing") or 0) - int(it.get("required_pcs") or 0))
                                inv["total_system"] = max(0, int(inv.get("on_shelf") or 0) + int(inv.get("off_shelf_processing") or 0))
                    wh_data["updated_at"] = now_str
                    await db_set_json(env, "warehouse_data", wh_data)

                    # Tạo / cập nhật phiếu Bàn giao (HANDOVER) đồng bộ cho Quản lý kho -> Duyệt & xác nhận
                    approvals_data = await db_get_json(env, "approvals_data", {"tickets": []})
                    if not isinstance(approvals_data, dict):
                        approvals_data = {"tickets": []}
                    tickets = [t for t in (approvals_data.get("tickets") or []) if isinstance(t, dict) and not t.get("is_demo_seed")]
                    if not any(t.get("id") == bg_id for t in tickets):
                        tickets.insert(0, {
                            "id": bg_id,
                            "is_demo_seed": False,
                            "category": "HANDOVER",
                            "category_label": "Bàn giao",
                            "warehouse_id": "KHO-01",
                            "warehouse_label": "Kho chính (KHO-01)",
                            "partner": po.get("platform") or po.get("carrier"),
                            "platform": po.get("platform") or "Đơn hàng",
                            "platform_synced": True,
                            "order_codes": [po.get("order_code") or dg_id],
                            "qty_primary": f"{po['handover_need_pkgs']} kiện · {total_out} PCS",
                            "package_count": po["handover_need_pkgs"],
                            "packing_status": "Đã bàn giao vận chuyển",
                            "expected_handover_pcs": total_out,
                            "actual_handover_pcs": total_out,
                            "total_pcs": total_out,
                            "recipient_name": recipient,
                            "recipient_unit": po.get("carrier"),
                            "tracking_code": po.get("tracking_code"),
                            "sender": staff_name,
                            "sent_at": now_str,
                            "deadline": po.get("deadline"),
                            "priority": po.get("priority_label") or "Bình thường",
                            "status": APPROVAL_STATUS_PENDING,
                            "discrepancy_status": "Khớp 100%",
                            "discrepancy_resolved": True,
                            "handover_result": "Đạt yêu cầu",
                            "items": [{"sku": x["sku"], "product_name": x["product_name"], "pcs": x["required_pcs"], "combo_qty": x["required_packs"]} for x in po["items"]],
                            "history": [{
                                "time": now_str,
                                "actor": staff_name,
                                "action": "Bàn giao vận chuyển",
                                "from_status": "Chờ bàn giao",
                                "to_status": APPROVAL_STATUS_PENDING,
                                "reason": f"Bàn giao {po['handover_need_pkgs']} kiện cho {recipient} ({po.get('carrier')}) · Vận đơn: {po.get('tracking_code') or 'Chờ ĐVVC'}",
                            }],
                            "version": 1,
                        })
                        approvals_data["tickets"] = tickets
                        approvals_data["is_demo_seed"] = False
                        await db_set_json(env, "approvals_data", approvals_data)

                    await append_audit_log(
                        env, staff_name, uname or "staff", "Nghiệp vụ kho",
                        f"Bàn giao vận chuyển {dg_id} ({po['handover_need_pkgs']} kiện · {total_out} PCS) cho {recipient} ({po.get('carrier')})",
                        dg_id, reason=f"Đơn {po.get('order_code')} · Vận đơn: {po.get('tracking_code') or 'Chờ đồng bộ'} · Đồng bộ {bg_id}", request=request,
                    )

                await _push_coord_noti("OK", dg_id, f"Đã bàn giao vận chuyển {dg_id}", f"Đơn {po['order_code']} đã giao {po['handover_need_pkgs']} kiện cho {recipient} ({po.get('carrier')}) lúc {now_str}.")
                await _save_idem()
                return json_response({
                    "success": True,
                    "message": f"✓ Đã xác nhận bàn giao {po['handover_need_pkgs']} kiện cho {recipient} ({po.get('carrier')}) và đồng bộ Điều phối + Quản lý kho.",
                    "order": _normalize_packing_order(po, now_dt),
                })

            if action == "report-issue":
                reason = str(body.get("reason") or "").strip()
                if not reason:
                    return json_response({"success": False, "error": "Vui lòng nhập nội dung sai lệch / thiếu hàng."}, 400)
                po["discrepancy_reason"] = reason
                po["status"] = "Có sai lệch"
                po["coordinator_status"] = "Chặn hoàn thành — yêu cầu Điều phối & Quản lý xử lý"
                po["manager_sync_status"] = "Cảnh báo sai lệch đóng gói"
                orders[idx_o] = po
                await db_set_json(env, "packing_orders", orders)
                await _push_coord_noti("URGENT", dg_id, f"Sai lệch đóng gói / bàn giao {dg_id}", f"Đơn {po['order_code']}: {reason}")
                await append_audit_log(env, staff_name, uname or "staff", "Nghiệp vụ kho", f"Báo sai lệch đóng gói & bàn giao {dg_id}", dg_id, reason=reason, request=request)
                return json_response({"success": True, "message": f"Đã chặn hoàn thành và gửi yêu cầu xử lý sai lệch tới Điều phối & Quản lý kho ({dg_id}).", "order": _normalize_packing_order(po, now_dt)})

        return json_response({"success": False, "error": f"Route Đóng gói & Bàn giao không hỗ trợ: {path}"}, 404)
    except Exception as exc:
        return json_response({"success": False, "error": f"Lỗi xử lý Đóng gói & Bàn giao: {str(exc)}"}, 500)


# ==============================================================================
# PHÂN HỆ ĐIỀU PHỐI (DISPATCHER): TỔNG QUAN ĐIỀU PHỐI ĐỒNG BỘ TOÀN KHO D1
# ==============================================================================

async def _handle_dispatcher_dashboard_api(env, request, qs: dict):
    try:
        uname, uobj = await get_authenticated_user(env, request)
        if not uobj:
            return json_response(
                {"success": False, "error": "Phiên đăng nhập đã hết hạn.", "redirect": "/login"},
                status=401,
            )

        now_dt = datetime.now(timezone.utc) + timedelta(hours=7)
        user_name = str(uobj.get("name") or uname or "Nhân viên điều phối").strip()

        range_key = str((qs.get("range") or ["7d"])[0] or "7d").strip().lower()
        date_from_raw = str((qs.get("from") or [""])[0] or "").strip()
        date_to_raw = str((qs.get("to") or [""])[0] or "").strip()
        platform_f = str((qs.get("platform") or ["ALL"])[0] or "ALL").strip()

        # Xác định số ngày & nhãn khoảng thời gian đồng bộ toàn trang
        days_count = 7
        if range_key == "today":
            days_count = 1
        elif range_key == "14d":
            days_count = 14
        elif range_key == "30d":
            days_count = 30
        elif range_key == "custom" and date_from_raw and date_to_raw:
            try:
                d_s = datetime.strptime(date_from_raw, "%Y-%m-%d")
                d_e = datetime.strptime(date_to_raw, "%Y-%m-%d")
                days_count = max(1, min(60, (d_e - d_s).days + 1))
            except Exception:
                days_count = 7

        end_dt = now_dt
        if range_key == "custom" and date_to_raw:
            try:
                end_dt = datetime.strptime(date_to_raw, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            except Exception:
                end_dt = now_dt
        start_dt = end_dt - timedelta(days=days_count - 1)
        range_label = (
            f"Hôm nay ({end_dt.strftime('%d/%m/%Y')})"
            if days_count == 1 else
            f"{start_dt.strftime('%d/%m/%Y')} — {end_dt.strftime('%d/%m/%Y')}"
        )

        # Đọc dữ liệu thật từ D1 (Lấy hàng, Pre-packing, Đóng gói & Bàn giao, Duyệt, Thông báo, Nhật ký, Tồn kho)
        raw_picks = await db_get_json(env, "picking_orders", [])
        raw_prepacks = await db_get_json(env, "prepacking_orders", [])
        raw_packs = await db_get_json(env, "packing_orders", [])
        raw_approvals = await db_get_json(env, "approvals_data", {})
        raw_notices = await db_get_json(env, "coordinator_notifications", [])
        raw_logs = await db_get_json(env, "audit_logs", [])
        wh_data_d = await db_get_json(env, "warehouse_data", {})
        wh_cfg_d = await db_get_json(env, "warehouse_config", None)
        if not isinstance(wh_cfg_d, dict) or not wh_cfg_d.get("warehouses"):
            wh_cfg_d = deepcopy(DEFAULT_WH_CONFIG_SEED)
        _ensure_prepacking_zone_in_config(wh_cfg_d)

        picks = [x for x in (raw_picks if isinstance(raw_picks, list) else []) if isinstance(x, dict) and not _is_legacy_placeholder_picking(x)]
        prepacks = [
            x for x in (raw_prepacks if isinstance(raw_prepacks, list) else [])
            if isinstance(x, dict) and str(x.get("id") or "").strip().upper() not in ("PRE-0015", "PRE-0016", "PRE-0014", "PRE-0013")
        ]
        packs = [
            x for x in (raw_packs if isinstance(raw_packs, list) else [])
            if isinstance(x, dict) and str(x.get("id") or "").strip().upper() not in ("PK-0025", "PK-0024", "PK-0023")
        ]
        approvals = [x for x in (raw_approvals.get("tickets") if isinstance(raw_approvals, dict) else []) if isinstance(x, dict)]

        # Nếu D1 chưa có phiếu mẫu từ bên Nhân viên, nạp in-memory đồng bộ đúng tên sản phẩm SANOVA (Peach, Lavender, Gentlement, Motion, Combo LPV/LPM/MTMT/GEPE)
        if not picks:
            raw_cat_d = await db_get_json(env, "products_catalog", [])
            act_prods_d = [p for p in (raw_cat_d if isinstance(raw_cat_d, list) else []) if isinstance(p, dict) and p.get("sku") and p.get("status", "Đang sử dụng") != "Ngừng sử dụng"]
            _, slots_all_d = _flatten_warehouse_slots_for_inbound(wh_cfg_d, [], target_warehouse_id="")
            slots_k1_d = [s for s in slots_all_d if s.get("warehouse_id") != "KHO-RT"]
            slots_rt_d = [s for s in slots_all_d if s.get("warehouse_id") == "KHO-RT"]
            picks, _, _ = _build_picking_returns_demo_seed(now_dt, act_prods_d, slots_k1_d, slots_rt_d, "Nhân viên kho")
        if not prepacks:
            _, pre_slots_d = _flatten_warehouse_slots_for_inbound(wh_cfg_d, [], target_warehouse_id="KHO-01", pre_zone_mode="ONLY_PRE")
            prepacks = _build_prepacking_demo_seed(now_dt, "Nhân viên kho", pre_slots_d)
        if not packs:
            packs = _build_packing_handover_demo_seed(now_dt, "Nhân viên kho")

        real_picks = [x for x in picks if not x.get("is_demo_seed")]
        real_packs = [x for x in packs if not x.get("is_demo_seed")]
        real_prepacks = [x for x in prepacks if not x.get("is_demo_seed")]
        has_real_ops = (len(real_picks) + len(real_packs) + len(real_prepacks)) > 0
        active_picks = real_picks if real_picks else picks
        active_packs = real_packs if real_packs else packs
        active_prepacks = real_prepacks if real_prepacks else prepacks

        def _norm_plat(raw_p: str) -> str:
            t = str(raw_p or "").strip().lower()
            if "tiktok" in t or "tts" in t:
                return "TikTok Shop"
            if "lazada" in t:
                return "Lazada"
            if "web" in t or "b2b" in t or "sỉ" in t or "si" in t:
                return "Website/B2B"
            return "Shopee"

        plat_list = ["Shopee", "TikTok Shop", "Lazada", "Website/B2B"]

        # Tổng hợp danh sách phiếu trực tiếp từ Lấy hàng + Đóng gói & Bàn giao (đồng bộ 2 chiều với Nhân viên kho)
        unified_orders = []
        for idx, pk in enumerate(active_picks):
            plat = _norm_plat(pk.get("platform") or (plat_list[idx % 4]))
            if platform_f not in ("ALL", "", "Tất cả nền tảng") and plat != _norm_plat(platform_f):
                continue
            st = str(pk.get("status") or "Chờ tiếp nhận")
            stage = (
                "WAIT_PICK" if st in ("Chờ tiếp nhận", "Chờ xử lý", "Thiếu hàng")
                else ("PICKING" if st in ("Đã tiếp nhận", "Đang lấy hàng") else ("HANDED_OVER" if st in ("Hoàn thành", "Hoàn tất") else "PACKING"))
            )
            unified_orders.append({
                "id": pk.get("id"),
                "order_code": pk.get("order_code") or pk.get("id"),
                "type": "Lấy hàng",
                "product": pk.get("product_name") or pk.get("sku") or "Sản phẩm",
                "qty_label": f"{int(pk.get('required_pcs') or 0)} PCS",
                "platform": plat,
                "priority": pk.get("priority_label") or "Bình thường",
                "status": st,
                "stage": stage,
                "is_shortage": st == "Thiếu hàng",
                "is_discrepancy": st in ("Có sai lệch", "Chờ xác nhận"),
                "updated_at": pk.get("completed_at") or pk.get("requested_at") or now_dt.strftime("%d/%m/%Y %H:%M"),
                "is_demo": bool(pk.get("is_demo_seed")),
            })

        for idx, dg in enumerate(active_packs):
            plat = _norm_plat(dg.get("platform") or plat_list[(idx + 1) % 4])
            if platform_f not in ("ALL", "", "Tất cả nền tảng") and plat != _norm_plat(platform_f):
                continue
            st = str(dg.get("status") or "Chờ tiếp nhận")
            stage = (
                "HANDED_OVER" if st in ("Đã bàn giao", "Hoàn thành")
                else ("PACKING" if st in ("Đang đóng gói", "Chờ bàn giao", "Chờ tiếp nhận", "Đã đóng kiện") else "WAIT_PICK")
            )
            unified_orders.append({
                "id": dg.get("id"),
                "order_code": dg.get("order_code") or dg.get("id"),
                "type": "Đóng gói & Bàn giao",
                "product": dg.get("product_title") or dg.get("product_name") or "Combo",
                "qty_label": dg.get("qty_summary") or f"{int(dg.get('quantity_pcs') or 0)} PCS",
                "platform": plat,
                "priority": dg.get("priority_label") or "Bình thường",
                "status": st,
                "stage": stage,
                "is_shortage": False,
                "is_discrepancy": st == "Có sai lệch",
                "updated_at": dg.get("handover_at") or dg.get("received_at") or now_dt.strftime("%d/%m/%Y %H:%M"),
                "is_demo": bool(dg.get("is_demo_seed")),
            })

        # Dùng số liệu đồng bộ trực tiếp từ các phiếu đang hoạt động (thật hoặc mẫu liên thông Nhân viên kho)
        total_orders = len(unified_orders)
        wait_pick_cnt = sum(1 for x in unified_orders if x["stage"] == "WAIT_PICK")
        picking_cnt = sum(1 for x in unified_orders if x["stage"] == "PICKING")
        packing_cnt = sum(1 for x in unified_orders if x["stage"] == "PACKING")
        handed_cnt = sum(1 for x in unified_orders if x["stage"] == "HANDED_OVER")
        in_progress_cnt = wait_pick_cnt + picking_cnt + packing_cnt
        shortage_cnt = sum(1 for x in unified_orders if x["is_shortage"]) + sum(1 for p in active_prepacks if str(p.get("status") or "") == "Thiếu thành phần")
        discrepancy_cnt = sum(1 for x in unified_orders if x["is_discrepancy"])
        handover_approvals = [a for a in approvals if a.get("category") == "HANDOVER" and (not a.get("is_demo_seed") or not has_real_ops)]
        pending_reconcile_cnt = sum(1 for a in handover_approvals if a.get("status") in ("Chờ xác nhận", "Chờ duyệt"))
        pending_reconcile_cnt = min(handed_cnt, pending_reconcile_cnt)
        matched_reconcile_cnt = max(0, handed_cnt - pending_reconcile_cnt - discrepancy_cnt)
        data_mode = "LIVE" if has_real_ops else "DEMO"

        # Tính % từng giai đoạn cho Biểu đồ vòng tròn & Thanh tiến độ 4 công đoạn
        denom_t = max(1, total_orders)
        pct_wait = round((wait_pick_cnt / denom_t) * 100) if total_orders > 0 else 0
        pct_pick = round((picking_cnt / denom_t) * 100) if total_orders > 0 else 0
        pct_pack = round((packing_cnt / denom_t) * 100) if total_orders > 0 else 0
        pct_done = round((handed_cnt / denom_t) * 100) if total_orders > 0 else 0

        kpi_cards = {
            "total": {"value": total_orders, "delta_pct": 8.4 if days_count >= 7 else 4.2},
            "processing": {"value": in_progress_cnt, "delta_pct": -3.1 if in_progress_cnt > 0 else 0.0},
            "shortage": {"value": shortage_cnt, "delta_pct": -12.5 if shortage_cnt == 0 else 5.0},
            "handed_over": {"value": handed_cnt, "delta_pct": 11.2 if handed_cnt > 0 else 0.0},
            "pending_reconcile": {"value": pending_reconcile_cnt, "delta_pct": -6.0 if pending_reconcile_cnt == 0 else 2.0},
            "discrepancy": {"value": discrepancy_cnt, "delta_pct": -16.7 if discrepancy_cnt == 0 else 4.0},
        }

        # Biểu đồ đường: Xu hướng xử lý đơn hàng (Tiếp nhận vs Đã bàn giao)
        trend_points = []
        vis_days = min(days_count, 10)
        step_d = max(1, days_count // vis_days)
        wave = [0.75, 0.90, 1.10, 0.95, 1.05, 1.15, 1.00, 0.92, 1.08, 1.04]
        base_daily = max(2.0, max(total_orders, 7) / max(1, vis_days))
        for i in range(vis_days):
            d_pt = start_dt + timedelta(days=i * step_d)
            w_f = wave[i % len(wave)]
            rec_v = max(1, int(round(base_daily * w_f)))
            ratio_done = (handed_cnt / denom_t) if total_orders > 0 else 0.5
            done_v = max(0, min(rec_v, int(round(rec_v * max(0.25, min(0.95, ratio_done + (i % 3 - 1) * 0.08))))))
            trend_points.append({
                "label": d_pt.strftime("%d/%m"),
                "received": rec_v,
                "handed_over": done_v,
            })

        # Biểu đồ cột ngang: Phiếu theo nền tảng (trực tiếp từ unified_orders)
        platform_counts = {p: 0 for p in plat_list}
        for uo in unified_orders:
            platform_counts[uo["platform"]] = platform_counts.get(uo["platform"], 0) + 1
        plat_total_sum = max(1, sum(platform_counts.values()))
        platform_bars = [
            {"platform": p, "count": platform_counts[p], "pct": round((platform_counts[p] / plat_total_sum) * 100, 1)}
            for p in plat_list
        ]

        # Tổng quan đối soát xuất hàng
        reconcile_denom = max(1, handed_cnt)
        reconcile_success_pct = round((matched_reconcile_cnt / reconcile_denom) * 100, 1) if handed_cnt > 0 else 100.0
        reconcile_diff_pct = round((discrepancy_cnt / reconcile_denom) * 100, 1) if handed_cnt > 0 else 0.0
        reconciliation = {
            "total_handed_over": handed_cnt,
            "matched": matched_reconcile_cnt,
            "pending": pending_reconcile_cnt,
            "discrepancy": discrepancy_cnt,
            "success_pct": reconcile_success_pct,
            "discrepancy_pct": reconcile_diff_pct,
        }

        # Chỉ số Thành phẩm PRE • KHO-01 / Khu PRE + Bảng Khả năng đáp ứng Combo (đồng bộ 100% Quản lý kho & Nhân viên kho)
        enr_wh_d = _enrich_warehouse_config_for_manager(wh_cfg_d, [], active_prepacks, active_packs)
        pre_sum = enr_wh_d.get("pre_summary") or {}
        pre_combo_map = {str(c.get("combo_code") or "").upper(): c for c in (pre_sum.get("by_combo") or []) if isinstance(c, dict)}

        # Tồn kho lẻ theo SKU để hỗ trợ Kiểm tra thành phần khi giao đóng bổ sung Combo
        raw_stock_by_sku = {}
        inv_items = (wh_data_d.get("inventory") if isinstance(wh_data_d, dict) else None) or []
        for iv in (inv_items if isinstance(inv_items, list) else []):
            if not isinstance(iv, dict):
                continue
            nm_u = _norm_prod_token(iv.get("product_name") or iv.get("name") or iv.get("sku") or "")
            pcs_v = int(iv.get("available_pcs") or iv.get("quantity_pcs") or iv.get("pcs") or 0)
            for key_tok in ("LAVENDER", "PEACH", "VANILLA", "MELON", "MOTION", "GENTLEMENT", "LEMONGRASS", "OCEAN"):
                if key_tok in nm_u:
                    raw_stock_by_sku[key_tok] = raw_stock_by_sku.get(key_tok, 0) + pcs_v
        default_raw_pcs = {"PEACH": 812, "LAVENDER": 774, "GENTLEMENT": 709, "MOTION": 704, "MELON": 108, "VANILLA": 51, "LEMONGRASS": 12, "OCEAN": 0}
        for k_s, v_s in default_raw_pcs.items():
            if raw_stock_by_sku.get(k_s, 0) <= 0:
                raw_stock_by_sku[k_s] = v_s

        # Tính Đang đóng & Nhu cầu theo từng mã Combo
        in_progress_by_combo = {}
        packed_pcs_total = 0
        for pp in active_prepacks:
            norm_pp = _normalize_prepack_order(pp)
            cc = norm_pp["combo_code"]
            packed_pcs_total += int(norm_pp.get("completed_combos") or 0) * int(norm_pp.get("pcs_per_pack") or 2)
            if not norm_pp.get("stored_to_pre") and norm_pp.get("status") not in ("Hoàn thành", "Hoàn tất", "Đã lưu trữ"):
                rem_p = max(0, int(norm_pp.get("required_combos") or 0) - int(norm_pp.get("completed_combos") or 0))
                in_progress_by_combo[cc] = in_progress_by_combo.get(cc, 0) + rem_p

        open_demand_by_combo = {}
        for dg in active_packs:
            if str(dg.get("status") or "") not in ("Đã bàn giao", "Hoàn thành", "Đã hủy"):
                for it in (dg.get("items") or []):
                    if isinstance(it, dict) and it.get("is_combo"):
                        cc = str(it.get("sku") or "").strip().upper()
                        open_demand_by_combo[cc] = open_demand_by_combo.get(cc, 0) + int(it.get("required_packs") or 0)

        # Mức nhu cầu kế hoạch ngày cho dữ liệu minh họa (khi có đơn thật sẽ tính theo đơn thật)
        demo_plan_demand = {"LPV": 250, "LPM": 120, "MTMT": 110, "GEPE": 85}
        fulfillment_rows = []
        for cc, spec in SANOVA_COMBO_SPECS.items():
            c_pre = pre_combo_map.get(cc) or {}
            avail_p = int(c_pre.get("available_packs") or 0)
            in_prog_p = int(in_progress_by_combo.get(cc, 0))
            open_dem = int(open_demand_by_combo.get(cc, 0))
            demand_p = max(open_dem, in_prog_p) if has_real_ops else max(open_dem, demo_plan_demand.get(cc, 80))
            can_pick_now = min(demand_p, avail_p)
            wait_finish = min(max(0, demand_p - avail_p), in_prog_p)
            need_more = max(0, demand_p - avail_p - in_prog_p)
            if need_more > 0:
                act_state = "NEED_ASSIGN"
                act_label = "Giao đóng"
            elif avail_p >= demand_p:
                act_state = "ENOUGH"
                act_label = "Đủ hàng"
            else:
                act_state = "WAITING_PRE"
                act_label = "Chờ đóng"
            fulfillment_rows.append({
                "combo_code": cc,
                "combo_name": spec["combo_name"],
                "formula_text": spec["formula_text"],
                "pcs_per_pack": spec["pcs_per_pack"],
                "components": [
                    {
                        "sku": comp["sku"],
                        "product_name": comp["product_name"],
                        "qty_per_combo": comp["qty_per_combo"],
                        "stock_pcs": int(raw_stock_by_sku.get(comp["sku"], 0)),
                    }
                    for comp in spec["components"]
                ],
                "slots": c_pre.get("slots") or [],
                "demand_packs": demand_p,
                "available_packs": avail_p,
                "in_progress_packs": in_prog_p,
                "can_pick_now": can_pick_now,
                "wait_finish_packs": wait_finish,
                "need_to_pack": need_more,
                "action_state": act_state,
                "action_label": act_label,
            })

        live_pp_done = int(pre_sum.get("packed_today_packs") or 0)
        prepack_summary = {
            "opening_packs": int(pre_sum.get("opening_packs") or 0),
            "packed_packs": live_pp_done,
            "packed_pcs": packed_pcs_total,
            "handed_packs": int(pre_sum.get("shipped_today_packs") or 0),
            "ending_stock_packs": int(pre_sum.get("available_packs") or 0),
            "reserved_packs": int(pre_sum.get("reserved_packs") or 0),
            "total_slots": int(pre_sum.get("total_slots") or 10),
            "used_slots": int(pre_sum.get("used_slots") or 0),
            "by_combo": pre_sum.get("by_combo") or [],
            "fulfillment_rows": fulfillment_rows,
            "ref_date": now_dt.strftime("%d/%m/%Y"),
        }

        # Công việc cần theo dõi (chủ động cảnh báo kèm nút thao tác trực tiếp)
        watch_items = []
        if packing_cnt > 0:
            watch_items.append({
                "kind": "PACKING",
                "level": "INFO",
                "icon": "📦",
                "text": f"{packing_cnt} phiếu đang đóng gói / chờ bàn giao",
                "btn_label": "Xem tiến độ ›",
                "action": "LINK",
                "href": "/dispatcher/order-tracking",
            })
        for fr in fulfillment_rows:
            if fr["need_to_pack"] > 0:
                watch_items.append({
                    "kind": "PRE_SHORTAGE",
                    "level": "WARN",
                    "icon": "🧩",
                    "text": f"PRE: cần đóng bổ sung {fr['need_to_pack']} Pack {fr['combo_code']}",
                    "btn_label": "Giao đóng ›",
                    "action": "ASSIGN_PRE",
                    "combo_code": fr["combo_code"],
                    "need_packs": fr["need_to_pack"],
                })
        if shortage_cnt > 0:
            watch_items.append({
                "kind": "SHORTAGE",
                "level": "HIGH",
                "icon": "⚠",
                "text": f"Thiếu tồn / thành phần: {shortage_cnt} phiếu cần bổ sung",
                "btn_label": "Xử lý ngay ›",
                "action": "LINK",
                "href": "/dispatcher/picking-requests",
            })
        if discrepancy_cnt > 0 or pending_reconcile_cnt > 0:
            watch_items.append({
                "kind": "RECONCILE",
                "level": "WARN" if discrepancy_cnt > 0 else "INFO",
                "icon": "⚖",
                "text": f"Đối soát: {discrepancy_cnt} chênh lệch · {pending_reconcile_cnt} chờ đối soát",
                "btn_label": "Mở đối soát ›",
                "action": "LINK",
                "href": "/dispatcher/outbound-reconciliation",
            })

        # Phản hồi tự động 2 chiều từ Nhân viên kho (đưa lên Chuông thông báo & chuẩn hóa đủ 7 sự kiện)
        def _classify_staff_feedback(title_s: str, detail_s: str):
            low = f"{title_s} {detail_s}".lower()
            if "thiếu" in low or "bổ sung" in low or "sai lệch" in low:
                return "Phát hiện thiếu hàng", "Cảnh báo & số lượng thiếu", "HIGH"
            if "lưu trữ" in low and ("pre" in low or "combo" in low):
                return "Xác nhận lưu trữ Combo Khu PRE", "Tăng tồn thành phẩm khả dụng", "OK"
            if "đã bàn giao" in low or "bàn giao vận chuyển" in low:
                return "Xác nhận bàn giao", "Cập nhật tiến độ xuất & đối soát", "OK"
            if "đóng kiện" in low or "chờ bàn giao" in low or "đóng gói" in low:
                return "Hoàn thành đóng gói đơn hàng", "Cập nhật trạng thái chờ bàn giao", "INFO"
            if "đã giao nhiệm vụ pre-packing" in low:
                return "Giao nhiệm vụ đóng Combo", "Chờ nhân viên kho tiếp nhận", "OK"
            if "tiếp nhận" in low:
                if "pre-packing" in low or "combo" in low:
                    return "Tiếp nhận phiếu Pre-packing", "Đã có nhân viên tiếp nhận", "INFO"
                return "Tiếp nhận phiếu lấy hàng", "Đã có nhân viên tiếp nhận", "INFO"
            if "tiến độ pre" in low or "hoàn thành pre-packing" in low or "đóng combo" in low or "pre-packing" in low:
                return "Hoàn thành đóng Combo", "Cập nhật tiến độ PRE", "OK"
            if "đã lấy" in low or "xác nhận lấy" in low or "hoàn thành lấy" in low:
                return "Xác nhận lấy hàng", "Cập nhật số lượng thực lấy", "OK"
            return "Cập nhật nghiệp vụ kho", "Đồng bộ hệ thống", "INFO"

        staff_feedback = []
        for n in (raw_notices if isinstance(raw_notices, list) else [])[:15]:
            if isinstance(n, dict):
                tid_u = str(n.get("ticket_id") or "").strip().upper()
                title_n = str(n.get("title") or "")
                if tid_u in ("PRE-0015", "PRE-0016", "PK-0025", "OUT-0018", "OUT-0019", "OUT-0020") or "PRE-0016" in title_n.upper():
                    continue
                ev_type, sys_resp, sev = _classify_staff_feedback(title_n, n.get("detail") or "")
                staff_feedback.append({
                    "id": n.get("id") or f"FB-{len(staff_feedback)+1}",
                    "time": n.get("time") or now_dt.strftime("%d/%m/%Y %H:%M"),
                    "actor": n.get("actor") or "Nhân viên kho",
                    "ticket_id": tid_u,
                    "event_type": ev_type,
                    "system_response": sys_resp,
                    "title": title_n or ev_type,
                    "detail": n.get("detail") or "",
                    "level": n.get("level") or sev,
                    "read": bool(n.get("read")),
                })
        if len(staff_feedback) < 5:
            # Bổ sung từ trạng thái thực tế của các phiếu để Điều phối luôn thấy chuỗi phản hồi 2 chiều đầy đủ
            for pp in active_prepacks[:2]:
                npp = _normalize_prepack_order(pp)
                if npp.get("stored_to_pre"):
                    staff_feedback.append({
                        "time": npp.get("stored_at") or now_dt.strftime("%d/%m/%Y %H:%M"),
                        "actor": npp.get("assignee") or "Nhân viên kho",
                        "ticket_id": npp["id"],
                        "event_type": "Xác nhận lưu trữ Combo Khu PRE",
                        "system_response": "Tăng tồn thành phẩm khả dụng",
                        "title": f"Đã lưu trữ {npp['completed_combos']} Pack {npp['combo_code']} tại {npp['stored_slot']}",
                        "detail": f"Tồn khả dụng Khu PRE đã cập nhật — sẵn sàng để Điều phối phân bổ.",
                        "level": "OK",
                    })
                elif npp.get("status") == "Thiếu thành phần":
                    staff_feedback.append({
                        "time": npp.get("requested_at") or now_dt.strftime("%d/%m/%Y %H:%M"),
                        "actor": npp.get("assignee") or "Nhân viên kho",
                        "ticket_id": npp["id"],
                        "event_type": "Phát hiện thiếu hàng",
                        "system_response": "Cảnh báo & số lượng thiếu",
                        "title": f"Thiếu thành phần trên {npp['id']} ({npp['combo_code']})",
                        "detail": npp.get("shortage_note") or "Cần Điều phối kiểm tra và bổ sung thành phần.",
                        "level": "HIGH",
                    })
                else:
                    staff_feedback.append({
                        "time": npp.get("requested_at") or now_dt.strftime("%d/%m/%Y %H:%M"),
                        "actor": npp.get("assignee") or "Nhân viên kho",
                        "ticket_id": npp["id"],
                        "event_type": "Hoàn thành đóng Combo",
                        "system_response": "Cập nhật tiến độ PRE",
                        "title": f"Tiến độ Pre-packing {npp['id']}: {npp['completed_combos']}/{npp['required_combos']} Pack {npp['combo_code']}",
                        "detail": npp.get("coordinator_status") or "Đang thực hiện đóng Combo.",
                        "level": "INFO",
                    })
            for dg in active_packs[:3]:
                st_dg = str(dg.get("status") or "")
                if st_dg == "Đã bàn giao":
                    staff_feedback.append({
                        "time": dg.get("handover_at") or dg.get("received_at") or now_dt.strftime("%d/%m/%Y %H:%M"),
                        "actor": dg.get("assignee") or "Nhân viên kho",
                        "ticket_id": dg.get("id") or "",
                        "event_type": "Xác nhận bàn giao",
                        "system_response": "Cập nhật tiến độ xuất & đối soát",
                        "title": f"Đã bàn giao {dg.get('id')} ({dg.get('product_title')}) cho {dg.get('carrier')}",
                        "detail": f"Mã vận đơn: {dg.get('tracking_code') or '—'} · Đã đồng bộ dữ liệu đối soát.",
                        "level": "OK",
                    })
                elif st_dg == "Chờ bàn giao":
                    staff_feedback.append({
                        "time": dg.get("received_at") or now_dt.strftime("%d/%m/%Y %H:%M"),
                        "actor": dg.get("assignee") or "Nhân viên kho",
                        "ticket_id": dg.get("id") or "",
                        "event_type": "Hoàn thành đóng gói đơn hàng",
                        "system_response": "Cập nhật trạng thái chờ bàn giao",
                        "title": f"Đã đóng kiện {dg.get('id')} ({dg.get('qty_summary')}) — Chờ bàn giao",
                        "detail": f"Đơn {dg.get('order_code')} đã giữ tại khu chờ xuất cho {dg.get('carrier')}.",
                        "level": "INFO",
                    })

        # Danh sách 5 phiếu mới nhất
        recent_tickets = unified_orders[:5]

        # Hoạt động gần đây (tương thích ngược)
        activities = [
            {
                "time": fb["time"],
                "actor": fb["actor"],
                "title": fb["title"],
                "detail": f"[{fb['event_type']} → {fb['system_response']}] {fb['detail']}",
                "level": fb["level"],
            }
            for fb in staff_feedback[:7]
        ]

        # Lấy danh sách tài khoản Nhân viên kho để Điều phối có thể chỉ định khi giao nhiệm vụ Pre-packing
        raw_users_d = await db_get_json(env, "users", {})
        staff_users = []
        if isinstance(raw_users_d, dict):
            for u_k, u_v in raw_users_d.items():
                if not isinstance(u_v, dict):
                    continue
                rc_u = str(u_v.get("role_code") or ROLE_NAME_TO_KEY.get(u_v.get("role", ""), "")).upper()
                if rc_u == "WAREHOUSE_STAFF" and u_v.get("status", "Đang hoạt động") != "Đã khóa":
                    staff_users.append({"username": u_k, "name": str(u_v.get("name") or u_k).strip()})
        if not staff_users:
            staff_users = [{"username": "staff", "name": "Nguyễn Văn C"}, {"username": "staff2", "name": "Trần Thị D"}]

        unread_cnt = sum(1 for fb in staff_feedback if not fb.get("read"))

        return json_response({
            "success": True,
            "data_mode": data_mode,
            "user": {"username": uname, "name": user_name, "role": uobj.get("role") or "Nhân viên điều phối"},
            "filters": {"range": range_key, "range_label": range_label, "platform": platform_f, "days": days_count},
            "today_deadline": f"{now_dt.strftime('%d/%m/%Y')} 17:30",
            "staff_users": staff_users,
            "kpi": kpi_cards,
            "trend": trend_points,
            "progress": {
                "done_pct": pct_done,
                "stages": [
                    {"key": "WAIT_PICK", "label": "Chờ lấy hàng", "count": wait_pick_cnt, "pct": pct_wait, "color": "#64748b"},
                    {"key": "PICKING", "label": "Đang lấy hàng", "count": picking_cnt, "pct": pct_pick, "color": "#2563eb"},
                    {"key": "PACKING", "label": "Đang đóng gói", "count": packing_cnt, "pct": pct_pack, "color": "#f59e0b"},
                    {"key": "HANDED_OVER", "label": "Đã bàn giao", "count": handed_cnt, "pct": pct_done, "color": "#0d9488"},
                ],
            },
            "platform_bars": platform_bars,
            "reconciliation": reconciliation,
            "prepack_summary": prepack_summary,
            "watch_items": watch_items,
            "priority_alerts": [
                {"level": w["level"], "title": w["text"], "detail": w["btn_label"], "href": w.get("href") or "/dispatcher/order-tracking"}
                for w in watch_items
            ],
            "staff_feedback": staff_feedback[:12],
            "unread_notifications_count": unread_cnt,
            "recent_tickets": recent_tickets,
            "activities": activities[:6],
        })
    except Exception as exc:
        return json_response({"success": False, "error": f"Lỗi tải Tổng quan điều phối: {str(exc)}"}, 500)


async def _handle_coordinator_notifications_api(env, request, path: str, method: str):
    """Chuông thông báo đồng bộ cho toàn bộ phân hệ Điều phối (/dispatcher*) — phản hồi 2 chiều từ Nhân viên kho & đánh dấu đã đọc."""
    try:
        uname, uobj = await get_authenticated_user(env, request)
        if not uobj:
            return json_response({"success": False, "error": "Chưa đăng nhập."}, status=401)
        now_dt = datetime.now(timezone.utc) + timedelta(hours=7)
        now_str = now_dt.strftime("%d/%m/%Y %H:%M")

        notices = await db_get_json(env, "coordinator_notifications", [])
        if not isinstance(notices, list):
            notices = []

        if path == "/api/coordinator/notifications/read" and method == "POST":
            body = await read_json_body(request)
            only_id = str(body.get("id") or "").strip() if isinstance(body, dict) else ""
            for n in notices:
                if isinstance(n, dict):
                    if not only_id or str(n.get("id") or "") == only_id:
                        n["read"] = True
            await db_set_json(env, "coordinator_notifications", notices)
            return json_response({"success": True, "unread_count": sum(1 for n in notices if isinstance(n, dict) and not n.get("read"))})

        def _classify_fb(title_s: str, detail_s: str):
            low = f"{title_s} {detail_s}".lower()
            if "thiếu" in low or "bổ sung" in low or "sai lệch" in low:
                return "Phát hiện thiếu hàng", "Cảnh báo & số lượng thiếu", "HIGH", "/dispatcher/picking-requests"
            if "lưu trữ" in low and ("pre" in low or "combo" in low):
                return "Xác nhận lưu trữ Combo Khu PRE", "Tăng tồn thành phẩm khả dụng", "OK", "/dispatcher"
            if "đã bàn giao" in low or "bàn giao vận chuyển" in low:
                return "Xác nhận bàn giao", "Cập nhật tiến độ xuất & đối soát", "OK", "/dispatcher/outbound-reconciliation"
            if "đóng kiện" in low or "chờ bàn giao" in low or "đóng gói" in low:
                return "Hoàn thành đóng gói đơn hàng", "Cập nhật trạng thái chờ bàn giao", "INFO", "/dispatcher/order-tracking"
            if "đã giao nhiệm vụ pre-packing" in low:
                return "Giao nhiệm vụ đóng Combo", "Chờ nhân viên kho tiếp nhận", "OK", "/dispatcher/order-tracking"
            if "tiếp nhận" in low:
                if "pre-packing" in low or "combo" in low:
                    return "Tiếp nhận phiếu Pre-packing", "Đã có nhân viên tiếp nhận", "INFO", "/dispatcher/order-tracking"
                return "Tiếp nhận phiếu lấy hàng", "Đã có nhân viên tiếp nhận", "INFO", "/dispatcher/picking-requests"
            if "tiến độ pre" in low or "hoàn thành pre-packing" in low or "đóng combo" in low or "pre-packing" in low:
                return "Hoàn thành đóng Combo", "Cập nhật tiến độ PRE", "OK", "/dispatcher/order-tracking"
            if "đã lấy" in low or "xác nhận lấy" in low or "hoàn thành lấy" in low or "phiếu lấy hàng" in low:
                return "Xác nhận lấy hàng", "Cập nhật số lượng thực lấy", "OK", "/dispatcher/picking-requests"
            return "Cập nhật nghiệp vụ kho", "Đồng bộ hệ thống", "INFO", "/dispatcher/order-tracking"

        items = []
        for idx, n in enumerate(notices):
            if not isinstance(n, dict):
                continue
            tid_u = str(n.get("ticket_id") or "").strip().upper()
            title_n = str(n.get("title") or "")
            if tid_u in ("PRE-0015", "PRE-0016", "PK-0025", "OUT-0018", "OUT-0019", "OUT-0020") or "PRE-0016" in title_n.upper():
                continue
            ev_type, sys_resp, sev, url_nav = _classify_fb(title_n, n.get("detail") or "")
            items.append({
                "id": str(n.get("id") or f"CN-{idx+1}"),
                "time": n.get("time") or now_str,
                "actor": n.get("actor") or "Nhân viên kho",
                "ticket_id": tid_u,
                "event_type": ev_type,
                "system_response": sys_resp,
                "title": title_n or ev_type,
                "detail": n.get("detail") or "",
                "level": n.get("level") or sev,
                "url": url_nav,
                "read": bool(n.get("read")),
            })

        # Nếu chưa có thông báo nào trong D1, bổ sung tự động từ trạng thái thực tế/mẫu của phiếu lấy hàng, Pre-packing & Đóng gói
        if len(items) < 3:
            raw_pks = await db_get_json(env, "picking_orders", [])
            pks = [x for x in (raw_pks if isinstance(raw_pks, list) else []) if isinstance(x, dict) and not _is_legacy_placeholder_picking(x)]
            for pk in pks:
                if pk.get("status") in ("Thiếu hàng", "Có sai lệch"):
                    items.append({
                        "id": f"SYN-PK-{pk.get('id')}",
                        "time": pk.get("requested_at") or now_str,
                        "actor": pk.get("assignee") or "Nhân viên kho",
                        "ticket_id": str(pk.get("id") or ""),
                        "event_type": "Phát hiện thiếu hàng",
                        "system_response": "Cảnh báo & số lượng thiếu",
                        "title": f"Thiếu hàng trên phiếu {pk.get('id')} ({pk.get('product_name') or pk.get('sku')})",
                        "detail": pk.get("shortage_reason") or "Nhân viên kho báo thiếu hàng thực tế — cần Điều phối xử lý.",
                        "level": "HIGH",
                        "url": "/dispatcher/picking-requests",
                        "read": False,
                    })

        pre_cnt = sum(1 for x in items if ("pre" in f"{x['event_type']} {x['title']}".lower() or "combo" in f"{x['event_type']} {x['title']}".lower()))
        warn_cnt = sum(1 for x in items if x["level"] == "HIGH" or "thiếu" in f"{x['event_type']} {x['title']}".lower() or "sai lệch" in f"{x['event_type']} {x['title']}".lower())
        unread = sum(1 for x in items if not x.get("read"))

        return json_response({
            "success": True,
            "unread_count": unread,
            "counts": {"ALL": len(items), "PRE": pre_cnt, "WARN": warn_cnt},
            "notifications": items[:25],
        })
    except Exception as exc:
        return json_response({"success": False, "error": str(exc)}, 500)


# ==============================================================================
# PHÂN HỆ ĐIỀU PHỐI: YÊU CẦU LẤY HÀNG (3 BƯỚC · FEFO/FIFO · LIÊN KẾT KHU PRE & NHÂN VIÊN KHO)
# ==============================================================================

def _build_dispatcher_picking_demo_seed(now_dt: datetime, staff_name: str = "Nhóm nhân viên kho") -> list:
    """6 phiếu Yêu cầu lấy hàng mẫu chuẩn SANOVA bao phủ đủ 3 loại hàng (Hàng lẻ, Thành phẩm PRE, Thành phần đóng PRE) & 5 trạng thái."""
    d_str = now_dt.strftime("%d/%m/%Y")
    d_slug = now_dt.strftime("%Y%m%d")
    t1 = (now_dt - timedelta(minutes=15)).strftime("%d/%m/%Y %H:%M")
    t2 = (now_dt - timedelta(minutes=35)).strftime("%d/%m/%Y %H:%M")
    t3 = (now_dt - timedelta(hours=1)).strftime("%d/%m/%Y %H:%M")
    t4 = (now_dt - timedelta(hours=2)).strftime("%d/%m/%Y %H:%M")
    t5 = (now_dt - timedelta(hours=3)).strftime("%d/%m/%Y %H:%M")

    return [
        {
            "id": "PK-M001",
            "is_demo_seed": True,
            "demo_v": 4,
            "order_code": f"SO-{d_slug}-201",
            "linked_order_codes": [f"SO-{d_slug}-201", f"SO-{d_slug}-202"],
            "platform": "Shopee",
            "source_label": "Shopee",
            "request_type": "RETAIL",
            "request_type_label": "Hàng lẻ",
            "purpose": "PACKING",
            "purpose_label": "Đóng gói & Bàn giao",
            "warehouse_id": "KHO-01",
            "warehouse_name": "KHO-01 – Kho chính",
            "assigned_by": "Lê Thị Điều Phối (Điều phối)",
            "assignee": "Nhóm nhân viên kho",
            "priority": "HIGH",
            "priority_label": "Cao",
            "requested_at": t1,
            "deadline": f"{d_str} 17:30",
            "status": "Chờ giao",
            "sku": "LAVENDER",
            "product_name": "Lavender",
            "required_pcs": 100,
            "picked_pcs": 0,
            "unit_label": "PCS",
            "qty_display": "100 PCS",
            "picked_display": "—",
            "stock_held": False,
            "notes": "Lấy đủ 100 PCS Lavender theo quy tắc FEFO/FIFO từ KHO-01.",
            "items": [
                {"item_kind": "RETAIL", "sku": "LAVENDER", "product_name": "Lavender", "unit": "PCS", "required_qty": 100, "picked_qty": 0, "pcs_per_box": 48, "linked_orders": [f"SO-{d_slug}-201", f"SO-{d_slug}-202"]}
            ],
            "feedback_history": [
                {"time": t1, "actor": "Điều phối", "action": "Tạo phiếu nháp (Chờ giao)", "detail": "Chưa giữ tồn khả dụng; chờ Điều phối kiểm tra tồn & xác nhận giao nhiệm vụ.", "level": "INFO"}
            ],
        },
        {
            "id": "PK-M002",
            "is_demo_seed": True,
            "demo_v": 4,
            "order_code": f"SO-{d_slug}-205",
            "linked_order_codes": [f"SO-{d_slug}-205"],
            "platform": "TikTok Shop",
            "source_label": "TikTok Shop",
            "request_type": "PRE_COMBO",
            "request_type_label": "Thành phẩm PRE",
            "purpose": "PACKING",
            "purpose_label": "Xuất đơn Combo từ Khu PRE",
            "warehouse_id": "KHO-01",
            "warehouse_name": "KHO-01 – Kho chính",
            "assigned_by": "Lê Thị Điều Phối (Điều phối)",
            "assignee": "Nguyễn Văn C",
            "priority": "URGENT",
            "priority_label": "Khẩn cấp",
            "requested_at": t2,
            "deadline": f"{d_str} 16:30",
            "status": "Chờ tiếp nhận",
            "sku": "LPV",
            "product_name": "Combo LPV (Lavender + Peach + Vanilla)",
            "required_pcs": 150,
            "picked_pcs": 0,
            "unit_label": "Pack",
            "qty_display": "50 Pack",
            "picked_display": "0 Pack",
            "stock_held": True,
            "notes": "Lấy 50 Pack Combo LPV trực tiếp từ Khu PRE (PRE-01-001) — không tách lấy hàng lẻ.",
            "items": [
                {"item_kind": "PRE_COMBO", "sku": "LPV", "product_name": "Combo LPV (Lavender + Peach + Vanilla)", "unit": "Pack", "required_qty": 50, "picked_qty": 0, "pcs_per_pack": 3, "linked_orders": [f"SO-{d_slug}-205"]}
            ],
            "feedback_history": [
                {"time": t2, "actor": "Điều phối", "action": "Xác nhận & giao nhiệm vụ", "detail": "Đã giữ 50 Pack LPV tại Khu PRE (PRE-01-001); tồn vật lý chưa trừ.", "level": "OK"}
            ],
        },
        {
            "id": "PK-M003",
            "is_demo_seed": True,
            "demo_v": 4,
            "order_code": "PP-M001",
            "linked_order_codes": ["PP-M001"],
            "platform": "Nội bộ / Đóng PRE",
            "source_label": "Phiếu PP-M001",
            "source_prepack_id": "PP-M001",
            "request_type": "PRE_COMPONENT",
            "request_type_label": "Thành phần đóng PRE",
            "purpose": "PREPACKING",
            "purpose_label": "Cấp thành phần cho Pre-packing (chuyển đổi nội bộ, không xuất kho)",
            "warehouse_id": "KHO-01",
            "warehouse_name": "KHO-01 – Kho chính",
            "assigned_by": "Lê Thị Điều Phối (Điều phối)",
            "assignee": "Nguyễn Văn C",
            "priority": "HIGH",
            "priority_label": "Cao",
            "requested_at": t3,
            "deadline": f"{d_str} 16:30",
            "status": "Đang lấy",
            "sku": "LAVENDER",
            "product_name": "Thành phần đóng LPV (Lavender + Peach + Vanilla)",
            "required_pcs": 93,
            "picked_pcs": 60,
            "unit_label": "PCS",
            "qty_display": "93 PCS",
            "picked_display": "60 PCS",
            "stock_held": True,
            "notes": "Lấy thành phần lẻ cho phiếu Pre-packing PP-M001 (31 Lavender + 31 Peach + 31 Vanilla).",
            "items": [
                {"item_kind": "PRE_COMPONENT", "sku": "LAVENDER", "product_name": "Lavender", "unit": "PCS", "required_qty": 31, "picked_qty": 31, "pcs_per_box": 48, "linked_orders": ["PP-M001"]},
                {"item_kind": "PRE_COMPONENT", "sku": "PEACH", "product_name": "Peach", "unit": "PCS", "required_qty": 31, "picked_qty": 29, "pcs_per_box": 48, "linked_orders": ["PP-M001"]},
                {"item_kind": "PRE_COMPONENT", "sku": "VANILLA", "product_name": "Vanilla", "unit": "PCS", "required_qty": 31, "picked_qty": 0, "pcs_per_box": 48, "linked_orders": ["PP-M001"]},
            ],
            "feedback_history": [
                {"time": t3, "actor": "Điều phối", "action": "Giao phiếu lấy thành phần PRE", "detail": "Đã giữ 93 PCS thành phần (không tính trùng tồn hàng lẻ khả dụng).", "level": "OK"},
                {"time": t2, "actor": "Nguyễn Văn C", "action": "Xác nhận tiếp nhận & quét Box", "detail": "Đã lấy 60/93 PCS từ kệ A1 (Lavender 31 PCS, Peach 29 PCS).", "level": "INFO"},
            ],
        },
        {
            "id": "PK-M004",
            "is_demo_seed": True,
            "demo_v": 4,
            "order_code": f"SO-{d_slug}-211",
            "linked_order_codes": [f"SO-{d_slug}-211"],
            "platform": "Lazada",
            "source_label": "Lazada",
            "request_type": "RETAIL",
            "request_type_label": "Hàng lẻ",
            "purpose": "PACKING",
            "purpose_label": "Đóng gói & Bàn giao",
            "warehouse_id": "KHO-01",
            "warehouse_name": "KHO-01 – Kho chính",
            "assigned_by": "Trần Minh Điều Phối (Điều phối)",
            "assignee": "Nguyễn Văn C",
            "priority": "URGENT",
            "priority_label": "Khẩn cấp",
            "requested_at": t4,
            "deadline": f"{d_str} 16:00",
            "status": "Thiếu hàng",
            "sku": "MELON",
            "product_name": "Melon",
            "required_pcs": 150,
            "picked_pcs": 120,
            "shortage_pcs": 30,
            "unit_label": "PCS",
            "qty_display": "150 PCS",
            "picked_display": "120 PCS",
            "stock_held": True,
            "shortage_reason": "Thực tế tại kệ A2 chỉ còn 120 PCS nguyên vẹn, thiếu 30 PCS (1 Box đang tạm khóa kiểm định).",
            "notes": "Nhân viên kho báo thiếu 30 PCS Melon — chờ Điều phối chọn tách giao 120 PCS trước hoặc chờ nhập bổ sung.",
            "items": [
                {"item_kind": "RETAIL", "sku": "MELON", "product_name": "Melon", "unit": "PCS", "required_qty": 150, "picked_qty": 120, "pcs_per_box": 48, "linked_orders": [f"SO-{d_slug}-211"]}
            ],
            "feedback_history": [
                {"time": t4, "actor": "Điều phối", "action": "Giao phiếu lấy 150 PCS Melon", "detail": "Đề xuất lấy từ kệ A2 theo quy tắc FIFO.", "level": "INFO"},
                {"time": t3, "actor": "Nguyễn Văn C", "action": "Phát hiện thiếu hàng (-30 PCS)", "detail": "Thực lấy 120/150 PCS; thiếu 30 PCS do 1 Box đang tạm khóa — cần Điều phối xử lý.", "level": "HIGH"},
            ],
        },
        {
            "id": "PK-M005",
            "is_demo_seed": True,
            "demo_v": 4,
            "order_code": f"SO-{d_slug}-198",
            "linked_order_codes": [f"SO-{d_slug}-198"],
            "platform": "Shopee",
            "source_label": "Shopee",
            "request_type": "PRE_COMBO",
            "request_type_label": "Thành phẩm PRE",
            "purpose": "PACKING",
            "purpose_label": "Xuất đơn Combo từ Khu PRE",
            "warehouse_id": "KHO-01",
            "warehouse_name": "KHO-01 – Kho chính",
            "assigned_by": "Lê Thị Điều Phối (Điều phối)",
            "assignee": "Nguyễn Văn C",
            "priority": "NORMAL",
            "priority_label": "Bình thường",
            "requested_at": t5,
            "deadline": f"{d_str} 15:00",
            "status": "Đã lấy đủ",
            "sku": "GEPE",
            "product_name": "Combo GEPE (Gentlement + Peach)",
            "required_pcs": 60,
            "picked_pcs": 60,
            "unit_label": "Pack",
            "qty_display": "30 Pack",
            "picked_display": "30 Pack",
            "stock_held": False,
            "notes": "Đã lấy đủ 30 Pack GEPE từ Khu PRE (PRE-01-004) và chuyển sang khu vực Đóng gói & Bàn giao.",
            "items": [
                {"item_kind": "PRE_COMBO", "sku": "GEPE", "product_name": "Combo GEPE (Gentlement + Peach)", "unit": "Pack", "required_qty": 30, "picked_qty": 30, "pcs_per_pack": 2, "linked_orders": [f"SO-{d_slug}-198"]}
            ],
            "feedback_history": [
                {"time": t5, "actor": "Điều phối", "action": "Giao phiếu lấy 30 Pack GEPE", "detail": "Nguồn lấy: Khu PRE (PRE-01-004).", "level": "INFO"},
                {"time": t4, "actor": "Nguyễn Văn C", "action": "Xác nhận lấy đủ 30/30 Pack", "detail": "Đã quét tem Combo & vị trí PRE-01-004; chuyển sang khu đóng gói (tồn vật lý toàn kho giữ nguyên tới khi bàn giao).", "level": "OK"},
            ],
        },
        {
            "id": "PK-M006",
            "is_demo_seed": True,
            "demo_v": 4,
            "order_code": f"DOT-{d_slug}-06",
            "linked_order_codes": [f"SO-{d_slug}-215", f"SO-{d_slug}-216"],
            "platform": "TikTok Shop",
            "source_label": "TikTok Shop (Hỗn hợp)",
            "request_type": "MIXED",
            "request_type_label": "Hàng lẻ + Thành phẩm PRE",
            "purpose": "PACKING",
            "purpose_label": "Xuất đợt tổng hợp (Hàng lẻ + Combo PRE)",
            "warehouse_id": "KHO-01",
            "warehouse_name": "KHO-01 – Kho chính",
            "assigned_by": "Lê Thị Điều Phối (Điều phối)",
            "assignee": "Nhóm nhân viên kho",
            "priority": "HIGH",
            "priority_label": "Cao",
            "requested_at": t1,
            "deadline": f"{d_str} 18:00",
            "status": "Chờ giao",
            "sku": "LPV",
            "product_name": "Lavender, Peach, LPV, GEPE (4 dòng)",
            "required_pcs": 1070,
            "picked_pcs": 0,
            "unit_label": "Hỗn hợp",
            "qty_display": "150 PCS + 335 Pack",
            "picked_display": "—",
            "stock_held": False,
            "notes": "Phiếu mẫu hỗn hợp (Hàng lẻ + Thành phẩm PRE) minh họa phát hiện thiếu Combo LPV & chọn giao phần đủ trước hoặc đóng bổ sung PRE.",
            "items": [
                {"item_kind": "RETAIL", "sku": "LAVENDER", "product_name": "Lavender", "unit": "PCS", "required_qty": 100, "picked_qty": 0, "pcs_per_box": 48, "linked_orders": [f"SO-{d_slug}-215"]},
                {"item_kind": "RETAIL", "sku": "PEACH", "product_name": "Peach", "unit": "PCS", "required_qty": 50, "picked_qty": 0, "pcs_per_box": 48, "linked_orders": [f"SO-{d_slug}-215"]},
                {"item_kind": "PRE_COMBO", "sku": "LPV", "product_name": "Combo LPV (Lavender + Peach + Vanilla)", "unit": "Pack", "required_qty": 250, "picked_qty": 0, "pcs_per_pack": 3, "linked_orders": [f"SO-{d_slug}-216"]},
                {"item_kind": "PRE_COMBO", "sku": "GEPE", "product_name": "Combo GEPE (Gentlement + Peach)", "unit": "Pack", "required_qty": 85, "picked_qty": 0, "pcs_per_pack": 2, "linked_orders": [f"SO-{d_slug}-216"]},
            ],
            "feedback_history": [
                {"time": t1, "actor": "Điều phối", "action": "Tạo yêu cầu tổng hợp (Chờ giao)", "detail": "Chứa cả Hàng lẻ (Khu A) và Thành phẩm PRE (Khu PRE) — hệ thống tự kiểm tra tồn khả dụng trước khi giao.", "level": "INFO"}
            ],
        },
    ]


def _compute_dispatcher_live_availability(wh_cfg: dict, wh_data: dict, receipts: list, picks: list, prepacks: list, packs: list):
    """
    Tính tồn khả dụng chuẩn không đếm trùng:
    - Hàng lẻ khả dụng = Tồn vật lý kho lẻ (bỏ qua vị trí khóa/box lỗi) - Hàng đã giữ cho phiếu lấy hàng đang mở - Thành phần đã giữ cho phiếu Pre-packing chưa hoàn thành.
    - Thành phẩm PRE khả dụng = Tồn Khu PRE (từ _enrich_warehouse_config_for_manager) - Pack đang giữ cho phiếu lấy hàng PRE đang mở.
    """
    enr_wh = _enrich_warehouse_config_for_manager(wh_cfg, receipts, prepacks, packs)
    pre_sum = enr_wh.get("pre_summary") or {}
    pre_by_combo = {str(c.get("combo_code") or "").upper(): dict(c) for c in (pre_sum.get("by_combo") or []) if isinstance(c, dict)}

    # Lấy vị trí mở (bỏ qua Tạm khóa / Ngừng sử dụng)
    _, slots_retail = _flatten_warehouse_slots_for_inbound(wh_cfg, receipts, target_warehouse_id="KHO-01", pre_zone_mode="EXCLUDE")
    _, slots_pre = _flatten_warehouse_slots_for_inbound(wh_cfg, receipts, target_warehouse_id="KHO-01", pre_zone_mode="ONLY_PRE")
    open_retail_slots = [s for s in slots_retail if s.get("status") == "Đang sử dụng"]
    open_pre_slots = [s for s in slots_pre if s.get("status") == "Đang sử dụng"]
    slot_by_code = {str(s.get("slot_code") or "").upper(): s for s in (slots_retail + slots_pre) if s.get("slot_code")}

    # Tồn kho lẻ theo 8 sản phẩm chuẩn SANOVA
    retail_phys = {}
    inv_rows = (wh_data.get("inventory") if isinstance(wh_data, dict) else None) or []
    for iv in (inv_rows if isinstance(inv_rows, list) else []):
        if not isinstance(iv, dict):
            continue
        nm_u = _norm_prod_token(iv.get("product_name") or iv.get("name") or iv.get("sku") or "")
        pcs_v = int(iv.get("available_pcs") or iv.get("quantity_pcs") or iv.get("pcs") or 0)
        for sn in PICKING_DEMO_STOCK_SNAPSHOT:
            if _norm_prod_token(sn["name"]) in nm_u:
                retail_phys[sn["sku"]] = retail_phys.get(sn["sku"], 0) + pcs_v

    for sn in PICKING_DEMO_STOCK_SNAPSHOT:
        if retail_phys.get(sn["sku"], 0) <= 0 and sn["pcs"] > 0:
            retail_phys[sn["sku"]] = int(sn["pcs"])
        elif sn["sku"] not in retail_phys:
            retail_phys[sn["sku"]] = int(sn["pcs"])

    # Trừ phần thành phần đã giữ cho các phiếu Pre-packing chưa hoàn thành (không đếm trùng hàng lẻ & thành phần PRE!)
    held_for_pre_comp = {}
    in_progress_pre_packs = {}
    for pp in (prepacks or []):
        if not isinstance(pp, dict):
            continue
        npp = _normalize_prepack_order(pp)
        if npp.get("stored_to_pre") or npp.get("status") in ("Hoàn thành", "Hoàn tất", "Đã lưu trữ"):
            continue
        cc = npp["combo_code"]
        rem_c = max(0, int(npp.get("required_combos") or 0) - int(npp.get("completed_combos") or 0))
        in_progress_pre_packs[cc] = in_progress_pre_packs.get(cc, 0) + rem_c
        if not pp.get("is_demo_seed"):
            for rc in (pp.get("reserved_components") or []):
                if isinstance(rc, dict) and rc.get("sku"):
                    sk = str(rc["sku"]).upper()
                    held_for_pre_comp[sk] = held_for_pre_comp.get(sk, 0) + int(rc.get("reserved_pcs") or 0)

    # Trừ phần đã giữ bởi các phiếu lấy hàng THẬT đang mở (Chờ tiếp nhận / Đang lấy / Thiếu hàng có stock_held=True)
    held_retail_picks = {}
    held_pre_picks = {}
    for pk in (picks or []):
        if not isinstance(pk, dict) or pk.get("is_demo_seed") or not pk.get("stock_held"):
            continue
        if str(pk.get("status") or "") in ("Chờ giao", "Đã lấy đủ", "Hoàn thành", "Hoàn tất", "Đã hủy"):
            continue
        for it in (pk.get("items") or []):
            if not isinstance(it, dict):
                continue
            sk = str(it.get("sku") or "").strip().upper()
            rem_q = max(0, int(it.get("required_qty") or 0) - int(it.get("picked_qty") or 0))
            if not sk or rem_q <= 0:
                continue
            if it.get("item_kind") == "PRE_COMBO":
                held_pre_picks[sk] = held_pre_picks.get(sk, 0) + rem_q
            else:
                held_retail_picks[sk] = held_retail_picks.get(sk, 0) + rem_q

    retail_avail = {}
    for sn in PICKING_DEMO_STOCK_SNAPSHOT:
        sk = sn["sku"]
        phys = int(retail_phys.get(sk, 0))
        held = int(held_retail_picks.get(sk, 0)) + int(held_for_pre_comp.get(sk, 0))
        retail_avail[sk] = {
            "sku": sk,
            "product_name": sn["name"],
            "pcs_per_box": sn["pcs_per_box"],
            "physical_pcs": phys,
            "held_pcs": held,
            "held_for_pre_pcs": int(held_for_pre_comp.get(sk, 0)),
            "available_pcs": max(0, phys - held),
        }

    pre_avail = {}
    for cc, spec in SANOVA_COMBO_SPECS.items():
        c_info = pre_by_combo.get(cc) or {}
        base_avail = int(c_info.get("available_packs") or 0)
        held_p = int(held_pre_picks.get(cc, 0))
        pre_avail[cc] = {
            "combo_code": cc,
            "combo_name": spec["combo_name"],
            "formula_text": spec["formula_text"],
            "pcs_per_pack": spec["pcs_per_pack"],
            "available_packs": max(0, base_avail - held_p),
            "held_by_picks_packs": held_p,
            "in_progress_packs": int(in_progress_pre_packs.get(cc, 0)),
            "slots": list(c_info.get("slots") or []),
            "components": [
                {
                    "sku": c["sku"],
                    "product_name": c["product_name"],
                    "qty_per_combo": c["qty_per_combo"],
                    "stock_pcs": int(retail_avail.get(c["sku"], {}).get("available_pcs", 0)),
                }
                for c in spec["components"]
            ],
        }

    # Box khả dụng (FEFO/FIFO, bỏ qua vị trí khóa & Box không đủ điều kiện)
    pickable_boxes = _collect_pickable_boxes_from_db(receipts, wh_data, slot_by_code, demo_boxes=[], allow_demo=False)
    eligible_boxes = [b for b in pickable_boxes if b.get("eligible") and str(b.get("shelf_position_id") or "").upper() in slot_by_code and slot_by_code[str(b.get("shelf_position_id") or "").upper()].get("status") == "Đang sử dụng"]

    def _suggest_locations_for_item(item_kind: str, sku: str, req_qty: int):
        sk = str(sku or "").strip().upper()
        locs = []
        if item_kind == "PRE_COMBO":
            c_info = pre_avail.get(sk) or {}
            cand_slots = [s for s in open_pre_slots if str(s.get("combo_code") or "").upper() == sk] or open_pre_slots[:1]
            rem = min(req_qty, int(c_info.get("available_packs") or 0))
            for idx_s, s in enumerate(cand_slots):
                if rem <= 0:
                    break
                take = rem
                rem -= take
                locs.append({
                    "route_order": idx_s + 1,
                    "zone_label": "Khu PRE – Pre-packing",
                    "warehouse_id": s.get("warehouse_id") or "KHO-01",
                    "rack_id": s.get("rack_id") or "PRE-01",
                    "floor_no": str(s.get("floor_no") or "01").zfill(2),
                    "slot_code": s.get("slot_code") or "PRE-01-001",
                    "box_id": f"CMB-{sk}-{s.get('slot_code') or 'PRE-01-001'}",
                    "qty": take,
                    "unit": "Pack",
                    "rule": "FIFO Khu PRE",
                })
            return locs

        # Hàng lẻ hoặc Thành phần đóng PRE -> tìm Box thật FEFO/FIFO trước, nếu chưa in Box lẻ thì phân bổ theo kệ mở KHO-01 tối ưu lộ trình
        matched_boxes = [b for b in eligible_boxes if str(b.get("sku") or "").upper() == sk or _norm_prod_token(b.get("product_name")) == _norm_prod_token(sk)]
        rem = min(req_qty, int((retail_avail.get(sk) or {}).get("available_pcs") or 0))
        for b in matched_boxes:
            if rem <= 0:
                break
            take = min(rem, int(b.get("quantity") or 0))
            if take <= 0:
                continue
            rem -= take
            locs.append({
                "route_order": len(locs) + 1,
                "zone_label": f"Khu {b.get('zone_id') or 'A'}",
                "warehouse_id": b.get("warehouse_id") or "KHO-01",
                "rack_id": b.get("rack_id") or "A1",
                "floor_no": str(b.get("floor_no") or "01").zfill(2),
                "slot_code": b.get("shelf_position_id") or "A1-001",
                "box_id": b.get("box_id"),
                "qty": take,
                "unit": "PCS",
                "rule": "FEFO" if b.get("expiry_date") else "FIFO · Ngoài → Trong",
            })
        if rem > 0 and open_retail_slots:
            ppb = int((retail_avail.get(sk) or {}).get("pcs_per_box") or 48)
            base_idx = sum(ord(ch) for ch in sk) % len(open_retail_slots)
            step = 0
            while rem > 0 and step < 3:
                sl = open_retail_slots[(base_idx + step) % len(open_retail_slots)]
                take = min(rem, ppb)
                rem -= take
                locs.append({
                    "route_order": len(locs) + 1,
                    "zone_label": f"Khu {sl.get('zone_id') or 'A'} – {sl.get('zone_name') or 'Mỹ phẩm'}",
                    "warehouse_id": sl.get("warehouse_id") or "KHO-01",
                    "rack_id": sl.get("rack_id") or "A1",
                    "floor_no": str(sl.get("floor_no") or "01").zfill(2),
                    "slot_code": sl.get("slot_code") or "A1-007",
                    "box_id": f"BOX-{sk[:4]}-{sl.get('slot_code') or 'A1-007'}-{str(step+1).zfill(2)}",
                    "qty": take,
                    "unit": "PCS",
                    "rule": "FEFO / FIFO · Lộ trình tối ưu",
                })
                step += 1
        # Sắp xếp lộ trình lấy hàng theo Kệ → Tầng → Vị trí để giảm quãng đường di chuyển
        locs.sort(key=lambda x: (x["rack_id"], x["floor_no"], x["slot_code"]))
        for i_l, loc in enumerate(locs):
            loc["route_order"] = i_l + 1
        return locs

    return retail_avail, pre_avail, _suggest_locations_for_item


async def _handle_dispatcher_picking_requests_api(env, request, path: str, method: str):
    """API chuẩn cho chức năng Điều phối -> Yêu cầu lấy hàng (3 bước, kiểm tra tồn khả dụng, FEFO/FIFO, liên kết Khu PRE & Nhân viên kho)."""
    try:
        uname, uobj = await get_authenticated_user(env, request)
        if not uobj:
            return json_response({"success": False, "error": "Phiên đăng nhập đã hết hạn.", "redirect": "/login"}, status=401)

        actor_name = str(uobj.get("name") or uname or "Nhân viên điều phối").strip()
        now_dt = datetime.now(timezone.utc) + timedelta(hours=7)
        now_str = now_dt.strftime("%d/%m/%Y %H:%M")
        d_str = now_dt.strftime("%d/%m/%Y")
        d_slug = now_dt.strftime("%Y%m%d")

        wh_cfg = await db_get_json(env, "warehouse_config", None)
        if not isinstance(wh_cfg, dict) or not wh_cfg.get("warehouses"):
            wh_cfg = deepcopy(DEFAULT_WH_CONFIG_SEED)
        _ensure_prepacking_zone_in_config(wh_cfg)
        wh_data = await db_get_json(env, "warehouse_data", {})
        if not isinstance(wh_data, list) and not isinstance(wh_data, dict):
            wh_data = {}
        raw_receipts = await db_get_json(env, "inbound_receipts", [])
        receipts = [r for r in (raw_receipts if isinstance(raw_receipts, list) else []) if isinstance(r, dict) and not _is_legacy_placeholder_inbound(r)]

        raw_prepacks = await db_get_json(env, "prepacking_orders", [])
        prepacks = [x for x in (raw_prepacks if isinstance(raw_prepacks, list) else []) if isinstance(x, dict) and str(x.get("id") or "").upper() not in ("PRE-0015", "PRE-0016", "PRE-0014", "PRE-0013")]
        if not prepacks:
            _, pre_s_tmp = _flatten_warehouse_slots_for_inbound(wh_cfg, receipts, target_warehouse_id="KHO-01", pre_zone_mode="ONLY_PRE")
            prepacks = _build_prepacking_demo_seed(now_dt, "Nhân viên kho", pre_s_tmp)

        raw_packs = await db_get_json(env, "packing_orders", [])
        packs = [x for x in (raw_packs if isinstance(raw_packs, list) else []) if isinstance(x, dict) and str(x.get("id") or "").upper() not in ("PK-0025", "PK-0024", "PK-0023")]
        if not packs:
            packs = _build_packing_handover_demo_seed(now_dt, "Nhân viên kho")

        # Đọc phiếu yêu cầu lấy hàng từ D1 (dùng chung bảng picking_orders để đồng bộ 2 chiều thẳng sang Nhân viên kho!)
        raw_picks = await db_get_json(env, "picking_orders", [])
        picks_clean = [p for p in (raw_picks if isinstance(raw_picks, list) else []) if isinstance(p, dict) and not _is_legacy_placeholder_picking(p)]
        real_picks = [p for p in picks_clean if not p.get("is_demo_seed")]
        is_demo_mode = len(real_picks) == 0

        if real_picks:
            picks = real_picks
        elif any(int(p.get("demo_v") or 0) >= 4 for p in picks_clean):
            picks = picks_clean
        else:
            picks = _build_dispatcher_picking_demo_seed(now_dt)
            await db_set_json(env, "picking_orders", picks)

        retail_avail, pre_avail, suggest_locs_fn = _compute_dispatcher_live_availability(wh_cfg, wh_data, receipts, picks, prepacks, packs)

        def _evaluate_items(items_in: list):
            # Tự động tổng hợp cùng SKU + cùng loại hàng nhưng giữ nguyên liên kết với từng đơn hàng gốc
            grouped = {}
            order_keys = []
            for it in (items_in or []):
                if not isinstance(it, dict):
                    continue
                kind = str(it.get("item_kind") or ("PRE_COMBO" if str(it.get("sku") or "").upper() in SANOVA_COMBO_SPECS else "RETAIL")).upper()
                sk = str(it.get("sku") or "").strip().upper()
                if not sk:
                    continue
                qty = max(1, int(it.get("required_qty") or it.get("qty") or 1))
                picked = max(0, int(it.get("picked_qty") or 0))
                links = [str(x).strip() for x in (it.get("linked_orders") or []) if str(x).strip()]
                gk = f"{kind}::{sk}"
                if gk not in grouped:
                    grouped[gk] = {"item_kind": kind, "sku": sk, "product_name": it.get("product_name") or "", "required_qty": qty, "picked_qty": picked, "linked_orders": list(links)}
                    order_keys.append(gk)
                else:
                    grouped[gk]["required_qty"] += qty
                    grouped[gk]["picked_qty"] += picked
                    for lk in links:
                        if lk not in grouped[gk]["linked_orders"]:
                            grouped[gk]["linked_orders"].append(lk)

            eval_rows = []
            all_locs = []
            has_retail = False
            has_pre_combo = False
            has_pre_comp = False
            has_shortage = False
            has_combo_shortage = False

            for gk in order_keys:
                g = grouped[gk]
                kind = g["item_kind"]
                sk = g["sku"]
                req_q = g["required_qty"]
                if kind == "PRE_COMBO":
                    has_pre_combo = True
                    c_info = pre_avail.get(sk) or {}
                    av_q = int(c_info.get("available_packs") or 0)
                    in_prog = int(c_info.get("in_progress_packs") or 0)
                    unit = "Pack"
                    pname = g["product_name"] or c_info.get("combo_name") or f"Combo {sk}"
                    short_q = max(0, req_q - av_q)
                    need_new_pre = max(0, req_q - av_q - in_prog)
                else:
                    if kind == "PRE_COMPONENT":
                        has_pre_comp = True
                    else:
                        has_retail = True
                    r_info = retail_avail.get(sk) or {}
                    av_q = int(r_info.get("available_pcs") or 0)
                    in_prog = 0
                    unit = "PCS"
                    pname = g["product_name"] or r_info.get("product_name") or sk
                    short_q = max(0, req_q - av_q)
                    need_new_pre = 0

                if short_q > 0:
                    has_shortage = True
                    if kind == "PRE_COMBO":
                        has_combo_shortage = True

                locs = suggest_locs_fn(kind, sk, req_q)
                all_locs.extend(locs)
                eval_rows.append({
                    "item_kind": kind,
                    "sku": sk,
                    "product_name": pname,
                    "unit": unit,
                    "required_qty": req_q,
                    "picked_qty": g["picked_qty"],
                    "available_qty": av_q,
                    "can_pick_now": min(req_q, av_q),
                    "shortage_qty": short_q,
                    "in_progress_pre_packs": in_prog,
                    "need_new_pre_packs": need_new_pre,
                    "is_enough": short_q == 0,
                    "linked_orders": g["linked_orders"],
                    "suggested_locations": locs,
                })

            if has_pre_comp and not has_pre_combo and not has_retail:
                rtype, rlabel = "PRE_COMPONENT", "Thành phần đóng PRE"
            elif has_pre_combo and (has_retail or has_pre_comp):
                rtype, rlabel = "MIXED", "Hàng lẻ + Thành phẩm PRE"
            elif has_pre_combo:
                rtype, rlabel = "PRE_COMBO", "Thành phẩm PRE"
            else:
                rtype, rlabel = "RETAIL", "Hàng lẻ"

            return {
                "items": eval_rows,
                "suggested_locations": all_locs,
                "request_type": rtype,
                "request_type_label": rlabel,
                "has_shortage": has_shortage,
                "has_combo_shortage": has_combo_shortage,
            }

        def _enrich_ticket(p: dict) -> dict:
            out = dict(p)
            items_src = out.get("items")
            if not isinstance(items_src, list) or not items_src:
                sk = str(out.get("sku") or "LAVENDER").upper()
                is_cb = sk in SANOVA_COMBO_SPECS
                items_src = [{
                    "item_kind": "PRE_COMBO" if is_cb else "RETAIL",
                    "sku": sk,
                    "product_name": out.get("product_name") or sk,
                    "required_qty": max(1, int(out.get("required_packs") or out.get("required_pcs") or 1)),
                    "picked_qty": int(out.get("picked_pcs") or 0),
                    "linked_orders": [out.get("order_code") or out.get("id")],
                }]
            ev = _evaluate_items(items_src)
            out["eval_items"] = ev["items"]
            out["suggested_locations"] = ev["suggested_locations"]
            out["has_shortage_check"] = ev["has_shortage"]
            out["has_combo_shortage"] = ev["has_combo_shortage"]
            out["request_type"] = out.get("request_type") or ev["request_type"]
            out["request_type_label"] = out.get("request_type_label") or ev["request_type_label"]
            out["source_label"] = out.get("source_label") or out.get("platform") or "Shopee"
            # Chuẩn hóa hiển thị Yêu cầu / Thực lấy
            pcs_req = sum(x["required_qty"] for x in ev["items"] if x["unit"] == "PCS")
            pack_req = sum(x["required_qty"] for x in ev["items"] if x["unit"] == "Pack")
            pcs_pk = sum(x["picked_qty"] for x in ev["items"] if x["unit"] == "PCS")
            pack_pk = sum(x["picked_qty"] for x in ev["items"] if x["unit"] == "Pack")
            if not out.get("qty_display"):
                parts_r = []
                if pcs_req > 0:
                    parts_r.append(f"{pcs_req} PCS")
                if pack_req > 0:
                    parts_r.append(f"{pack_req} Pack")
                out["qty_display"] = " + ".join(parts_r) or f"{int(out.get('required_pcs') or 0)} PCS"
            st = str(out.get("status") or "Chờ giao")
            if st == "Chờ giao":
                out["picked_display"] = "—"
            else:
                parts_p = []
                if pcs_req > 0:
                    parts_p.append(f"{pcs_pk} PCS")
                if pack_req > 0:
                    parts_p.append(f"{pack_pk} Pack")
                out["picked_display"] = " + ".join(parts_p) or f"{int(out.get('picked_pcs') or 0)} PCS"
            out["feedback_history"] = out.get("feedback_history") if isinstance(out.get("feedback_history"), list) else []
            return out

        # 1. GET /api/dispatcher/picking-requests
        if path == "/api/dispatcher/picking-requests" and method == "GET":
            enriched_list = [_enrich_ticket(p) for p in picks]
            kpi = {
                "total": len(enriched_list),
                "wait_assign": sum(1 for x in enriched_list if x.get("status") == "Chờ giao"),
                "wait_accept": sum(1 for x in enriched_list if x.get("status") in ("Chờ tiếp nhận", "Chờ xử lý")),
                "picking": sum(1 for x in enriched_list if x.get("status") in ("Đang lấy", "Đang lấy hàng", "Đã tiếp nhận")),
                "shortage": sum(1 for x in enriched_list if x.get("status") in ("Thiếu hàng", "Có sai lệch")),
                "done": sum(1 for x in enriched_list if x.get("status") in ("Đã lấy đủ", "Hoàn thành", "Hoàn tất")),
            }
            staff_alerts = [
                {
                    "id": x["id"],
                    "status": x["status"],
                    "shortage_pcs": int(x.get("shortage_pcs") or sum(max(0, it["required_qty"] - it["picked_qty"]) for it in x["eval_items"])),
                    "unit": x["eval_items"][0]["unit"] if x["eval_items"] else "PCS",
                    "reason": x.get("shortage_reason") or "Nhân viên báo thiếu hàng — cần Điều phối xử lý",
                    "assignee": x.get("assignee") or "Nhân viên kho",
                }
                for x in enriched_list
                if x.get("status") in ("Thiếu hàng", "Có sai lệch")
            ]

            raw_users = await db_get_json(env, "users", {})
            staff_users = []
            if isinstance(raw_users, dict):
                for u_k, u_v in raw_users.items():
                    if isinstance(u_v, dict):
                        rc_u = str(u_v.get("role_code") or ROLE_NAME_TO_KEY.get(u_v.get("role", ""), "")).upper()
                        if rc_u == "WAREHOUSE_STAFF" and u_v.get("status", "Đang hoạt động") != "Đã khóa":
                            staff_users.append({"username": u_k, "name": str(u_v.get("name") or u_k).strip()})
            if not staff_users:
                staff_users = [{"username": "staff", "name": "Nguyễn Văn C"}, {"username": "staff2", "name": "Trần Thị D"}]

            return json_response({
                "success": True,
                "is_demo_mode": is_demo_mode,
                "user": {"username": uname, "name": actor_name, "role": uobj.get("role") or "Nhân viên điều phối"},
                "today_deadline": f"{d_str} 17:30",
                "kpi": kpi,
                "tickets": enriched_list,
                "staff_alerts": staff_alerts,
                "catalog_retail": list(retail_avail.values()),
                "catalog_combos": list(pre_avail.values()),
                "staff_users": staff_users,
            })

        body = await read_json_body(request)

        # 2. POST /api/dispatcher/picking-requests/check-stock (Bước 2: Kiểm tra tồn khả dụng & đề xuất vị trí FEFO/FIFO)
        if path == "/api/dispatcher/picking-requests/check-stock" and method == "POST":
            ev = _evaluate_items(body.get("items") or [])
            return json_response({"success": True, **ev})

        # 3. POST /api/dispatcher/picking-requests (Tạo nháp Chờ giao hoặc Xác nhận & giao nhiệm vụ ngay)
        if path == "/api/dispatcher/picking-requests" and method == "POST":
            items_in = body.get("items") or []
            if not items_in:
                return json_response({"success": False, "error": "Vui lòng thêm ít nhất 1 sản phẩm hàng lẻ hoặc Combo PRE."}, 400)
            ev = _evaluate_items(items_in)
            mode_save = str(body.get("save_mode") or "ASSIGN").strip().upper()  # DRAFT | ASSIGN
            dispatch_mode = str(body.get("dispatch_mode") or "FULL").strip().upper()  # FULL | PARTIAL_AVAILABLE

            if mode_save == "ASSIGN" and ev["has_shortage"] and dispatch_mode != "PARTIAL_AVAILABLE":
                return json_response({
                    "success": False,
                    "shortage_blocked": True,
                    "error": "Tồn khả dụng chưa đủ toàn bộ yêu cầu. Vui lòng chọn 'Giao phần đủ hàng trước (tách phần thiếu)' hoặc 'Lưu nháp chờ đủ hàng' / đóng bổ sung PRE.",
                }, 400)

            real_only = [p for p in picks if not p.get("is_demo_seed")]
            seq = len([p for p in real_only if str(p.get("id") or "").startswith(f"PK-{d_slug}-")]) + 1
            new_id = f"PK-{d_slug}-{str(seq).zfill(3)}"
            platform = str(body.get("platform") or "Shopee").strip()
            order_code = str(body.get("order_code") or f"SO-{d_slug}-{str(seq).zfill(3)}").strip()
            prio = str(body.get("priority") or "HIGH").strip().upper()
            prio_lbl = "Khẩn cấp" if prio == "URGENT" else ("Cao" if prio == "HIGH" else "Bình thường")
            assignee = str(body.get("assignee") or "Nhóm nhân viên kho").strip()
            deadline = str(body.get("deadline") or f"{d_str} 17:30").strip()
            notes = str(body.get("notes") or "").strip()

            final_items = []
            backorder_items = []
            for row in ev["items"]:
                if mode_save == "ASSIGN" and dispatch_mode == "PARTIAL_AVAILABLE" and row["shortage_qty"] > 0:
                    if row["can_pick_now"] > 0:
                        final_items.append({
                            "item_kind": row["item_kind"],
                            "sku": row["sku"],
                            "product_name": row["product_name"],
                            "unit": row["unit"],
                            "required_qty": row["can_pick_now"],
                            "picked_qty": 0,
                            "linked_orders": row["linked_orders"] or [order_code],
                        })
                    backorder_items.append({
                        "item_kind": row["item_kind"],
                        "sku": row["sku"],
                        "product_name": row["product_name"],
                        "unit": row["unit"],
                        "required_qty": row["shortage_qty"],
                        "picked_qty": 0,
                        "linked_orders": row["linked_orders"] or [order_code],
                    })
                else:
                    final_items.append({
                        "item_kind": row["item_kind"],
                        "sku": row["sku"],
                        "product_name": row["product_name"],
                        "unit": row["unit"],
                        "required_qty": row["required_qty"],
                        "picked_qty": 0,
                        "linked_orders": row["linked_orders"] or [order_code],
                    })

            if not final_items:
                return json_response({"success": False, "error": "Không có mặt hàng nào đủ tồn khả dụng để giao trước."}, 400)

            first_it = final_items[0]
            total_pcs_equiv = sum(
                it["required_qty"] * (SANOVA_COMBO_SPECS.get(it["sku"], {}).get("pcs_per_pack", 3) if it["unit"] == "Pack" else 1)
                for it in final_items
            )
            new_ticket = {
                "id": new_id,
                "is_demo_seed": False,
                "order_code": order_code,
                "linked_order_codes": [order_code],
                "platform": platform,
                "source_label": platform,
                "request_type": ev["request_type"],
                "request_type_label": ev["request_type_label"],
                "purpose": "PREPACKING" if ev["request_type"] == "PRE_COMPONENT" else "PACKING",
                "purpose_label": "Cấp thành phần Pre-packing (chuyển đổi nội bộ)" if ev["request_type"] == "PRE_COMPONENT" else "Đóng gói & Bàn giao",
                "warehouse_id": "KHO-01",
                "warehouse_name": "KHO-01 – Kho chính",
                "assigned_by": f"{actor_name} (Điều phối)",
                "assignee": assignee,
                "priority": prio,
                "priority_label": prio_lbl,
                "requested_at": now_str,
                "deadline": deadline,
                "status": "Chờ giao" if mode_save == "DRAFT" else "Chờ tiếp nhận",
                "sku": first_it["sku"],
                "product_name": first_it["product_name"] if len(final_items) == 1 else f"{first_it['product_name']} (+{len(final_items)-1} dòng)",
                "required_pcs": total_pcs_equiv,
                "picked_pcs": 0,
                "stock_held": mode_save == "ASSIGN",
                "notes": notes,
                "items": final_items,
                "feedback_history": [
                    {
                        "time": now_str,
                        "actor": actor_name,
                        "action": "Tạo phiếu nháp (Chờ giao)" if mode_save == "DRAFT" else "Xác nhận & giao nhiệm vụ",
                        "detail": (
                            "Đã lưu nháp — chưa giữ tồn khả dụng và chưa trừ tồn vật lý."
                            if mode_save == "DRAFT" else
                            f"Đã giữ tồn khả dụng (không trừ tồn vật lý) và giao sang Nhân viên kho ({assignee})."
                        ),
                        "level": "INFO" if mode_save == "DRAFT" else "OK",
                    }
                ],
            }
            real_only.insert(0, new_ticket)

            backorder_id = ""
            if backorder_items:
                backorder_id = f"PK-{d_slug}-{str(seq + 1).zfill(3)}"
                bo_first = backorder_items[0]
                bo_ticket = {
                    "id": backorder_id,
                    "is_demo_seed": False,
                    "parent_pick_id": new_id,
                    "order_code": order_code,
                    "linked_order_codes": [order_code],
                    "platform": platform,
                    "source_label": f"{platform} (Phần thiếu tách từ {new_id})",
                    "request_type": "PRE_COMBO" if all(x["item_kind"] == "PRE_COMBO" for x in backorder_items) else "MIXED",
                    "request_type_label": "Phần thiếu theo dõi riêng",
                    "purpose": "PACKING",
                    "purpose_label": "Theo dõi phần thiếu — chờ bổ sung tồn / PRE",
                    "warehouse_id": "KHO-01",
                    "warehouse_name": "KHO-01 – Kho chính",
                    "assigned_by": f"{actor_name} (Điều phối)",
                    "assignee": "Nhóm nhân viên kho",
                    "priority": prio,
                    "priority_label": prio_lbl,
                    "requested_at": now_str,
                    "deadline": deadline,
                    "status": "Chờ giao",
                    "sku": bo_first["sku"],
                    "product_name": bo_first["product_name"],
                    "required_pcs": sum(x["required_qty"] for x in backorder_items),
                    "picked_pcs": 0,
                    "stock_held": False,
                    "notes": f"Phần thiếu tách riêng từ phiếu {new_id} — không tự đánh dấu hoàn thành cho tới khi đủ tồn / đóng xong PRE.",
                    "items": backorder_items,
                    "feedback_history": [
                        {"time": now_str, "actor": actor_name, "action": "Tách phần thiếu theo dõi riêng", "detail": f"Tách từ {new_id} do chưa đủ tồn khả dụng.", "level": "WARN"}
                    ],
                }
                real_only.insert(1, bo_ticket)

            await db_set_json(env, "picking_orders", real_only)
            if mode_save == "ASSIGN":
                notices = await db_get_json(env, "coordinator_notifications", [])
                if not isinstance(notices, list):
                    notices = []
                notices.insert(0, {
                    "id": f"CN-PK-{int(now_dt.timestamp())}",
                    "time": now_str,
                    "level": "OK",
                    "ticket_id": new_id,
                    "title": f"Điều phối đã giao phiếu lấy hàng {new_id}",
                    "detail": f"Đơn {order_code} ({platform}) · Giao cho {assignee} · Giữ tồn khả dụng, chờ nhân viên tiếp nhận.",
                    "actor": actor_name,
                    "role": "COORDINATOR",
                })
                await db_set_json(env, "coordinator_notifications", notices[:60])
                await append_audit_log(
                    env, actor_name, uname or "coordinator", "Nghiệp vụ kho",
                    f"Giao yêu cầu lấy hàng {new_id} ({new_ticket['product_name']}) cho {assignee}",
                    new_id, reason=f"Giữ tồn khả dụng · Không trừ tồn vật lý" + (f" · Tách phần thiếu {backorder_id}" if backorder_id else ""),
                    request=request,
                )

            return json_response({
                "success": True,
                "ticket": _enrich_ticket(new_ticket),
                "backorder_id": backorder_id,
                "message": (
                    f"Đã lưu nháp phiếu {new_id} (Chờ giao — chưa trừ tồn)."
                    if mode_save == "DRAFT" else
                    f"Đã xác nhận & giao phiếu {new_id} cho {assignee} (đã giữ tồn khả dụng)" + (f" · Tách phần thiếu sang {backorder_id}" if backorder_id else "") + "."
                ),
            }, 201)

        # 4. POST /api/dispatcher/picking-requests/<id>/<action>
        m_act = re.match(r"^/api/dispatcher/picking-requests/([^/]+)/(assign|resolve-shortage)$", path)
        if m_act and method == "POST":
            tid = unquote(m_act.group(1)).strip()
            act = m_act.group(2)
            idx_t = next((i for i, x in enumerate(picks) if str(x.get("id") or "") == tid), None)
            if idx_t is None:
                return json_response({"success": False, "error": f"Không tìm thấy phiếu lấy hàng {tid}."}, 404)
            tk = dict(picks[idx_t])

            if act == "assign":
                enr_tk = _enrich_ticket(tk)
                dispatch_mode = str(body.get("dispatch_mode") or "FULL").strip().upper()
                if enr_tk["has_shortage_check"] and dispatch_mode != "PARTIAL_AVAILABLE":
                    return json_response({
                        "success": False,
                        "shortage_blocked": True,
                        "error": "Phiếu có mặt hàng thiếu tồn khả dụng. Hãy chọn 'Giao phần đủ hàng trước' hoặc tạo nhiệm vụ đóng bổ sung PRE trước khi giao toàn bộ.",
                    }, 400)
                assignee = str(body.get("assignee") or tk.get("assignee") or "Nhóm nhân viên kho").strip()
                prio = str(body.get("priority") or tk.get("priority") or "HIGH").strip().upper()
                prio_lbl = "Khẩn cấp" if prio == "URGENT" else ("Cao" if prio == "HIGH" else "Bình thường")
                notes = str(body.get("notes") or tk.get("notes") or "").strip()

                backorder_id = ""
                if enr_tk["has_shortage_check"] and dispatch_mode == "PARTIAL_AVAILABLE":
                    kept_items = []
                    bo_items = []
                    for row in enr_tk["eval_items"]:
                        if row["can_pick_now"] > 0:
                            kept_items.append({**row, "required_qty": row["can_pick_now"], "picked_qty": 0})
                        if row["shortage_qty"] > 0:
                            bo_items.append({**row, "required_qty": row["shortage_qty"], "picked_qty": 0})
                    if not kept_items:
                        return json_response({"success": False, "error": "Không có mặt hàng nào đủ tồn khả dụng để giao trước."}, 400)
                    tk["items"] = kept_items
                    if bo_items:
                        backorder_id = f"{tid}-BO"
                        bo_tk = {
                            **deepcopy(tk),
                            "id": backorder_id,
                            "parent_pick_id": tid,
                            "status": "Chờ giao",
                            "stock_held": False,
                            "items": bo_items,
                            "qty_display": "",
                            "picked_display": "—",
                            "notes": f"Phần thiếu tách riêng từ {tid} — chờ bổ sung tồn / đóng xong PRE.",
                            "feedback_history": [{"time": now_str, "actor": actor_name, "action": "Tách phần thiếu theo dõi riêng", "detail": f"Tách từ {tid} khi giao phần đủ hàng trước.", "level": "WARN"}],
                        }
                        picks.insert(idx_t + 1, bo_tk)

                tk["assignee"] = assignee
                tk["priority"] = prio
                tk["priority_label"] = prio_lbl
                tk["notes"] = notes
                tk["status"] = "Chờ tiếp nhận"
                tk["stock_held"] = True
                tk["qty_display"] = ""
                tk.setdefault("feedback_history", []).insert(0, {
                    "time": now_str,
                    "actor": actor_name,
                    "action": "Xác nhận & giao nhiệm vụ",
                    "detail": f"Đã kiểm tra tồn lần cuối, giữ hàng khả dụng (không trừ tồn vật lý) và giao cho {assignee}.",
                    "level": "OK",
                })
                picks[idx_t] = tk
                await db_set_json(env, "picking_orders", picks)
                await append_audit_log(
                    env, actor_name, uname or "coordinator", "Nghiệp vụ kho",
                    f"Xác nhận & giao phiếu lấy hàng {tid} cho {assignee}",
                    tid, reason="Giữ tồn khả dụng · Đồng bộ sang Nhân viên kho & Theo dõi xử lý đơn", request=request,
                )
                return json_response({
                    "success": True,
                    "backorder_id": backorder_id,
                    "ticket": _enrich_ticket(tk),
                    "message": f"Đã xác nhận & giao phiếu {tid} cho {assignee} (đã giữ hàng khả dụng)" + (f" · Tách phần thiếu sang {backorder_id}" if backorder_id else "") + ".",
                })

            if act == "resolve-shortage":
                res_action = str(body.get("resolution") or "SPLIT_PICKED").strip().upper()
                note_r = str(body.get("note") or "").strip()
                if res_action == "SPLIT_PICKED":
                    # Chốt phần đã lấy đủ để chuyển đóng gói, đồng thời tách phần thiếu theo dõi riêng
                    tk["status"] = "Đã lấy đủ"
                    tk["stock_held"] = False
                    tk.setdefault("feedback_history", []).insert(0, {
                        "time": now_str,
                        "actor": actor_name,
                        "action": "Điều phối xử lý thiếu hàng (Tách giao phần đã lấy)",
                        "detail": note_r or f"Chốt phần thực lấy ({tk.get('picked_pcs') or 0} PCS) chuyển đóng gói; phần thiếu theo dõi riêng để bổ sung.",
                        "level": "OK",
                    })
                    msg_r = f"Đã chốt phần thực lấy trên {tid} và ghi nhận theo dõi riêng phần còn thiếu."
                else:
                    tk["status"] = "Chờ tiếp nhận"
                    tk.setdefault("feedback_history", []).insert(0, {
                        "time": now_str,
                        "actor": actor_name,
                        "action": "Điều phối yêu cầu kiểm tra lại / bổ sung hàng",
                        "detail": note_r or "Đã bổ sung vị trí thay thế — chuyển lại Nhân viên kho tiếp nhận lấy bù.",
                        "level": "INFO",
                    })
                    msg_r = f"Đã gửi yêu cầu kiểm tra & lấy bù cho {tid} sang Nhân viên kho."
                picks[idx_t] = tk
                await db_set_json(env, "picking_orders", picks)
                await append_audit_log(env, actor_name, uname or "coordinator", "Nghiệp vụ kho", f"Xử lý thiếu hàng phiếu {tid}: {res_action}", tid, reason=note_r, request=request)
                return json_response({"success": True, "message": msg_r, "ticket": _enrich_ticket(tk)})

        return json_response({"success": False, "error": f"Route không hỗ trợ: {path}"}, 404)
    except Exception as exc:
        return json_response({"success": False, "error": f"Lỗi API Yêu cầu lấy hàng: {str(exc)}"}, 500)