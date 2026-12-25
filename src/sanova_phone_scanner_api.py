"""
SANOVA Phone Scanner API — Mô hình Kết nối một lần, dùng xuyên suốt ca làm việc.

Dùng 2 bảng độc lập trên Cloudflare D1 (và SQLite tạm trên Local Runner):
  - scanner_sessions : Quản lý phiên kết nối, ngữ cảnh bước nghiệp vụ, tab đang active, trạng thái ready/standby.
  - scanner_events   : Lưu sự kiện quét mã, chống trùng, gắn context_version để không bắn nhầm phiếu cũ.

Nguyên tắc:
  - Điện thoại chỉ đóng vai trò thiết bị quét mã không dây; chi tiết công việc & tồn kho hiển thị trên web máy tính.
  - Quét mã KHÔNG tự động thay đổi tồn kho — tồn kho chỉ thay đổi khi nghiệp vụ trên máy tính xác nhận hợp lệ.
  - Không ghi đè bảng `json_store` hay dữ liệu nghiệp vụ hiện có trên D1/R2.
"""

import json
import re
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote

PAIR_TTL_SECONDS = 300       # Mã QR / mã 6 số hết hạn sau 5 phút (dùng 1 lần)
SESSION_TTL_HOURS = 8        # Phiên làm việc tối đa 8 giờ (1 ca)
DEDUP_WINDOW_SECONDS = 3     # Chống quét trùng cùng mã trong 3 giây

BUSINESS_MODULE_LABELS = {
    "scan": "Quét QR / Barcode",
    "inbound": "Nhập kho & lưu trữ",
    "picking": "Lấy hàng",
    "returns": "Trả hàng",
    "picking-returns": "Lấy hàng & Trả hàng",
    "prepacking": "Pre-packing & Combo",
    "packing": "Đóng gói & bàn giao",
    "packing-handover": "Đóng gói & bàn giao",
    "stocktake": "Kiểm kê kho",
    "history": "Lịch sử giao dịch",
}

CATEGORY_LABELS_VI = {
    "PAIR_CODE": "Mã kết nối điện thoại",
    "BOX": "QR / Barcode Box",
    "SLOT": "QR vị trí kệ",
    "SKU": "Mã sản phẩm (SKU)",
    "ORDER": "Mã đơn hàng / Kiện / Vận đơn",
    "UNKNOWN": "Mã chưa xác định",
}


def _utc_now():
    return datetime.now(timezone.utc)


def _iso_utc(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso_utc(val):
    if not val:
        return None
    try:
        s = str(val).strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _vn_now_str():
    return (_utc_now() + timedelta(hours=7)).strftime("%d/%m/%Y %H:%M:%S")


def _row_to_dict(row):
    if row is None:
        return None
    if isinstance(row, dict):
        return dict(row)
    if hasattr(row, "to_py"):
        try:
            converted = row.to_py()
            if isinstance(converted, dict):
                return converted
        except Exception:
            pass
    try:
        return dict(row)
    except Exception:
        return None


def _rows_to_list(res):
    if res is None:
        return []
    raw_list = getattr(res, "results", None)
    if raw_list is None and isinstance(res, dict):
        raw_list = res.get("results")
    if raw_list is None and hasattr(res, "to_py"):
        try:
            py_res = res.to_py()
            raw_list = py_res.get("results", []) if isinstance(py_res, dict) else []
        except Exception:
            raw_list = []
    out = []
    for item in (raw_list or []):
        d = _row_to_dict(item)
        if d is not None:
            out.append(d)
    return out


def _detect_device_label(ua: str) -> str:
    u = str(ua or "")
    ul = u.lower()
    if "iphone" in ul:
        return "iPhone (Safari)" if "safari" in ul else "iPhone"
    if "ipad" in ul:
        return "iPad"
    if "android" in ul:
        m = re.search(r"android[^;]*;\s*([^)]+)\)", u, re.IGNORECASE)
        if m:
            model = m.group(1).split("Build")[0].strip()
            if model:
                return f"Android ({model[:28]})"
        return "Android"
    if "mobile" in ul:
        return "Điện thoại di động"
    return "Thiết bị di động"


def _extract_device_token(request, body=None, qs=None) -> str:
    tok = ""
    try:
        tok = str(request.headers.get("X-Scanner-Device-Token") or "").strip()
    except Exception:
        tok = ""
    if not tok and isinstance(body, dict):
        tok = str(body.get("device_token") or "").strip()
    if not tok and isinstance(qs, dict):
        v = qs.get("device_token")
        tok = str(v[0] if isinstance(v, list) and v else (v or "")).strip()
    return tok


def _gen_pair_code() -> str:
    return f"{secrets.randbelow(900000) + 100000}"


def _format_pair_code(code: str) -> str:
    digits = re.sub(r"\D", "", str(code or ""))
    if len(digits) == 6:
        return f"{digits[:3]} {digits[3:]}"
    return str(code or "")


def _normalize_scan_code(raw: str):
    """Chuẩn hóa chuỗi quét (hỗ trợ cả tem QR đa dòng của SANOVA và URL /staff/box-info/...)."""
    text = str(raw or "").strip()
    scanned_slot = ""
    if not text:
        return "", ""
    if "/staff/box-info/" in text:
        return unquote(text.split("/staff/box-info/")[-1].strip()).upper(), ""
    if "/q/" in text:
        return unquote(text.split("/q/")[-1].strip()).upper(), ""
    if "BOX:" in text.upper() or "SANOVA WMS" in text.upper():
        m_box = re.search(r"BOX\s*:\s*([A-Za-z0-9._-]+)", text, re.IGNORECASE)
        m_slot = re.search(r"(?:VI\s*TRI|SLOT|POS)\s*:\s*([A-Za-z0-9._-]+)", text, re.IGNORECASE)
        if m_slot:
            scanned_slot = m_slot.group(1).strip().upper()
        if m_box:
            return m_box.group(1).strip().upper(), scanned_slot
    return text.upper(), ""


def _parse_expected_types(val: str):
    raw = str(val or "ANY").strip().upper()
    if not raw or raw == "ANY":
        return {"ANY"}
    if raw == "NONE":
        return {"NONE"}
    return {x.strip() for x in raw.split(",") if x.strip()}


def _describe_expected_types(expected_set):
    if "ANY" in expected_set:
        return "QR / Barcode hợp lệ"
    if "NONE" in expected_set:
        return "Tạm chờ"
    labels = [CATEGORY_LABELS_VI.get(k, k) for k in ("SLOT", "BOX", "SKU", "ORDER") if k in expected_set]
    return " hoặc ".join(labels) if labels else "mã theo bước hiện tại"


async def _classify_and_validate_code(env, db_get_json, raw_code: str, session_row: dict):
    """
    Phân loại mã quét (PAIR_CODE / BOX / SLOT / SKU / ORDER / UNKNOWN)
    và kiểm soát đúng loại mã theo bước nghiệp vụ đang mở trên máy tính.
    KHÔNG sửa tồn kho, KHÔNG trả chi tiết tồn kho dài dòng về điện thoại.
    """
    raw_clean = str(raw_code or "").strip()
    if len(raw_clean) < 2 or re.search(r"[\x00-\x08\x0B\x0C\x0E-\x1F]", raw_clean):
        return {
            "valid": False,
            "error_code": "INVALID_CODE",
            "code_category": "UNKNOWN",
            "parsed_code": raw_clean[:60],
            "level": "error",
            "message": "Mã QR/Barcode không hợp lệ. Vui lòng quét lại.",
        }

    low = raw_clean.lower()
    # 1. Chặn quét nhầm mã kết nối điện thoại
    if (
        "/mobile-scanner" in low
        or "sanova-pair" in low
        or "pair_token=" in low
        or re.fullmatch(r"\d{3}\s?\d{3}", raw_clean)
    ):
        return {
            "valid": False,
            "error_code": "PAIR_CODE_NOT_ALLOWED",
            "code_category": "PAIR_CODE",
            "parsed_code": raw_clean[:40],
            "level": "error",
            "message": "Đây là mã kết nối điện thoại, không phải mã hàng hóa hay vị trí.",
        }

    parsed_code, qr_slot = _normalize_scan_code(raw_clean)
    expected_types = _parse_expected_types(session_row.get("expected_code_types") or "ANY")
    scan_mode = str(session_row.get("scan_mode") or "AUTO").upper()
    if "ANY" in expected_types and scan_mode in ("BOX", "SLOT"):
        expected_types = {scan_mode}

    # Tải dữ liệu đọc-only để phân loại chính xác mã
    inbound_receipts = await db_get_json(env, "inbound_receipts", [])
    wh_data = await db_get_json(env, "warehouse_data", {})
    wh_cfg = await db_get_json(env, "warehouse_config", {})
    products_cat = await db_get_json(env, "products_catalog", [])
    combos_cat = await db_get_json(env, "combos_catalog", [])

    slot_set = set()
    if isinstance(wh_cfg, dict):
        for wh in (wh_cfg.get("warehouses") or []):
            for z in (wh.get("zones") or []):
                for r in (z.get("racks") or []):
                    for s in (r.get("slots") or []):
                        sc = str(s.get("slot_code") or s.get("code") or "").strip().upper()
                        if sc:
                            slot_set.add(sc)

    is_known_box = False
    if isinstance(inbound_receipts, list):
        for rec in inbound_receipts:
            if not isinstance(rec, dict):
                continue
            for b in (rec.get("boxes") or []):
                if not isinstance(b, dict):
                    continue
                if parsed_code in {
                    str(b.get("box_id") or "").strip().upper(),
                    str(b.get("internal_qr") or "").strip().upper(),
                    str(b.get("barcode") or "").strip().upper(),
                }:
                    is_known_box = True
                    break
            if is_known_box:
                break
    if not is_known_box and isinstance(wh_data, dict):
        for b in (wh_data.get("boxes") or []):
            if not isinstance(b, dict):
                continue
            if parsed_code in {
                str(b.get("box_id") or "").strip().upper(),
                str(b.get("internal_qr") or "").strip().upper(),
                str(b.get("barcode") or "").strip().upper(),
            }:
                is_known_box = True
                break

    is_known_sku = False
    if isinstance(products_cat, list):
        for p in products_cat:
            if not isinstance(p, dict):
                continue
            if parsed_code in {
                str(p.get("sku") or "").strip().upper(),
                str(p.get("barcode") or "").strip().upper(),
                str(p.get("product_code") or "").strip().upper(),
            }:
                is_known_sku = True
                break
    if not is_known_sku and isinstance(combos_cat, list):
        for c in combos_cat:
            if not isinstance(c, dict):
                continue
            if parsed_code in {
                str(c.get("combo_code") or "").strip().upper(),
                str(c.get("sku") or "").strip().upper(),
                str(c.get("barcode") or "").strip().upper(),
            }:
                is_known_sku = True
                break

    looks_like_slot = (parsed_code in slot_set) or bool(re.fullmatch(r"(?:PRE-)?[A-Z]{1,3}\d{0,2}-\d{2,3}(?:-\d{2,3})?", parsed_code))
    looks_like_box = is_known_box or parsed_code.startswith(("BOX-", "BX-", "QR-SANOVA-"))
    looks_like_order = bool(re.match(r"^(NK|PN|PX|PK|RT|PP|DG|KK|DH|ORD|PKG|VD|SPX|GHN|GHTK|JT)-?", parsed_code))
    looks_like_sku = is_known_sku or parsed_code.startswith(("SP-", "SKU-", "CMB-", "COMBO-"))

    if looks_like_box:
        category = "BOX"
    elif parsed_code in slot_set or (looks_like_slot and not looks_like_order and not looks_like_sku):
        category = "SLOT"
    elif looks_like_sku:
        category = "SKU"
    elif looks_like_order:
        category = "ORDER"
    else:
        category = "UNKNOWN"

    # 2. Kiểm soát chặt loại mã theo bước nghiệp vụ đang mở trên máy tính
    step_code = str(session_row.get("step_code") or "").upper()
    allow_unknown_handover = (step_code == "HANDOVER_4" and category == "UNKNOWN" and bool(re.fullmatch(r"[A-Za-z0-9._-]{4,60}", parsed_code)))

    # Chặn & cảnh báo ngay trên cả điện thoại và máy tính nếu mã lạ không thuộc hệ thống SANOVA
    if category == "UNKNOWN" and not allow_unknown_handover:
        return {
            "valid": False,
            "notify_pc": True,
            "error_code": "FOREIGN_CODE_NOT_IN_SYSTEM",
            "code_category": "UNKNOWN",
            "parsed_code": parsed_code,
            "level": "error",
            "message": f"Cảnh báo: Mã '{parsed_code}' không thuộc hệ thống kho SANOVA! Vui lòng kiểm tra lại tem.",
        }

    if "ANY" not in expected_types:
        if category not in expected_types and not allow_unknown_handover:
            expected_desc = _describe_expected_types(expected_types)
            actual_desc = CATEGORY_LABELS_VI.get(category, category)
            return {
                "valid": False,
                "notify_pc": True,
                "error_code": "WRONG_CODE_FOR_STEP",
                "code_category": category,
                "parsed_code": parsed_code,
                "level": "warn",
                "message": f"Sai loại mã: Bước hiện tại cần quét {expected_desc}, vừa quét {actual_desc} ({parsed_code}).",
            }

    return {
        "valid": True,
        "error_code": "",
        "code_category": category,
        "parsed_code": parsed_code,
        "level": "ok",
        "message": f"Đã gửi mã {parsed_code} về máy tính.",
    }


def _session_public_view(row: dict, origin: str = ""):
    if not row:
        return None
    now = _utc_now()
    pair_exp = _parse_iso_utc(row.get("pair_expires_at"))
    sess_exp = _parse_iso_utc(row.get("session_expires_at"))
    status = str(row.get("status") or "waiting")
    if status == "waiting" and pair_exp and now > pair_exp:
        status = "expired"
    elif status == "connected" and sess_exp and now > sess_exp:
        status = "expired"
    pair_remaining = max(0, int((pair_exp - now).total_seconds())) if pair_exp else 0
    sess_remaining = max(0, int((sess_exp - now).total_seconds())) if sess_exp else 0
    pair_url = f"{origin}/mobile-scanner?token={row.get('pair_token')}" if origin else f"/mobile-scanner?token={row.get('pair_token')}"
    device_state = str(row.get("device_state") or "ready")
    expected_types = str(row.get("expected_code_types") or "ANY")
    if device_state == "standby" or expected_types == "NONE":
        device_state = "standby"
    return {
        "id": row.get("id"),
        "pair_code": row.get("pair_code"),
        "pair_code_formatted": _format_pair_code(row.get("pair_code")),
        "pair_token": row.get("pair_token"),
        "pair_url": pair_url,
        "staff_username": row.get("staff_username"),
        "staff_name": row.get("staff_name"),
        "staff_role": row.get("staff_role"),
        "business_module": row.get("business_module") or "scan",
        "business_label": row.get("business_label") or BUSINESS_MODULE_LABELS.get(row.get("business_module"), "Quét QR / Barcode"),
        "ticket_id": row.get("ticket_id") or "",
        "expected_slot": row.get("expected_slot") or "",
        "scan_mode": row.get("scan_mode") or "AUTO",
        "step_code": row.get("step_code") or "SCAN_LOOKUP",
        "step_label": row.get("step_label") or "Quét QR / Barcode",
        "expected_code_types": expected_types,
        "expected_hint": _describe_expected_types(_parse_expected_types(expected_types)),
        "device_state": device_state,
        "active_tab_id": row.get("active_tab_id") or "",
        "context_version": int(row.get("context_version") or 1),
        "total_expected": int(row.get("total_expected") or 0),
        "scanned_count": int(row.get("scanned_count") or 0),
        "status": status,
        "pair_used": bool(row.get("pair_used")),
        "device_label": row.get("device_label") or "",
        "pair_expires_at": row.get("pair_expires_at"),
        "pair_remaining_seconds": pair_remaining,
        "session_expires_at": row.get("session_expires_at"),
        "session_remaining_seconds": sess_remaining,
        "connected_at": row.get("connected_at"),
        "last_seen_at": row.get("last_seen_at"),
        "created_at": row.get("created_at"),
    }


def _event_public_view(row: dict):
    if not row:
        return None
    return {
        "id": row.get("id"),
        "session_id": row.get("session_id"),
        "client_scan_id": row.get("client_scan_id") or "",
        "context_version": int(row.get("context_version") or 1),
        "raw_code": row.get("raw_code"),
        "parsed_code": row.get("parsed_code") or row.get("raw_code"),
        "code_category": row.get("code_category"),
        "scan_source": row.get("scan_source") or "phone_camera",
        "status": row.get("status"),
        "result_level": row.get("result_level") or "info",
        "result_message": row.get("result_message") or "",
        "acknowledged_by_pc": bool(row.get("acknowledged_by_pc")),
        "created_at": row.get("created_at"),
        "updated_at": row.get("updated_at"),
    }


async def revoke_user_scanner_sessions(env, username: str):
    """Tự động thu hồi toàn bộ phiên quét điện thoại đang mở khi nhân viên đăng xuất."""
    if not username:
        return
    now_iso = _iso_utc(_utc_now())
    try:
        await env.DATABASE.prepare(
            "UPDATE scanner_sessions SET status = 'disconnected', closed_at = ? "
            "WHERE staff_username = ? AND status IN ('waiting', 'connected')"
        ).bind(now_iso, str(username)).run()
    except Exception:
        pass


async def handle_scanner_api(
    env,
    request,
    path: str,
    method: str,
    qs: dict,
    *,
    get_authenticated_user,
    db_get_json,
    read_json_body,
    json_response,
    append_audit_log,
):
    try:
        url_str = str(getattr(request, "url", "") or "")
        origin = ""
        m_orig = re.match(r"^(https?://[^/]+)", url_str, re.IGNORECASE)
        if m_orig:
            origin = m_orig.group(1)

        # ==================================================================
        # A. ENDPOINTS PHÍA ĐIỆN THOẠI (dùng pair_token / pair_code 1 lần hoặc device_token)
        # ==================================================================
        if path == "/api/scanner/pair" and method == "POST":
            body = await read_json_body(request)
            pair_token = str(body.get("pair_token") or body.get("token") or "").strip()
            pair_code = re.sub(r"\D", "", str(body.get("pair_code") or body.get("code") or ""))

            if not pair_token and len(pair_code) != 6:
                return json_response(
                    {"success": False, "error": "Vui lòng quét mã QR hoặc nhập đủ 6 chữ số mã kết nối."},
                    400,
                )

            if pair_token:
                row = _row_to_dict(
                    await env.DATABASE.prepare(
                        "SELECT * FROM scanner_sessions WHERE pair_token = ?"
                    ).bind(pair_token).first()
                )
            else:
                row = _row_to_dict(
                    await env.DATABASE.prepare(
                        "SELECT * FROM scanner_sessions WHERE pair_code = ? ORDER BY created_at DESC LIMIT 1"
                    ).bind(pair_code).first()
                )

            if not row:
                return json_response(
                    {"success": False, "error_code": "INVALID_PAIR", "error": "Mã kết nối không tồn tại hoặc không hợp lệ."},
                    404,
                )

            now = _utc_now()
            now_iso = _iso_utc(now)
            pair_exp = _parse_iso_utc(row.get("pair_expires_at"))

            if row.get("status") == "disconnected":
                return json_response(
                    {"success": False, "error_code": "SESSION_CLOSED", "error": "Phiên kết nối này đã bị đóng trên máy tính."},
                    410,
                )
            if int(row.get("pair_used") or 0) == 1 or row.get("status") == "connected":
                return json_response(
                    {"success": False, "error_code": "PAIR_ALREADY_USED", "error": "Mã kết nối chỉ được sử dụng một lần. Vui lòng tạo mã mới tại trang Quét QR/Barcode."},
                    409,
                )
            if pair_exp and now > pair_exp:
                await env.DATABASE.prepare(
                    "UPDATE scanner_sessions SET status = 'expired', closed_at = ? WHERE id = ?"
                ).bind(now_iso, row["id"]).run()
                return json_response(
                    {"success": False, "error_code": "PAIR_EXPIRED", "error": "Mã kết nối đã hết hạn (quá 5 phút). Vui lòng tạo mã mới trên máy tính."},
                    410,
                )

            ua = str(request.headers.get("User-Agent") or "")
            dev_label = str(body.get("device_label") or "").strip() or _detect_device_label(ua)
            device_token = f"sdev_{secrets.token_urlsafe(32)}"

            # Đóng mọi thiết bị cũ khác của nhân viên này (đảm bảo mỗi ca 1 điện thoại đang hoạt động)
            await env.DATABASE.prepare(
                "UPDATE scanner_sessions SET status = 'disconnected', closed_at = ? "
                "WHERE staff_username = ? AND status = 'connected' AND id != ?"
            ).bind(now_iso, row.get("staff_username"), row["id"]).run()

            await env.DATABASE.prepare(
                "UPDATE scanner_sessions SET status = 'connected', pair_used = 1, device_token = ?, "
                "device_label = ?, device_ua = ?, connected_at = ?, last_seen_at = ? WHERE id = ?"
            ).bind(device_token, dev_label[:80], ua[:240], now_iso, now_iso, row["id"]).run()

            row.update({
                "status": "connected",
                "pair_used": 1,
                "device_token": device_token,
                "device_label": dev_label[:80],
                "connected_at": now_iso,
                "last_seen_at": now_iso,
            })

            try:
                await append_audit_log(
                    env,
                    row.get("staff_name") or row.get("staff_username"),
                    row.get("staff_username") or "staff",
                    "Thiết bị quét",
                    f"Kết nối điện thoại dùng chung cho ca làm việc ({dev_label[:40]})",
                    row["id"],
                    result="Thành công",
                    request=request,
                    http_status=200,
                    actor_role=row.get("staff_role") or "Nhân viên kho",
                )
            except Exception:
                # Lỗi ghi nhật ký phụ không được làm hỏng phiên đã ghép nối thành công
                pass

            return json_response({
                "success": True,
                "device_token": device_token,
                "session": _session_public_view(row, origin),
            })

        if path == "/api/scanner/mobile/status" and method == "GET":
            dev_tok = _extract_device_token(request, qs=qs)
            if not dev_tok:
                return json_response({"success": False, "error_code": "NO_DEVICE_TOKEN", "error": "Thiếu mã xác thực thiết bị."}, 401)
            row = _row_to_dict(
                await env.DATABASE.prepare(
                    "SELECT * FROM scanner_sessions WHERE device_token = ?"
                ).bind(dev_tok).first()
            )
            if not row:
                return json_response({"success": False, "error_code": "INVALID_DEVICE", "error": "Phiên kết nối không tồn tại."}, 401)
            now = _utc_now()
            now_iso = _iso_utc(now)
            sess_exp = _parse_iso_utc(row.get("session_expires_at"))
            if row.get("status") != "connected":
                return json_response({
                    "success": False,
                    "disconnected": True,
                    "error_code": "SESSION_DISCONNECTED",
                    "error": "Phiên kết nối đã bị ngắt, thay thế bởi thiết bị mới hoặc nhân viên đã đăng xuất.",
                    "session": _session_public_view(row, origin),
                }, 410)
            if sess_exp and now > sess_exp:
                await env.DATABASE.prepare(
                    "UPDATE scanner_sessions SET status = 'expired', closed_at = ? WHERE id = ?"
                ).bind(now_iso, row["id"]).run()
                return json_response({
                    "success": False,
                    "disconnected": True,
                    "error_code": "SESSION_EXPIRED",
                    "error": "Phiên làm việc đã hết hạn. Vui lòng gia hạn hoặc kết nối lại trên máy tính.",
                }, 410)

            await env.DATABASE.prepare(
                "UPDATE scanner_sessions SET last_seen_at = ? WHERE id = ?"
            ).bind(now_iso, row["id"]).run()
            row["last_seen_at"] = now_iso
            return json_response({
                "success": True,
                "server_time": _vn_now_str(),
                "session": _session_public_view(row, origin),
            })

        if path == "/api/scanner/mobile/scan" and method == "POST":
            body = await read_json_body(request)
            dev_tok = _extract_device_token(request, body=body, qs=qs)
            if not dev_tok:
                return json_response({"success": False, "error": "Thiết bị chưa được xác thực."}, 401)
            row = _row_to_dict(
                await env.DATABASE.prepare(
                    "SELECT * FROM scanner_sessions WHERE device_token = ?"
                ).bind(dev_tok).first()
            )
            if not row or row.get("status") != "connected":
                return json_response({
                    "success": False,
                    "disconnected": True,
                    "error": "Phiên kết nối đã đóng hoặc hết hạn. Vui lòng kết nối lại tại trang Quét QR/Barcode.",
                }, 410)

            now = _utc_now()
            now_iso = _iso_utc(now)
            sess_exp = _parse_iso_utc(row.get("session_expires_at"))
            if sess_exp and now > sess_exp:
                await env.DATABASE.prepare(
                    "UPDATE scanner_sessions SET status = 'expired', closed_at = ? WHERE id = ?"
                ).bind(now_iso, row["id"]).run()
                return json_response({"success": False, "disconnected": True, "error": "Phiên làm việc đã hết hạn."}, 410)

            # Nếu máy tính đang ở bước không cần quét (Tạm chờ) -> từ chối nhẹ, không nhận mã nhầm
            if str(row.get("device_state") or "ready") == "standby" or str(row.get("expected_code_types") or "ANY").upper() == "NONE":
                return json_response({
                    "success": False,
                    "standby": True,
                    "error_code": "STANDBY_MODE",
                    "error": "Máy tính đang ở bước không cần quét (Tạm chờ). Hãy mở bước cần quét QR trên máy tính.",
                    "session": _session_public_view(row, origin),
                }, 409)

            raw_code = str(body.get("raw_code") or body.get("code") or "").strip()
            scan_source = str(body.get("scan_source") or "phone_camera").strip()
            client_scan_id = str(body.get("client_scan_id") or "").strip()[:64]
            if not raw_code:
                return json_response({"success": False, "error": "Không có dữ liệu mã quét."}, 400)

            # 1. Idempotency theo client_scan_id
            if client_scan_id:
                existing_ev = _row_to_dict(
                    await env.DATABASE.prepare(
                        "SELECT * FROM scanner_events WHERE session_id = ? AND client_scan_id = ? LIMIT 1"
                    ).bind(row["id"], client_scan_id).first()
                )
                if existing_ev:
                    return json_response({
                        "success": existing_ev.get("status") != "rejected",
                        "duplicate": True,
                        "event": _event_public_view(existing_ev),
                        "session": _session_public_view(row, origin),
                    })

            # 2. Phân loại & kiểm soát đúng loại mã theo bước hiện tại
            checked = await _classify_and_validate_code(env, db_get_json, raw_code, row)
            parsed_code = checked.get("parsed_code") or raw_code
            ctx_ver = int(row.get("context_version") or 1)
            dedup_key = f"{row['id']}:{ctx_ver}:{parsed_code.upper()}"

            # 3. Chống quét trùng trong cửa sổ DEDUP_WINDOW_SECONDS (cùng ngữ cảnh)
            recent_events = _rows_to_list(
                await env.DATABASE.prepare(
                    "SELECT * FROM scanner_events WHERE session_id = ? AND dedup_key = ? ORDER BY created_at DESC LIMIT 1"
                ).bind(row["id"], dedup_key).all()
            )
            if recent_events:
                last_ev = recent_events[0]
                last_dt = _parse_iso_utc(last_ev.get("created_at"))
                if last_dt and (now - last_dt).total_seconds() < DEDUP_WINDOW_SECONDS:
                    return json_response({
                        "success": False,
                        "duplicate": True,
                        "error_code": "DUPLICATE_SCAN",
                        "error": f"Mã {parsed_code} vừa được quét xong (chống ghi nhận trùng).",
                        "event": _event_public_view(last_ev),
                        "session": _session_public_view(row, origin),
                    }, 409)

            ev_id = f"SEV-{secrets.token_hex(5).upper()}"
            ev_status = "pending" if (checked.get("valid") or checked.get("notify_pc")) else "rejected"

            await env.DATABASE.prepare(
                "INSERT INTO scanner_events "
                "(id, session_id, client_scan_id, context_version, raw_code, parsed_code, code_category, scan_source, "
                "status, result_level, result_message, entity_json, dedup_key, acknowledged_by_pc, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            ).bind(
                ev_id,
                row["id"],
                client_scan_id,
                ctx_ver,
                raw_code[:300],
                parsed_code[:120],
                checked.get("code_category") or "UNKNOWN",
                scan_source[:40],
                ev_status,
                checked.get("level") or "info",
                checked.get("message") or "",
                "{}",
                dedup_key,
                0,
                now_iso,
                now_iso,
            ).run()

            new_count = int(row.get("scanned_count") or 0) + (1 if checked.get("valid") else 0)
            await env.DATABASE.prepare(
                "UPDATE scanner_sessions SET scanned_count = ?, last_seen_at = ? WHERE id = ?"
            ).bind(new_count, now_iso, row["id"]).run()
            row["scanned_count"] = new_count
            row["last_seen_at"] = now_iso

            ev_obj = {
                "id": ev_id,
                "session_id": row["id"],
                "client_scan_id": client_scan_id,
                "context_version": ctx_ver,
                "raw_code": raw_code[:300],
                "parsed_code": parsed_code[:120],
                "code_category": checked.get("code_category") or "UNKNOWN",
                "scan_source": scan_source[:40],
                "status": ev_status,
                "result_level": checked.get("level") or "info",
                "result_message": checked.get("message") or "",
                "acknowledged_by_pc": False,
                "created_at": now_iso,
                "updated_at": now_iso,
            }

            return json_response({
                "success": bool(checked.get("valid")),
                "error_code": checked.get("error_code") or "",
                "error": "" if checked.get("valid") else checked.get("message"),
                "event": ev_obj,
                "session": _session_public_view(row, origin),
            }, 200 if checked.get("valid") else 400)

        if path.startswith("/api/scanner/mobile/event/") and method == "GET":
            dev_tok = _extract_device_token(request, qs=qs)
            if not dev_tok:
                return json_response({"success": False, "error": "Thiếu mã xác thực thiết bị."}, 401)
            row = _row_to_dict(
                await env.DATABASE.prepare(
                    "SELECT * FROM scanner_sessions WHERE device_token = ?"
                ).bind(dev_tok).first()
            )
            if not row:
                return json_response({"success": False, "error": "Phiên không tồn tại."}, 401)
            ev_id = unquote(path[len("/api/scanner/mobile/event/"):]).strip()
            ev = _row_to_dict(
                await env.DATABASE.prepare(
                    "SELECT * FROM scanner_events WHERE id = ? AND session_id = ?"
                ).bind(ev_id, row["id"]).first()
            )
            if not ev:
                return json_response({"success": False, "error": "Không tìm thấy sự kiện quét."}, 404)
            return json_response({
                "success": True,
                "event": _event_public_view(ev),
                "session": _session_public_view(row, origin),
            })

        if path == "/api/scanner/mobile/disconnect" and method == "POST":
            body = await read_json_body(request)
            dev_tok = _extract_device_token(request, body=body, qs=qs)
            if not dev_tok:
                return json_response({"success": True})
            now_iso = _iso_utc(_utc_now())
            await env.DATABASE.prepare(
                "UPDATE scanner_sessions SET status = 'disconnected', closed_at = ? WHERE device_token = ?"
            ).bind(now_iso, dev_tok).run()
            return json_response({"success": True, "message": "Đã ngắt kết nối điện thoại."})

        # ==================================================================
        # B. ENDPOINTS PHÍA MÁY TÍNH (bắt buộc đăng nhập & kiểm tra chính chủ)
        # ==================================================================
        uname, uobj = await get_authenticated_user(env, request)
        if not uobj:
            return json_response(
                {"success": False, "error": "Phiên đăng nhập đã hết hạn.", "redirect": "/login"},
                401,
            )

        staff_name = str(uobj.get("name") or uname or "Nhân viên kho").strip()
        staff_role = str(uobj.get("role") or "Nhân viên kho").strip()

        # 1. POST /api/scanner/sessions — Tạo phiên kết nối mới (yêu cầu xác nhận nếu đã có thiết bị đang kết nối)
        if path == "/api/scanner/sessions" and method == "POST":
            body = await read_json_body(request)
            confirm_replace = bool(body.get("confirm_replace") or body.get("force_new"))

            existing_conn = _row_to_dict(
                await env.DATABASE.prepare(
                    "SELECT * FROM scanner_sessions WHERE staff_username = ? AND status = 'connected' ORDER BY connected_at DESC LIMIT 1"
                ).bind(uname).first()
            )
            if existing_conn:
                view_old = _session_public_view(existing_conn, origin)
                if view_old and view_old["status"] == "connected" and not confirm_replace:
                    return json_response({
                        "success": False,
                        "error_code": "ACTIVE_DEVICE_EXISTS",
                        "error": f"Đang có điện thoại kết nối ({view_old.get('device_label') or 'Mobile'}). Bạn có chắc muốn thay thế bằng thiết bị mới không?",
                        "existing_session": view_old,
                    }, 409)

            business_module = str(body.get("business_module") or "scan").strip().lower()
            business_label = str(body.get("business_label") or BUSINESS_MODULE_LABELS.get(business_module) or "Quét QR / Barcode").strip()
            ticket_id = str(body.get("ticket_id") or "").strip().upper()[:60]
            expected_slot = str(body.get("expected_slot") or "").strip().upper()[:40]
            scan_mode = str(body.get("scan_mode") or "AUTO").strip().upper()
            if scan_mode not in ("AUTO", "BOX", "SLOT"):
                scan_mode = "AUTO"
            active_tab_id = str(body.get("active_tab_id") or "").strip()[:64]
            step_code = str(body.get("step_code") or "SCAN_LOOKUP").strip().upper()[:40]
            step_label = str(body.get("step_label") or "Tra cứu QR / Barcode").strip()[:80]
            expected_code_types = str(body.get("expected_code_types") or "ANY").strip().upper()[:60]
            device_state = str(body.get("device_state") or "ready").strip().lower()
            if device_state not in ("ready", "standby"):
                device_state = "ready"
            total_expected = max(0, int(body.get("total_expected") or 0))

            now = _utc_now()
            now_iso = _iso_utc(now)
            pair_exp_iso = _iso_utc(now + timedelta(seconds=PAIR_TTL_SECONDS))
            sess_exp_iso = _iso_utc(now + timedelta(hours=SESSION_TTL_HOURS))

            # Đóng các phiên chờ cũ của chính nhân viên này
            await env.DATABASE.prepare(
                "UPDATE scanner_sessions SET status = 'disconnected', closed_at = ? "
                "WHERE staff_username = ? AND status = 'waiting'"
            ).bind(now_iso, uname).run()

            # Nếu nhân viên đã xác nhận thay thế thiết bị cũ -> ngắt phiên cũ ngay
            if confirm_replace and existing_conn:
                await env.DATABASE.prepare(
                    "UPDATE scanner_sessions SET status = 'disconnected', closed_at = ? "
                    "WHERE staff_username = ? AND status = 'connected'"
                ).bind(now_iso, uname).run()

            sess_id = f"SCN-{secrets.token_hex(5).upper()}"
            pair_code = _gen_pair_code()
            pair_token = secrets.token_urlsafe(24)

            await env.DATABASE.prepare(
                "INSERT INTO scanner_sessions "
                "(id, pair_code, pair_token, device_token, staff_username, staff_name, staff_role, "
                "business_module, business_label, ticket_id, expected_slot, scan_mode, total_expected, "
                "scanned_count, status, pair_used, device_label, device_ua, active_tab_id, context_version, "
                "step_code, step_label, expected_code_types, device_state, pair_expires_at, "
                "session_expires_at, connected_at, last_seen_at, closed_at, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            ).bind(
                sess_id, pair_code, pair_token, "", uname, staff_name, staff_role,
                business_module, business_label, ticket_id, expected_slot, scan_mode, total_expected,
                0, "waiting", 0, "", "", active_tab_id, 1,
                step_code, step_label, expected_code_types, device_state, pair_exp_iso,
                sess_exp_iso, "", now_iso, "", now_iso,
            ).run()

            new_row = {
                "id": sess_id,
                "pair_code": pair_code,
                "pair_token": pair_token,
                "staff_username": uname,
                "staff_name": staff_name,
                "staff_role": staff_role,
                "business_module": business_module,
                "business_label": business_label,
                "ticket_id": ticket_id,
                "expected_slot": expected_slot,
                "scan_mode": scan_mode,
                "active_tab_id": active_tab_id,
                "context_version": 1,
                "step_code": step_code,
                "step_label": step_label,
                "expected_code_types": expected_code_types,
                "device_state": device_state,
                "total_expected": total_expected,
                "scanned_count": 0,
                "status": "waiting",
                "pair_used": 0,
                "device_label": "",
                "pair_expires_at": pair_exp_iso,
                "session_expires_at": sess_exp_iso,
                "connected_at": "",
                "last_seen_at": now_iso,
                "created_at": now_iso,
            }
            return json_response({
                "success": True,
                "session": _session_public_view(new_row, origin),
            })

        # 2. GET /api/scanner/sessions/active — Lấy phiên đang hoạt động xuyên suốt ca làm việc
        if path == "/api/scanner/sessions/active" and method == "GET":
            row = _row_to_dict(
                await env.DATABASE.prepare(
                    "SELECT * FROM scanner_sessions WHERE staff_username = ? AND status = 'connected' ORDER BY connected_at DESC LIMIT 1"
                ).bind(uname).first()
            )
            if not row:
                return json_response({"success": True, "session": None})
            view = _session_public_view(row, origin)
            if view["status"] != "connected":
                return json_response({"success": True, "session": None, "expired": True})
            return json_response({"success": True, "session": view})

        # 3. Các endpoint theo session_id: /api/scanner/sessions/<id>[/poll|/ack|/extend]
        if path.startswith("/api/scanner/sessions/"):
            rest = path[len("/api/scanner/sessions/"):].strip("/")
            parts = rest.split("/")
            sess_id = unquote(parts[0]).strip()
            sub = parts[1] if len(parts) > 1 else ""

            row = _row_to_dict(
                await env.DATABASE.prepare(
                    "SELECT * FROM scanner_sessions WHERE id = ?"
                ).bind(sess_id).first()
            )
            if not row:
                return json_response({"success": False, "error": "Không tìm thấy phiên kết nối điện thoại."}, 404)
            if str(row.get("staff_username") or "") != str(uname):
                return json_response({"success": False, "error": "Bạn không có quyền truy cập phiên quét của nhân viên khác."}, 403)

            if sub == "" and method == "GET":
                return json_response({"success": True, "session": _session_public_view(row, origin)})

            if sub == "" and method == "PATCH":
                body = await read_json_body(request)
                bmod = str(body.get("business_module") or row.get("business_module") or "scan").strip().lower()
                blbl = str(body.get("business_label") or BUSINESS_MODULE_LABELS.get(bmod) or row.get("business_label") or "Quét QR / Barcode").strip()
                tid = str(body.get("ticket_id") if "ticket_id" in body else (row.get("ticket_id") or "")).strip().upper()[:60]
                eslot = str(body.get("expected_slot") if "expected_slot" in body else (row.get("expected_slot") or "")).strip().upper()[:40]
                smode = str(body.get("scan_mode") or row.get("scan_mode") or "AUTO").strip().upper()
                if smode not in ("AUTO", "BOX", "SLOT"):
                    smode = "AUTO"
                tab_id = str(body.get("active_tab_id") or row.get("active_tab_id") or "").strip()[:64]
                step_code = str(body.get("step_code") or row.get("step_code") or "STANDBY").strip().upper()[:40]
                step_label = str(body.get("step_label") or row.get("step_label") or "Tạm chờ").strip()[:80]
                exp_types = str(body.get("expected_code_types") or row.get("expected_code_types") or "ANY").strip().upper()[:60]
                dev_state = str(body.get("device_state") or row.get("device_state") or "ready").strip().lower()
                if dev_state not in ("ready", "standby"):
                    dev_state = "ready"
                texp = int(body.get("total_expected")) if "total_expected" in body else int(row.get("total_expected") or 0)

                old_tid = str(row.get("ticket_id") or "").strip().upper()
                old_step = str(row.get("step_code") or "").strip().upper()
                old_mod = str(row.get("business_module") or "").strip().lower()
                ctx_ver = int(row.get("context_version") or 1)
                context_changed = (tid != old_tid) or (step_code != old_step) or (bmod != old_mod)
                if context_changed:
                    ctx_ver += 1
                    # Vô hiệu hóa mã đang chờ của phiếu/bước cũ để không bắn nhầm vào phiếu mới
                    now_iso = _iso_utc(_utc_now())
                    await env.DATABASE.prepare(
                        "UPDATE scanner_events SET status = 'stale', updated_at = ? "
                        "WHERE session_id = ? AND status = 'pending'"
                    ).bind(now_iso, sess_id).run()

                await env.DATABASE.prepare(
                    "UPDATE scanner_sessions SET business_module = ?, business_label = ?, ticket_id = ?, "
                    "expected_slot = ?, scan_mode = ?, total_expected = ?, active_tab_id = ?, "
                    "context_version = ?, step_code = ?, step_label = ?, expected_code_types = ?, device_state = ? "
                    "WHERE id = ?"
                ).bind(
                    bmod, blbl, tid, eslot, smode, max(0, texp), tab_id,
                    ctx_ver, step_code, step_label, exp_types, dev_state, sess_id,
                ).run()

                row.update({
                    "business_module": bmod,
                    "business_label": blbl,
                    "ticket_id": tid,
                    "expected_slot": eslot,
                    "scan_mode": smode,
                    "total_expected": max(0, texp),
                    "active_tab_id": tab_id,
                    "context_version": ctx_ver,
                    "step_code": step_code,
                    "step_label": step_label,
                    "expected_code_types": exp_types,
                    "device_state": dev_state,
                })
                return json_response({
                    "success": True,
                    "context_changed": context_changed,
                    "session": _session_public_view(row, origin),
                })

            if sub == "extend" and method == "POST":
                view_cur = _session_public_view(row, origin)
                if not view_cur or view_cur["status"] != "connected":
                    return json_response({"success": False, "error": "Phiên đã hết hạn hoặc ngắt kết nối. Vui lòng ghép nối lại."}, 410)
                new_exp_iso = _iso_utc(_utc_now() + timedelta(hours=SESSION_TTL_HOURS))
                await env.DATABASE.prepare(
                    "UPDATE scanner_sessions SET session_expires_at = ? WHERE id = ?"
                ).bind(new_exp_iso, sess_id).run()
                row["session_expires_at"] = new_exp_iso
                return json_response({"success": True, "session": _session_public_view(row, origin)})

            if sub == "" and method == "DELETE":
                now_iso = _iso_utc(_utc_now())
                await env.DATABASE.prepare(
                    "UPDATE scanner_sessions SET status = 'disconnected', closed_at = ? WHERE id = ?"
                ).bind(now_iso, sess_id).run()
                return json_response({"success": True, "message": "Đã ngắt kết nối điện thoại."})

            if sub == "poll" and method == "GET":
                tab_q = qs.get("tab_id")
                req_tab_id = str(tab_q[0] if isinstance(tab_q, list) and tab_q else (tab_q or "")).strip()
                active_tab = str(row.get("active_tab_id") or "").strip()

                # Kiểm soát nhiều tab: chỉ tab đang giữ active_tab_id mới được nhận sự kiện quét
                is_active_tab = (not active_tab) or (not req_tab_id) or (req_tab_id == active_tab)
                if not is_active_tab:
                    return json_response({
                        "success": True,
                        "is_active_tab": False,
                        "session": _session_public_view(row, origin),
                        "events": [],
                    })

                ctx_ver = int(row.get("context_version") or 1)
                pending_rows = _rows_to_list(
                    await env.DATABASE.prepare(
                        "SELECT * FROM scanner_events WHERE session_id = ? AND status = 'pending' ORDER BY created_at ASC LIMIT 20"
                    ).bind(sess_id).all()
                )
                now_iso = _iso_utc(_utc_now())
                valid_events = []
                for ev in pending_rows:
                    ev_ctx = int(ev.get("context_version") or ctx_ver)
                    if ev_ctx != ctx_ver:
                        await env.DATABASE.prepare(
                            "UPDATE scanner_events SET status = 'stale', updated_at = ? WHERE id = ?"
                        ).bind(now_iso, ev["id"]).run()
                        continue
                    await env.DATABASE.prepare(
                        "UPDATE scanner_events SET status = 'delivered', updated_at = ? WHERE id = ?"
                    ).bind(now_iso, ev["id"]).run()
                    ev["status"] = "delivered"
                    valid_events.append(ev)

                return json_response({
                    "success": True,
                    "is_active_tab": True,
                    "session": _session_public_view(row, origin),
                    "events": [_event_public_view(e) for e in valid_events],
                })

            if sub == "ack" and method == "POST":
                body = await read_json_body(request)
                ev_id = str(body.get("event_id") or "").strip()
                ok = bool(body.get("ok", True))
                level = str(body.get("level") or ("ok" if ok else "error")).strip().lower()
                if level not in ("ok", "warn", "error", "info"):
                    level = "ok" if ok else "error"
                msg = str(body.get("message") or ("Máy tính đã tiếp nhận mã." if ok else "Mã không khớp nghiệp vụ trên máy tính.")).strip()[:240]
                now_iso = _iso_utc(_utc_now())
                new_status = "accepted" if ok else "rejected"
                if ev_id:
                    await env.DATABASE.prepare(
                        "UPDATE scanner_events SET status = ?, result_level = ?, result_message = ?, "
                        "acknowledged_by_pc = 1, updated_at = ? WHERE id = ? AND session_id = ?"
                    ).bind(new_status, level, msg, now_iso, ev_id, sess_id).run()
                return json_response({"success": True, "event_id": ev_id, "status": new_status})

        return json_response({"success": False, "error": f"Endpoint không tồn tại: {method} {path}"}, 404)
    except Exception as exc:
        return json_response({"success": False, "error": f"Lỗi API quét điện thoại: {str(exc)}"}, 500)
