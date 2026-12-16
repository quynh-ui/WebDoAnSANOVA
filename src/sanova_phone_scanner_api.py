"""
SANOVA Phone Scanner API — Kết nối điện thoại làm thiết bị quét QR/Barcode không dây.

Dùng 2 bảng độc lập trên Cloudflare D1 (và giả lập tương ứng trên Local Runner):
  - scanner_sessions : Quản lý phiên kết nối giữa máy tính và điện thoại.
  - scanner_events   : Lưu từng sự kiện quét mã, trạng thái tiếp nhận & phản hồi hai chiều.

Không ghi đè bảng `json_store` hay dữ liệu nghiệp vụ hiện có.
Quét mã KHÔNG tự động thay đổi tồn kho — tồn kho chỉ thay đổi khi nghiệp vụ trên máy tính xác nhận hợp lệ.
"""

import json
import re
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote

PAIR_TTL_SECONDS = 300       # Mã QR / mã 6 số hết hạn sau 5 phút
SESSION_TTL_HOURS = 8        # Phiên đã kết nối tối đa 8 giờ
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
        return "iPhone (Safari/Mobile)" if "safari" in ul else "iPhone"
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
    return "Trình duyệt di động"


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
    # Nếu là URL nội bộ box-info hoặc /q/
    if "/staff/box-info/" in text:
        return unquote(text.split("/staff/box-info/")[-1].strip()).upper(), ""
    if "/q/" in text:
        return unquote(text.split("/q/")[-1].strip()).upper(), ""
    # Nếu là tem QR đa dòng của SANOVA: "SANOVA WMS\nBOX: BX-...\nVI TRI: A1-008"
    if "BOX:" in text.upper() or "SANOVA WMS" in text.upper():
        m_box = re.search(r"BOX\s*:\s*([A-Za-z0-9._-]+)", text, re.IGNORECASE)
        m_slot = re.search(r"(?:VI\s*TRI|SLOT|POS)\s*:\s*([A-Za-z0-9._-]+)", text, re.IGNORECASE)
        if m_slot:
            scanned_slot = m_slot.group(1).strip().upper()
        if m_box:
            return m_box.group(1).strip().upper(), scanned_slot
    return text.upper(), ""


async def _classify_and_lookup_code(env, db_get_json, raw_code: str, session_row: dict):
    """
    Phân biệt 5 loại mã:
      - PAIR_CODE (mã kết nối điện thoại -> luôn chặn không cho quét như hàng hóa)
      - BOX (mã Box thực tế trong kho)
      - SLOT (mã vị trí kệ)
      - SKU (mã sản phẩm / barcode sản phẩm)
      - ORDER (mã phiếu / đơn hàng: NK, PN, PX, PK, RT, PP, DG, KK, DH, ORD)
      - UNKNOWN
    Trả về dict mô tả kết quả để hiển thị ngay trên điện thoại (KHÔNG sửa tồn kho).
    """
    raw_clean = str(raw_code or "").strip()
    if len(raw_clean) < 2 or re.search(r"[\x00-\x08\x0B\x0C\x0E-\x1F]", raw_clean):
        return {
            "valid": False,
            "code_category": "UNKNOWN",
            "parsed_code": raw_clean[:60],
            "level": "error",
            "message": "Mã QR/Barcode không hợp lệ (quá ngắn hoặc sai định dạng).",
            "entity": {},
        }

    low = raw_clean.lower()
    # 1. Phát hiện mã kết nối điện thoại (cấm quét nhầm làm mã hàng)
    if (
        "/mobile-scanner" in low
        or "sanova-pair" in low
        or "pair_token=" in low
        or re.fullmatch(r"\d{3}\s?\d{3}", raw_clean)
    ):
        return {
            "valid": False,
            "code_category": "PAIR_CODE",
            "parsed_code": raw_clean[:40],
            "level": "error",
            "message": "Đây là mã kết nối điện thoại, không phải mã hàng hóa / vị trí kho.",
            "entity": {"kind_label": "Mã kết nối điện thoại"},
        }

    parsed_code, qr_slot = _normalize_scan_code(raw_clean)
    scan_mode = str(session_row.get("scan_mode") or "AUTO").upper()
    expected_slot = str(session_row.get("expected_slot") or "").strip().upper()
    ticket_id = str(session_row.get("ticket_id") or "").strip().upper()

    # Tải dữ liệu đọc-only để đối chiếu chính xác
    inbound_receipts = await db_get_json(env, "inbound_receipts", [])
    wh_data = await db_get_json(env, "warehouse_data", {})
    wh_cfg = await db_get_json(env, "warehouse_config", {})
    products_cat = await db_get_json(env, "products_catalog", [])

    # 2. Tìm trong danh sách Vị trí (Slots)
    slot_map = {}
    if isinstance(wh_cfg, dict):
        for wh in (wh_cfg.get("warehouses") or []):
            for z in (wh.get("zones") or []):
                for r in (z.get("racks") or []):
                    for s in (r.get("slots") or []):
                        sc = str(s.get("slot_code") or s.get("code") or "").strip().upper()
                        if sc:
                            slot_map[sc] = {
                                "slot_code": sc,
                                "zone_id": z.get("zone_id") or z.get("id") or "",
                                "zone_name": z.get("zone_name") or z.get("name") or "",
                                "warehouse_id": wh.get("warehouse_id") or wh.get("id") or "",
                                "max_boxes": int(s.get("max_boxes") or 10),
                            }
    # 3. Tìm trong danh sách Box
    matched_box = None
    matched_receipt = None
    if isinstance(inbound_receipts, list):
        for rec in inbound_receipts:
            if not isinstance(rec, dict):
                continue
            for b in (rec.get("boxes") or []):
                if not isinstance(b, dict):
                    continue
                keys = {
                    str(b.get("box_id") or "").strip().upper(),
                    str(b.get("internal_qr") or "").strip().upper(),
                    str(b.get("barcode") or "").strip().upper(),
                }
                if parsed_code in keys:
                    matched_box = b
                    matched_receipt = rec
                    break
            if matched_box:
                break

    if not matched_box and isinstance(wh_data, dict):
        for b in (wh_data.get("boxes") or []):
            if not isinstance(b, dict):
                continue
            keys = {
                str(b.get("box_id") or "").strip().upper(),
                str(b.get("internal_qr") or "").strip().upper(),
                str(b.get("barcode") or "").strip().upper(),
            }
            if parsed_code in keys:
                matched_box = b
                break

    # 4. Tìm trong danh sách Sản phẩm (SKU / Barcode)
    matched_prod = None
    if isinstance(products_cat, list):
        for p in products_cat:
            if not isinstance(p, dict):
                continue
            p_keys = {
                str(p.get("sku") or "").strip().upper(),
                str(p.get("barcode") or "").strip().upper(),
                str(p.get("product_code") or "").strip().upper(),
            }
            if parsed_code in p_keys:
                matched_prod = p
                break

    # 5. Kiểm tra định dạng mã vị trí / mã đơn hàng
    looks_like_slot = (parsed_code in slot_map) or bool(re.fullmatch(r"[A-Z]{1,3}\d{0,2}-\d{2,3}(?:-\d{2})?", parsed_code))
    looks_like_order = bool(re.match(r"^(NK|PN|PX|PK|RT|PP|DG|KK|DH|ORD|PRE)-", parsed_code))
    looks_like_box = bool(matched_box) or parsed_code.startswith(("BOX-", "BX-", "QR-SANOVA-"))

    # Kiểm tra xung đột chế độ quét (BOX vs SLOT)
    if scan_mode == "BOX" and looks_like_slot and not matched_box:
        return {
            "valid": False,
            "code_category": "SLOT",
            "parsed_code": parsed_code,
            "level": "warn",
            "message": f"Sai loại mã: Đang ở chế độ quét Box nhưng vừa quét mã vị trí ({parsed_code}).",
            "entity": {"kind_label": "Vị trí kệ", "slot_code": parsed_code},
        }
    if scan_mode == "SLOT" and looks_like_box and parsed_code not in slot_map:
        return {
            "valid": False,
            "code_category": "BOX",
            "parsed_code": parsed_code,
            "level": "warn",
            "message": f"Sai loại mã: Đang ở chế độ quét Vị trí nhưng vừa quét mã Box ({parsed_code}).",
            "entity": {"kind_label": "Mã Box", "box_id": parsed_code},
        }

    # Trả kết quả theo phân loại
    if matched_box:
        box_slot = str(matched_box.get("shelf_position_id") or matched_box.get("suggested_slot") or qr_slot or "—").strip().upper()
        box_receipt = str(matched_box.get("receipt_id") or (matched_receipt or {}).get("id") or "—").strip().upper()
        warnings = []
        if expected_slot and box_slot not in ("", "—") and box_slot != expected_slot:
            warnings.append(f"Cảnh báo lệch vị trí: Box thuộc vị trí {box_slot}, khác vị trí đang chọn {expected_slot}.")
        if ticket_id and box_receipt not in ("", "—") and box_receipt != ticket_id and session_row.get("business_module") == "inbound":
            warnings.append(f"Lưu ý: Box thuộc phiếu {box_receipt}, khác phiếu đang mở {ticket_id}.")
        return {
            "valid": True,
            "code_category": "BOX",
            "parsed_code": str(matched_box.get("box_id") or parsed_code),
            "level": "warn" if warnings else "ok",
            "message": warnings[0] if warnings else "Đã gửi mã Box về máy tính.",
            "entity": {
                "kind_label": "Mã Box",
                "code": str(matched_box.get("box_id") or parsed_code),
                "product_name": str(matched_box.get("product_name") or matched_box.get("sku") or "—"),
                "sku": str(matched_box.get("sku") or "—"),
                "quantity": f"{int(matched_box.get('quantity') or 0)} PCS",
                "slot": box_slot,
                "receipt_id": box_receipt,
                "box_status": str(matched_box.get("box_status") or "Đang lưu trữ"),
                "warnings": warnings,
            },
        }

    if parsed_code in slot_map:
        sl = slot_map[parsed_code]
        return {
            "valid": True,
            "code_category": "SLOT",
            "parsed_code": parsed_code,
            "level": "ok",
            "message": f"Đã nhận diện vị trí {parsed_code} và gửi về máy tính.",
            "entity": {
                "kind_label": "Vị trí lưu trữ",
                "code": parsed_code,
                "product_name": f"Khu {sl.get('zone_id')} – {sl.get('zone_name')}".strip(" –"),
                "sku": sl.get("warehouse_id") or "KHO-01",
                "quantity": f"Sức chứa {sl.get('max_boxes', 10)} Box",
                "slot": parsed_code,
            },
        }

    if matched_prod:
        return {
            "valid": True,
            "code_category": "SKU",
            "parsed_code": str(matched_prod.get("sku") or parsed_code),
            "level": "ok",
            "message": f"Đã nhận diện sản phẩm {matched_prod.get('name') or matched_prod.get('sku')} và gửi về máy tính.",
            "entity": {
                "kind_label": "Mã sản phẩm (SKU)",
                "code": str(matched_prod.get("sku") or parsed_code),
                "product_name": str(matched_prod.get("name") or matched_prod.get("product_name") or "—"),
                "sku": str(matched_prod.get("sku") or parsed_code),
                "quantity": f"{int(matched_prod.get('pack_size_pcs') or matched_prod.get('pcs_per_box') or 1)} PCS/Box",
                "slot": str(matched_prod.get("default_zone") or "—"),
            },
        }

    if looks_like_order:
        return {
            "valid": True,
            "code_category": "ORDER",
            "parsed_code": parsed_code,
            "level": "ok",
            "message": f"Đã nhận diện mã phiếu/đơn hàng {parsed_code} và gửi về máy tính.",
            "entity": {
                "kind_label": "Mã đơn hàng / Phiếu",
                "code": parsed_code,
                "product_name": "Chứng từ nghiệp vụ kho",
                "sku": "—",
                "quantity": "—",
                "slot": "—",
            },
        }

    # Nếu chưa khớp dữ liệu chuẩn nhưng vẫn có định dạng mã Box/Vị trí/Barcode hợp lệ -> vẫn chuyển về PC để nghiệp vụ kiểm tra
    if looks_like_box or looks_like_slot or re.fullmatch(r"[A-Za-z0-9._:/-]{3,80}", parsed_code):
        cat = "BOX" if looks_like_box else ("SLOT" if looks_like_slot else "UNKNOWN")
        return {
            "valid": True,
            "code_category": cat,
            "parsed_code": parsed_code,
            "level": "info",
            "message": f"Đã gửi mã {parsed_code} về máy tính để kiểm tra nghiệp vụ.",
            "entity": {
                "kind_label": "Mã Box" if cat == "BOX" else ("Vị trí kệ" if cat == "SLOT" else "Mã quét"),
                "code": parsed_code,
                "product_name": "Đang đối chiếu trên máy tính...",
                "sku": "—",
                "quantity": "—",
                "slot": qr_slot or (parsed_code if cat == "SLOT" else "—"),
            },
        }

    return {
        "valid": False,
        "code_category": "UNKNOWN",
        "parsed_code": parsed_code[:60],
        "level": "error",
        "message": "Không nhận diện được mã này. Vui lòng kiểm tra lại tem QR/Barcode.",
        "entity": {"kind_label": "Không xác định", "code": parsed_code[:60]},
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
    pair_url = f"{origin}/mobile-scanner?token={row.get('pair_token')}" if origin else f"/mobile-scanner?token={row.get('pair_token')}"
    return {
        "id": row.get("id"),
        "pair_code": row.get("pair_code"),
        "pair_code_formatted": _format_pair_code(row.get("pair_code")),
        "pair_token": row.get("pair_token"),
        "pair_url": pair_url,
        "staff_username": row.get("staff_username"),
        "staff_name": row.get("staff_name"),
        "staff_role": row.get("staff_role"),
        "business_module": row.get("business_module"),
        "business_label": row.get("business_label") or BUSINESS_MODULE_LABELS.get(row.get("business_module"), "Nghiệp vụ kho"),
        "ticket_id": row.get("ticket_id") or "",
        "expected_slot": row.get("expected_slot") or "",
        "scan_mode": row.get("scan_mode") or "AUTO",
        "total_expected": int(row.get("total_expected") or 0),
        "scanned_count": int(row.get("scanned_count") or 0),
        "status": status,
        "pair_used": bool(row.get("pair_used")),
        "device_label": row.get("device_label") or "",
        "pair_expires_at": row.get("pair_expires_at"),
        "pair_remaining_seconds": pair_remaining,
        "session_expires_at": row.get("session_expires_at"),
        "connected_at": row.get("connected_at"),
        "last_seen_at": row.get("last_seen_at"),
        "created_at": row.get("created_at"),
    }


def _event_public_view(row: dict):
    if not row:
        return None
    entity = {}
    raw_ent = row.get("entity_json")
    if raw_ent:
        try:
            entity = json.loads(raw_ent) if isinstance(raw_ent, str) else raw_ent
        except Exception:
            entity = {}
    return {
        "id": row.get("id"),
        "session_id": row.get("session_id"),
        "client_scan_id": row.get("client_scan_id") or "",
        "raw_code": row.get("raw_code"),
        "parsed_code": row.get("parsed_code") or row.get("raw_code"),
        "code_category": row.get("code_category"),
        "scan_source": row.get("scan_source") or "phone_camera",
        "status": row.get("status"),
        "result_level": row.get("result_level") or "info",
        "result_message": row.get("result_message") or "",
        "entity": entity,
        "acknowledged_by_pc": bool(row.get("acknowledged_by_pc")),
        "created_at": row.get("created_at"),
        "updated_at": row.get("updated_at"),
    }


async def revoke_user_scanner_sessions(env, username: str):
    """Tự động ngắt toàn bộ phiên quét điện thoại đang mở khi nhân viên đăng xuất."""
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
    """
    Bộ API đồng bộ giữa Máy tính (PC) và Điện thoại (Mobile Scanner):

    Phía Máy tính (yêu cầu đăng nhập nhân viên):
      - POST   /api/scanner/sessions              : Tạo phiên kết nối mới (sinh QR + mã 6 số, hạn 5 phút)
      - GET    /api/scanner/sessions/active       : Lấy phiên đang hoạt động gần nhất của nhân viên
      - PATCH  /api/scanner/sessions/<id>         : Cập nhật ngữ cảnh nghiệp vụ (module, ticket_id, expected_slot, scan_mode, total_expected)
      - DELETE /api/scanner/sessions/<id>         : Ngắt kết nối / đóng phiên
      - GET    /api/scanner/sessions/<id>/poll    : Polling trạng thái kết nối & các mã quét mới từ điện thoại (1–2s/lần)
      - POST   /api/scanner/sessions/<id>/ack     : Máy tính phản hồi kết quả xử lý nghiệp vụ về điện thoại

    Phía Điện thoại (xác thực bằng pair_token / pair_code 1 lần hoặc device_token):
      - POST   /api/scanner/pair                  : Kết nối điện thoại vào phiên bằng pair_token hoặc mã 6 số
      - GET    /api/scanner/mobile/status         : Kiểm tra phiên còn sống + thông tin nhân viên/nghiệp vụ/phiếu
      - POST   /api/scanner/mobile/scan           : Gửi mã QR/Barcode vừa quét lên server (chống trùng, phân loại mã)
      - GET    /api/scanner/mobile/event/<ev_id>  : Kiểm tra phản hồi mới nhất từ máy tính cho sự kiện vừa quét
      - POST   /api/scanner/mobile/disconnect     : Điện thoại chủ động ngắt kết nối
    """
    try:
        url_str = str(getattr(request, "url", "") or "")
        origin = ""
        m_orig = re.match(r"^(https?://[^/]+)", url_str, re.IGNORECASE)
        if m_orig:
            origin = m_orig.group(1)

        # ==================================================================
        # A. ENDPOINTS PHÍA ĐIỆN THOẠI (không dùng cookie PC, dùng pair/device token)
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
                        "SELECT * FROM scanner_sessions WHERE pair_code = ? AND status = 'waiting' ORDER BY created_at DESC LIMIT 1"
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
                    {"success": False, "error_code": "PAIR_ALREADY_USED", "error": "Mã kết nối chỉ được sử dụng một lần. Vui lòng tạo mã mới trên máy tính."},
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

            await env.DATABASE.prepare(
                "UPDATE scanner_sessions SET status = 'connected', pair_used = 1, device_token = ?, "
                "device_label = ?, device_ua = ?, connected_at = ?, last_seen_at = ? WHERE id = ?"
            ).bind(device_token, dev_label[:80], ua[:240], now_iso, now_iso, row["id"]).run()

            row["status"] = "connected"
            row["pair_used"] = 1
            row["device_token"] = device_token
            row["device_label"] = dev_label[:80]
            row["connected_at"] = now_iso
            row["last_seen_at"] = now_iso

            await append_audit_log(
                env,
                row.get("staff_name") or row.get("staff_username"),
                row.get("staff_username") or "staff",
                "Thiết bị quét",
                f"Kết nối điện thoại quét mã ({dev_label[:40]})",
                row["id"],
                result="Thành công",
                request=request,
                http_status=200,
                actor_role=row.get("staff_role") or "Nhân viên kho",
            )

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
                    "error": "Phiên làm việc trên máy tính đã ngắt kết nối hoặc đăng xuất.",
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
                    "error": "Phiên kết nối đã hết thời hạn.",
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
                    "error": "Phiên kết nối đã đóng hoặc hết hạn. Vui lòng kết nối lại từ máy tính.",
                }, 410)

            now = _utc_now()
            now_iso = _iso_utc(now)
            sess_exp = _parse_iso_utc(row.get("session_expires_at"))
            if sess_exp and now > sess_exp:
                await env.DATABASE.prepare(
                    "UPDATE scanner_sessions SET status = 'expired', closed_at = ? WHERE id = ?"
                ).bind(now_iso, row["id"]).run()
                return json_response({"success": False, "disconnected": True, "error": "Phiên kết nối đã hết hạn."}, 410)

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

            # 2. Phân loại & kiểm tra sơ bộ (read-only, KHÔNG đổi tồn kho)
            checked = await _classify_and_lookup_code(env, db_get_json, raw_code, row)
            parsed_code = checked.get("parsed_code") or raw_code
            dedup_key = f"{row['id']}:{parsed_code.upper()}"

            # 3. Chống quét trùng trong cửa sổ DEDUP_WINDOW_SECONDS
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
                        "error": f"Mã {parsed_code} vừa được quét xong. Chống quét trùng đã chặn ghi nhận lần 2.",
                        "event": _event_public_view(last_ev),
                        "session": _session_public_view(row, origin),
                    }, 409)

            ev_id = f"SEV-{secrets.token_hex(5).upper()}"
            ev_status = "pending" if checked.get("valid") else "rejected"
            entity_json = json.dumps(checked.get("entity") or {}, ensure_ascii=False)

            await env.DATABASE.prepare(
                "INSERT INTO scanner_events "
                "(id, session_id, client_scan_id, raw_code, parsed_code, code_category, scan_source, "
                "status, result_level, result_message, entity_json, dedup_key, acknowledged_by_pc, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            ).bind(
                ev_id,
                row["id"],
                client_scan_id,
                raw_code[:300],
                parsed_code[:120],
                checked.get("code_category") or "UNKNOWN",
                scan_source[:40],
                ev_status,
                checked.get("level") or "info",
                checked.get("message") or "",
                entity_json,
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
                "raw_code": raw_code[:300],
                "parsed_code": parsed_code[:120],
                "code_category": checked.get("code_category") or "UNKNOWN",
                "scan_source": scan_source[:40],
                "status": ev_status,
                "result_level": checked.get("level") or "info",
                "result_message": checked.get("message") or "",
                "entity": checked.get("entity") or {},
                "acknowledged_by_pc": False,
                "created_at": now_iso,
                "updated_at": now_iso,
            }

            return json_response({
                "success": bool(checked.get("valid")),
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

        # 1. POST /api/scanner/sessions — Tạo phiên kết nối điện thoại mới
        if path == "/api/scanner/sessions" and method == "POST":
            body = await read_json_body(request)
            business_module = str(body.get("business_module") or "scan").strip().lower()
            business_label = str(body.get("business_label") or BUSINESS_MODULE_LABELS.get(business_module) or "Quét QR / Barcode").strip()
            ticket_id = str(body.get("ticket_id") or "").strip().upper()[:60]
            expected_slot = str(body.get("expected_slot") or "").strip().upper()[:40]
            scan_mode = str(body.get("scan_mode") or "AUTO").strip().upper()
            if scan_mode not in ("AUTO", "BOX", "SLOT"):
                scan_mode = "AUTO"
            total_expected = max(0, int(body.get("total_expected") or 0))

            now = _utc_now()
            now_iso = _iso_utc(now)
            pair_exp_iso = _iso_utc(now + timedelta(seconds=PAIR_TTL_SECONDS))
            sess_exp_iso = _iso_utc(now + timedelta(hours=SESSION_TTL_HOURS))

            # Đóng các phiên chờ cũ của chính nhân viên này để tránh nhầm mã
            await env.DATABASE.prepare(
                "UPDATE scanner_sessions SET status = 'disconnected', closed_at = ? "
                "WHERE staff_username = ? AND status = 'waiting'"
            ).bind(now_iso, uname).run()

            # Nếu yêu cầu force_new, đóng cả phiên đang connected cũ của nhân viên này
            if body.get("force_new"):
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
                "scanned_count, status, pair_used, device_label, device_ua, pair_expires_at, "
                "session_expires_at, connected_at, last_seen_at, closed_at, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            ).bind(
                sess_id, pair_code, pair_token, "", uname, staff_name, staff_role,
                business_module, business_label, ticket_id, expected_slot, scan_mode, total_expected,
                0, "waiting", 0, "", "", pair_exp_iso,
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

        # 2. GET /api/scanner/sessions/active — Lấy phiên đang kết nối (nếu có) khi chuyển trang nghiệp vụ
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
                return json_response({"success": True, "session": None})
            return json_response({"success": True, "session": view})

        # 3. Các endpoint theo session_id: /api/scanner/sessions/<id>[/poll|/ack]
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
            # Bảo mật: Không cho phép xem/thao tác phiên của nhân viên khác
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
                texp = int(body.get("total_expected")) if "total_expected" in body else int(row.get("total_expected") or 0)
                await env.DATABASE.prepare(
                    "UPDATE scanner_sessions SET business_module = ?, business_label = ?, ticket_id = ?, "
                    "expected_slot = ?, scan_mode = ?, total_expected = ? WHERE id = ?"
                ).bind(bmod, blbl, tid, eslot, smode, max(0, texp), sess_id).run()
                row.update({
                    "business_module": bmod,
                    "business_label": blbl,
                    "ticket_id": tid,
                    "expected_slot": eslot,
                    "scan_mode": smode,
                    "total_expected": max(0, texp),
                })
                return json_response({"success": True, "session": _session_public_view(row, origin)})

            if sub == "" and method == "DELETE":
                now_iso = _iso_utc(_utc_now())
                await env.DATABASE.prepare(
                    "UPDATE scanner_sessions SET status = 'disconnected', closed_at = ? WHERE id = ?"
                ).bind(now_iso, sess_id).run()
                return json_response({"success": True, "message": "Đã ngắt kết nối điện thoại."})

            if sub == "poll" and method == "GET":
                # Lấy các sự kiện chưa được PC xác nhận (pending)
                pending_rows = _rows_to_list(
                    await env.DATABASE.prepare(
                        "SELECT * FROM scanner_events WHERE session_id = ? AND status = 'pending' ORDER BY created_at ASC LIMIT 20"
                    ).bind(sess_id).all()
                )
                now_iso = _iso_utc(_utc_now())
                for ev in pending_rows:
                    await env.DATABASE.prepare(
                        "UPDATE scanner_events SET status = 'delivered', updated_at = ? WHERE id = ?"
                    ).bind(now_iso, ev["id"]).run()
                    ev["status"] = "delivered"

                return json_response({
                    "success": True,
                    "session": _session_public_view(row, origin),
                    "events": [_event_public_view(e) for e in pending_rows],
                })

            if sub == "ack" and method == "POST":
                body = await read_json_body(request)
                ev_id = str(body.get("event_id") or "").strip()
                ok = bool(body.get("ok", True))
                level = str(body.get("level") or ("ok" if ok else "error")).strip().lower()
                if level not in ("ok", "warn", "error", "info"):
                    level = "ok" if ok else "error"
                msg = str(body.get("message") or ("Máy tính đã tiếp nhận mã." if ok else "Mã không khớp nghiệp vụ trên máy tính.")).strip()[:300]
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
