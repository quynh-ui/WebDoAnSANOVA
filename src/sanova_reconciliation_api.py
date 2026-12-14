"""
SANOVA WMS — Module API Đối soát xuất hàng (Điều phối kho)
Tập trung đối soát hàng hóa & số lượng xuất kho theo từng đơn hàng, từng SKU / mã Combo:
  - Tự động tổng hợp dữ liệu từ Đơn hàng -> Lấy hàng -> Đóng gói -> Bàn giao (gộp đủ nhiều đợt bàn giao).
  - Không tự kết luận thiếu hàng khi chưa hoàn tất bàn giao (trạng thái 'Chờ bàn giao').
  - Không cho điều phối sửa trực tiếp số lượng xuất thực tế để làm khớp dữ liệu.
  - Không trừ tồn kho thêm lần nữa khi xác nhận đối soát.
  - Liên kết phiếu xử lý chênh lệch với phiếu gốc (Lấy hàng bổ sung / Trả hàng / Quản lý kho duyệt ngoại lệ).
"""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import re
from urllib.parse import unquote


CAUSE_OPTIONS = [
    {"code": "PACK_SHORT", "label": "Thiếu tại công đoạn đóng gói", "default_action": "STAFF_RECHECK"},
    {"code": "PICK_SHORT", "label": "Lấy thiếu hàng", "default_action": "SUPPLEMENT_TASK"},
    {"code": "WRONG_PRODUCT", "label": "Sai sản phẩm", "default_action": "RETURN_EXCESS"},
    {"code": "WRONG_COMBO", "label": "Sai Combo / sai định mức", "default_action": "STAFF_RECHECK"},
    {"code": "DAMAGED", "label": "Hàng lỗi, hư hỏng", "default_action": "ESCALATE_MANAGER"},
    {"code": "HANDOVER_SHORT", "label": "Bàn giao thiếu (kiểm tra khu chờ bàn giao)", "default_action": "STAFF_RECHECK"},
    {"code": "OVER_PICKED", "label": "Lấy thừa hàng", "default_action": "RETURN_EXCESS"},
    {"code": "SOURCE_DATA_ERROR", "label": "Sai dữ liệu nguồn đơn hàng", "default_action": "UPDATE_SOURCE_DOC"},
]

ACTION_META = {
    "STAFF_RECHECK": {
        "label": "Yêu cầu nhân viên kiểm tra lại",
        "preview": "Hệ thống gửi yêu cầu kiểm tra lại phiếu và đối chiếu hàng thực tế cho nhân viên kho.",
    },
    "SUPPLEMENT_TASK": {
        "label": "Tạo nhiệm vụ bổ sung hàng",
        "preview": "Hệ thống tạo phiếu lấy/đóng bổ sung liên kết trực tiếp với phiếu đối soát gốc.",
    },
    "RETURN_EXCESS": {
        "label": "Tạo yêu cầu trả hàng",
        "preview": "Hệ thống tạo phiếu trả hàng nội bộ liên kết phiếu gốc (chỉ cộng tồn khả dụng khi trả về kệ).",
    },
    "ESCALATE_MANAGER": {
        "label": "Chuyển quản lý kho xử lý",
        "preview": "Hệ thống ghi nhận ngoại lệ và gửi sang màn hình Duyệt & xác nhận của Quản lý kho.",
    },
    "UPDATE_SOURCE_DOC": {
        "label": "Kiểm tra chứng từ & cập nhật dữ liệu nguồn",
        "preview": "Hệ thống lưu vết kiểm chứng chứng từ đơn hàng gốc (không sửa tay số lượng thực xuất).",
    },
}


def _build_reconciliation_demo_seed(now_dt: datetime) -> list:
    """8 phiếu Đối soát xuất hàng mẫu chuẩn SANOVA bao phủ đủ 5 trạng thái và quy tắc đối soát nhiều đợt / từng SKU."""
    d_str = now_dt.strftime("%d/%m/%Y")
    d_slug = now_dt.strftime("%Y%m%d")
    t1 = (now_dt - timedelta(minutes=20)).strftime("%d/%m/%Y %H:%M")
    t2 = (now_dt - timedelta(minutes=45)).strftime("%d/%m/%Y %H:%M")
    t3 = (now_dt - timedelta(hours=1, minutes=10)).strftime("%d/%m/%Y %H:%M")
    t4 = (now_dt - timedelta(hours=2)).strftime("%d/%m/%Y %H:%M")
    t5 = (now_dt - timedelta(hours=3)).strftime("%d/%m/%Y %H:%M")

    return [
        {
            "id": "DS-M003",
            "is_demo_seed": True,
            "demo_v": 2,
            "order_code": f"SO-{d_slug}-303",
            "source_pick_id": "PK-M004",
            "source_pack_id": "DG-M003",
            "platform": "Lazada",
            "warehouse_id": "KHO-01",
            "warehouse_name": "Kho chính KHO-01",
            "item_category": "Hàng lẻ",
            "unit": "PCS",
            "carrier": "J&T Express",
            "tracking_codes": [f"JT8821{d_slug[-4:]}"],
            "handover_completed": True,
            "reconcile_confirmed": False,
            "manager_approved_exception": False,
            "resolution_status": "NONE",
            "resolution_label": "Chưa gửi yêu cầu",
            "linked_resolution_id": "",
            "created_at": t1,
            "handover_batches": [
                {"batch_no": 1, "time": t1, "carrier": "J&T Express", "tracking": f"JT8821{d_slug[-4:]}", "qty": 120, "unit": "PCS", "note": "Bàn giao đợt 1 (thiếu 30 PCS Peach chưa đóng gói)"}
            ],
            "lines": [
                {"sku": "LAVENDER", "product_name": "Lavender", "unit": "PCS", "color": "#ddd6fe", "required_qty": 50, "picked_qty": 50, "packed_qty": 50, "handed_qty": 50},
                {"sku": "PEACH", "product_name": "Peach", "unit": "PCS", "color": "#fed7aa", "required_qty": 100, "picked_qty": 100, "packed_qty": 70, "handed_qty": 70},
            ],
            "history": [
                {"time": t2, "actor": "Nguyễn Văn C", "action": "Hoàn thành lấy hàng PK-M004", "detail": "Thực lấy đủ 50 PCS Lavender + 100 PCS Peach (150 PCS).", "level": "INFO"},
                {"time": t1, "actor": "Hệ thống WMS", "action": "Phát hiện chênh lệch -30 PCS Peach", "detail": "Chênh lệch phát sinh giữa công đoạn Lấy hàng (100 PCS) và Đóng gói (70 PCS).", "level": "HIGH"},
            ],
        },
        {
            "id": "DS-M006",
            "is_demo_seed": True,
            "demo_v": 2,
            "order_code": f"SO-{d_slug}-306",
            "source_pick_id": "PK-M001",
            "source_pack_id": "DG-M006",
            "platform": "Shopee",
            "warehouse_id": "KHO-01",
            "warehouse_name": "Kho chính KHO-01",
            "item_category": "Hàng lẻ",
            "unit": "PCS",
            "carrier": "SPX Express",
            "tracking_codes": [f"SPXVN9012{d_slug[-4:]}"],
            "handover_completed": True,
            "reconcile_confirmed": False,
            "manager_approved_exception": False,
            "resolution_status": "IN_PROGRESS",
            "resolution_label": "Đã chuyển Quản lý kho xử lý (EXC-306)",
            "linked_resolution_id": "EXC-306",
            "resolution_cause": "DAMAGED",
            "resolution_action": "ESCALATE_MANAGER",
            "created_at": t2,
            "handover_batches": [
                {"batch_no": 1, "time": t2, "carrier": "SPX Express", "tracking": f"SPXVN9012{d_slug[-4:]}", "qty": 78, "unit": "PCS", "note": "Đã bàn giao 78 PCS nguyên vẹn; 2 PCS bị nứt nắp đã cách ly"}
            ],
            "lines": [
                {"sku": "GENTLEMENT", "product_name": "Gentlement", "unit": "PCS", "color": "#bfdbfe", "required_qty": 80, "picked_qty": 80, "packed_qty": 78, "handed_qty": 78},
            ],
            "history": [
                {"time": t3, "actor": "Nguyễn Văn C", "action": "Báo ngoại lệ hàng lỗi (-2 PCS)", "detail": "Phát hiện 2 chai Gentlement nứt nắp tại bàn đóng gói, chỉ đóng & bàn giao 78/80 PCS.", "level": "WARN"},
                {"time": t2, "actor": "Lê Thị Điều Phối", "action": "Chuyển Quản lý kho xử lý ngoại lệ", "detail": "Tạo phiếu ngoại lệ EXC-306 chờ Quản lý kho xác nhận biên bản hư hỏng.", "level": "INFO"},
            ],
        },
        {
            "id": "DS-M005",
            "is_demo_seed": True,
            "demo_v": 2,
            "order_code": f"SO-{d_slug}-305",
            "source_pick_id": "PK-M005",
            "source_pack_id": "DG-M005",
            "platform": "TikTok Shop",
            "warehouse_id": "KHO-01",
            "warehouse_name": "Kho chính KHO-01",
            "item_category": "Hàng lẻ",
            "unit": "PCS",
            "carrier": "Giao Hàng Tiết Kiệm (GHTK)",
            "tracking_codes": [f"GHTK-{d_slug[-4:]}1101", f"GHTK-{d_slug[-4:]}1102"],
            "handover_completed": True,
            "reconcile_confirmed": False,
            "manager_approved_exception": False,
            "resolution_status": "NONE",
            "resolution_label": "Khớp toàn bộ 2 đợt bàn giao",
            "linked_resolution_id": "",
            "created_at": t2,
            "handover_batches": [
                {"batch_no": 1, "time": t3, "carrier": "GHTK", "tracking": f"GHTK-{d_slug[-4:]}1101", "qty": 120, "unit": "PCS", "note": "Đợt 1: 120 PCS Motion"},
                {"batch_no": 2, "time": t2, "carrier": "GHTK", "tracking": f"GHTK-{d_slug[-4:]}1102", "qty": 80, "unit": "PCS", "note": "Đợt 2: 80 PCS Lavender — hoàn tất bàn giao đơn"},
            ],
            "lines": [
                {"sku": "MOTION", "product_name": "Motion", "unit": "PCS", "color": "#bae6fd", "required_qty": 120, "picked_qty": 120, "packed_qty": 120, "handed_qty": 120},
                {"sku": "LAVENDER", "product_name": "Lavender", "unit": "PCS", "color": "#ddd6fe", "required_qty": 80, "picked_qty": 80, "packed_qty": 80, "handed_qty": 80},
            ],
            "history": [
                {"time": t2, "actor": "Hệ thống WMS", "action": "Tổng hợp 2 đợt bàn giao — Khớp 200/200 PCS", "detail": "Đợt 1 (120 PCS) + Đợt 2 (80 PCS) = 200 PCS. Sẵn sàng để Điều phối xác nhận đối soát.", "level": "OK"},
            ],
        },
        {
            "id": "DS-M001",
            "is_demo_seed": True,
            "demo_v": 2,
            "order_code": f"SO-{d_slug}-301",
            "source_pick_id": "PK-M001",
            "source_pack_id": "DG-M001",
            "platform": "Shopee",
            "warehouse_id": "KHO-01",
            "warehouse_name": "Kho chính KHO-01",
            "item_category": "Hàng lẻ",
            "unit": "PCS",
            "carrier": "SPX Express",
            "tracking_codes": [f"SPXVN8801{d_slug[-4:]}"],
            "handover_completed": True,
            "reconcile_confirmed": True,
            "confirmed_at": t3,
            "confirmed_by": "Lê Thị Điều Phối",
            "manager_approved_exception": False,
            "resolution_status": "DONE",
            "resolution_label": "Đã xác nhận khớp",
            "linked_resolution_id": "",
            "created_at": t4,
            "handover_batches": [
                {"batch_no": 1, "time": t4, "carrier": "SPX Express", "tracking": f"SPXVN8801{d_slug[-4:]}", "qty": 100, "unit": "PCS", "note": "Bàn giao đủ 100 PCS Lavender"}
            ],
            "lines": [
                {"sku": "LAVENDER", "product_name": "Lavender", "unit": "PCS", "color": "#ddd6fe", "required_qty": 100, "picked_qty": 100, "packed_qty": 100, "handed_qty": 100},
            ],
            "history": [
                {"time": t3, "actor": "Lê Thị Điều Phối", "action": "Xác nhận hoàn tất đối soát", "detail": "Khớp 100/100 PCS Lavender (không trừ tồn kho lần 2).", "level": "OK"},
            ],
        },
        {
            "id": "DS-M002",
            "is_demo_seed": True,
            "demo_v": 2,
            "order_code": f"SO-{d_slug}-302",
            "source_pick_id": "PK-M002",
            "source_pack_id": "DG-M002",
            "platform": "TikTok Shop",
            "warehouse_id": "KHO-01",
            "warehouse_name": "Kho chính KHO-01",
            "item_category": "Thành phẩm PRE",
            "unit": "Pack",
            "carrier": "Giao Hàng Tiết Kiệm (GHTK)",
            "tracking_codes": [f"GHTK-{d_slug[-4:]}0921"],
            "handover_completed": True,
            "reconcile_confirmed": True,
            "confirmed_at": t4,
            "confirmed_by": "Lê Thị Điều Phối",
            "manager_approved_exception": False,
            "resolution_status": "DONE",
            "resolution_label": "Đã xác nhận khớp",
            "linked_resolution_id": "",
            "created_at": t5,
            "handover_batches": [
                {"batch_no": 1, "time": t5, "carrier": "GHTK", "tracking": f"GHTK-{d_slug[-4:]}0921", "qty": 50, "unit": "Pack", "note": "Xuất 50 Pack Combo LPV từ Khu PRE (PRE-01-001)"}
            ],
            "lines": [
                {"sku": "LPV", "product_name": "Combo LPV (Lavender + Peach + Vanilla)", "unit": "Pack", "color": "#bbf7d0", "required_qty": 50, "picked_qty": 50, "packed_qty": 50, "handed_qty": 50},
            ],
            "history": [
                {"time": t4, "actor": "Lê Thị Điều Phối", "action": "Xác nhận hoàn tất đối soát Combo PRE", "detail": "Khớp 50/50 Pack LPV (150 PCS quy đổi) — không trừ tồn kho lần 2.", "level": "OK"},
            ],
        },
        {
            "id": "DS-M004",
            "is_demo_seed": True,
            "demo_v": 2,
            "order_code": f"SO-{d_slug}-304",
            "source_pick_id": "PK-M003",
            "source_pack_id": "DG-M004",
            "platform": "TikTok Shop",
            "warehouse_id": "KHO-01",
            "warehouse_name": "Kho chính KHO-01",
            "item_category": "Thành phẩm PRE",
            "unit": "Pack",
            "carrier": "SPX Express",
            "tracking_codes": [f"SPXVN7710{d_slug[-4:]}"],
            "handover_completed": False,
            "reconcile_confirmed": False,
            "manager_approved_exception": False,
            "resolution_status": "NONE",
            "resolution_label": "Chưa bàn giao xong — chưa chốt lệch",
            "linked_resolution_id": "",
            "created_at": t1,
            "handover_batches": [],
            "lines": [
                {"sku": "MTMT", "product_name": "Combo MTMT (Motion × 2)", "unit": "Pack", "color": "#a7f3d0", "required_qty": 20, "picked_qty": 20, "packed_qty": 20, "handed_qty": 0},
            ],
            "history": [
                {"time": t1, "actor": "Nguyễn Văn C", "action": "Đã đóng kiện 20/20 Pack MTMT", "detail": "Đang giữ tại khu chờ xuất cho SPX Express — hệ thống chưa kết luận thiếu hàng.", "level": "INFO"},
            ],
        },
        {
            "id": "DS-M007",
            "is_demo_seed": True,
            "demo_v": 2,
            "order_code": f"SO-{d_slug}-307",
            "source_pick_id": "PK-M007",
            "source_pack_id": "DG-M007",
            "platform": "Shopee",
            "warehouse_id": "KHO-01",
            "warehouse_name": "Kho chính KHO-01",
            "item_category": "Hàng lẻ",
            "unit": "PCS",
            "carrier": "Viettel Post",
            "tracking_codes": [f"VTP8820{d_slug[-4:]}"],
            "handover_completed": False,
            "reconcile_confirmed": False,
            "manager_approved_exception": False,
            "resolution_status": "NONE",
            "resolution_label": "Đang đóng gói / chờ bàn giao",
            "linked_resolution_id": "",
            "created_at": t1,
            "handover_batches": [],
            "lines": [
                {"sku": "VANILLA", "product_name": "Vanilla", "unit": "PCS", "color": "#fef08a", "required_qty": 40, "picked_qty": 40, "packed_qty": 25, "handed_qty": 0},
            ],
            "history": [
                {"time": t1, "actor": "Nguyễn Văn C", "action": "Đang đóng gói 25/40 PCS Vanilla", "detail": "Chờ hoàn tất đóng gói & bàn giao Viettel Post.", "level": "INFO"},
            ],
        },
        {
            "id": "DS-M008",
            "is_demo_seed": True,
            "demo_v": 2,
            "order_code": f"SO-{d_slug}-308",
            "source_pick_id": "PK-M008",
            "source_pack_id": "DG-M008",
            "platform": "Website/B2B",
            "warehouse_id": "KHO-01",
            "warehouse_name": "Kho chính KHO-01",
            "item_category": "Thành phẩm PRE",
            "unit": "Pack",
            "carrier": "Xe nội bộ B2B",
            "tracking_codes": [f"B2B-{d_slug[-4:]}-01", f"B2B-{d_slug[-4:]}-02"],
            "handover_completed": False,
            "reconcile_confirmed": False,
            "manager_approved_exception": False,
            "resolution_status": "NONE",
            "resolution_label": "Bàn giao nhiều đợt (Đợt 1/2: 15/30 Pack)",
            "linked_resolution_id": "",
            "created_at": t2,
            "handover_batches": [
                {"batch_no": 1, "time": t2, "carrier": "Xe nội bộ B2B", "tracking": f"B2B-{d_slug[-4:]}-01", "qty": 15, "unit": "Pack", "note": "Đợt 1 đã giao 15 Pack GEPE; đợt 2 (15 Pack) đang chờ xe nhận"}
            ],
            "lines": [
                {"sku": "GEPE", "product_name": "Combo GEPE (Gentlement + Peach)", "unit": "Pack", "color": "#fbcfe8", "required_qty": 30, "picked_qty": 30, "packed_qty": 30, "handed_qty": 15},
            ],
            "history": [
                {"time": t2, "actor": "Nguyễn Văn C", "action": "Bàn giao đợt 1: 15/30 Pack GEPE", "detail": "Còn 15 Pack tại khu chờ xuất (đợt 2) — không tự kết luận thiếu hàng.", "level": "INFO"},
            ],
        },
    ]


def _evaluate_reconciliation_ticket(rec: dict) -> dict:
    """
    Tính toán đối soát theo từng SKU / mã Combo, chẩn đoán chính xác công đoạn phát sinh chênh lệch
    và tuân thủ quy tắc không kết luận thiếu hàng khi chưa hoàn tất bàn giao.
    """
    out = dict(rec)
    lines_in = out.get("lines") if isinstance(out.get("lines"), list) else []
    unit = str(out.get("unit") or (lines_in[0].get("unit") if lines_in else "PCS"))
    handover_done = bool(out.get("handover_completed"))

    eval_lines = []
    tot_req = 0
    tot_pick = 0
    tot_pack = 0
    tot_hand = 0
    line_diffs = []

    for ln in lines_in:
        if not isinstance(ln, dict):
            continue
        req_q = int(ln.get("required_qty") or 0)
        pk_q = int(ln.get("picked_qty") or 0)
        pg_q = int(ln.get("packed_qty") or 0)
        ho_q = int(ln.get("handed_qty") or 0)
        # Quy tắc bắt buộc: chỉ chốt lệch khi đã hoàn tất bàn giao; chưa bàn giao thì hiển thị 0 / Chờ bàn giao
        diff_q = (ho_q - req_q) if handover_done else 0
        stage_diag = ""
        if handover_done and diff_q != 0:
            if pk_q < req_q:
                stage_diag = f"Chênh lệch phát sinh tại công đoạn Lấy hàng (yêu cầu {req_q}, thực lấy {pk_q})."
            elif pk_q > req_q:
                stage_diag = f"Phát hiện lấy thừa +{pk_q - req_q} {ln.get('unit') or unit} so với đơn hàng — cần tạo yêu cầu trả hàng về kho."
            elif pg_q < pk_q:
                stage_diag = f"Chênh lệch phát sinh giữa công đoạn Lấy hàng ({pk_q}) và Đóng gói ({pg_q}). Cần xác minh {pk_q - pg_q} {ln.get('unit') or unit} chưa được đóng gói đang ở đâu."
            elif ho_q < pg_q:
                stage_diag = f"Chênh lệch phát sinh giữa công đoạn Đóng gói ({pg_q}) và Bàn giao ({ho_q}). Cần kiểm tra hàng còn tại khu chờ bàn giao."
            else:
                stage_diag = f"Chênh lệch {diff_q:+d} {ln.get('unit') or unit} so với yêu cầu đơn hàng."
            line_diffs.append({
                "sku": ln.get("sku"),
                "product_name": ln.get("product_name") or ln.get("sku"),
                "unit": ln.get("unit") or unit,
                "diff_qty": diff_q,
                "stage_diag": stage_diag,
            })
        tot_req += req_q
        tot_pick += pk_q
        tot_pack += pg_q
        tot_hand += ho_q
        eval_lines.append({
            **ln,
            "unit": ln.get("unit") or unit,
            "required_qty": req_q,
            "picked_qty": pk_q,
            "packed_qty": pg_q,
            "handed_qty": ho_q,
            "diff_qty": diff_q,
            "stage_diag": stage_diag,
        })

    # Nếu có bất kỳ SKU nào lệch (dù tổng cộng bằng 0 do bù trừ SKU khác!) vẫn là CÓ CHÊNH LỆCH!
    has_any_line_diff = len(line_diffs) > 0
    net_diff = (tot_hand - tot_req) if handover_done else 0

    if not handover_done:
        status = "Chờ bàn giao"
    elif out.get("reconcile_confirmed") and (not has_any_line_diff or out.get("manager_approved_exception")):
        status = "Đã khớp"
    elif has_any_line_diff:
        if out.get("resolution_status") == "IN_PROGRESS":
            status = "Đang xử lý"
        else:
            status = "Chênh lệch"
    else:
        status = "Chờ đối soát"

    can_confirm = handover_done and (not has_any_line_diff or bool(out.get("manager_approved_exception"))) and not bool(out.get("reconcile_confirmed"))

    out["unit"] = unit
    out["lines"] = eval_lines
    out["total_required"] = tot_req
    out["total_picked"] = tot_pick
    out["total_packed"] = tot_pack
    out["total_handed"] = tot_hand
    out["net_diff"] = net_diff
    out["has_discrepancy"] = has_any_line_diff
    out["discrepancy_details"] = line_diffs
    out["status"] = status
    out["can_confirm"] = can_confirm
    out["handover_batches"] = out.get("handover_batches") if isinstance(out.get("handover_batches"), list) else []
    out["history"] = out.get("history") if isinstance(out.get("history"), list) else []
    return out


async def handle_dispatcher_outbound_reconciliation_api(
    env, request, path: str, method: str, qs: dict,
    *,
    get_authenticated_user,
    db_get_json,
    db_set_json,
    read_json_body,
    json_response,
    append_audit_log,
):
    """API Đối soát xuất hàng cho phân hệ Điều phối kho SANOVA."""
    try:
        uname, uobj = await get_authenticated_user(env, request)
        if not uobj:
            return json_response({"success": False, "error": "Phiên đăng nhập đã hết hạn.", "redirect": "/login"}, status=401)

        actor_name = str(uobj.get("name") or uname or "Nhân viên điều phối").strip()
        role_code = str(uobj.get("role_code") or "").strip().upper()
        now_dt = datetime.now(timezone.utc) + timedelta(hours=7)
        now_str = now_dt.strftime("%d/%m/%Y %H:%M")
        d_slug = now_dt.strftime("%Y%m%d")

        raw_recs = await db_get_json(env, "outbound_reconciliations", [])
        recs = [x for x in (raw_recs if isinstance(raw_recs, list) else []) if isinstance(x, dict)]
        real_recs = [x for x in recs if not x.get("is_demo_seed")]

        # Tự động đồng bộ thêm các phiếu Đóng gói & Bàn giao THẬT từ nhân viên kho vào danh sách đối soát (không cần nhập tay!)
        raw_packs = await db_get_json(env, "packing_orders", [])
        real_packs = [
            p for p in (raw_packs if isinstance(raw_packs, list) else [])
            if isinstance(p, dict) and not p.get("is_demo_seed") and str(p.get("id") or "").upper() not in ("PK-0025", "PK-0024", "PK-0023")
        ]
        existing_pack_refs = {str(r.get("source_pack_id") or "").upper() for r in real_recs}
        added_real = False
        for pk in real_packs:
            pk_id = str(pk.get("id") or "").strip()
            if not pk_id or pk_id.upper() in existing_pack_refs:
                continue
            is_handed = str(pk.get("status") or "") in ("Đã bàn giao", "Hoàn thành")
            p_items = pk.get("items") if isinstance(pk.get("items"), list) else []
            is_combo_pk = any(bool(i.get("is_combo")) for i in p_items if isinstance(i, dict))
            lines_pk = []
            for it in p_items:
                if not isinstance(it, dict):
                    continue
                is_c = bool(it.get("is_combo"))
                req_q = int(it.get("required_packs") or 1) if is_c else int(it.get("required_pcs") or 1)
                chk_q = int(it.get("checked_packs") or 0) if is_c else int(it.get("checked_pcs") or 0)
                lines_pk.append({
                    "sku": str(it.get("sku") or "SP").upper(),
                    "product_name": it.get("product_name") or it.get("sku") or "Sản phẩm",
                    "unit": "Pack" if is_c else "PCS",
                    "color": "#bbf7d0" if is_c else "#ddd6fe",
                    "required_qty": req_q,
                    "picked_qty": req_q,
                    "packed_qty": chk_q if chk_q > 0 else (req_q if str(pk.get("status") or "") in ("Chờ bàn giao", "Đã bàn giao", "Hoàn thành") else 0),
                    "handed_qty": req_q if is_handed else 0,
                })
            if not lines_pk:
                continue
            ds_id = f"DS-{pk_id.replace('DG-', '')}"
            real_recs.insert(0, {
                "id": ds_id,
                "is_demo_seed": False,
                "order_code": pk.get("order_code") or pk_id,
                "source_pick_id": pk.get("source_ref") or "",
                "source_pack_id": pk_id,
                "platform": pk.get("platform") or "Shopee",
                "warehouse_id": "KHO-01",
                "warehouse_name": "Kho chính KHO-01",
                "item_category": "Thành phẩm PRE" if is_combo_pk else "Hàng lẻ",
                "unit": "Pack" if is_combo_pk else "PCS",
                "carrier": pk.get("carrier") or "Đơn vị vận chuyển",
                "tracking_codes": [pk.get("tracking_code")] if pk.get("tracking_code") else [],
                "handover_completed": is_handed,
                "reconcile_confirmed": False,
                "manager_approved_exception": False,
                "resolution_status": "NONE",
                "resolution_label": "Tự động đồng bộ từ Đóng gói & Bàn giao",
                "linked_resolution_id": "",
                "created_at": pk.get("handover_at") or pk.get("received_at") or now_str,
                "handover_batches": (
                    [{"batch_no": 1, "time": pk.get("handover_at") or now_str, "carrier": pk.get("carrier") or "Vận chuyển", "tracking": pk.get("tracking_code") or "—", "qty": sum(l["handed_qty"] for l in lines_pk), "unit": "Pack" if is_combo_pk else "PCS", "note": f"Đồng bộ tự động từ {pk_id}"}]
                    if is_handed else []
                ),
                "lines": lines_pk,
                "history": [{"time": now_str, "actor": "Hệ thống WMS", "action": f"Tự động tổng hợp từ {pk_id}", "detail": f"Trạng thái đóng gói: {pk.get('status')}", "level": "INFO"}],
            })
            added_real = True

        is_demo_mode = len(real_recs) == 0
        if real_recs:
            active_recs = real_recs
            if added_real:
                await db_set_json(env, "outbound_reconciliations", active_recs)
        elif any(int(x.get("demo_v") or 0) >= 2 for x in recs):
            active_recs = recs
        else:
            active_recs = _build_reconciliation_demo_seed(now_dt)
            await db_set_json(env, "outbound_reconciliations", active_recs)

        # 1. GET /api/dispatcher/outbound-reconciliation
        if path == "/api/dispatcher/outbound-reconciliation" and method == "GET":
            platform_f = str((qs.get("platform") or ["ALL"])[0] or "ALL").strip()
            evaluated = [_evaluate_reconciliation_ticket(r) for r in active_recs]
            if platform_f not in ("ALL", "", "Tất cả nền tảng"):
                evaluated = [x for x in evaluated if str(x.get("platform") or "").lower() == platform_f.lower()]

            kpi = {
                "total": len(evaluated),
                "matched": sum(1 for x in evaluated if x["status"] == "Đã khớp"),
                "wait_handover": sum(1 for x in evaluated if x["status"] == "Chờ bàn giao"),
                "wait_reconcile": sum(1 for x in evaluated if x["status"] == "Chờ đối soát"),
                "discrepancy_total": sum(1 for x in evaluated if x["status"] in ("Chênh lệch", "Đang xử lý")),
                "discrepancy_processing": sum(1 for x in evaluated if x["status"] == "Đang xử lý"),
                "need_action": sum(1 for x in evaluated if x["status"] in ("Chênh lệch", "Đang xử lý")),
            }
            raw_users = await db_get_json(env, "users", {})
            staff_users = []
            manager_users = []
            if isinstance(raw_users, dict):
                for u_k, u_v in raw_users.items():
                    if not isinstance(u_v, dict) or u_v.get("status", "Đang hoạt động") == "Đã khóa":
                        continue
                    rc_u = str(u_v.get("role_code") or "").upper()
                    u_name = str(u_v.get("name") or u_k).strip()
                    if rc_u == "WAREHOUSE_STAFF" or "nhân viên kho" in str(u_v.get("role") or "").lower():
                        staff_users.append({"username": u_k, "name": u_name, "role_label": "Nhân viên kho"})
                    elif rc_u == "WAREHOUSE_MANAGER" or "quản lý kho" in str(u_v.get("role") or "").lower():
                        manager_users.append({"username": u_k, "name": u_name, "role_label": "Quản lý kho"})
            if not staff_users:
                staff_users = [
                    {"username": "staff", "name": "Nguyễn Văn C", "role_label": "Nhân viên kho"},
                    {"username": "staff2", "name": "Trần Thị D", "role_label": "Nhân viên kho"},
                ]
            if not manager_users:
                manager_users = [{"username": "manager", "name": "Quản lý kho", "role_label": "Quản lý kho"}]

            default_dl = (now_dt + timedelta(hours=2)).strftime("%d/%m/%Y · %H:%M")
            return json_response({
                "success": True,
                "is_demo_mode": is_demo_mode,
                "user": {"username": uname, "name": actor_name, "role": uobj.get("role") or "Nhân viên điều phối"},
                "default_deadline": default_dl,
                "staff_users": staff_users,
                "manager_users": manager_users,
                "kpi": kpi,
                "records": evaluated,
                "cause_options": CAUSE_OPTIONS,
                "action_meta": ACTION_META,
            })

        body = await read_json_body(request)

        # 2. POST /api/dispatcher/outbound-reconciliation/<id>/<action>
        m = re.match(r"^/api/dispatcher/outbound-reconciliation/([^/]+)/(resolve|confirm|record-feedback)$", path)
        if m and method == "POST":
            rid = unquote(m.group(1)).strip()
            act = m.group(2)
            idx_r = next((i for i, x in enumerate(active_recs) if str(x.get("id") or "") == rid), None)
            if idx_r is None:
                return json_response({"success": False, "error": f"Không tìm thấy phiếu đối soát {rid}."}, 404)
            rec = deepcopy(active_recs[idx_r])
            ev = _evaluate_reconciliation_ticket(rec)

            # 2A. XÁC NHẬN ĐỐI SOÁT (Chỉ cho phép khi Khớp hoặc Ngoại lệ đã được Quản lý duyệt · KHÔNG trừ tồn kho lần 2!)
            if act == "confirm":
                if not ev["handover_completed"]:
                    return json_response({"success": False, "error": "Phiếu chưa hoàn tất bàn giao vận chuyển — chưa thể xác nhận đối soát."}, 400)
                if ev["has_discrepancy"] and not rec.get("manager_approved_exception"):
                    return json_response({"success": False, "error": "Phiếu vẫn còn chênh lệch chưa được xử lý khớp hoặc chưa được Quản lý kho phê duyệt ngoại lệ."}, 400)
                rec["reconcile_confirmed"] = True
                rec["confirmed_at"] = now_str
                rec["confirmed_by"] = actor_name
                rec["resolution_status"] = "DONE"
                rec["resolution_label"] = "Đã xác nhận khớp"
                rec.setdefault("history", []).insert(0, {
                    "time": now_str,
                    "actor": actor_name,
                    "action": "Xác nhận hoàn tất đối soát xuất hàng",
                    "detail": f"Chốt đối soát {rid} ({ev['total_handed']}/{ev['total_required']} {ev['unit']}) — không trừ tồn kho thêm lần thứ hai.",
                    "level": "OK",
                })
                active_recs[idx_r] = rec
                await db_set_json(env, "outbound_reconciliations", active_recs)
                await append_audit_log(
                    env, actor_name, uname or "coordinator", "Đối soát xuất hàng",
                    f"Xác nhận hoàn tất đối soát {rid} ({rec.get('order_code')})",
                    rid, reason="Khớp số lượng xuất kho · Không trừ tồn kho lần 2", request=request,
                )
                return json_response({"success": True, "message": f"✓ Đã xác nhận hoàn tất đối soát phiếu {rid} (không trừ tồn kho lần 2).", "record": _evaluate_reconciliation_ticket(rec)})

            # 2B. GỬI YÊU CẦU XỬ LÝ CHÊNH LỆCH (Liên kết phiếu xử lý với phiếu gốc — KHÔNG sửa tay số thực xuất!)
            if act == "resolve":
                cause_code = str(body.get("cause_code") or "PACK_SHORT").strip().upper()
                cause_status = str(body.get("cause_status") or "SUSPECTED").strip().upper()
                if cause_status not in ("SUSPECTED", "VERIFIED"):
                    cause_status = "SUSPECTED"
                action_code = str(body.get("action_code") or "STAFF_RECHECK").strip().upper()
                assignee_val = str(body.get("assignee") or ("Quản lý kho" if action_code == "ESCALATE_MANAGER" else "Nguyễn Văn C – Nhân viên kho")).strip()
                prio_val = str(body.get("priority") or "HIGH").strip().upper()
                prio_lbl = "Khẩn cấp" if prio_val == "URGENT" else ("Cao" if prio_val == "HIGH" else "Bình thường")
                deadline_val = str(body.get("deadline") or (now_dt + timedelta(hours=2)).strftime("%d/%m/%Y · %H:%M")).strip()
                idem_key = str(body.get("idempotency_key") or "").strip()
                note_txt = str(body.get("note") or "").strip()
                if not note_txt:
                    return json_response({"success": False, "error": "Vui lòng nhập ghi chú xử lý chênh lệch để lưu lịch sử kiểm chứng."}, 400)

                if idem_key and str(rec.get("last_resolve_idem_key") or "") == idem_key:
                    return json_response({"success": True, "linked_id": rec.get("linked_resolution_id") or "", "message": f"Yêu cầu xử lý cho {rid} đã được ghi nhận trước đó.", "record": _evaluate_reconciliation_ticket(rec)})

                if (
                    str(rec.get("resolution_status") or "") == "IN_PROGRESS"
                    and str(rec.get("resolution_action") or "").upper() == action_code
                    and str(rec.get("resolution_cause") or "").upper() == cause_code
                ):
                    return json_response({
                        "success": False,
                        "duplicate_blocked": True,
                        "error": f"Phiếu {rid} đang xử lý theo phương án này ({rec.get('linked_resolution_id') or 'đã gửi'}) — hệ thống chặn gửi trùng yêu cầu.",
                    }, 409)

                cause_lbl = next((c["label"] for c in CAUSE_OPTIONS if c["code"] == cause_code), cause_code)
                action_lbl = (ACTION_META.get(action_code) or {}).get("label") or action_code
                linked_id = ""

                if action_code == "SUPPLEMENT_TASK":
                    # Tạo phiếu lấy hàng bổ sung liên kết phiếu gốc
                    pks = await db_get_json(env, "picking_orders", [])
                    if not isinstance(pks, list):
                        pks = []
                    linked_id = f"PK-BS-{rid.replace('DS-', '')}"
                    diff_items = [
                        {"item_kind": "PRE_COMBO" if d["unit"] == "Pack" else "RETAIL", "sku": d["sku"], "product_name": d["product_name"], "unit": d["unit"], "required_qty": abs(int(d["diff_qty"])), "picked_qty": 0, "linked_orders": [rec.get("order_code") or rid]}
                        for d in ev["discrepancy_details"] if int(d["diff_qty"]) < 0
                    ]
                    if diff_items and not any(isinstance(x, dict) and x.get("id") == linked_id for x in pks):
                        pks.insert(0, {
                            "id": linked_id,
                            "is_demo_seed": bool(rec.get("is_demo_seed")),
                            "parent_reconcile_id": rid,
                            "order_code": rec.get("order_code") or rid,
                            "platform": rec.get("platform") or "Shopee",
                            "source_label": f"Bổ sung từ đối soát {rid}",
                            "request_type": "PRE_COMBO" if diff_items[0]["unit"] == "Pack" else "RETAIL",
                            "request_type_label": "Thành phẩm PRE" if diff_items[0]["unit"] == "Pack" else "Hàng lẻ",
                            "warehouse_id": "KHO-01",
                            "assigned_by": f"{actor_name} (Điều phối)",
                            "assignee": "Nhóm nhân viên kho",
                            "priority": "URGENT",
                            "priority_label": "Khẩn cấp",
                            "requested_at": now_str,
                            "deadline": f"{now_dt.strftime('%d/%m/%Y')} 18:00",
                            "status": "Chờ tiếp nhận",
                            "sku": diff_items[0]["sku"],
                            "product_name": diff_items[0]["product_name"],
                            "required_pcs": sum(i["required_qty"] for i in diff_items),
                            "picked_pcs": 0,
                            "stock_held": True,
                            "notes": f"Lấy bổ sung liên kết đối soát {rid}: {note_txt}",
                            "items": diff_items,
                            "feedback_history": [{"time": now_str, "actor": actor_name, "action": f"Tạo từ chênh lệch {rid}", "detail": note_txt, "level": "WARN"}],
                        })
                        await db_set_json(env, "picking_orders", pks)

                elif action_code == "RETURN_EXCESS":
                    # Tạo phiếu trả hàng nội bộ liên kết phiếu gốc
                    rets = await db_get_json(env, "return_orders", [])
                    if not isinstance(rets, list):
                        rets = []
                    linked_id = f"TH-DS-{rid.replace('DS-', '')}"
                    first_d = (ev["discrepancy_details"] or [{}])[0]
                    if not any(isinstance(x, dict) and x.get("id") == linked_id for x in rets):
                        rets.insert(0, {
                            "id": linked_id,
                            "is_demo_seed": bool(rec.get("is_demo_seed")),
                            "parent_reconcile_id": rid,
                            "return_type": "INTERNAL",
                            "return_type_label": "Trả hàng nội bộ",
                            "source_ref": rec.get("source_pick_id") or rid,
                            "source_order_code": rec.get("order_code") or rid,
                            "return_reason_code": cause_code,
                            "return_reason_label": cause_lbl,
                            "reason": f"Liên kết đối soát {rid}: {note_txt}",
                            "coordinator_by": actor_name,
                            "requested_by": actor_name,
                            "created_at": now_str,
                            "sku": first_d.get("sku") or "PEACH",
                            "product_name": first_d.get("product_name") or "Sản phẩm chênh lệch",
                            "pcs_per_box": 48,
                            "expected_pcs": abs(int(first_d.get("diff_qty") or 1)),
                            "actual_pcs": abs(int(first_d.get("diff_qty") or 1)),
                            "condition": "OPENED_BOX",
                            "condition_label": "Box đã mở",
                            "status": "Chờ xử lý",
                            "current_step": 1,
                        })
                        await db_set_json(env, "return_orders", rets)

                elif action_code == "ESCALATE_MANAGER":
                    # Chuyển ngoại lệ sang Quản lý kho duyệt
                    appr = await db_get_json(env, "approvals_data", {})
                    if not isinstance(appr, dict):
                        appr = {"tickets": []}
                    tks = appr.setdefault("tickets", [])
                    linked_id = f"EXC-{rid.replace('DS-', '')}"
                    if not any(isinstance(x, dict) and x.get("id") == linked_id for x in tks):
                        tks.insert(0, {
                            "id": linked_id,
                            "category": "HANDOVER",
                            "category_label": "Ngoại lệ đối soát xuất hàng",
                            "parent_reconcile_id": rid,
                            "partner": f"{rec.get('platform')} · {rec.get('order_code')}",
                            "sender": actor_name,
                            "sent_at": now_str,
                            "qty_primary": f"Lệch {ev['net_diff']:+d} {ev['unit']}",
                            "priority": "Khẩn cấp",
                            "status": "Chờ xác nhận",
                            "note": f"[{cause_lbl}] {note_txt}",
                            "order_codes": [rec.get("order_code") or rid],
                        })
                        await db_set_json(env, "approvals_data", appr)
                else:
                    linked_id = f"YC-{rid.replace('DS-', '')}"

                rec["resolution_status"] = "IN_PROGRESS"
                rec["resolution_cause"] = cause_code
                rec["cause_status"] = cause_status
                rec["resolution_action"] = action_code
                rec["resolution_assignee"] = assignee_val
                rec["resolution_priority"] = prio_val
                rec["resolution_priority_label"] = prio_lbl
                rec["resolution_deadline"] = deadline_val
                if idem_key:
                    rec["last_resolve_idem_key"] = idem_key
                rec["linked_resolution_id"] = linked_id
                rec["resolution_label"] = f"{action_lbl} ({linked_id})"
                cause_status_lbl = "Đã xác minh" if cause_status == "VERIFIED" else "Nghi ngờ · Chưa xác minh"
                rec.setdefault("history", []).insert(0, {
                    "time": now_str,
                    "actor": actor_name,
                    "action": f"{action_lbl} ({linked_id})",
                    "detail": f"Nguyên nhân ({cause_status_lbl}): {cause_lbl} · Phụ trách: {assignee_val} · Ưu tiên: {prio_lbl} · Hạn: {deadline_val} · Ghi chú: {note_txt}",
                    "level": "WARN",
                })
                active_recs[idx_r] = rec
                await db_set_json(env, "outbound_reconciliations", active_recs)

                # Đẩy thông báo 2 chiều vào coordinator_notifications & audit_logs
                notices = await db_get_json(env, "coordinator_notifications", [])
                if not isinstance(notices, list):
                    notices = []
                notices.insert(0, {
                    "id": f"CN-DS-{int(now_dt.timestamp())}",
                    "time": now_str,
                    "level": "HIGH",
                    "ticket_id": rid,
                    "title": f"Xử lý chênh lệch {rid}: {action_lbl}",
                    "detail": f"[{cause_lbl}] Liên kết {linked_id} · {note_txt}",
                    "actor": actor_name,
                    "role": role_code or "COORDINATOR",
                })
                await db_set_json(env, "coordinator_notifications", notices[:60])
                await append_audit_log(
                    env, actor_name, uname or "coordinator", "Đối soát xuất hàng",
                    f"Gửi xử lý chênh lệch {rid}: {action_lbl} ({linked_id})",
                    rid, reason=f"Nguyên nhân: {cause_lbl} · {note_txt}", request=request,
                )
                return json_response({
                    "success": True,
                    "linked_id": linked_id,
                    "message": f"✓ Đã ghi nhận {action_lbl} (mã liên kết {linked_id}) cho phiếu {rid}. Hệ thống sẽ tự tính lại chênh lệch khi có phản hồi.",
                    "record": _evaluate_reconciliation_ticket(rec),
                })

            # 2C. GHI NHẬN PHẢN HỒI KẾT QUẢ XỬ LÝ TỪ NHÂN VIÊN / QUẢN LÝ -> CẬP NHẬT TRẠNG THÁI XÁC MINH (KHÔNG TỰ ĐỘNG ĐỔI SANG ĐÃ KHỚP!)
            if act == "record-feedback":
                fb_mode = str(body.get("feedback_mode") or "SUPPLEMENT_HANDED").strip().upper()
                fb_note = str(body.get("note") or "").strip()
                if fb_mode == "VERIFIED_RECHECK":
                    rec["cause_status"] = "VERIFIED"
                    rec["reconcile_confirmed"] = False
                    rec["resolution_label"] = "Đã phản hồi xác minh — Chờ điều phối đối soát lại"
                    rec.setdefault("history", []).insert(0, {
                        "time": now_str,
                        "actor": rec.get("resolution_assignee") or "Nhân viên kho",
                        "action": "Phản hồi kết quả kiểm tra thực tế",
                        "detail": fb_note or "Đã xác minh vị trí & tình trạng hàng thực tế. Chờ Điều phối chọn phương án tiếp theo hoặc đối soát lại.",
                        "level": "INFO",
                    })
                    msg_fb = f"✓ Đã ghi nhận kết quả xác minh cho {rid} (nguyên nhân đã xác minh). Phiếu giữ trạng thái chờ Điều phối đối soát lại."
                elif fb_mode == "MANAGER_APPROVE_EXCEPTION":
                    rec["manager_approved_exception"] = True
                    rec["cause_status"] = "VERIFIED"
                    rec["reconcile_confirmed"] = False
                    rec["resolution_label"] = "Quản lý kho đã duyệt ngoại lệ — chờ điều phối đối soát lại"
                    rec.setdefault("history", []).insert(0, {
                        "time": now_str,
                        "actor": "Quản lý kho",
                        "action": "Phê duyệt ngoại lệ đối soát",
                        "detail": fb_note or "Quản lý kho đã xác nhận biên bản ngoại lệ; Điều phối đủ thẩm quyền chốt đối soát.",
                        "level": "OK",
                    })
                    msg_fb = f"✓ Đã ghi nhận phê duyệt ngoại lệ của Quản lý kho cho {rid} — Điều phối có thể xác nhận hoàn tất đối soát."
                else:
                    # Nhân viên phản hồi đã bổ sung đóng gói & bàn giao đợt tiếp theo cho phần thiếu -> hệ thống tự tổng hợp & tính lại chênh lệch!
                    added_total = 0
                    for ln in rec.get("lines") or []:
                        if not isinstance(ln, dict):
                            continue
                        miss = max(0, int(ln.get("required_qty") or 0) - int(ln.get("handed_qty") or 0))
                        if miss > 0:
                            ln["picked_qty"] = max(int(ln.get("picked_qty") or 0), int(ln.get("required_qty") or 0))
                            ln["packed_qty"] = int(ln.get("packed_qty") or 0) + miss
                            ln["handed_qty"] = int(ln.get("handed_qty") or 0) + miss
                            added_total += miss
                    next_b = len(rec.get("handover_batches") or []) + 1
                    if added_total > 0:
                        rec.setdefault("handover_batches", []).append({
                            "batch_no": next_b,
                            "time": now_str,
                            "carrier": rec.get("carrier") or "Đơn vị vận chuyển",
                            "tracking": f"BS-{d_slug[-4:]}-{next_b}",
                            "qty": added_total,
                            "unit": rec.get("unit") or "PCS",
                            "note": fb_note or f"Nhân viên phản hồi đã đóng gói & bàn giao bổ sung đợt {next_b}",
                        })
                    rec["handover_completed"] = True
                    rec["reconcile_confirmed"] = False
                    rec["cause_status"] = "VERIFIED"
                    rec["resolution_status"] = "RESOLVED"
                    rec["resolution_label"] = f"Nhân viên đã bàn giao bù (+{added_total} {rec.get('unit') or 'PCS'}) — Chờ điều phối đối soát lại"
                    rec.setdefault("history", []).insert(0, {
                        "time": now_str,
                        "actor": "Nhân viên kho (Phản hồi)",
                        "action": f"Bàn giao bổ sung đợt {next_b} (+{added_total} {rec.get('unit') or 'PCS'})",
                        "detail": fb_note or "Đã kiểm tra, đóng gói và bàn giao đủ phần chênh lệch; hệ thống tự động tính lại Lệch = 0.",
                        "level": "OK",
                    })
                    msg_fb = f"✓ Nhân viên đã phản hồi bàn giao bổ sung +{added_total} {rec.get('unit') or 'PCS'} — hệ thống tự tính lại Lệch = 0 và chuyển sang Chờ đối soát."

                active_recs[idx_r] = rec
                await db_set_json(env, "outbound_reconciliations", active_recs)
                return json_response({"success": True, "message": msg_fb, "record": _evaluate_reconciliation_ticket(rec)})

        return json_response({"success": False, "error": f"Route Đối soát xuất hàng không hỗ trợ: {path}"}, 404)
    except Exception as exc:
        return json_response({"success": False, "error": f"Lỗi Đối soát xuất hàng: {str(exc)}"}, 500)
