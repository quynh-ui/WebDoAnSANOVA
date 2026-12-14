"""
SANOVA WMS — Dispatcher Reports & Activity History API (/api/dispatcher/reports)
Modular sibling of src/entry.py to keep entry.py clean and maintainable.

Covers 4 synchronized reporting modules with shared filtering:
1. Báo cáo xuất hàng (Outbound Report: retail PCS kept strictly separate from PRE component PCS)
2. Báo cáo Pre-packing (PRE balance + Combo breakdown + component consumption/leftover/variance)
3. Báo cáo đối soát xuất hàng (Reconciliation KPIs, donut, discrepancy causes & analytics)
4. Lịch sử điều phối (Immutable read-only audit timeline with per-ticket lifecycle drill-down)
"""

from datetime import datetime, timedelta, timezone
import re


def _vn_now():
    return datetime.now(timezone.utc) + timedelta(hours=7)


def _norm_platform(val):
    s = str(val or "").strip().lower()
    if "shopee" in s:
        return "Shopee"
    if "tiktok" in s:
        return "TikTok Shop"
    if "lazada" in s:
        return "Lazada"
    if "web" in s or "b2b" in s or "zalo" in s or "fb" in s or "facebook" in s:
        return "Website/B2B"
    return "Shopee"


def _parse_date_only(val):
    """Extract YYYY-MM-DD from ISO or DD/MM/YYYY string."""
    s = str(val or "").strip()
    if not s:
        return ""
    m_iso = re.search(r"(\d{4}-\d{2}-\d{2})", s)
    if m_iso:
        return m_iso.group(1)
    m_vn = re.search(r"(\d{2})/(\d{2})/(\d{4})", s)
    if m_vn:
        return f"{m_vn.group(3)}-{m_vn.group(2)}-{m_vn.group(1)}"
    return ""


def _fmt_ddmm(ymd):
    if not ymd or len(ymd) < 10:
        return ymd or ""
    return f"{ymd[8:10]}/{ymd[5:7]}"


def _fmt_ddmmyyyy(ymd):
    if not ymd or len(ymd) < 10:
        return ymd or ""
    return f"{ymd[8:10]}/{ymd[5:7]}/{ymd[0:4]}"


def _is_legacy_placeholder(item):
    if not isinstance(item, dict):
        return False
    oid = str(item.get("id") or item.get("order_id") or "").upper()
    if oid in ("OUT-0018", "OUT-0019", "OUT-0020"):
        return True
    blob = str(item).lower()
    for bad in ("sữa rửa mặt dịu nhẹ", "kem dưỡng ẩm phục hồi", "serum cấp ẩm"):
        if bad in blob:
            return True
    return False


def _qs_val(qs, key, default=""):
    if not isinstance(qs, dict):
        return default
    v = qs.get(key)
    if isinstance(v, list):
        v = v[0] if v else default
    s = str(v if v is not None else default).strip()
    return s or default


def _resolve_date_window(qs):
    today = _vn_now().date()
    preset = _qs_val(qs, "range", "7D").upper()
    from_str = _parse_date_only(_qs_val(qs, "from", ""))
    to_str = _parse_date_only(_qs_val(qs, "to", ""))

    if preset == "TODAY":
        start_d = today
        end_d = today
    elif preset == "MONTH":
        start_d = today.replace(day=1)
        end_d = today
    elif preset == "CUSTOM" and from_str and to_str:
        try:
            start_d = datetime.strptime(from_str, "%Y-%m-%d").date()
            end_d = datetime.strptime(to_str, "%Y-%m-%d").date()
            if start_d > end_d:
                start_d, end_d = end_d, start_d
        except Exception:
            start_d = today - timedelta(days=6)
            end_d = today
    else:
        preset = "7D"
        start_d = today - timedelta(days=6)
        end_d = today

    days = []
    cur = start_d
    # Cap chart span at 31 days to keep UI legible
    if (end_d - start_d).days > 30:
        cur = end_d - timedelta(days=30)
    while cur <= end_d:
        days.append(cur.strftime("%Y-%m-%d"))
        cur += timedelta(days=1)

    return {
        "preset": preset,
        "from": start_d.strftime("%Y-%m-%d"),
        "to": end_d.strftime("%Y-%m-%d"),
        "label": f"{_fmt_ddmmyyyy(start_d.strftime('%Y-%m-%d'))} – {_fmt_ddmmyyyy(end_d.strftime('%Y-%m-%d'))}",
        "days": days,
        "today_ymd": today.strftime("%Y-%m-%d"),
    }


def _build_demo_outbound_tickets(days):
    """
    Generate realistic SANOVA demo dataset over the active 7-day window so that
    default 7D view aligns cleanly with operational benchmarks:
    - 120 total outbound tickets: 108 handed over, 12 pending (90.0%)
    - Shopee 55 (50/5), TikTok Shop 45 (40/5), Lazada 15 (14/1), Website/B2B 5 (4/1)
    - Daily volumes across 7 days: [15/14, 18/16, 12/10, 20/18, 17/16, 22/20, 16/14]
    - Retail exported: 2,450 PCS; Combo exported: 850 Pack (NO double counting PRE raw PCS)
    """
    # Use last 7 days anchored to window end
    end_d = datetime.strptime(days[-1], "%Y-%m-%d").date()
    d7 = [(end_d - timedelta(days=6 - i)).strftime("%Y-%m-%d") for i in range(7)]

    # Exact daily (total, handed_over) = (15,14), (18,16), (12,10), (20,18), (17,16), (22,20), (16,14) -> sum 120 / 108
    daily_spec = [
        (d7[0], 15, 14),
        (d7[1], 18, 16),
        (d7[2], 12, 10),
        (d7[3], 20, 18),
        (d7[4], 17, 16),
        (d7[5], 22, 20),
        (d7[6], 16, 14),
    ]

    # Exact platform totals (total, handed_over):
    # Shopee: 55 (50 handed, 5 pending)
    # TikTok Shop: 45 (40 handed, 5 pending)
    # Lazada: 15 (14 handed, 1 pending)
    # Website/B2B: 5 (4 handed, 1 pending)
    handed_platforms = (["Shopee"] * 50) + (["TikTok Shop"] * 40) + (["Lazada"] * 14) + (["Website/B2B"] * 4)
    pending_platforms = (["Shopee"] * 5) + (["TikTok Shop"] * 5) + (["Lazada"] * 1) + (["Website/B2B"] * 1)

    # Interleave handed platforms smoothly across days
    def _interleave(lst):
        by_p = {"Shopee": [], "TikTok Shop": [], "Lazada": [], "Website/B2B": []}
        for p in lst:
            by_p[p].append(p)
        out = []
        weights = [("Shopee", 5), ("TikTok Shop", 4), ("Lazada", 1), ("Website/B2B", 1)]
        while any(by_p.values()):
            for k, w in weights:
                for _ in range(w):
                    if by_p[k]:
                        out.append(by_p[k].pop(0))
        return out

    handed_platforms = _interleave(handed_platforms)
    pending_platforms = _interleave(pending_platforms)

    retail_skus = [
        ("Lavender", 50), ("Peach", 48), ("Gentlement", 50), ("Motion", 50),
        ("Vanilla", 48), ("Melon", 48), ("Lemongrass", 48), ("Ocean", 48),
    ]
    combo_skus = ["LPV", "LPM", "MTMT", "GEPE"]
    staff_pool = ["Nguyễn Văn C", "Trần Thị B", "Lê Minh Khoa"]
    wh_pool = ["KHO-01", "KHO-01", "KHO-01", "KHO-01", "KHO-02"]

    # Exact sums across the 108 handed-over tickets:
    # - 70 retail tickets whose handed_qty sums to 2,450 PCS (including DS-M003: req 150 / handed 120, DS-M006: req 80 / handed 78)
    #   Remaining 68 retail tickets sum to 2,450 - 120 - 78 = 2,252 PCS -> 68 * 33 + 8 = 2,252 PCS!
    # - 38 combo tickets whose handed_qty sums to 850 Pack -> 34 * 22 + 4 * 25 + 2 = 850 Pack!
    retail_pcs_seq = [33] * 68
    for i in range(8):
        retail_pcs_seq[i] += 1  # sum of first 68 = 2,252
    for i in range(0, 66, 2):
        delta = (i % 5) * 2
        retail_pcs_seq[i] += delta
        retail_pcs_seq[i + 1] -= delta
    # Append exact DS-M003 (handed 120) and DS-M006 (handed 78) at the end of retail_pcs_seq -> total handed = 2,450 PCS!
    retail_pcs_seq.extend([120, 78])

    combo_pack_seq = [22] * 34 + [25] * 3 + [27]  # sum = 850 Pack

    tickets = []
    h_idx = 0
    p_idx = 0
    r_idx = 0
    c_idx = 0
    seq_no = 1

    # Discrepancy map on 5 handed-over + 3 awaiting reconciliation (matches Screenshot 5: 108 handed -> 100 matched, 3 pending rec, 5 discrepancy)
    discrepancy_specs = {
        104: ("Đóng gói thiếu", "Đóng gói", "Chênh lệch", "Đang kiểm tra lại 30 PCS Peach chưa đóng gói", "DS-M003", "PK-M003", 45, "Đang xử lý"),
        105: ("Đóng gói thiếu", "Đóng gói", "Chênh lệch", "Thiếu 2 PCS Gentlement tại bàn đóng gói 02", "DS-M006", "PK-M006", 30, "Đang xử lý"),
        106: ("Lấy thiếu hàng", "Lấy hàng", "Chênh lệch", "Kệ A-02-01 thiếu 12 PCS Vanilla, đã tạo phiếu bù", "DS-M009", "PK-M009", 55, "Đã giải quyết"),
        107: ("Bàn giao thiếu", "Bàn giao", "Chênh lệch", "Thiếu 1 kiện tại khu chờ xuất ĐVVC SPX", "DS-M010", "PK-M010", 40, "Đã giải quyết"),
        108: ("Sai sản phẩm", "Lấy hàng", "Chênh lệch", "Lấy nhầm 10 PCS Ocean thay vì Melon, đã đổi hàng", "DS-M011", "PK-M011", 60, "Đã giải quyết"),
    }
    pending_rec_set = {101, 102, 103}

    for day_ymd, tot_day, handed_day in daily_spec:
        for j in range(tot_day):
            is_handed = j < handed_day
            if is_handed:
                plat = handed_platforms[h_idx]
                h_idx += 1
                # Force h_idx 104 (DS-M003) and 105 (DS-M006) to be retail tickets matching Đối soát xuất hàng
                if h_idx in (104, 105):
                    is_combo = False
                else:
                    rem_slots = 108 - h_idx
                    rem_retail_needed = max(0, (len(retail_pcs_seq) - 2) - r_idx)
                    is_combo = (c_idx < len(combo_pack_seq)) and (
                        (h_idx % 3 == 0 and rem_slots >= rem_retail_needed + 2) or (r_idx >= len(retail_pcs_seq) - 2)
                    )
                if is_combo:
                    item_type = "Thành phẩm PRE"
                    handed_qty = combo_pack_seq[c_idx]
                    qty = handed_qty
                    unit = "Pack"
                    sku_name = f"Combo {combo_skus[c_idx % len(combo_skus)]}"
                    c_idx += 1
                else:
                    item_type = "Hàng lẻ"
                    if h_idx == 104:
                        qty, handed_qty, sku_name = 150, 120, "Lavender & Peach"
                    elif h_idx == 105:
                        qty, handed_qty, sku_name = 80, 78, "Gentlement"
                    else:
                        handed_qty = retail_pcs_seq[r_idx]
                        qty = handed_qty
                        sku_name = retail_skus[r_idx % len(retail_skus)][0]
                        r_idx += 1
                    unit = "PCS"

                rec_status = "Đã khớp"
                disc_reason = ""
                disc_stage = ""
                disc_note = ""
                resolve_mins = 0
                resolve_result = "Khớp 100%"
                code = f"XH-{day_ymd[5:7]}{day_ymd[8:10]}-{seq_no:03d}"
                if h_idx in discrepancy_specs:
                    disc_reason, disc_stage, rec_status, disc_note, ds_code, _pk, resolve_mins, resolve_result = discrepancy_specs[h_idx]
                    code = ds_code
                elif h_idx in pending_rec_set:
                    rec_status = "Chờ đối soát"
                    resolve_result = "Chờ xác nhận"
                    if h_idx == 103:
                        code = "DS-M005"

                status_group = "DISCREPANCY" if rec_status == "Chênh lệch" else "COMPLETED"
                status_label = "Có chênh lệch" if rec_status == "Chênh lệch" else "Đã bàn giao"
            else:
                plat = pending_platforms[p_idx]
                p_idx += 1
                is_combo = (p_idx % 3 == 0)
                if is_combo:
                    item_type = "Thành phẩm PRE"
                    qty = 25
                    unit = "Pack"
                    sku_name = f"Combo {combo_skus[p_idx % len(combo_skus)]}"
                else:
                    item_type = "Hàng lẻ"
                    qty = 40
                    unit = "PCS"
                    sku_name = retail_skus[p_idx % len(retail_skus)][0]
                rec_status = "Chờ bàn giao"
                disc_reason = ""
                disc_stage = ""
                disc_note = ""
                resolve_mins = 0
                resolve_result = "Đang xử lý tại kho"
                status_group = "PENDING"
                status_label = "Chưa bàn giao"
                handed_qty = 0
                code = f"PK-{day_ymd[5:7]}{day_ymd[8:10]}-{seq_no:03d}"

            tickets.append({
                "id": code,
                "order_code": f"ORD-{plat[:2].upper()}-{day_ymd[8:10]}{seq_no:03d}",
                "date": day_ymd,
                "platform": plat,
                "item_type": item_type,
                "warehouse": "KHO-01" if (seq_no % 9 != 0) else "KHO-02",
                "staff": staff_pool[seq_no % len(staff_pool)],
                "product": sku_name,
                "unit": unit,
                "required_qty": qty,
                "handed_qty": handed_qty,
                "is_handed": is_handed,
                "status_group": status_group,
                "status_label": status_label,
                "reconciliation_status": rec_status,
                "discrepancy_reason": disc_reason,
                "discrepancy_stage": disc_stage,
                "discrepancy_note": disc_note,
                "resolve_minutes": resolve_mins,
                "resolve_result": resolve_result,
                "source": "demo",
            })
            seq_no += 1

    return tickets


def _build_demo_pre_report(wh_filter, staff_filter, days):
    """
    Matches Screenshot 4 + user PRE requirements:
    - PRE balance: Opening 2,203 + Packed 248 - Shipped 273 = Closing 2,178 Pack
    - Combo breakdown: LPV (100/100), LPM (50/40), MTMT (40/35), GEPE (30/30) -> Total 220 plan / 205 passed
    - Detailed PRE metrics:
      * Combo đạt yêu cầu, Combo không đạt
      * Thành phẩm đã lưu trữ (Khu PRE), Thành phẩm đã xuất
      * PCS thành phần đã sử dụng (KHÔNG cộng vào Hàng lẻ đã xuất!)
      * PCS còn thừa đã trả về kho
      * Chênh lệch định mức dự kiến vs tiêu hao thực tế
    """
    # Scale gently if filtering to KHO-02 (Khu PRE only resides in KHO-01!)
    if wh_filter and wh_filter not in ("ALL", "KHO-01"):
        return {
            "report_date": _fmt_ddmmyyyy(days[-1]),
            "opening_packs": 0,
            "packed_added_packs": 0,
            "shipped_packs": 0,
            "closing_packs": 0,
            "balance_formula": "0 + 0 − 0 = 0 Pack (Khu PRE chỉ cấu hình tại KHO-01)",
            "passed_combos": 0,
            "failed_combos": 0,
            "stored_in_pre_packs": 0,
            "exported_pre_packs": 0,
            "component_pcs_expected": 0,
            "component_pcs_used": 0,
            "component_pcs_leftover_returned": 0,
            "component_variance_pcs": 0,
            "component_variance_pct": 0.0,
            "combos": [],
        }

    combos = [
        {
            "code": "LPV",
            "name": "Combo LPV (Lavender + Peach + Vanilla)",
            "pcs_per_pack": 3,
            "warehouse": "KHO-01",
            "staff": "Nguyễn Văn C",
            "planned_packs": 100,
            "passed_packs": 100,
            "failed_packs": 2,
            "stored_packs": 100,
            "exported_packs": 115,
            "shortage_packs": 0,
            "expected_component_pcs": 300,
            "used_component_pcs": 306,
            "leftover_returned_pcs": 14,
            "progress_pct": 100.0,
        },
        {
            "code": "LPM",
            "name": "Combo LPM (Lavender + Peach + Melon)",
            "pcs_per_pack": 3,
            "warehouse": "KHO-01",
            "staff": "Nguyễn Văn C",
            "planned_packs": 50,
            "passed_packs": 40,
            "failed_packs": 1,
            "stored_packs": 40,
            "exported_packs": 68,
            "shortage_packs": 10,
            "expected_component_pcs": 120,
            "used_component_pcs": 123,
            "leftover_returned_pcs": 27,
            "progress_pct": 80.0,
        },
        {
            "code": "MTMT",
            "name": "Combo MTMT (Motion × 2 + Lemongrass)",
            "pcs_per_pack": 3,
            "warehouse": "KHO-01",
            "staff": "Trần Thị B",
            "planned_packs": 40,
            "passed_packs": 35,
            "failed_packs": 1,
            "stored_packs": 35,
            "exported_packs": 52,
            "shortage_packs": 5,
            "expected_component_pcs": 105,
            "used_component_pcs": 108,
            "leftover_returned_pcs": 12,
            "progress_pct": 87.5,
        },
        {
            "code": "GEPE",
            "name": "Combo GEPE (Gentlement + Peach)",
            "pcs_per_pack": 2,
            "warehouse": "KHO-01",
            "staff": "Trần Thị B",
            "planned_packs": 30,
            "passed_packs": 30,
            "failed_packs": 0,
            "stored_packs": 30,
            "exported_packs": 38,
            "shortage_packs": 0,
            "expected_component_pcs": 60,
            "used_component_pcs": 60,
            "leftover_returned_pcs": 6,
            "progress_pct": 100.0,
        },
    ]

    if staff_filter and staff_filter != "ALL":
        combos = [c for c in combos if c["staff"] == staff_filter]

    for c in combos:
        c["variance_pcs"] = c["used_component_pcs"] - c["expected_component_pcs"]

    passed_sum = sum(c["passed_packs"] for c in combos)
    failed_sum = sum(c["failed_packs"] for c in combos)
    stored_sum = sum(c["stored_packs"] for c in combos)
    exported_sum = sum(c["exported_packs"] for c in combos)
    exp_pcs = sum(c["expected_component_pcs"] for c in combos)
    used_pcs = sum(c["used_component_pcs"] for c in combos)
    leftover_pcs = sum(c["leftover_returned_pcs"] for c in combos)
    var_pcs = used_pcs - exp_pcs
    var_pct = round((var_pcs / exp_pcs) * 100, 1) if exp_pcs else 0.0

    # When unfiltered, show exact PRE_PACKING_MANAGEMENT.xlsx headline balance (2,203 + 248 - 273 = 2,178 Pack)
    if not staff_filter or staff_filter == "ALL":
        opening = 2203
        added = 248
        shipped = 273
        closing = opening + added - shipped  # 2178
    else:
        opening = 950 if combos else 0
        added = passed_sum
        shipped = exported_sum
        closing = opening + added - shipped

    return {
        "report_date": _fmt_ddmmyyyy(days[-1]),
        "opening_packs": opening,
        "packed_added_packs": added,
        "shipped_packs": shipped,
        "closing_packs": closing,
        "balance_formula": f"{opening:,} + {added:,} − {shipped:,} = {closing:,} Pack".replace(",", "."),
        "passed_combos": passed_sum,
        "failed_combos": failed_sum,
        "stored_in_pre_packs": stored_sum,
        "exported_pre_packs": shipped,
        "component_pcs_expected": exp_pcs,
        "component_pcs_used": used_pcs,
        "component_pcs_leftover_returned": leftover_pcs,
        "component_variance_pcs": var_pcs,
        "component_variance_pct": var_pct,
        "combos": combos,
    }


def _build_demo_history(today_ymd):
    """Matches Screenshot 6 + rich lifecycle drill-down per ticket (read-only)."""
    d_today = _fmt_ddmmyyyy(today_ymd)
    y_date = (datetime.strptime(today_ymd, "%Y-%m-%d").date() - timedelta(days=1)).strftime("%Y-%m-%d")
    d_yest = _fmt_ddmmyyyy(y_date)

    return [
        {
            "id": "HIS-001",
            "date": today_ymd,
            "date_display": d_today,
            "time": "16:25",
            "actor": "Nguyễn Văn D",
            "role": "Điều phối",
            "ticket_code": "DS-M003",
            "module": "Đối soát xuất hàng",
            "platform": "Lazada",
            "warehouse": "KHO-01",
            "item_type": "Hàng lẻ",
            "activity": "Gửi yêu cầu xử lý thiếu 30 PCS Peach",
            "detail": "Phát hiện chênh lệch giữa công đoạn lấy hàng (100 PCS) và đóng gói (70 PCS). Đã gửi yêu cầu nhân viên kiểm tra lại.",
            "status": "Chờ phản hồi",
            "status_tone": "warn",
        },
        {
            "id": "HIS-002",
            "date": today_ymd,
            "date_display": d_today,
            "time": "16:10",
            "actor": "Nguyễn Văn C",
            "role": "Nhân viên kho",
            "ticket_code": "PP-M001",
            "module": "Pre-packing",
            "platform": "TikTok Shop",
            "warehouse": "KHO-01",
            "item_type": "Thành phẩm PRE",
            "activity": "Cập nhật 20/31 Pack LPV",
            "detail": "Hoàn tất 20 Pack Combo LPV, đang tiếp tục đóng 11 Pack còn lại trước khi lưu vào KHO-01 / Khu PRE.",
            "status": "Đang làm",
            "status_tone": "info",
        },
        {
            "id": "HIS-003",
            "date": today_ymd,
            "date_display": d_today,
            "time": "15:50",
            "actor": "Nguyễn Văn C",
            "role": "Nhân viên kho",
            "ticket_code": "PK-M003",
            "module": "Lấy hàng",
            "platform": "Shopee",
            "warehouse": "KHO-01",
            "item_type": "Hàng lẻ",
            "activity": "Xác nhận lấy đủ 93 PCS",
            "detail": "Đã quét QR xác thực Box tại Kệ A-02-01 (Lavender 31, Peach 31, Vanilla 31 PCS) phục vụ phiếu đóng bổ sung PP-M001.",
            "status": "Thành công",
            "status_tone": "ok",
        },
        {
            "id": "HIS-004",
            "date": today_ymd,
            "date_display": d_today,
            "time": "15:35",
            "actor": "Nguyễn Văn C",
            "role": "Nhân viên kho",
            "ticket_code": "PP-M001",
            "module": "Pre-packing",
            "platform": "TikTok Shop",
            "warehouse": "KHO-01",
            "item_type": "Thành phẩm PRE",
            "activity": "Tiếp nhận nhiệm vụ PRE",
            "detail": "Nhân viên đã tiếp nhận phiếu đóng bổ sung 31 Pack LPV và xác nhận đủ vật tư thành phần.",
            "status": "Đang làm",
            "status_tone": "info",
        },
        {
            "id": "HIS-005",
            "date": today_ymd,
            "date_display": d_today,
            "time": "15:30",
            "actor": "Nguyễn Văn D",
            "role": "Điều phối",
            "ticket_code": "PP-M001",
            "module": "Pre-packing",
            "platform": "TikTok Shop",
            "warehouse": "KHO-01",
            "item_type": "Thành phẩm PRE",
            "activity": "Giao đóng 31 Pack LPV",
            "detail": "Điều phối giao nhiệm vụ đóng bổ sung 31 Pack LPV (ưu tiên Cao, hạn 17:30) kèm giữ 93 PCS thành phần.",
            "status": "Đã giao",
            "status_tone": "ok",
        },
        {
            "id": "HIS-006",
            "date": today_ymd,
            "date_display": d_today,
            "time": "14:40",
            "actor": "Trần Thị B",
            "role": "Nhân viên kho",
            "ticket_code": "PK-M002",
            "module": "Lấy hàng",
            "platform": "TikTok Shop",
            "warehouse": "KHO-01",
            "item_type": "Thành phẩm PRE",
            "activity": "Xác nhận lấy 50 Pack LPV từ Khu PRE",
            "detail": "Lấy 50 Pack Combo LPV tại vị trí PRE-K1-T1-V1 chuyển sang bàn đóng gói chờ bàn giao ĐVVC.",
            "status": "Thành công",
            "status_tone": "ok",
        },
        {
            "id": "HIS-007",
            "date": today_ymd,
            "date_display": d_today,
            "time": "14:15",
            "actor": "Nguyễn Văn D",
            "role": "Điều phối",
            "ticket_code": "DS-M001",
            "module": "Đối soát xuất hàng",
            "platform": "Shopee",
            "warehouse": "KHO-01",
            "item_type": "Hàng lẻ",
            "activity": "Xác nhận đối soát khớp 100 PCS",
            "detail": "Đơn hàng Shopee ORD-SP-1001 khớp 100/100 PCS (Lavender 50, Motion 50) qua cả 4 công đoạn.",
            "status": "Thành công",
            "status_tone": "ok",
        },
        {
            "id": "HIS-008",
            "date": today_ymd,
            "date_display": d_today,
            "time": "13:20",
            "actor": "Trần Thị B",
            "role": "Nhân viên kho",
            "ticket_code": "DS-M003",
            "module": "Đóng gói & Bàn giao",
            "platform": "Lazada",
            "warehouse": "KHO-01",
            "item_type": "Hàng lẻ",
            "activity": "Hoàn tất đóng gói 120/150 PCS",
            "detail": "Đóng gói đủ 50 PCS Lavender và 70 PCS Peach. Chưa thấy 30 PCS Peach còn lại tại bàn đóng gói.",
            "status": "Chờ phản hồi",
            "status_tone": "warn",
        },
        {
            "id": "HIS-009",
            "date": today_ymd,
            "date_display": d_today,
            "time": "11:45",
            "actor": "Nguyễn Văn C",
            "role": "Nhân viên kho",
            "ticket_code": "DS-M003",
            "module": "Lấy hàng",
            "platform": "Lazada",
            "warehouse": "KHO-01",
            "item_type": "Hàng lẻ",
            "activity": "Xác nhận lấy đủ 150 PCS cho đơn Lazada",
            "detail": "Đã lấy 50 PCS Lavender và 100 PCS Peach từ Kệ A-01 và A-02 chuyển khu đóng gói.",
            "status": "Thành công",
            "status_tone": "ok",
        },
        {
            "id": "HIS-010",
            "date": y_date,
            "date_display": d_yest,
            "time": "17:10",
            "actor": "Nguyễn Văn D",
            "role": "Điều phối",
            "ticket_code": "DS-M003",
            "module": "Yêu cầu lấy hàng",
            "platform": "Lazada",
            "warehouse": "KHO-01",
            "item_type": "Hàng lẻ",
            "activity": "Giao phiếu lấy hàng 150 PCS (Lazada)",
            "detail": "Khởi tạo yêu cầu lấy hàng đơn Lazada: Lavender 50 PCS, Peach 100 PCS. Tồn khả dụng đáp ứng 100%.",
            "status": "Đã giao",
            "status_tone": "ok",
        },
        {
            "id": "HIS-011",
            "date": y_date,
            "date_display": d_yest,
            "time": "16:05",
            "actor": "Trần Thị B",
            "role": "Nhân viên kho",
            "ticket_code": "PP-M004",
            "module": "Pre-packing",
            "platform": "Shopee",
            "warehouse": "KHO-01",
            "item_type": "Thành phẩm PRE",
            "activity": "Lưu trữ 30 Pack GEPE vào KHO-01 / Khu PRE",
            "detail": "Hoàn thành 30/30 Pack Combo GEPE, xác nhận lưu vị trí PRE-K2-T1-V2 và trả 6 PCS Gentlement dư về kệ gốc.",
            "status": "Thành công",
            "status_tone": "ok",
        },
    ]


def _is_seeded_sample_record(obj):
    if not isinstance(obj, dict):
        return False
    if obj.get("is_demo") or obj.get("source") == "demo":
        return True
    oid = str(obj.get("id") or obj.get("order_id") or "").upper()
    return bool(re.match(r"^(DS|DG|PK|PP|NK|TH|XH)-M\d+", oid) or "DEMO" in oid)


def _extract_real_outbound_tickets(picking_orders, packing_orders, rec_records):
    """Build real outbound tickets from D1 operational stores when real non-sample records exist."""
    real_recs = [r for r in (rec_records or []) if isinstance(r, dict) and not _is_seeded_sample_record(r)]
    real_packs = [p for p in (packing_orders or []) if isinstance(p, dict) and not _is_seeded_sample_record(p) and not _is_legacy_placeholder(p)]
    real_picks = [p for p in (picking_orders or []) if isinstance(p, dict) and not _is_seeded_sample_record(p) and not _is_legacy_placeholder(p) and str(p.get("purpose") or "").lower() != "prepacking_component"]

    if not real_recs and not real_packs and not real_picks:
        return []

    tickets = []
    seen = set()

    for r in real_recs:
        rid = str(r.get("id") or "")
        seen.add(rid)
        st = str(r.get("status") or "Chờ đối soát")
        is_handed = bool(r.get("handover_completed", st != "Chờ bàn giao"))
        item_type = "Thành phẩm PRE" if "pre" in str(r.get("item_category") or "").lower() else "Hàng lẻ"
        req_qty = int(r.get("required_total") or 0)
        handed_qty = int(r.get("handed_total") or 0)
        unit = str(r.get("unit") or ("Pack" if item_type == "Thành phẩm PRE" else "PCS"))
        dt = _parse_date_only(r.get("date") or r.get("updated_at") or r.get("created_at")) or _vn_now().strftime("%Y-%m-%d")
        status_group = "DISCREPANCY" if st in ("Chênh lệch", "Đang xử lý") else ("COMPLETED" if is_handed else "PENDING")
        tickets.append({
            "id": rid,
            "order_code": str(r.get("order_code") or rid),
            "date": dt,
            "platform": _norm_platform(r.get("platform")),
            "item_type": item_type,
            "warehouse": str(r.get("warehouse") or "KHO-01"),
            "staff": str(r.get("staff") or "Nguyễn Văn C"),
            "product": ", ".join([str(l.get("product_name") or "") for l in (r.get("lines") or [])[:2]]) or "Sản phẩm SANOVA",
            "unit": unit,
            "required_qty": req_qty,
            "handed_qty": handed_qty,
            "is_handed": is_handed,
            "status_group": status_group,
            "status_label": st if st in ("Chênh lệch", "Đang xử lý") else ("Đã bàn giao" if is_handed else "Chưa bàn giao"),
            "reconciliation_status": st,
            "discrepancy_reason": str(r.get("discrepancy_cause") or ""),
            "discrepancy_stage": str(r.get("discrepancy_stage") or ""),
            "discrepancy_note": str(r.get("diagnosis_text") or ""),
            "resolve_minutes": 35 if st in ("Chênh lệch", "Đang xử lý") else 0,
            "resolve_result": "Đã xử lý" if st == "Đã khớp" else ("Đang xử lý" if st == "Đang xử lý" else "Chờ xử lý"),
            "source": "real",
        })

    for p in real_packs:
        pid = str(p.get("id") or "")
        if pid in seen:
            continue
        seen.add(pid)
        st = str(p.get("status") or "").lower()
        is_handed = any(k in st for k in ("bàn giao", "hoàn thành", "completed", "shipped", "handed"))
        items = p.get("items") or []
        is_pre = any("combo" in str(it).lower() or str(it.get("unit") or "").lower() == "pack" for it in items if isinstance(it, dict))
        qty = sum(int(it.get("qty") or it.get("pcs") or it.get("packs") or 0) for it in items if isinstance(it, dict)) or int(p.get("total_pcs") or 10)
        dt = _parse_date_only(p.get("updated_at") or p.get("created_at")) or _vn_now().strftime("%Y-%m-%d")
        tickets.append({
            "id": pid,
            "order_code": str(p.get("order_code") or pid),
            "date": dt,
            "platform": _norm_platform(p.get("platform") or p.get("channel")),
            "item_type": "Thành phẩm PRE" if is_pre else "Hàng lẻ",
            "warehouse": str(p.get("warehouse") or "KHO-01"),
            "staff": str(p.get("assigned_to") or p.get("staff") or "Nguyễn Văn C"),
            "product": str(p.get("product_summary") or "Đơn hàng xuất kho"),
            "unit": "Pack" if is_pre else "PCS",
            "required_qty": qty,
            "handed_qty": qty if is_handed else 0,
            "is_handed": is_handed,
            "status_group": "COMPLETED" if is_handed else "PENDING",
            "status_label": "Đã bàn giao" if is_handed else "Chưa bàn giao",
            "reconciliation_status": "Đã khớp" if is_handed else "Chờ bàn giao",
            "discrepancy_reason": "",
            "discrepancy_stage": "",
            "discrepancy_note": "",
            "resolve_minutes": 0,
            "resolve_result": "Khớp 100%" if is_handed else "Đang xử lý tại kho",
            "source": "real",
        })

    return tickets


def _extract_real_history(audit_logs, notifications):
    """Merge live dispatcher/staff operational logs (excluding login chatter)."""
    out = []
    for idx, log in enumerate(audit_logs or []):
        if not isinstance(log, dict):
            continue
        act = str(log.get("action") or log.get("message") or "").strip()
        if not act or any(x in act.lower() for x in ("đăng nhập", "login", "đăng xuất", "logout")):
            continue
        ts = str(log.get("timestamp") or log.get("created_at") or "")
        ymd = _parse_date_only(ts) or _vn_now().strftime("%Y-%m-%d")
        tm = re.search(r"(\d{2}:\d{2})", ts)
        time_str = tm.group(1) if tm else _vn_now().strftime("%H:%M")
        code_m = re.search(r"\b((?:DS|PP|PK|NK|DG|XH|TH)-[A-Z0-9-]+)\b", act + " " + str(log.get("detail") or ""))
        t_code = code_m.group(1) if code_m else str(log.get("ref_id") or f"LOG-{idx+1:03d}")
        low = act.lower()
        tone = "ok"
        st_lbl = "Thành công"
        if any(w in low for w in ("thiếu", "lệch", "lỗi", "cảnh báo", "chờ")):
            tone = "warn"
            st_lbl = "Chờ phản hồi"
        elif any(w in low for w in ("tiếp nhận", "cập nhật", "đang")):
            tone = "info"
            st_lbl = "Đang làm"
        elif any(w in low for w in ("giao", "tạo")):
            tone = "ok"
            st_lbl = "Đã giao"
        out.append({
            "id": str(log.get("id") or f"AUD-{idx+1}"),
            "date": ymd,
            "date_display": _fmt_ddmmyyyy(ymd),
            "time": time_str,
            "actor": str(log.get("user") or log.get("actor") or "Hệ thống WMS"),
            "role": str(log.get("role") or "Điều phối"),
            "ticket_code": t_code,
            "module": str(log.get("module") or "Điều phối kho"),
            "platform": _norm_platform(log.get("platform") or "Shopee"),
            "warehouse": str(log.get("warehouse") or "KHO-01"),
            "item_type": "Thành phẩm PRE" if ("pre" in low or "combo" in low or t_code.startswith("PP-")) else "Hàng lẻ",
            "activity": act,
            "detail": str(log.get("detail") or act),
            "status": st_lbl,
            "status_tone": tone,
        })
    return out


async def handle_dispatcher_reports_api(
    env, request, path, method, qs,
    *,
    get_authenticated_user,
    db_get_json,
    json_response,
):
    try:
        auth_res = await get_authenticated_user(env, request)
        if isinstance(auth_res, tuple) and len(auth_res) >= 2:
            uname, uobj = auth_res[0], auth_res[1]
        else:
            uname, uobj = (auth_res.get("username") if isinstance(auth_res, dict) else None), auth_res
        if not uobj:
            return json_response({"success": False, "error": "Phiên đăng nhập đã hết hạn.", "redirect": "/login"}, status=401)
        if method != "GET":
            return json_response({"success": False, "error": "Báo cáo & lịch sử chỉ hỗ trợ truy vấn đọc (không cho phép sửa/xóa lịch sử)"}, status=405)

        actor_name = str(uobj.get("name") or uobj.get("full_name") or uname or "Điều phối").strip()
        actor_role = str(uobj.get("role") or "dispatcher")

        win = _resolve_date_window(qs)
        f_platform = _qs_val(qs, "platform", "ALL")
        f_item_type = _qs_val(qs, "item_type", "ALL")
        f_warehouse = _qs_val(qs, "warehouse", "ALL")
        f_staff = _qs_val(qs, "staff", "ALL")
        f_status = _qs_val(qs, "status", "ALL")

        # Load live D1 stores safely
        picking_orders = await db_get_json(env, "picking_orders", []) or []
        prepacking_orders = await db_get_json(env, "prepacking_orders", []) or []
        packing_orders = await db_get_json(env, "packing_orders", []) or []
        rec_records = await db_get_json(env, "outbound_reconciliations", []) or []
        wh_config = await db_get_json(env, "warehouse_config", {}) or {}
        audit_logs = await db_get_json(env, "audit_logs", []) or []
        coord_notifs = await db_get_json(env, "coordinator_notifications", []) or []

        # Dynamic warehouse & staff filter options
        warehouses = []
        for w in (wh_config.get("warehouses") or []):
            if isinstance(w, dict) and w.get("code"):
                warehouses.append({"code": w["code"], "name": f"{w['code']} – {w.get('name') or 'Kho SANOVA'}"})
        if not warehouses:
            warehouses = [
                {"code": "KHO-01", "name": "KHO-01 – Kho chính SANOVA"},
                {"code": "KHO-02", "name": "KHO-02 – Kho phụ & trả hàng"},
            ]

        real_tickets = _extract_real_outbound_tickets(picking_orders, packing_orders, rec_records)
        # Keep rich SANOVA demo dataset when real operational tickets haven't started yet
        is_demo_mode = len(real_tickets) < 5
        all_tickets = (_build_demo_outbound_tickets(win["days"]) + real_tickets) if is_demo_mode else real_tickets

        # Apply shared filters to outbound tickets
        def _match_ticket(t):
            if t["date"] < win["from"] or t["date"] > win["to"]:
                return False
            if f_platform != "ALL" and t["platform"] != f_platform:
                return False
            if f_item_type != "ALL" and t["item_type"] != f_item_type:
                return False
            if f_warehouse != "ALL" and t["warehouse"] != f_warehouse:
                return False
            if f_staff != "ALL" and t["staff"] != f_staff:
                return False
            if f_status != "ALL" and t["status_group"] != f_status:
                return False
            return True

        filtered_tickets = [t for t in all_tickets if _match_ticket(t)]

        # 1. OUTBOUND REPORT (Chuẩn hóa đếm theo ĐƠN HÀNG duy nhất `order_code`, không tính trùng nhiều phiếu)
        order_agg = {}
        for t in filtered_tickets:
            okey = str(t.get("order_code") or t.get("id") or "").strip()
            if okey not in order_agg:
                order_agg[okey] = {
                    "order_code": okey,
                    "date": t["date"],
                    "platform": t["platform"],
                    "is_handed": bool(t["is_handed"]),
                    "is_overdue": bool(t.get("is_overdue")),
                    "is_cancelled": str(t.get("status_label") or "") == "Đã hủy",
                }
            else:
                cur = order_agg[okey]
                cur["is_handed"] = cur["is_handed"] and bool(t["is_handed"])
                cur["is_overdue"] = cur["is_overdue"] or bool(t.get("is_overdue"))
                if t["date"] > cur["date"]:
                    cur["date"] = t["date"]
        dedup_orders = list(order_agg.values())

        total_tickets = len(dedup_orders)
        handed_tickets = sum(1 for o in dedup_orders if o["is_handed"])
        pending_tickets = total_tickets - handed_tickets
        # CRITICAL: Only count customer-shipped retail PCS (never PRE raw component PCS!)
        retail_pcs_exported = sum(t["handed_qty"] for t in filtered_tickets if t["is_handed"] and t["item_type"] == "Hàng lẻ")
        combo_packs_exported = sum(t["handed_qty"] for t in filtered_tickets if t["is_handed"] and t["item_type"] == "Thành phẩm PRE")
        handover_rate = round((handed_tickets / total_tickets) * 100, 1) if total_tickets else 0.0

        # Trend series per day in window (phân biệt Tiếp nhận, Bàn giao, Quá hạn, Hủy)
        trend = []
        for d in win["days"]:
            day_o = [o for o in dedup_orders if o["date"] == d]
            trend.append({
                "date": d,
                "label": _fmt_ddmm(d),
                "received": len(day_o),
                "handed": sum(1 for o in day_o if o["is_handed"]),
                "overdue": sum(1 for o in day_o if not o["is_handed"] and o.get("is_overdue")),
                "cancelled": sum(1 for o in day_o if o.get("is_cancelled")),
            })

        # Platform breakdown (theo đơn hàng duy nhất + sản lượng xuất thực tế)
        platforms_order = ["Shopee", "TikTok Shop", "Lazada", "Website/B2B"]
        platform_rows = []
        for p in platforms_order:
            po = [o for o in dedup_orders if o["platform"] == p]
            pt = [t for t in filtered_tickets if t["platform"] == p]
            p_tot = len(po)
            p_hand = sum(1 for o in po if o["is_handed"])
            p_pend = p_tot - p_hand
            p_ret = sum(t["handed_qty"] for t in pt if t["is_handed"] and t["item_type"] == "Hàng lẻ")
            p_cmb = sum(t["handed_qty"] for t in pt if t["is_handed"] and t["item_type"] == "Thành phẩm PRE")
            p_rate = round((p_hand / p_tot) * 100, 1) if p_tot else 0.0
            if f_platform != "ALL" and p != f_platform:
                continue
            platform_rows.append({
                "platform": p,
                "total": p_tot,
                "handed": p_hand,
                "pending": p_pend,
                "retail_pcs": p_ret,
                "combo_packs": p_cmb,
                "rate": p_rate,
            })

        now_vn_str = _vn_now().strftime("%H:%M ngày %d/%m/%Y")
        outbound_report = {
            "as_of": now_vn_str,
            "kpi": {
                "total_tickets": total_tickets,
                "handed_tickets": handed_tickets,
                "pending_tickets": pending_tickets,
                "retail_pcs_exported": retail_pcs_exported,
                "combo_packs_exported": combo_packs_exported,
                "handover_rate": handover_rate,
            },
            "trend": trend,
            "platforms": platform_rows,
            "tickets": filtered_tickets[:200],
        }

        # 2. PRE-PACKING REPORT
        real_pre = [p for p in (prepacking_orders or []) if isinstance(p, dict) and not p.get("is_demo")]
        if real_pre and not is_demo_mode:
            combos_map = {}
            for p in real_pre:
                if f_warehouse != "ALL" and str(p.get("warehouse") or "KHO-01") != f_warehouse:
                    continue
                if f_staff != "ALL" and str(p.get("assigned_to") or "") != f_staff:
                    continue
                code = str(p.get("combo_code") or "LPV")
                row = combos_map.setdefault(code, {
                    "code": code,
                    "name": str(p.get("combo_name") or f"Combo {code}"),
                    "pcs_per_pack": int(p.get("pcs_per_combo") or 3),
                    "warehouse": "KHO-01",
                    "staff": str(p.get("assigned_to") or "Nguyễn Văn C"),
                    "planned_packs": 0, "passed_packs": 0, "failed_packs": 0,
                    "stored_packs": 0, "exported_packs": 0, "shortage_packs": 0,
                    "expected_component_pcs": 0, "used_component_pcs": 0, "leftover_returned_pcs": 0,
                })
                req = int(p.get("required_qty") or 0)
                done = int(p.get("completed_qty") or 0)
                fail = int(p.get("failed_qty") or 0)
                row["planned_packs"] += req
                row["passed_packs"] += done
                row["failed_packs"] += fail
                if str(p.get("status") or "") in ("Đã lưu trữ", "Hoàn thành"):
                    row["stored_packs"] += done
                row["expected_component_pcs"] += done * row["pcs_per_pack"]
                row["used_component_pcs"] += (done + fail) * row["pcs_per_pack"]
                row["leftover_returned_pcs"] += int(p.get("leftover_pcs") or 0)

            combos_list = []
            for row in combos_map.values():
                row["shortage_packs"] = max(0, row["planned_packs"] - row["passed_packs"])
                row["variance_pcs"] = row["used_component_pcs"] - row["expected_component_pcs"]
                row["progress_pct"] = round((row["passed_packs"] / row["planned_packs"]) * 100, 1) if row["planned_packs"] else 0.0
                combos_list.append(row)

            pre_sum = wh_config.get("pre_summary") or {}
            opening = int(pre_sum.get("opening_packs") or 435)
            added = sum(c["passed_packs"] for c in combos_list)
            shipped = combo_packs_exported
            closing = max(0, opening + added - shipped)
            exp_pcs = sum(c["expected_component_pcs"] for c in combos_list)
            used_pcs = sum(c["used_component_pcs"] for c in combos_list)
            var_pcs = used_pcs - exp_pcs
            planned_tot = sum(c["planned_packs"] for c in combos_list)
            stored_tot = sum(c["stored_packs"] for c in combos_list)
            pre_report = {
                "report_date": _fmt_ddmmyyyy(win["days"][-1]),
                "opening_packs": opening,
                "planned_packs": planned_tot,
                "packed_added_packs": added,
                "not_packed_packs": max(0, planned_tot - added),
                "wait_storage_packs": max(0, added - stored_tot),
                "shipped_packs": shipped,
                "closing_packs": closing,
                "balance_formula": f"{opening:,} + {added:,} − {shipped:,} = {closing:,} Pack".replace(",", "."),
                "passed_combos": added,
                "failed_combos": sum(c["failed_packs"] for c in combos_list),
                "stored_in_pre_packs": stored_tot,
                "exported_pre_packs": shipped,
                "component_pcs_expected": exp_pcs,
                "component_pcs_used": used_pcs,
                "component_pcs_leftover_returned": sum(c["leftover_returned_pcs"] for c in combos_list),
                "component_variance_pcs": var_pcs,
                "component_variance_pct": round((var_pcs / exp_pcs) * 100, 1) if exp_pcs else 0.0,
                "combos": combos_list,
            }
        else:
            pre_report = _build_demo_pre_report(f_warehouse, f_staff, win["days"])
            planned_d = sum(int(c.get("planned_packs") or 0) for c in (pre_report.get("combos") or []))
            packed_d = int(pre_report.get("passed_combos") or pre_report.get("packed_added_packs") or 0)
            stored_d = int(pre_report.get("stored_in_pre_packs") or 0)
            pre_report.setdefault("planned_packs", planned_d)
            pre_report.setdefault("not_packed_packs", max(0, planned_d - packed_d))
            pre_report.setdefault("wait_storage_packs", max(0, packed_d - stored_d))

        # 3. RECONCILIATION REPORT (Tỷ lệ khớp = Đã khớp / Số đơn đã hoàn tất đối soát, không tính đơn chưa đối soát)
        handed_list = [t for t in filtered_tickets if t["is_handed"]]
        wait_handover_cnt = sum(1 for t in filtered_tickets if not t["is_handed"])
        rec_handed = len(handed_list)
        rec_matched = sum(1 for t in handed_list if t["reconciliation_status"] == "Đã khớp")
        rec_pending = sum(1 for t in handed_list if t["reconciliation_status"] == "Chờ đối soát")
        rec_disc_list = [t for t in handed_list if t["reconciliation_status"] in ("Chênh lệch", "Đang xử lý")]
        rec_disc = len(rec_disc_list)
        reconciled_done = rec_matched + rec_disc
        match_rate = round((rec_matched / reconciled_done) * 100, 1) if reconciled_done else 0.0

        cause_counts = {}
        stage_counts = {}
        for t in rec_disc_list:
            c = t.get("discrepancy_reason") or "Nguyên nhân khác"
            s = t.get("discrepancy_stage") or "Đóng gói"
            cause_counts[c] = cause_counts.get(c, 0) + 1
            stage_counts[s] = stage_counts.get(s, 0) + 1

        causes_sorted = sorted([{"reason": k, "count": v} for k, v in cause_counts.items()], key=lambda x: -x["count"])
        top_stage = max(stage_counts.items(), key=lambda x: x[1])[0] if stage_counts else "Không phát sinh"
        top_cause = causes_sorted[0]["reason"] if causes_sorted else "Không phát sinh"
        avg_resolve = round(sum(int(t.get("resolve_minutes") or 0) for t in rec_disc_list) / rec_disc, 0) if rec_disc else 0
        resolved_cnt = sum(1 for t in rec_disc_list if "đã giải quyết" in str(t.get("resolve_result") or "").lower() or "đã xử lý" in str(t.get("resolve_result") or "").lower())

        reconciliation_report = {
            "kpi": {
                "handed_total": rec_handed,
                "reconciled_done": reconciled_done,
                "wait_handover": wait_handover_cnt,
                "matched_total": rec_matched,
                "pending_total": rec_pending,
                "discrepancy_total": rec_disc,
                "match_rate": match_rate,
            },
            "causes": causes_sorted,
            "analytics": [
                {"metric": "Tỷ lệ đối soát khớp", "value": f"{match_rate:.1f}%".replace(".", ","), "purpose": "Đánh giá độ chính xác xuất hàng"},
                {"metric": "Số phiếu chênh lệch", "value": f"{rec_disc} phiếu", "purpose": "Theo dõi ngoại lệ phát sinh trong kỳ"},
                {"metric": "Công đoạn phát sinh lệch nhiều nhất", "value": top_stage, "purpose": "Xác định điểm cần cải thiện quy trình"},
                {"metric": "Nguyên nhân chênh lệch chính", "value": top_cause, "purpose": "Phân loại gốc rễ vấn đề"},
                {"metric": "Thời gian xử lý chênh lệch trung bình", "value": f"{int(avg_resolve)} phút" if rec_disc else "0 phút", "purpose": "Đánh giá tốc độ phản hồi kho – điều phối"},
                {"metric": "Kết quả xử lý ngoại lệ", "value": f"{resolved_cnt}/{rec_disc} phiếu đã giải quyết" if rec_disc else "100% khớp", "purpose": "Kiểm tra vấn đề đã được giải quyết triệt để chưa"},
            ],
            "discrepancy_tickets": rec_disc_list,
        }

        # 4. DISPATCHER ACTIVITY HISTORY (IMMUTABLE AUDIT LOG + PER-TICKET LIFECYCLE)
        real_hist = _extract_real_history(audit_logs, coord_notifs)
        demo_hist = _build_demo_history(win["today_ymd"])
        combined_hist = real_hist + demo_hist if is_demo_mode else (real_hist or demo_hist)

        def _match_hist(h):
            if h["date"] < win["from"] or h["date"] > win["to"]:
                return False
            if f_platform != "ALL" and h.get("platform") and h["platform"] != f_platform:
                return False
            if f_item_type != "ALL" and h.get("item_type") and h["item_type"] != f_item_type:
                return False
            if f_warehouse != "ALL" and h.get("warehouse") and h["warehouse"] != f_warehouse:
                return False
            if f_staff != "ALL" and h.get("actor") != f_staff:
                return False
            return True

        filtered_hist = [h for h in combined_hist if _match_hist(h)]

        # Group full lifecycle per ticket_code (unfiltered by date so clicking a ticket shows full timeline!)
        ticket_timelines = {}
        for h in combined_hist:
            tc = h["ticket_code"]
            ticket_timelines.setdefault(tc, []).append(h)

        staff_set = sorted(list({
            t["staff"] for t in all_tickets if t.get("staff")
        } | {
            h["actor"] for h in combined_hist if h.get("actor")
        }))

        return json_response({
            "success": True,
            "is_demo_mode": is_demo_mode,
            "user": {"name": actor_name, "role": actor_role},
            "window": win,
            "filter_options": {
                "warehouses": warehouses,
                "staff": staff_set,
                "platforms": platforms_order,
            },
            "outbound": outbound_report,
            "prepacking": pre_report,
            "reconciliation": reconciliation_report,
            "history": filtered_hist,
            "ticket_timelines": ticket_timelines,
        })
    except Exception as exc:
        return json_response({"success": False, "error": f"Lỗi tổng hợp báo cáo: {exc}"}, status=500)
