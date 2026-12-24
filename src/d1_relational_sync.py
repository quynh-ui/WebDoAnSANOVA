"""Cloudflare D1 Relational Sync Adapter (Pure Python, Pyodide-safe).

Đồng bộ tự động mọi thay đổi từ `json_store` sang các bảng quan hệ SQLite/D1
(9 module: RBAC v2, Warehouse, Catalog, Inventory, Orders, Fulfillment,
Stocktake, Reconciliation, Operations) khi ứng dụng chạy trên Cloudflare Workers.

Thiết kế:
- Không phụ thuộc `sqlite3` (chạy hoàn toàn bằng Python thuần trên Pyodide).
- Tương thích ngược 100%: nếu D1 là DB cũ chưa cài các bảng quan hệ, chỉ ghi
  `json_store` bình thường.
- Tự động bỏ qua nếu `env.DATABASE` đã có `_handles_relational_sync = True`
  (ví dụ `SQLiteDatabase` ở chế độ Local).
- Gộp multi-row INSERT (tối đa 90 bound parameters / câu) để tối ưu tốc độ
  và tuân thủ giới hạn 100 bound params của Cloudflare D1, rồi gửi qua
  `d1.batch(...)`.
"""

import hashlib
import json
import re

try:
    from pyodide.ffi import to_js as _pyodide_to_js
except Exception:
    _pyodide_to_js = None

import catalog_sql
import fulfillment_sql
import inventory_sql
import operations_sql
import orders_sql
import rbac_sql
import reconciliation_sql
import stocktake_sql
import warehouse_sql

MODULES = (
    rbac_sql,
    warehouse_sql,
    catalog_sql,
    inventory_sql,
    orders_sql,
    fulfillment_sql,
    stocktake_sql,
    reconciliation_sql,
    operations_sql,
)

# View đại diện chính xác theo hàm `is_installed(c)` của từng module
_MODULE_MARKER_VIEW = {
    rbac_sql: "sanova_rbac_permission_matrix",
    warehouse_sql: "warehouse_location_matrix",
    catalog_sql: "combo_recipe_matrix",
    inventory_sql: "box_traceability",
    orders_sql: "picking_order_matrix",
    fulfillment_sql: "packing_handover_matrix",
    stocktake_sql: "daily_closing_warehouse_matrix",
    reconciliation_sql: "reconciliation_outbound_matrix",
    operations_sql: "ops_report_matrix",
}

_KEY_TO_MODULE = {}
for _mod in MODULES:
    for _k in _mod.KEYS:
        _KEY_TO_MODULE[_k] = _mod

# Cache trạng thái schema D1 theo id(d1) trong vòng đời isolate
_SCHEMA_CACHE = {}

# Giới hạn an toàn của Cloudflare D1 (D1 max = 100 bound params & 100KB SQL)
MAX_PARAMS_PER_STMT = 90
MAX_SQL_BYTES = 60_000
MAX_STMTS_PER_BATCH = 400

_INSERT_VALUES_RE = re.compile(
    r"^(INSERT\s+(?:OR\s+REPLACE\s+)?INTO\s+[A-Za-z0-9_\"`]+\s*(?:\([^)]+\))?\s*VALUES\s*)\(([^()]+)\)$",
    re.IGNORECASE,
)


def _to_py_rows(res):
    if res is None:
        return []
    raw = getattr(res, "results", None)
    if raw is None and isinstance(res, dict):
        raw = res.get("results")
    if raw is None:
        return []
    if hasattr(raw, "to_py"):
        raw = raw.to_py()
    out = []
    for item in raw or []:
        if hasattr(item, "to_py"):
            item = item.to_py()
        if isinstance(item, dict):
            out.append(item)
        else:
            out.append(dict(item))
    return out


def _to_py_row(row):
    if row is None:
        return None
    if hasattr(row, "to_py"):
        row = row.to_py()
    if isinstance(row, dict):
        return row
    return dict(row)


def _normalize_param(v):
    # D1 JS binding không nhận Python bool trực tiếp như SQLite int trong một số bản Pyodide
    if isinstance(v, bool):
        return int(v)
    return v


async def _detect_schema(d1):
    cache_key = id(d1)
    cached = _SCHEMA_CACHE.get(cache_key)
    if cached is not None:
        return cached

    res = await d1.prepare(
        "SELECT type, name FROM sqlite_master WHERE type IN ('table', 'view')"
    ).all()
    rows = _to_py_rows(res)
    views = {str(r.get("name") or "") for r in rows if r.get("type") == "view"}
    tables = {str(r.get("name") or "") for r in rows if r.get("type") == "table"}

    installed_modules = {
        mod for mod, view_name in _MODULE_MARKER_VIEW.items() if view_name in views
    }
    info = {
        "installed_modules": installed_modules,
        "has_transfer_history": "warehouse_transfer_history" in tables,
    }
    _SCHEMA_CACHE[cache_key] = info
    return info


def clear_schema_cache():
    """Xóa cache kiểm tra schema (dùng cho test hoặc sau migration)."""
    _SCHEMA_CACHE.clear()


class _FakeCursor:
    def __init__(self, rows=None, lastrowid=None):
        self._rows = list(rows or [])
        self.lastrowid = lastrowid

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def fetchall(self):
        return list(self._rows)

    def __iter__(self):
        return iter(self._rows)


class _D1SQLRecorder:
    """Giả lập sqlite3.Connection ở mức tối thiểu để thu thập toàn bộ SQL
    ghi dữ liệu do các module `*_sql.py` sinh ra mà không cần `sqlite3` thật."""

    def __init__(self, *, has_transfer_history=True, seq_starts=None):
        self.statements = []
        self.has_transfer_history = has_transfer_history
        self._seq = dict(seq_starts or {})

    def _next_id(self, table_name):
        nxt = self._seq.get(table_name, 0) + 1
        self._seq[table_name] = nxt
        return nxt

    def execute(self, sql, params=()):
        s = " ".join(str(sql).strip().split())
        s_low = s.lower()
        p = tuple(_normalize_param(x) for x in (params or ()))

        # Hỗ trợ kiểm tra bảng tùy chọn warehouse_transfer_history trong inventory_sql
        if "from sqlite_master" in s_low and "warehouse_transfer_history" in s_low:
            return _FakeCursor([(1,)] if self.has_transfer_history else [])

        # Cấp phát tường minh INTEGER PRIMARY KEY cho 3 bảng dùng lastrowid
        if s_low.startswith("insert into sanova_rbac_permissions("):
            new_id = self._next_id("sanova_rbac_permissions")
            rewritten = (
                "INSERT INTO sanova_rbac_permissions"
                "(permission_id,kind,group_code,action_code) VALUES (?,?,?,?)"
            )
            self.statements.append((rewritten, (new_id, *p)))
            return _FakeCursor(lastrowid=new_id)

        if s_low.startswith("insert into recon_nodes("):
            new_id = self._next_id("recon_nodes")
            rewritten = (
                "INSERT INTO recon_nodes"
                "(node_key,source_key,parent_key,position,map_key,field_name,kind,object_table,scalar_json) "
                "VALUES (?,?,?,?,?,?,?,?,?)"
            )
            self.statements.append((rewritten, (new_id, *p)))
            return _FakeCursor(lastrowid=new_id)

        if s_low.startswith("insert into ops_nodes("):
            new_id = self._next_id("ops_nodes")
            rewritten = (
                "INSERT INTO ops_nodes"
                "(node_key,source_key,parent_key,position,map_key,field_name,kind,object_table,scalar_json) "
                "VALUES (?,?,?,?,?,?,?,?,?)"
            )
            self.statements.append((rewritten, (new_id, *p)))
            return _FakeCursor(lastrowid=new_id)

        self.statements.append((s, p))
        return _FakeCursor()


def _coalesce_inserts(statements):
    """Gộp các câu INSERT liên tiếp cùng cấu trúc thành multi-row INSERT
    (tuân thủ giới hạn <= 90 bound params và <= 60KB mỗi câu của Cloudflare D1)."""
    if not statements:
        return []

    out = []
    cur_prefix = None
    cur_tuple = None
    cur_params = []
    cur_rows = 0
    cur_bytes = 0

    def flush():
        nonlocal cur_prefix, cur_tuple, cur_params, cur_rows, cur_bytes
        if cur_prefix is not None and cur_rows > 0:
            values_sql = ",".join(f"({cur_tuple})" for _ in range(cur_rows))
            out.append((f"{cur_prefix}{values_sql}", tuple(cur_params)))
        cur_prefix = None
        cur_tuple = None
        cur_params = []
        cur_rows = 0
        cur_bytes = 0

    for sql, params in statements:
        m = _INSERT_VALUES_RE.match(sql)
        if m and params:
            prefix = m.group(1)
            tup = m.group(2)
            row_param_count = len(params)
            row_bytes = len(tup) + 4 + sum(
                len(x.encode("utf-8")) if isinstance(x, str) else 16 for x in params
            )
            can_merge = (
                cur_prefix == prefix
                and cur_tuple == tup
                and (len(cur_params) + row_param_count) <= MAX_PARAMS_PER_STMT
                and (cur_bytes + row_bytes) <= MAX_SQL_BYTES
            )
            if can_merge:
                cur_params.extend(params)
                cur_rows += 1
                cur_bytes += row_bytes
                continue
            flush()
            if row_param_count <= MAX_PARAMS_PER_STMT:
                cur_prefix = prefix
                cur_tuple = tup
                cur_params = list(params)
                cur_rows = 1
                cur_bytes = len(prefix) + row_bytes
                continue
        flush()
        out.append((sql, params))

    flush()
    return out


def _record_module_sync(mod, raw, *, has_transfer_history=True, seq_starts=None):
    """Chạy logic `mod.sync` qua `_D1SQLRecorder` (tạm stub `mod.read` để không
    SELECT ngược lại khi không có SQLite engine local)."""
    recorder = _D1SQLRecorder(
        has_transfer_history=has_transfer_history,
        seq_starts=seq_starts,
    )
    decoded_cache = {}

    def _stub_read(_c, key):
        if key not in decoded_cache:
            decoded_cache[key] = json.loads(raw[key])
        return decoded_cache[key]

    orig_read = mod.read
    mod.read = _stub_read
    try:
        mod.sync(recorder, raw)
    finally:
        mod.read = orig_read
    return recorder.statements


# Ánh xạ chính xác các bảng con mà operations_sql.choose() có thể ghi cho từng source_key
# Giúp tránh chạy 15 câu DELETE quét toàn bộ ops_nodes mỗi lần ghi 1 key (giảm ~8x D1 rows read).
_OPS_TABLES_BY_KEY = {
    "login_rate_limits": ("ops_login_rate_limits", "ops_other_objects"),
    "audit_logs": ("ops_audit_events", "ops_audit_changes", "ops_other_objects"),
    "reports_history": ("ops_report_runs", "ops_report_rows", "ops_other_objects"),
    "system_settings": ("ops_settings_sections", "ops_backup_history", "ops_other_objects"),
    "restore_history": ("ops_restore_history", "ops_other_objects"),
    "staff_tasks": ("ops_staff_tasks", "ops_other_objects"),
    "staff_transactions": ("ops_staff_transactions", "ops_other_objects"),
    "security_alerts": ("ops_system_events", "ops_other_objects"),
    "system_integrations_state": ("ops_system_events", "ops_other_objects"),
    "api_telemetry": ("ops_system_events", "ops_other_objects"),
    "system_incidents": ("ops_system_events", "ops_other_objects"),
    "sessions": ("ops_auth_sessions", "ops_other_objects"),
    **{k: ("ops_notifications", "ops_other_objects") for k in operations_sql.NOTIFICATIONS},
}


def _record_operations_sync(keys_payloads, next_node_key_start):
    """Chỉ rebuild đúng các `source_key` vừa thay đổi trong nhóm operations_sql."""
    recorder = _D1SQLRecorder(seq_starts={"ops_nodes": next_node_key_start})
    for key, payload_str in keys_payloads.items():
        h = hashlib.sha256(payload_str.encode("utf-8")).hexdigest()
        target_tables = _OPS_TABLES_BY_KEY.get(key, tuple(operations_sql.SPECS))
        for t in target_tables:
            recorder.execute(
                f"DELETE FROM {t} WHERE node_key IN (SELECT node_key FROM ops_nodes WHERE source_key=?)",
                (key,),
            )
        recorder.execute("DELETE FROM ops_nodes WHERE source_key=?", (key,))
        recorder.execute("DELETE FROM ops_datasets WHERE source_key=?", (key,))
        data = json.loads(payload_str)
        recorder.execute("INSERT INTO ops_datasets VALUES (?,?)", (key, h))
        operations_sql.write_node(recorder, key, data)
    return recorder.statements


async def _fetch_existing_keys(d1, keys):
    if not keys:
        return {}
    placeholders = ",".join("?" for _ in keys)
    res = await d1.prepare(
        f"SELECT store_key, payload FROM json_store WHERE store_key IN ({placeholders})"
    ).bind(*keys).all()
    out = {}
    for r in _to_py_rows(res):
        k = r.get("store_key")
        p = r.get("payload")
        if k is not None and p is not None:
            out[str(k)] = str(p)
    return out


async def _fetch_max_ops_node_key(d1):
    row = _to_py_row(
        await d1.prepare("SELECT COALESCE(MAX(node_key), 0) AS m FROM ops_nodes").first()
    )
    if not row:
        return 0
    try:
        return int(row.get("m") or 0)
    except Exception:
        return 0


def _prepare_d1_stmt(d1, sql, params):
    """Tạo prepared statement an toàn tuyệt đối cho cả Pyodide (Cloudflare Workers)
    và CPython: thay thế mọi tham số `None` thành literal `NULL` trực tiếp trong SQL
    để tránh lỗi `D1_TYPE_ERROR: Type 'undefined' not supported` trên Pyodide."""
    if not params:
        return d1.prepare(sql)

    has_none = any(p is None for p in params)
    if not has_none:
        return d1.prepare(sql).bind(*params)

    # Thay chính xác từng placeholder `?` (ngoài chuỗi nháy đơn) ứng với param is None thành NULL
    out_sql = []
    bound = []
    p_idx = 0
    in_single = False
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch == "'":
            out_sql.append(ch)
            if in_single and i + 1 < n and sql[i + 1] == "'":
                out_sql.append("'")
                i += 2
                continue
            in_single = not in_single
        elif ch == "?" and not in_single and p_idx < len(params):
            val = params[p_idx]
            p_idx += 1
            if val is None:
                out_sql.append("NULL")
            else:
                out_sql.append("?")
                bound.append(val)
        else:
            out_sql.append(ch)
        i += 1

    final_sql = "".join(out_sql)
    st = d1.prepare(final_sql)
    if bound:
        st = st.bind(*bound)
    return st


async def _execute_statements(d1, statements):
    """Thực thi danh sách `(sql, params)` lên Cloudflare D1 bằng `batch()`."""
    if not statements:
        return
    has_batch = callable(getattr(d1, "batch", None))
    if has_batch:
        for i in range(0, len(statements), MAX_STMTS_PER_BATCH):
            chunk = statements[i : i + MAX_STMTS_PER_BATCH]
            prepared = [_prepare_d1_stmt(d1, sql, params) for sql, params in chunk]
            batch_arg = _pyodide_to_js(prepared) if _pyodide_to_js is not None else prepared
            await d1.batch(batch_arg)
    else:
        for sql, params in statements:
            st = _prepare_d1_stmt(d1, sql, params)
            await st.run()


def _upsert_json_store_stmt(store_key, serialized):
    return (
        "INSERT INTO json_store (store_key, payload) VALUES (?, ?) "
        "ON CONFLICT(store_key) DO UPDATE SET payload = excluded.payload",
        (str(store_key), str(serialized)),
    )


async def d1_set_json_many(d1, items_serialized: dict):
    """Ghi nhiều `(store_key -> serialized_json)` cùng lúc và đồng bộ sang
    các bảng quan hệ D1 nếu schema quan hệ đã được cài đặt."""
    if not items_serialized:
        return

    # Local SQLiteDatabase đã tự xử lý đồng bộ quan hệ trong cùng transaction
    if getattr(d1, "_handles_relational_sync", False):
        for k, v in items_serialized.items():
            sql, params = _upsert_json_store_stmt(k, v)
            await d1.prepare(sql).bind(*params).run()
        return

    schema_info = await _detect_schema(d1)
    installed = schema_info["installed_modules"]
    has_transfer = schema_info["has_transfer_history"]

    # Gom các key theo module để mỗi module chỉ sync 1 lần
    by_module = {}
    passthrough_keys = []
    for k, v in items_serialized.items():
        mod = _KEY_TO_MODULE.get(k)
        if mod is not None and mod in installed:
            by_module.setdefault(mod, {})[k] = v
        else:
            passthrough_keys.append((k, v))

    all_stmts = []

    # 1. Các key không thuộc 9 module (ví dụ session:..., backup_...) -> chỉ ghi json_store
    for k, v in passthrough_keys:
        all_stmts.append(_upsert_json_store_stmt(k, v))

    # 2. Các module quan hệ đã cài trên D1
    for mod, changed_map in by_module.items():
        for k, v in changed_map.items():
            all_stmts.append(_upsert_json_store_stmt(k, v))

        if mod is operations_sql:
            max_node = await _fetch_max_ops_node_key(d1)
            rel_stmts = _record_operations_sync(changed_map, max_node)
        else:
            missing_keys = [k for k in mod.KEYS if k not in changed_map]
            existing = await _fetch_existing_keys(d1, missing_keys) if missing_keys else {}
            raw = dict(existing)
            raw.update(changed_map)
            rel_stmts = _record_module_sync(
                mod,
                raw,
                has_transfer_history=has_transfer,
            )

        all_stmts.extend(_coalesce_inserts(rel_stmts))

    await _execute_statements(d1, all_stmts)


async def d1_set_json(d1, store_key: str, serialized: str):
    """Ghi 1 `store_key` vào `json_store` và đồng bộ bảng quan hệ tương ứng trên D1."""
    await d1_set_json_many(d1, {str(store_key): str(serialized)})
