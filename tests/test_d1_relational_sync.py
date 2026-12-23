"""Kiểm thử toàn diện:
1. Local SQLiteDatabase (run_local.py default backend) với RBAC v2
2. Cloudflare Worker D1 Relational Adapter (d1_relational_sync.py)
   - Ghi qua MockD1 (giả lập D1 thật: không _handles_relational_sync, giới hạn <=100 params/stmt, FK=ON)
   - Kiểm tra cả 9 module quan hệ + key session/ngoài luồng
   - Chạy audit_storage.py xác nhận 0 problems, 0 unmapped_groups, round-trip khớp 100%
3. Tương thích ngược trên D1 cũ (chỉ có bảng json_store)
"""

import asyncio
import json
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
SRC_DIR = BASE_DIR / "src"
AUDIT_DIR = BASE_DIR / "SANOVA_SQLite_D1_Sync" / "SANOVA_SQLite_D1_Sync" / "scripts"

sys.path.insert(0, str(SRC_DIR))
import d1_relational_sync
from sqlite_adapter import SQLiteDatabase

sys.path.append(str(AUDIT_DIR))
import audit_storage


class _MockD1Stmt:
    def __init__(self, db, sql, params=()):
        self.db = db
        self.sql = sql
        self.params = tuple(params)

    def bind(self, *params):
        if len(params) > 100:
            raise AssertionError(f"Exceeded Cloudflare D1 100-param limit: {len(params)}")
        if any(p is None for p in params):
            raise AssertionError("D1_TYPE_ERROR (Pyodide): None passed to bind() instead of SQL NULL")
        return _MockD1Stmt(self.db, self.sql, params)

    async def all(self):
        return self.db._exec_one(self.sql, self.params)

    async def first(self):
        res = self.db._exec_one(self.sql, self.params)
        return res["results"][0] if res["results"] else None

    async def run(self):
        return self.db._exec_one(self.sql, self.params)


class MockCloudflareD1:
    """Giả lập binding D1 của Cloudflare Worker (KHÔNG có _handles_relational_sync)."""

    def __init__(self, db_path: Path):
        self.path = db_path
        self.batch_calls = 0
        self.total_stmts = 0

    def _connect(self):
        c = sqlite3.connect(str(self.path))
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys = ON")
        return c

    def prepare(self, sql: str):
        return _MockD1Stmt(self, sql)

    def _exec_one(self, sql, params):
        assert len(params) <= 100, f"D1 param limit exceeded: {len(params)}"
        assert len(sql.encode("utf-8")) <= 100_000, "D1 SQL length limit exceeded"
        c = self._connect()
        try:
            with c:
                cur = c.execute(sql, params)
                rows = [dict(r) for r in cur.fetchall()] if cur.description else []
                return {"success": True, "results": rows}
        finally:
            c.close()

    async def batch(self, stmts):
        self.batch_calls += 1
        self.total_stmts += len(stmts)
        results = []
        c = self._connect()
        try:
            with c:
                c.execute("BEGIN IMMEDIATE")
                for st in stmts:
                    assert len(st.params) <= 100, f"D1 batch param limit exceeded: {len(st.params)}"
                    assert len(st.sql.encode("utf-8")) <= 100_000, "D1 batch SQL size exceeded"
                    cur = c.execute(st.sql, st.params)
                    rows = [dict(r) for r in cur.fetchall()] if cur.description else []
                    results.append({"success": True, "results": rows})
        finally:
            c.close()
        return results


def _run_audit(db_path: Path):
    c = sqlite3.connect(str(db_path))
    try:
        fk = c.execute("PRAGMA foreign_key_check").fetchall()
        assert not fk, f"Foreign key violations: {fk}"
        ic = c.execute("PRAGMA integrity_check").fetchone()[0]
        assert ic == "ok", f"Integrity check failed: {ic}"
        res = audit_storage.audit(c, False)
        assert not res["problems"], f"Audit problems: {res['problems']}"
        assert not res["unmapped_groups"], f"Audit unmapped_groups: {res['unmapped_groups']}"
        return res
    finally:
        c.close()


async def test_local_sqlite_adapter(src_db: Path, tmp_dir: Path):
    local_copy = tmp_dir / "local_test.db"
    shutil.copy2(src_db, local_copy)
    db = SQLiteDatabase(local_copy)
    assert getattr(db, "_handles_relational_sync", False) is True

    # Đọc & ghi users qua d1_set_json (phải đi qua nhánh Local SQLiteDatabase)
    row = await db.prepare("SELECT payload FROM json_store WHERE store_key = ? LIMIT 1").bind("users").first()
    users = json.loads(row["payload"])
    users["__test_local_user__"] = {
        "name": "Test Local",
        "staff_code": "TST-01",
        "role": "Nhân viên kho",
        "role_code": "WAREHOUSE_STAFF",
        "status": "Hoạt động",
        "scope": "KHO-01",
    }
    await d1_relational_sync.d1_set_json(db, "users", json.dumps(users, ensure_ascii=False))

    # Kiểm tra bảng quan hệ sanova_rbac_users đã cập nhật
    c = sqlite3.connect(str(local_copy))
    try:
        found = c.execute(
            "SELECT username, staff_code, role_id FROM sanova_rbac_users WHERE username = ?",
            ("__test_local_user__",),
        ).fetchone()
        assert found == ("__test_local_user__", "TST-01", "WAREHOUSE_STAFF"), f"Unexpected RBAC row: {found}"
    finally:
        c.close()

    _run_audit(local_copy)
    print("[PASS] Local SQLiteDatabase + RBAC v2 + audit OK")


async def test_cloudflare_d1_relational_sync(src_db: Path, tmp_dir: Path):
    d1_copy = tmp_dir / "cloud_d1_test.db"
    shutil.copy2(src_db, d1_copy)
    d1_relational_sync.clear_schema_cache()
    d1 = MockCloudflareD1(d1_copy)

    async def get_key(k):
        row = await d1.prepare("SELECT payload FROM json_store WHERE store_key = ? LIMIT 1").bind(k).first()
        return json.loads(row["payload"]) if row else None

    # 1. RBAC (users)
    users = await get_key("users")
    users["__test_d1_user__"] = {
        "name": "Test Cloud D1",
        "staff_code": "D1-99",
        "role": "Quản lý kho",
        "role_code": "WAREHOUSE_MANAGER",
        "status": "Hoạt động",
        "scope": "KHO-01",
    }
    await d1_relational_sync.d1_set_json(d1, "users", json.dumps(users, ensure_ascii=False))

    # 2. Warehouse (warehouse_config)
    wh_cfg = await get_key("warehouse_config")
    wh_cfg["default_rules"]["warn_threshold_pct"] = 85
    await d1_relational_sync.d1_set_json(d1, "warehouse_config", json.dumps(wh_cfg, ensure_ascii=False))

    # 3. Catalog (products_catalog)
    products = await get_key("products_catalog")
    products.append({"sku": "SKU-TEST-D1-001", "name": "SP Test D1", "unit": "Cái", "status": "Đang kinh doanh"})
    await d1_relational_sync.d1_set_json(d1, "products_catalog", json.dumps(products, ensure_ascii=False))

    # 4. Inventory + Orders cùng lúc qua d1_set_json_many (giống VFS dirty flush)
    wh_data = await get_key("warehouse_data")
    wh_data.setdefault("movements", []).append({"id": "MOV-TEST-D1", "type": "TEST", "qty": 1})
    picks = await get_key("picking_orders")
    picks.append({"id": "PICK-TEST-D1", "status": "Mới tạo", "items": []})
    await d1_relational_sync.d1_set_json_many(
        d1,
        {
            "warehouse_data": json.dumps(wh_data, ensure_ascii=False),
            "picking_orders": json.dumps(picks, ensure_ascii=False),
        },
    )

    # 5. Fulfillment (prepacking_orders)
    prepack = await get_key("prepacking_orders")
    prepack.append({"id": "PRE-TEST-D1", "status": "Chờ xử lý"})
    await d1_relational_sync.d1_set_json(d1, "prepacking_orders", json.dumps(prepack, ensure_ascii=False))

    # 6. Stocktake (daily_closings)
    closings = await get_key("daily_closings")
    closings.append({"id": "CLOSE-TEST-D1", "date": "2026-12-23", "status": "Đã chốt"})
    await d1_relational_sync.d1_set_json(d1, "daily_closings", json.dumps(closings, ensure_ascii=False))

    # 7. Reconciliation (reconciliation_batches)
    batches = await get_key("reconciliation_batches")
    if isinstance(batches, list):
        batches.append({"id": "REC-TEST-D1", "status": "Khớp"})
        await d1_relational_sync.d1_set_json(d1, "reconciliation_batches", json.dumps(batches, ensure_ascii=False))

    # 8. Operations (audit_logs + warehouse_notifications)
    logs = await get_key("audit_logs")
    logs.append({
        "id": "LOG-TEST-D1",
        "actor": "admin",
        "action": "Kiểm thử D1 Relational Sync",
        "category": "system",
        "status": "Thành công",
    })
    notifs = await get_key("warehouse_notifications")
    notifs.append({"id": "NOTIF-TEST-D1", "title": "Test D1", "message": "OK", "read": False})
    await d1_relational_sync.d1_set_json_many(
        d1,
        {
            "audit_logs": json.dumps(logs, ensure_ascii=False),
            "warehouse_notifications": json.dumps(notifs, ensure_ascii=False),
        },
    )

    # 9. Session key (passthrough chỉ ghi json_store)
    await d1_relational_sync.d1_set_json(
        d1, "session:test_token_only", json.dumps({"username": "admin"}, ensure_ascii=False)
    )

    # Xác minh bảng quan hệ thực sự chứa bản ghi mới
    c = sqlite3.connect(str(d1_copy))
    try:
        assert c.execute("SELECT 1 FROM sanova_rbac_users WHERE username='__test_d1_user__'").fetchone()
        assert c.execute("SELECT 1 FROM products WHERE sku='SKU-TEST-D1-001'").fetchone()
        assert c.execute("SELECT 1 FROM picking_orders WHERE id='PICK-TEST-D1'").fetchone()
        assert c.execute("SELECT 1 FROM prepacking_orders WHERE id='PRE-TEST-D1'").fetchone()
        assert c.execute("SELECT 1 FROM daily_closings WHERE id='CLOSE-TEST-D1'").fetchone()
        assert c.execute("SELECT 1 FROM ops_audit_events WHERE id='LOG-TEST-D1'").fetchone()
        assert c.execute("SELECT 1 FROM ops_notifications WHERE id='NOTIF-TEST-D1'").fetchone()
        # Bảng native D1 `users` (nếu có) không bị xóa hay hỏng
        assert c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='users'").fetchone()
    finally:
        c.close()

    _run_audit(d1_copy)
    print(
        f"[PASS] Cloudflare D1 Relational Adapter (9 modules + session + audit) OK "
        f"(batches={d1.batch_calls}, coalesced_stmts={d1.total_stmts})"
    )


async def test_legacy_d1_backward_compat(tmp_dir: Path):
    legacy_db = tmp_dir / "legacy_d1.db"
    c = sqlite3.connect(str(legacy_db))
    c.execute("CREATE TABLE json_store (store_key TEXT PRIMARY KEY, payload TEXT NOT NULL)")
    c.commit()
    c.close()

    d1_relational_sync.clear_schema_cache()
    d1 = MockCloudflareD1(legacy_db)
    await d1_relational_sync.d1_set_json(d1, "users", json.dumps({"admin": {"role": "ADMIN"}}))

    c = sqlite3.connect(str(legacy_db))
    try:
        row = c.execute("SELECT payload FROM json_store WHERE store_key='users'").fetchone()
        assert row and json.loads(row[0])["admin"]["role"] == "ADMIN"
    finally:
        c.close()
    print("[PASS] Legacy D1 backward compatibility (json_store only) OK")


async def main():
    src_db = BASE_DIR / "data" / "sanova_cloud_candidate_v2.db"
    assert src_db.is_file(), f"Missing candidate DB: {src_db}"
    with tempfile.TemporaryDirectory(prefix="sanova_d1_test_") as td:
        tmp_dir = Path(td)
        await test_local_sqlite_adapter(src_db, tmp_dir)
        await test_cloudflare_d1_relational_sync(src_db, tmp_dir)
        await test_legacy_d1_backward_compat(tmp_dir)
    print("=" * 64)
    print("ALL TESTS PASSED!")
    print("=" * 64)


if __name__ == "__main__":
    asyncio.run(main())
