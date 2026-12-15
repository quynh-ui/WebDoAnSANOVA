
import json
import sys
from pathlib import Path

# Đọc dữ liệu từ bản sao lưu Local
SOURCE = Path(sys.argv[1])

OUTPUT = Path(
    r"D:\Dữ Liệu Hệ Thống SANOVA"
) / "sanova_sync_data.sql"

# Danh sách dữ liệu nghiệp vụ dự kiến đồng bộ
DATA_FILES = [
    "products_catalog",
    "product_groups",
    "combo_catalog",
    "warehouse_config",
    "warehouse_data",
    "inbound_receipts",
    "picking_orders",
    "return_orders",
    "prepacking_orders",
    "packing_orders",
    "approvals_data",
    "stocktake_data",
    "daily_closings",
    "normalized_orders_store",
    "reconciliation_batches",
    "outbound_reconciliations",
    "users",
    "roles",
    "staff_tasks",
    "staff_scan_history",
    "scan_history",
    "staff_idempotency_keys",
    "staff_notifications",
    "coordinator_notifications",
    "warehouse_notifications",
]

def sql_quote(value):
    return "'" + value.replace("'", "''") + "'"

def reject_constant(value):
    raise ValueError(f"Gia tri JSON khong hop le: {value}")

statements = []

print("=" * 60)
print("SANOVA - CHUAN BI DONG BO CLOUDFlARE D1")
print("=" * 60)

for key in DATA_FILES:
    path = SOURCE / f"{key}.json"

    if not path.is_file():
        raise FileNotFoundError(f"Thieu file: {path}")

    data = json.loads(
        path.read_text(encoding="utf-8-sig"),
        parse_constant=reject_constant,
    )

    if not isinstance(data, (dict, list)):
        raise ValueError(f"Cau truc khong hop le: {key}")

    if key == "warehouse_data" and not isinstance(data, dict):
        raise ValueError("warehouse_data phai la doi tuong JSON")

    if key == "combo_catalog" and not isinstance(data, list):
        raise ValueError("combo_catalog phai la danh sach")

    payload = json.dumps(
        data,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )

    sql = (
        "INSERT INTO json_store (store_key, payload, updated_at) "
        f"VALUES ({sql_quote(key)}, "
        f"{sql_quote(payload)}, CURRENT_TIMESTAMP) "
        "ON CONFLICT(store_key) DO UPDATE SET "
        "payload = excluded.payload, "
        "updated_at = CURRENT_TIMESTAMP;"
    )

    statements.append(sql)
    print(f"[OK] {key}: {len(payload.encode('utf-8'))} bytes")

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
OUTPUT.write_text(
    "\n".join(statements) + "\n"
    + "DELETE FROM json_store WHERE store_key = 'sessions';\n",
    encoding="utf-8",
)

print("=" * 60)
print(f"Tong so du lieu: {len(statements)}")
print(f"File SQL: {OUTPUT}")
print("CHUA THAY DOI DU LIEU CLOUDFLARE")
