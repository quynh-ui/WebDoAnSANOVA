r"""SANOVA — Công cụ đồng bộ nhanh SQLite Local <-> Cloudflare D1 (sanova-db-v2).

Cách dùng (tại thư mục gốc dự án):
  .\.venv\Scripts\python.exe sync_sqlite_d1.py audit
  .\.venv\Scripts\python.exe sync_sqlite_d1.py check
  .\.venv\Scripts\python.exe sync_sqlite_d1.py init
  .\.venv\Scripts\python.exe sync_sqlite_d1.py push
  .\.venv\Scripts\python.exe sync_sqlite_d1.py pull

Lưu ý an toàn:
- Dừng web cục bộ (run_local.py) trước khi chạy init / push / pull.
- Mặc định chỉ đồng bộ với D1 thử nghiệm `sanova-db-v2`, tuyệt đối không chạm `sanova-db`.
- Mọi thao tác đều có bản sao lưu trước khi ghi trong `backups/sanova_sync/`.
"""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
SYNC_ROOT = BASE_DIR / "SANOVA_SQLite_D1_Sync" / "SANOVA_SQLite_D1_Sync"
SYNC_SCRIPT = SYNC_ROOT / "scripts" / "sync.py"
AUDIT_SCRIPT = SYNC_ROOT / "scripts" / "audit_storage.py"
DEFAULT_LOCAL_DB = BASE_DIR / "data" / "sanova_cloud_candidate_v2.db"
DEFAULT_CLOUD_NAME = "sanova-db-v2"


def _detect_cloud_id():
    env_id = os.environ.get("SANOVA_D1_V2_ID", "").strip()
    if env_id:
        return env_id
    sync_backup_dir = BASE_DIR / "backups" / "sanova_sync"
    if sync_backup_dir.is_dir():
        candidates = sorted(
            sync_backup_dir.rglob("wrangler.sync.json"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        for cfg_path in candidates:
            try:
                cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
                for db in cfg.get("d1_databases") or []:
                    if db.get("database_name") == DEFAULT_CLOUD_NAME and db.get("database_id"):
                        return str(db["database_id"]).strip()
            except Exception:
                continue
    return ""


def main():
    parser = argparse.ArgumentParser(
        description="Đồng bộ SQLite Local <-> Cloudflare D1 (sanova-db-v2)"
    )
    parser.add_argument(
        "action",
        choices=("audit", "check", "init", "push", "pull"),
        help="audit: kiểm tra SQLite local | check: so sánh local & cloud | init/push/pull: đồng bộ",
    )
    parser.add_argument(
        "--local",
        default=os.environ.get("SANOVA_SQLITE_PATH", str(DEFAULT_LOCAL_DB)),
        help="Đường dẫn file SQLite local (mặc định: data/sanova_cloud_candidate_v2.db)",
    )
    parser.add_argument(
        "--cloud",
        default=os.environ.get("SANOVA_D1_V2_NAME", DEFAULT_CLOUD_NAME),
        help="Tên Cloudflare D1 mục tiêu (mặc định: sanova-db-v2)",
    )
    parser.add_argument(
        "--cloud-id",
        default="",
        help="UUID của Cloudflare D1 mục tiêu (tự động nhận diện nếu bỏ trống)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Chỉ kiểm tra, không truyền --apply (áp dụng cho init/push/pull)",
    )
    args = parser.parse_args()

    py = sys.executable

    if args.action == "audit":
        if not AUDIT_SCRIPT.is_file():
            raise SystemExit(f"Không tìm thấy script audit: {AUDIT_SCRIPT}")
        cmd = [py, str(AUDIT_SCRIPT), "--db", args.local]
        raise SystemExit(subprocess.call(cmd, cwd=str(BASE_DIR)))

    if not SYNC_SCRIPT.is_file():
        raise SystemExit(f"Không tìm thấy script sync: {SYNC_SCRIPT}")

    cloud_id = args.cloud_id.strip() or _detect_cloud_id()
    if not cloud_id:
        raise SystemExit(
            "Chưa xác định được UUID của sanova-db-v2. "
            "Hãy chạy `npx wrangler d1 list` rồi truyền `--cloud-id <UUID>` hoặc đặt biến SANOVA_D1_V2_ID."
        )

    cmd = [
        py,
        str(SYNC_SCRIPT),
        args.action,
        "--local",
        args.local,
        "--cloud",
        args.cloud,
        "--cloud-id",
        cloud_id,
        "--maintenance",
    ]
    if args.action in ("init", "push", "pull") and not args.dry_run:
        cmd.append("--apply")

    print("=" * 64)
    print(f"SANOVA SQLite <-> Cloudflare D1 Sync [{args.action.upper()}]")
    print(f"Local DB : {args.local}")
    print(f"Cloud D1 : {args.cloud} ({cloud_id})")
    print("=" * 64)
    raise SystemExit(subprocess.call(cmd, cwd=str(BASE_DIR)))


if __name__ == "__main__":
    main()
