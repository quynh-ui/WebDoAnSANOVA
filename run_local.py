"""
SANOVA Unified Local Runner (Flask + Shared `src/` & `static/`).

Chạy ứng dụng cục bộ bằng Python/Flask thuần nhưng dùng CHUNG 100% mã nguồn
(`src/entry.py`, `src/sanova_legacy_api.py`, `src/flask_d1_shim.py`) và giao diện
(`static/`) với bản triển khai trên Cloudflare Workers.

- Sửa 1 lần trong `src/` hoặc `static/` -> cập nhật ngay cho cả Local Flask lẫn Cloudflare.
- Khi chạy cục bộ (`python run_local.py`): đọc/ghi trực tiếp các file `*.json` trong thư mục dự án.
- Khi đẩy lên Cloudflare (`git push`): tự động đọc/ghi bảng `json_store` trên Cloudflare D1.
"""

import asyncio
import json
import mimetypes
import os
import re
import sqlite3
import sys
import tempfile
import threading
import types
from pathlib import Path
from urllib.parse import unquote, urlparse

from flask import Flask, Response as FlaskResponse, request as flask_request, send_from_directory

BASE_DIR = Path(__file__).resolve().parent
SRC_DIR = BASE_DIR / "src"
STATIC_DIR = BASE_DIR / "static"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

# Các file JSON cấu hình của Node/Wrangler (không phải dữ liệu kho)
IGNORED_JSON_FILES = {
    "package.json",
    "package-lock.json",
    "tsconfig.json",
    "wrangler.json",
}

# Lưu phiên đăng nhập tạm ở thư mục TEMP để không tạo file rác trong git,
# đồng thời không bị mất phiên khi Flask tự reload sau khi sửa code.
SESSIONS_CACHE_FILE = Path(tempfile.gettempdir()) / "sanova_local_sessions.json"
SESSIONS_CACHE_DIR = Path(tempfile.gettempdir()) / "sanova_local_sessions"
SCANNER_SQLITE_FILE = Path(tempfile.gettempdir()) / "sanova_local_scanner.db"
_SCANNER_SQLITE_LOCK = threading.Lock()


def _scanner_sqlite_exec(sql: str, params=(), mode: str = "run"):
    with _SCANNER_SQLITE_LOCK:
        conn = sqlite3.connect(str(SCANNER_SQLITE_FILE))
        conn.row_factory = sqlite3.Row
        try:
            cur = conn.execute(sql, tuple(params or ()))
            if mode == "first":
                r = cur.fetchone()
                return _D1Row(dict(r)) if r is not None else None
            if mode == "all":
                rows = [dict(r) for r in cur.fetchall()]
                return _D1AllResult(rows)
            conn.commit()
            return {"success": True}
        finally:
            conn.close()


# ==============================================================================
# 1. Shim nhẹ cho module `workers` của Cloudflare khi chạy trên CPython cục bộ
# ==============================================================================
class LocalWorkerResponse:
    def __init__(self, body="", status=200, headers=None):
        self.body = body if body is not None else ""
        self.status = int(status)
        self.headers = dict(headers or {})


class LocalWorkerEntrypoint:
    def __init__(self, env=None):
        self.env = env


if "workers" not in sys.modules:
    workers_mod = types.ModuleType("workers")
    workers_mod.Response = LocalWorkerResponse
    workers_mod.WorkerEntrypoint = LocalWorkerEntrypoint
    sys.modules["workers"] = workers_mod


class _BytesBuffer:
    def __init__(self, data: bytes):
        self._data = data

    def to_py(self):
        return self._data


class _HeadersProxy:
    def __init__(self, headers):
        self._raw = {str(k): str(v) for k, v in headers.items()}
        self._lower = {k.lower(): v for k, v in self._raw.items()}

    def get(self, key, default=None):
        return self._lower.get(str(key).lower(), default)

    def items(self):
        return self._raw.items()


class LocalWorkerRequest:
    def __init__(self, url: str, method: str, headers, body_bytes: bytes):
        self.url = url
        self.method = method
        self.headers = _HeadersProxy(headers)
        self._body = body_bytes or b""

    async def text(self):
        return self._body.decode("utf-8", errors="replace")

    async def arrayBuffer(self):
        return _BytesBuffer(self._body)


# ==============================================================================
# 2. Giả lập Cloudflare D1 (đọc/ghi trực tiếp các file `*.json` cục bộ)
# ==============================================================================
class _D1Row(dict):
    def __getattr__(self, item):
        try:
            return self[item]
        except KeyError as exc:
            raise AttributeError(item) from exc

    def to_py(self):
        return dict(self)


class _D1AllResult:
    def __init__(self, rows):
        self.results = [_D1Row(r) for r in rows]


class _LocalD1Statement:
    _INCIDENT_TABLE_FILES = {
        "INCIDENTS": "system_incidents",
        "INCIDENT_HISTORY": "incident_history",
        "INCIDENT_COMMENTS": "incident_comments",
        "INCIDENT_ATTACHMENTS": "incident_attachments",
    }

    def __init__(self, db, sql: str):
        self._db = db
        self._sql = " ".join(sql.strip().split())
        self._params = ()

    def bind(self, *params):
        self._params = params
        return self

    def _read_table(self, table_up: str):
        key = self._INCIDENT_TABLE_FILES.get(table_up)
        if not key:
            return []
        raw = self._db.read_payload(key)
        if not raw:
            return []
        try:
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, list) else []
        except Exception:
            return []

    def _write_table(self, table_up: str, rows):
        key = self._INCIDENT_TABLE_FILES.get(table_up)
        if not key:
            return
        self._db.write_payload(key, json.dumps(rows, ensure_ascii=False))

    def _is_scanner_sql(self) -> bool:
        s = self._sql.upper()
        return ("SCANNER_SESSIONS" in s) or ("SCANNER_EVENTS" in s)

    async def first(self):
        if self._is_scanner_sql():
            return _scanner_sqlite_exec(self._sql, self._params, mode="first")
        sql_up = self._sql.upper()
        if sql_up.startswith("SELECT 1"):
            return _D1Row({"ok": 1})
        if "COALESCE(SUM(LENGTH(PAYLOAD))" in sql_up:
            total_b = sum(len(v.encode("utf-8")) for v in self._db.read_all_payloads().values())
            return _D1Row({"total_bytes": total_b})
        if "FROM JSON_STORE WHERE STORE_KEY" in sql_up and self._params:
            key = str(self._params[0])
            payload = self._db.read_payload(key)
            if payload is None:
                return None
            return _D1Row({"payload": payload})
        if "SELECT COUNT(*) AS C FROM INCIDENTS" in sql_up:
            return _D1Row({"c": len(self._read_table("INCIDENTS"))})
        if "FROM INCIDENTS WHERE ID = ?" in sql_up and self._params:
            target_id = str(self._params[0])
            for r in self._read_table("INCIDENTS"):
                if isinstance(r, dict) and str(r.get("id")) == target_id:
                    return _D1Row(r)
            return None
        if "FROM INCIDENTS WHERE DEDUP_KEY = ?" in sql_up and self._params:
            dkey = str(self._params[0])
            for r in self._read_table("INCIDENTS"):
                if isinstance(r, dict) and str(r.get("dedup_key") or "") == dkey and r.get("status") != "Đã đóng":
                    return _D1Row(r)
            return None
        if "FROM INCIDENT_ATTACHMENTS A JOIN INCIDENTS I" in sql_up and self._params:
            att_id = str(self._params[0])
            atts = self._read_table("INCIDENT_ATTACHMENTS")
            incs = {str(x.get("id")): x for x in self._read_table("INCIDENTS") if isinstance(x, dict)}
            for a in atts:
                if isinstance(a, dict) and str(a.get("id")) == att_id:
                    merged = dict(a)
                    inc = incs.get(str(a.get("incident_id")), {})
                    merged["reporter_username"] = inc.get("reporter_username", "")
                    return _D1Row(merged)
            return None
        return None

    async def all(self):
        if self._is_scanner_sql():
            return _scanner_sqlite_exec(self._sql, self._params, mode="all")
        sql_up = self._sql.upper()
        if "FROM SQLITE_MASTER" in sql_up:
            return _D1AllResult([
                {"name": "json_store"},
                {"name": "incidents"},
                {"name": "incident_comments"},
                {"name": "incident_attachments"},
                {"name": "incident_history"},
                {"name": "scanner_sessions"},
                {"name": "scanner_events"},
            ])
        if "FROM INCIDENTS" in sql_up:
            rows = [r for r in self._read_table("INCIDENTS") if isinstance(r, dict)]
            if "WHERE REPORTER_USERNAME = ?" in sql_up and self._params:
                rep = str(self._params[0])
                rows = [r for r in rows if str(r.get("reporter_username") or "") == rep]
            if "ORDER BY UPDATED_AT DESC" in sql_up:
                rows.sort(key=lambda x: str(x.get("updated_at") or ""), reverse=True)
            return _D1AllResult(rows)
        if "FROM INCIDENT_HISTORY" in sql_up:
            rows = [r for r in self._read_table("INCIDENT_HISTORY") if isinstance(r, dict)]
            if "WHERE INCIDENT_ID = ?" in sql_up and self._params:
                inc_id = str(self._params[0])
                rows = [r for r in rows if str(r.get("incident_id") or "") == inc_id]
            if "ORDER BY ROWID DESC" in sql_up:
                rows = list(reversed(rows))
            return _D1AllResult(rows)
        if "FROM INCIDENT_COMMENTS" in sql_up:
            rows = [r for r in self._read_table("INCIDENT_COMMENTS") if isinstance(r, dict)]
            if "WHERE INCIDENT_ID = ?" in sql_up and self._params:
                inc_id = str(self._params[0])
                rows = [r for r in rows if str(r.get("incident_id") or "") == inc_id]
            if "ORDER BY ROWID DESC" in sql_up:
                rows = list(reversed(rows))
            return _D1AllResult(rows)
        if "FROM INCIDENT_ATTACHMENTS" in sql_up:
            rows = [r for r in self._read_table("INCIDENT_ATTACHMENTS") if isinstance(r, dict)]
            if "WHERE INCIDENT_ID = ?" in sql_up and self._params:
                inc_id = str(self._params[0])
                rows = [r for r in rows if str(r.get("incident_id") or "") == inc_id]
            return _D1AllResult(rows)
        if "FROM JSON_STORE" in sql_up:
            rows = []
            like_prefix = None
            if "WHERE STORE_KEY LIKE 'SESSION:%'" in sql_up:
                like_prefix = "session:"
            for key, payload in self._db.read_all_payloads().items():
                if like_prefix is not None and not str(key).startswith(like_prefix):
                    continue
                rows.append({"store_key": key, "payload": payload})
            return _D1AllResult(rows)
        return _D1AllResult([])

    async def run(self):
        if self._is_scanner_sql():
            return _scanner_sqlite_exec(self._sql, self._params, mode="run")
        sql_up = self._sql.upper()
        if sql_up.startswith("INSERT INTO JSON_STORE") and len(self._params) >= 2:
            key = str(self._params[0])
            payload = str(self._params[1])
            self._db.write_payload(key, payload)
            return {"success": True}

        # Dynamic INSERT support for the 4 incident tables
        if sql_up.startswith("INSERT INTO "):
            m = re.match(r"INSERT\s+(?:OR\s+REPLACE\s+)?INTO\s+([a-zA-Z0-9_]+)\s*\(([^)]+)\)\s*VALUES", self._sql, re.IGNORECASE)
            if m:
                tbl_up = m.group(1).upper()
                if tbl_up in self._INCIDENT_TABLE_FILES:
                    cols = [c.strip() for c in m.group(2).split(",")]
                    rec = {}
                    for idx, col in enumerate(cols):
                        rec[col] = self._params[idx] if idx < len(self._params) else None
                    rows = self._read_table(tbl_up)
                    rec_id = rec.get("id")
                    if rec_id is not None:
                        rows = [r for r in rows if not (isinstance(r, dict) and r.get("id") == rec_id)]
                    rows.append(rec)
                    self._write_table(tbl_up, rows)
                    return {"success": True}

        # Dynamic UPDATE support for the 4 incident tables
        if sql_up.startswith("UPDATE "):
            m = re.match(r"UPDATE\s+([a-zA-Z0-9_]+)\s+SET\s+(.+?)\s+WHERE\s+id\s*=\s*\?", self._sql, re.IGNORECASE)
            if m:
                tbl_up = m.group(1).upper()
                if tbl_up in self._INCIDENT_TABLE_FILES and self._params:
                    set_parts = [p.strip() for p in m.group(2).split(",")]
                    cols = [p.split("=")[0].strip() for p in set_parts if "=" in p]
                    target_id = str(self._params[-1])
                    rows = self._read_table(tbl_up)
                    for r in rows:
                        if isinstance(r, dict) and str(r.get("id")) == target_id:
                            for idx, col in enumerate(cols):
                                if idx < len(self._params) - 1:
                                    r[col] = self._params[idx]
                    self._write_table(tbl_up, rows)
                    return {"success": True}

        # DELETE support for json_store and incident tables
        if sql_up.startswith("DELETE FROM JSON_STORE WHERE STORE_KEY = ?") and self._params:
            self._db.delete_payload(str(self._params[0]))
            return {"success": True}

        if sql_up.startswith("DELETE FROM "):
            m = re.match(r"DELETE\s+FROM\s+([a-zA-Z0-9_]+)\s+WHERE\s+(id|incident_id)\s*=\s*\?", self._sql, re.IGNORECASE)
            if m and self._params:
                tbl_up = m.group(1).upper()
                col = m.group(2).lower()
                if tbl_up in self._INCIDENT_TABLE_FILES:
                    target_val = str(self._params[0])
                    rows = [r for r in self._read_table(tbl_up) if not (isinstance(r, dict) and str(r.get(col)) == target_val)]
                    self._write_table(tbl_up, rows)
                    return {"success": True}

        return {"success": True}


class LocalJsonDatabase:
    def __init__(self, root_dir: Path):
        self.root_dir = root_dir

    def _path_for_key(self, store_key: str) -> Path:
        raw_key = str(store_key).strip()
        if raw_key == "sessions":
            return SESSIONS_CACHE_FILE
        if raw_key.startswith("session:"):
            SESSIONS_CACHE_DIR.mkdir(parents=True, exist_ok=True)
            tok = re.sub(r"[^a-zA-Z0-9._-]", "_", raw_key[len("session:"):])
            return SESSIONS_CACHE_DIR / f"{tok}.json"
        safe_name = os.path.basename(raw_key)
        if not safe_name.endswith(".json"):
            safe_name += ".json"
        return self.root_dir / safe_name

    def delete_payload(self, store_key: str):
        path = self._path_for_key(store_key)
        try:
            if path.is_file():
                path.unlink()
        except Exception:
            pass

    def read_payload(self, store_key: str):
        path = self._path_for_key(store_key)
        if not path.is_file():
            return None
        try:
            return path.read_text(encoding="utf-8")
        except Exception:
            return None

    def read_all_payloads(self):
        result = {}
        for p in self.root_dir.glob("*.json"):
            if p.name in IGNORED_JSON_FILES:
                continue
            try:
                result[p.stem] = p.read_text(encoding="utf-8")
            except Exception:
                continue
        if SESSIONS_CACHE_FILE.is_file():
            try:
                result["sessions"] = SESSIONS_CACHE_FILE.read_text(encoding="utf-8")
            except Exception:
                pass
        if SESSIONS_CACHE_DIR.is_dir():
            for p in SESSIONS_CACHE_DIR.glob("*.json"):
                try:
                    result[f"session:{p.stem}"] = p.read_text(encoding="utf-8")
                except Exception:
                    continue
        return result

    def write_payload(self, store_key: str, payload: str):
        path = self._path_for_key(store_key)
        try:
            parsed = json.loads(payload)
            formatted = json.dumps(parsed, ensure_ascii=False, indent=2)
        except Exception:
            formatted = payload
        tmp_path = path.with_suffix(path.suffix + ".tmp")
        tmp_path.write_text(formatted, encoding="utf-8")
        os.replace(tmp_path, path)

    def prepare(self, sql: str):
        return _LocalD1Statement(self, sql)


# ==============================================================================
# 3. Giả lập Cloudflare `[assets]` (phục vụ file từ `./static/`)
# ==============================================================================
class LocalAssets:
    def __init__(self, static_dir: Path):
        self.static_dir = static_dir.resolve()

    async def fetch(self, asset_url: str):
        parsed = urlparse(str(asset_url))
        rel_path = unquote(parsed.path or "").lstrip("/")
        target = (self.static_dir / rel_path).resolve()
        if not str(target).startswith(str(self.static_dir)) or not target.is_file():
            return LocalWorkerResponse("Not Found", status=404, headers={"Content-Type": "text/plain; charset=utf-8"})
        mime, _ = mimetypes.guess_type(str(target))
        content_type = mime or "application/octet-stream"
        if content_type.startswith("text/") or content_type in ("application/javascript", "application/json"):
            content_type = f"{content_type}; charset=utf-8"
        return LocalWorkerResponse(
            target.read_bytes(),
            status=200,
            headers={"Content-Type": content_type, "Cache-Control": "no-store, must-revalidate"},
        )


class _LocalR2Object:
    def __init__(self, key: str, data: bytes, content_type: str = "application/octet-stream"):
        self.key = key
        self.size = len(data)
        self._data = data
        self.httpMetadata = types.SimpleNamespace(contentType=content_type)

    async def arrayBuffer(self):
        return _BytesBuffer(self._data)

    async def text(self):
        return self._data.decode("utf-8", errors="replace")


class LocalR2Storage:
    """Giả lập binding Cloudflare R2 (`STORAGE -> sanova-storage`) khi chạy cục bộ."""

    def __init__(self, root_dir: Path):
        self.root_dir = root_dir.resolve()
        self.root_dir.mkdir(parents=True, exist_ok=True)

    def _safe_path(self, key: str) -> Path:
        rel = str(key or "").lstrip("/").replace("\\", "/")
        target = (self.root_dir / rel).resolve()
        if not str(target).startswith(str(self.root_dir)):
            raise ValueError("Invalid R2 key path")
        return target

    async def head(self, key: str):
        if not self.root_dir.is_dir():
            raise OSError("Local R2 storage directory unavailable")
        target = self._safe_path(key)
        if not target.is_file():
            return None
        mime, _ = mimetypes.guess_type(str(target))
        return _LocalR2Object(key, b"", mime or "application/octet-stream")

    async def get(self, key: str):
        target = self._safe_path(key)
        if not target.is_file():
            return None
        mime, _ = mimetypes.guess_type(str(target))
        return _LocalR2Object(key, target.read_bytes(), mime or "application/octet-stream")

    async def put(self, key: str, value, httpMetadata=None):
        target = self._safe_path(key)
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = value.encode("utf-8") if isinstance(value, str) else bytes(value)
        target.write_bytes(raw)
        ct = (httpMetadata or {}).get("contentType", "application/octet-stream") if isinstance(httpMetadata, dict) else "application/octet-stream"
        return _LocalR2Object(key, raw, ct)

    async def delete(self, key: str):
        target = self._safe_path(key)
        if target.is_file():
            target.unlink()

    async def list(self, prefix: str = ""):
        objs = []
        for p in self.root_dir.rglob("*"):
            if p.is_file():
                rel = p.relative_to(self.root_dir).as_posix()
                if not prefix or rel.startswith(prefix):
                    objs.append({"key": rel, "size": p.stat().st_size})
        return types.SimpleNamespace(objects=objs, truncated=False)


class LocalEnv:
    def __init__(self):
        self._is_local_dev = True
        backend = os.environ.get("SANOVA_STORAGE_BACKEND", "sqlite").strip().lower()
        if backend == "sqlite":
            from sqlite_adapter import SQLiteDatabase
            default_db = BASE_DIR / "data" / "sanova_cloud_candidate_v2.db"
            db_path = os.environ.get("SANOVA_SQLITE_PATH", str(default_db))
            self.DATABASE = SQLiteDatabase(db_path)
            self._storage_backend = "sqlite"
        elif backend == "json":
            self.DATABASE = LocalJsonDatabase(BASE_DIR)
            self._storage_backend = "json"
        else:
            raise ValueError("SANOVA_STORAGE_BACKEND must be 'sqlite' or 'json'")
        self.STORAGE = LocalR2Storage(BASE_DIR / ".wrangler" / "local_r2")
        self.ASSETS = LocalAssets(STATIC_DIR)


# ==============================================================================
# 4. Khởi tạo Flask app gắn trực tiếp vào `src/entry.py`
# ==============================================================================
import entry as worker_entry  # noqa: E402

_ENV = LocalEnv()
_WORKER = worker_entry.Default(_ENV)
_WORKER_LOCK = threading.Lock()

app = Flask(__name__, static_folder=None)
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024  # 25 MB


def _try_serve_static_asset(req_path: str):
    """Phục vụ trực tiếp các file tĩnh (/js/*, /css/*, /images/*, ...) giống Cloudflare Assets."""
    if req_path in worker_entry.PAGE_ASSET_MAP or req_path in ("/", "/login", "/portal"):
        return None
    rel = req_path.lstrip("/")
    if not rel:
        return None
    target = (STATIC_DIR / rel).resolve()
    if str(target).startswith(str(STATIC_DIR.resolve())) and target.is_file():
        resp = send_from_directory(str(STATIC_DIR), rel)
        resp.headers["Cache-Control"] = "no-store, must-revalidate"
        return resp
    return None


@app.route("/", defaults={"subpath": ""}, methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"])
@app.route("/<path:subpath>", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"])
def proxy_to_worker(subpath):
    req_path = "/" + subpath if subpath else "/"
    if flask_request.method in ("GET", "HEAD"):
        static_resp = _try_serve_static_asset(req_path)
        if static_resp is not None:
            return static_resp

    worker_req = LocalWorkerRequest(
        url=flask_request.url,
        method=flask_request.method,
        headers=flask_request.headers,
        body_bytes=flask_request.get_data(cache=False),
    )

    with _WORKER_LOCK:
        worker_resp = asyncio.run(_WORKER.fetch(worker_req))

    body = worker_resp.body
    if isinstance(body, str):
        body = body.encode("utf-8")
    elif not isinstance(body, (bytes, bytearray)):
        body = str(body).encode("utf-8")

    return FlaskResponse(
        body,
        status=worker_resp.status,
        headers=worker_resp.headers,
    )


if __name__ == "__main__":
    host = os.environ.get("SANOVA_HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", os.environ.get("SANOVA_PORT", "5000")))
    data_info = (
        f"{_ENV.DATABASE.path} (SQLite)"
        if getattr(_ENV, "_storage_backend", "sqlite") == "sqlite"
        else f"{BASE_DIR} (*.json)"
    )
    print("=" * 64)
    print(f"  SANOVA Unified Local Server (Flask -> src/ + static/)")
    print(f"  URL       : http://{host}:{port}")
    print(f"  Data      : {data_info}")
    print(f"  Shared src: {SRC_DIR} & {STATIC_DIR}")
    print("=" * 64)
    app.run(host=host, port=port, debug=True, threaded=True)
