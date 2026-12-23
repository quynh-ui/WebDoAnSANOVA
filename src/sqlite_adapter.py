"""Local D1-compatible SQLite binding. No fallback to mutable JSON files."""
import sqlite3
import re
import rbac_sql
import warehouse_sql
import catalog_sql
import inventory_sql
import orders_sql
import fulfillment_sql
import stocktake_sql
import reconciliation_sql
import operations_sql
from pathlib import Path

class D1Row(dict):
    def __getattr__(self, key):
        try: return self[key]
        except KeyError as exc: raise AttributeError(key) from exc
    def to_py(self): return dict(self)

class D1Result(dict):
    def __init__(self, rows=(), changes=0, last_row_id=None):
        super().__init__(success=True, results=[D1Row(dict(r)) for r in rows],
                         meta=D1Row(changes=changes, last_row_id=last_row_id))
    def __getattr__(self, key):
        try: return self[key]
        except KeyError as exc: raise AttributeError(key) from exc
    def to_py(self): return dict(self)

class SQLiteStatement:
    def __init__(self, db, sql, params=()):
        self.db, self.sql, self.params = db, sql, tuple(params)
    def bind(self, *params): return SQLiteStatement(self.db, self.sql, params)
    async def run(self): return self.db.execute(self)
    async def all(self): return self.db.execute(self)
    async def first(self, column=None):
        rows = self.db.execute(self).results
        if not rows: return None
        return rows[0] if column is None else rows[0][column]
    async def raw(self, options=None):
        return [list(row.values()) for row in self.db.execute(self).results]

class SQLiteDatabase:
    _handles_relational_sync = True

    def __init__(self, path):
        self.path = Path(path).resolve()
        if not self.path.is_file():
            raise FileNotFoundError(f"SQLite chưa được migration: {self.path}")
        c = self.connect()
        try:
            if c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='json_store'").fetchone() is None:
                raise ValueError("SQLite không có bảng tương thích json_store.")
        finally:
            c.close()
    def connect(self):
        # mode=rw prevents silently creating an empty database at a wrong path.
        c = sqlite3.connect(self.path.as_uri()+"?mode=rw", uri=True, timeout=30)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA busy_timeout=30000")
        return c
    def prepare(self, sql): return SQLiteStatement(self, sql)
    @staticmethod
    def _execute(conn, stmt):
        sql = " ".join(stmt.sql.lower().split()).rstrip(";")
        modules = [m for m in (rbac_sql, warehouse_sql, catalog_sql, inventory_sql, orders_sql, fulfillment_sql, stocktake_sql, reconciliation_sql, operations_sql) if "json_store" in sql and m.is_installed(conn)]
        mutation = bool(modules) and bool(re.match(r"^(insert|replace|update|delete)\b", sql))
        before = {m:m.source_rows(conn) for m in modules} if mutation else {}
        cur = conn.execute(stmt.sql, stmt.params)
        rows = [dict(r) for r in cur.fetchall()] if cur.description else []
        changes, last_id = max(cur.rowcount,0), cur.lastrowid
        if mutation:
            for m in modules:
                after = m.source_rows(conn)
                if before[m] != after:
                    m.sync(conn, after)
        for m in modules:
            if sql == "select payload from json_store where store_key = ? limit 1":
                if rows and stmt.params[0] in m.KEYS:
                    rows[0]["payload"] = m.dump(m.read(conn, stmt.params[0]))
            elif sql == "select store_key, payload from json_store":
                for row in rows:
                    if row["store_key"] in m.KEYS:
                        row["payload"] = m.dump(m.read(conn,row["store_key"]))
        return D1Result(rows, changes, last_id)
    def execute(self, stmt):
        c = self.connect()
        try:
            with c:
                sql = stmt.sql.lstrip().lower()
                c.execute("BEGIN" if sql.startswith("select") else "BEGIN IMMEDIATE")
                return self._execute(c, stmt)
        finally:
            c.close()
    async def batch(self, statements):
        c = self.connect()
        try:
            with c:
                c.execute("BEGIN IMMEDIATE")
                results=[]
                for stmt in statements:
                    if stmt.db is not self: raise ValueError("Wrong database binding")
                    results.append(self._execute(c, stmt))
                return results
        finally:
            c.close()
