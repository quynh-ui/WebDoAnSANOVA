"""Relational RBAC storage; preserve the historic application payload contract."""
import json

KEYS = ("users", "roles")
ALIASES = {
    "Quản trị viên": "ADMIN", "Quản trị viên (Admin)": "ADMIN",
    "Quản lý kho": "WAREHOUSE_MANAGER", "Quản lý kho (Manager)": "WAREHOUSE_MANAGER",
    "Nhân viên kho": "WAREHOUSE_STAFF", "Nhân viên kho (Staff)": "WAREHOUSE_STAFF",
    "Điều phối / Kế toán kho": "COORDINATOR", "Điều phối / Kế toán": "COORDINATOR",
}
ROLE_FIELDS = ("name", "status", "data_scope", "is_system")
USER_FIELDS = ("name", "staff_code", "status", "scope", "role", "role_code", "email", "password")
SCHEMA = (
"""CREATE TABLE sanova_rbac_roles (
 role_id TEXT PRIMARY KEY NOT NULL, name TEXT, status TEXT, data_scope TEXT,
 is_system INTEGER, position INTEGER NOT NULL, metadata_json TEXT NOT NULL,
 permission_layout_json TEXT NOT NULL
)""",
"""CREATE TABLE sanova_rbac_users (
 username TEXT PRIMARY KEY NOT NULL, role_id TEXT REFERENCES sanova_rbac_roles(role_id),
 name TEXT, staff_code TEXT, status TEXT, scope TEXT, role TEXT,
 role_code TEXT, email TEXT, password TEXT, position INTEGER NOT NULL,
 metadata_json TEXT NOT NULL
)""",
"""CREATE TABLE sanova_rbac_permissions (
 permission_id INTEGER PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('matrix','detail')),
 group_code TEXT NOT NULL, action_code TEXT NOT NULL,
 UNIQUE(kind,group_code,action_code)
)""",
"""CREATE TABLE sanova_rbac_role_permissions (
 role_id TEXT NOT NULL REFERENCES sanova_rbac_roles(role_id),
 permission_id INTEGER NOT NULL REFERENCES sanova_rbac_permissions(permission_id),
 position INTEGER NOT NULL, allowed INTEGER NOT NULL CHECK(allowed IN (0,1)),
 PRIMARY KEY(role_id,permission_id,position)
)""",
"CREATE INDEX sanova_rbac_users_role_idx ON sanova_rbac_users(role_id)",
"CREATE INDEX sanova_rbac_rp_permission_idx ON sanova_rbac_role_permissions(permission_id)",
"""CREATE VIEW sanova_rbac_user_roles AS
 SELECT u.username,u.staff_code,u.name,u.status,u.scope,u.role_id,r.name AS role_name
 FROM sanova_rbac_users u LEFT JOIN sanova_rbac_roles r ON r.role_id=u.role_id""",
"""CREATE VIEW sanova_rbac_permission_matrix AS
 SELECT r.role_id,r.name AS role_name,p.kind,p.group_code,p.action_code,
 rp.allowed AS stored_allowed,
 CASE WHEN r.role_id='ADMIN' AND p.kind='matrix' THEN 1
 ELSE rp.allowed END AS allowed_with_admin_override
 FROM sanova_rbac_role_permissions rp JOIN sanova_rbac_roles r ON r.role_id=rp.role_id
 JOIN sanova_rbac_permissions p ON p.permission_id=rp.permission_id""",
)

def dump(v):
    return json.dumps(v, ensure_ascii=False, separators=(",", ":"), allow_nan=False)

def is_installed(c):
    return c.execute("SELECT 1 FROM sqlite_master WHERE type='view' AND name='sanova_rbac_permission_matrix'").fetchone() is not None

def source_rows(c):
    return dict(c.execute("SELECT store_key,payload FROM json_store WHERE store_key IN ('users','roles')"))

def _mapping(v):
    if not isinstance(v, dict):
        raise ValueError("RBAC: expected object")
    return v

def split_fields(obj, fields):
    # Metadata retains unknown keys and presence/order, not the normalized field values.
    return [obj.get(f) for f in fields], dump([list(obj), {k:v for k,v in obj.items() if k not in fields}])

def join_fields(meta, fields, vals):
    order, result = json.loads(meta)
    values = dict(zip(fields, vals))
    for k in order:
        if k in values:
            result[k] = values[k]
    return {k:result[k] for k in order}

def resolve_role(user, roles):
    code = user.get("role_code")
    if code in roles:
        return code
    label = user.get("role")
    alias = ALIASES.get(label)
    if alias in roles:
        return alias
    matches = [k for k,v in roles.items() if label and label in (v.get("name"),v.get("role_name"))]
    return matches[0] if len(matches)==1 else None

def sync(c, raw):
    if set(raw) != set(KEYS):
        raise ValueError("RBAC: users/roles source missing; no partial migration")
    users, roles = (_mapping(json.loads(raw[k])) for k in KEYS)
    for tbl in ("sanova_rbac_users","sanova_rbac_role_permissions","sanova_rbac_permissions","sanova_rbac_roles"):
        c.execute("DELETE FROM "+tbl)
    perm_ids = {}
    for i,(code,obj) in enumerate(roles.items()):
        obj = _mapping(obj)
        layout = {}
        clean = dict(obj)
        for field, kind in (("permissions","matrix"),("detail_permissions","detail")):
            if field not in obj:
                continue
            groups = obj[field]
            if groups is None:
                layout[field] = None
                continue
            layout[field] = list(_mapping(groups))
            clean[field] = None  # placeholder records original key order only
        vals, meta = split_fields(clean, ROLE_FIELDS)
        c.execute("INSERT INTO sanova_rbac_roles VALUES (?,?,?,?,?,?,?,?)",(code,*vals,i,meta,dump(layout)))
        for field, kind in (("permissions","matrix"),("detail_permissions","detail")):
            for group, actions in (obj.get(field) or {}).items():
                if kind == "matrix":
                    pairs = list(_mapping(actions).items())
                    if any(type(v) is not bool for _,v in pairs):
                        raise ValueError("RBAC: non-boolean matrix permission")
                else:
                    if not isinstance(actions,list) or any(not isinstance(a,str) for a in actions):
                        raise ValueError("RBAC: invalid detail permission list")
                    pairs = [(a,True) for a in actions]
                for ordinal,(action,allowed) in enumerate(pairs):
                    pkey = (kind,group,action)
                    if pkey not in perm_ids:
                        cur = c.execute("INSERT INTO sanova_rbac_permissions(kind,group_code,action_code) VALUES (?,?,?)",pkey)
                        perm_ids[pkey] = cur.lastrowid
                    c.execute("INSERT INTO sanova_rbac_role_permissions VALUES (?,?,?,?)",(code,perm_ids[pkey],ordinal,int(allowed)))
    for i,(username,obj) in enumerate(users.items()):
        obj = _mapping(obj)
        role = resolve_role(obj,roles)
        vals, meta = split_fields(obj,USER_FIELDS)
        c.execute("INSERT INTO sanova_rbac_users VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",(username,role,*vals,i,meta))
    # Fail closed rather than silently altering an unexpected source representation.
    for key in KEYS:
        if dump(json.loads(raw[key])) != dump(read(c,key)):
            raise ValueError("RBAC: round-trip mismatch for "+key)

def read(c,key):
    if key=="users":
        return {r[0]:join_fields(r[-1],USER_FIELDS,r[1:-1]) for r in c.execute(
            "SELECT username,"+",".join(USER_FIELDS)+",metadata_json FROM sanova_rbac_users ORDER BY position")}
    if key!="roles":
        raise KeyError(key)
    result={}
    for r in c.execute("SELECT role_id,"+",".join(ROLE_FIELDS)+",metadata_json,permission_layout_json FROM sanova_rbac_roles ORDER BY position"):
        vals=list(r[1:-2])
        if vals[3] is not None:
            vals[3]=bool(vals[3])
        obj=join_fields(r[-2],ROLE_FIELDS,vals)
        layout=json.loads(r[-1])
        for field,groups in layout.items():
            if groups is None:
                obj[field]=None
                continue
            kind="matrix" if field=="permissions" else "detail"
            obj[field]={g:({} if kind=="matrix" else []) for g in groups}
            for g,a,allowed in c.execute("""SELECT p.group_code,p.action_code,rp.allowed
                 FROM sanova_rbac_role_permissions rp JOIN sanova_rbac_permissions p USING(permission_id)
                 WHERE rp.role_id=? AND p.kind=? ORDER BY rp.position""",(r[0],kind)):
                if kind=="matrix":
                    obj[field][g][a]=bool(allowed)
                else:
                    if allowed: obj[field][g].append(a)
        result[r[0]]=obj
    return result

def install(c):
    if is_installed(c):
        raise ValueError("RBAC already installed")
    raw=source_rows(c)
    for sql in SCHEMA: c.execute(sql)
    sync(c,raw)
    if c.execute("PRAGMA foreign_key_check").fetchone():
        raise ValueError("Foreign key check failed")
