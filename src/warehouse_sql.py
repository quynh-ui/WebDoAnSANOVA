"""Local normalized warehouse_config with lossless legacy payload bridge."""
import json
from collections import defaultdict

KEYS=("warehouse_config",)
# table, key, parent key, legacy child list, legacy code, scalar columns
LEVELS=(
 ("warehouses","warehouse_key",None,"zones","warehouse_id",("warehouse_id","warehouse_name")),
 ("warehouse_zones","zone_key","warehouse_key","racks","zone_id",("zone_id","zone_name","zone_type","zone_subtitle","storage_unit")),
 ("racks","rack_key","zone_key","floors","rack_id",("rack_id","rack_subtitle")),
 ("floors","floor_key","rack_key","slots","floor_no",("floor_no",)),
 ("locations","location_key","floor_key",None,"slot_code",("slot_code","status","storage_unit","current_boxes","max_boxes","current_weight","max_weight","length_cm","width_cm","height_cm","warn_threshold_pct","combo_code","combo_name","opening_packs","packed_today_packs","reserved_packs","lock_reason")),
)
RULES=("max_boxes","max_weight_kg","length_cm","width_cm","height_cm","warn_threshold_pct")
TEXT_FIELDS={"warehouse_id","warehouse_name","zone_id","zone_name","zone_type","zone_subtitle","storage_unit","rack_id","rack_subtitle","floor_no","slot_code","status","combo_code","combo_name","lock_reason"}
def dump(x):
 return json.dumps(x,ensure_ascii=False,separators=(",",":"),allow_nan=False)
def mapping(x):
 if not isinstance(x,dict): raise ValueError("warehouse_config: expected object")
 return x
def columns(fields):
 # No affinity on numeric fields: retain integer/float types exactly.
 return ",".join(f'"{f}"'+(" TEXT" if f in TEXT_FIELDS else "") for f in fields)
def schema():
 for i,(table,pk,parent,child,code,fields) in enumerate(LEVELS):
  ref=f', {parent} TEXT NOT NULL REFERENCES {LEVELS[i-1][0]}({parent})' if parent else ""
  yield f"CREATE TABLE {table} ({pk} TEXT PRIMARY KEY NOT NULL{ref}, position INTEGER NOT NULL,{columns(fields)},metadata_json TEXT NOT NULL)"
  if parent: yield f"CREATE INDEX wh_{table}_parent ON {table}({parent},position)"
 yield f"CREATE TABLE warehouse_settings (settings_id INTEGER PRIMARY KEY CHECK(settings_id=1),{columns(RULES)},rules_metadata_json TEXT,config_metadata_json TEXT NOT NULL)"
 yield """CREATE VIEW warehouse_location_matrix AS
 SELECT w.warehouse_id,w.warehouse_name,z.zone_id,z.zone_name,z.zone_type,r.rack_id,f.floor_no,l.slot_code,l.status,l.storage_unit,l.current_boxes,l.max_boxes,l.current_weight,l.max_weight,l.length_cm,l.width_cm,l.height_cm,l.warn_threshold_pct,l.combo_code,l.combo_name,l.opening_packs,l.packed_today_packs,l.reserved_packs,l.lock_reason
 FROM locations l JOIN floors f ON f.floor_key=l.floor_key
 JOIN racks r ON r.rack_key=f.rack_key JOIN warehouse_zones z ON z.zone_key=r.zone_key
 JOIN warehouses w ON w.warehouse_key=z.warehouse_key"""
def is_installed(c):
 return c.execute("SELECT 1 FROM sqlite_master WHERE type='view' AND name='warehouse_location_matrix'").fetchone() is not None
def source_rows(c):
 return dict(c.execute("SELECT store_key,payload FROM json_store WHERE store_key='warehouse_config'"))
def split(obj,fields,children=()):
 # Unknown fields and field order only; child lists are not copied into metadata.
 obj=mapping(obj)
 vals=[]
 for f in fields:
  v=obj.get(f)
  if v is not None and (type(v) not in (str,int,float) or (f in TEXT_FIELDS and not isinstance(v,str))):
   raise ValueError("warehouse_config: unsupported scalar "+f)
  vals.append(v)
 extras={k:([] if k in children and isinstance(v,list) else None if k in children and isinstance(v,dict) else v) for k,v in obj.items() if k not in fields}
 return vals,dump([list(obj),extras])
def join(meta,fields,vals):
 order,extras=json.loads(meta)
 actual=dict(zip(fields,vals));actual.update(extras)
 return {k:actual[k] for k in order}
def children(obj,name):
 if name not in obj or obj[name] is None: return []
 if not isinstance(obj[name],list): raise ValueError("warehouse_config: expected list "+name)
 return obj[name]
def insert_nodes(c,level,items,parent_path):
 table,pk,parent,child,code,fields=LEVELS[level]
 occurrences=defaultdict(int)
 for pos,obj in enumerate(items):
  mapping(obj)
  val=obj.get(code)
  if not isinstance(val,str) or not val.strip(): raise ValueError("warehouse_config: missing or invalid "+code)
  occ=occurrences[val];occurrences[val]+=1
  path=parent_path+[[val,occ]]
  key=dump(path)
  vals,meta=split(obj,fields,(child,) if child else ())
  row=[key]+([dump(parent_path)] if parent else [])+[pos]+vals+[meta]
  c.execute(f"INSERT INTO {table} VALUES ({','.join('?' for _ in row)})",row)
  if child: insert_nodes(c,level+1,children(obj,child),path)
def read_nodes(c,level,parent_value=None):
 table,pk,parent,child,code,fields=LEVELS[level]
 where=f" WHERE {parent}=?" if parent else ""
 rows=c.execute(f'SELECT {pk},'+','.join(fields)+f",metadata_json FROM {table}"+where+" ORDER BY position",(parent_value,) if parent else ()).fetchall()
 result=[]
 for row in rows:
  obj=join(row[-1],fields,row[1:-1])
  if child and isinstance(obj.get(child),list): obj[child]=read_nodes(c,level+1,row[0])
  result.append(obj)
 return result
def sync(c,raw):
 if set(raw)!=set(KEYS): raise ValueError("warehouse_config source missing")
 cfg=mapping(json.loads(raw[KEYS[0]]))
 if "warehouses" not in cfg or not isinstance(cfg["warehouses"],list): raise ValueError("warehouse_config: warehouses missing or invalid")
 rule=cfg.get("default_rules")
 if rule is None: vals,meta=[None]*len(RULES),None
 else: vals,meta=split(rule,RULES)
 _,config_meta=split(cfg,(),("warehouses","default_rules"))
 for table,*_ in reversed(LEVELS): c.execute("DELETE FROM "+table)
 c.execute("DELETE FROM warehouse_settings")
 c.execute("INSERT INTO warehouse_settings VALUES ("+",".join("?" for _ in range(len(RULES)+3))+")",(1,*vals,meta,config_meta))
 insert_nodes(c,0,cfg["warehouses"],[])
 if dump(cfg)!=dump(read(c,KEYS[0])): raise ValueError("warehouse_config: round-trip mismatch")
def read(c,key):
 if key not in KEYS: raise KeyError(key)
 row=c.execute("SELECT "+",".join(RULES)+",rules_metadata_json,config_metadata_json FROM warehouse_settings WHERE settings_id=1").fetchone()
 if row is None: raise ValueError("warehouse_settings missing")
 obj=join(row[-1],(),())
 if row[-2] is not None: obj["default_rules"]=join(row[-2],RULES,row[:-2])
 obj["warehouses"]=read_nodes(c,0)
 return obj
def install(c):
 if is_installed(c): raise ValueError("Warehouse Phase 3 already installed")
 for sql in schema(): c.execute(sql)
 sync(c,source_rows(c))
 if c.execute("PRAGMA foreign_key_check").fetchone(): raise ValueError("Foreign key check failed")
