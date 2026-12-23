"""Normalize SANOVA catalogs; reconstruct original payload for existing APIs."""
import json
from collections import defaultdict

KEYS=("product_groups","products_catalog","combo_catalog","combos_catalog","product_import_history")
GROUP=("name","group_code","id","default_pack_size_pcs","status","note","description")
PRODUCT=("sku","name","category","group_name","group_code","unit","pack_size_pcs","min_threshold","length_cm","width_cm","height_cm","weight_g","spec","status","barcode","image_url","description","created_at","updated_at")
COMBO=("combo_code","code","sku","id","combo_id","name","combo_name","group_name","group_code","category","description","status","current_version","total_pcs_per_combo","unit","created_at","updated_at","updated_by","note")
COMP=("sku","product_sku","code","name","product_name","qty_pcs","qty","quantity","qty_per_unit","unit")
VERSION=("version","version_id","note","updated_at","updated_by","created_at","created_by","total_pcs_per_combo","status")
HISTORY=("batch_id","file_name","actor","timestamp","added","updated","skipped","result","status","note")
COMP_FIELDS=("components","items","combo_items","products","bom","ingredients")
# Columns intentionally have no type affinity: preserve original scalar JSON type.
SPECS={
 "product_groups":("group_key",GROUP,()),
 "products":("product_key",PRODUCT,("group_key",)),
 "product_combo_items":("item_key",COMP,("product_key","component_product_key","list_field")),
 "combos":("combo_key",COMBO,("source_key","group_key")),
 "combo_components":("component_key",COMP,("combo_key","component_product_key","list_field")),
 "combo_versions":("version_key",VERSION,("combo_key",)),
 "combo_version_components":("component_key",COMP,("version_key","component_product_key","list_field")),
 "product_import_history":("history_key",HISTORY,()),
}
TABLES=tuple(SPECS)
REFS={"group_key":"product_groups(group_key)","product_key":"products(product_key)","component_product_key":"products(product_key)","combo_key":"combos(combo_key)","version_key":"combo_versions(version_key)"}
NULLABLE={"group_key","component_product_key"}
def dump(v): return json.dumps(v,ensure_ascii=False,separators=(",",":"),allow_nan=False)
def schema():
 for t,(pk,fields,links) in SPECS.items():
  columns=[pk+" TEXT PRIMARY KEY NOT NULL"]
  for k in links:
   columns.append(k+" TEXT"+("" if k in NULLABLE else " NOT NULL")+(" REFERENCES "+REFS[k] if k in REFS else ""))
  columns+=["position INTEGER NOT NULL"]+[f'"{f}"' for f in fields]+["metadata_json TEXT NOT NULL"]
  yield "CREATE TABLE "+t+" ("+",".join(columns)+")"
  for k in links:
   if k in REFS or k=="source_key": yield f"CREATE INDEX cat_{t}_{k} ON {t}({k})"
 yield """CREATE VIEW product_catalog_matrix AS
 SELECT p.product_key,p.sku,p.name,p.category,p.group_name AS source_group_name,g.name AS matched_group,p.unit,p.pack_size_pcs,p.min_threshold,p.length_cm,p.width_cm,p.height_cm,p.weight_g,p.spec,p.status
 FROM products p LEFT JOIN product_groups g ON g.group_key=p.group_key"""
 yield """CREATE VIEW combo_recipe_matrix AS
 SELECT c.source_key,COALESCE(c.combo_code,c.code,c.sku,c.combo_id,c.id) AS combo_code,COALESCE(c.name,c.combo_name) AS combo_name,c.current_version,
 x.list_field,x.position,x.sku,x.product_sku,x.name AS component_name,x.qty_pcs,x.qty,x.quantity,x.qty_per_unit,p.sku AS matched_sku
 FROM combos c JOIN combo_components x ON c.combo_key=x.combo_key
 LEFT JOIN products p ON p.product_key=x.component_product_key"""
 yield """CREATE VIEW combo_version_matrix AS
 SELECT c.source_key,COALESCE(c.combo_code,c.code,c.sku,c.combo_id,c.id) AS combo_code,COALESCE(c.name,c.combo_name) AS combo_name,v.version,v.updated_at,v.updated_by,x.list_field,x.position,x.sku,x.product_sku,x.name AS component_name,x.qty_pcs,x.qty,x.quantity,x.qty_per_unit,p.sku AS matched_sku
 FROM combos c JOIN combo_versions v ON c.combo_key=v.combo_key
 LEFT JOIN combo_version_components x ON v.version_key=x.version_key
 LEFT JOIN products p ON p.product_key=x.component_product_key"""
def is_installed(c):
 return c.execute("SELECT 1 FROM sqlite_master WHERE type='view' AND name='combo_recipe_matrix'").fetchone() is not None
def source_rows(c):
 return dict(c.execute("SELECT store_key,payload FROM json_store WHERE store_key IN ("+",".join("?" for _ in KEYS)+")",KEYS))
def obj(v):
 if not isinstance(v,dict): raise ValueError("Catalog: expected object")
 return v
def items(v):
 if not isinstance(v,list): raise ValueError("Catalog: expected list")
 return v
def split(o,fields,child=()):
 obj(o);vals=[];extras={};bools=[]
 for k,v in o.items():
  if k in child:
   if v is not None and not isinstance(v,list): raise ValueError("Catalog: expected list for "+k)
   extras[k]=[] if isinstance(v,list) else None
  elif k not in fields: extras[k]=v
 for k in fields:
  v=o.get(k)
  if type(v) is bool: bools.append(k);v=int(v)
  elif v is not None and type(v) not in (int,float,str):
   # Preserve unexpected optional structured fields in metadata, not silently coerce.
   extras[k]=v;v=None
  vals.append(v)
 return vals,dump([list(o),extras,bools])
def join(meta,fields,vals):
 order,extras,bools=json.loads(meta)
 d=dict(zip(fields,vals))
 for k in bools:d[k]=bool(d[k])
 d.update(extras)
 return {k:d[k] for k in order}
def insert(c,t,key,pos,o,links=(),child=()):
 pk,fields,link_names=SPECS[t]
 vals,meta=split(o,fields,child)
 row=(key,*links,pos,*vals,meta)
 c.execute(f"INSERT INTO {t} VALUES ("+",".join("?" for _ in row)+")",row)
def read_rows(c,t,where="",params=()):
 pk,fields,links=SPECS[t]
 return [(r[0],join(r[-1],fields,r[1:-1])) for r in c.execute(f"SELECT {pk},"+",".join('"'+f+'"' for f in fields)+f",metadata_json FROM {t} "+where+" ORDER BY position",params)]
def unique_index(rows,fields):
 lookup=defaultdict(set)
 for k,o in rows:
  for f in fields:
   v=o.get(f)
   if isinstance(v,str) and v:lookup[v].add(k)
 return {v:next(iter(ks)) for v,ks in lookup.items() if len(ks)==1}
def identify(o,fields):
 for f in fields:
  v=o.get(f)
  if isinstance(v,(str,int)) and type(v) is not bool and v!="": return v
 return None
def roots(data,source,fields):
 seen=defaultdict(int)
 for pos,o in enumerate(items(data)):
  obj(o); val=identify(o,fields)
  ident=dump(val);occ=seen[ident];seen[ident]+=1
  yield dump([source,val,occ]),pos,o
def component_links(c,t,parent,record,product_map,fields):
 for f in fields:
  for pos,o in enumerate(items(record[f]) if record.get(f) is not None else []):
   obj(o); code=identify(o,("sku","product_sku","code"))
   key=dump([parent,f,pos])
   insert(c,t,key,pos,o,(parent,product_map.get(code),f))
def read_components(c,t,parent_field,parent_id,o,fields):
 for f in fields:
  if isinstance(o.get(f),list):
   o[f]=[x for _,x in read_rows(c,t,f"WHERE {parent_field}=? AND list_field=?",(parent_id,f))]
def sync(c,raw):
 if "products_catalog" not in raw: raise ValueError("Catalog: products_catalog source missing")
 values={k:items(json.loads(v)) for k,v in raw.items()}
 for t in reversed(TABLES): c.execute("DELETE FROM "+t)
 gs=list(roots(values.get("product_groups",[]),"product_groups",("id","group_code","name")))
 for key,pos,o in gs: insert(c,"product_groups",key,pos,o)
 groups=unique_index([(k,o) for k,_,o in gs],("name","group_code","id"))
 def group(o):
  # Only exact, unambiguous source group/category matching; no inference by product name.
  explicit=identify(o,("group_code","group_name","category"))
  return groups.get(explicit)
 ps=list(roots(values["products_catalog"],"products_catalog",("sku",)))
 for key,pos,o in ps: insert(c,"products",key,pos,o,(group(o),),("combo_items",))
 product_map=unique_index([(k,o) for k,_,o in ps],("sku",))
 for key,pos,o in ps: component_links(c,"product_combo_items",key,o,product_map,("combo_items",))
 for source in ("combo_catalog","combos_catalog"):
  for key,pos,o in roots(values.get(source,[]),source,("combo_code","code","sku","combo_id","id")):
   insert(c,"combos",key,pos,o,(source,group(o)),(*COMP_FIELDS,"versions"))
   component_links(c,"combo_components",key,o,product_map,COMP_FIELDS)
   for vi,version in enumerate(items(o["versions"]) if o.get("versions") is not None else []):
    obj(version);vk=dump([key,"version",vi])
    insert(c,"combo_versions",vk,vi,version,(key,),COMP_FIELDS)
    component_links(c,"combo_version_components",vk,version,product_map,COMP_FIELDS)
 for key,pos,o in roots(values.get("product_import_history",[]),"product_import_history",("batch_id","id")):
  insert(c,"product_import_history",key,pos,o)
 for k,v in values.items():
  if dump(v)!=dump(read(c,k)): raise ValueError("Catalog round-trip mismatch: "+k)
def read(c,key):
 if key=="product_groups": return [o for _,o in read_rows(c,"product_groups")]
 if key=="product_import_history": return [o for _,o in read_rows(c,"product_import_history")]
 if key=="products_catalog":
  rows=read_rows(c,"products")
  for k,o in rows: read_components(c,"product_combo_items","product_key",k,o,("combo_items",))
  return [o for _,o in rows]
 if key in ("combo_catalog","combos_catalog"):
  rows=read_rows(c,"combos","WHERE source_key=?",(key,))
  for k,o in rows:
   read_components(c,"combo_components","combo_key",k,o,COMP_FIELDS)
   if isinstance(o.get("versions"),list):
    versions=read_rows(c,"combo_versions","WHERE combo_key=?",(k,))
    for vk,v in versions:read_components(c,"combo_version_components","version_key",vk,v,COMP_FIELDS)
    o["versions"]=[v for _,v in versions]
  return [o for _,o in rows]
 raise KeyError(key)
def install(c):
 if is_installed(c):raise ValueError("Catalog Phase 4 already installed")
 for sql in schema():c.execute(sql)
 sync(c,source_rows(c))
 if c.execute("PRAGMA foreign_key_check").fetchone():raise ValueError("FK check failed")
