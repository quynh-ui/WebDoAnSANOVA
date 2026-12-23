"""Lossless storage projection for existing stocktake and closing APIs."""
import json
from catalog_sql import split, join, dump, roots, items, obj

KEYS=("stocktake_data","daily_closings")
SESSION="id warehouse_id warehouse_label count_type scope scope_type_label scope_target scope_summary assignee mode start_at end_at time_range snapshot_at snapshot_time snapshot_total_pcs counted_slots total_slots sku_count progress_pct system_pcs counted_pcs diff_pcs diff_abs_pcs status note version created_by created_at completed_at submitted_at reviewed_by reviewed_at".split()
ADJ="id session_id warehouse_id count_type scope full_scope_path sender snapshot_at sent_at total_shortage total_surplus status scope_completed has_post_count_movement explanation location product_name system_pcs counted_pcs diff_pcs version reviewed_at reviewed_by approved_at approved_by reject_reason recount_reason note".split()
BOX="id box_id box_code internal_qr barcode sku product_name name slot_code location system_pcs counted_pcs actual_pcs diff_pcs condition issue_type count_round counted_by counted_at note status".split()
LINE="id sku name product_name box_code box_id location slot_code system_pcs counted_pcs diff_pcs actual_pcs condition issue_type note".split()
EVENT="id time actor action note code type detail result status created_at reason label passed".split()
CLOSING="id date_iso date_display warehouse_id warehouse_name closed_time_display total_sku total_box opening_pcs inbound_pcs outbound_pcs adj_plus_pcs adj_minus_pcs closing_pcs available_pcs out_pcs returned_pcs capacity_pct status actor approved_by closed_by closed_at locked_snapshot can_close created_at updated_at".split()
WAREHOUSE="warehouse_id warehouse_name total_pcs available_pcs status opening_pcs inbound_pcs outbound_pcs adj_plus_pcs adj_minus_pcs closing_pcs total_box total_sku label passed actor time note".split()
SESS_LISTS=("snapshot_boxes","results","assignees","history","issues","items","scope_slots","scanned_codes")
ADJ_LISTS=("items","history","attachments","checks")
CLOSE_LISTS=("warehouses_detail","checks","history","items")
# parent links stay within the source group; unmatched original session references remain intact
SPECS={
 "stocktake_settings":("settings_key",("_seeded_once",),()),
 "stocktake_sessions":("session_key",SESSION,("settings_key TEXT NOT NULL REFERENCES stocktake_settings(settings_key)",)),
 "stocktake_adjustments":("adjustment_key",ADJ,("settings_key TEXT NOT NULL REFERENCES stocktake_settings(settings_key)","session_key TEXT REFERENCES stocktake_sessions(session_key)")),
 "stocktake_session_details":("detail_key",BOX,("session_key TEXT NOT NULL REFERENCES stocktake_sessions(session_key)","list_field TEXT NOT NULL","scalar_json TEXT")),
 "stocktake_snapshot_stock":("snapshot_key",("sku","system_pcs"),("session_key TEXT REFERENCES stocktake_sessions(session_key)","adjustment_key TEXT REFERENCES stocktake_adjustments(adjustment_key)","value_json TEXT NOT NULL")),
 "stocktake_adjustment_items":("item_key",LINE,("adjustment_key TEXT NOT NULL REFERENCES stocktake_adjustments(adjustment_key)","list_field TEXT NOT NULL","scalar_json TEXT")),
 "stocktake_adjustment_history":("event_key",EVENT,("adjustment_key TEXT NOT NULL REFERENCES stocktake_adjustments(adjustment_key)","list_field TEXT NOT NULL","scalar_json TEXT")),
 "stocktake_history":("event_key",EVENT,("settings_key TEXT NOT NULL REFERENCES stocktake_settings(settings_key)","list_field TEXT NOT NULL","scalar_json TEXT")),
 "daily_closings":("closing_key",CLOSING,()),
 "daily_closing_details":("detail_key",WAREHOUSE,("closing_key TEXT NOT NULL REFERENCES daily_closings(closing_key)","list_field TEXT NOT NULL","scalar_json TEXT"))
}
TABLES=tuple(SPECS)
def schema():
 for t,(pk,fields,links) in SPECS.items():
  extra=["CHECK ((session_key IS NOT NULL) <> (adjustment_key IS NOT NULL))"] if t=="stocktake_snapshot_stock" else []
  yield f"CREATE TABLE {t} ("+",".join([pk+" TEXT PRIMARY KEY NOT NULL",*links,"position INTEGER NOT NULL",*['"'+f+'"' for f in fields],"metadata_json TEXT NOT NULL",*extra])+")"
 for t,col in (("stocktake_sessions","id"),("stocktake_adjustments","session_key"),("stocktake_adjustments","id"),("stocktake_session_details","session_key"),("stocktake_snapshot_stock","session_key"),("stocktake_snapshot_stock","adjustment_key"),("stocktake_adjustment_items","adjustment_key"),("stocktake_adjustment_history","adjustment_key"),("stocktake_history","settings_key"),("daily_closing_details","closing_key"),("daily_closings","date_iso")):
  yield f"CREATE INDEX st8_{t}_{col} ON {t}({col})"
 yield """CREATE VIEW stocktake_session_matrix AS SELECT id AS session_id,warehouse_id,scope,count_type,scope_type_label,assignee,status,snapshot_at,snapshot_time,counted_slots,total_slots,system_pcs,counted_pcs,diff_pcs,diff_abs_pcs,version FROM stocktake_sessions"""
 yield """CREATE VIEW stocktake_box_matrix AS SELECT s.id AS session_id,s.scope,d.list_field,d.box_id,d.box_code,d.internal_qr,d.sku,d.product_name,d.slot_code,d.location,d.system_pcs,d.counted_pcs,d.diff_pcs,d.condition,d.issue_type,d.count_round,d.counted_by,d.counted_at FROM stocktake_session_details d JOIN stocktake_sessions s ON s.session_key=d.session_key WHERE d.list_field IN ('snapshot_boxes','results')"""
 yield """CREATE VIEW stocktake_adjustment_matrix AS SELECT a.id AS adjustment_id,a.session_id,a.session_key AS matched_session_key,a.scope,a.sender,a.status,a.total_shortage,a.total_surplus,a.scope_completed,a.has_post_count_movement,a.reviewed_by,a.reviewed_at,a.version,i.sku,COALESCE(i.product_name,i.name) AS product_name,i.box_code,i.location,i.system_pcs,i.counted_pcs,i.diff_pcs FROM stocktake_adjustments a LEFT JOIN stocktake_adjustment_items i ON a.adjustment_key=i.adjustment_key"""
 yield """CREATE VIEW daily_closing_matrix AS SELECT id AS closing_id,date_iso,warehouse_id,warehouse_name,opening_pcs,inbound_pcs,outbound_pcs,adj_plus_pcs,adj_minus_pcs,closing_pcs,available_pcs,out_pcs,returned_pcs,total_box,total_sku,status,locked_snapshot,actor,approved_by,closed_at FROM daily_closings"""
 yield """CREATE VIEW daily_closing_warehouse_matrix AS SELECT c.id AS closing_id,c.date_iso,c.status AS closing_status,c.locked_snapshot,d.warehouse_id,d.total_pcs,d.available_pcs,d.status FROM daily_closing_details d JOIN daily_closings c ON c.closing_key=d.closing_key WHERE d.list_field='warehouses_detail'"""
def is_installed(c):
 return c.execute("SELECT 1 FROM sqlite_master WHERE type='view' AND name='daily_closing_warehouse_matrix'").fetchone() is not None
def source_rows(c):
 return dict(c.execute("SELECT store_key,payload FROM json_store WHERE store_key IN (?,?)",KEYS))
def ins(c,t,key,pos,o,links=(),child=()):
 pk,fields,_=SPECS[t];vals,meta=split(o,fields,child)
 row=(key,*links,pos,*vals,meta)
 c.execute("INSERT INTO "+t+" VALUES ("+",".join("?" for _ in row)+")",row)
def rows(c,t,where="",params=()):
 pk,fields,_=SPECS[t]
 return [(r[0],join(r[-1],fields,r[1:-1])) for r in c.execute("SELECT "+pk+","+",".join('"'+f+'"' for f in fields)+",metadata_json FROM "+t+" "+where+" ORDER BY position",params)]
def write_list(c,t,parent,o,field):
 for i,v in enumerate(items(o[field]) if o.get(field) is not None else []):
  ins(c,t,dump([parent,field,i]),i,v if isinstance(v,dict) else {},(parent,field,None if isinstance(v,dict) else dump(v)))
def read_list(c,t,parentcol,parent,o,field):
 if not isinstance(o.get(field),list):return
 cols=SPECS[t][1]
 q=c.execute("SELECT scalar_json,"+",".join('"'+f+'"' for f in cols)+f",metadata_json FROM {t} WHERE {parentcol}=? AND list_field=? ORDER BY position",(parent,field))
 o[field]=[json.loads(r[0]) if r[0] is not None else join(r[-1],cols,r[1:-1]) for r in q]
def mask_map(o):
 if o.get("snapshot_stock_map") is None:return o
 obj(o["snapshot_stock_map"]);r=dict(o);r["snapshot_stock_map"]={};return r
def write_map(c,key,o,is_session):
 for i,(sku,v) in enumerate((o.get("snapshot_stock_map") or {}).items()):
  ins(c,"stocktake_snapshot_stock",dump([key,"snapshot",i]),i,{"sku":sku,"system_pcs":v},
      (key if is_session else None,None if is_session else key,dump(v)))
def read_map(c,key,o,col):
 if isinstance(o.get("snapshot_stock_map"),dict):
  o["snapshot_stock_map"]={r[0]:json.loads(r[1]) for r in c.execute(f"SELECT sku,value_json FROM stocktake_snapshot_stock WHERE {col}=? ORDER BY position",(key,))}
def sync(c,raw):
 if not set(KEYS)<=set(raw):raise ValueError("Stocktake: missing source stocktake_data or daily_closings")
 s=obj(json.loads(raw[KEYS[0]]));d=items(json.loads(raw[KEYS[1]]))
 for t in reversed(TABLES):c.execute("DELETE FROM "+t)
 ins(c,"stocktake_settings","settings",0,s,child=("sessions","adjustments","history"))
 session_lookup={}
 for key,pos,o in roots(items(s["sessions"]) if s.get("sessions") is not None else [],"sessions",("id",)):
  ins(c,"stocktake_sessions",key,pos,mask_map(o),("settings",),SESS_LISTS)
  session_lookup.setdefault(dump(o.get("id")),[]).append(key)
  for f in SESS_LISTS:write_list(c,"stocktake_session_details",key,o,f)
  write_map(c,key,o,True)
 for key,pos,o in roots(items(s["adjustments"]) if s.get("adjustments") is not None else [],"adjustments",("id",)):
  matches=session_lookup.get(dump(o.get("session_id")),[]) if o.get("session_id") not in (None,"") else []
  ins(c,"stocktake_adjustments",key,pos,mask_map(o),("settings",matches[0] if len(matches)==1 else None),ADJ_LISTS)
  for f in ADJ_LISTS:write_list(c,"stocktake_adjustment_items" if f=="items" else "stocktake_adjustment_history",key,o,f)
  write_map(c,key,o,False)
 write_list(c,"stocktake_history","settings",s,"history")
 for key,pos,o in roots(d,"daily_closings",("id",)):
  ins(c,"daily_closings",key,pos,o,child=CLOSE_LISTS)
  for f in CLOSE_LISTS:write_list(c,"daily_closing_details",key,o,f)
 for k,v in raw.items():
  if dump(json.loads(v))!=dump(read(c,k)):raise ValueError("Stocktake round-trip mismatch: "+k)
def read(c,k):
 if k=="stocktake_data":
  o=rows(c,"stocktake_settings")[0][1]
  if isinstance(o.get("sessions"),list):
   o["sessions"]=[]
   for key,s in rows(c,"stocktake_sessions"):
    for f in SESS_LISTS:read_list(c,"stocktake_session_details","session_key",key,s,f)
    read_map(c,key,s,"session_key");o["sessions"].append(s)
  if isinstance(o.get("adjustments"),list):
   o["adjustments"]=[]
   for key,a in rows(c,"stocktake_adjustments"):
    for f in ADJ_LISTS:read_list(c,"stocktake_adjustment_items" if f=="items" else "stocktake_adjustment_history","adjustment_key",key,a,f)
    read_map(c,key,a,"adjustment_key");o["adjustments"].append(a)
  read_list(c,"stocktake_history","settings_key","settings",o,"history")
  return o
 if k=="daily_closings":
  result=[]
  for key,o in rows(c,"daily_closings"):
   for f in CLOSE_LISTS:read_list(c,"daily_closing_details","closing_key",key,o,f)
   result.append(o)
  return result
 raise KeyError(k)
def install(c):
 if is_installed(c):raise ValueError("Phase 8 already installed")
 for sql in schema():c.execute(sql)
 sync(c,source_rows(c))
 if c.execute("PRAGMA foreign_key_check").fetchone():raise ValueError("FK check failed")
