"""Phase 6: relational picking, return, approval, and existing deduplication keys."""
import json
from catalog_sql import split,join,dump,identify,roots,obj,items

KEYS=("picking_orders","return_orders","approvals_data","staff_idempotency_keys")
PICK=("id","is_demo_seed","demo_v","order_code","platform","source_label","request_type","request_type_label","purpose","purpose_label","warehouse_id","warehouse_name","assigned_by","assignee","priority","priority_label","requested_at","deadline","status","sku","product_name","required_pcs","picked_pcs","unit_label","qty_display","picked_display","stock_held","notes","source_prepack_id","shortage_pcs","shortage_reason","reserved_pcs","consumed_pcs","current_step","discrepancy_reason","completed_at","coordinator_status","coordinator_note","created_at","updated_at","source_pick_id","picked_at","started_at","request_id","order_id","target_slot","source_location","target_location")
LINE=("item_kind","id","sku","product_name","unit","required_qty","picked_qty","pcs_per_box","pcs_per_pack","required_pcs","picked_pcs","reserved_pcs","consumed_pcs","available_pcs","status","note","shortage_pcs","combo_code","product_title")
EVENT=("id","box_id","sku","product_name","slot_code","source_location","target_location","location","pick_mode","picked_pcs","remaining_in_box","picked_at","date","time","quantity","quantity_pcs","qty","actor","staff_code","action","detail","level","status","from_status","to_status","reason","note","code","order_code","order_id","required_qty","picked_qty","pcs","returned_pcs","actual_pcs","batch_code","warehouse_id","internal_qr","barcode","label","passed","name","file_name","url","quantity_before","quantity_after")
RETURN=("id","out_order_id","source_pick_id","sku","product_name","source_out_pcs","consumed_pcs","return_qty","returned_pcs","source_box_id","source_shelf_code","reason","assignee","status","created_at","is_demo_seed","demo_v","return_type","return_type_label","expected_pcs","actual_pcs","condition","condition_label","original_box_id","new_box_id","parent_box_id","use_existing_box","target_slot","notes","current_step","completed_at","restocked_to_available","warehouse_id","warehouse_name","requested_at","assigned_by","order_code","priority","received_at","return_id")
APPROVAL=("id","category","category_label","warehouse_id","warehouse_label","partner","order_or_po","doc_ref","vehicle_code","qty_primary","total_boxes","total_pcs","sender","receiver","receiver_staff","putaway_staff","sent_at","deadline","priority","status","inbound_stage","discrepancy_status","discrepancy_resolved","doc_status","notes","note","stock_applied","version","target_slot","reviewed_by","reviewed_at","reject_reason","processed_at","processed_by","discrepancy_reason","need_info_note","is_demo_seed","actual_handover_pcs","package_count","packing_status")
APP_DETAIL=EVENT+tuple(f for f in ("qty_expected","qty_packed","qty_actual","pack_spec","pcs_per_box","expected_boxes","expected_pcs","received_boxes","received_pcs","damaged_boxes","shortage_pcs","surplus_pcs","suggested_location","box_status","attachment_id","file_url","size","mime_type") if f not in EVENT)
PICK_ARRAYS=("items","picked_boxes","transactions","feedback_history","history","linked_order_codes","linked_orders","scanned_box_ids","scanned_codes","return_refs","out_refs","attachments","boxes")
LINE_ARRAYS=("linked_orders","linked_order_codes","picked_boxes","transactions","history","scanned_box_ids","scanned_codes")
RETURN_ARRAYS=("items","transactions","boxes","returned_boxes","history","feedback_history","attachments","scan_history","scanned_codes")
APP_GROUPS=("pending_tickets","processed_tickets","tickets")
APP_ARRAYS=("items","boxes","checks","history","attachments","feedback_history")
SPECS={
 "picking_orders":("pick_key",PICK,()),
 "picking_order_items":("line_key",LINE,("pick_key TEXT NOT NULL REFERENCES picking_orders(pick_key)",)),
 "picking_order_details":("detail_key",EVENT,("pick_key TEXT NOT NULL REFERENCES picking_orders(pick_key)","line_key TEXT REFERENCES picking_order_items(line_key)","list_field TEXT NOT NULL","scalar_json TEXT")),
 "return_orders":("return_key",RETURN,()),
 "return_order_details":("detail_key",EVENT,("return_key TEXT NOT NULL REFERENCES return_orders(return_key)","list_field TEXT NOT NULL","scalar_json TEXT")),
 "approval_tickets":("approval_key",APPROVAL,("source_group TEXT NOT NULL",)),
 "approval_ticket_details":("detail_key",APP_DETAIL,("approval_key TEXT NOT NULL REFERENCES approval_tickets(approval_key)","list_field TEXT NOT NULL","scalar_json TEXT")),
 "approval_settings":("settings_key",("is_demo_seed","demo_seed_version"),()),
}
TABLES=tuple(SPECS)+("staff_idempotency_keys",)
def schema():
 for t,(pk,fields,links) in SPECS.items():
  yield f"CREATE TABLE {t} ("+",".join([pk+" TEXT PRIMARY KEY NOT NULL",*links,"position INTEGER NOT NULL",*['"'+f+'"' for f in fields],"metadata_json TEXT NOT NULL"])+")"
 yield "CREATE TABLE staff_idempotency_keys (key_row TEXT PRIMARY KEY NOT NULL,position INTEGER NOT NULL,idempotency_key TEXT NOT NULL)"
 for t,col in (("picking_order_items","pick_key"),("picking_order_details","pick_key"),("picking_order_details","line_key"),("return_order_details","return_key"),("approval_ticket_details","approval_key"),("approval_tickets","source_group"),("picking_orders","id"),("return_orders","out_order_id"),("staff_idempotency_keys","idempotency_key")):
  yield f"CREATE INDEX ord_{t}_{col} ON {t}({col})"
 yield """CREATE VIEW picking_order_matrix AS
 SELECT p.id AS picking_id,p.order_code,p.warehouse_id,p.assignee,p.status,p.request_type,p.purpose,p.required_pcs AS order_required_pcs,p.picked_pcs AS order_picked_pcs,p.reserved_pcs,p.consumed_pcs,i.item_kind,COALESCE(i.sku,p.sku) AS sku,COALESCE(i.product_name,p.product_name) AS product_name,i.unit,i.required_qty,i.picked_qty,i.pcs_per_box,i.pcs_per_pack
 FROM picking_orders p LEFT JOIN picking_order_items i ON p.pick_key=i.pick_key"""
 yield """CREATE VIEW picking_box_trace AS
 SELECT p.id AS picking_id,d.list_field,d.box_id,d.sku,d.slot_code,d.pick_mode,d.picked_pcs,d.remaining_in_box,d.picked_at,d.date,d.time
 FROM picking_order_details d JOIN picking_orders p ON p.pick_key=d.pick_key
 WHERE d.list_field IN ('picked_boxes','transactions','boxes')"""
 yield """CREATE VIEW return_order_matrix AS
 SELECT r.id AS return_id,r.out_order_id,r.source_pick_id,r.sku,r.product_name,r.status,r.source_box_id,r.original_box_id,r.parent_box_id,r.new_box_id,r.target_slot,r.expected_pcs,r.actual_pcs,r.return_qty,r.returned_pcs,r.condition,r.restocked_to_available,
 (SELECT CASE WHEN COUNT(*)=1 THEN MIN(p.pick_key) END FROM picking_orders p WHERE p.id=COALESCE(NULLIF(r.out_order_id,''),NULLIF(r.source_pick_id,''))) AS matched_pick_key
 FROM return_orders r"""
 yield """CREATE VIEW approval_ticket_matrix AS
 SELECT a.source_group,a.id,a.category,a.category_label,a.warehouse_id,a.sender,a.status,a.total_boxes,a.total_pcs,a.stock_applied,a.version,a.sent_at,a.reviewed_at
 FROM approval_tickets a"""
def is_installed(c):
 return c.execute("SELECT 1 FROM sqlite_master WHERE type='view' AND name='picking_order_matrix'").fetchone() is not None
def source_rows(c):
 return dict(c.execute("SELECT store_key,payload FROM json_store WHERE store_key IN ("+",".join("?" for _ in KEYS)+")",KEYS))
def ins(c,t,key,pos,o,links=(),child=()):
 pk,fields,_=SPECS[t];vals,meta=split(o,fields,child)
 row=(key,*links,pos,*vals,meta)
 c.execute("INSERT INTO "+t+" VALUES ("+",".join("?" for _ in row)+")",row)
def rows(c,t,where="",params=()):
 pk,fields,_=SPECS[t]
 return [(r[0],join(r[-1],fields,r[1:-1])) for r in c.execute(f"SELECT {pk},"+",".join('"'+f+'"' for f in fields)+f",metadata_json FROM {t} "+where+" ORDER BY position",params)]
def arr(o,k):
 return items(o[k]) if o.get(k) is not None else []
def detail_write(c,t,parent_key,o,fields,links):
 for f in fields:
  for i,v in enumerate(arr(o,f)):
   scalar=None if isinstance(v,dict) else dump(v)
   ins(c,t,dump([parent_key,f,i]),i,v if isinstance(v,dict) else {},(*links,f,scalar))
def detail_read(c,t,o,where,params,fields):
 columns=SPECS[t][1]
 for f in fields:
  if isinstance(o.get(f),list):
   q=c.execute("SELECT scalar_json,"+",".join('"'+x+'"' for x in columns)+f",metadata_json FROM {t} WHERE "+where+" AND list_field=? ORDER BY position",(*params,f))
   o[f]=[json.loads(r[0]) if r[0] is not None else join(r[-1],columns,r[1:-1]) for r in q]
def sync(c,raw):
 if not {"picking_orders","return_orders"}<=set(raw):raise ValueError("Orders: required picking/return source missing")
 d={k:json.loads(v) for k,v in raw.items()}
 for t in ("staff_idempotency_keys","approval_ticket_details","approval_tickets","approval_settings","return_order_details","return_orders","picking_order_details","picking_order_items","picking_orders"):
  c.execute("DELETE FROM "+t)
 for key,pos,o in roots(items(d["picking_orders"]),"picking_orders",("id","order_id")):
  ins(c,"picking_orders",key,pos,o,child=PICK_ARRAYS)
  for i,line in enumerate(arr(o,"items")):
   lk=dump([key,"item",i]);ins(c,"picking_order_items",lk,i,obj(line),(key,),LINE_ARRAYS)
   detail_write(c,"picking_order_details",lk,line,LINE_ARRAYS,(key,lk))
  detail_write(c,"picking_order_details",key,o,tuple(x for x in PICK_ARRAYS if x!="items"),(key,None))
 for key,pos,o in roots(items(d["return_orders"]),"return_orders",("id","return_id")):
  ins(c,"return_orders",key,pos,o,child=RETURN_ARRAYS)
  detail_write(c,"return_order_details",key,o,RETURN_ARRAYS,(key,))
 if "approvals_data" in d:
  a=obj(d["approvals_data"]);ins(c,"approval_settings","settings",0,a,child=APP_GROUPS)
  for f in APP_GROUPS:
   for key,pos,o in roots(arr(a,f),f,("id",)):
    ins(c,"approval_tickets",key,pos,o,(f,),APP_ARRAYS)
    detail_write(c,"approval_ticket_details",key,o,APP_ARRAYS,(key,))
 if "staff_idempotency_keys" in d:
  for i,k in enumerate(items(d["staff_idempotency_keys"])):
   if not isinstance(k,str):raise ValueError("Idempotency key must be a string")
   c.execute("INSERT INTO staff_idempotency_keys VALUES (?,?,?)",(dump([i]),i,k))
 for k,v in d.items():
  if dump(v)!=dump(read(c,k)):raise ValueError("Orders round-trip mismatch: "+k)
def read(c,k):
 if k=="picking_orders":
  result=[]
  for pk,o in rows(c,"picking_orders"):
   if isinstance(o.get("items"),list):
    lines=[]
    for lk,line in rows(c,"picking_order_items","WHERE pick_key=?",(pk,)):
     detail_read(c,"picking_order_details",line,"pick_key=? AND line_key=?",(pk,lk),LINE_ARRAYS);lines.append(line)
    o["items"]=lines
   detail_read(c,"picking_order_details",o,"pick_key=? AND line_key IS NULL",(pk,),tuple(x for x in PICK_ARRAYS if x!="items"))
   result.append(o)
  return result
 if k=="return_orders":
  result=[]
  for pk,o in rows(c,"return_orders"):
   detail_read(c,"return_order_details",o,"return_key=?",(pk,),RETURN_ARRAYS);result.append(o)
  return result
 if k=="approvals_data":
  a=rows(c,"approval_settings")[0][1]
  for f in APP_GROUPS:
   if isinstance(a.get(f),list):
    result=[]
    for pk,o in rows(c,"approval_tickets","WHERE source_group=?",(f,)):
     detail_read(c,"approval_ticket_details",o,"approval_key=?",(pk,),APP_ARRAYS);result.append(o)
    a[f]=result
  return a
 if k=="staff_idempotency_keys":
  return [r[0] for r in c.execute("SELECT idempotency_key FROM staff_idempotency_keys ORDER BY position")]
 raise KeyError(k)
def install(c):
 if is_installed(c):raise ValueError("Phase 6 already installed")
 for sql in schema():c.execute(sql)
 sync(c,source_rows(c))
 if c.execute("PRAGMA foreign_key_check").fetchone():raise ValueError("FK check failed")
