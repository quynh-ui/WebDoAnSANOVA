"""Normalize stored Box, inbound detail, registry, scans and inventory payloads."""
import json
from collections import defaultdict
# Reuse lossless scalar/metadata codec used by Phase 4.
from catalog_sql import split,join,dump,identify,roots,obj,items

KEYS=("warehouse_data","inbound_receipts","box_id_registry","scan_history","staff_scan_history")
RECEIPT=("id","warehouse_id","warehouse_name","vehicle_code","supplier","doc_ref","created_at","assignee","status","notes","discrepancy_reason","slot_qr_verified","suggested_slot","submitted_at","is_demo_seed","approved_at","approved_by","received_at","completed_at")
LINE=("sku","product_name","group_key","pcs_per_box","expected_boxes","expected_pcs","received_boxes","received_pcs","damaged_boxes","damaged_pcs","passed_pcs","diff_pcs","note","batch_code","lot_code","expiry_date","unit")
BOX=("box_id","internal_qr","barcode","qr_payload","sku","product_name","quantity","dimensions","weight","receipt_id","box_status","suggested_slot","shelf_position_id","slot_code","location","warehouse_id","batch_code","lot_code","expiry_date","printed","print_count","print_confirmed","printed_at","print_sent","print_sent_at","stored_at","scanned_at","status","quantity_pcs","pcs_per_box","remaining_pcs","unit")
STOCK=("sku","name","product_name","warehouse_id","location","slot_code","batch_code","unit","pack_ratio","pack_size_pcs","box_count","total_pcs","available_pcs","on_shelf","off_shelf_processing","returned_pending","total_system","min_threshold","off_shelf","returned","out_pcs","returned_pcs","reserved_pcs","note","is_demo_seed","status")
QUEUE=("id","type","priority","sku","product_name","batch_code","source_location","source_current_qty","target_location","location","created_by","created_by_role","created_at","wait_time_text","is_overdue","unit_raw","diff_raw","pack_ratio","diff_pcs","theoretical_pcs","counted_pcs","reason","evidence_doc","history_flow","status")
MOVE=("id","type","sku","product_name","box_id","quantity","quantity_pcs","qty","pcs","source_location","target_location","location","warehouse_id","created_at","timestamp","time","actor","staff_code","receipt_id","order_id","status","reason","note")
SCAN=("id","time","code","code_type","type_label","summary","found","staff_code","staff_name","product","quantity","slot","receipt_id","status_label","status_type","actor","warehouse_id","box_id","internal_qr","barcode","timestamp")
SUMMARY=("confirmed_inbound_pcs","confirmed_inbound_tickets","recorded_outbound_pcs","recorded_outbound_orders","discrepancy_orders","pending_outbound_orders","rollover_orders_allowed")
ROOT_FIELDS=("total_boxes","box_capacity","is_demo_seed")
TRANSFER=("ticket_id","id","type","sku","batch_code","source","target","source_location","target_location","diff_pcs","quantity","quantity_pcs","created_by","approved_by","approved_at","created_at","status","decision","note","warehouse_id","box_id")
WH_CHILDREN=("inventory","items","stocks","boxes","movements","pending_queue","operations_summary")
TABLES=("inbound_receipts","inbound_receipt_items","boxes","stock_balances","stock_pending_queue","stock_movements","stock_operations_summary","stock_storage_settings","box_registry_codes","box_registry_settings","box_scan_history")
# Only FK within this phase; product/location joins are read-only views to avoid
# breaking earlier adapters that rebuild their own tables on legacy writes.
SPECS={
 "inbound_receipts":("receipt_key",RECEIPT,()),
 "inbound_receipt_items":("line_key",LINE,("receipt_key TEXT NOT NULL REFERENCES inbound_receipts(receipt_key)",)),
 "boxes":("box_key",BOX,("source_key TEXT NOT NULL","receipt_key TEXT REFERENCES inbound_receipts(receipt_key)")),
 "stock_balances":("balance_key",STOCK,("source_kind TEXT NOT NULL","map_key TEXT","scalar_json TEXT")),
 "stock_pending_queue":("queue_key",QUEUE,()),
 "stock_movements":("movement_key",MOVE,()),
 "warehouse_transfer_history":("transfer_key",TRANSFER,()),
 "stock_operations_summary":("summary_key",SUMMARY,()),
 "stock_storage_settings":("settings_key",ROOT_FIELDS,()),
 "box_registry_settings":("settings_key",("updated_at",),()),
 "box_scan_history":("scan_key",SCAN,("source_key TEXT NOT NULL",)),
}
def schema():
 for t,(pk,fields,links) in SPECS.items():
  if t=="warehouse_transfer_history":continue
  yield f"CREATE TABLE {t} ("+",".join([pk+" TEXT PRIMARY KEY NOT NULL",*links,"position INTEGER NOT NULL",*['"'+f+'"' for f in fields],"metadata_json TEXT NOT NULL"])+")"
 yield """CREATE TABLE box_registry_codes (code_key TEXT PRIMARY KEY NOT NULL, registry_kind TEXT NOT NULL CHECK(registry_kind IN ('box_ids','qr_codes')), position INTEGER NOT NULL,code TEXT NOT NULL,UNIQUE(registry_kind,position))"""
 for t,col in (("boxes","receipt_key"),("boxes","box_id"),("boxes","internal_qr"),("boxes","barcode"),("stock_balances","sku"),("stock_balances","source_kind"),("inbound_receipt_items","receipt_key"),("box_registry_codes","code"),("box_scan_history","code")):
  yield f"CREATE INDEX inv_{t}_{col} ON {t}({col})"
 yield """CREATE VIEW box_traceability AS
 SELECT b.source_key,b.box_key,b.box_id,b.internal_qr,b.barcode,b.qr_payload,b.sku,b.product_name,b.quantity,b.box_status,
        COALESCE(b.receipt_id,r.id) AS receipt_id,COALESCE(b.warehouse_id,r.warehouse_id) AS warehouse_id,
        b.shelf_position_id,b.slot_code,b.suggested_slot,b.printed,b.print_count,b.print_confirmed,b.print_sent,
        (SELECT CASE WHEN COUNT(*)=1 THEN MIN(p.product_key) END FROM products p WHERE p.sku=b.sku) AS matched_product_key,
        (SELECT CASE WHEN COUNT(*)=1 THEN MIN(l.location_key) END FROM locations l JOIN floors f ON f.floor_key=l.floor_key JOIN racks rk ON rk.rack_key=f.rack_key JOIN warehouse_zones z ON z.zone_key=rk.zone_key JOIN warehouses w ON w.warehouse_key=z.warehouse_key WHERE l.slot_code=COALESCE(NULLIF(b.shelf_position_id,''),NULLIF(b.slot_code,''),NULLIF(b.location,'')) AND (COALESCE(NULLIF(b.warehouse_id,''),NULLIF(r.warehouse_id,'')) IS NULL OR w.warehouse_id=COALESCE(NULLIF(b.warehouse_id,''),NULLIF(r.warehouse_id,'')))) AS matched_location_key
 FROM boxes b LEFT JOIN inbound_receipts r ON r.receipt_key=b.receipt_key"""
 yield """CREATE VIEW stock_balance_matrix AS
 SELECT s.source_kind,COALESCE(s.sku,s.map_key) AS source_sku,s.name,s.product_name,s.warehouse_id,s.unit,s.pack_ratio,s.pack_size_pcs,s.box_count,s.on_shelf,s.off_shelf_processing,s.returned_pending,s.total_system,s.total_pcs,s.available_pcs,s.off_shelf,s.returned,s.out_pcs,s.returned_pcs,s.min_threshold,
        (SELECT CASE WHEN COUNT(*)=1 THEN MIN(p.product_key) END FROM products p WHERE p.sku=COALESCE(s.sku,s.map_key)) AS matched_product_key
 FROM stock_balances s"""
 yield """CREATE VIEW box_registry_lookup AS
 SELECT registry_kind,code,position,
 (SELECT COUNT(*) FROM boxes b WHERE (r.registry_kind='box_ids' AND b.box_id=r.code) OR (r.registry_kind='qr_codes' AND b.internal_qr=r.code)) AS matching_box_rows
 FROM box_registry_codes r"""
 yield """CREATE VIEW box_duplicate_codes AS
 SELECT box_id,COUNT(*) AS source_rows,COUNT(DISTINCT source_key) AS distinct_sources FROM boxes
 WHERE box_id IS NOT NULL AND box_id!='' GROUP BY box_id HAVING COUNT(*)>1"""
def is_installed(c):
 return c.execute("SELECT 1 FROM sqlite_master WHERE type='view' AND name='box_traceability'").fetchone() is not None
def source_rows(c):
 return dict(c.execute("SELECT store_key,payload FROM json_store WHERE store_key IN ("+",".join("?" for _ in KEYS)+")",KEYS))
def insert(c,t,key,pos,o,links=(),child=()):
 pk,fields,_=SPECS[t]
 vals,meta=split(o,fields,child)
 row=(key,*links,pos,*vals,meta)
 c.execute(f"INSERT INTO {t} VALUES ("+",".join("?" for _ in row)+")",row)
def rows(c,t,where="",params=()):
 pk,fields,_=SPECS[t]
 return [(r[0],join(r[-1],fields,r[1:-1])) for r in c.execute(f"SELECT {pk},"+",".join('"'+f+'"' for f in fields)+f",metadata_json FROM {t} "+where+" ORDER BY position",params)]
def arr(o,k):
 return items(o[k]) if o.get(k) is not None else []
def root_meta(o,lists,maps=()):
 # Store placeholder for actual nested container so field presence/type/order
 # survive. Dict children are reconstructed from normalized rows.
 result=dict(obj(o))
 for k in lists:
  if k in result and result[k] is not None:
   items(result[k]);result[k]=[]
 for k in maps:
  if k in result and result[k] is not None:
   obj(result[k]);result[k]={}
 return result
def insert_array(c,t,source,data,id_fields,links=()):
 for key,pos,o in roots(data,source,id_fields):insert(c,t,key,pos,o,links)
def sync(c,raw):
 if not {"warehouse_data","inbound_receipts"}<=set(raw):raise ValueError("Inventory: required source missing")
 data={k:json.loads(v) for k,v in raw.items()}
 if transfer_installed(c):c.execute("DELETE FROM warehouse_transfer_history")
 for t in ("box_scan_history","box_registry_codes","box_registry_settings","stock_operations_summary","stock_storage_settings","stock_movements","stock_pending_queue","stock_balances","boxes","inbound_receipt_items","inbound_receipts"):
  c.execute("DELETE FROM "+t)
 # Inbound header/lines/boxes. This prevents retaining all Box details as a blob.
 for rkey,pos,r in roots(items(data["inbound_receipts"]),"inbound_receipts",("id","receipt_id")):
  insert(c,"inbound_receipts",rkey,pos,root_meta(r,("items","boxes")))
  for i,line in enumerate(arr(r,"items")):insert(c,"inbound_receipt_items",dump([rkey,"item",i]),i,obj(line),(rkey,))
  for i,b in enumerate(arr(r,"boxes")):insert(c,"boxes",dump([rkey,"box",i]),i,obj(b),("inbound_receipts",rkey))
 # Warehouse data: keep three independent stock sources and box mirrors.
 wh=obj(data["warehouse_data"])
 insert(c,"stock_storage_settings","warehouse_data",0,root_meta(wh,("inventory","items","boxes","movements","pending_queue")+(("transactions_history",) if transfer_installed(c) else ()),("stocks","operations_summary")))
 for fname in ("inventory","items"):
  for key,pos,o in roots(arr(wh,fname),"warehouse_data."+fname,("sku","id")):
   insert(c,"stock_balances",key,pos,o,(fname,None,None))
 if wh.get("stocks") is not None:
  for pos,(k,v) in enumerate(obj(wh["stocks"]).items()):
   key=dump(["stocks",k])
   # Preserve even legacy scalar dictionary entries without inventing values.
   insert(c,"stock_balances",key,pos,v if isinstance(v,dict) else {},("stocks",k,None if isinstance(v,dict) else dump(v)))
 for key,pos,b in roots(arr(wh,"boxes"),"warehouse_data.boxes",("box_id","id")):
  insert(c,"boxes",key,pos,b,("warehouse_data",None))
 insert_array(c,"stock_pending_queue","pending_queue",arr(wh,"pending_queue"),("id",))
 insert_array(c,"stock_movements","movements",arr(wh,"movements"),("id","movement_id"))
 if transfer_installed(c):insert_array(c,"warehouse_transfer_history","transactions_history",arr(wh,"transactions_history"),("ticket_id","id"))
 if wh.get("operations_summary") is not None:
  insert(c,"stock_operations_summary","summary",0,obj(wh["operations_summary"]))
 if "box_id_registry" in data:
  reg=obj(data["box_id_registry"])
  insert(c,"box_registry_settings","registry",0,root_meta(reg,("box_ids","qr_codes")))
  for f in ("box_ids","qr_codes"):
   for i,code in enumerate(arr(reg,f)):
    if not isinstance(code,str):raise ValueError("Registry code must be a string")
    c.execute("INSERT INTO box_registry_codes VALUES (?,?,?,?)",(dump([f,i]),f,i,code))
 for source in ("scan_history","staff_scan_history"):
  if source in data:insert_array(c,"box_scan_history",source,items(data[source]),("id",),(source,))
 for k,v in data.items():
  if dump(v)!=dump(read(c,k)):raise ValueError("Inventory round-trip mismatch: "+k)
def read(c,k):
 if k=="inbound_receipts":
  result=[]
  for key,r in rows(c,"inbound_receipts"):
   if isinstance(r.get("items"),list):r["items"]=[o for _,o in rows(c,"inbound_receipt_items","WHERE receipt_key=?",(key,))]
   if isinstance(r.get("boxes"),list):r["boxes"]=[o for _,o in rows(c,"boxes","WHERE source_key='inbound_receipts' AND receipt_key=?",(key,))]
   result.append(r)
  return result
 if k=="warehouse_data":
  wh=rows(c,"stock_storage_settings")[0][1]
  for f in ("inventory","items"):
   if isinstance(wh.get(f),list):wh[f]=[o for _,o in rows(c,"stock_balances","WHERE source_kind=?",(f,))]
  if isinstance(wh.get("stocks"),dict):
   wh["stocks"]={}
   fields=SPECS["stock_balances"][1]
   for row in c.execute("SELECT map_key,scalar_json,"+",".join('"'+x+'"' for x in fields)+",metadata_json FROM stock_balances WHERE source_kind='stocks' ORDER BY position"):
    wh["stocks"][row[0]]=json.loads(row[1]) if row[1] is not None else join(row[-1],fields,row[2:-1])
  for f,t in (("boxes","boxes"),("pending_queue","stock_pending_queue"),("movements","stock_movements")):
   if isinstance(wh.get(f),list):wh[f]=[o for _,o in rows(c,t,"WHERE source_key='warehouse_data'" if f=="boxes" else "")]
  if transfer_installed(c) and isinstance(wh.get("transactions_history"),list):wh["transactions_history"]=[o for _,o in rows(c,"warehouse_transfer_history")]
  if isinstance(wh.get("operations_summary"),dict):wh["operations_summary"]=rows(c,"stock_operations_summary")[0][1]
  return wh
 if k=="box_id_registry":
  reg=rows(c,"box_registry_settings")[0][1]
  for f in ("box_ids","qr_codes"):
   if isinstance(reg.get(f),list):reg[f]=[r[0] for r in c.execute("SELECT code FROM box_registry_codes WHERE registry_kind=? ORDER BY position",(f,))]
  return reg
 if k in ("scan_history","staff_scan_history"):
  return [o for _,o in rows(c,"box_scan_history","WHERE source_key=?",(k,))]
 raise KeyError(k)
def install(c):
 if is_installed(c):raise ValueError("Phase 5 already installed")
 for sql in schema():c.execute(sql)
 sync(c,source_rows(c))
 if c.execute("PRAGMA foreign_key_check").fetchone():raise ValueError("Foreign key check failed")


def transfer_installed(c):
 return c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='warehouse_transfer_history'").fetchone() is not None

def transfer_schema():
 yield "CREATE TABLE warehouse_transfer_history (transfer_key TEXT PRIMARY KEY NOT NULL,position INTEGER NOT NULL,"+ ",".join('"'+f+'"' for f in TRANSFER)+",metadata_json TEXT NOT NULL)"
 yield """CREATE VIEW warehouse_transfer_matrix AS
 SELECT 'pending_queue' AS source_kind,id AS ticket_code,type,sku,source_location AS source_slot,target_location AS target_slot,diff_pcs AS quantity_pcs,status,created_at AS event_at,created_by AS actor
 FROM stock_pending_queue WHERE type IN ('Nhập lên kệ','Điều chuyển','TRANSFER','RELOCATION')
 UNION ALL
 SELECT 'transactions_history',COALESCE(ticket_id,id),type,sku,COALESCE(source_location,source),COALESCE(target_location,target),COALESCE(diff_pcs,quantity_pcs,quantity),COALESCE(status,decision),COALESCE(approved_at,created_at),COALESCE(approved_by,created_by)
 FROM warehouse_transfer_history WHERE type IN ('Nhập lên kệ','Điều chuyển','TRANSFER','RELOCATION')
 UNION ALL
 SELECT 'movements',id,type,sku,source_location,target_location,COALESCE(quantity_pcs,pcs,quantity,qty),status,COALESCE(created_at,timestamp,time),actor
 FROM stock_movements WHERE type IN ('Nhập lên kệ','Điều chuyển','TRANSFER','RELOCATION')"""

def install_transfer(c):
 if not is_installed(c):raise ValueError("Phase 5 inventory tables missing")
 if transfer_installed(c):raise ValueError("Phase 6 transfer history already installed")
 raw=source_rows(c)
 for k,v in raw.items():
  if dump(json.loads(v))!=dump(read(c,k)):raise ValueError("Phase 5 mismatch: "+k)
 for sql in transfer_schema():c.execute(sql)
 sync(c,raw)
