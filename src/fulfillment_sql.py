"""Phase 7: exact relational projection of existing fulfillment payloads."""
import json
from catalog_sql import split, join, dump, roots, obj, items

KEYS=("prepacking_orders","packing_orders")
PRE=tuple("""id is_demo_seed demo_v plan_code assigned_by assignee requested_at deadline priority priority_label combo_code combo_name pcs_per_pack formula_text required_combos completed_combos failed_combos source_pick_id handover_target handover_label target_slot status coordinator_status current_step labels_issued_count shortage_note notes is_eligible all_components_checked can_produce_combos remaining_combos total_supplied_pcs total_used_pcs total_leftover_pcs total_damaged_pcs progress_pct completed_at stored_slot stored_at stored_to_pre stored_packs exported_shipping_packs combo_lifecycle_status verify_combo_scanned verify_slot_scanned created_at updated_at warehouse_id source_ref""".split())
PACK=tuple("""id is_demo_seed demo_v order_code platform assigned_by assignee received_at deadline priority priority_label source_type source_label source_ref source_pick_id source_prepack_id product_title spec_label qty_summary carrier tracking_code packaging_material weight_kg package_count recipient_name handover_at status coordinator_status manager_sync_status current_step discrepancy_reason notes all_checked all_supplied packed_at handover_diff_pkgs handover_need_pkgs total_req_packs total_req_pcs total_chk_packs total_chk_pcs total_checked_pcs handover_scanned_pkgs created_at updated_at warehouse_id""".split())
COMP=tuple("""sku product_name qty_per_combo color required_pcs supplied_pcs checked_pcs damaged_pcs used_pcs leftover_pcs is_over_checked is_enough_supplied is_enough_checked""".split())
MAT=tuple("code name unit qty_per_combo required_qty supplied_qty checked_qty used_qty".split())
LABEL=tuple("combo_id barcode qr_payload created_at printed_count status".split())
ITEM=tuple("sku product_name is_combo pcs_per_pack required_packs required_pcs supplied_pcs checked_packs checked_pcs".split())
PACKAGE=tuple("package_id barcode qr_payload weight_kg created_at printed_count status".split())
DETAIL=tuple("id code box_id combo_id package_id sku product_name action status reason note time scanned_at actor required_pcs supplied_pcs missing_pcs qty".split())
# Known array fields: independent relational rows with stable parents and positions.
PRE_ARRAYS={"components":"prepacking_components","materials":"prepacking_materials","combo_labels":"prepacking_labels",
            **dict.fromkeys(("scanned_box_ids","missing_items","history","feedback_history","scan_history","linked_order_codes","out_refs","attachments"),"prepacking_order_details")}
PACK_ARRAYS={"items":"packing_order_items","packages":"packing_packages",
             **dict.fromkeys(("scanned_codes","scanned_handover_pkgs","history","feedback_history","scan_history","handover_history","linked_order_codes","out_refs","attachments"),"packing_order_details")}
SPECS={"prepacking_orders":("prepack_key",PRE,None),"packing_orders":("packing_key",PACK,None),
       "prepacking_components":("component_key",COMP,"prepacking_orders"),
       "prepacking_materials":("material_key",MAT,"prepacking_orders"),
       "prepacking_labels":("label_key",LABEL,"prepacking_orders"),
       "prepacking_order_details":("detail_key",DETAIL,"prepacking_orders"),
       "packing_order_items":("item_key",ITEM,"packing_orders"),
       "packing_packages":("package_key",PACKAGE,"packing_orders"),
       "packing_order_details":("detail_key",DETAIL,"packing_orders")}
TABLES=tuple(SPECS)
def schema():
 for t,(pk,fields,parent) in SPECS.items():
  links=[] if parent is None else [SPECS[parent][0]+" TEXT NOT NULL REFERENCES "+parent+"("+SPECS[parent][0]+")","list_field TEXT NOT NULL","scalar_json TEXT"]
  yield "CREATE TABLE "+t+" ("+",".join([pk+" TEXT PRIMARY KEY NOT NULL",*links,"position INTEGER NOT NULL",*['"'+f+'"' for f in fields],"metadata_json TEXT NOT NULL"])+")"
  if parent:yield f"CREATE INDEX fulfill_{t}_parent ON {t}({SPECS[parent][0]},list_field,position)"
 for t,col in (("prepacking_orders","id"),("packing_orders","id"),("packing_packages","package_id"),("prepacking_labels","combo_id")):
  yield f"CREATE INDEX fulfill_{t}_{col} ON {t}({col})"
 yield """CREATE VIEW prepacking_order_matrix AS
 SELECT p.id AS prepacking_id,p.plan_code,p.combo_code,p.combo_name,p.source_pick_id,p.assignee,p.status,p.current_step,p.required_combos,p.completed_combos,p.failed_combos,p.total_used_pcs,p.total_leftover_pcs,p.total_damaged_pcs,p.labels_issued_count,p.target_slot,p.stored_slot,p.stored_to_pre,p.stored_packs,p.combo_lifecycle_status,p.handover_target,
 (SELECT CASE WHEN COUNT(*)=1 THEN MIN(k.pick_key) END FROM picking_orders k WHERE k.id=NULLIF(p.source_pick_id,'')) AS matched_pick_key
 FROM prepacking_orders p"""
 yield """CREATE VIEW prepacking_component_matrix AS
 SELECT p.id AS prepacking_id,p.combo_code,c.sku,c.product_name,c.qty_per_combo,c.required_pcs,c.supplied_pcs,c.checked_pcs,c.damaged_pcs,c.used_pcs,c.leftover_pcs FROM prepacking_components c JOIN prepacking_orders p ON p.prepack_key=c.prepack_key"""
 yield """CREATE VIEW packing_order_matrix AS
 SELECT p.id AS packing_id,p.order_code,p.platform,p.source_type,p.source_ref,p.status,p.current_step,p.assignee,p.product_title,p.qty_summary,p.package_count,p.weight_kg,i.sku,i.product_name,i.required_packs,i.required_pcs,i.checked_packs,i.checked_pcs,
 (SELECT CASE WHEN COUNT(*)=1 THEN MIN(q.prepack_key) END FROM prepacking_orders q WHERE q.id=COALESCE(NULLIF(p.source_prepack_id,''),CASE WHEN p.source_type='PREPACKING' THEN NULLIF(p.source_ref,'') END)) AS matched_prepack_key,
 (SELECT CASE WHEN COUNT(*)=1 THEN MIN(k.pick_key) END FROM picking_orders k WHERE k.id=COALESCE(NULLIF(p.source_pick_id,''),CASE WHEN p.source_type='PICKING' THEN NULLIF(p.source_ref,'') END)) AS matched_pick_key
 FROM packing_orders p LEFT JOIN packing_order_items i ON i.packing_key=p.packing_key"""
 yield """CREATE VIEW packing_package_matrix AS
 SELECT p.id AS packing_id,p.order_code,k.package_id,k.barcode,k.qr_payload,k.weight_kg,k.printed_count,k.created_at,p.carrier,p.tracking_code FROM packing_packages k JOIN packing_orders p ON p.packing_key=k.packing_key"""
 yield """CREATE VIEW packing_handover_matrix AS
 SELECT p.id AS packing_id,p.order_code,p.platform,p.carrier,p.tracking_code,p.package_count,p.handover_need_pkgs,p.handover_scanned_pkgs,p.handover_diff_pkgs,p.recipient_name,p.handover_at,p.status,p.coordinator_status,p.manager_sync_status,
 (SELECT COUNT(*) FROM packing_order_details d WHERE d.packing_key=p.packing_key AND d.list_field='scanned_handover_pkgs') AS recorded_handover_scan_count
 FROM packing_orders p"""
def is_installed(c):
 return c.execute("SELECT 1 FROM sqlite_master WHERE type='view' AND name='packing_handover_matrix'").fetchone() is not None
def source_rows(c):
 return dict(c.execute("SELECT store_key,payload FROM json_store WHERE store_key IN (?,?)",KEYS))
def insert(c,t,key,pos,o,links=(),child=()):
 pk,fields,parent=SPECS[t]
 vals,meta=split(o,fields,child)
 row=(key,*links,pos,*vals,meta)
 c.execute("INSERT INTO "+t+" VALUES ("+",".join("?" for _ in row)+")",row)
def write(c,t,data,mapping):
 for key,pos,o in roots(items(data),t,("id",)):
  insert(c,t,key,pos,o,child=tuple(mapping))
  for field,table in mapping.items():
   for i,v in enumerate(items(o[field]) if o.get(field) is not None else []):
    scalar=None if isinstance(v,dict) else dump(v)
    insert(c,table,dump([key,field,i]),i,v if isinstance(v,dict) else {},(key,field,scalar))
def read(c,k):
 if k not in KEYS:raise KeyError(k)
 mapping=PRE_ARRAYS if k=="prepacking_orders" else PACK_ARRAYS
 pk,fields,_=SPECS[k];result=[]
 for r in c.execute("SELECT "+pk+","+",".join('"'+f+'"' for f in fields)+",metadata_json FROM "+k+" ORDER BY position"):
  key=r[0];o=join(r[-1],fields,r[1:-1])
  for field,t in mapping.items():
   if isinstance(o.get(field),list):
    cols=SPECS[t][1]
    q=c.execute("SELECT scalar_json,"+",".join('"'+f+'"' for f in cols)+f",metadata_json FROM {t} WHERE {pk}=? AND list_field=? ORDER BY position",(key,field))
    o[field]=[json.loads(v[0]) if v[0] is not None else join(v[-1],cols,v[1:-1]) for v in q]
  result.append(o)
 return result
def sync(c,raw):
 if not set(KEYS)<=set(raw):raise ValueError("Fulfillment: missing prepacking_orders or packing_orders")
 for t in reversed(TABLES):c.execute("DELETE FROM "+t)
 for k in KEYS:
  val=json.loads(raw[k]);write(c,k,val,PRE_ARRAYS if k==KEYS[0] else PACK_ARRAYS)
  if dump(val)!=dump(read(c,k)):raise ValueError("Fulfillment round-trip mismatch: "+k)
def install(c):
 if is_installed(c):raise ValueError("Phase 7 already installed")
 for sql in schema():c.execute(sql)
 sync(c,source_rows(c))
 if c.execute("PRAGMA foreign_key_check").fetchone():raise ValueError("FK check failed")
