"""Phase 9: preserve both list and keyed-map reconciliation source formats."""
import json
from catalog_sql import split, join, dump

KEYS=("outbound_reconciliations","sales_platform_orders","reconciliation_batches","normalized_orders_store","reconciliation_records")
RECORD="id record_id recon_key batch_id order_code order_id platform channel source_line_id sku product_name platform_pcs transaction_date imported_by imported_at note check_status link_status confirm_status linked_pick_id linked_handover_id error_code error_message duplicate_of ignored_duplicate source_pick_id source_pack_id warehouse_id warehouse_name item_category unit carrier handover_completed reconcile_confirmed manager_approved_exception resolution_status resolution_label linked_resolution_id resolution_action resolution_cause created_at updated_at confirmed_at confirmed_by is_demo_seed demo_v discrepancy_cause discrepancy_action discrepancy_note assigned_actor process_status source_fingerprint result_code result_label needs_recheck total_platform_pcs total_handover_pcs total_diff_pcs status packing_status".split()
LINE="id record_id sku product_name name unit color required_qty picked_qty packed_qty handed_qty diff_qty platform_pcs handover_pcs confirmed_pcs diff_pcs required_pcs picked_pcs packed_pcs handed_pcs quantity qty source_line_id result_code status note".split()
HANDOVER="id batch_no time carrier tracking tracking_code qty unit note handover_id package_id status sku pcs qty_pcs".split()
HISTORY="id time actor action detail level note reason result status created_at".split()
IMPORT="id batch_id platform filename batch_date imported_by imported_at total_saved valid_saved error_saved total_rows valid_count error_count status note".split()
SPECS={"recon_order_records":RECORD,"recon_order_lines":LINE,"recon_handover_batches":HANDOVER,"recon_history":HISTORY,"recon_import_batches":IMPORT,"recon_other_objects":()}
TABLES=("recon_datasets","recon_nodes",*SPECS)
def schema():
 yield "CREATE TABLE recon_datasets (source_key TEXT PRIMARY KEY NOT NULL)"
 yield """CREATE TABLE recon_nodes (
 node_key INTEGER PRIMARY KEY,source_key TEXT NOT NULL REFERENCES recon_datasets(source_key),
 parent_key INTEGER,position INTEGER NOT NULL,map_key TEXT,field_name TEXT,
 kind TEXT NOT NULL CHECK(kind IN ('object','array','scalar')),object_table TEXT,scalar_json TEXT,
 UNIQUE(source_key,node_key), FOREIGN KEY(source_key,parent_key) REFERENCES recon_nodes(source_key,node_key),
 CHECK ((kind='object' AND object_table IS NOT NULL AND scalar_json IS NULL) OR (kind='array' AND object_table IS NULL AND scalar_json IS NULL) OR (kind='scalar' AND object_table IS NULL AND scalar_json IS NOT NULL)))"""
 yield "CREATE INDEX recon_node_parent ON recon_nodes(parent_key,position)"
 yield "CREATE INDEX recon_node_source ON recon_nodes(source_key,parent_key)"
 for t,fields in SPECS.items():
  yield f"CREATE TABLE {t} ("+",".join(["node_key INTEGER PRIMARY KEY REFERENCES recon_nodes(node_key)",*['"'+f+'"' for f in fields],"metadata_json TEXT NOT NULL"])+")"
 yield "CREATE INDEX recon_order_lookup ON recon_order_records(platform,order_code,sku)"
 yield "CREATE INDEX recon_batch_lookup ON recon_import_batches(batch_id)"
 yield """CREATE VIEW reconciliation_platform_matrix AS SELECT n.source_key,r.record_id,r.id,r.batch_id,r.platform,r.order_code,r.sku,r.product_name,r.platform_pcs,r.transaction_date,r.check_status,r.link_status,r.confirm_status,r.linked_pick_id,r.linked_handover_id,r.error_code,r.error_message,r.duplicate_of FROM recon_order_records r JOIN recon_nodes n ON n.node_key=r.node_key WHERE n.source_key IN ('sales_platform_orders','normalized_orders_store','reconciliation_records')"""
 yield """CREATE VIEW reconciliation_outbound_matrix AS SELECT n.source_key,n.map_key AS original_map_key,r.id,r.recon_key,r.platform,r.order_code,r.source_pick_id,r.source_pack_id,r.unit,r.handover_completed,r.reconcile_confirmed,r.resolution_status,r.resolution_label,r.process_status,r.discrepancy_cause,r.linked_resolution_id,r.confirmed_by,r.confirmed_at,r.total_platform_pcs,r.total_handover_pcs,r.total_diff_pcs,
 (SELECT CASE WHEN COUNT(*)=1 THEN MIN(p.pick_key) END FROM picking_orders p WHERE p.id=NULLIF(r.source_pick_id,'')) AS matched_pick_key,
 (SELECT CASE WHEN COUNT(*)=1 THEN MIN(p.packing_key) END FROM packing_orders p WHERE p.id=NULLIF(r.source_pack_id,'')) AS matched_packing_key
 FROM recon_order_records r JOIN recon_nodes n ON n.node_key=r.node_key WHERE n.source_key='outbound_reconciliations'"""
 # Recursively follow ancestors to the nearest order record; children are independent of record keys.
 for view,t,cols in (
  ("reconciliation_line_matrix","recon_order_lines","d.sku,d.product_name,d.unit,d.required_qty,d.picked_qty,d.packed_qty,d.handed_qty,d.platform_pcs,d.handover_pcs,d.diff_qty,d.diff_pcs"),
  ("reconciliation_handover_matrix","recon_handover_batches","d.batch_no,d.time,d.carrier,d.tracking,d.tracking_code,d.qty,d.unit,d.note"),
  ("reconciliation_history_matrix","recon_history","d.time,d.actor,d.action,d.detail,d.level,d.note")):
  yield f"""CREATE VIEW {view} AS
 WITH RECURSIVE ancestry(child,ancestor,depth) AS (
 SELECT node_key,parent_key,1 FROM recon_nodes WHERE parent_key IS NOT NULL
 UNION ALL SELECT a.child,n.parent_key,a.depth+1 FROM ancestry a JOIN recon_nodes n ON n.node_key=a.ancestor WHERE n.parent_key IS NOT NULL)
 SELECT n.source_key,n.field_name,r.id AS reconciliation_id,r.record_id,r.order_code,r.platform,{cols}
 FROM {t} d JOIN recon_nodes n ON n.node_key=d.node_key
 LEFT JOIN recon_order_records r ON r.node_key=(SELECT a.ancestor FROM ancestry a JOIN recon_order_records q ON q.node_key=a.ancestor WHERE a.child=d.node_key ORDER BY a.depth LIMIT 1)"""
 yield """CREATE VIEW reconciliation_import_matrix AS SELECT n.source_key,b.batch_id,b.platform,b.filename,b.batch_date,b.imported_by,b.imported_at,b.total_saved,b.valid_saved,b.error_saved,b.total_rows,b.valid_count,b.error_count FROM recon_import_batches b JOIN recon_nodes n ON n.node_key=b.node_key"""
def is_installed(c):
 return c.execute("SELECT 1 FROM sqlite_master WHERE type='view' AND name='reconciliation_outbound_matrix'").fetchone() is not None
def source_rows(c):
 return dict(c.execute("SELECT store_key,payload FROM json_store WHERE store_key IN ("+",".join("?" for _ in KEYS)+")",KEYS))
def choose(source,field,o,depth,raw_context=False):
 if raw_context:return "recon_other_objects"
 if field in ("lines","sku_rows","items","order_items","line_items","components","sku_items","sku_platform_map","sku_map"):return "recon_order_lines"
 if field in ("handover_batches","handover_tickets","handover_records","handover_details"):return "recon_handover_batches"
 if field in ("history","edit_history","feedback_history","resolution_history","audit_history"):return "recon_history"
 if source=="reconciliation_batches" and ("batch_id" in o or "filename" in o):return "recon_import_batches"
 if field=="raw_source":return "recon_other_objects"
 if any(k in o for k in ("record_id","order_code","order_id","recon_key","source_pick_id","resolution_status","process_status")) or (depth==1 and source=="outbound_reconciliations" and ("id" in o or "history" in o or "status" in o)):
  return "recon_order_records"
 return "recon_other_objects"
def write_node(c,source,v,parent=None,pos=0,map_key=None,field=None,depth=0,raw_context=False):
 raw_context=raw_context or field=="raw_source"
 kind="object" if isinstance(v,dict) else "array" if isinstance(v,list) else "scalar"
 table=choose(source,field,v,depth,raw_context) if kind=="object" else None
 key=c.execute("INSERT INTO recon_nodes(source_key,parent_key,position,map_key,field_name,kind,object_table,scalar_json) VALUES (?,?,?,?,?,?,?,?)",(source,parent,pos,map_key,field,kind,table,dump(v) if kind=="scalar" else None)).lastrowid
 if kind=="object":
  # Scalar fields are columns; nested structures are represented by explicit ordered child nodes.
  masked={k:None if isinstance(x,(dict,list)) else x for k,x in v.items()}
  vals,meta=split(masked,SPECS[table]);row=(key,*vals,meta)
  c.execute("INSERT INTO "+table+" VALUES ("+",".join("?" for _ in row)+")",row)
  for i,(k,x) in enumerate(v.items()):
   if isinstance(x,(dict,list)):write_node(c,source,x,key,i,k,field if field in ("sku_platform_map","sku_map") else k,depth+1,raw_context)
 elif kind=="array":
  for i,x in enumerate(v):write_node(c,source,x,key,i,None,field,depth+1,raw_context)
 return key
def read_node(c,row):
 key,kind,table,scalar=row
 if kind=="scalar":return json.loads(scalar)
 children=list(c.execute("SELECT node_key,kind,object_table,scalar_json,map_key FROM recon_nodes WHERE parent_key=? ORDER BY position",(key,)))
 if kind=="array":return [read_node(c,ch[:4]) for ch in children]
 if table not in SPECS:raise ValueError("Invalid reconciliation object table")
 cols=SPECS[table]
 q=c.execute("SELECT "+",".join(['"'+f+'"' for f in cols]+["metadata_json"])+" FROM "+table+" WHERE node_key=?",(key,)).fetchone()
 o=join(q[-1],cols,q[:-1])
 for ch in children:o[ch[4]]=read_node(c,ch[:4])
 return o
def read(c,k):
 if k not in KEYS:raise KeyError(k)
 row=c.execute("SELECT node_key,kind,object_table,scalar_json FROM recon_nodes WHERE source_key=? AND parent_key IS NULL",(k,)).fetchone()
 if row is None:raise KeyError(k)
 return read_node(c,row)
def sync(c,raw):
 # Missing optional source keys stay absent (no fabricated records).
 for t in SPECS:c.execute("DELETE FROM "+t)
 c.execute("DELETE FROM recon_nodes");c.execute("DELETE FROM recon_datasets")
 for k,v in raw.items():
  data=json.loads(v)
  c.execute("INSERT INTO recon_datasets VALUES (?)",(k,))
  write_node(c,k,data)
  if dump(data)!=dump(read(c,k)):raise ValueError("Reconciliation round-trip mismatch: "+k)
def install(c):
 if is_installed(c):raise ValueError("Phase 9 already installed")
 for sql in schema():c.execute(sql)
 sync(c,source_rows(c))
 if c.execute("PRAGMA foreign_key_check").fetchone():raise ValueError("FK check failed")
