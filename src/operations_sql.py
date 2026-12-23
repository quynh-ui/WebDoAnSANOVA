"""Phase 10 operational groups: preserve source payloads without changing APIs."""
import json,hashlib
from catalog_sql import split,join,dump
KEYS=("audit_logs","reports_history","admin_notifications","notifications","coordinator_notifications","dispatcher_notifications","staff_notifications","system_settings","restore_history","staff_tasks","staff_transactions","security_alerts","system_integrations_state","api_telemetry","system_incidents","sessions","role_permissions","outbound_reconciliation_records","warehouse_notifications","login_rate_limits")
NOTIFICATIONS=("admin_notifications","notifications","coordinator_notifications","dispatcher_notifications","staff_notifications","warehouse_notifications")
SPECS={
 "ops_audit_events":"id actor by username action category target time date timestamp device ip reason result status".split(),
 "ops_audit_changes":"field before after".split(),
 "ops_notifications":"id account created_at dedup_key group impact message reason recipient severity severity_label target_url title actor detail level role ticket_id time status read".split(),
 "ops_report_runs":"id created_at created_by filter_summary report_type_label result_summary report_type filename status".split(),
 "ops_report_rows":"sku name category opening_pcs inbound_pcs outbound_pcs adj_pcs closing_pcs recon_status total_pcs available_pcs unit product_name".split(),
 "ops_settings_sections":"session_timeout session_warning_enabled session_warning_minutes max_failed_logins lockout_duration log_failed_logins single_session_only min_length require_uppercase require_number require_special force_change_first_login prevent_common_passwords password_expiry_days auto_backup_enabled backup_frequency retention_count last_backup_time alert_failed_login alert_account_locked alert_system_error alert_stock_discrepancy system_name timezone date_format log_retention_days".split(),
 "ops_backup_history":"id filename created_at size status type by checksum error_detail".split(),
 "ops_restore_history":"id actor result safety_backup source_backup timestamp".split(),
 "ops_staff_tasks":"task_id task_type title assigned_employee category_label is_carryover priority quantity_text reference_id rejection_reason status time_label warehouse_id".split(),
 "ops_staff_transactions":"id actor action time date timestamp type category code reference_id sku box_id quantity pcs status result detail note".split(),
 "ops_system_events":"id event_type severity username description ip device created_at time_short date status resolution_note resolved_by resolved_at service_id last_checked error_detail latency_ms method path status_code timestamp message".split(),
 "ops_auth_sessions":"username device created_at last_active".split(),
 "ops_login_rate_limits":"username account ip count attempts failed_attempts failure_count failed_count first_attempt last_attempt last_attempt_at locked_until blocked_until reset_at expires_at timestamp status".split(),
 "ops_other_objects":()
}
TABLES=("ops_datasets","ops_nodes",*SPECS)
def schema():
 yield "CREATE TABLE ops_datasets (source_key TEXT PRIMARY KEY NOT NULL,payload_sha256 TEXT NOT NULL)"
 yield """CREATE TABLE ops_nodes (
 node_key INTEGER PRIMARY KEY,source_key TEXT NOT NULL REFERENCES ops_datasets(source_key),
 parent_key INTEGER,position INTEGER NOT NULL,map_key TEXT,field_name TEXT,
 kind TEXT NOT NULL CHECK(kind IN ('object','array','scalar')),object_table TEXT,scalar_json TEXT,
 UNIQUE(source_key,node_key), FOREIGN KEY(source_key,parent_key) REFERENCES ops_nodes(source_key,node_key),
 CHECK ((kind='object' AND object_table IS NOT NULL AND scalar_json IS NULL) OR (kind='array' AND object_table IS NULL AND scalar_json IS NULL) OR (kind='scalar' AND object_table IS NULL AND scalar_json IS NOT NULL)))"""
 yield "CREATE INDEX ops_node_parent ON ops_nodes(parent_key,position)"
 yield "CREATE INDEX ops_node_source ON ops_nodes(source_key,parent_key)"
 for table,fields in SPECS.items():
  yield f"CREATE TABLE {table} ("+",".join(["node_key INTEGER PRIMARY KEY REFERENCES ops_nodes(node_key)",*['"'+f+'"' for f in fields],"metadata_json TEXT NOT NULL"])+")"
 yield "CREATE INDEX ops_audit_lookup ON ops_audit_events(actor,category,date)"
 yield "CREATE INDEX ops_notifications_lookup ON ops_notifications(id,recipient)"
 yield "CREATE INDEX ops_staff_task_lookup ON ops_staff_tasks(task_id)"
 yield """CREATE VIEW ops_audit_matrix AS SELECT a.id,a.actor,a."by",a.category,a.action,a.target,a.date,a.time,a.result,a.status,a.reason FROM ops_audit_events a"""
 yield """CREATE VIEW ops_audit_change_matrix AS SELECT a.id AS audit_id,a.actor,a.action,d.field,d.before,d.after FROM ops_audit_changes d JOIN ops_nodes n ON n.node_key=d.node_key JOIN ops_nodes arr ON arr.node_key=n.parent_key JOIN ops_audit_events a ON a.node_key=arr.parent_key"""
 yield """CREATE VIEW ops_notification_matrix AS SELECT n.source_key,a.id,a.title,a.message,a.detail,a.severity,a.status,a.recipient,a.role,a.created_at,a.time,(SELECT COUNT(*) FROM ops_nodes x JOIN ops_nodes b ON b.node_key=x.parent_key WHERE b.parent_key=n.node_key AND b.map_key='read_by') AS read_by_count FROM ops_notifications a JOIN ops_nodes n ON n.node_key=a.node_key"""
 yield """CREATE VIEW ops_report_matrix AS SELECT a.id,a.report_type_label,a.created_by,a.created_at,a.filter_summary,a.result_summary,(SELECT COUNT(*) FROM ops_nodes x JOIN ops_nodes b ON b.node_key=x.parent_key WHERE b.parent_key=a.node_key AND b.map_key='snapshot_rows') AS snapshot_row_count FROM ops_report_runs a"""
 yield """CREATE VIEW ops_report_row_matrix AS SELECT a.id AS report_id,d.sku,d.name,d.category,d.opening_pcs,d.inbound_pcs,d.outbound_pcs,d.adj_pcs,d.closing_pcs,d.recon_status FROM ops_report_rows d JOIN ops_nodes n ON n.node_key=d.node_key JOIN ops_nodes arr ON arr.node_key=n.parent_key JOIN ops_report_runs a ON a.node_key=arr.parent_key"""
 yield """CREATE VIEW ops_settings_matrix AS SELECT n.map_key AS section,s.session_timeout,s.max_failed_logins,s.lockout_duration,s.min_length,s.auto_backup_enabled,s.backup_frequency,s.retention_count,s.system_name,s.timezone,s.date_format,s.log_retention_days FROM ops_settings_sections s JOIN ops_nodes n ON n.node_key=s.node_key"""
 yield """CREATE VIEW ops_backup_matrix AS SELECT id,filename,created_at,size,status,type,"by",checksum,error_detail FROM ops_backup_history"""
 yield """CREATE VIEW ops_tasks_matrix AS SELECT task_id,task_type,title,assigned_employee,reference_id,priority,status,warehouse_id FROM ops_staff_tasks"""
 # No view exposes raw session tokens or credentials.
 yield """CREATE VIEW ops_system_event_matrix AS SELECT n.source_key,a.id,a.event_type,a.severity,a.description,a.status,a.created_at,a.last_checked,a.resolved_at FROM ops_system_events a JOIN ops_nodes n ON n.node_key=a.node_key"""
def is_installed(c):
 return c.execute("SELECT 1 FROM sqlite_master WHERE type='view' AND name='ops_report_matrix'").fetchone() is not None
def source_rows(c):
 return dict(c.execute("SELECT store_key,payload FROM json_store WHERE store_key IN ("+",".join("?" for _ in KEYS)+")",KEYS))
def choose(source,field,o,depth):
 if source=="login_rate_limits":return "ops_login_rate_limits"
 if source=="audit_logs":
  if field=="changes":return "ops_audit_changes"
  if "action" in o or "id" in o:return "ops_audit_events"
 if source in NOTIFICATIONS and ("id" in o or "title" in o):return "ops_notifications"
 if source=="reports_history":
  if field=="snapshot_rows":return "ops_report_rows"
  if "id" in o or "report_type_label" in o:return "ops_report_runs"
 if source=="system_settings":
  if field=="history":return "ops_backup_history"
  if depth==1 and field in ("security","password","backup","notifications","general"):return "ops_settings_sections"
 if source=="restore_history" and ("id" in o or "source_backup" in o):return "ops_restore_history"
 if source=="staff_tasks" and ("task_id" in o or "task_type" in o):return "ops_staff_tasks"
 if source=="staff_transactions" and any(k in o for k in ("id","action","type","code")):return "ops_staff_transactions"
 if source in ("security_alerts","system_integrations_state","api_telemetry","system_incidents") and any(k in o for k in ("id","event_type","status","path","latency_ms","method","timestamp")):return "ops_system_events"
 if source=="sessions" and depth==1 and "username" in o:return "ops_auth_sessions"
 return "ops_other_objects"
def write_node(c,source,v,parent=None,pos=0,map_key=None,field=None,depth=0):
 kind="object" if isinstance(v,dict) else "array" if isinstance(v,list) else "scalar"
 table=choose(source,field,v,depth) if kind=="object" else None
 key=c.execute("INSERT INTO ops_nodes(source_key,parent_key,position,map_key,field_name,kind,object_table,scalar_json) VALUES (?,?,?,?,?,?,?,?)",(source,parent,pos,map_key,field,kind,table,dump(v) if kind=="scalar" else None)).lastrowid
 if kind=="object":
  masked={k:None if isinstance(x,(dict,list)) else x for k,x in v.items()}
  vals,meta=split(masked,SPECS[table]);row=(key,*vals,meta)
  c.execute("INSERT INTO "+table+" VALUES ("+",".join("?" for _ in row)+")",row)
  for i,(k,x) in enumerate(v.items()):
   if isinstance(x,(dict,list)):write_node(c,source,x,key,i,k,k,depth+1)
 elif kind=="array":
  for i,x in enumerate(v):write_node(c,source,x,key,i,None,field,depth+1)
 return key
def read_node(c,row):
 key,kind,table,scalar=row
 if kind=="scalar":return json.loads(scalar)
 children=list(c.execute("SELECT node_key,kind,object_table,scalar_json,map_key FROM ops_nodes WHERE parent_key=? ORDER BY position",(key,)))
 if kind=="array":return [read_node(c,ch[:4]) for ch in children]
 if table not in SPECS:raise ValueError("Invalid operation object table")
 cols=SPECS[table]
 q=c.execute("SELECT "+",".join(['"'+f+'"' for f in cols]+["metadata_json"])+" FROM "+table+" WHERE node_key=?",(key,)).fetchone()
 o=join(q[-1],cols,q[:-1])
 for ch in children:o[ch[4]]=read_node(c,ch[:4])
 return o
def read(c,k):
 if k not in KEYS:raise KeyError(k)
 row=c.execute("SELECT node_key,kind,object_table,scalar_json FROM ops_nodes WHERE source_key=? AND parent_key IS NULL",(k,)).fetchone()
 if row is None:raise KeyError(k)
 return read_node(c,row)
def sync(c,raw):
 existing=dict(c.execute("SELECT source_key,payload_sha256 FROM ops_datasets"))
 hashes={k:hashlib.sha256(v.encode("utf-8")).hexdigest() for k,v in raw.items()}
 # Only rebuild the affected operational key; logging/notifications do not rewrite session or settings rows.
 for k in set(existing)|set(raw):
  if k in hashes and hashes[k]==existing.get(k):continue
  for t in SPECS:c.execute("DELETE FROM "+t+" WHERE node_key IN (SELECT node_key FROM ops_nodes WHERE source_key=?)",(k,))
  c.execute("DELETE FROM ops_nodes WHERE source_key=?",(k,))
  c.execute("DELETE FROM ops_datasets WHERE source_key=?",(k,))
  if k not in raw:continue
  data=json.loads(raw[k])
  c.execute("INSERT INTO ops_datasets VALUES (?,?)",(k,hashes[k]))
  write_node(c,k,data)
  if dump(data)!=dump(read(c,k)):raise ValueError("Operations round-trip mismatch: "+k)
def install(c):
 if is_installed(c):raise ValueError("Phase 10 already installed")
 for sql in schema():c.execute(sql)
 sync(c,source_rows(c))
 if c.execute("PRAGMA foreign_key_check").fetchone():raise ValueError("FK check failed")
