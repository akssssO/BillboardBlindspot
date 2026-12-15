from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse
from pathlib import Path
import json, sqlite3, hashlib, datetime, mimetypes, os, threading, uuid

BASE = Path(__file__).parent
DB = BASE / "data" / "billboardblindspot.db"
STATIC = BASE / "static"
LOCK = threading.Lock()

def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")

def digest(value):
    if isinstance(value, bytes):
        raw = value
    else:
        raw = str(value).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()

def connect():
    DB.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c

def init_db(reset=False):
    with connect() as c:
        if reset and DB.exists():
            c.execute("DROP TABLE IF EXISTS events")
            c.execute("DROP TABLE IF EXISTS incidents")
            c.execute("DROP TABLE IF EXISTS assets")
            c.execute("DROP TABLE IF EXISTS billboards")
            c.execute("DROP TABLE IF EXISTS schedules")
            c.execute("DROP TABLE IF EXISTS findings")
        c.executescript("""
        CREATE TABLE IF NOT EXISTS billboards(id TEXT PRIMARY KEY, name TEXT, city TEXT, controller TEXT, firmware TEXT, status TEXT, identity TEXT, expected_peer TEXT);
        CREATE TABLE IF NOT EXISTS assets(id TEXT PRIMARY KEY, name TEXT, campaign TEXT, advertiser TEXT, approved_hash TEXT, observed_hash TEXT, status TEXT, approval TEXT, size INTEGER);
        CREATE TABLE IF NOT EXISTS schedules(id TEXT PRIMARY KEY, billboard_id TEXT, campaign TEXT, asset_id TEXT, start_at TEXT, end_at TEXT, account TEXT, approved INTEGER);
        CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY, title TEXT, category TEXT, severity TEXT, billboard_id TEXT, asset_id TEXT, stage TEXT, status TEXT, created_at TEXT, summary TEXT, evidence TEXT);
        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, category TEXT, message TEXT, entity TEXT, severity TEXT);
        CREATE TABLE IF NOT EXISTS findings(id TEXT PRIMARY KEY, title TEXT, severity TEXT, area TEXT, description TEXT, impact TEXT, remediation TEXT, status TEXT);
        """)
        count = c.execute("SELECT COUNT(*) FROM billboards").fetchone()[0]
        if count == 0:
            boards = [
                ("BB-NYC-001","Central Avenue Digital Display","New York","CTRL-AX91","4.8.2","Online","CTRL-AX91 / 10.24.1.11","media.cdn.local"),
                ("BB-NYC-002","Riverside Advertising Screen","New York","CTRL-BK22","4.8.2","Online","CTRL-BK22 / 10.24.1.12","media.cdn.local"),
                ("BB-LDN-001","City Centre Display","London","CTRL-CL37","4.7.9","Online","CTRL-CL37 / 10.31.4.21","media.cdn.local"),
                ("BB-LDN-002","Transit Junction Billboard","London","CTRL-DM48","4.8.2","Offline","CTRL-DM48 / 10.31.4.22","media.cdn.local"),
                ("BB-SIN-001","Commercial District Display","Singapore","CTRL-EN53","4.8.2","Online","CTRL-EN53 / 10.42.8.31","media.cdn.local"),
                ("BB-SIN-002","Waterfront Digital Screen","Singapore","CTRL-FP64","4.8.1","Online","CTRL-FP64 / 10.42.8.32","media.cdn.local"),
            ]
            c.executemany("INSERT INTO billboards VALUES(?,?,?,?,?,?,?,?)", boards)
            samples = [
                ("AST-204","Spring Collection — Master Creative","SPRING-26","Northstar Retail",digest("approved spring collection creative v1"),digest("approved spring collection creative v1"),"Verified","APR-8821",2481200),
                ("AST-205","City Transit Public Notice","TRANSIT-26","Metro Authority",digest("approved transit notice v3"),digest("approved transit notice v3"),"Verified","APR-8828",982400),
                ("AST-206","Weekend Offers — Video","WEEKEND-26","Northstar Retail",digest("approved weekend offers video"),digest("approved weekend offers video"),"Verified","APR-8832",5820100),
                ("AST-207","Waterfront Festival Creative","FEST-26","Harbour Events",digest("approved waterfront festival artwork"),digest("approved waterfront festival artwork"),"Pending","",1763000),
            ]
            c.executemany("INSERT INTO assets VALUES(?,?,?,?,?,?,?,?,?)", samples)
            schedules = [
                ("SCH-401","BB-NYC-001","SPRING-26","AST-204","2026-12-13T08:00","2026-12-20T22:00","scheduler.ops",1),
                ("SCH-402","BB-NYC-002","TRANSIT-26","AST-205","2026-12-12T06:00","2026-12-19T23:00","scheduler.ops",1),
                ("SCH-403","BB-LDN-001","WEEKEND-26","AST-206","2026-12-13T09:00","2026-12-15T23:00","scheduler.ops",1),
                ("SCH-404","BB-SIN-001","FEST-26","AST-207","2026-12-14T07:00","2026-12-18T22:00","scheduler.ops",0),
            ]
            c.executemany("INSERT INTO schedules VALUES(?,?,?,?,?,?,?,?)", schedules)
            c.execute("INSERT INTO events(ts,category,message,entity,severity) VALUES(?,?,?,?,?)",(now(),"Baseline","Simulation environment initialised","SYSTEM","Info"))
        if c.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 0:
            rows = [
                ("F-101","Session expiry is not enforced consistently","High","Management portal","A simulated privileged session remains active beyond the configured idle window.","An unattended session could permit unauthorised administrative actions.","Enforce server-side idle and absolute session timeouts; rotate session identifiers.","Open"),
                ("F-102","Upload approval is not bound to file digest","Critical","Content upload","The approval record references an asset ID but does not bind the approved digest to the uploaded bytes.","A substituted file could inherit an earlier approval state.","Bind approval to SHA-256, re-check at each transfer, and reject digest drift.","Open"),
                ("F-103","Schedule mutation lacks object-level authorisation","High","Scheduling API","A simulated operator role can modify a campaign outside its assigned display group.","Unauthorised content could be scheduled on unrelated displays.","Enforce server-side object-level policy on every schedule mutation.","Open"),
                ("F-104","Controller peer allowlist is incomplete","Medium","Network communications","The baseline policy does not explicitly reject unknown management peers.","Unexpected endpoints may communicate with a controller.","Use mutual authentication and explicit destination allowlists.","Open"),
                ("F-105","Remote administration approvals are not dual-controlled","Medium","Remote administration","Sensitive controller actions do not require a second approver in the test configuration.","A single compromised account could perform high-impact changes.","Require step-up authentication and dual approval for sensitive actions.","Open"),
            ]
            c.executemany("INSERT INTO findings VALUES(?,?,?,?,?,?,?,?)", rows)

def rows(sql, args=()):
    with connect() as c:
        return [dict(r) for r in c.execute(sql,args).fetchall()]

def one(sql,args=()):
    with connect() as c:
        r=c.execute(sql,args).fetchone()
        return dict(r) if r else None

def event(category,message,entity="SYSTEM",severity="Info"):
    with connect() as c:
        c.execute("INSERT INTO events(ts,category,message,entity,severity) VALUES(?,?,?,?,?)",(now(),category,message,entity,severity))

def incident(title,category,severity,board,asset,stage,summary,evidence):
    iid="INC-"+uuid.uuid4().hex[:6].upper()
    with connect() as c:
        c.execute("INSERT INTO incidents VALUES(?,?,?,?,?,?,?,?,?,?,?)",(iid,title,category,severity,board,asset,stage,"Open",now(),summary,json.dumps(evidence)))
    event(category,title,board,severity)
    return one("SELECT * FROM incidents WHERE id=?",(iid,))

def dashboard():
    boards=rows("SELECT * FROM billboards")
    assets=rows("SELECT * FROM assets")
    incidents=rows("SELECT * FROM incidents ORDER BY created_at DESC")
    events=rows("SELECT * FROM events ORDER BY id DESC LIMIT 12")
    schedules=rows("SELECT * FROM schedules")
    findings=rows("SELECT * FROM findings")
    local_now=datetime.datetime.now().strftime("%Y-%m-%dT%H:%M")
    active_deliveries=sum(bool(x["approved"]) and x["start_at"]<=local_now<=x["end_at"] for x in schedules)
    return {
      "billboards":len(boards),"online":sum(x["status"]=="Online" for x in boards),
      "offline":sum(x["status"]=="Offline" for x in boards),
      "verified_assets":sum(x["status"]=="Verified" for x in assets),
      "unverified_assets":sum(x["status"]!="Verified" for x in assets),
      "open_incidents":sum(x["status"]=="Open" for x in incidents),
      "critical_high":sum(x["severity"] in ("Critical","High") and x["status"]=="Open" for x in incidents),
      "schedule_exceptions":sum(not x["approved"] for x in schedules),
      "active_deliveries":active_deliveries,
      "identity_review":sum(x["status"]=="Review" for x in boards),
      "open_findings":sum(x["status"]=="Open" for x in findings),
      "incidents":incidents,"events":events,"boards_data":boards,"assets_data":assets,
      "categories":{k:sum(i["category"]==k for i in incidents) for k in sorted(set(i["category"] for i in incidents))}
    }

def execute_scenario(sid):
    # Each scenario is deterministic in its evidence and repeatable after reset.
    if sid=="creative":
        asset=one("SELECT * FROM assets WHERE id='AST-204'")
        altered=digest("modified spring collection creative - injected replacement")
        with connect() as c:
            c.execute("UPDATE assets SET observed_hash=?,status='Modified' WHERE id='AST-204'",(altered,))
        evidence={"approved_sha256":asset["approved_hash"],"observed_sha256":altered,"first_observed_discrepancy":"Media Distributor → Scheduling Platform","comparison":"mismatch","agents":["Content Provenance Agent","Threat Investigation Agent"]}
        inc=incident("Creative asset differs from approved master","Content integrity","Critical","BB-NYC-001","AST-204","Media Distributor → Scheduling Platform","The delivered creative digest differs from the approved master. The first observed mismatch is recorded; the original entry point is not established.",evidence)
        return {"incident":inc,"agents":[{"name":"Content Provenance Agent","result":"Digest mismatch confirmed","confidence":1.0,"evidence":"Approved and observed SHA-256 values differ."},{"name":"Threat Investigation Agent","result":"Affected campaign and display identified","confidence":0.96,"evidence":"AST-204 is assigned to SPRING-26 on BB-NYC-001."}]}
    if sid=="schedule":
        with connect() as c:
            c.execute("UPDATE schedules SET campaign='UNAPPROVED-CAMPAIGN',asset_id='AST-207',account='external.contractor',approved=0 WHERE id='SCH-401'")
        evidence={"schedule_id":"SCH-401","approved_campaign":"SPRING-26","observed_campaign":"UNAPPROVED-CAMPAIGN","account":"external.contractor","approval":"missing"}
        inc=incident("Unapproved campaign inserted into display schedule","Scheduling integrity","High","BB-NYC-001","AST-207","Scheduling Platform","Observed schedule differs from the authorised campaign record; simulated audit evidence attributes the change to external.contractor.",evidence)
        return {"incident":inc,"agents":[{"name":"Scheduling Intelligence Agent","result":"Unauthorised schedule mutation detected","confidence":0.99,"evidence":"Campaign and account differ from approved schedule."},{"name":"Threat Investigation Agent","result":"One display is confirmed affected in this simulation","confidence":0.94,"evidence":"SCH-401 references BB-NYC-001."}]}
    if sid=="identity":
        with connect() as c:
            c.execute("UPDATE billboards SET status='Review',identity='CTRL-AX91 / 10.88.9.77 (conflicting peer)' WHERE id='BB-NYC-001'")
        evidence={"registered_identity":"CTRL-AX91 / 10.24.1.11","observed_identity":"CTRL-AX91 / 10.88.9.77","management_peer":"unknown-mgmt.local","checks":["controller identity","network segment","management peer"]}
        inc=incident("Conflicting controller identity observed","Device identity","High","BB-NYC-001",None,"Controller / Network","A second observed identity conflicts with the registered controller profile. The simulation cannot establish physical device ownership.",evidence)
        return {"incident":inc,"agents":[{"name":"Billboard Identity Agent","result":"Identity mismatch detected","confidence":0.98,"evidence":"Observed network identity conflicts with registered profile."},{"name":"Behaviour Analysis Agent","result":"Unexpected management peer observed","confidence":0.91,"evidence":"Peer is absent from the controller allowlist."}]}
    if sid=="firmware":
        with connect() as c:
            c.execute("UPDATE billboards SET firmware='4.9.0-test',status='Review' WHERE id='BB-SIN-001'")
        evidence={"approved_firmware":"4.8.2","observed_firmware":"4.9.0-test","package_sha256":digest("unverified test firmware package"),"source":"unknown-update.local","remote_admin":"single-operator session","signature_state":"Not verified"}
        inc=incident("Unverified firmware package and remote administration","Firmware trust","Critical","BB-SIN-001",None,"Firmware / Remote Administration","A test update has unverified provenance and a remote administration event without a second approver. This does not establish a malicious firmware implant.",evidence)
        return {"incident":inc,"agents":[{"name":"Firmware and Supply-Chain Trust Agent","result":"Update provenance not verified","confidence":0.97,"evidence":"Source is not approved and signature state is unverified."},{"name":"Threat Investigation Agent","result":"Remote administration evidence correlated","confidence":0.9,"evidence":"Single-operator session is recorded in the scenario."}]}
    raise ValueError("Unknown scenario")

def reset():
    init_db(reset=True)
    event("Reset","Simulation returned to baseline","SYSTEM","Info")
    return dashboard()

def api(method,path,body):
    # Keep first-run and empty database recovery reliable even when the API
    # handler is imported by a runner that skipped the module entry point.
    with LOCK:
        init_db()
    if path=="/api/health": return {"ok":True,"service":"BillboardBlindspot","mode":"controlled simulation"}
    if path=="/api/dashboard": return dashboard()
    if path=="/api/billboards": return rows("SELECT * FROM billboards ORDER BY id")
    if path=="/api/behaviour":
        boards=rows("SELECT * FROM billboards")
        return {"controllers":len(boards),"online":sum(x["status"]=="Online" for x in boards),"offline":sum(x["status"]=="Offline" for x in boards),"review":sum(x["status"]=="Review" for x in boards),"approved_delivery_peers":sum(bool(x["expected_peer"]) for x in boards)}
    if path=="/api/assets": return rows("SELECT * FROM assets ORDER BY id")
    if path=="/api/verify" and method=="POST":
        aid=body.get("asset_id","")
        asset=one("SELECT * FROM assets WHERE id=?",(aid,))
        if not asset: raise ValueError("Unknown content asset")
        status="Verified" if asset["approved_hash"] and asset["approved_hash"]==asset["observed_hash"] else "Modified"
        with connect() as c: c.execute("UPDATE assets SET status=? WHERE id=?",(status,aid))
        event("Content verification",f"{aid} digest comparison: {status}",aid,"Info" if status=="Verified" else "High")
        return {"asset_id":aid,"status":status,"approved_sha256":asset["approved_hash"],"observed_sha256":asset["observed_hash"],"matches":status=="Verified"}
    if path=="/api/incidents": return rows("SELECT * FROM incidents ORDER BY created_at DESC")
    if path=="/api/events": return rows("SELECT * FROM events ORDER BY id DESC LIMIT 100")
    if path=="/api/schedules": return rows("SELECT * FROM schedules ORDER BY id")
    if path=="/api/schedules/authorize" and method=="POST":
        sid=body.get("schedule_id","")
        schedule=one("SELECT * FROM schedules WHERE id=?",(sid,))
        if not schedule: raise ValueError("Unknown schedule")
        with connect() as c: c.execute("UPDATE schedules SET approved=1 WHERE id=?",(sid,))
        event("Schedule authorization",f"Schedule {sid} approved by local operator",sid,"Info")
        return one("SELECT * FROM schedules WHERE id=?",(sid,))
    if path=="/api/findings": return rows("SELECT * FROM findings ORDER BY severity DESC")
    if path=="/api/supply-chain" or path.startswith("/api/supply-chain/"):
        aid=path.rsplit("/",1)[-1] if path!="/api/supply-chain" else "AST-204"
        asset=one("SELECT * FROM assets WHERE id=?",(aid,))
        if not asset: raise ValueError("Unknown content asset")
        stages=[
          {"id":"advertiser","name":"Advertiser","detail":"Northstar Retail","state":"Verified"},
          {"id":"agency","name":"Creative Agency","detail":"Studio Meridian","state":"Verified"},
          {"id":"distributor","name":"Media Distributor","detail":"Aster Media Exchange","state":"Verified"},
          {"id":"scheduler","name":"Scheduling Platform","detail":"Slotline CMS","state":"Verified"},
          {"id":"operator","name":"Display Operator","detail":"Urban Display Operations","state":"Verified"},
          {"id":"controller","name":"Physical Billboard Controller","detail":"CTRL-AX91","state":"Verified"}]
        if asset["status"]!="Verified":
            for stage in stages[2:]: stage["state"]="Review"
        incident_row=one("SELECT stage FROM incidents WHERE asset_id=? ORDER BY created_at DESC LIMIT 1",(aid,))
        if incident_row and asset["status"]!="Verified": stages[2]["detail"]+=" · first observed difference"
        return {"asset":asset,"stages":stages}
    if path=="/api/agents":
        return [{"name":"Content Provenance Agent","focus":"Asset hashes, approvals and transfer lineage","mode":"Deterministic evidence rules"},
        {"name":"Billboard Identity Agent","focus":"Registered and observed controller identity","mode":"Deterministic evidence rules"},
        {"name":"Behaviour Analysis Agent","focus":"Communication baselines and deviations","mode":"Deterministic evidence rules"},
        {"name":"Scheduling Intelligence Agent","focus":"Approved versus observed schedules","mode":"Deterministic evidence rules"},
        {"name":"Firmware and Supply-Chain Trust Agent","focus":"Firmware provenance and infrastructure trust","mode":"Deterministic evidence rules"},
        {"name":"Threat Investigation Agent","focus":"Cross-domain evidence correlation","mode":"Deterministic evidence rules"}]
    if path=="/api/assessment/run" and method=="POST":
        event("Security assessment","Local configuration checks completed","ASSESSMENT","Info")
        return {"completed":True,"scope":"Local simulated configuration only","findings":rows("SELECT * FROM findings ORDER BY severity DESC"),"checked_at":now()}
    if path.startswith("/api/scenarios/") and method=="POST":
        sid=path.rsplit("/",1)[-1]
        result=execute_scenario(sid)
        return {"result":result,"dashboard":dashboard()}
    if path=="/api/reset" and method=="POST": return reset()
    if path.startswith("/api/incidents/") and path.endswith("/close") and method=="POST":
        iid=path.split("/")[-2]
        with connect() as c: c.execute("UPDATE incidents SET status='Closed' WHERE id=?",(iid,))
        event("Investigation","Incident marked closed",iid,"Info")
        return one("SELECT * FROM incidents WHERE id=?",(iid,))
    if path=="/api/report" and method=="POST":
        payload=dashboard()
        payload["generated_at"]=now()
        payload["report_id"]="RPT-"+uuid.uuid4().hex[:8].upper()
        payload["scope"]="Controlled local simulation; no external infrastructure contacted."
        payload["limitations"]=["A matching digest establishes byte equality only.","First observed discrepancy is not necessarily the original compromise point.","Simulated identity and event records do not attest physical hardware."]
        return payload
    if path=="/api/upload" and method=="POST":
        name=body.get("name","uploaded-sample.bin")
        content=body.get("content","").encode("utf-8")
        aid="AST-"+uuid.uuid4().hex[:5].upper()
        h=digest(content)
        with connect() as c:
            c.execute("INSERT INTO assets VALUES(?,?,?,?,?,?,?,?,?)",(aid,name,"USER-UPLOAD","Local operator",h,h,"Pending","",len(content)))
        event("Asset registration",f"Registered {name} with calculated SHA-256",aid,"Info")
        return {"id":aid,"name":name,"sha256":h,"size":len(content),"status":"Pending approval"}
    return {"error":"Not found"}

class Handler(BaseHTTPRequestHandler):
    def send_json(self,obj,status=200):
        data=json.dumps(obj).encode()
        self.send_response(status); self.send_header("Content-Type","application/json"); self.send_header("Content-Length",str(len(data))); self.send_header("Access-Control-Allow-Origin","*"); self.send_header("Access-Control-Allow-Private-Network","true"); self.end_headers(); self.wfile.write(data)
    def do_OPTIONS(self):
        self.send_response(204); self.send_header("Access-Control-Allow-Origin","*"); self.send_header("Access-Control-Allow-Headers","Content-Type"); self.send_header("Access-Control-Allow-Methods","GET,POST,OPTIONS"); self.send_header("Access-Control-Allow-Private-Network","true"); self.end_headers()
    def do_GET(self):
        path=urlparse(self.path).path
        if path.startswith("/api/"):
            try: self.send_json(api("GET",path,{}))
            except Exception as e: self.send_json({"error":str(e)},500)
            return
        target=STATIC / ("index.html" if path=="/" else path.lstrip("/"))
        if not target.resolve().is_relative_to(STATIC.resolve()) or not target.exists():
            self.send_error(404); return
        data=target.read_bytes(); typ=mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        self.send_response(200); self.send_header("Content-Type",typ); self.send_header("Content-Length",str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_POST(self):
        path=urlparse(self.path).path
        try:
            length=int(self.headers.get("Content-Length",0)); body=json.loads(self.rfile.read(length) or b"{}")
            self.send_json(api("POST",path,body))
        except ValueError as e: self.send_json({"error":str(e)},400)
        except Exception as e: self.send_json({"error":str(e)},500)
    def log_message(self,*args): pass

if __name__=="__main__":
    init_db()
    host="0.0.0.0"
    port=int(os.environ.get("PORT","8765"))
    server=ThreadingHTTPServer((host,port),Handler)
    print(f"BillboardBlindspot running at http://{host}:{port}")
    server.serve_forever()
