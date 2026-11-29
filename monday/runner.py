#!/usr/bin/env python3
"""Run TellyStrike site scans from a Monday board.

Set a row's Status to "Run scan" and this picks it up, scans the Site URL, and writes back
Score, Grade, Issues, Last scanned, the REPORT.md file and an update with the AI summary.
Rows without Authorized ticked are refused ("Not authorized").

    python3 monday/runner.py --once        # handle queued rows, then exit
    python3 monday/runner.py --serve       # webhook server (what Railway runs). Nothing polls Monday.

--serve: Monday calls POST /hook/<HOOK_SECRET> when a row's Status changes (a change_specific_column_value
webhook on the Status column, created on start). "Run scan" starts a scan within seconds, one scan at a time.
Weekly / Monthly rescans: an internal clock reads the board once a day at RESCAN_HOUR (US Eastern).
While idle the server makes no Monday calls.

Deep scan (HexStrike): Status "Deep scan" runs the normal scan here first, then queues a deep job. The active
tools (nmap, nuclei, ffuf, nikto) run on Bobby's Mac, never here: monday/deep_worker.py asks this server for
jobs (GET /deep/next, bearer WORKER_TOKEN) and posts the findings back (POST /deep/<row id>). This server
then writes the report, the summary and the Status to Monday. The Mac never talks to Monday.

Env (read from ~/.claude/.secrets/tellystrike.env, then ./.env):
    MONDAY_TOKEN            Monday API token (Bobbys Brand account)
    ABLITERATION_API_KEY    AI summary key
    SCAN_BOARD_ID           default 18441790676 (Security Scans)
    HOOK_SECRET, PUBLIC_URL --serve only: secret in the webhook path, and this server's https address
    PORT, RESCAN_HOUR       --serve only: default 8080, and 8 (8am ET)
    WORKER_TOKEN            --serve only: bearer token the local deep scan worker uses
"""
import hmac, json, os, queue, subprocess, sys, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from datetime import date, datetime
try:
    from zoneinfo import ZoneInfo
    ET = ZoneInfo("America/New_York")
except Exception:
    ET = None

RESCAN_DAYS = {"Weekly": 7, "Monthly": 30}


def today():
    return datetime.now(ET).date() if ET else date.today()

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_env():
    for p in (os.path.expanduser("~/.claude/.secrets/tellystrike.env"), os.path.join(ROOT, ".env")):
        if os.path.exists(p):
            for line in open(p):
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    os.environ.setdefault(k.strip(), v.strip().strip('"'))


load_env()
TOKEN = os.environ.get("MONDAY_TOKEN", "")
BOARD = int(os.environ.get("SCAN_BOARD_ID", "18441790676"))
API = os.environ.get("MONDAY_API_URL", "https://api.monday.com/v2")
STATUS_COL, TRIGGER = "scan_status", "Run scan"
DEEP, DEEP_RUNNING = "Deep scan", "Deep scanning"   # deep = the normal scan here, then HexStrike on Bobby's Mac
DEEP_WAIT_S = int(os.environ.get("DEEP_WAIT_H", "12")) * 3600   # how long a deep job waits for the Mac
DEEP_RUN_S = 2 * 3600                                            # how long a claimed deep job may take
COL_IDS = '["site_url","authorized","scan_status","scan_score","rescan","last_scanned","last_findings"]'


def gql(query, variables=None):
    req = urllib.request.Request(API, data=json.dumps({"query": query, "variables": variables or {}}).encode(),
                                 headers={"Authorization": TOKEN, "Content-Type": "application/json",
                                          "API-Version": "2025-04"})
    with urllib.request.urlopen(req, timeout=60) as r:
        d = json.load(r)
    if d.get("errors"):
        raise RuntimeError(json.dumps(d["errors"])[:400])
    return d["data"]


def set_cols(item_id, values):
    gql("mutation($b:ID!,$i:ID!,$v:JSON!){change_multiple_column_values(board_id:$b,item_id:$i,column_values:$v,"
        "create_labels_if_missing:true){id}}", {"b": BOARD, "i": item_id, "v": json.dumps(values)})


def post_update(item_id, html):
    gql("mutation($i:ID!,$b:String!){create_update(item_id:$i,body:$b){id}}", {"i": item_id, "b": html})


def upload_file(item_id, path):
    q = 'mutation ($file: File!) { add_file_to_column (item_id: %s, column_id: "scan_report", file: $file) { id } }' % item_id
    subprocess.run(["curl", "-s", "-X", "POST", API + "/file", "-H", f"Authorization: {TOKEN}",
                    "--form-string", f"query={q}", "--form-string", 'map={"f":"variables.file"}',
                    "-F", f"f=@{path};type=text/markdown"], capture_output=True, timeout=60)


def parse(it, forced=False):
    """A board row -> a scan job, or None when the row is not waiting. forced: the webhook already said Run scan."""
    cv = {c["id"]: c for c in it["column_values"]}
    status = cv.get("scan_status", {}).get("text") or ""
    due = False
    days = RESCAN_DAYS.get(cv.get("rescan", {}).get("text") or "")
    last = (cv.get("last_scanned", {}).get("text") or "")[:10]
    if days and status in ("Done", "Idle", ""):
        try:
            due = (today() - date.fromisoformat(last)).days >= days
        except ValueError:
            due = False
    if forced and status not in (TRIGGER, DEEP):
        return None  # changed again before we got to it
    if not (status in (TRIGGER, DEEP, DEEP_RUNNING) or due):
        return None
    url = ""
    try:
        url = json.loads(cv["site_url"]["value"] or "{}").get("url", "")
    except Exception:
        url = cv.get("site_url", {}).get("text", "")
    auth = '"checked":true' in (cv.get("authorized", {}).get("value") or "").replace(" ", "") \
        or (cv.get("authorized", {}).get("text") or "").lower() in ("v", "true")
    if due and status not in (TRIGGER, DEEP, DEEP_RUNNING) and not (auth and url.strip()):
        return None
    prev = []
    try:
        prev = json.loads(cv.get("last_findings", {}).get("text") or "[]")
    except Exception:
        prev = None
    return {"id": it["id"], "name": it["name"], "url": url.strip(), "authorized": auth,
            "deep": status in (DEEP, DEEP_RUNNING), "deep_only": status == DEEP_RUNNING,
            "prev_score": (cv.get("scan_score", {}).get("text") or "").strip(),
            "prev_findings": prev if isinstance(prev, list) else None,
            "has_prev": bool((cv.get("last_findings", {}).get("text") or "").strip()) and isinstance(prev, list)}


def queued():
    """One read of the whole board: rows set to Run scan plus rows whose rescan is due."""
    d = gql("query($b:[ID!]){boards(ids:$b){items_page(limit:100){items{id name column_values(ids:"
            + COL_IDS + "){id text value}}}}}", {"b": [BOARD]})
    return [j for j in (parse(it) for it in d["boards"][0]["items_page"]["items"]) if j]


def one(item_id):
    """One read of one row, for a webhook event."""
    d = gql("query($i:[ID!]){items(ids:$i){id name column_values(ids:" + COL_IDS + "){id text value}}}", {"i": [str(item_id)]})
    return parse(d["items"][0], forced=True) if d.get("items") else None


def ensure_webhook(url):
    """One Status-column webhook on the board pointing at this server. Returns its id."""
    d = gql("query($b:ID!){webhooks(board_id:$b){id event config}}", {"b": BOARD})
    for w in d.get("webhooks") or []:
        if w.get("event") == "change_specific_column_value" and STATUS_COL in (w.get("config") or ""):
            return w["id"]  # the only status webhook we ever create on this board
    d = gql("mutation($b:ID!,$u:String!,$c:JSON){create_webhook(board_id:$b,url:$u,event:change_specific_column_value,"
            "config:$c){id}}", {"b": BOARD, "u": url, "c": json.dumps({"columnId": STATUS_COL})})
    return d["create_webhook"]["id"]


def esc(s):
    return (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def handle(item, done_label="Done"):
    """Run the normal scan for one row and write it back. True when it finished and wrote a score."""
    iid = item["id"]
    if not item["url"]:
        set_cols(iid, {"scan_status": {"label": "Failed"}})
        post_update(iid, "TellyStrike: no Site URL on this row, nothing scanned.")
        return
    if not item["authorized"]:
        set_cols(iid, {"scan_status": {"label": "Not authorized"}})
        post_update(iid, "TellyStrike did not scan this site because <b>Authorized</b> is not ticked. "
                         "Only tick it when we own the site or the client gave written permission.")
        return
    set_cols(iid, {"scan_status": {"label": "Scanning"}})
    outdir = os.path.join(ROOT, "runs", f"monday-{iid}-{time.strftime('%Y%m%d-%H%M%S')}")
    p = subprocess.run([sys.executable, os.path.join(ROOT, "site", "scan.py"), item["url"], "--out", outdir],
                       capture_output=True, text=True, timeout=1500, env=os.environ.copy())
    rpath = os.path.join(outdir, "result.json")
    if not os.path.exists(rpath):
        set_cols(iid, {"scan_status": {"label": "Failed"}})
        post_update(iid, "TellyStrike scan failed: <pre>" + esc((p.stderr or p.stdout)[-800:]) + "</pre>")
        return
    res = json.load(open(rpath))
    if res.get("error"):
        set_cols(iid, {"scan_status": {"label": "Failed"}, "last_scanned": {"date": str(today())}})
        post_update(iid, "TellyStrike: " + esc(res["error"]))
        return
    c = res["counts"]
    issues = f"{c['critical']} critical, {c['high']} high, {c['medium']} medium, {c['low']} low"
    now_titles = sorted({f["title"] for f in res["findings"] if f["severity"] != "info"})
    cols = {"scan_status": {"label": done_label}, "scan_score": str(res["score"]),
            "scan_grade": {"label": res["grade"]}, "scan_issues": issues,
            "last_scanned": {"date": str(today())}, "last_findings": {"text": json.dumps(now_titles)}}
    change = ""
    if item.get("has_prev"):
        before = set(item["prev_findings"])
        fixed, new = sorted(before - set(now_titles)), sorted(set(now_titles) - before)
        still = len(before & set(now_titles))
        ps = item.get("prev_score") or "?"
        cols["prev_score"] = item.get("prev_score") or ""
        change = (f"<b>Since the last scan:</b> score {esc(ps)} to {res['score']}, "
                  f"{len(fixed)} fixed, {len(new)} new, {still} still open<br>")
        if fixed:
            change += "Fixed: " + esc("; ".join(fixed)) + "<br>"
        if new:
            change += "New: " + esc("; ".join(new)) + "<br>"
        change += "<br>"
        issues_txt = f"{issues}. {len(fixed)} fixed, {len(new)} new since last scan"
        cols["scan_issues"] = issues_txt
    set_cols(iid, cols)
    upload_file(iid, os.path.join(outdir, "REPORT.md"))
    top = [f for f in res["findings"] if f["severity"] != "info"][:10]
    html = (f"<b>TellyStrike scan: {esc(res['target'])}</b><br>Score <b>{res['score']}/100</b> ({res['grade']}), {issues}<br><br>")
    html += change
    if res.get("ai_summary"):
        html += esc(res["ai_summary"]).replace("\n", "<br>") + "<br><br>"
    if top:
        html += "<b>Findings</b><ul>" + "".join(
            f"<li>[{f['severity'].upper()}] {esc(f['title'])}. Fix: {esc(f['fix'])}</li>" for f in top) + "</ul>"
    html += "<i>Non-intrusive scan, ordinary page requests only. Full report in the Report column.</i>"
    post_update(iid, html)
    return True


def run_one(item):
    print(time.strftime("%H:%M:%S"), "deep scan" if item.get("deep") else "scan", item["id"], item["url"], flush=True)
    try:
        if not item.get("deep"):
            handle(item)
        elif item.get("deep_only"):  # the normal scan already ran before a restart: just wait for the Mac again
            if item["url"] and item["authorized"]:
                deep_queue(item)
        elif handle(item, done_label=DEEP_RUNNING):
            deep_queue(item)
            post_update(item["id"], "Deep scan queued. The active tools run on Bobby's Mac, so it starts when that Mac "
                                    "is on. The results will be posted here.")
    except Exception as e:
        print("error", item["id"], e, flush=True)
        try:
            set_cols(item["id"], {"scan_status": {"label": "Failed"}})
            post_update(item["id"], "TellyStrike error: " + esc(str(e)[:400]))
        except Exception:
            pass


def tick():
    for item in queued():
        run_one(item)


# ---- deep scan jobs (the tools run on Bobby's Mac, see deep_worker.py) ----
DEEP_JOBS = {}   # row id -> {"id", "url", "name", "state": queued|claimed, "created", "claimed"}


def deep_queue(item):
    with LOCK:
        if item["id"] in DEEP_JOBS:
            return  # already waiting or running on the Mac
        DEEP_JOBS[item["id"]] = {"id": item["id"], "url": item["url"], "name": item["name"], "state": "queued",
                                 "created": time.time(), "claimed": 0}


def deep_next():
    with LOCK:
        ready = sorted((j for j in DEEP_JOBS.values() if j["state"] == "queued"), key=lambda j: j["created"])
        if not ready:
            return None
        ready[0].update(state="claimed", claimed=time.time())
        return {k: ready[0][k] for k in ("id", "url", "name")}


def deep_finish(item_id, body):
    """Write a deep scan's results to the row. Runs on the worker thread."""
    with LOCK:
        job = DEEP_JOBS.pop(str(item_id), None)
    if not job:
        return "no deep job for row %s" % item_id
    if not body.get("ok"):
        set_cols(item_id, {"scan_status": {"label": "Failed"}})
        post_update(item_id, "Deep scan did not finish: " + esc(str(body.get("error") or "unknown problem")[:600]))
        return "deep scan failed for row %s" % item_id
    findings = [f for f in (body.get("findings") or []) if isinstance(f, dict) and f.get("title")]
    real = [f for f in findings if f.get("severity") != "info"]
    c = {s: sum(1 for f in findings if f.get("severity") == s) for s in ("critical", "high", "medium", "low")}
    counts = f"{c['critical']} critical, {c['high']} high, {c['medium']} medium, {c['low']} low"
    summary = None
    try:
        sys.path.insert(0, os.path.join(ROOT, "site"))
        import scan
        summary = scan.ai_summary(job["url"], findings, "deep scan", "see findings") if real else None
    except Exception as e:
        summary = None
        print("deep summary failed", e, flush=True)
    if body.get("report_md"):
        outdir = os.path.join(ROOT, "runs", f"deep-{item_id}-{time.strftime('%Y%m%d-%H%M%S')}")
        os.makedirs(outdir, exist_ok=True)
        path = os.path.join(outdir, "DEEP-REPORT.md")
        open(path, "w").write(str(body["report_md"])[:400000])
        upload_file(item_id, path)
    html = f"<b>Deep scan (HexStrike): {esc(job['url'])}</b><br>{counts}<br><br>"
    if summary:
        html += esc(summary).replace("\n", "<br>") + "<br><br>"
    if real:
        html += "<b>Findings</b><ul>" + "".join(
            f"<li>[{esc(str(f.get('severity', '')).upper())}] {esc(f['title'])}. {esc(str(f.get('detail', ''))[:200])}</li>"
            for f in real[:15]) + "</ul>"
    else:
        html += "Nothing above informational was found by the deep tools.<br>"
    tools = body.get("tools") or {}
    if tools:
        html += "<i>Tools: " + esc(", ".join(f"{k} ({v})" for k, v in tools.items())) + ". Full output in the Report column.</i>"
    set_cols(item_id, {"scan_status": {"label": "Done"}, "last_scanned": {"date": str(today())}})
    post_update(item_id, html)
    return "deep scan written for row %s" % item_id


def deep_expire():
    """Deep jobs the Mac never picked up or never finished. Called by the clock, returns row ids to fail."""
    now, out = time.time(), []
    with LOCK:
        for j in list(DEEP_JOBS.values()):
            if (j["state"] == "queued" and now - j["created"] > DEEP_WAIT_S) or \
               (j["state"] == "claimed" and now - j["claimed"] > DEEP_RUN_S):
                out.append((j["id"], j["state"]))
                del DEEP_JOBS[j["id"]]
    return out


# ---- webhook server (--serve) ----
Q = queue.Queue()
PENDING = set()   # item ids queued or being scanned
RECENT = {}       # item id -> time of the last accepted event, to drop repeat deliveries
LOCK = threading.Lock()
STATE = {"webhook": None, "error": "", "last": [], "sweep_day": ""}
SETUP_RETRY = 15 * 60


def note(text, error=False):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), text, flush=True)
    with LOCK:
        STATE["last"] = ([time.strftime("%m-%d %H:%M ") + text] + STATE["last"])[:15]
        STATE["error"] = text if error else ""


def enqueue(kind, item_id=None, payload=None):
    if kind in ("deep_result", "deep_expired"):
        Q.put((kind, item_id, payload))
        return True
    if item_id is not None:
        with LOCK:
            if item_id in PENDING:
                return False
            PENDING.add(item_id)
    Q.put((kind, item_id, None))
    return True


def worker(hook_url):
    """The only thread that talks to Monday or scans. One job at a time."""
    while True:
        kind, item_id, payload = Q.get()
        try:
            if kind == "setup":
                STATE["webhook"] = ensure_webhook(hook_url)
                note("webhook ready (%s)" % STATE["webhook"])
                enqueue("sweep")  # rows set to Run scan while the server was down
            elif kind == "sweep":
                jobs = queued()
                note("board read: %d waiting" % len(jobs))
                for j in jobs:
                    run_one(j)
            elif kind == "item":
                j = one(item_id)
                if j:
                    run_one(j)
                    note("scan finished for row %s" % item_id)
                else:
                    note("row %s is no longer set to %s, skipped" % (item_id, TRIGGER))
            elif kind == "deep_result":
                note(deep_finish(item_id, payload or {}))
            elif kind == "deep_expired":
                set_cols(item_id, {"scan_status": {"label": "Failed"}})
                post_update(item_id, "Deep scan did not run: " + (
                    "Bobby's Mac was not on to run it." if payload == "queued" else "it started on Bobby's Mac but never finished.")
                    + " The normal scan results above still stand. Set Status to Deep scan to try again.")
                note("deep scan expired for row %s" % item_id)
        except Exception as e:
            note("%s failed: %s" % (kind, str(e)[:300]), error=True)
        finally:
            if item_id is not None and kind == "item":
                with LOCK:
                    PENDING.discard(item_id)
            Q.task_done()


def clock(hook_url):
    """Ticks every 30 seconds and never calls Monday itself. It only queues work."""
    hour = int(os.environ.get("RESCAN_HOUR", "8"))
    setup_at = 0
    while True:
        now = time.time()
        for iid, state in deep_expire():
            enqueue("deep_expired", iid, state)
        if hook_url and not STATE["webhook"]:
            if now >= setup_at:
                setup_at = now + SETUP_RETRY
                enqueue("setup")
        else:
            et = datetime.now(ET) if ET else datetime.now()
            day = et.date().isoformat()
            if not STATE["sweep_day"]:
                STATE["sweep_day"] = day if et.hour >= hour else "before"  # the start-up sweep covers today
            elif et.hour >= hour and STATE["sweep_day"] != day:
                STATE["sweep_day"] = day
                enqueue("sweep")  # the one daily board read, for Weekly / Monthly rescans
        time.sleep(30)


def on_event(ev):
    if str(ev.get("boardId", "")) != str(BOARD):
        return "ignored: other board"
    if ev.get("columnId") != STATUS_COL:
        return "ignored: other column"
    label = (((ev.get("value") or {}).get("label")) or {}).get("text", "")
    if label not in (TRIGGER, DEEP):
        return 'ignored: status "%s"' % label
    item = str(ev.get("pulseId") or ev.get("itemId") or "")
    if not item:
        return "ignored: no row id"
    now = time.time()
    with LOCK:
        if now - RECENT.get((item, label), 0) < 60:
            return "ignored: duplicate"
        RECENT[(item, label)] = now
    return ("queued row %s" % item) if enqueue("item", item) else "ignored: already queued"


class Hook(BaseHTTPRequestHandler):
    secret = ""

    def log_message(self, *a):
        pass

    def _send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.rstrip("/") in ("", "/health"):
            with LOCK:
                return self._send(200, {"ok": True, "webhook": bool(STATE["webhook"]), "queue": Q.qsize(),
                                        "busy": len(PENDING), "deep_waiting": len(DEEP_JOBS),
                                        "error": STATE["error"], "last": STATE["last"]})
        if self.path.rstrip("/") == "/deep/next" and self._worker_ok():
            return self._send(200, {"job": deep_next()})
        self._send(404, {"error": "not found"})

    def _worker_ok(self):
        token = os.environ.get("WORKER_TOKEN", "")
        return bool(token) and hmac.compare_digest(self.headers.get("Authorization") or "", "Bearer " + token)

    def do_POST(self):
        parts = [p for p in self.path.split("?")[0].split("/") if p]
        deep = len(parts) == 2 and parts[0] == "deep" and parts[1].isdigit() and self._worker_ok()
        if not deep and not (len(parts) == 2 and parts[0] == "hook" and self.secret and hmac.compare_digest(parts[1], self.secret)):
            return self._send(404, {"error": "not found"})
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if n > 5_000_000:
                return self._send(413, {"error": "too large"})
            body = json.loads(self.rfile.read(n) or b"{}") if n else {}
        except Exception:
            return self._send(400, {"error": "bad json"})
        if deep:  # the Mac posting a deep scan's findings
            with LOCK:
                known = parts[1] in DEEP_JOBS
            if known:
                enqueue("deep_result", parts[1], body)
            return self._send(200 if known else 404, {"ok": known})
        if "challenge" in body:  # Monday checks the address when the webhook is created
            return self._send(200, {"challenge": body["challenge"]})
        result = on_event(body.get("event") or {})
        print(time.strftime("%Y-%m-%d %H:%M:%S"), "webhook:", result, flush=True)
        self._send(200, {"ok": True, "result": result})


def serve():
    secret = os.environ.get("HOOK_SECRET", "")
    if not secret:
        sys.exit("HOOK_SECRET is not set")
    public = os.environ.get("PUBLIC_URL", "").rstrip("/")
    if public and not public.startswith("http"):
        public = "https://" + public
    hook_url = "%s/hook/%s" % (public, secret) if public else ""
    Hook.secret = secret
    threading.Thread(target=worker, args=(hook_url,), daemon=True).start()
    threading.Thread(target=clock, args=(hook_url,), daemon=True).start()
    port = int(os.environ.get("PORT", "8080"))
    print("listening on", port, "| public url:", public or "(none, webhook not created)", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Hook).serve_forever()


def main():
    if not TOKEN:
        sys.exit("MONDAY_TOKEN missing: add it to ~/.claude/.secrets/tellystrike.env")
    if "--serve" in sys.argv:
        serve()
    elif "--watch" in sys.argv:
        sys.exit("--watch was removed: it read the board every minute and used up Monday's daily API limit. Use --serve.")
    else:
        tick()


if __name__ == "__main__":
    main()
