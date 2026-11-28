#!/usr/bin/env python3
"""Run TellyStrike site scans from a Monday board.

Set a row's Status to "Run scan" and this picks it up, scans the Site URL, and writes back
Score, Grade, Issues, Last scanned, the REPORT.md file and an update with the AI summary.
Rows without Authorized ticked are refused ("Not authorized").

    python3 monday/runner.py --once        # handle queued rows, then exit
    python3 monday/runner.py --watch 60    # poll every 60s (what launchd runs)

Env (read from ~/.claude/.secrets/tellystrike.env, then ./.env):
    MONDAY_TOKEN            Monday API token (Bobbys Brand account)
    ABLITERATION_API_KEY    AI summary key
    SCAN_BOARD_ID           default 18441790676 (Security Scans)
"""
import json, os, subprocess, sys, time, urllib.request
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
API = "https://api.monday.com/v2"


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


def queued():
    d = gql("query($b:[ID!]){boards(ids:$b){items_page(limit:100){items{id name column_values(ids:"
            "[\"site_url\",\"authorized\",\"scan_status\",\"scan_score\",\"rescan\",\"last_scanned\",\"last_findings\"]){id text value}}}}}", {"b": [BOARD]})
    out = []
    for it in d["boards"][0]["items_page"]["items"]:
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
        if status == "Run scan" or due:
            url = ""
            try:
                url = json.loads(cv["site_url"]["value"] or "{}").get("url", "")
            except Exception:
                url = cv.get("site_url", {}).get("text", "")
            auth = '"checked":true' in (cv.get("authorized", {}).get("value") or "").replace(" ", "") \
                or (cv.get("authorized", {}).get("text") or "").lower() in ("v", "true")
            if due and status != "Run scan" and not (auth and url.strip()):
                continue
            prev = []
            try:
                prev = json.loads(cv.get("last_findings", {}).get("text") or "[]")
            except Exception:
                prev = None
            out.append({"id": it["id"], "name": it["name"], "url": url.strip(), "authorized": auth,
                        "prev_score": (cv.get("scan_score", {}).get("text") or "").strip(),
                        "prev_findings": prev if isinstance(prev, list) else None,
                        "has_prev": bool((cv.get("last_findings", {}).get("text") or "").strip()) and isinstance(prev, list)})
    return out


def esc(s):
    return (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def handle(item):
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
    cols = {"scan_status": {"label": "Done"}, "scan_score": str(res["score"]),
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


def tick():
    for item in queued():
        print(time.strftime("%H:%M:%S"), "scan", item["id"], item["url"], flush=True)
        try:
            handle(item)
        except Exception as e:
            print("error", item["id"], e, flush=True)
            try:
                set_cols(item["id"], {"scan_status": {"label": "Failed"}})
                post_update(item["id"], "TellyStrike error: " + esc(str(e)[:400]))
            except Exception:
                pass


def main():
    if not TOKEN:
        sys.exit("MONDAY_TOKEN missing: add it to ~/.claude/.secrets/tellystrike.env")
    if "--watch" in sys.argv:
        every = int(sys.argv[sys.argv.index("--watch") + 1])
        while True:
            try:
                tick()
            except Exception as e:
                print("poll error", e, flush=True)
            time.sleep(every)
    else:
        tick()


if __name__ == "__main__":
    main()
