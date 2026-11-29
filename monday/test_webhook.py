#!/usr/bin/env python3
"""Runs the webhook runner against a fake Monday. No real API calls, no real scans.

    python3 monday/test_webhook.py
"""
import json, os, socket, sys, threading, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from fake_monday import FakeMonday, wait_for

fake = FakeMonday(board_id="77").start()
s = socket.socket(); s.bind(("127.0.0.1", 0)); PORT = s.getsockname()[1]; s.close()
os.environ.update(MONDAY_API_URL=fake.url, MONDAY_TOKEN="fake", SCAN_BOARD_ID="77", HOOK_SECRET="s3cret",
                  PUBLIC_URL="http://127.0.0.1:%d" % PORT, PORT=str(PORT), RESCAN_HOUR="25", WORKER_TOKEN="wtok")  # hour 25 = no daily read in the test
import runner

SCANS = []
real_handle = runner.handle


def handle(item, done_label="Done"):  # the authorized path would run a real scan: record it instead
    if item["url"] and item["authorized"]:
        SCANS.append(item["id"]); time.sleep(1.5)
        runner.set_cols(item["id"], {"scan_status": {"label": done_label}})
        return True
    return real_handle(item, done_label)


runner.handle = handle
fake.add_item("101", "No permission", {"scan_status": "Idle"})
fake.items["101"]["raw"] = {"site_url": json.dumps({"url": "https://example.com"})}
fake.add_item("102", "Good row", {"scan_status": "Idle"})
fake.items["102"]["raw"] = {"site_url": json.dumps({"url": "https://example.com"}), "authorized": '{"checked":true}'}
fake.add_item("103", "Second good row", {"scan_status": "Idle"})
fake.items["103"]["raw"] = dict(fake.items["102"]["raw"])

threading.Thread(target=runner.serve, daemon=True).start()
ok = True


def check(name, cond):
    global ok
    ok = ok and bool(cond)
    print(("PASS  " if cond else "FAIL  ") + name)


check("webhook created and challenge echoed", wait_for(lambda: fake.hooks and runner.STATE["webhook"]) and fake.challenge_ok)
check("webhook is on the Status column", fake.hooks and fake.hooks[0]["column"] == "scan_status")
wait_for(lambda: any("board read" in l for l in runner.STATE["last"]))
time.sleep(0.5)
base = fake.calls
print("      calls used to start up:", base, "(list webhooks, create webhook, one board read)")

time.sleep(int(os.environ.get("IDLE_S", "65")))
check("idle for 65 seconds: zero Monday calls", fake.calls == base)

r = urllib.request.Request("http://127.0.0.1:%d/hook/wrong" % PORT, data=b'{"challenge":"x"}')
try:
    urllib.request.urlopen(r); bad = False
except Exception:
    bad = True
check("wrong secret is refused", bad)

fake.human_sets("101", "scan_status", "Scanning")
time.sleep(1)
check("a status that is not Run scan costs zero calls", fake.calls == base)

res = fake.human_sets("101", "scan_status", "Run scan", repeat=3)
check("repeat deliveries dropped", [x[0]["result"].split(":")[0] for x in res] == ["queued row 101", "ignored", "ignored"])
check("row without Authorized is refused", wait_for(lambda: fake.status("101", "scan_status") == "Not authorized"))
time.sleep(0.5)
check("that event cost 3 calls (read row, set status, post update)", fake.calls - base == 3)

fake.human_sets("102", "scan_status", "Run scan"); fake.human_sets("103", "scan_status", "Run scan")
time.sleep(0.7)
check("one scan at a time", SCANS == ["102"])
check("both scans finish in order", wait_for(lambda: fake.status("103", "scan_status") == "Done") and SCANS == ["102", "103"])

before = fake.calls
fake.items["102"]["cols"].update(rescan="Weekly", last_scanned="2020-01-01", scan_status="Done")
runner.enqueue("sweep")  # what the daily clock queues
check("daily read rescans a due row", wait_for(lambda: SCANS.count("102") == 2))
time.sleep(2)
check("daily read cost 1 call plus the scan's write", fake.calls - before == 2)

# ---- deep scan: the normal scan here, then a job the Mac picks up ----
def worker_call(path, body=None, token="wtok"):
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (PORT, path), data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, {}


import urllib.error
check("worker endpoint refuses a wrong token", worker_call("/deep/next", token="nope")[0] == 404)
check("no deep job while none is queued", worker_call("/deep/next")[1] == {"job": None})
fake.human_sets("101", "scan_status", "Deep scan")
check("deep scan on a row without Authorized is refused", wait_for(lambda: fake.status("101", "scan_status") == "Not authorized"))
check("and queues nothing for the Mac", worker_call("/deep/next")[1] == {"job": None})
fake.human_sets("103", "scan_status", "Deep scan")
check("authorized row: normal scan runs, then waits for the Mac", wait_for(lambda: fake.status("103", "scan_status") == "Deep scanning"))
time.sleep(0.5)
idle = fake.calls
code, got = worker_call("/deep/next")
check("the Mac gets the job", (got.get("job") or {}).get("id") == "103" and got["job"]["url"] == "https://example.com")
check("a job is handed out once", worker_call("/deep/next")[1] == {"job": None})
check("handing out a job costs zero Monday calls", fake.calls == idle)
runner.sys.modules.pop("scan", None)
code, _ = worker_call("/deep/103", {"ok": True, "tools": {"nmap": "ok"}, "report_md": "# report",
                                    "findings": [{"severity": "high", "title": "Redis is open to the internet (port 6379)", "detail": "redis 7", "fix": "close it"}]})
check("results are written to the row and it goes Done", code == 200 and wait_for(lambda: fake.status("103", "scan_status") == "Done")
      and any("Deep scan (HexStrike)" in u and "Redis is open" in u for u in fake.items["103"]["updates"]))
check("results for an unknown row are refused", worker_call("/deep/999", {"ok": True})[0] == 404)
fake.human_sets("102", "scan_status", "Deep scan")
wait_for(lambda: fake.status("102", "scan_status") == "Deep scanning")
runner.DEEP_JOBS["102"]["created"] -= runner.DEEP_WAIT_S + 5
check("a job the Mac never picks up fails with a plain note", wait_for(lambda: fake.status("102", "scan_status") == "Failed", 45)
      and any("Mac was not on" in u for u in fake.items["102"]["updates"]))

print("\nALL PASS" if ok else "\nFAILED")
sys.exit(0 if ok else 1)
