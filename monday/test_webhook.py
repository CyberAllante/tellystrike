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
                  PUBLIC_URL="http://127.0.0.1:%d" % PORT, PORT=str(PORT), RESCAN_HOUR="25")  # hour 25 = no daily read in the test
import runner

SCANS = []
real_handle = runner.handle


def handle(item):  # the authorized path would run a real scan: record it instead
    if item["url"] and item["authorized"]:
        SCANS.append(item["id"]); time.sleep(1.5)
        runner.set_cols(item["id"], {"scan_status": {"label": "Done"}})
        return
    real_handle(item)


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

print("\nALL PASS" if ok else "\nFAILED")
sys.exit(0 if ok else 1)
