#!/usr/bin/env python3
"""A small stand-in for Monday's API, for testing a webhook bot without spending real API calls.

It answers the handful of GraphQL calls the bots make, counts every call, checks the challenge echo when a
webhook is created, and sends the same event Monday sends when a Status is changed "by a person".

    fake = FakeMonday(); fake.start()                    # http://127.0.0.1:<port>/v2
    fake.add_item("111", "Row", {"scan_status": "Idle"})
    fake.human_sets("111", "scan_status", "Run scan")    # fires the webhook, like a click on the board
    fake.calls                                           # how many API calls the bot has made
"""
import json, re, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class FakeMonday:
    def __init__(self, board_id="1"):
        self.board_id = str(board_id)
        self.items, self.hooks, self.log = {}, [], []
        self.calls = 0
        self.limit = False          # True = every call answers like the daily limit was hit
        self.challenge_ok = None
        self.lock = threading.Lock()
        self._ids = 5000

    # ---- test helpers ----
    def add_item(self, item_id, name, cols=None, files=None, updates=None):
        self.items[str(item_id)] = {"id": str(item_id), "name": name, "cols": dict(cols or {}), "raw": {},
                                    "files": dict(files or {}), "updates": list(updates or []), "uploaded": []}

    def status(self, item_id, col):
        return self.items[str(item_id)]["cols"].get(col, "")

    def human_sets(self, item_id, col, label, repeat=1):
        """A person changes a status on the board. Monday then calls every webhook on that column."""
        self.items[str(item_id)]["cols"][col] = label
        return [self._fire(item_id, col, label) for _ in range(repeat)]

    def _fire(self, item_id, col, label):
        out = []
        for h in self.hooks:
            if h["column"] != col:
                continue
            ev = {"event": {"boardId": int(self.board_id), "pulseId": int(item_id), "columnId": col, "type": "update_column_value",
                            "pulseName": self.items[str(item_id)]["name"], "value": {"label": {"text": label}}}}
            req = urllib.request.Request(h["url"], data=json.dumps(ev).encode(), headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=10) as r:
                out.append(json.load(r))
        return out

    # ---- the API ----
    def _item_json(self, it):
        cvs = []
        for cid in set(it["cols"]) | set(it["files"]) | set(it["raw"]):
            cv = {"id": cid, "text": it["cols"].get(cid, ""), "value": it["raw"].get(cid)}
            if cid in it["files"]:
                cv["files"] = [{"asset": a} for a in it["files"][cid]]
            cvs.append(cv)
        return {"id": it["id"], "name": it["name"], "url": "https://fake.monday/items/" + it["id"],
                "updated_at": "2026-01-01T00:00:00Z", "created_at": "2026-01-01T00:00:00Z", "column_values": cvs,
                "updates": [{"text_body": u, "created_at": "2026-01-01T00:00:00Z", "creator": {"name": "Tester"}} for u in it["updates"]]}

    def _set(self, item_id, col, val):
        it = self.items[str(item_id)]
        if isinstance(val, dict):
            if "label" in val:
                val = val["label"]
            elif "date" in val:
                val = val["date"]
            elif "text" in val:
                val = val["text"]
            elif val.get("clear_all"):
                it["files"][col] = []
                return
            else:
                val = json.dumps(val)
        it["cols"][col] = str(val)

    def answer(self, query, variables):
        with self.lock:
            self.calls += 1
            self.log.append(re.sub(r"\s+", " ", query)[:90])
        if self.limit:
            return {"errors": [{"message": "Daily limit exceeded", "extensions": {"code": "DAILY_LIMIT_EXCEEDED"}}]}
        v = variables or {}
        if "create_webhook" in query:
            url, col = v["u"], json.loads(v["c"])["columnId"]
            req = urllib.request.Request(url, data=json.dumps({"challenge": "abc123"}).encode(), headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=10) as r:
                self.challenge_ok = json.load(r).get("challenge") == "abc123"
            if not self.challenge_ok:
                return {"errors": [{"message": "challenge failed"}]}
            self.hooks.append({"id": str(len(self.hooks) + 900), "url": url, "column": col})
            return {"data": {"create_webhook": {"id": self.hooks[-1]["id"]}}}
        if "webhooks(" in query:
            return {"data": {"webhooks": [{"id": h["id"], "event": "change_specific_column_value",
                                           "config": json.dumps({"columnId": h["column"]})} for h in self.hooks]}}
        if "change_multiple_column_values" in query:
            for col, val in json.loads(v["v"]).items():
                self._set(v["i"], col, val)
            return {"data": {"change_multiple_column_values": {"id": str(v["i"])}}}
        m = re.search(r'change_(?:simple_)?column_value\(board_id: *\d+, *item_id: *(\d+), *column_id: *"([^"]+)", *value: *("(?:[^"\\]|\\.)*")', query)
        if m:
            val = json.loads(m.group(3))
            try:
                val = json.loads(val) if val.strip().startswith("{") else val
            except ValueError:
                pass
            self._set(m.group(1), m.group(2), val)
            return {"data": {"change_column_value": {"id": m.group(1)}, "change_simple_column_value": {"id": m.group(1)}}}
        if "create_update" in query:
            item = str(v.get("i") or re.search(r"create_update\(item_id: *(\d+)", query).group(1))
            self.items[item]["updates"].insert(0, v.get("b") or "")
            self._ids += 1
            return {"data": {"create_update": {"id": str(self._ids)}}}
        if "items_page" in query:
            return {"data": {"boards": [{"items_page": {"items": [self._item_json(i) for i in self.items.values()]}}]}}
        if "items(ids" in query or "items (ids" in query:
            ids = v.get("i") or re.findall(r"\d+", re.search(r"items ?\(ids: *\[([^\]]*)\]", query).group(1))
            return {"data": {"items": [self._item_json(self.items[str(i)]) for i in ids if str(i) in self.items]}}
        return {"errors": [{"message": "fake monday does not know this query: " + query[:80]}]}

    def start(self, port=0):
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                if self.path.endswith("/file"):  # a file upload: count it, remember which item got it
                    with fake.lock:
                        fake.calls += 1
                    m = re.search(rb"item_id: *(\d+)", raw)
                    if m and m.group(1).decode() in fake.items:
                        fake.items[m.group(1).decode()]["uploaded"].append(len(raw))
                    out = {"data": {"add_file_to_column": {"id": "1"}}}
                else:
                    body = json.loads(raw or b"{}")
                    out = fake.answer(body.get("query", ""), body.get("variables"))
                data = json.dumps(out).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), H)
        self.url = "http://127.0.0.1:%d/v2" % self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return self


def wait_for(cond, seconds=20):
    end = time.time() + seconds
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.1)
    return False
