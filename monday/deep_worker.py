#!/usr/bin/env python3
"""TellyStrike deep scan worker. Runs on Bobby's Mac, next to HexStrike. It never talks to Monday.

It asks the Railway runner for a deep scan job every 30 seconds, runs the active tools through the local
HexStrike engine (http://127.0.0.1:8888), and posts the findings back. The runner writes them to Monday.

    python3 monday/deep_worker.py            # loop forever (what launchd runs)
    python3 monday/deep_worker.py URL        # scan one URL now and print the report, nothing is posted

What it runs, all rate limited, nothing that logs in, exploits or changes data:
  nmap    service detection on the 100 most common ports
  nuclei  medium, high and critical templates, without the dos, intrusive, fuzz and brute force ones
  ffuf    a 4,750-word list of common paths
  nikto   a 4-minute pass, no denial-of-service tests

Only for sites we own or have written permission to test. The runner only queues rows with Authorized ticked.

Env (from ~/.claude/.secrets/tellystrike.env): RUNNER_URL, WORKER_TOKEN.
Optional: HEXSTRIKE_URL, HEXSTRIKE_DIR, WORDLIST.
"""
import json, os, re, subprocess, sys, time, urllib.error, urllib.request
from urllib.parse import urlparse

HOME = os.path.expanduser("~")
for p in (os.path.join(HOME, ".claude/.secrets/tellystrike.env"),):
    if os.path.exists(p):
        for line in open(p):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"'))

RUNNER = os.environ.get("RUNNER_URL", "").rstrip("/")
TOKEN = os.environ.get("WORKER_TOKEN", "")
HEX = os.environ.get("HEXSTRIKE_URL", "http://127.0.0.1:8888")
HEX_DIR = os.environ.get("HEXSTRIKE_DIR", os.path.join(HOME, "AJLabs/security-lab/hexstrike-ai"))
WORDLIST = os.environ.get("WORDLIST", os.path.join(HOME, "AJLabs/security-lab/wordlists/common.txt"))
os.environ["PATH"] = "/opt/homebrew/bin:/usr/local/bin:" + os.environ.get("PATH", "")
EVERY_S = 30
# HexStrike builds shell commands from these strings, so only plain web addresses are ever passed to it
SAFE_URL = re.compile(r"^https?://[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:\d{1,5})?(/[A-Za-z0-9._~/-]*)?$")


def log(*a):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), *a, flush=True)


def http(url, data=None, headers=None, timeout=60):
    req = urllib.request.Request(url, data=json.dumps(data).encode() if data is not None else None,
                                 headers=dict({"Content-Type": "application/json"}, **(headers or {})))
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def engine_up():
    try:
        http(HEX + "/health", timeout=60)
        return True
    except Exception:
        return False


def start_engine():
    """Start HexStrike if it is not running. Returns the process we started, or None if it was already up."""
    if engine_up():
        return None
    py = os.path.join(HEX_DIR, "hexstrike_env/bin/python3")
    proc = subprocess.Popen([py, "hexstrike_server.py"], cwd=HEX_DIR, stdout=open("/tmp/hexstrike_server.log", "a"),
                            stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    for _ in range(40):
        time.sleep(3)
        if engine_up():
            return proc
    proc.terminate()
    raise RuntimeError("HexStrike did not start. See /tmp/hexstrike_server.log on the Mac.")


def tool(name, params):
    """One HexStrike tool. Returns (stdout, note)."""
    params = dict(params, use_recovery=False)
    try:
        r = http("%s/api/tools/%s" % (HEX, name), params, timeout=420)
    except Exception as e:
        return "", "did not run: %s" % str(e)[:120]
    out = (r.get("stdout") or "") + (("\n" + r["stderr"]) if r.get("stderr") and not r.get("stdout") else "")
    note = "stopped at the 5 minute limit" if r.get("timed_out") else "ok" if r.get("success", True) else "ended with an error"
    return out, note


def add(findings, sev, title, detail, fix):
    findings.append({"severity": sev, "title": title[:160], "detail": detail[:400], "fix": fix})


def scan(url):
    """Run the deep tools on one site. Returns the body the runner expects."""
    url = url.strip().rstrip("/")
    if not SAFE_URL.match(url.lower() if "://" in url else ""):
        return {"ok": False, "error": "The Site URL has characters a web address should not have, so nothing was scanned: " + url[:120]}
    u = urlparse(url)
    host, base = u.hostname, "%s://%s" % (u.scheme, u.netloc)
    started = start_engine()
    findings, tools, raw = [], {}, {}
    try:
        # nmap: what is open besides the website
        out, tools["nmap"] = tool("nmap", {"target": host, "scan_type": "-sV", "ports": "", "additional_args": "--top-ports 100 -T3 -Pn --open"})
        raw["nmap"] = out
        web = {"80", "443", "8080", "8443"}
        risky = {"21": "FTP", "23": "Telnet", "3306": "MySQL", "5432": "Postgres", "6379": "Redis", "27017": "MongoDB",
                 "3389": "Remote Desktop", "5900": "VNC", "9200": "Elasticsearch", "11211": "Memcached", "445": "Windows file sharing"}
        for m in re.finditer(r"^(\d+)/tcp[ \t]+open[ \t]+(\S+)[ \t]*(.*)$", out, re.M):
            port, svc, ver = m.group(1), m.group(2), m.group(3).strip()
            if port in risky:
                add(findings, "high", "%s is open to the internet (port %s)" % (risky[port], port), ver or svc,
                    "Close this port at the host or firewall, or limit it to known addresses.")
            elif port not in web:
                add(findings, "low", "Port %s is open (%s)" % (port, svc), ver, "Confirm this service is meant to be public.")
            else:
                add(findings, "info", "Port %s open (%s)" % (port, svc), ver, "")
        # nuclei: known problems, without anything that hammers or changes the site
        out, tools["nuclei"] = tool("nuclei", {"target": base, "severity": "medium,high,critical", "additional_args":
                                              "-etags dos,intrusive,fuzz,bruteforce -rl 15 -c 5 -timeout 8 -silent -nc -jsonl"})
        raw["nuclei"] = out
        for line in out.splitlines():
            try:
                r = json.loads(line)
            except ValueError:
                continue
            i = r.get("info") or {}
            add(findings, (i.get("severity") or "info").lower(), "nuclei: " + str(i.get("name") or r.get("template-id")),
                str(r.get("matched-at") or ""), str(i.get("remediation") or "See the template reference for the fix."))
        # ffuf: pages and files that are reachable but not linked
        out, tools["ffuf"] = tool("ffuf", {"url": base, "wordlist": WORDLIST, "mode": "directory", "match_codes": "200,204,301,302,401,403",
                                          "additional_args": "-ac -rate 20 -t 5 -timeout 8 -maxtime 270 -s"})
        raw["ffuf"] = out
        words = [w.strip() for w in out.splitlines() if w.strip() and " " not in w.strip()][:200]
        hot = [w for w in words if re.search(r"(^\.|backup|\.sql|\.zip|\.bak|\.env|config|admin|phpmyadmin|debug|\.git|dump|private|secret)", w, re.I)]
        for w in hot[:15]:
            add(findings, "medium", "Reachable path: /%s" % w, "Answered instead of 404. Check what it shows.",
                "Remove it, or block it at the host if it should not be public.")
        if words:
            add(findings, "info", "%d reachable paths found" % len(words), ", ".join("/" + w for w in words[:40]), "")
        # nikto: old-server and misconfiguration checks
        out, tools["nikto"] = tool("nikto", {"target": base, "additional_args": "-maxtime 240s -Tuning x6 -nointeractive -ask no"})
        raw["nikto"] = out
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("+ ") and not re.match(r"\+ (Target|Start|End|Platform|Server:|SSL Info|\d+ (host|requests)|Root page|No CGI|Scan terminated|ERROR)", line) \
                    and "[FAIL]" not in line and "Subject:" not in line and "Ciphers:" not in line and "Issuer:" not in line:
                add(findings, "low", "nikto: " + line[2:140], "", "Review with the developer or host.")
    finally:
        if started:  # we started the engine for this job, so we stop it: it should not sit open on the network
            started.terminate()
    order = ["critical", "high", "medium", "low", "info"]
    findings.sort(key=lambda f: order.index(f["severity"]) if f["severity"] in order else 9)
    md = ["# TellyStrike deep scan: %s" % url, "", time.strftime("Run %Y-%m-%d %H:%M from Bobby's Mac with HexStrike."), "",
          "## Findings", ""]
    md += ["- **%s** %s. %s" % (f["severity"].upper(), f["title"], f["detail"]) for f in findings] or ["Nothing found."]
    for name in ("nmap", "nuclei", "ffuf", "nikto"):
        md += ["", "## %s (%s)" % (name, tools.get(name, "not run")), "", "```", (raw.get(name) or "(no output)")[:60000], "```"]
    if all(v.startswith("did not run") for v in tools.values()):
        return {"ok": False, "error": "None of the tools ran. " + "; ".join("%s %s" % kv for kv in tools.items())[:400]}
    return {"ok": True, "findings": findings[:120], "tools": tools, "report_md": "\n".join(md)}


def loop():
    if not (RUNNER and TOKEN):
        sys.exit("RUNNER_URL and WORKER_TOKEN must be set in ~/.claude/.secrets/tellystrike.env")
    auth = {"Authorization": "Bearer " + TOKEN}
    log("deep worker up, asking", RUNNER, "every", EVERY_S, "seconds")
    while True:
        try:
            job = http(RUNNER + "/deep/next", headers=auth, timeout=30).get("job")
        except Exception as e:
            job = None
            log("runner not reachable:", str(e)[:100])
        if job:
            log("deep scan", job["id"], job["url"])
            try:
                body = scan(job["url"])
            except Exception as e:
                body = {"ok": False, "error": str(e)[:400]}
            for attempt in range(5):
                try:
                    http("%s/deep/%s" % (RUNNER, job["id"]), body, headers=auth, timeout=120)
                    log("posted", job["id"], "ok" if body.get("ok") else body.get("error"))
                    break
                except Exception as e:
                    log("post failed, retrying:", str(e)[:100])
                    time.sleep(30)
            continue
        time.sleep(EVERY_S)


if __name__ == "__main__":
    if len(sys.argv) == 2:
        res = scan(sys.argv[1])
        print(res.get("report_md") or res)
        print(json.dumps({"ok": res.get("ok"), "tools": res.get("tools"), "findings": len(res.get("findings") or [])}))
    else:
        loop()
