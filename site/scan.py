#!/usr/bin/env python3
"""TellyStrike site scan: a light, non-intrusive check of a live website.

    python3 site/scan.py https://example.com [--out DIR] [--no-nuclei] [--no-ai]

What it does (all ordinary GET requests, nothing that changes data):
  - HTTPS + redirect, TLS certificate expiry
  - security headers (CSP, HSTS, X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy)
  - version leaks in Server / X-Powered-By
  - cookie flags (Secure, HttpOnly, SameSite)
  - a short list of files that should never be public (.env, .git, backups, phpinfo)
  - WordPress: version leak, user listing through the REST API, xmlrpc
  - nuclei, rate limited, exposure / misconfig / tech / ssl templates only (if installed)
Then the AI (abliteration.ai by default) writes a plain-English summary and fix list.

Only scan sites you own or have written permission to test.
Writes result.json + REPORT.md to --out and prints the JSON path.
"""
import json, os, re, socket, ssl, subprocess, sys, time, urllib.error, urllib.request
from datetime import datetime, timezone
from urllib.parse import urlparse

UA = "TellyStrike-SiteScan/1.0 (+authorized security check)"
SEV_POINTS = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def fetch(url, follow=True, timeout=15, method="GET"):
    """Return (status, headers(dict, lower-case keys, multi-values joined), body[:200k], final_url)."""
    opener = urllib.request.build_opener() if follow else urllib.request.build_opener(NoRedirect)
    req = urllib.request.Request(url, headers={"User-Agent": UA}, method=method)
    try:
        r = opener.open(req, timeout=timeout)
        status, hdrs, final = r.status, r.headers, r.geturl()
        body = r.read(200_000) if method == "GET" else b""
    except urllib.error.HTTPError as e:
        status, hdrs, final = e.code, e.headers, url
        try:
            body = e.read(200_000)
        except Exception:
            body = b""
    except Exception as e:
        return None, {}, str(e), url
    h = {}
    for k, v in hdrs.items():
        k = k.lower()
        h[k] = (h[k] + "\n" + v) if k in h else v
    h["__set_cookie_list"] = hdrs.get_all("Set-Cookie") or []
    return status, h, body.decode("utf-8", "replace"), final


def add(findings, sev, title, detail, fix):
    findings.append({"severity": sev, "title": title, "detail": detail, "fix": fix})


def check_tls(host, findings):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=10) as s:
            with ctx.wrap_socket(s, server_hostname=host) as t:
                cert = t.getpeercert()
                proto = t.version()
        exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days = (exp - datetime.now(timezone.utc)).days
        if days < 0:
            add(findings, "critical", "SSL certificate expired", f"Expired {-days} days ago.", "Renew the certificate now.")
        elif days < 14:
            add(findings, "high", "SSL certificate expires soon", f"Expires in {days} days ({exp.date()}).", "Renew or check auto-renew.")
        elif days < 30:
            add(findings, "low", "SSL certificate expires within 30 days", f"Expires {exp.date()}.", "Confirm auto-renew is on.")
        if proto in ("TLSv1", "TLSv1.1"):
            add(findings, "medium", "Old TLS version", f"Negotiated {proto}.", "Disable TLS 1.0/1.1 at the host or CDN.")
        return {"expires": str(exp.date()), "days_left": days, "protocol": proto}
    except ssl.SSLCertVerificationError as e:
        add(findings, "high", "SSL certificate not trusted", str(e)[:200], "Install a valid certificate for this domain.")
    except Exception as e:
        add(findings, "medium", "Could not open HTTPS", str(e)[:200], "Make sure the site serves HTTPS on port 443.")
    return None


def check_headers(h, findings):
    def has(k):
        return k in h
    if not has("content-security-policy"):
        add(findings, "medium", "No Content-Security-Policy header",
            "Without CSP, any injected script runs with full access to the page.",
            "Add a Content-Security-Policy (start in Report-Only mode, then enforce).")
    if not has("strict-transport-security"):
        add(findings, "medium", "No HSTS header",
            "Browsers can be pushed to plain HTTP on first visit.",
            "Add Strict-Transport-Security: max-age=31536000; includeSubDomains.")
    if not has("x-frame-options") and "frame-ancestors" not in h.get("content-security-policy", ""):
        add(findings, "medium", "Site can be framed (clickjacking)",
            "No X-Frame-Options or CSP frame-ancestors.",
            "Add X-Frame-Options: SAMEORIGIN (or CSP frame-ancestors 'self').")
    if h.get("x-content-type-options", "").lower() != "nosniff":
        add(findings, "low", "No X-Content-Type-Options: nosniff", "", "Add X-Content-Type-Options: nosniff.")
    if not has("referrer-policy"):
        add(findings, "low", "No Referrer-Policy header", "Full URLs can leak to other sites.",
            "Add Referrer-Policy: strict-origin-when-cross-origin.")
    if not has("permissions-policy"):
        add(findings, "info", "No Permissions-Policy header", "", "Optional: add a Permissions-Policy.")
    for k in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        v = h.get(k, "")
        if re.search(r"\d+\.\d+", v):
            add(findings, "low", f"Version number leaked in {k} header", f"{k}: {v}",
                f"Hide the version in the {k} header.")
        elif k == "x-powered-by" and v:
            add(findings, "info", "Framework named in X-Powered-By", f"x-powered-by: {v}", "Remove X-Powered-By.")


def check_cookies(h, https, findings):
    bad = []
    for c in h.get("__set_cookie_list", []):
        name = c.split("=", 1)[0].strip()
        low = c.lower()
        miss = [f for f, ok in (("Secure", "secure" in low or not https), ("HttpOnly", "httponly" in low),
                                ("SameSite", "samesite" in low)) if not ok]
        if miss:
            bad.append(f"{name} (missing {', '.join(miss)})")
    if bad:
        add(findings, "low", "Cookies missing security flags", "; ".join(bad[:8]),
            "Set Secure, HttpOnly and SameSite on session cookies.")


SENSITIVE = [
    ("/.env", r"(?m)^[A-Z_]{3,}=", "critical", "Environment file is public (.env)"),
    ("/.git/HEAD", r"^ref: refs/", "high", "Git repository is public (/.git)"),
    ("/.git/config", r"\[core\]", "high", "Git config is public"),
    ("/wp-config.php.bak", r"DB_PASSWORD", "critical", "WordPress config backup is public"),
    ("/wp-config.php~", r"DB_PASSWORD", "critical", "WordPress config backup is public"),
    ("/.DS_Store", r"Bud1", "low", "macOS .DS_Store file is public (lists files)"),
    ("/phpinfo.php", r"phpinfo\(\)|PHP Version", "medium", "phpinfo page is public"),
    ("/server-status", r"Apache Server Status", "medium", "Apache server-status is public"),
    ("/backup.zip", None, "high", "Backup archive is public (backup.zip)"),
    ("/.well-known/security.txt", None, "info", None),
]


def check_files(base, findings):
    hits = []
    for path, pat, sev, title in SENSITIVE:
        st, h, body, _ = fetch(base + path, follow=False, timeout=10)
        if path.endswith("security.txt"):
            if st != 200:
                add(findings, "info", "No security.txt", "No /.well-known/security.txt contact file.",
                    "Optional: publish a security.txt with a contact email.")
            continue
        if st != 200 or not isinstance(body, str):
            continue
        ctype = h.get("content-type", "")
        if pat is None:
            if "html" in ctype:
                continue
        elif not re.search(pat, body[:5000]):
            continue
        hits.append(path)
        add(findings, sev, title, f"{base + path} returned 200.", f"Block or delete {path} on the server.")
        time.sleep(0.3)
    return hits


def check_wordpress(base, home_body, findings):
    wp = "/wp-content/" in home_body or "/wp-includes/" in home_body
    if not wp:
        return None
    info = {"wordpress": True}
    m = re.search(r'<meta name="generator" content="WordPress ([\d.]+)', home_body)
    if m:
        info["version"] = m.group(1)
        add(findings, "low", "WordPress version shown in page source", f"WordPress {m.group(1)}",
            "Hide the generator tag (most security plugins do this).")
    st, _, body, _ = fetch(base + "/wp-json/wp/v2/users", timeout=10)
    if st == 200 and isinstance(body, str) and body.strip().startswith("["):
        try:
            users = [u.get("slug") for u in json.loads(body)][:10]
        except Exception:
            users = []
        if users:
            info["users"] = users
            add(findings, "medium", "WordPress lists usernames publicly",
                f"/wp-json/wp/v2/users shows: {', '.join(users)}",
                "Block the users REST endpoint for logged-out visitors (security plugin setting).")
    st, _, body, _ = fetch(base + "/xmlrpc.php", timeout=10)
    if st in (200, 405) and isinstance(body, str) and "XML-RPC" in body:
        add(findings, "low", "WordPress xmlrpc.php is on",
            "Often used for password guessing and pingback abuse.",
            "Disable XML-RPC unless the site needs it (Jetpack, mobile app).")
    return info


def run_nuclei(url, findings, outdir):
    if not shutil_which("nuclei"):
        return "nuclei not installed"
    jf = os.path.join(outdir, "nuclei.jsonl")
    cmd = ["nuclei", "-u", url, "-tags", "exposure,misconfig,ssl,tech,token",
           "-etags", "dos,fuzz,intrusive,bruteforce", "-severity", "low,medium,high,critical",
           "-rl", "10", "-c", "5", "-timeout", "8", "-silent", "-nc", "-jsonl", "-o", jf]
    try:
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=900)
    except subprocess.TimeoutExpired:
        return "nuclei timed out after 15 min (partial results kept)"
    n = 0
    seen = set()
    if os.path.exists(jf):
        for line in open(jf):
            try:
                r = json.loads(line)
            except Exception:
                continue
            i = r.get("info", {})
            key = (r.get("template-id"), r.get("matched-at"))
            if key in seen:
                continue
            seen.add(key)
            n += 1
            add(findings, i.get("severity", "info"), f"nuclei: {i.get('name', r.get('template-id'))}",
                r.get("matched-at", ""), (i.get("remediation") or "See the nuclei template for the fix.")[:300])
    return f"nuclei ran, {n} hits"


def shutil_which(x):
    from shutil import which
    return which(x)


def ai_config():
    key = os.environ.get("AI_API_KEY") or os.environ.get("ABLITERATION_API_KEY")
    if os.environ.get("AI_API_KEY"):
        base = os.environ.get("AI_BASE_URL", "https://api.abliteration.ai/v1")
        model = os.environ.get("AI_MODEL", "abliterated-model")
    else:
        base, model = "https://api.abliteration.ai/v1", "abliterated-model"
    return key, base.rstrip("/"), model


def ai_summary(target, findings, score, grade):
    key, base, model = ai_config()
    if not key:
        return None
    slim = [{k: f[k] for k in ("severity", "title", "detail")} for f in findings if f["severity"] != "info"][:40]
    prompt = (
        "You are a web security analyst writing for a small-business website owner who is not technical. "
        f"Site: {target}. Score: {score}/100 ({grade}). Findings from an automated, non-intrusive scan (JSON):\n"
        f"{json.dumps(slim)}\n\n"
        "Write: 1) a 2-3 sentence plain summary of how exposed the site is, 2) the top fixes in priority "
        "order as a numbered list, each one line, saying who usually does it (host, developer, WordPress "
        "plugin setting). Do not invent findings that are not in the JSON. No em dashes. Under 220 words."
    )
    req = urllib.request.Request(
        base + "/chat/completions",
        data=json.dumps({"model": model, "messages": [{"role": "user", "content": prompt}],
                         "temperature": 0.2, "max_tokens": 900,
                         "reasoning": {"enabled": False}}).encode(),
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json", "User-Agent": UA},
    )
    try:
        with urllib.request.urlopen(req, timeout=90) as r:
            msg = json.load(r)["choices"][0]["message"]
            return (msg.get("content") or "").strip().replace("—", ",") or None
    except Exception as e:
        return f"(AI summary failed: {str(e)[:150]})"


def score_of(findings):
    s = 100 - sum(SEV_POINTS.get(f["severity"], 0) for f in findings)
    s = max(0, min(100, s))
    grade = "Good" if s >= 85 else "Needs Work" if s >= 50 else "Critical"
    return s, grade


def main():
    args = sys.argv[1:]
    if not args or args[0].startswith("-"):
        print(__doc__); sys.exit(1)
    target = args[0] if "://" in args[0] else "https://" + args[0]
    outdir = args[args.index("--out") + 1] if "--out" in args else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "runs",
        "site-" + re.sub(r"[^a-z0-9.-]", "_", urlparse(target).netloc.lower()) + "-" + time.strftime("%Y%m%d-%H%M%S"))
    os.makedirs(outdir, exist_ok=True)
    u = urlparse(target)
    host, base = u.hostname, f"{u.scheme}://{u.netloc}"
    findings, notes = [], []

    st, h, body, final = fetch(target)
    if st is None:
        res = {"target": target, "error": f"Site did not respond: {body}"}
        json.dump(res, open(os.path.join(outdir, "result.json"), "w"), indent=2)
        print(os.path.join(outdir, "result.json")); sys.exit(2)
    https = final.startswith("https://")
    if not https:
        add(findings, "high", "Site does not use HTTPS", f"Ended on {final}", "Force HTTPS for every page.")
    st80, h80, _, _ = fetch(f"http://{u.netloc}/", follow=False, timeout=10)
    if st80 and not (300 <= st80 < 400 and h80.get("location", "").startswith("https://")) and st80 != 403:
        add(findings, "medium", "HTTP does not redirect to HTTPS", f"http:// returned {st80}.",
            "Redirect all http:// traffic to https:// (301).")
    tls = check_tls(host, findings) if https else None
    check_headers(h, findings)
    check_cookies(h, https, findings)
    exposed = check_files(base, findings)
    wp = check_wordpress(base, body if isinstance(body, str) else "", findings)
    if "--no-nuclei" not in args:
        notes.append(run_nuclei(final, findings, outdir))

    order = list(SEV_POINTS)
    findings.sort(key=lambda f: order.index(f["severity"]) if f["severity"] in order else 9)
    score, grade = score_of(findings)
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEV_POINTS}
    summary = None if "--no-ai" in args else ai_summary(target, findings, score, grade)

    res = {"target": target, "final_url": final, "status": st, "scanned_at": datetime.now(timezone.utc).isoformat(),
           "score": score, "grade": grade, "counts": counts, "tls": tls, "wordpress": wp,
           "exposed_files": exposed, "notes": notes, "ai_summary": summary, "findings": findings}
    json.dump(res, open(os.path.join(outdir, "result.json"), "w"), indent=2)

    lines = [f"# TellyStrike site scan: {target}", "",
             f"**Score:** {score}/100 ({grade})  |  scanned {res['scanned_at'][:16].replace('T', ' ')} UTC", "",
             "Counts: " + ", ".join(f"{k} {v}" for k, v in counts.items()), ""]
    if summary:
        lines += ["## Summary", "", summary, ""]
    lines += ["## Findings", ""]
    for f in findings:
        lines += [f"- **[{f['severity'].upper()}] {f['title']}**" + (f": {f['detail']}" if f['detail'] else ""),
                  f"  - Fix: {f['fix']}"]
    if notes:
        lines += ["", "Notes: " + "; ".join(notes)]
    lines += ["", "_Non-intrusive scan. Ordinary page requests only, no logins, no attacks._"]
    open(os.path.join(outdir, "REPORT.md"), "w").write("\n".join(lines) + "\n")
    print(os.path.join(outdir, "result.json"))


if __name__ == "__main__":
    main()
