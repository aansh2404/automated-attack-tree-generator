"""Retest the high and medium findings against the local practice apps.

    python verify_local.py        (start the apps first with start-targets.ps1)
"""
import json
import re
import urllib.error
import urllib.parse
import urllib.request

from attacktree.scan import dvwa_login

DVWA, JUICE = "http://127.0.0.1:8080", "http://127.0.0.1:3000"
cookie = dvwa_login(DVWA)


def get(url, cookies=True, headers=None):
    request = urllib.request.Request(url, headers=headers or {})
    if cookies and url.startswith(DVWA):
        request.add_header("Cookie", cookie)
    try:
        with urllib.request.urlopen(request, timeout=60) as reply:
            return reply.status, reply.headers, reply.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.headers, error.read().decode("utf-8", "replace")


def report(name, confirmed, detail=""):
    print(f"{'CONFIRMED' if confirmed else 'NOT CONFIRMED':14} {name}  {detail}")


q = urllib.parse.quote
sqli = DVWA + "/vulnerabilities/sqli/?Submit=Submit&id="
one = get(sqli + "1")[2].count("First name")
many = get(sqli + q("1' OR '1'='1"))[2].count("First name")
report("SQL injection", many > one, f"rows: normal={one}, injected={many}")

payload = "<script>alert(1)</script>"
report("Reflected XSS", payload in get(DVWA + "/vulnerabilities/xss_r/?name=" + q(payload))[2])

body = get(DVWA + "/vulnerabilities/fi/?page=" + q("../../README.md"))[2]
report("Path traversal", "Damn Vulnerable" in body, "read README.md outside the page folder")

status, _, body = get(DVWA + "/setup.php", cookies=False)
report("Exposed setup page", status == 200 and "create_db" in body, "without logging in")
report("Exposed .git/config", "[core]" in get(DVWA + "/.git/config", cookies=False)[2])
report("Exposed Dockerfile", get(DVWA + "/Dockerfile", cookies=False)[2].lstrip().startswith("FROM"))

for page in ("captcha", "exec", "upload", "javascript", "csrf"):
    body = get(f"{DVWA}/vulnerabilities/{page}/")[2]
    forms = re.findall(r"<form.*?</form>", body, re.S | re.I)
    report(f"No CSRF token: {page}", bool(forms) and not any("user_token" in f for f in forms),
           f"{len(forms)} form(s)")

_, headers, _ = get(DVWA + "/vulnerabilities/sqli/")
report("No anti-clickjacking header", not headers.get("X-Frame-Options"))
report("No Content-Security-Policy", not headers.get("Content-Security-Policy"))

body = get(DVWA + "/vulnerabilities/sqli/?=&Submit=Submit")[2]
report("Error shown on tampered parameter", "on line <b>" in body)

status, _, body = get(DVWA + "/user.php?op=confirmnewuser&module=NS-NewUser", cookies=False)
report("Post Nuke XSS page", status == 200 and "Nuke" in body, f"status {status}")

status, _, body = get(DVWA + "/README.es.md", cookies=False)
report("README shows an application error", bool(re.search(r"(Fatal error|Warning)</b>:", body)), f"status {status}")

body = get(DVWA + "/vulnerabilities/captcha/")[2]
external = [s for s in re.findall(r"<script[^>]+src=['\"](?:https?:)?//[^>]+>", body, re.I) if "integrity" not in s]
report("External script without integrity", bool(external), str(external[:1]))

report("Juice Shop metrics exposed", "# HELP" in get(JUICE + "/metrics")[2])
_, headers, _ = get(JUICE + "/", headers={"Origin": "http://evil.example"})
report("Juice Shop allows any origin", headers.get("Access-Control-Allow-Origin") == "*")
report("Juice Shop has no Content-Security-Policy", not headers.get("Content-Security-Policy"))
