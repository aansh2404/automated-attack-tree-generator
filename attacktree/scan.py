"""Run Nuclei, ZAP and Nikto against one target, then build its attack tree.

    python -m attacktree.scan http://127.0.0.1:3000 --name juiceshop
    python -m attacktree.scan http://127.0.0.1:8080 --name dvwa --dvwa

Scanning is intrusive. Only scan systems you own or have written permission to test.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / "tools"
LOCAL = {"127.0.0.1", "localhost", "::1"}


def find(*patterns):
    for base, pattern in patterns:
        matches = sorted(Path(base).glob(pattern))
        if matches:
            return matches[-1]
    sys.exit(f"Tool not found: {patterns[0][1]}")


def dvwa_login(url):
    """Log in (creating the database if needed) and return a low-security session cookie."""
    jar = CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

    def token(page):
        html = opener.open(f"{url}/{page}", timeout=60).read().decode("utf-8", "replace")
        return re.search(r"name=['\"]user_token['\"]\s+value=['\"]([0-9a-f]+)", html).group(1)

    def post(page, data):
        return opener.open(f"{url}/{page}", urllib.parse.urlencode(data).encode(), timeout=120)

    def login():
        reply = post("login.php", {"username": "admin", "password": "password", "Login": "Login",
                                   "user_token": token("login.php")})
        return "setup.php" not in reply.geturl() and not reply.geturl().endswith("login.php")

    # Reset only when needed, so a scan already running is not disturbed.
    if not login():
        post("setup.php", {"create_db": "Create / Reset Database", "user_token": token("setup.php")})
        if not login():
            sys.exit("DVWA login failed")
    session = next(c.value for c in jar if c.name == "PHPSESSID")
    return f"PHPSESSID={session}; security=low"


def run(label, command, cwd=None, minutes=40):
    print(f"--- {label}", flush=True)
    log = command_log / f"{label}.log"
    with log.open("w", encoding="utf-8") as out:
        try:
            code = subprocess.run([str(c) for c in command], cwd=cwd, stdout=out,
                                  stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                  timeout=minutes * 60).returncode
            print(f"    exit code {code}, log: {log}", flush=True)
        except subprocess.TimeoutExpired:
            print(f"    stopped after {minutes} minutes, log: {log}", flush=True)


def nuclei(url, out, cookie):
    exe = TOOLS / "nuclei" / "nuclei.exe"
    templates = TOOLS / "nuclei-templates"
    if not templates.exists():
        run("nuclei-templates", [exe, "-ud", templates, "-ut"])
    # -ni: do not contact external callback servers.
    command = [exe, "-u", url, "-ud", templates, "-jsonl", "-o", out, "-ni", "-duc"]
    if cookie:
        command += ["-H", f"Cookie: {cookie}"]
    run("nuclei", command)


def zap(url, out, cookie, seeds=(), focused=False):
    home = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "ZAP" / "Zed Attack Proxy"
    java = find((home.parents[1] / "Eclipse Adoptium", "*/bin/java.exe"))
    jar = find((home, "zap-*.jar"))
    exclude = [".*logout.*", ".*setup\\.php.*", ".*security\\.php.*", ".*socket\\.io.*"]
    jobs = []
    if cookie:
        jobs.append({"type": "replacer", "parameters": {"deleteAllRules": True}, "rules": [
            {"description": "session", "matchType": "req_header", "matchString": "Cookie",
             "replacementString": cookie}]})
    if seeds:  # pages with inputs, so the active scan tests them
        jobs.append({"type": "requestor", "requests": [{"url": url + path, "method": "GET"} for path in seeds]})
    jobs += [
        {"type": "spider", "parameters": {"maxDuration": 3}},
        {"type": "passiveScan-wait", "parameters": {"maxDuration": 5}},
        {"type": "activeScan", "parameters": {"maxScanDurationInMins": 15}},
        {"type": "report", "parameters": {"template": "traditional-json", "reportDir": str(out.parent),
                                          "reportFile": out.name}},
    ]
    if focused:
        jobs = [job for job in jobs if job["type"] != "spider"]
    plan = out.parent / "zap-plan.yaml"  # JSON is valid YAML
    plan.write_text(json.dumps({"env": {"contexts": [
        {"name": "target", "urls": [url], "includePaths": [re.escape(url) + ".*"],
         "excludePaths": exclude}]}, "jobs": jobs}, indent=2), encoding="utf-8")
    run("zap", [java, "-Xmx2g", "-jar", jar, "-cmd", "-port", "8090", "-autorun", plan], cwd=home)


def nikto(url, out, cookie):
    perl = find((r"C:\Strawberry\perl\bin", "perl.exe"))
    program = TOOLS / "nikto" / "program"
    command = [perl, "nikto.pl", "-h", url, "-Format", "json", "-o", out,
               "-maxtime", "10m", "-ask", "no", "-nointeractive"]
    if cookie:
        pairs = ";".join(f'"{pair.strip()}"' for pair in cookie.split(";"))
        command += ["-Option", f"STATIC-COOKIE={pairs}"]
    run("nikto", command, cwd=program, minutes=15)


SCANNERS = {"nuclei": (nuclei, "nuclei.jsonl"), "zap": (zap, "zap.json"), "nikto": (nikto, "nikto.json")}


DVWA_SEEDS = ["/vulnerabilities/sqli/?id=1&Submit=Submit", "/vulnerabilities/sqli_blind/?id=1&Submit=Submit",
              "/vulnerabilities/xss_r/?name=test", "/vulnerabilities/fi/?page=include.php"]


def main():
    global command_log
    parser = argparse.ArgumentParser(prog="attacktree.scan", description="Scan a target and build its tree.")
    parser.add_argument("url")
    parser.add_argument("--name", required=True, help="folder name under reports/")
    parser.add_argument("--dvwa", action="store_true", help="log in to DVWA first")
    parser.add_argument("--only", choices=SCANNERS, action="append", help="run just these scanners")
    parser.add_argument("--page", action="append", help="ZAP tests only these pages, e.g. /item?id=1")
    parser.add_argument("--i-have-permission", action="store_true", help="allow a target that is not local")
    args = parser.parse_args()

    url = args.url.rstrip("/")
    if urllib.parse.urlsplit(url).hostname not in LOCAL and not args.i_have_permission:
        parser.error("target is not on this computer; add --i-have-permission only if you are allowed to test it")

    folder = command_log = ROOT / "reports" / args.name
    folder.mkdir(parents=True, exist_ok=True)
    cookie = dvwa_login(url) if args.dvwa else None

    for name in args.only or SCANNERS:
        scanner, filename = SCANNERS[name]
        extra = (DVWA_SEEDS,) if args.dvwa and name == "zap" else ()
        if name == "zap" and args.page:
            scanner(url, folder / "zap-focused.json", cookie, args.page, True)
        else:
            scanner(url, folder / filename, cookie, *extra)

    build = [sys.executable, "-B", "-m", "attacktree", "-o", folder / "tree.html"]
    for name, (_, filename) in SCANNERS.items():
        report = folder / filename
        if report.exists() and report.stat().st_size:
            build += [f"--{name}", report]
    if (folder / "zap-focused.json").exists():
        build += ["--zap", folder / "zap-focused.json"]
    if (ROOT / "false_positives.json").exists():
        build += ["--exclude", ROOT / "false_positives.json"]
    subprocess.run([str(c) for c in build], cwd=ROOT, check=True)


if __name__ == "__main__":
    main()
