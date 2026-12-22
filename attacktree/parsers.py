"""Turn ZAP, Nikto and Nuclei reports into one common Finding shape."""
import json
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

SEVERITIES = ["info", "low", "medium", "high", "critical"]
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


@dataclass
class Finding:
    title: str
    url: str
    severity: str | None  # None: the scanner did not rate it
    cwe: int | None
    cves: set = field(default_factory=set)
    sources: set = field(default_factory=set)
    severity_inferred: bool = False
    cwe_inferred: bool = False

    @property
    def host(self):
        return urlsplit(self.url).netloc.lower()

    @property
    def path(self):
        return urlsplit(self.url).path or "/"


def _cwe(value):
    """Accepts 79, "79", "CWE-79" or ["cwe-79"]."""
    if isinstance(value, list):
        value = value[0] if value else None
    match = re.search(r"(?<!-\d)(?<!-)\d+|(?<=CWE-)\d+", str(value or ""), re.I)
    return int(match.group()) if match and int(match.group()) > 0 else None


def _cves(*texts):
    return {c.upper() for t in texts for c in CVE_RE.findall(str(t or ""))}


def _absolute(url):
    return url if "://" in url else f"http://{url}"


def parse_zap(text):
    for site in json.loads(text).get("site", []):
        for alert in site.get("alerts", []):
            risk = int(alert.get("riskcode", 0))  # 0=info ... 3=high
            for inst in alert.get("instances") or [{"uri": site.get("@name", "")}]:
                yield Finding(
                    title=alert.get("name") or alert.get("alert", "Unnamed alert"),
                    url=inst.get("uri", ""),
                    severity=SEVERITIES[risk],
                    cwe=_cwe(alert.get("cweid")),
                    cves=_cves(alert.get("reference"), alert.get("otherinfo")),
                    sources={"zap"},
                )


def parse_nikto(text):
    data = json.loads(text)
    for host in data if isinstance(data, list) else [data]:
        port = str(host.get("port", "80"))
        scheme = "https" if port == "443" else "http"
        netloc = host.get("host", "")
        if port not in ("80", "443"):
            netloc += f":{port}"
        for item in host.get("vulnerabilities", []):
            if item.get("id") == "FAIL":  # scanner error, not a finding
                continue
            yield Finding(
                title=item.get("msg", "Unnamed item"),
                url=urljoin(f"{scheme}://{netloc}/", "/" + urlsplit(item.get("url", "/")).path.lstrip("/")),
                severity=None,
                cwe=None,
                cves=_cves(item.get("msg"), item.get("references")),
                sources={"nikto"},
            )


def parse_nuclei(text):
    """Nuclei JSONL: one result per line."""
    for line in text.splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        info = row.get("info", {})
        cls = info.get("classification") or {}
        severity = str(info.get("severity", "")).lower()
        yield Finding(
            title=info.get("name") or row.get("template-id", "Unnamed template"),
            url=_absolute(row.get("matched-at") or row.get("host", "")),
            severity=severity if severity in SEVERITIES else None,
            cwe=_cwe(cls.get("cwe-id")),
            cves=_cves(cls.get("cve-id"), row.get("template-id")),
            sources={"nuclei"},
        )


PARSERS = {"zap": parse_zap, "nikto": parse_nikto, "nuclei": parse_nuclei}
