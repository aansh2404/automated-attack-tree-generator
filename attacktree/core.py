"""Enrich findings, merge duplicates and build one attack tree per host."""
import json
from dataclasses import dataclass, field
from pathlib import Path

from .parsers import SEVERITIES

# The knowledge base lives in rules.json so it can be extended without touching code.
RULES = json.loads((Path(__file__).parent / "rules.json").read_text(encoding="utf-8"))
WEAKNESSES = {int(cwe): rule for cwe, rule in RULES["weaknesses"].items()}
KEYWORD_CWE = [(word, cwe) for cwe, rule in WEAKNESSES.items() for word in rule["keywords"]]
CHAINS = [(c["name"], set(c["needs"]), c["severity"]) for c in RULES["chains"]]


def rank(severity):
    return SEVERITIES.index(severity)


def enrich(f):
    if f.cwe is None:
        title = f.title.lower()
        f.cwe = next((cwe for word, cwe in KEYWORD_CWE if word in title), None)
        f.cwe_inferred = f.cwe is not None
    return f


# Broad categories covering different problems: merge only when the titles match too.
GENERIC_CWES = {200, 693}


def drop_false_positives(findings, entries):
    """Remove findings that were checked by hand and listed as false (title and path prefix)."""
    return [f for f in findings
            if not any(e["title"] in f.title and f.path.startswith(e["path"]) for e in entries)]


def deduplicate(findings):
    """Same host, path and weakness (CVE or CWE, else title) is one issue."""
    merged = {}
    for f in map(enrich, findings):
        weakness = tuple(sorted(f.cves)) or f.cwe or f.title.lower()
        if weakness in GENERIC_CWES:
            weakness = (weakness, f.title.lower())
        key = (f.host, f.path, weakness)
        kept = merged.get(key)
        if kept is None:
            merged[key] = f
            continue
        kept.sources |= f.sources
        kept.cves |= f.cves
        if f.severity and (kept.severity is None or rank(f.severity) > rank(kept.severity)):
            kept.severity = f.severity
    for f in merged.values():
        if f.severity is None:
            f.severity = WEAKNESSES.get(f.cwe, {}).get("severity", "info")
            f.severity_inferred = True
    return list(merged.values())


@dataclass
class Node:
    label: str
    gate: str = "OR"  # OR: any child is enough. AND: all children are needed.
    severity: str = "info"
    children: list = field(default_factory=list)


def _branch(label, children, gate="OR", severity=None):
    children.sort(key=lambda n: (-rank(n.severity), n.label))
    severity = severity or max((c.severity for c in children), key=rank)
    return Node(label, gate, severity, children)


def _leaf(f):
    notes = sorted(f.sources) + sorted(f.cves)
    if f.severity_inferred:
        notes.append("severity estimated")
    if f.cwe_inferred:
        notes.append("CWE estimated")
    return Node(f"{f.title} @ {f.path} ({', '.join(notes)})", severity=f.severity)


def _technique(cwe, findings):
    name = WEAKNESSES.get(cwe, {}).get("name", "Other weakness")
    label = f"{name} (CWE-{cwe})" if cwe else "Unclassified findings"
    return _branch(label, [_leaf(f) for f in findings])


def build_trees(findings):
    hosts = {}
    for f in findings:
        hosts.setdefault(f.host, {}).setdefault(f.cwe, []).append(f)

    trees = []
    for host, by_cwe in sorted(hosts.items()):
        objectives = {}
        for cwe, group in by_cwe.items():
            objective = WEAKNESSES.get(cwe, {}).get("objective", "Other")
            objectives.setdefault(objective, []).append(_technique(cwe, group))
        branches = [_branch(name, nodes) for name, nodes in objectives.items()]
        for name, needed, severity in CHAINS:
            if needed <= by_cwe.keys():
                steps = [_technique(cwe, by_cwe[cwe]) for cwe in sorted(needed)]
                branches.append(_branch(name, steps, "AND", severity))
        trees.append(_branch(f"Compromise {host}", branches))
    return trees


def prioritize(findings):
    """One row per weakness and host: worst severity first, then attack chains it takes part in."""
    groups = {}
    for f in findings:
        groups.setdefault((f.host, f.cwe or f.title), []).append(f)
    present = {}
    for host, cwe in groups:
        present.setdefault(host, set()).add(cwe)

    rows = []
    for (host, cwe), group in groups.items():
        rule = WEAKNESSES.get(cwe, {})
        chains = [name for name, needed, _ in CHAINS if cwe in needed and needed <= present[host]]
        chain_ranks = [rank(sev) for name, _, sev in CHAINS if name in chains]
        worst = max([rank(f.severity) for f in group] + chain_ranks)
        rows.append({
            "host": host,
            "weakness": rule.get("name") or group[0].title,
            "severity": SEVERITIES[worst],
            "chains": chains,
            "count": len(group),
            "fix": rule.get("fix", "Review the scanner's advice for this finding."),
        })
    rows.sort(key=lambda r: (-rank(r["severity"]), -len(r["chains"]), -r["count"], r["weakness"]))
    return rows
