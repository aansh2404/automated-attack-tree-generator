# Automated Attack Tree Generation for Web Application Security Assessment

Scanners such as ZAP, Nuclei and Nikto list vulnerabilities one by one. This tool correlates them
and shows how an attacker could combine them, as an attack tree with a prioritised list of fixes.

## Pipeline

    Scan -> Parse -> Normalize -> Merge -> Correlate -> Attack tree + fix list

| File | Role |
|---|---|
| `attacktree/scan.py` | Runs the three scanners against a target |
| `attacktree/parsers.py` | Converts each report into a common `Finding` |
| `attacktree/core.py` | Fills in missing CWEs, merges duplicates, builds and prioritises |
| `attacktree/rules.json` | Knowledge base: weaknesses, attacker objectives, attack chains, fixes |
| `attacktree/render.py` | Draws the tree as SVG in an HTML page |

## Quick start

Python 3.10 or newer, no packages needed. This uses the hand-written example reports in `samples/`:

    python -m attacktree --zap samples/zap.json --nikto samples/nikto.json --nuclei samples/nuclei.jsonl -o tree.html
    python -m unittest discover -s tests -t .

## Scanning (Windows)

**Only scan applications you own or have written permission to test.** The scanner refuses
targets that are not on this computer unless you pass `--i-have-permission`.

Install Java 17, [ZAP](https://www.zaproxy.org/) and [Strawberry Perl](https://strawberryperl.com/)
(plus `cpanm XML::Writer`). Then place these under `tools/`:

| Folder | Contents |
|---|---|
| `tools/nuclei/` | [Nuclei](https://github.com/projectdiscovery/nuclei) release |
| `tools/nikto/` | Clone of [Nikto](https://github.com/sullo/nikto) |
| `tools/juice-shop/` | [Juice Shop](https://github.com/juice-shop/juice-shop) packaged release |
| `tools/dvwa/` | Clone of [DVWA](https://github.com/digininja/DVWA) |
| `tools/php/`, `tools/mariadb/` | Portable PHP and MariaDB, for DVWA |

On Windows, Nikto may report "Unable to connect". In `tools/nikto/program/plugins/LW2.pm`,
set `$x{nonblock}` to `0` to fix it.

    powershell -ExecutionPolicy Bypass -File start-targets.ps1
    python -m attacktree.scan http://127.0.0.1:3000 --name juiceshop
    python -m attacktree.scan http://127.0.0.1:8080 --name dvwa --dvwa

Results are written to `reports/<name>/tree.html`.

## Limits

- The weakness and chain rules are a small, hand-picked set.
- A chain shows that the weaknesses exist together, not that the attack was proven to work.
- Scanner false positives are carried into the tree, so verify findings before acting on them.
- CVE IDs are read from the reports; there is no CVE database lookup.

## Checking results and documents

- `verify_local.py` retests selected findings against the local apps.
- `false_positives.json` lists findings to leave out, with a reason for each.
- `docs/make_docs.py` builds the report and slides from the scan results.
