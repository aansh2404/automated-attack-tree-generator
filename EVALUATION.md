# Evaluation

Targets were run locally on 23 December 2026 and scanned with ZAP, Nikto and Nuclei.

## Results

| Target | Raw | False positives removed | Unique |
|---|---|---|---|
| Juice Shop | 39 | 0 | 31 |
| DVWA | 173 | 14 | 122 |

Counts are individual findings (one per affected address), not distinct vulnerability types.
`verify_local.py` retests selected high and medium findings; the rest are unverified.

## Observations

- **DVWA:** SQL injection (parameter `id`) and reflected XSS (parameter `name`) were found only by a
  focused ZAP scan of those two pages. The full-site scan missed both, probably because it ran out of time.
- **Juice Shop:** mostly header and information-disclosure findings, and no attack chains. It is a
  JavaScript application and was scanned without a browser-based crawler.
- **Merging** removed mainly repeats. Scanners rarely described the same issue in a way the tool could match.
- **False positives:** a "Post Nuke" XSS (the page does not exist) and "application errors" in README
  files. Both are listed in `false_positives.json` and excluded from the tree.
- **Out of scope findings:** Nuclei also reported services on ports 3306 and 445 of the test computer.
- **Not verified:** attack chains show weaknesses that exist together. No chain was exploited.

## Future work

- Browser-based crawling for JavaScript applications.
- Chains of three or more steps, and checks that a chain's steps can really connect.
- Better matching of the same issue across scanners, and filtering of findings outside the target.
