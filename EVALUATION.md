# Evaluation

Targets were run locally on 23 December 2026 and scanned with ZAP, Nikto and Nuclei.

## Results

| Target | ZAP | Nikto | Nuclei | Raw | After merging |
|---|---|---|---|---|---|
| Juice Shop | 13 | 9 | 17 | 39 | 31 (21% fewer) |
| DVWA | 114 + 14 focused | 16 | 29 | 173 | 136 (21% fewer) |

Counts are individual findings (one per affected address), not distinct vulnerability types.

## Observations

- **DVWA:** SQL injection (parameter `id`) and reflected XSS (parameter `name`) were found only by a
  focused ZAP scan of those two pages. The full-site scan missed both, probably because it ran out of time.
- **Juice Shop:** mostly header and information-disclosure findings, and no attack chains. It is a
  JavaScript application and was scanned without a browser-based crawler.
- **Merging** removed mainly repeats. Scanners rarely described the same issue in a way the tool could match.
- **False positive:** Nikto reported a "Post Nuke" XSS on DVWA, which does not run Post Nuke.
- **Out of scope findings:** Nuclei also reported services on ports 3306 and 445 of the test computer.
- **Not verified:** attack chains show weaknesses that exist together. No chain was exploited.

## Future work

- Browser-based crawling for JavaScript applications.
- Chains of three or more steps, and checks that a chain's steps can really connect.
- Better matching of the same issue across scanners, and filtering of findings outside the target.
