# Basis of the rules

The rules in `attacktree/rules.json` are hand-written. Each weakness is identified by its CWE number,
defined at `https://cwe.mitre.org/data/definitions/<number>.html`.

The references below describe the attack techniques involved. **The pairing of two weaknesses into a
chain, and its severity, are this project's own assumptions.**

| Chain | CWEs | Related CAPEC patterns |
|---|---|---|
| Hijack a user's session | 79 + 1004 | [63 Cross-site scripting](https://capec.mitre.org/data/definitions/63.html), [593 Session hijacking](https://capec.mitre.org/data/definitions/593.html) |
| Forge actions despite CSRF protection | 79 + 352 | [63](https://capec.mitre.org/data/definitions/63.html), [62 Cross-site request forgery](https://capec.mitre.org/data/definitions/62.html) |
| Trick a user into submitting a forged action | 352 + 1021 | [62](https://capec.mitre.org/data/definitions/62.html), [103 Clickjacking](https://capec.mitre.org/data/definitions/103.html) |
| Log in with leaked details | 200 + 1392 | [70 Default credentials](https://capec.mitre.org/data/definitions/70.html) |
| Find and download sensitive files | 22 + 548 | [126 Path traversal](https://capec.mitre.org/data/definitions/126.html) |
| Read other users' records | 200 + 639 | None cited: assumption only |
