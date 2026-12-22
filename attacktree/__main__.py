"""Usage: python -m attacktree --zap z.json --nikto n.json --nuclei u.jsonl -o tree.html"""
import argparse
import json
from pathlib import Path

from .core import build_trees, deduplicate, drop_false_positives, prioritize
from .parsers import PARSERS
from .render import render

def main():
    parser = argparse.ArgumentParser(prog="attacktree", description="Build attack trees from scan reports.")
    for name in PARSERS:
        parser.add_argument(f"--{name}", type=Path, action="append", default=[],
                            help=f"{name} report file (may be repeated)")
    parser.add_argument("--exclude", type=Path, help="JSON list of checked false positives")
    parser.add_argument("-o", "--out", type=Path, default=Path("attack_tree.html"))
    args = parser.parse_args()

    raw = []
    for name, parse in PARSERS.items():
        for path in getattr(args, name):
            raw.extend(parse(path.read_text(encoding="utf-8-sig")))
    if not any(getattr(args, name) for name in PARSERS):
        parser.error("give at least one report")

    total = len(raw)
    if args.exclude:
        raw = drop_false_positives(raw, json.loads(args.exclude.read_text(encoding="utf-8")))
        print(f"{total - len(raw)} known false positives removed")
    findings = deduplicate(raw)
    args.out.write_text(render(build_trees(findings), prioritize(findings)), encoding="utf-8")
    print(f"{total} raw findings -> {len(findings)} unique -> {args.out}")


if __name__ == "__main__":
    main()
