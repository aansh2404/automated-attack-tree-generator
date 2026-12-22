import unittest
from pathlib import Path

from attacktree.core import build_trees, deduplicate, drop_false_positives, prioritize
from attacktree.parsers import PARSERS, Finding
from attacktree.render import render

SAMPLES = Path(__file__).parent.parent / "samples"


def load():
    files = {"zap": "zap.json", "nikto": "nikto.json", "nuclei": "nuclei.jsonl"}
    return [f for name, file in files.items()
            for f in PARSERS[name]((SAMPLES / file).read_text(encoding="utf-8"))]


class PipelineTest(unittest.TestCase):
    def test_duplicates_merge_across_scanners(self):
        raw = load()
        unique = deduplicate(raw)
        self.assertEqual((len(raw), len(unique)), (7, 5))
        sqli = next(f for f in unique if f.cwe == 89)
        self.assertEqual(sqli.sources, {"zap", "nuclei"})
        self.assertEqual(sqli.severity, "critical")

    def test_chain_needs_both_weaknesses(self):
        def labels(findings):
            return [n.label for n in build_trees(findings)[0].children]

        unique = deduplicate(load())
        self.assertIn("Hijack a user's session", labels(unique))
        without_cookie = [f for f in unique if f.cwe != 1004]
        self.assertNotIn("Hijack a user's session", labels(without_cookie))

    def test_report_text_is_escaped(self):
        bad = Finding("<script>alert(1)</script>", "http://a.test/", "high", 79, sources={"zap"})
        unique = deduplicate([bad])
        self.assertNotIn("<script>", render(build_trees(unique), prioritize(unique)))

    def test_fixes_are_ordered_by_severity(self):
        rows = prioritize(deduplicate(load()))
        self.assertEqual(rows[0]["weakness"], "SQL injection")
        cookie = next(r for r in rows if r["weakness"] == "Cookie readable by scripts")
        self.assertEqual(cookie["severity"], "high")  # raised: it completes a high chain

    def test_listed_false_positives_are_removed(self):
        raw = load()
        kept = drop_false_positives(raw, [{"title": "SQL", "path": "/product"}])
        self.assertEqual(len(raw) - len(kept), 2)


if __name__ == "__main__":
    unittest.main()
