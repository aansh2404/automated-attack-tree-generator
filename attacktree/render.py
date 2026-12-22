"""Draw the trees and fix list as a self-contained HTML page.

Report text can contain attacker-controlled strings, so everything is escaped.
"""
from html import escape

COLOURS = {"critical": "#7b0d1e", "high": "#c0392b", "medium": "#b35c00", "low": "#2e6da4", "info": "#666666"}
BOX_W, BOX_H, COL_W, ROW_H = 250, 40, 300, 52

STYLE = """body{font:15px system-ui;margin:2rem}.scroll{overflow:auto;border:1px solid #ddd;padding:8px}
table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:6px 10px;text-align:left;vertical-align:top}"""


def tree_svg(root):
    """Left-to-right layout: leaves take one row each, parents sit between their children."""
    boxes, lines = [], []
    rows = depth_max = 0

    def place(node, depth):
        nonlocal rows, depth_max
        depth_max = max(depth_max, depth)
        x = depth * COL_W
        if node.children:
            ys = [place(child, depth + 1) for child in node.children]
            y = (ys[0] + ys[-1]) / 2
            for child_y in ys:
                start, mid = x + BOX_W, x + BOX_W + (COL_W - BOX_W) / 2
                lines.append(f'<path d="M{start} {y + BOX_H / 2}H{mid}V{child_y + BOX_H / 2}H{x + COL_W}" '
                             'fill="none" stroke="#999"/>')
        else:
            y = rows * ROW_H
            rows += 1
        label = node.label if len(node.label) <= 36 else node.label[:35] + "…"
        gate = f" · needs {node.gate}" if node.gate == "AND" else ""
        colour = COLOURS[node.severity]
        dash = ' stroke-dasharray="5 3"' if node.gate == "AND" else ""
        boxes.append(
            f'<g><title>{escape(node.label)}</title>'
            f'<rect x="{x}" y="{y}" width="{BOX_W}" height="{BOX_H}" rx="6" fill="#fff" '
            f'stroke="{colour}" stroke-width="2"{dash}/>'
            f'<text x="{x + 8}" y="{y + 16}" font-size="12">{escape(label)}</text>'
            f'<text x="{x + 8}" y="{y + 32}" font-size="10" fill="{colour}">{node.severity.upper()}{gate}</text></g>')
        return y

    place(root, 0)
    width, height = depth_max * COL_W + BOX_W + 4, rows * ROW_H
    return (f'<div class="scroll"><svg width="{width}" height="{height}" viewBox="-2 -2 {width} {height}">'
            f'{"".join(lines)}{"".join(boxes)}</svg></div>')


def fix_table(rows):
    body = "".join(
        f'<tr><td>{i}</td><td style="color:{COLOURS[r["severity"]]}"><b>{r["severity"].upper()}</b></td>'
        f'<td>{escape(r["weakness"])} ({r["count"]})<br><small>{escape(r["host"])}</small></td>'
        f'<td>{escape(", ".join(r["chains"]) or "-")}</td><td>{escape(r["fix"])}</td></tr>'
        for i, r in enumerate(rows, 1))
    return ("<table><tr><th>#</th><th>Priority</th><th>Weakness (findings)</th><th>Attack chains</th>"
            f"<th>Fix</th></tr>{body}</table>")


def render(trees, fixes):
    body = "".join(tree_svg(t) for t in trees) or "<p>No findings.</p>"
    return ('<!DOCTYPE html><html><head><meta charset="utf-8"><title>Attack tree</title>'
            f"<style>{STYLE}</style></head><body><h1>Attack tree</h1>"
            "<p>Hover over a box for its full text. A dashed box needs all of its children.</p>"
            f"{body}<h2>What to fix first</h2>{fix_table(fixes)}</body></html>")
