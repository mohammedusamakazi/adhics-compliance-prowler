"""Generates hero.svg: python3 docs/diagrams/generate.py docs/diagrams

Same visual language as the other MUK repositories: navy #121A2B, teal #0E7C6B, off-white #F6F5F1,
Inter, thin strokes, no icons. Numbers are read from the generated framework file, so the picture
cannot disagree with the pack.
"""

import json
from pathlib import Path

import sys
from html import escape

NAVY, TEAL, OFF, WHITE, MINT = "#121A2B", "#0E7C6B", "#F6F5F1", "#FFFFFF", "#E3F0EC"
FONT = "Inter, -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif"


class Svg:
    def __init__(self, w, h, title):
        self.w, self.h, self.parts = w, h, []
        self.head = (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" '
            f'font-family="{FONT}" role="img" aria-labelledby="title">'
            f'<title id="title">{escape(title)}</title>'
            '<defs>'
            f'<marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{TEAL}"/></marker>'
            f'<marker id="arrow-navy" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{NAVY}"/></marker>'
            '</defs>'
        )
        self.rect(0, 0, w, h, rx=16, fill=OFF, stroke="none")

    def add(self, s):
        self.parts.append(s)

    def rect(self, x, y, w, h, rx=10, fill=WHITE, stroke=NAVY, sw=1.5, dash=None, opacity=None):
        extra = f' stroke-dasharray="{dash}"' if dash else ""
        extra += f' fill-opacity="{opacity}"' if opacity else ""
        st = "" if stroke == "none" else f' stroke="{stroke}" stroke-width="{sw}"'
        self.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}"{st}{extra}/>')

    def text(self, x, y, s, size=13, weight=400, fill=NAVY, anchor="middle", opacity=None, spacing=None):
        extra = f' fill-opacity="{opacity}"' if opacity else ""
        extra += f' letter-spacing="{spacing}"' if spacing else ""
        self.add(
            f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}" fill="{fill}" '
            f'text-anchor="{anchor}"{extra}>{escape(s)}</text>'
        )

    def line(self, x1, y1, x2, y2, color=TEAL, sw=1.5, arrow=True, dash=None):
        marker = (' marker-end="url(#arrow)"' if color == TEAL else ' marker-end="url(#arrow-navy)"') if arrow else ""
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="{sw}"{d}{marker}/>')

    def path(self, d, color=TEAL, sw=1.5, arrow=True, dash=None):
        marker = (' marker-end="url(#arrow)"' if color == TEAL else ' marker-end="url(#arrow-navy)"') if arrow else ""
        ds = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{sw}"{ds}{marker}/>')

    def label(self, x, y, s):  # small caps section label
        self.text(x, y, s, size=12, weight=700, fill=TEAL, anchor="start", spacing=1.2)

    def pill(self, x, y, w, h, s, dark=True, size=13):
        self.rect(x, y, w, h, rx=h / 2, fill=NAVY if dark else WHITE, stroke=NAVY)
        self.text(x + w / 2, y + h / 2 + size * 0.36, s, size=size, weight=600, fill=OFF if dark else NAVY)

    def card(self, x, y, w, h, title, lines=(), fill=WHITE, title_size=15, accent=False):
        self.rect(x, y, w, h, fill=fill, stroke=TEAL if accent else NAVY, sw=2 if accent else 1.5)
        self.text(x + w / 2, y + 26, title, size=title_size, weight=700)
        for i, s in enumerate(lines):
            self.text(x + w / 2, y + 48 + i * 18, s, size=12, opacity=0.75)

    def db(self, cx, top, w, h, s, size=12):
        rx = w / 2
        self.add(
            f'<path d="M{cx - rx},{top} v{h} a{rx},6 0 0 0 {w},0 v-{h}" fill="{MINT}" stroke="{NAVY}" stroke-width="1.5"/>'
        )
        self.add(f'<ellipse cx="{cx}" cy="{top}" rx="{rx}" ry="6" fill="{MINT}" stroke="{NAVY}" stroke-width="1.5"/>')
        self.text(cx, top + h / 2 + 8, s, size=size, weight=500)

    def save(self, path):
        open(path, "w", encoding="utf-8").write(self.head + "".join(self.parts) + "</svg>\n")


def pack_numbers(repo):
    fw = json.loads((repo / "src/adhics_compliance_prowler/universal/adhics_2.0.json").read_text(encoding="utf-8"))
    reqs = fw["requirements"]
    partial = sum(1 for r in reqs if r["attributes"]["Coverage"] == "Partial")
    checks = {c for r in reqs for c in r["checks"].get("aws", [])}
    return len(reqs), partial, len(reqs) - partial, len(checks)


def hero(path, repo):
    total, partial, manual, checks = pack_numbers(repo)
    s = Svg(1200, 560, "ADHICS Compliance for Prowler: the ADHICS V2 healthcare standard as a Prowler framework "
                       "for AWS, mapped control by control, validated in CI and installed as a plug-in")
    s.text(48, 62, "ADHICS Compliance for Prowler", size=30, weight=700, anchor="start")
    s.text(48, 94, "ADHICS V2, the Abu Dhabi healthcare cyber security standard, as a Prowler framework for AWS.",
           size=16, anchor="start", opacity=0.72)

    stages = [
        ("MAP", "controls.yaml", ["131 controls, 11 domains", "summaries in own words", "a reason for every check"]),
        ("VALIDATE", "scripts/build.py", ["schema and mapping rules", "checks exist in Prowler", "counts match the standard"]),
        ("PROVE", "GitHub Actions", ["Prowler's own validator", "loader and plug-in discovery", "guardrails evaluated"]),
        ("INSTALL", "pip plug-in", ["entry point, no fork", "Prowler finds it", "like a built-in framework"]),
        ("SCAN", "prowler aws", ["--compliance adhics_2.0", "read-only AWS access", "CSV, OCSF, terminal table"]),
    ]
    x, y, w, h, gap = 48, 128, 200, 168, 26
    for i, (tag, title, lines) in enumerate(stages):
        cx = x + i * (w + gap)
        s.rect(cx, y, w, h, fill=WHITE, stroke=TEAL if i == 4 else NAVY, sw=2 if i == 4 else 1.5)
        s.text(cx + 18, y + 28, f"{i + 1}  ·  {tag}", size=11, weight=700, fill=TEAL, anchor="start", spacing=1.1)
        s.text(cx + 18, y + 60, title, size=18, weight=700, anchor="start")
        for j, line in enumerate(lines):
            s.text(cx + 18, y + 92 + j * 22, line, size=13, anchor="start", opacity=0.78)
        if i < 4:
            s.line(cx + w + 3, y + h / 2, cx + w + gap - 3, y + h / 2)

    ty = 340
    s.rect(48, ty, 1104, 172, fill=WHITE)
    s.label(72, ty + 30, "WHAT A SCAN TELLS YOU  ·  HONEST BY DESIGN")
    tiles = [(str(total), "ADHICS V2 controls"), (str(partial), "with cloud evidence"),
             (str(manual), "marked manual, not hidden"), (str(checks), "Prowler checks linked")]
    tx, tw, tgap, tyy = 72, 150, 20, ty + 52
    for i, (big, small) in enumerate(tiles):
        bx = tx + i * (tw + tgap)
        s.rect(bx, tyy, tw, 64, rx=8, fill=MINT if i == 1 else OFF, stroke=NAVY)
        s.text(bx + tw / 2, tyy + 30, big, size=22, weight=700)
        s.text(bx + tw / 2, tyy + 50, small, size=11, opacity=0.75)
    gx = tx + 4 * (tw + tgap) + 10
    s.rect(gx, tyy, 1152 - 24 - gx, 64, rx=8, fill=NAVY, stroke=NAVY)
    s.text(gx + 20, tyy + 22, "UAE residency guardrail", size=15, weight=700, fill=OFF, anchor="start")
    s.text(gx + 20, tyy + 40, "allowed regions must be exactly me-central-1,", size=12, fill=OFF,
           anchor="start", opacity=0.85)
    s.text(gx + 20, tyy + 56, "or CS 1.2, CO 9.2 and DP 1.4 are forced to FAIL", size=12, fill=OFF,
           anchor="start", opacity=0.85)
    s.text(72, tyy + 96, "Partial means the checks prove part of a control from AWS configuration. No control is ever "
                         "marked fully covered: policies, people and contracts still need their own evidence.",
           size=12, anchor="start", opacity=0.72)
    s.save(path)


if __name__ == "__main__":
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "docs/diagrams")
    hero(out / "hero.svg", Path(__file__).resolve().parents[2])
