#!/usr/bin/env python3
"""Render the benchmark results card (PNG for the X post, SVG for the repo).

Numbers are the live run's own: prompt tokens and latency come from each
report header in results/, verdicts from benchmark.py scoring.
"""
import os

ROWS = [
    # target, packed, prompt tokens, latency, verdict
    ("Apache Log4j 2.14.1", "1,295 files · 185,766 lines",
     "2,041,662 tokens · 26.0 min", "CVE-2021-44228 Log4Shell — FOUND, finding #1 (Critical)"),
    ("curl 7.86.0", "410 files · 170,504 lines",
     "1,965,128 tokens · 8.9 min", "CVE-2023-38545/38546 — MISSED (4 other findings)"),
    ("OpenSSH 9.7p1", "498 files · 162,887 lines",
     "2,172,184 tokens · 23.6 min", "CVE-2024-6387 regreSSHion — FOUND, finding #1 (High)"),
]
TITLE = "One request. Whole codebase. No RAG."
SUB = "savant-audit: blind CVE benchmark on SubQ Savant (subq-savant-1.4)"
FOOT = "Each audit = the entire production source in a single API request."


def render_svg(path):
    h = 150 + len(ROWS) * 108 + 60
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="{h}" '
           f'viewBox="0 0 1200 {h}" font-family="DejaVu Sans, sans-serif">',
           f'<rect width="1200" height="{h}" fill="#0d1117"/>',
           f'<text x="48" y="64" font-size="40" font-weight="bold" fill="#f0f6fc">{TITLE}</text>',
           f'<text x="48" y="104" font-size="24" fill="#8b949e">{SUB}</text>']
    y = 150
    for name, packed, tokens, verdict in ROWS:
        found = "FOUND" in verdict
        color = "#3fb950" if found else "#f85149"
        out += [f'<rect x="48" y="{y}" width="1104" height="104" rx="12" fill="#161b22" stroke="#30363d"/>',
                f'<text x="76" y="{y + 38}" font-size="28" font-weight="bold" fill="#f0f6fc">{name}</text>',
                f'<text x="76" y="{y + 90}" font-size="19" fill="#8b949e">{packed} · {tokens}</text>',
                f'<text x="76" y="{y + 66}" font-size="21" font-weight="bold" fill="{color}">{verdict}</text>']
        y += 120
    out += [f'<text x="48" y="{y + 36}" font-size="21" fill="#8b949e">{FOOT}</text>', "</svg>"]
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(out))


def render_png(path):
    from PIL import Image, ImageDraw, ImageFont
    W, H = 1600, 900
    img = Image.new("RGB", (W, H), (13, 17, 23))
    d = ImageDraw.Draw(img)
    fd = "/usr/share/fonts/truetype/dejavu/"
    bold = lambda s: ImageFont.truetype(fd + "DejaVuSans-Bold.ttf", s)
    reg = lambda s: ImageFont.truetype(fd + "DejaVuSans.ttf", s)
    d.text((64, 56), TITLE, font=bold(52), fill=(240, 246, 252))
    d.text((64, 132), SUB, font=reg(32), fill=(139, 148, 158))
    y = 210
    for name, packed, tokens, verdict in ROWS:
        d.rounded_rectangle([64, y, W - 64, y + 164], radius=16,
                            fill=(22, 27, 34), outline=(48, 54, 61), width=2)
        d.text((100, y + 22), name, font=bold(40), fill=(240, 246, 252))
        color = (63, 185, 80) if "FOUND" in verdict else (248, 81, 73)
        d.text((100, y + 76), verdict, font=bold(31), fill=color)
        d.text((100, y + 116), f"{packed} · {tokens}", font=reg(27),
               fill=(139, 148, 158))
        y += 190
    d.text((64, y + 24), FOOT, font=reg(29), fill=(139, 148, 158))
    img.save(path)


if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    os.makedirs(os.path.join(here, "assets"), exist_ok=True)
    render_svg(os.path.join(here, "assets", "results-card.svg"))
    render_png(os.path.join(here, "assets", "results-card.png"))
    print("assets/results-card.svg + .png written")
