#!/usr/bin/env python3
"""WCAG contrast of every token pair the site uses, per theme. Reads the token values from assets/site.css, so it checks what ships.
Run it to print the table; it exits 1 when a pair is under its minimum (build.py runs it)."""
import os, re, sys

CSS = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "assets", "site.css"), encoding="utf-8").read()


def block(selector):
    m = re.search(re.escape(selector) + r"\s*\{([^}]*)\}", CSS)
    return dict(re.findall(r"(--[\w-]+):\s*(#[0-9A-Fa-f]{6})", m.group(1)))


LIGHT = block(":root")
THEMES = {"Light": LIGHT, "Dark": {**LIGHT, **block('html[data-theme="dark"]')}, "Bold": {**LIGHT, **block('html[data-theme="bold"]')}}
# (label, foreground token, background token, minimum)
PAIRS = [
    ("Body text on page", "--ink", "--bg", 4.5), ("Body text on band", "--ink", "--bg-alt", 4.5),
    ("Secondary text on page", "--ink-2", "--bg", 4.5), ("Secondary text on band", "--ink-2", "--bg-alt", 4.5),
    ("Small print on page", "--ink-3", "--bg", 4.5), ("Small print on band", "--ink-3", "--bg-alt", 4.5),
    ("Headings on page", "--slate", "--bg", 4.5), ("Link on page", "--accent-text", "--bg", 4.5), ("Link on band", "--accent-text", "--bg-alt", 4.5),
    ("Primary button label", "--on-accent", "--accent", 4.5), ("Selected choice text", "--ink", "--accent-soft", 4.5),
    ("Warning heading on its panel", "--warn", "--warn-soft", 4.5), ("Text on warning panel", "--ink", "--warn-soft", 4.5),
    ("Error text on page", "--loss", "--bg", 4.5), ("Error text on band", "--loss", "--bg-alt", 4.5), ("Error heading on its panel", "--loss", "--loss-soft", 4.5),
    ("Text on error panel", "--ink", "--loss-soft", 4.5),
    ("Success heading on its panel", "--win", "--win-soft", 4.5), ("Proposed tag", "--warn", "--tick-soft", 4.5),
    ("Link on key panel", "--accent-text", "--accent-soft", 4.5), ("Success text on its panel", "--ink", "--win-soft", 4.5),
    ("Terminal window dots (non-text)", "--line-strong", "--bg-alt", 3.0), ("Step number on page", "--slate", "--bg", 4.5),
    ("Command text", "--code-ink", "--code-bg", 4.5), ("Command label", "--code-dim", "--code-bg", 4.5),
    ("Input and empty-cell border (non-text)", "--line-strong", "--card", 3.0), ("Selected choice border (non-text)", "--accent-text", "--card", 3.0),
    ("Focus ring (non-text)", "--focus", "--bg", 3.0), ("Focus ring on band (non-text)", "--focus", "--bg-alt", 3.0), ("Archive cells (non-text)", "--slate", "--card", 3.0),
    ("Backfill cells and note bar (non-text)", "--tick", "--card", 3.0), ("Okta cells (non-text)", "--accent-text", "--card", 3.0),
]


def lum(h):
    r, g, b = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    f = lambda c: c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)


def ratio(a, b):
    la, lb = sorted([lum(a), lum(b)], reverse=True)
    return (la + 0.05) / (lb + 0.05)


def rows():
    return [(label, need, [round(ratio(t[fg], t[bg]), 2) for t in THEMES.values()]) for label, fg, bg, need in PAIRS]


def failures():
    return [(label, need, vals) for label, need, vals in rows() if any(v < need for v in vals)]


if __name__ == "__main__":
    worst = {}
    for label, need, vals in rows():
        flag = "" if all(v >= need for v in vals) else "   <-- FAIL"
        print(f"{label:48s} need {need}: " + "  ".join(f"{n} {v}" for n, v in zip(THEMES, vals)) + flag)
        for n, v in zip(THEMES, vals):
            if need == 4.5: worst[n] = min(worst.get(n, 99), v)
    print("lowest text ratio per theme:", worst)
    sys.exit(1 if failures() else 0)
