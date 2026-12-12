#!/usr/bin/env python3
"""One-time image preparation (a maintainer tool, not part of the build). Needs Pillow.
Turns the lab product screenshots (synthetic data) into what the site serves, in website/assets/product/:
  <name>-<theme>-w.webp   wide image, WebP (lossless or lossy, whichever is smaller)
  <name>-<theme>-w.png    wide image, 256-colour PNG: the fallback for a browser without WebP
  <name>-<theme>-x.webp   only when <name>-<theme>-2x.png exists (a 2x capture): the viewer's full-resolution image
  <name>-<theme>-p.webp   phone image: the 390 px lab capture where one exists (cut to 390:500 unless it is the hero),
                          otherwise the wide image scaled down, so a phone never downloads the desktop file
Usage: prep_images.py <folder-with-lab-shots> [name ...]   (files named <name>-<light|dark|bold>-<1440|390>.png)
With names, only those shots are prepared. The guides' shots (g-*) are captured narrower than 1440 px so their text stays readable
in a text column; they are shown whole on a phone, and flat empty rows at the bottom of a capture are trimmed away."""
import io, os, sys
from PIL import Image

SRC = sys.argv[1]
OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "assets", "product")
GUIDE = ["g-connect", "g-finish-setup", "g-sync-settings", "g-first-choice", "g-footer", "g-updates", "g-updates-unlock"]
NAMES = ["overview", "overview-sources", "overview-charts", "reports", "report", "evidence-coverage", "evidence-matrix", "evidence-result",
         "builder", "access", "access-map", "access-map-container", "okta-admins", "sync-settings", "health", "mfa-gate", "activity", "maintenance",
         "change-history-feed", "change-history-side", "change-history-inline"]
HERO = {"overview", "change-history-feed", "change-history-side", "change-history-inline", *GUIDE}   # shown whole on a phone (the two object pages are cut to the part that matters when captured)
TOPCUT = {"g-sync-settings": 16, "g-updates": 16, "g-updates-unlock": 16}   # CSS px cut off the top: a sliver of the app's top bar
ONE_LOOK = {"maintenance"}   # the same picture in every theme
PHONE_W = 780                # 390 CSS px at 2x


def webp(im):
    best = None
    for kw in ({"lossless": True, "method": 6}, {"quality": 82, "method": 6}):
        b = io.BytesIO(); im.save(b, "WEBP", **kw)
        if best is None or b.tell() < len(best): best = b.getvalue()
    return best


def write(path, data):
    with open(path, "wb") as f: f.write(data)


def trim(im):
    """Cut flat rows off the bottom (a capture of a short page), keeping a margin."""
    px, w, h = im.load(), im.width, im.height
    edge = px[w // 2, h - 1]
    flat = lambda y: all(px[x, y] == edge for x in range(0, w, 7))
    y = h - 1
    while y > 40 and flat(y): y -= 1
    return im.crop((0, 0, w, min(h, y + 25)))


os.makedirs(OUT, exist_ok=True)
total = 0
for name in (sys.argv[2:] or NAMES + GUIDE):
    for theme in (["light"] if name in ONE_LOOK else ["light", "dark", "bold"]):
        stem = name if name in ONE_LOOK else f"{name}-{theme}"
        wide = Image.open(os.path.join(SRC, f"{name}-{theme}-1440.png")).convert("RGB")
        if name in TOPCUT: wide = wide.crop((0, TOPCUT[name], wide.width, wide.height))
        if name in GUIDE: wide = trim(wide)
        write(os.path.join(OUT, stem + "-w.webp"), webp(wide))
        big = os.path.join(SRC, f"{name}-{theme}-2x.png")   # optional: a capture at device scale factor 2, for the viewer (-x.webp, lossy 86)
        if os.path.exists(big):
            im2 = Image.open(big).convert("RGB")
            if name in TOPCUT: im2 = im2.crop((0, TOPCUT[name] * 2, im2.width, im2.height))
            if name in GUIDE: im2 = trim(im2)
            b2 = io.BytesIO(); im2.save(b2, "WEBP", quality=86, method=6); write(os.path.join(OUT, stem + "-x.webp"), b2.getvalue())
        b = io.BytesIO(); wide.quantize(256, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE).save(b, "PNG", optimize=True)
        write(os.path.join(OUT, stem + "-w.png"), b.getvalue())
        crop = os.path.join(SRC, f"{name}-{theme}-390.png")
        phone = None
        if os.path.exists(crop):
            phone = Image.open(crop).convert("RGB")
            if name in TOPCUT: phone = phone.crop((0, TOPCUT[name] * 2, phone.width, phone.height))
            if name in GUIDE: phone = trim(phone)
            if name not in HERO: phone = phone.crop((0, 0, phone.width, min(phone.height, round(phone.width * 500 / 390))))
        elif wide.width > 900:
            phone = wide.resize((PHONE_W, round(wide.height * PHONE_W / wide.width)), Image.Resampling.LANCZOS)
        if phone is not None: write(os.path.join(OUT, stem + "-p.webp"), webp(phone))
        total += 1
print("prepared", total, "shots;", len(os.listdir(OUT)), "files;", sum(os.path.getsize(os.path.join(OUT, f)) for f in os.listdir(OUT)) // 1024, "KB")
