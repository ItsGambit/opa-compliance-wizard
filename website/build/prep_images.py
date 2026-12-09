#!/usr/bin/env python3
"""One-time image preparation (a maintainer tool, not part of the build). Needs Pillow.
Turns the lab product screenshots (synthetic data) into what the site serves, in website/assets/product/:
  <name>-<theme>-w.webp   wide image, WebP (lossless or lossy, whichever is smaller)
  <name>-<theme>-w.png    wide image, 256-colour PNG: the fallback for a browser without WebP
  <name>-<theme>-p.webp   phone image: the 390 px lab capture where one exists (cut to 390:500 unless it is the hero),
                          otherwise the wide image scaled down, so a phone never downloads the desktop file
Usage: prep_images.py <folder-with-lab-shots>   (files named <name>-<light|dark|bold>-<1440|390>.png)"""
import io, os, sys
from PIL import Image

SRC = sys.argv[1]
OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "assets", "product")
NAMES = ["overview", "overview-sources", "overview-charts", "reports", "report", "evidence-coverage", "evidence-matrix", "evidence-result",
         "builder", "access", "okta-admins", "sync-settings", "health", "mfa-gate", "activity", "maintenance"]
HERO = {"overview"}          # shown whole on a phone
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


os.makedirs(OUT, exist_ok=True)
total = 0
for name in NAMES:
    for theme in (["light"] if name in ONE_LOOK else ["light", "dark", "bold"]):
        stem = name if name in ONE_LOOK else f"{name}-{theme}"
        wide = Image.open(os.path.join(SRC, f"{name}-{theme}-1440.png")).convert("RGB")
        write(os.path.join(OUT, stem + "-w.webp"), webp(wide))
        b = io.BytesIO(); wide.quantize(256, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE).save(b, "PNG", optimize=True)
        write(os.path.join(OUT, stem + "-w.png"), b.getvalue())
        crop = os.path.join(SRC, f"{name}-{theme}-390.png")
        phone = None
        if os.path.exists(crop):
            phone = Image.open(crop).convert("RGB")
            if name not in HERO: phone = phone.crop((0, 0, phone.width, min(phone.height, round(phone.width * 500 / 390))))
        elif wide.width > 900:
            phone = wide.resize((PHONE_W, round(wide.height * PHONE_W / wide.width)), Image.Resampling.LANCZOS)
        if phone is not None: write(os.path.join(OUT, stem + "-p.webp"), webp(phone))
        total += 1
print("prepared", total, "shots;", len(os.listdir(OUT)), "files;", sum(os.path.getsize(os.path.join(OUT, f)) for f in os.listdir(OUT)) // 1024, "KB")
