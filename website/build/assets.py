"""Static assets get their content hash in the file name (site.3f2a9c01de.css), so the server can tell browsers to keep them for a year.
url("site.css") gives the public path; write(dist) copies the files under those names."""
import hashlib, os, re, struct

from config import WEBSITE

SRC = os.path.join(WEBSITE, "assets")
HASHED = (".css", ".js", ".woff2", ".png", ".webp", ".svg")
_names, _bytes = {}, {}


def _hash(data):
    return hashlib.sha256(data).hexdigest()[:10]


def _load():
    files = sorted(os.path.relpath(os.path.join(d, f), SRC).replace(os.sep, "/") for d, _, fs in os.walk(SRC) for f in fs if not f.startswith("."))
    # Stylesheets last: they name the font file, whose hashed name must already be known.
    for rel in sorted(files, key=lambda r: r.endswith(".css")):
        with open(os.path.join(SRC, rel), "rb") as f:
            data = f.read()
        if rel.endswith(".css"):
            def fix(m):
                target = os.path.normpath(os.path.join(os.path.dirname(rel), m.group(1))).replace(os.sep, "/")
                return f'url("/assets/{_names[target]}")'
            data = re.sub(r'url\("([^")]+)"\)', fix, data.decode("utf-8")).encode("utf-8")
        stem, ext = os.path.splitext(rel)
        _names[rel] = f"{stem}.{_hash(data)}{ext}" if ext in HASHED else rel   # the font license keeps its plain name
        _bytes[rel] = data


_load()


def url(rel):
    return "/assets/" + _names[rel]


def exists(rel):
    return rel in _names


def png_size(rel):
    return struct.unpack(">II", _bytes[rel][16:24])


def webp_size(rel):
    """Width and height from a WebP header (lossy VP8, lossless VP8L or extended VP8X)."""
    b = _bytes[rel]
    kind = b[12:16]
    if kind == b"VP8 ":
        w, h = struct.unpack("<HH", b[26:30]); return w & 0x3FFF, h & 0x3FFF
    if kind == b"VP8L":
        n = struct.unpack("<I", b[21:25])[0]; return (n & 0x3FFF) + 1, ((n >> 14) & 0x3FFF) + 1
    if kind == b"VP8X":
        return int.from_bytes(b[24:27], "little") + 1, int.from_bytes(b[27:30], "little") + 1
    raise ValueError("not a WebP file: " + rel)


def write(dist, skip=()):
    for rel, name in _names.items():
        if rel in skip: continue
        out = os.path.join(dist, "assets", name)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, "wb") as f:
            f.write(_bytes[rel])
    return len(_names) - len(skip)
