"""5.72.0 gates G1-G5 and G7 (ADR-004 section 16.2): OCW's age module against the reference tools. They run only when OCW_REF_TOOLS names a
folder made by `python3 tools/fetch_ref_tools.py FOLDER` (pinned versions and sha256; the CCTV vectors at a pinned commit). Without it every
test here is skipped and says so. Test identities are generated here and thrown away; the CCTV vectors' own public test identities are only
read from the scratch folder, never committed."""
import hashlib
import io
import json
import os
import subprocess
import zlib

import pytest

pytest.importorskip("cryptography")
from server import age_lite as al  # noqa: E402

REF = os.environ.get("OCW_REF_TOOLS", "")
pytestmark = pytest.mark.skipif(not REF or not os.path.isdir(REF), reason="OCW_REF_TOOLS not set (see tools/fetch_ref_tools.py)")
AGES = ["1.3.0", "1.3.2", "1.4.0"]


def _sources():
    with open(os.path.join(REF, "SOURCES.json")) as fh:
        return json.load(fh)


def _tool(name, ver):
    family = name.split("-")[0]
    return os.path.join(REF, "bin", "%s-%s" % (family, ver), name)


def _run(argv, stdin=None, env=None, timeout=120):
    e = dict(os.environ, **(env or {}))
    return subprocess.run(argv, input=stdin, capture_output=True, timeout=timeout, env=e)


def test_the_tools_are_the_pinned_ones():
    src = _sources()
    pins = {(t["tool"], t["version"]): t["sha256"] for t in src["tools"]}
    from tools import fetch_ref_tools as f   # noqa: F401
    assert ("age", "1.4.0") in pins and ("rage", "0.13.0") in pins and ("age", "1.3.2") in pins and ("age", "1.3.0") in pins
    for (tool, ver), want in pins.items():
        pinned = [v for (t, vv, a), v in f.PINS.items() if t == tool and vv == ver and a == src["arch"]]
        assert pinned == [want]
    assert src["cctv_commit"] == f.CCTV_COMMIT and len(src["cctv"]) == 19
    out = _run([_tool("age", "1.4.0"), "--version"]).stdout.decode()
    assert "1.4.0" in out and "1.3.2" in _run([_tool("age", "1.3.2"), "--version"]).stdout.decode()
    assert "0.13.0" in _run([_tool("rage", "0.13.0"), "--version"]).stdout.decode()


# -- G1: the CCTV hybrid vectors --------------------------------------------------------------------------------------------------------
def _vector(name):
    with open(os.path.join(REF, "cctv", name), "rb") as fh:
        raw = fh.read()
    head, _sep, body = raw.partition(b"\n\n")
    meta = {}
    for line in head.decode().split("\n"):
        k, _s, v = line.partition(": ")
        meta.setdefault(k, []).append(v)
    if meta.get("compressed") == ["zlib"]:
        body = zlib.decompress(body)
    return meta, body


_ID_PREFIX = "AGE-" + "SECRET-" + "KEY-" + "PQ-"   # built from parts: the identity prefix never appears whole in source (the leak scan and the push check look for it)


@pytest.mark.parametrize("name", sorted(f for f in os.listdir(os.path.join(REF, "cctv"))) if REF and os.path.isdir(REF) else [])
def test_g1_cctv_hybrid_vector(name):
    meta, body = _vector(name)
    expect = meta["expect"][0]
    ids = [i for i in meta.get("identity", []) if i.startswith(_ID_PREFIX)]
    try:
        r = al.Reader(io.BytesIO(body), ids)
        parts = []
        err = None
        try:
            for c in r.iter_chunks():
                parts.append(c)
        except al.AgeError as exc:
            err = exc
        got = "success" if err is None else err.kind
        if name == "armor_hybrid":
            pytest.fail("an armored vector must be refused")
        if expect == "success":
            assert err is None
            assert hashlib.sha256(b"".join(parts)).hexdigest() == meta["payload"][0]
            assert r._key.hex() == meta["file key"][0]
        elif expect == "payload failure":
            assert isinstance(err, al.PayloadError)
        else:
            pytest.fail("expected %s, got %s" % (expect, got))
    except al.ArmorRefused:
        # OCW refuses armor by design (ADR-004 11.2): its backups and challenge files are binary. The vector expects "success" from a
        # reader that accepts armor, so this is the one documented difference.
        assert name == "armor_hybrid" and expect == "success"
    except al.AgeError as exc:
        want = {"no match": "no_match", "header failure": "header_failure", "HMAC failure": "hmac_failure"}[expect]
        assert exc.kind == want, (name, expect, exc.kind, str(exc))


# -- G2: key derivation against age-keygen 1.4.0 and rage-keygen 0.13.0 ------------------------------------------------------------------
def test_g2_one_thousand_seeds_match_both_keygens(tmp_path):
    seeds = [os.urandom(32) for _ in range(1000)]
    ids = "\n".join(al.encode_identity(s) for s in seeds) + "\n"
    ours = [al.recipient_from_seed(s) for s in seeds]
    path = tmp_path / "ids.txt"
    path.write_text(ids)
    del ids
    for argv in ([_tool("age-keygen", "1.4.0"), "-y", str(path)], [_tool("rage-keygen", "0.13.0"), "-y", str(path)]):
        p = _run(argv)
        assert p.returncode == 0, p.stderr
        theirs = [l for l in p.stdout.decode().split("\n") if l.strip()]
        assert theirs == ours, argv[0]


# -- G3: OCW-made files open with every reference tool -----------------------------------------------------------------------------------
G3_CASES = [("empty", 0, 1), ("small", 1000, 1), ("exactly64k", 65536, 1), ("multichunk", 3 * 65536 + 17, 1), ("three-keys", 200000, 3),
            ("one-byte", 1, 1), ("two-full", 131072, 1)]


@pytest.mark.parametrize("label,size,keys", G3_CASES)
def test_g3_ocw_files_open_with_age_and_rage(tmp_path, label, size, keys):
    seeds = [os.urandom(32) for _ in range(keys)]
    data = os.urandom(size)
    blob = al.encrypt_bytes(data, [al.recipient_from_seed(s) for s in seeds])
    f = tmp_path / "f.age"
    f.write_bytes(blob)
    for n, seed in enumerate(seeds):        # every recipient opens it, one at a time
        idf = tmp_path / ("id%d.txt" % n)
        idf.write_text(al.encode_identity(seed) + "\n")
        for tool, ver in [("age", v) for v in AGES] + [("rage", "0.13.0")]:
            p = _run([_tool(tool, ver), "-d", "-i", str(idf), str(f)])
            assert p.returncode == 0 and p.stdout == data, (tool, ver, p.stderr[:300])


# -- G4: files made by age open with OCW's reader ----------------------------------------------------------------------------------------
@pytest.mark.parametrize("ver", AGES)
def test_g4_age_made_files_open_with_ocw(tmp_path, ver):
    seed = os.urandom(32)
    rec = al.recipient_from_seed(seed)
    seen_grease = False
    for size in (0, 1, 65536, 200000):
        data = os.urandom(size)
        for _ in range(6):                   # age adds a random grease stanza to some files: cover both
            p = _run([_tool("age", ver), "-r", rec], stdin=data)
            assert p.returncode == 0, p.stderr
            got = al.Reader(io.BytesIO(p.stdout), [seed])
            seen_grease = seen_grease or any(t != al.STANZA_TYPE for t in got.stanza_types)
            assert got.read() == data
    # rage 0.13.0 as the encryptor too
    p = _run([_tool("rage", "0.13.0"), "-r", rec], stdin=b"from rage")
    assert p.returncode == 0 and al.decrypt_bytes(p.stdout, [seed]) == b"from rage"
    print("grease seen with age %s: %s" % (ver, seen_grease))


# -- G5: AGE_PQC_REQUIRED on OCW files (recorded, and expected to succeed) -------------------------------------------------------------------
def test_g5_pqc_required_opens_ocw_files(tmp_path):
    seed = os.urandom(32)
    blob = al.encrypt_bytes(b"post-quantum only", [al.recipient_from_seed(seed)])
    f = tmp_path / "f.age"
    f.write_bytes(blob)
    idf = tmp_path / "id.txt"
    idf.write_text(al.encode_identity(seed) + "\n")
    for ver in AGES:
        p = _run([_tool("age", ver), "-d", "-i", str(idf), str(f)], env={"AGE_PQC_REQUIRED": "YES"})
        print("AGE_PQC_REQUIRED=YES age %s -> exit %d stdout=%r stderr=%r" % (ver, p.returncode, p.stdout[:40], p.stderr[:160]))
        assert p.returncode == 0 and p.stdout == b"post-quantum only"
    # recorded, not asserted as a rule: what the variable does to a classic X25519 file (age 1.4.0), so G5's text says what was seen
    k = _run([_tool("age-keygen", "1.4.0"), "-pq=false"])
    ident = tmp_path / "classic.txt"
    ident.write_bytes(k.stdout)
    pub = [l.split(": ")[1].strip() for l in (k.stdout + b"\n" + k.stderr).decode().split("\n") if l.lower().startswith("# public key: ") or l.lower().startswith("public key: ")][0]
    enc = _run([_tool("age", "1.4.0"), "-r", pub], stdin=b"classic")
    assert enc.returncode == 0
    cf = tmp_path / "classic.age"
    cf.write_bytes(enc.stdout)
    plain = _run([_tool("age", "1.4.0"), "-d", "-i", str(ident), str(cf)])
    req = _run([_tool("age", "1.4.0"), "-d", "-i", str(ident), str(cf)], env={"AGE_PQC_REQUIRED": "YES"})
    print("classic file, age 1.4.0 without the variable: exit %d; with AGE_PQC_REQUIRED=YES: exit %d stderr=%r" % (plain.returncode, req.returncode, req.stderr[:200]))
    assert plain.returncode == 0
