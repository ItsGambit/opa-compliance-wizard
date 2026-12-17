#!/usr/bin/env python3
"""Fetches the reference tools for the 5.72.0 interoperability gates (G1-G5, G7, G12) into a scratch folder. Never system-wide.

    python3 tools/fetch_ref_tools.py FOLDER            # the tools for this machine's architecture, plus the CCTV age vectors
    python3 tools/fetch_ref_tools.py FOLDER --arch arm64

Every download is pinned by version and sha256 (the release's own published digest) and refused on a mismatch. The folder gets
`FOLDER/bin/<name>-<version>/{age,age-keygen,rage,rage-keygen}`, `FOLDER/cctv/` and `FOLDER/SOURCES.json` (where each file came from,
its sha256 and when it was fetched). The tests read the folder from OCW_REF_TOOLS. Standard library only.
CCTV vectors carry public test identities that belong to the upstream project; they are fetched at test time, never committed."""
import hashlib
import json
import os
import platform
import sys
import tarfile
import time
import urllib.request

AGE = "https://github.com/FiloSottile/age/releases/download/v{v}/age-v{v}-linux-{arch}.tar.gz"
RAGE = "https://github.com/str4d/rage/releases/download/v0.13.0/rage-v0.13.0-{rarch}-linux.tar.gz"
CCTV_COMMIT = "b88c4b206254ac543df240097e0f1fcc6a664821"
CCTV_RAW = "https://raw.githubusercontent.com/C2SP/CCTV/%s/age/testdata/{name}" % CCTV_COMMIT
PINS = {
    ("age", "1.3.0", "amd64"): "2635f17e469b8c829055151dcbf77effe1fbefe182cb7b308aee5d0e5d923aae",
    ("age", "1.3.0", "arm64"): "5c78a4de6aa89e86045e4c05fec5773f3c419a5c209cd7cb381fec0f5e8fa936",
    ("age", "1.3.2", "amd64"): "cbe24006683f8eb669266162894b9a522a1af52f2665fbc63a4bb032ed26ac10",
    ("age", "1.3.2", "arm64"): "6b8dc4333c53a5a57c9e5834e3a48f92605d7154014cd07269ff3327db5d37f4",
    ("age", "1.4.0", "amd64"): "63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd",
    ("age", "1.4.0", "arm64"): "2d6f8a8c3eb30f365103993601a71fce71e57eeccf6a4c43c42192f899eab436",
    ("rage", "0.13.0", "amd64"): "b1b17f1be957953f92540527cbf1deca282a58cba780221d5762483580d4a7af",
    ("rage", "0.13.0", "arm64"): "f48eac81b9cfd73955e5290626ced1880a7a1191151e67e63520b5a59b19f614",
}
CCTV_NAMES = ["armor_hybrid", "hybrid", "hybrid_and_x25519", "hybrid_bad_tag", "hybrid_currupted_enc_mlkem", "hybrid_currupted_enc_x25519",
              "hybrid_extra_argument", "hybrid_grease", "hybrid_identity", "hybrid_long_file_key", "hybrid_long_share", "hybrid_low_order",
              "hybrid_multiple_recipients", "hybrid_no_match", "hybrid_not_canonical_body", "hybrid_not_canonical_enc", "hybrid_short_share",
              "hybrid_uppercase", "hybrid_x25519_arg"]


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "ocw-ref-tools"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def main(argv):
    if not argv or argv[0].startswith("-"):
        print(__doc__)
        return 2
    folder = os.path.abspath(argv[0])
    arch = argv[argv.index("--arch") + 1] if "--arch" in argv else ("arm64" if platform.machine() in ("aarch64", "arm64") else "amd64")
    os.makedirs(os.path.join(folder, "bin"), exist_ok=True)
    record = {"fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "arch": arch, "tools": [], "cctv_commit": CCTV_COMMIT, "cctv": []}
    for (tool, ver, a), want in sorted(PINS.items()):
        if a != arch:
            continue
        url = (AGE.format(v=ver, arch=arch) if tool == "age" else RAGE.format(rarch="arm64" if arch == "arm64" else "x86_64"))
        dest = os.path.join(folder, "bin", "%s-%s" % (tool, ver))
        data = get(url)
        got = hashlib.sha256(data).hexdigest()
        if got != want:
            print("REFUSED %s: sha256 %s, pinned %s" % (url, got, want))
            return 1
        os.makedirs(dest, exist_ok=True)
        tmp = os.path.join(dest, "download.tar.gz")
        with open(tmp, "wb") as fh:
            fh.write(data)
        with tarfile.open(tmp) as tf:
            for m in tf.getmembers():
                base = os.path.basename(m.name)
                if m.isfile() and base in ("age", "age-keygen", "rage", "rage-keygen", "rage-mount") and ".." not in m.name:
                    with open(os.path.join(dest, base), "wb") as out:
                        out.write(tf.extractfile(m).read())
                    os.chmod(os.path.join(dest, base), 0o755)
        os.remove(tmp)
        record["tools"].append({"tool": tool, "version": ver, "url": url, "sha256": got, "bytes": len(data)})
        print("ok", tool, ver, got)
    os.makedirs(os.path.join(folder, "cctv"), exist_ok=True)
    for name in CCTV_NAMES:
        url = CCTV_RAW.format(name=name)
        data = get(url)
        with open(os.path.join(folder, "cctv", name), "wb") as fh:
            fh.write(data)
        record["cctv"].append({"name": name, "url": url, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)})
    with open(os.path.join(folder, "SOURCES.json"), "w") as fh:
        json.dump(record, fh, indent=1)
    print("wrote", os.path.join(folder, "SOURCES.json"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
