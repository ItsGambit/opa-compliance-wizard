"""5.72.0 (Fable C5): the server install and upgrade paths install Python packages from hashed wheels only, so `cryptography` is never built from
source against an OpenSSL without ML-KEM. The test fails if any of the three paths loses either flag."""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _text(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


def test_every_server_pip_install_of_the_lock_is_hashed_and_wheels_only():
    for rel, pattern in (("server/install.sh", r"_pip=\(([^)]*)\)"),
                         ("server/updater/stage.py", r'"install"[^\n]*\n?[^\n]*requirements\.lock|"install", "-q"[^\n]*'),
                         ("server/updater/offline.py", r"PIP_OFFLINE_ARGS = \(([^)]*)\)")):
        text = _text(rel)
        hits = re.findall(pattern, text)
        assert hits, rel
        window = " ".join(h if isinstance(h, str) else " ".join(h) for h in hits) if rel != "server/updater/stage.py" else text
        assert "--require-hashes" in window and "--only-binary=:all:" in window, rel
    stage = _text("server/updater/stage.py")
    line = [l for l in stage.split("\n") if '"install", "-q", "--require-hashes"' in l]
    assert line and "--only-binary=:all:" in line[0]
