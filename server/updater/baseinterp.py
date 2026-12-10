"""Pick the interpreter that builds a new release's virtual environment.

`python -m venv X` links X/bin/python to the interpreter that ran it. If that interpreter is itself a venv's python, the new
venv points at the other venv. For the upgrade that is fatal: the staged venv ends up linked to
<install>/current/.venv/bin/python, and once `current` is switched to the new release that link points at itself ("Too many
levels of symbolic links", exit 126). Python 3.11+ reports the real base interpreter in sys._base_executable; Python 3.9 and 3.10 (Ubuntu
22.04) report the venv's own python, so this module reads pyvenv.cfg instead and refuses anything that still lies inside a venv
or inside the install.
"""

import os
import sys

_ABI = getattr(sys, "abiflags", "")   # "t" on a free-threaded build: python3.14t, not python3.14
_NAMES_UNIX = tuple(dict.fromkeys(("python%d.%d%s" % (sys.version_info[0], sys.version_info[1], _ABI),
                                    "python%d.%d" % sys.version_info[:2], "python%d" % sys.version_info[0], "python")))
_NAMES_WIN = ("python.exe",)


class BaseInterpreterError(Exception):
    pass


def _read_home(venv_dir):
    """The `home` value of <venv_dir>/pyvenv.cfg, or None."""
    try:
        with open(os.path.join(venv_dir, "pyvenv.cfg"), "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read(16384)
    except OSError:
        return None
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep and key.strip() == "home" and value.strip():
            return value.strip()
    return None


def inside_venv(path):
    """True if any parent directory of `path` (a resolved file path) is a virtual environment (has a pyvenv.cfg)."""
    # both the directory the path is found in (a link inside a venv is inside it, wherever it leads) and where it resolves to
    for d in (os.path.realpath(os.path.dirname(os.path.abspath(path))), os.path.dirname(os.path.realpath(path))):
        if _walk_has_cfg(d):
            return True
    return False


def _walk_has_cfg(d):
    while True:
        if os.path.isfile(os.path.join(d, "pyvenv.cfg")):
            return True
        up = os.path.dirname(d)
        if up == d:
            return False
        d = up


def _under(path, root):
    p, r = os.path.realpath(path), os.path.realpath(root)
    return p == r or p.startswith(r.rstrip(os.sep) + os.sep)


def _from_home(home):
    names = _NAMES_WIN if os.name == "nt" else _NAMES_UNIX
    for name in names:
        cand = os.path.join(home, name)
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def base_interpreter(forbidden_roots=()):
    """The real, venv-independent interpreter for building a venv. Raises BaseInterpreterError (never returns a path inside a
    venv or under any of `forbidden_roots`, e.g. the install's releases/current tree)."""
    in_venv = sys.prefix != getattr(sys, "base_prefix", sys.prefix) or os.path.isfile(os.path.join(sys.prefix, "pyvenv.cfg"))
    cands = []
    if in_venv:
        home = _read_home(sys.prefix)
        if home:
            real = _from_home(home)
            if real:
                cands.append(real)
        bp = getattr(sys, "base_prefix", None)
        if bp:
            real = _from_home(os.path.join(bp, "Scripts" if os.name == "nt" else "bin"))
            if real:
                cands.append(real)
    for exe in (getattr(sys, "_base_executable", None), sys.executable):
        if exe:
            cands.append(exe)
    rejected = []
    for cand in cands:
        real = os.path.realpath(cand)
        if not os.path.isfile(real):
            continue
        if inside_venv(cand):
            rejected.append(cand + " (inside a virtual environment)")
            continue
        bad = next((r for r in forbidden_roots if r and (_under(real, r) or _under(os.path.dirname(os.path.abspath(cand)), r))), None)
        if bad:
            rejected.append(cand + " (inside the install, " + str(bad) + ")")
            continue
        return cand   # as found, not resolved: a Homebrew python then keeps its stable opt/ link, not the versioned Cellar path
    raise BaseInterpreterError("Could not find the system Python to build the new environment with"
                               + (": " + "; ".join(rejected) if rejected else "")
                               + ". Install the system python3 and python3-venv packages. Nothing was changed.")
