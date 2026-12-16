#!/usr/bin/env bash
# Mac/Linux launcher -- mirrors "Start OPA Compliance Wizard.bat" for Windows.
# All real logic lives in launch.py; this just finds a Python 3.10+ and calls it.
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

PYTHON=""
for candidate in python3.14 python3.13 python3.12 python3.11 python3.10 python3 python; do
    command -v "$candidate" >/dev/null 2>&1 || continue
    # LNCH-05: check the version before handing over -- launch.py itself
    # can't print a friendly message on an interpreter too old to parse it
    # (a bare `python` can still be Python 2).
    if "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10, 0) else 1)' >/dev/null 2>&1; then
        PYTHON=$candidate
        break
    fi
done
if [ -z "$PYTHON" ]; then
    if [ "$(uname -s)" = "Darwin" ] && command -v python3 >/dev/null 2>&1; then
        echo "This Mac's built-in Python is 3.9, which no longer gets security fixes, and OCW needs 3.10 or newer. Install the current Python from python.org/downloads (or with Homebrew), then double-click the launcher again. Your data in this folder is not changed." >&2
    else
        echo "No Python 3.10 or newer found on PATH. Install the current Python from https://www.python.org/downloads/ (or your package manager) and try again. Your data in this folder is not changed." >&2
    fi
    exit 1
fi

exec "$PYTHON" "$DIR/launch.py" "$@"
