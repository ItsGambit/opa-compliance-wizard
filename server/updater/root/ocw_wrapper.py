"""The `ocw-updater` command (/usr/local/bin/ocw-updater): how the updater renders, checks and tries it (updater self-refresh, ADR revision 2).

The command is a fixed trampoline (server/ocw-updater.sh): five assignments and one `exec env -i ... ocw_activate.py cli "$@"`. This file
holds what the updater needs to treat it as data it can verify before putting it in place: render it from the release's template with the
values it already has, accept only text that matches the grammar below, and run it once (`status --json`) to see that it works. Standard
library only. Nothing here writes anywhere; the caller does.
"""
import json
import os
import re
import subprocess

SHEBANG = "#!/bin/bash -p"   # -p: bash ignores BASH_ENV, ENV and imported shell functions (an exported function called `env`) before `env -i` runs
PLACEHOLDERS = {"__OPT_DIR__": "OPT", "__DATA_DIR__": "DATA", "__PYTHON3__": "PY3", "__ARTIFACTS_DIR__": "ARTIFACTS", "__ENV_FILE__": "ENV_FILE"}
VALUE_OK = re.compile(r"/[A-Za-z0-9_./@+:-]{0,199}")   # absolute, safe characters only; always used with fullmatch
MAX_BYTES = 8192
PROXY_VARS = ("https_proxy", "HTTPS_PROXY", "http_proxy", "HTTP_PROXY", "no_proxy", "NO_PROXY")

_EXEC = (
    'exec env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 SUDO_USER="${SUDO_USER:-}" '
    + " ".join('${%s:+"%s=$%s"}' % (v, v, v) for v in PROXY_VARS)
    + ' OCW_OPT_DIR="$OPT" OCW_DATA_DIR="$DATA" OCW_ARTIFACTS_DIR="$ARTIFACTS" OCW_ENV_FILE="$ENV_FILE" "$PY3" -I -B "$OPT/updater/ocw_activate.py" cli "$@"'
)
_ASSIGN = re.compile(r'^(OPT|DATA|PY3|ARTIFACTS|ENV_FILE)="([^"]*)"$')


class WrapperError(Exception):
    pass


def render(template, values):
    """The template with its five __WORDS__ filled in. `values` maps the words (for example "__OPT_DIR__") to strings. A value outside the
    safe character set, a word with no value, or a word left over fails: nothing is guessed."""
    text = template
    for word in PLACEHOLDERS:
        value = values.get(word)
        if not isinstance(value, str) or not VALUE_OK.fullmatch(value):
            raise WrapperError(f"{word} has no usable value")
        text = text.replace(word, value)
    left = re.search(r"__[A-Z0-9_]+__", text)
    if left:
        raise WrapperError(f"{left.group(0)} was not filled in")
    return text


def validate(text):
    """Raises WrapperError unless `text` is exactly the trampoline: the shebang, `set -euo pipefail`, the five assignments (each once, safe
    values) and the one fixed `exec`, with nothing else but comments and blank lines. A grammar, not a list of lines to copy."""
    if not isinstance(text, str) or len(text) > MAX_BYTES:
        raise WrapperError("the command is empty, too large or not text")
    if any(not (c == "\n" or " " <= c <= "~") for c in text):
        # CR, tabs, a no-break space, control characters and anything outside ASCII are read by bash differently from how they look
        raise WrapperError("the command may contain only plain ASCII characters, spaces and line breaks")
    lines = text.split("\n")
    if lines[0] != SHEBANG:
        raise WrapperError(f"the first line must be {SHEBANG}")
    body, buf = [], ""
    for raw in lines[1:]:
        line = raw.strip(" ")
        if not buf and (not line or line.startswith("#")):
            continue
        if raw.endswith("\\"):                      # a continuation is a backslash at the very end of the line, nothing after it
            buf += line[:-1].rstrip(" ") + " "
            continue
        body.append((buf + line).strip(" "))
        buf = ""
    if buf:
        raise WrapperError("the command ends inside a continued line")
    if len(body) != 7 or body[0] != "set -euo pipefail":
        raise WrapperError("the command must be: set -euo pipefail, five assignments, one exec")
    seen = {}
    for item in body[1:6]:
        m = _ASSIGN.match(item)
        if not m or m.group(1) in seen or not VALUE_OK.fullmatch(m.group(2)):
            raise WrapperError("an assignment is missing, repeated or has an unsafe value")
        seen[m.group(1)] = m.group(2)
    if set(seen) != {"OPT", "DATA", "PY3", "ARTIFACTS", "ENV_FILE"}:
        raise WrapperError("the five assignments are OPT, DATA, PY3, ARTIFACTS and ENV_FILE")
    if re.sub(r" +", " ", body[6]) != _EXEC:
        raise WrapperError("the last line must be the fixed exec of the updater")
    return seen


MAX_SMOKE_OUTPUT = 1024 * 1024


def smoke(path, timeout=30, run=None, max_output=MAX_SMOKE_OUTPUT):
    """Run `<path> status --json` in an empty environment and require exit 0 and one JSON object on stdout. Returns the object; raises
    WrapperError with a short reason otherwise. `status` reads only. The command is killed after `timeout` seconds or when it prints more
    than `max_output` bytes. `run` is a test hook: a function returning an object with returncode and stdout."""
    argv = [path, "status", "--json"]
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}
    if run is not None:
        try:
            done = run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, timeout=timeout, env=env, cwd="/", check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            raise WrapperError(f"the command could not be run: {type(exc).__name__}") from None
        rc, out = done.returncode, done.stdout
    else:
        rc, out = _run_capped(argv, env, timeout, max_output)
    if rc != 0:
        raise WrapperError(f"`status --json` exited {rc}")
    try:
        doc = json.loads(out.decode("utf-8", "replace"))
    except ValueError:
        raise WrapperError("`status --json` did not print JSON") from None
    if not isinstance(doc, dict):
        raise WrapperError("`status --json` did not print an object")
    return doc


def _run_capped(argv, env, timeout, max_output):
    import select
    import time
    try:
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, env=env, cwd="/")
    except OSError as exc:
        raise WrapperError(f"the command could not be run: {type(exc).__name__}") from None
    deadline = time.monotonic() + timeout
    chunks, size = [], 0
    try:
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise WrapperError("`status --json` took too long")
            ready, _w, _x = select.select([proc.stdout], [], [], min(left, 0.5))
            if ready:
                data = os.read(proc.stdout.fileno(), 65536)
                if not data:
                    break
                size += len(data)
                if size > max_output:
                    raise WrapperError("`status --json` printed too much")
                chunks.append(data)
            elif proc.poll() is not None:
                break
        return proc.wait(timeout=max(1, deadline - time.monotonic())), b"".join(chunks)
    except subprocess.TimeoutExpired:
        raise WrapperError("`status --json` took too long") from None
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        proc.stdout.close()
