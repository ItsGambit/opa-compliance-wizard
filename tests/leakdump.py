"""Evidence for the process-global leak guards (open files, threads, request log lines): what exactly was alive when a guard failed.
Used only in assertion messages, so a red CI run says which threads, files and requests were there, not just a count."""
import os
import sys
import threading
import traceback


def threads_text(limit=14):
    frames = sys._current_frames()
    out = []
    for t in threading.enumerate():
        stack = traceback.extract_stack(frames[t.ident])[-3:] if t.ident in frames else []
        where = " < ".join(f"{os.path.basename(f.filename)}:{f.lineno}:{f.name}" for f in reversed(stack))
        out.append(f"{t.name} daemon={t.daemon} [{where}]")
    return "; ".join(out[:limit]) + (f"; ... {len(out) - limit} more" if len(out) > limit else "")


def fds_text(prefix=None, limit=12):
    """Open file descriptors of this process (Linux), optionally only those whose target starts with `prefix`."""
    out = []
    try:
        names = os.listdir("/proc/self/fd")
    except OSError:
        return "(no /proc)"
    for n in names:
        try:
            target = os.readlink(f"/proc/self/fd/{n}")
        except OSError:
            continue
        if prefix is None or target.startswith(prefix):
            out.append(f"{n}->{target}")
    return ", ".join(out[:limit]) + (f", ... {len(out) - limit} more" if len(out) > limit else "")


def state(prefix=None):
    return f"worker={os.environ.get('PYTEST_XDIST_WORKER', 'main')} threads={threading.active_count()} [{threads_text()}] fds[{fds_text(prefix)}]"


def fd_table():
    """{fd number: what it points at} for this process (Linux): the readlink target, which for a socket or a pipe carries its inode ("socket:[123]"). A snapshot
    to compare against later with fd_diff()."""
    table = {}
    try:
        names = os.listdir("/proc/self/fd")
    except OSError:
        return table
    for n in names:
        try:
            table[int(n)] = os.readlink(f"/proc/self/fd/{n}")
        except (OSError, ValueError):
            continue          # the listing's own descriptor, or one closed while we looked
    return table


def fd_diff(base, now=None):
    """Complete (not truncated) account of what changed since `base`: descriptors opened, closed, or reused for something else. The difference is small when it matters."""
    now = fd_table() if now is None else now
    added = {n: t for n, t in now.items() if n not in base}
    gone = {n: t for n, t in base.items() if n not in now}
    changed = {n: (base[n], now[n]) for n in now if n in base and base[n] != now[n]}
    kinds = {}
    for t in added.values():
        kind = t.split(":[")[0] if ":[" in t else ("file" if t.startswith("/") else t)
        kinds[kind] = kinds.get(kind, 0) + 1
    return ("opened %d %s: [%s]; closed %d: [%s]; reused %d: [%s]; open now %d, then %d"
            % (len(added), kinds, ", ".join(f"{n}->{t}" for n, t in sorted(added.items())), len(gone), ", ".join(f"{n}->{t}" for n, t in sorted(gone.items())),
               len(changed), ", ".join(f"{n}: {a} => {b}" for n, (a, b) in sorted(changed.items())), len(now), len(base)))
