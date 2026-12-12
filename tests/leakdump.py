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
