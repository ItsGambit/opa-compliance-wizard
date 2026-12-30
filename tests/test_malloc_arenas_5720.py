"""5.72.0: the server limits glibc to two malloc arenas at start, so resident memory stays level after large log downloads.
The arena count is measured in a subprocess so the pytest process keeps its own allocator settings."""
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

import server.serve as serve

ROOT = Path(__file__).resolve().parent.parent


def _has_glibc():
    if not sys.platform.startswith("linux"):
        return False
    try:
        return hasattr(os, "confstr") and "glibc" in (os.confstr("CS_GNU_LIBC_VERSION") or "")
    except (ValueError, OSError):
        return False


PROBE = textwrap.dedent("""
    import ctypes, os, sys, tempfile, threading
    sys.path.insert(0, %(root)r)
    import server.serve as serve
    result = serve._limit_malloc_arenas() if %(call)s else "not_called"
    libc = ctypes.CDLL(None)
    libc.fopen.restype = ctypes.c_void_p
    libc.fopen.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    libc.malloc_info.argtypes = [ctypes.c_int, ctypes.c_void_p]
    libc.fclose.argtypes = [ctypes.c_void_p]
    gate, hold, ready = threading.Barrier(17), threading.Event(), threading.Semaphore(0)
    def work():
        blocks = [ctypes.create_string_buffer(256) for _ in range(50)]
        ready.release()
        hold.wait()
    threads = [threading.Thread(target=work) for _ in range(16)]
    for t in threads: t.start()
    for _ in range(16): ready.acquire()
    path = os.path.join(tempfile.mkdtemp(), "info.xml")
    fp = libc.fopen(path.encode(), b"w")
    libc.malloc_info(0, fp)
    libc.fclose(fp)
    text = open(path).read()
    hold.set()
    for t in threads: t.join()
    print(result, text.count("<heap nr="))
""")


def _probe(call, extra_env=None):
    env = {k: v for k, v in os.environ.items() if k != "MALLOC_ARENA_MAX"}
    env.update(extra_env or {})
    out = subprocess.run([sys.executable, "-I", "-c", PROBE % {"root": str(ROOT), "call": call}],
                         capture_output=True, text=True, timeout=120, env=env)
    assert out.returncode == 0, out.stderr[-2000:]
    result, heaps = out.stdout.split()[-2:] if out.stdout.split()[-2:][0] != "not" else ("not_called", out.stdout.split()[-1])
    return result, int(heaps)


@pytest.mark.skipif(not _has_glibc(), reason="the arena count is read from glibc's malloc_info: Linux with glibc only (runs on the build boxes)")
def test_two_arenas_with_sixteen_threads_and_more_without():
    result, limited = _probe(True)
    _, free = _probe(False)
    assert result == "set"
    assert free > 2, "without the call 16 busy threads must get more than 2 arenas, or this test proves nothing (got %d)" % free
    # arenas that exist before the call stay (the main arena, and any thread that started earlier): allow 1 extra
    assert limited <= 3, "limited run has %d arenas" % limited


class _Libc:
    def __init__(self, ret):
        self.calls, self.ret = [], ret

    def mallopt(self, opt, val):
        self.calls.append((opt, val))
        return self.ret


def _on_linux(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.delenv("MALLOC_ARENA_MAX", raising=False)


def test_operator_value_is_left_alone(monkeypatch):
    _on_linux(monkeypatch)
    monkeypatch.setenv("MALLOC_ARENA_MAX", "4")
    libc = _Libc(1)
    import ctypes
    monkeypatch.setattr(ctypes, "CDLL", lambda *_a, **_k: libc)
    assert serve._limit_malloc_arenas() == "skipped"
    assert libc.calls == []


def test_set_uses_the_constant_option_and_limit(monkeypatch):
    _on_linux(monkeypatch)
    libc = _Libc(1)
    import ctypes
    monkeypatch.setattr(ctypes, "CDLL", lambda *_a, **_k: libc)
    assert serve._limit_malloc_arenas() == "set"
    assert libc.calls == [(-8, 2)]


def test_refused_when_mallopt_returns_zero(monkeypatch):
    _on_linux(monkeypatch)
    import ctypes
    monkeypatch.setattr(ctypes, "CDLL", lambda *_a, **_k: _Libc(0))
    assert serve._limit_malloc_arenas() == "refused"


def test_unavailable_when_the_library_cannot_be_loaded_or_has_no_mallopt(monkeypatch):
    _on_linux(monkeypatch)
    import ctypes

    def boom(*_a, **_k):
        raise OSError("no libc")
    monkeypatch.setattr(ctypes, "CDLL", boom)
    assert serve._limit_malloc_arenas() == "unavailable"
    monkeypatch.setattr(ctypes, "CDLL", lambda *_a, **_k: object())  # no mallopt attribute
    assert serve._limit_malloc_arenas() == "unavailable"


def test_skipped_off_linux(monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.delenv("MALLOC_ARENA_MAX", raising=False)
    import ctypes
    libc = _Libc(1)
    monkeypatch.setattr(ctypes, "CDLL", lambda *_a, **_k: libc)
    assert serve._limit_malloc_arenas() == "skipped"
    assert libc.calls == []


def test_main_limits_arenas_before_logging_and_logs_the_result(monkeypatch):
    order, logged = [], []

    class Stop(Exception):
        pass

    monkeypatch.setattr(serve, "_limit_malloc_arenas", lambda *a, **k: order.append("arenas") or "set")

    def start_logging():
        order.append("logging")
        raise Stop()
    monkeypatch.setattr(serve, "_start_logging", start_logging)
    monkeypatch.setattr(sys, "argv", ["serve.py", "--no-browser"])
    with pytest.raises(Stop):
        serve.main()
    assert order == ["arenas", "logging"]

    # the start-up line carries the result
    monkeypatch.setattr(serve.engine, "log_event", lambda *a, **k: logged.append((a, k)))
    monkeypatch.setattr(serve, "_start_logging", lambda: None)
    monkeypatch.setattr(serve, "_make_health_monitor", lambda: (_ for _ in ()).throw(Stop()))
    with pytest.raises(Stop):
        serve.main()
    line = [x for x in logged if x[0][2] == "lifecycle.malloc_arenas"]
    assert line and line[0][1].get("result") == "set" and line[0][1].get("limit") == 2
