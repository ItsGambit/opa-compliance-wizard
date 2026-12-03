"""5.59.0: one structured log line per request, written in a `finally` (spec 6.1).

`install(Handler, owner_key_fn)` wraps the handler's do_GET / do_POST / do_DELETE / do_HEAD and send_response from OUTSIDE the
class, so the request-handling code itself is untouched: the wrapper starts a clock, resets the reference (a keep-alive
connection reuses its thread), runs the real handler, and writes the line however it ended. The line carries the route TEMPLATE
(server/obs_routes.py), never the path or query, the status, the duration in milliseconds and the reference. Successful polls
(`/healthz`, the status routes) are counted by the writer and written once a minute (ocwlog.py).
"""
import itertools
import sys
import threading
import time

from server import obs_routes, ocwlog

# 5.59.0 (drill round 3): the requests being answered right now, so a request that waits for something (a lock, a credential store, a
# disk that has stopped answering) is named WHILE it waits, with the line it is waiting at, instead of only after it ends.
_INFLIGHT = {}
_INFLIGHT_LOCK = threading.Lock()
_NEXT_ID = itertools.count(1)
SLOW_AFTER_S = 30.0


def inflight_over(seconds=SLOW_AFTER_S, now=None):
    """[(id, route template, seconds so far, 'file.py:LINE:function' where its thread is now)] for requests older than `seconds` that have
    not been reported yet; each is reported once. Names no path, query, user or value."""
    now = time.monotonic() if now is None else now
    with _INFLIGHT_LOCK:
        due = [(rid, v) for rid, v in _INFLIGHT.items() if not v["flagged"] and now - v["t0"] >= seconds]
        for rid, v in due:
            v["flagged"] = True
    out = []
    frames = sys._current_frames()
    for rid, v in due:
        where = ""
        frame = frames.get(v["ident"])
        if frame is not None:
            where = "%s:%d:%s" % (frame.f_code.co_filename.rsplit("/", 1)[-1], frame.f_lineno, frame.f_code.co_name)
        out.append((rid, v["route"], now - v["t0"], where))
    return out


def route_for(method, path):
    return obs_routes.template_for("GET" if method == "HEAD" else method, path or "")


def elapsed_ms(handler):
    t0 = getattr(handler, "_ocw_t0", None)
    return 0 if t0 is None else max(0, int((time.monotonic() - t0) * 1000))


def _write_line(handler, owner_key_fn):
    status = getattr(handler, "_ocw_status", 0) or 0
    exc = getattr(handler, "_ocw_exc", None)
    fields = {"route": route_for(handler.command, getattr(handler, "path", "")), "method": handler.command if handler.command in (
        "GET", "POST", "DELETE", "PUT", "PATCH", "HEAD", "OPTIONS") else "GET", "status": status or (500 if exc else 200), "ms": elapsed_ms(handler)}
    headers = getattr(handler, "headers", None)
    if headers is not None:
        try:
            owner = owner_key_fn(headers)
            ref = ocwlog.APP.actor_ref(owner) if owner and owner != "__local__" else None
            if ref:
                fields["actor_ref"] = ref
        except Exception:
            pass
    if getattr(exc, "_ocw_client_write", False) or getattr(handler, "_ocw_client_gone", False):  # the browser went away mid-answer: not a server fault
        fields["status"] = status or 499
        ocwlog.log_event("INFO", "http", "request.completed", "Request completed.", **fields)
        return
    if exc is not None and not getattr(handler, "_ocw_error_logged", False):
        ocwlog.log_event("ERROR", "http", "request.failed", "Request failed.", **ocwlog.error_fields(exc), **fields)
        return
    level = "WARN" if fields["status"] >= 500 else "INFO"
    ocwlog.log_event(level, "http", "request.completed", "Request completed.", **fields)


def install(handler_cls, owner_key_fn):
    original_send_response = handler_cls.send_response

    def send_response(self, code, message=None):
        self._ocw_status = code
        return original_send_response(self, code, message)

    handler_cls.send_response = send_response

    def wrap(inner):
        def method(self):
            self._ocw_t0 = time.monotonic()
            self._ocw_status = 0
            self._ocw_exc = None
            self._ocw_error_logged = False
            ocwlog.CORRELATION_ID.set(None)
            rid = next(_NEXT_ID)
            try:
                with _INFLIGHT_LOCK:
                    _INFLIGHT[rid] = {"ident": threading.get_ident(), "t0": self._ocw_t0, "flagged": False,
                                      "route": route_for(self.command, getattr(self, "path", ""))}
            except Exception:
                pass
            try:
                return inner(self)
            except BaseException as exc:  # a dropped connection or a bug that escaped the handler's own guard
                self._ocw_exc = exc
                raise
            finally:
                with _INFLIGHT_LOCK:
                    _INFLIGHT.pop(rid, None)
                try:
                    _write_line(self, owner_key_fn)
                except Exception:
                    pass
        method.__name__ = inner.__name__
        method.__doc__ = inner.__doc__
        return method

    for name in ("do_GET", "do_POST", "do_DELETE", "do_HEAD"):
        inner = handler_cls.__dict__.get(name)
        if inner is not None:
            setattr(handler_cls, name, wrap(inner))
