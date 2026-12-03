"""5.59.0 System health, part 2: what keeps the server answering when it is short of something (spec 7.2, 11.1).

* the 16 reserve handles, released on the first out-of-open-files error so the error page, the alert and the
  diagnostics file can still be served and written;
* `classify_exception`: which closed error code a failure belongs to (archive unavailable, disk full, open files,
  memory, archive integrity), so a resource fault becomes a 503 with a reference instead of a 500;
* the archive circuit breaker: after 3 failures in 10 seconds request threads stop trying for 10 seconds;
* the branded error pages, built once and held in memory (no file is opened to serve one), and `index.html` held in
  memory too.

Standard library only. Python 3.9 compatible. Nothing here touches the archive database.
"""
import errno
import html
import re
import os
import sqlite3
import threading
import time

from server import obs_copy as copy
from server import obs_errors as errors

RESERVE_HANDLES = 16
RESERVE_RETAKE_BELOW = 0.5          # re-take the reserve when open files are back under 50% of the limit

BREAKER_FAILURES = 3
BREAKER_WINDOW_S = 10.0
BREAKER_OPEN_S = 10.0

_RESOURCE_ERRNOS = {
    errno.EMFILE: "open_files", errno.ENFILE: "open_files",
    errno.ENOSPC: "disk_full", getattr(errno, "EDQUOT", -1): "disk_full",
    errno.ENOMEM: "out_of_memory",
}


# ---- reserve handles -------------------------------------------------------------------------------
class ReserveHandles(object):
    def __init__(self, count=RESERVE_HANDLES):
        self._count = count
        self._lock = threading.Lock()
        self._fds = []
        self.released_at = None

    @property
    def held(self):
        return len(self._fds)

    def take(self):
        """Open the reserve on the null device. Stops quietly if the process cannot open them all."""
        with self._lock:
            while len(self._fds) < self._count:
                try:
                    self._fds.append(os.open(os.devnull, os.O_RDONLY))
                except OSError:
                    break
            if len(self._fds) == self._count:
                self.released_at = None
            return len(self._fds)

    def release(self, now=None):
        """Close the reserve (first out-of-open-files error). Returns how many were freed."""
        with self._lock:
            n = len(self._fds)
            for fd in self._fds:
                try:
                    os.close(fd)
                except OSError:
                    pass
            self._fds = []
            if n:
                self.released_at = time.time() if now is None else now
            return n

    def retake_if_clear(self, open_fds, limit):
        """Re-take the reserve once the count is back under 50% of the limit. Returns True when it was re-taken."""
        if self.released_at is None or self._fds:
            return False
        if open_fds is None or not limit or open_fds >= limit * RESERVE_RETAKE_BELOW:
            return False
        return self.take() == self._count


# ---- classification --------------------------------------------------------------------------------
def _chain(exc):
    seen = 0
    while exc is not None and seen < 6:
        yield exc
        exc = exc.__cause__ or exc.__context__
        seen += 1


def classify_exception(exc, fds_nearly_full=None):
    """The closed error code for a resource or archive fault, or None when `exc` is an ordinary bug or a vendor error.

    `fds_nearly_full` is an optional callable: SQLite reports "unable to open database file" when it has no handle
    left, so when the process is within a few handles of its limit that failure is an open-files fault."""
    for e in _chain(exc):
        if isinstance(e, MemoryError):
            return "out_of_memory"
        if isinstance(e, OSError) and e.errno in _RESOURCE_ERRNOS:
            return _RESOURCE_ERRNOS[e.errno]
        if isinstance(e, sqlite3.Error):
            msg = str(e).lower()
            if "database or disk is full" in msg or "disk is full" in msg:
                return "disk_full"
            if "out of memory" in msg:
                return "out_of_memory"
            if ("unable to open database" in msg or "cannot open" in msg) and fds_nearly_full and fds_nearly_full():
                return "open_files"
            if "malformed" in msg or "not a database" in msg or "corrupt" in msg:
                return "archive_integrity"
            if any(s in msg for s in ("unable to open database", "disk i/o error", "database is locked",
                                       "readonly database", "attempt to write a readonly", "cannot open")):
                return "database_unavailable"
        if isinstance(e, RuntimeError) and "archive directory" in str(e):
            return "database_unavailable"
    return None


# ---- circuit breaker -------------------------------------------------------------------------------
class ArchiveBreaker(object):
    """Opens after 3 archive failures in 10 seconds and stays open for 10 seconds at a time. While open, request
    threads answer 503 at once instead of trying (and failing) again; the self-check thread keeps probing and calls
    `close()` when the archive opens again. After each 10 seconds one request is let through to try."""

    def __init__(self, on_change=None, clock=time.time):
        self._lock = threading.Lock()
        self._failures = []
        self._open_until = 0.0
        self._state = "closed"
        self._on_change = on_change
        self._clock = clock
        self.opened_at = None

    def _set(self, state):
        if state != self._state:
            self._state = state
            cb = self._on_change
            if cb:
                try:
                    cb(state)
                except Exception:
                    pass

    def note_failure(self):
        now = self._clock()
        with self._lock:
            self._failures = [t for t in self._failures if now - t <= BREAKER_WINDOW_S] + [now]
            if len(self._failures) >= BREAKER_FAILURES or self._state == "open":
                self._open_until = now + BREAKER_OPEN_S
                if self._state != "open":
                    self.opened_at = now
                self._set("open")

    def note_success(self):
        with self._lock:
            self._failures = []
            if self._state != "closed":
                self.opened_at = None
            self._set("closed")

    close = note_success

    def allow(self):
        """True when a request may try the archive. While open: False, except one trial after each open period."""
        now = self._clock()
        with self._lock:
            if self._state == "closed":
                return True
            if now >= self._open_until:
                self._open_until = now + BREAKER_OPEN_S   # this caller is the trial; others wait for its result
                return True
            return False

    @property
    def state(self):
        with self._lock:
            return self._state

    def is_open(self):
        return self.state == "open"


# ---- the error shape -------------------------------------------------------------------------------
def error_payload(code, correlation_id, error_text=None):
    """The one API error body (spec 11.1). `error_text` keeps a route's own sentence when it has a specific one."""
    body = errors.error_body(code, correlation_id or "")
    if error_text:
        body["error"] = error_text
    return body


def normalise_payload(status, payload, correlation_id):
    """Wrap a legacy `{"error": "..."}` answer in the one shape. Adds code, temporary, what_to_do and
    correlation_id; leaves `error` (and any other field a route added) as it was. Returns (payload, extra_headers)."""
    if not isinstance(payload, dict) or "error" not in payload or status < 400:
        return payload, {}
    code = payload.get("code")
    if code not in errors.BY_CODE:
        code = "unlock_required" if payload.get("reason") == "settings_locked" else errors.code_for_status(status)
    spec = errors.BY_CODE[code]
    out = dict(payload)
    out.setdefault("code", spec.code)
    out.setdefault("temporary", spec.temporary)
    out.setdefault("what_to_do", spec.what_to_do)
    out["correlation_id"] = correlation_id or out.get("correlation_id") or ""
    headers = {}
    if status == 503:
        headers["Retry-After"] = str(errors.RETRY_AFTER_S)
    return out, headers


# ---- branded pages ---------------------------------------------------------------------------------
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")

_LOGO = ('<svg class="logo" width="40" height="40" viewBox="0 0 40 40" role="img" aria-label="OPA Compliance Wizard">'
         '<rect x="2" y="2" width="36" height="36" rx="9" fill="none" stroke="currentColor" stroke-width="3"/>'
         '<path d="M11 21l6 6 12-14" fill="none" stroke="currentColor" stroke-width="3.5" stroke-linecap="round" '
         'stroke-linejoin="round"/></svg>')

_CSS = (":root{color-scheme:light dark}body{margin:0;font:16px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;"
        "background:#f6f7f9;color:#1b1f24}main{max-width:34rem;margin:12vh auto;padding:2rem;background:#fff;"
        "border:1px solid #d5d9df;border-radius:12px}h1{font-size:1.5rem;margin:1rem 0 .5rem}p{margin:.5rem 0}"
        ".btn{display:inline-block;margin-top:1rem;padding:.6rem 1.1rem;border-radius:8px;background:#1b4fd8;"
        "color:#fff;text-decoration:none;font-weight:600}.btn:focus,a:focus{outline:3px solid #1b1f24;outline-offset:2px}"
        "footer{margin-top:1.5rem;font-size:.85rem;color:#4a525c}.logo{color:#1b4fd8}"
        "@media (prefers-color-scheme:dark){body{background:#12151a;color:#e8eaee}main{background:#1b2027;"
        "border-color:#333b46}.btn{background:#6c8fff;color:#0b0e14}.logo{color:#6c8fff}footer{color:#a7afbb}"
        ".btn:focus,a:focus{outline-color:#f5a623}}")
# Focus ring: 3px #1b1f24 on the white card in light (more than 3:1); the amber ring only in dark, where it is 8:1 on the card.
# The trouble page reloads itself every 30 seconds (a Refresh header). That is a decision, not an oversight: the page exists to
# come back by itself when the archive does, its text says so, and "Try again" is a button for a person who would rather not wait.

# One policy for every branded page: nothing external, no script, inline style only.
PAGE_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

# 5.59.0: on the trouble and fault pages an administrator gets a "Download diagnostics" link (a plain anchor,
# no script); everyone else is told to ask an administrator. Wording is looked up in obs_copy when the contract has it.
DIAGNOSTICS_COPY = copy.ERROR_PAGE_DIAGNOSTICS
DIAGNOSTICS_URL = "/api/diagnostics"
DIAGNOSTICS_KINDS = ("trouble", "fault")

_EVIDENCE_PHRASE = ", and your stored evidence is not affected"


def page_kind_for_status(status):
    if status == 404:
        return "not_found"
    if status == 503:
        return "trouble"
    if status >= 500:
        return "fault"
    return "request"


def _spec_for(kind):
    return copy.ERROR_PAGES[kind]


def format_page_date(dt):
    return "%d %s %d, %02d:%02d UTC" % (dt.day, _MONTHS[dt.month - 1], dt.year, dt.hour, dt.minute)


def _build_template(kind):
    s = _spec_for(kind)
    parts = ['<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">',
             '<meta name="viewport" content="width=device-width,initial-scale=1">',
             '<meta name="robots" content="noindex">',
             "<title>%s</title><style>%s</style></head><body><main>" % (html.escape(s["heading"]), _CSS),
             _LOGO, "<h1>%s</h1>" % html.escape(s["heading"]), "<p>{{BODY}}</p>"]
    if s.get("retry_line"):
        parts.append("<p>%s</p>" % html.escape(s["retry_line"]))
    if s.get("button"):
        href = "/" if kind in ("not_found", "request") else ""
        parts.append('<p><a class="btn" href="%s">%s</a></p>' % (href, html.escape(s["button"])))
    if kind in DIAGNOSTICS_KINDS:
        parts.append("{{DIAG}}")
    parts.append('<footer>{{FOOTER}}</footer></main></body></html>')
    return "".join(parts)


_TEMPLATES = {k: _build_template(k) for k in ("not_found", "trouble", "fault", "not_answering", "request")}


def render_error_page(kind, reference, now_dt, evidence_unaffected=True, is_admin=False):
    """(status, headers, body_bytes) for a branded page. `reference` is the 12-hex id. No version, no stack text,
    no server name. Built from strings held in memory: serving it opens no file."""
    if kind not in _TEMPLATES:
        kind = "fault"
    s = _spec_for(kind)
    body_text = s["body"]
    if not evidence_unaffected:
        body_text = body_text.replace(_EVIDENCE_PHRASE, "")
    footer = copy.ERROR_PAGE_FOOTER.format(reference=copy.format_reference(reference or ""),
                                           date=format_page_date(now_dt))
    if is_admin:
        diag = ('<p>%s</p><p><a class="btn" href="%s" download>%s</a></p>'
                % (html.escape(DIAGNOSTICS_COPY["admin_hint"]), DIAGNOSTICS_URL, html.escape(DIAGNOSTICS_COPY["button"])))
        ref12 = re.sub(r"[^0-9a-f]", "", (reference or "").lower())
        if len(ref12) == 12:   # a plain link, no script: the Logs page opens on this reference (it works without the archive)
            diag += '<p><a href="/#/logs?ref=%s">%s</a></p>' % (ref12, html.escape(DIAGNOSTICS_COPY["logs_link"]))
    else:
        diag = "<p>%s</p>" % html.escape(DIAGNOSTICS_COPY["other"])
    text = _TEMPLATES[kind].replace("{{DIAG}}", diag).replace("{{BODY}}", html.escape(body_text)).replace("{{FOOTER}}", html.escape(footer))
    body = text.encode("utf-8")
    headers = {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store",
               "Content-Security-Policy": PAGE_CSP, "X-Content-Type-Options": "nosniff",
               errors.REFERENCE_HEADER: reference or ""}
    if s.get("refresh_s"):
        headers["Refresh"] = str(s["refresh_s"])
    if s["status"] == 503:
        headers["Retry-After"] = str(errors.RETRY_AFTER_S)
    return s["status"], headers, body


# ---- index.html in memory --------------------------------------------------------------------------
class StaticMemory(object):
    """Holds the front end's `index.html` so it can be served with no free file handle. It is re-read when its
    modification time changes (a stat needs no handle); if the re-read fails the old copy is kept."""

    def __init__(self, path_fn):
        self._path_fn = path_fn
        self._data = None
        self._mtime = None
        self._lock = threading.Lock()

    def get(self):
        path = self._path_fn()
        try:
            mtime = os.stat(path).st_mtime
        except OSError:
            return self._data
        with self._lock:
            if self._data is None or mtime != self._mtime:
                try:
                    with open(path, "rb") as fh:
                        self._data = fh.read()
                    self._mtime = mtime
                except OSError:
                    pass
            return self._data
