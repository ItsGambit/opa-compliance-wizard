"""5.59.0: reading the application log back (GET /api/logs, tail since a cursor, redacted download).

Standard library only. The reader never holds a file open between requests and never writes. It scans newest file first,
tests a plain substring before `json.loads`, stops at the page size and at a time budget (spec 6.3, "Search cost").

Cursor (the contract's `next_cursor`): `<fid>:<offset>`, the id of the CURRENT file and the byte offset reached in it. `fid` is the
digits of the file's first line's time, so it changes when the file is rotated; a cursor from before a rotation still finds
its rotated file (the newest one) and reads the rest of it before the new file. A request without a cursor returns the newest
matching lines, newest first, and a cursor to the end of the file as read; a request with one returns the lines written after
it (still newest first), at most 64 KB of them.

If the log file cannot be opened (no handles left, a bad disk), the answer comes from the last lines kept in memory, with
`file_ok` false, so the page can still say what happened.
"""
import gzip
import hashlib
import io
import json
import os
import re
import time
from datetime import datetime, timezone

from server import obs_schema as schema

MAX_LIMIT = 500
TAIL_MAX_BYTES = 64 * 1024
SEARCH_BUDGET_S = 5.0
DOWNLOAD_MAX_BYTES = 50 * 1024 * 1024
_ENV_RX = re.compile(r'"env":"((?:[^"\\]|\\.)*)"')
_TS_AT = 13   # `{"v":1,"ts":"` is 13 characters; the time that follows is always 24 (obs_schema ts pattern)
_TS_RX = re.compile(r'"ts":"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z)"')
_REF_RX = re.compile(r"^[0-9a-f]{12}$")
_SAFE_NEEDLE = re.compile(r"^[A-Za-z0-9 _.:/-]+$")


# ---- parameters ------------------------------------------------------------------------------------------------------------
def parse_time(value, default=None):
    """An ISO time (Z or an offset) or a number of seconds ago ('900') -> the canonical `YYYY-MM-DDTHH:MM:SS.mmmZ`."""
    if value in (None, ""):
        return default
    value = str(value).strip()
    try:
        if re.fullmatch(r"\d{1,9}", value):
            epoch = time.time() - int(value)
        else:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            epoch = dt.timestamp()
    except ValueError:
        return default
    sec, ms = divmod(int(round(epoch * 1000)), 1000)
    return datetime.fromtimestamp(sec, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % ms


def parse_reference(text):
    m = re.search(r"\b([0-9a-fA-F]{4})-?([0-9a-fA-F]{4})-?([0-9a-fA-F]{4})\b", text or "")
    return "".join(m.groups()).lower() if m else None


class Filter:
    """The Logs page's filters. Built from query parameters (all optional, all bounded)."""

    def __init__(self, level=None, component=None, since=None, until=None, ref=None, route=None, event=None, env=None,
                 kind=None, q=None):
        self.min_level = schema.LEVEL_ORDER.get(str(level).upper(), 0) if level else 0
        self.components = {c for c in str(component).split(",") if c in schema.COMPONENTS} if component else set()
        self.since = parse_time(since)
        self.until = parse_time(until)
        self.ref = parse_reference(ref) if ref else None
        self.route, self.event, self.env, self.kind = (v or None for v in (route, event, env, kind))
        self.q = str(q)[:200].lower() if q else None
        self._needles = []
        if self.ref:
            self._needles.append((self.ref, False))
        if self.event:
            self._needles.append(('"event":"%s"' % self.event.replace('"', ""), False))
        if self.q and _SAFE_NEEDLE.match(self.q):
            self._needles.append((self.q, True))

    @classmethod
    def from_query(cls, qs):
        def one(k):
            v = qs.get(k)
            return (v[0] if isinstance(v, list) and v else v) or None
        return cls(one("level"), one("component"), one("since"), one("until"), one("ref"), one("route"), one("event"),
                   one("env"), one("kind"), one("q"))

    def describe(self):
        """The filters as used, for the Audit Log entry (values only for the fixed fields)."""
        out = {}
        if self.min_level:
            out["level"] = schema.LEVELS[self.min_level]
        if self.components:
            out["component"] = sorted(self.components)
        for name in ("since", "until", "ref", "route", "event", "kind"):
            if getattr(self, name):
                out[name] = getattr(self, name)
        if self.env:
            out["env"] = True
        if self.q:
            out["q"] = True
        return out

    def match(self, line):
        """`line` is one raw JSON line (str). Returns the parsed record or None."""
        ll = None
        for n, ci in self._needles:
            if ci:
                ll = ll if ll is not None else line.lower()
                if n not in ll:
                    return None
            elif n not in line:
                return None
        try:
            rec = json.loads(line)
        except ValueError:
            return None
        if not isinstance(rec, dict):
            return None
        if self.min_level and schema.LEVEL_ORDER.get(rec.get("level"), 0) < self.min_level:
            return None
        if self.components and rec.get("component") not in self.components:
            return None
        ts = rec.get("ts") or ""
        if self.since and ts < self.since:
            return None
        if self.until and ts > self.until:
            return None
        if self.ref and rec.get("correlation_id") != self.ref:
            return None
        if self.route and rec.get("route") != self.route:
            return None
        if self.event and rec.get("event") != self.event:
            return None
        if self.env and rec.get("env") != self.env:
            return None
        if self.kind and rec.get("kind") != self.kind:
            return None
        if self.q and self.q not in (str(rec.get("msg", "")) + "\n" + str(rec.get("err_msg", ""))).lower():
            return None
        return rec


# ---- files -------------------------------------------------------------------------------------------------------------------
def _line_ts(line):
    if line[7:13] == '"ts":"':
        return line[_TS_AT:_TS_AT + 24]
    m = _TS_RX.search(line[:80])
    return m.group(1) if m else ""


def _read_lines(path):
    """All lines of one file, as str, in file order (gz or plain)."""
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rb") as fh:
        data = fh.read()
    return data.decode("utf-8", "replace").splitlines()


def _iter_lines(path):
    """The lines of one file, one at a time (gz or plain): a download of a 100 MB log must not hold the log in memory."""
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rb") as fh:
        for raw in fh:
            yield raw.decode("utf-8", "replace").rstrip("\r\n")


_REVERSE_CHUNK = 256 * 1024


def _iter_lines_newest_first(path):
    """The lines of one file, newest first, without holding the file: a plain file is read from its end in blocks, so a page of the Logs
    costs a block or two however large the file is (the release soak caught each Logs request reading the whole 10 to 100 MB file and the
    server's memory climbing by hundreds of MB). A compressed file (an older, closed one) has to be read forward, so it is read whole."""
    if path.endswith(".gz"):
        for line in reversed(list(_iter_lines(path))):
            yield line
        return
    with open(path, "rb") as fh:
        fh.seek(0, os.SEEK_END)
        pos = fh.tell()
        carry = b""
        while pos > 0:
            step = min(_REVERSE_CHUNK, pos)
            pos -= step
            fh.seek(pos)
            parts = (fh.read(step) + carry).split(b"\n")
            carry = parts[0]          # may be the end of a line that began in the previous block
            for raw in reversed(parts[1:]):
                if raw:
                    yield raw.decode("utf-8", "replace").rstrip("\r")
        if carry:
            yield carry.decode("utf-8", "replace").rstrip("\r")


def _first_ts(path):
    try:
        opener = gzip.open if path.endswith(".gz") else open
        with opener(path, "rb") as fh:
            first = fh.readline().decode("utf-8", "replace")
        return _line_ts(first)
    except OSError:
        return ""


def file_id(ts):
    digits = re.sub(r"\D", "", ts or "")
    return digits or "0"


def current_fid(logger):
    return file_id(_first_ts(logger.path)) if logger.path and os.path.exists(logger.path) else "0"


def _candidates(logger):
    """Files newest first: [(path, lower_bound_ts_or_None, upper_bound_epoch)]. A rotated file's name is the time it was closed;
    it holds lines from the previous file's close up to that time."""
    rotated = logger.rotated_files()
    out = [(logger.path, None)] if logger.path else []
    for epoch, path, _size in reversed(rotated):
        out.append((path, epoch))
    return out


def _iso(epoch):
    sec, ms = divmod(int(round(epoch * 1000)), 1000)
    return datetime.fromtimestamp(sec, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % ms


# ---- the query ---------------------------------------------------------------------------------------------------------------
def query(logger, flt, cursor=None, limit=100, now=None, budget=SEARCH_BUDGET_S):
    """The Logs page's answer: {lines, next_cursor, stopped_at, file_ok, reference_found}. Never raises."""
    limit = max(1, min(int(limit or 100), MAX_LIMIT))
    t_end = time.monotonic() + budget
    result = {"lines": [], "next_cursor": None, "stopped_at": None, "file_ok": True, "reference_found": None}
    if flt.ref:
        limit = MAX_LIMIT
    if not logger.path:
        return _from_memory(logger, flt, limit, result)
    try:
        if cursor:
            _tail(logger, flt, cursor, limit, result)
        else:
            _newest(logger, flt, limit, t_end, result)
    except OSError:
        return _from_memory(logger, flt, limit, result)
    if flt.ref:
        result["reference_found"] = bool(result["lines"])
    return result


def _end_cursor(logger):
    try:
        size = os.path.getsize(logger.path)
    except OSError:
        size = 0
    return "%s:%d" % (current_fid(logger), size)


def _newest(logger, flt, limit, t_end, result):
    result["next_cursor"] = _end_cursor(logger)
    since = flt.since
    lines = []
    for path, closed_epoch in _candidates(logger):
        if len(lines) >= limit:
            break
        if since and closed_epoch is not None and _iso(closed_epoch) < since:
            break  # this file and every older one were closed before the window started
        if time.monotonic() > t_end:
            result["stopped_at"] = _oldest_ts(lines) or _iso(time.time())
            break
        if not os.path.exists(path):
            continue
        try:
            for line in _iter_lines_newest_first(path):
                if flt.until:
                    ts = _line_ts(line)
                    if ts and ts > flt.until:
                        continue
                if since:
                    ts = _line_ts(line)
                    if ts and ts < since:
                        break
                rec = flt.match(line)
                if rec is not None:
                    lines.append(rec)
                    if len(lines) >= limit:
                        break
                elif time.monotonic() > t_end:
                    result["stopped_at"] = _oldest_ts(lines) or _iso(time.time())
                    break
        except (OSError, EOFError):
            if path == logger.path:
                raise
            continue
        if result["stopped_at"]:
            break
    result["lines"] = lines


def _oldest_ts(lines):
    return lines[-1].get("ts") if lines else None


def _tail(logger, flt, cursor, limit, result):
    m = re.fullmatch(r"(\d{1,20}):(\d{1,12})", cursor or "")
    if not m:
        return _newest(logger, flt, limit, time.monotonic() + SEARCH_BUDGET_S, result)
    fid, offset = m.group(1), int(m.group(2))
    cur_fid = current_fid(logger)
    chunks = []   # [(path, start_offset)]
    if fid != cur_fid and not (fid == "0" and cur_fid != "0"):
        for epoch, path, _size in reversed(logger.rotated_files()[-3:]):
            if file_id(_first_ts(path)) == fid:
                chunks.append((path, offset))
                break
        chunks.append((logger.path, 0))
    else:
        chunks.append((logger.path, offset))
    taken, new_lines = 0, []
    next_cursor = "%s:%d" % (cur_fid, 0)
    for path, start in chunks:
        if not os.path.exists(path):
            continue
        if path.endswith(".gz"):
            with gzip.open(path, "rb") as fh:
                whole = fh.read()
            total = len(whole)
            data = whole[start:]
        else:
            with open(path, "rb") as fh:
                total = os.fstat(fh.fileno()).st_size
                fh.seek(start)
                data = fh.read(max(0, TAIL_MAX_BYTES - taken))
        # only whole lines: leave a partial last line for the next poll
        last_nl = data.rfind(b"\n")
        data = data[:last_nl + 1] if last_nl >= 0 else b""
        data = data[:max(0, TAIL_MAX_BYTES - taken)]
        last_nl = data.rfind(b"\n")
        data = data[:last_nl + 1] if last_nl >= 0 else b""
        taken += len(data)
        reached = start + len(data)
        for line in data.decode("utf-8", "replace").splitlines():
            rec = flt.match(line)
            if rec is not None:
                new_lines.append(rec)
        if path == logger.path:
            next_cursor = "%s:%d" % (cur_fid, reached)
            break
        if reached < total:   # the rotated file is not finished: stay in it
            next_cursor = "%s:%d" % (fid, reached)
            break
        next_cursor = "%s:%d" % (cur_fid, 0)   # finished the rotated file: carry on at the start of the new one
    result["next_cursor"] = next_cursor
    new_lines.reverse()
    result["lines"] = new_lines[:limit]


def _from_memory(logger, flt, limit, result):
    result["file_ok"] = False
    out = []
    for raw in reversed(list(logger.recent)):
        rec = flt.match(raw.decode("utf-8", "replace"))
        if rec is not None:
            out.append(rec)
            if len(out) >= limit:
                break
    result["lines"] = out
    result["next_cursor"] = None
    if flt.ref:
        result["reference_found"] = bool(out)
    return result


# ---- the download ------------------------------------------------------------------------------------------------------------
def _iter_oldest_first(logger, flt, everything):
    files = [(p, e) for p, e in reversed(_candidates(logger))]  # oldest rotated first, the current file last
    for path, closed_epoch in files:
        if flt.since and closed_epoch is not None and _iso(closed_epoch) < flt.since:
            continue
        if not os.path.exists(path):
            continue
        try:
            for line in _iter_lines(path):
                if everything:
                    yield line
                else:
                    rec = flt.match(line)
                    if rec is not None:
                        yield line
        except (OSError, EOFError):
            continue


def build_download(logger, flt, everything=False, keep_env_names=False, scrub_secrets=(), tenant_values=(), max_bytes=DOWNLOAD_MAX_BYTES):
    """Returns (gzip_bytes, summary). The lines are redacted AGAIN at export (spec 10.2 layer 3): environment names and host-shaped
    text become salted placeholders unless `keep_env_names`; the secrets and tenant details of this server are removed either way.
    summary = {lines, bytes, sha256, truncated, kept_env_names, redaction: {kind: n}}."""
    from server.ocwlog import ocw_scrub
    # Memory stays flat however large the log is (a soak found a 100 MB log held whole, several times over): two passes that stream the
    # files line by line, and the answer is compressed as it is written (at most `max_bytes` of text goes in).
    env_names = set()
    for line in _iter_oldest_first(logger, flt, everything):
        if '"env":' in line:
            m = _ENV_RX.search(line)
            if m:
                try:
                    e = json.loads('"' + m.group(1) + '"')
                except ValueError:
                    continue
                if isinstance(e, str):
                    env_names.add(e)
    red = ocw_scrub.Redactor(secret_values=scrub_secrets, include_hosts=False, keep_env_names=keep_env_names,
                             env_names=env_names, tenant_values=tenant_values)
    buf = io.BytesIO()
    count, truncated, written = 0, False, 0
    with gzip.GzipFile(fileobj=buf, mode="wb", compresslevel=6, mtime=0) as gz:
        for line in _iter_oldest_first(logger, flt, everything):
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if not isinstance(rec, dict):
                continue
            env = rec.get("env")
            if isinstance(env, str) and env and not keep_env_names:
                # an environment first seen in this pass (a line written, or a file rotated, since the first pass) is learned now,
                # and the field is always replaced, never trusted to a name list
                red.add_env_name(env)
                rec["env"] = "env-" + red.hash_of(env)
            for key in ("msg", "err_msg"):
                if isinstance(rec.get(key), str):
                    rec[key] = red.redact(rec[key])
            out = (json.dumps(rec, separators=(",", ":")) + "\n").encode("utf-8")
            if written + len(out) > max_bytes:
                truncated = True
                break
            gz.write(out)
            written += len(out)
            count += 1
    data = buf.getvalue()
    return data, {"lines": count, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(), "truncated": truncated,
                  "kept_env_names": bool(keep_env_names), "redaction": dict(red.counts)}
