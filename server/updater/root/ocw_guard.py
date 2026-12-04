"""What the updater reads and decides around the archive (5.60.0). THIS RUNS AS ROOT; standard library only.

* `restore_evidence`: the proof an automatic restore needs (spec 5.2). Every item is a fact the updater already holds or reads
  from the application's own log; nothing here opens the archive (that is the database tool's job, as the application account).
* `app_errors`: the application's own start-up error, read after a failed start (the app log's lifecycle.crash line, else the
  run marker, else the journal), bounded, as DATA only. The caller scrubs it with the one redactor before it is written.
* `final_facts`: the RESULT block of the report (Code, Service, Archive, Next), each line tied to the check it comes from.
"""
import calendar
import gzip
import json
import os
import re
import stat
import time

WRITE_EVENTS = frozenset({"sync.finished", "import.finished", "scan.finished", "refresh.finished", "heatmap.rollup_finished",
                          "archive.pruned", "evidence.built", "config.changed", "lifecycle.started"})
READ_ONLY_JOBS = frozenset({"update_check", "integrity_check", "self_checks"})
WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
LOG_TAIL = 8 * 1024 * 1024
QUOTE_MAX = 2048


def _read_plain_tail(path, max_bytes):
    """(bytes, truncated). Opened without following links; a logs folder that is itself a link is refused."""
    parent = os.path.dirname(path)
    if stat.S_ISLNK(os.lstat(parent).st_mode):
        raise OSError("the logs folder is a link")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("not a plain file")
        if st.st_size > max_bytes:
            os.lseek(fd, st.st_size - max_bytes, os.SEEK_SET)
        data = b""
        while len(data) < max_bytes:
            chunk = os.read(fd, min(1 << 20, max_bytes - len(data)))
            if not chunk:
                break
            data += chunk
    finally:
        os.close(fd)
    truncated = st.st_size > max_bytes
    if truncated:
        cut = data.find(b"\n")
        data = data[cut + 1:] if cut >= 0 else b""
    return data, truncated


def _records(path, max_bytes=LOG_TAIL):
    data, truncated = _read_plain_tail(path, max_bytes)
    out = []
    for line in data.decode("utf-8", "replace").splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict) and isinstance(rec.get("ts"), str):
            out.append(rec)
    return out, truncated


def app_log_path(cfg):
    return os.path.join(cfg.data, "logs", "app.jsonl")


def is_write(rec):
    ev = rec.get("event")
    if ev in WRITE_EVENTS:
        return True
    if ev in ("job.started", "job.finished"):
        return rec.get("job") not in READ_ONLY_JOBS
    if ev == "request.completed":
        try:
            return str(rec.get("method", "")).upper() in WRITE_METHODS and int(rec.get("status") or 0) < 400
        except (TypeError, ValueError):
            return True
    return False


LOG_FILE = re.compile(r"^app(?:-[0-9]{8}T[0-9]{6,9}Z)?\.jsonl(?:\.gz)?$")   # the live file and the rotated ones (app-<stamp>.jsonl[.gz])
GAP_MAX = 300           # seconds: the application logs a heartbeat every minute, so a longer silence inside the window is a gap
MAX_ROTATED = 64 * 1024 * 1024        # compressed bytes read from one rotated file
MAX_INFLATED = 256 * 1024 * 1024      # bytes a rotated .gz may expand to
MAX_FILES = 40
MARKER_NAME = "last-write.json"       # the application's own record of its last archive write (see audit_store)


_ISO = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d{1,9})?(?:Z|[+-]00:?00)?$")


def _epoch(iso):
    """Seconds since the epoch of an ISO UTC time with or without fractions, or None when it is not one."""
    m = _ISO.match(str(iso))
    if not m:
        return None
    try:
        return calendar.timegm(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")) + (float(m.group(2)) if m.group(2) else 0.0)
    except (ValueError, OverflowError):
        return None


def _read_log_file(path, live):
    """[(epoch, record)] of one application log file, opened without following links, bounded. Raises OSError / ValueError when the
    file cannot be trusted (not a plain file, too big, torn compression)."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("not a plain file")
        if path.endswith(".gz"):
            if st.st_size > MAX_ROTATED:
                raise ValueError("a rotated log is larger than the limit")
            with os.fdopen(os.dup(fd), "rb") as raw:
                with gzip.GzipFile(fileobj=raw, mode="rb") as gz:
                    data = gz.read(MAX_INFLATED + 1)
            if len(data) > MAX_INFLATED:
                raise ValueError("a rotated log expands past the limit")
        else:
            data, _t = _read_plain_tail(path, LOG_TAIL if live else MAX_INFLATED)
    finally:
        os.close(fd)
    out = []
    for line in data.decode("utf-8", "replace").splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict) and isinstance(rec.get("ts"), str):
            e = _epoch(rec["ts"])
            if e is None:
                raise ValueError("a log line has a time that cannot be read")
            out.append((e, rec))
    return out


def write_window(cfg, t0_iso, t1_iso):
    """(held, detail). FAIL CLOSED: True only when the application's log files provably cover the whole window from the start of the
    backup to the stop and show no write in it. Every file that can overlap the window is read (the live app.jsonl and the rotated
    app-*.jsonl[.gz]); the earliest line must be at or before the start, no silence inside the window may exceed GAP_MAX, and the
    newest line must reach the stop. A file that is missing, linked, too large or unreadable, or a clock that runs backwards, is
    doubt, and doubt is 'not held'."""
    t0, t1 = _epoch(t0_iso), _epoch(t1_iso)
    if t0 is None or t1 is None or t1 < t0:
        return False, "the start of the backup or the stop has no usable time"
    logs = os.path.join(cfg.data, "logs")
    try:
        if stat.S_ISLNK(os.lstat(logs).st_mode):
            return False, "the application's logs folder is a link"
        names = [n for n in os.listdir(logs) if LOG_FILE.match(n)]
    except OSError as exc:
        return False, "the application log could not be read (%s)" % (getattr(exc, "strerror", None) or exc)
    recs = []
    used = 0
    try:
        for n in sorted(names)[-MAX_FILES:]:
            path = os.path.join(logs, n)
            live = n == "app.jsonl"
            try:
                m = os.lstat(path)
            except OSError:
                return False, "an application log file disappeared while it was read"
            if stat.S_ISLNK(m.st_mode) or not stat.S_ISREG(m.st_mode):
                return False, "an application log file is not a plain file (%s)" % n
            if not live and m.st_mtime < t0 - 2:
                continue            # closed before the backup started: nothing in it can fall inside the window
            recs.extend(_read_log_file(path, live))
            used += 1
    except (OSError, ValueError) as exc:
        return False, "an application log file could not be trusted (%s)" % (getattr(exc, "strerror", None) or exc)
    if not recs:
        return False, "the application log is empty"
    recs.sort(key=lambda r: r[0])
    if recs[0][0] > t0:
        return False, "the application log does not reach back to the start of the backup (it starts at %s)" % _hms(recs[0][0])
    if recs[-1][0] < t1 - GAP_MAX:
        return False, "the application log stops at %s, before the stop at %s" % (_hms(recs[-1][0]), _hms(t1))
    prev = None
    for e, _r in recs:
        if prev is not None and e > t0 and prev < t1 and e - prev > GAP_MAX:
            return False, "the application log has a gap from %s to %s inside the window" % (_hms(prev), _hms(e))
        prev = e
    hits = [(e, r) for e, r in recs if t0 <= e <= t1 and is_write(r)]
    if hits:
        return False, "%d write(s) were logged, the first at %s (%s)" % (len(hits), _hms(hits[0][0]), hits[0][1].get("event"))
    first = max(e for e, _r in recs if e <= t0)
    return True, "%d application log file(s) cover %s to %s without a gap: no write" % (used, _hms(first), _hms(recs[-1][0]))


def _hms(epoch):
    return time.strftime("%H:%M:%S", time.gmtime(epoch))


def write_marker(cfg, t0_iso):
    """(held, detail): the second, independent signal. The application keeps `last-write.json` with the time of its last archive
    write (audit_store). It must exist and name a time BEFORE the backup started: any later write moves it past the start."""
    t0 = _epoch(t0_iso)
    path = os.path.join(cfg.data, MARKER_NAME)
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return False, "the application kept no record of its last write (an older version, or it never wrote)"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 4096:
            return False, "the application's last-write record is not a small plain file"
        raw = os.read(fd, 4096)
    finally:
        os.close(fd)
    try:
        at = _epoch(json.loads(raw.decode("utf-8", "replace")).get("last_write_at"))
    except (ValueError, AttributeError):
        at = None
    if at is None or t0 is None:
        return False, "the application's last-write record cannot be read"
    if at >= t0:
        return False, "the application's last archive write was at %s, after the backup started" % _hms(at)
    return True, "the application's last archive write was at %s, before the backup started" % _hms(at)


def restore_evidence(cfg, st, stop_iso, read_json):
    """The list of {item, held, source, detail} for an automatic restore. All must hold."""
    b = st.get("backup") or {}
    cid = st.get("correlation_id")
    ev = []

    def add(item, held, source, detail=""):
        ev.append({"item": item, "held": bool(held), "source": source, "detail": detail})

    add("backup_this_run", bool(b.get("run") == cid and b.get("exists") and b.get("path") and os.path.isfile(b.get("path", ""))),
        "run state", "the backup %s" % (b.get("name") or "was not found"))
    add("backup_integrity", b.get("integrity") == "ok", "backup step", "integrity check: %s" % b.get("integrity"))
    q = read_json(cfg.quiesce_path) or {}
    until, stop_e = _epoch(q.get("until")), _epoch(stop_iso)
    unlapsed = until is not None and stop_e is not None and until >= stop_e       # a pause that ran out before the stop proves nothing
    add("writes_paused", bool(st.get("writes_paused_from") and b.get("started_at") and st["writes_paused_from"] <= b["started_at"]
                              and q.get("correlation_id") == cid and unlapsed),
        "pause file", "syncs paused from %s%s" % (st.get("writes_paused_from") or "never", "" if unlapsed else ", and the pause had run out before the stop"))
    add("no_sync_at_backup", b.get("sync_running_at_start") is False, "snapshot before the backup", "")
    if b.get("started_at"):
        held_log, d_log = write_window(cfg, b["started_at"], stop_iso)
        held_mark, d_mark = write_marker(cfg, b["started_at"])
        held, detail = held_log and held_mark, "%s; %s" % (d_log, d_mark)    # both signals must agree
    else:
        held, detail = False, "the backup start time was not recorded"
    add("no_write_logged", held, "application log and write record", detail)
    heads_b, heads_p = b.get("chain_heads"), st.get("chain_heads_before")
    add("chain_heads_equal", heads_b is not None and heads_p is not None and heads_b == heads_p, "backup and snapshot",
        "%s environment(s)" % len(heads_p or {}))
    return ev


# The application's own sentence for a damaged archive (server/obs_dbcause.py, cause "corrupt"; a test keeps the two equal). Only this
# exact sentence, in the application's own crash record of THIS run, counts as "the application says the archive is damaged": words
# such as "damaged" or "malformed" in free text do not, and a journal line never does (it may be old, or about something else).
DAMAGE_SENTENCE = "The archive database file is damaged."


def journal_since(since_iso):
    """`journalctl --since` wants "YYYY-MM-DD HH:MM:SS UTC"; None when the time is not a plain UTC ISO time (then nothing is read)."""
    m = re.match(r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.\d+)?Z$", str(since_iso or ""))
    return "%s %s UTC" % (m.group(1), m.group(2)) if m else None


def app_errors(cfg, host, since_iso, unit, read_json):
    """Up to a few {source, quote, at} for the failed start: lifecycle.crash lines of the app log since `since_iso`, else the run
    marker, else CRITICAL / Traceback lines of the unit's journal. Bounded; never raises."""
    out = []
    try:
        recs, _t = _records(app_log_path(cfg), 2 * 1024 * 1024)
        for r in recs:
            if r.get("event") == "lifecycle.crash" and r["ts"] >= since_iso:
                q = str(r.get("msg") or "") + ((" (" + str(r["err"]) + ")") if r.get("err") else "")
                out.append({"source": "app_log", "quote": q[:QUOTE_MAX], "at": r["ts"], "says_damaged": DAMAGE_SENTENCE in str(r.get("msg") or "")})
    except OSError:
        pass
    if not out:
        try:
            marker = os.path.join(cfg.data, "logs", "run.json")
            data, _t = _read_plain_tail(marker, 64 * 1024)
            m = json.loads(data.decode("utf-8", "replace"))
            reason = m.get("stop_reason") or m.get("last_error") or m.get("crash")
            if isinstance(m, dict) and reason and str(m.get("updated_at") or m.get("started_at") or "9") >= since_iso[:19]:
                out.append({"source": "run_marker", "quote": str(reason)[:QUOTE_MAX], "at": str(m.get("updated_at") or m.get("started_at")),
                            "says_damaged": DAMAGE_SENTENCE in str(reason)})
        except (OSError, ValueError, AttributeError):
            pass
    if not out:
        try:
            # only lines written since this run stopped the previous version: an older line is not this start's error
            text = (host.journal(unit, 50, journal_since(since_iso)) or "") if journal_since(since_iso) else ""
            lines = [ln for ln in text.splitlines() if "CRITICAL" in ln or "Traceback" in ln or "could not start" in ln]
            if lines:   # quoted for the reader; never evidence about the archive (says_damaged stays False)
                out.append({"source": "journal", "quote": "\n".join(lines[-5:])[:QUOTE_MAX], "at": since_iso, "says_damaged": False})
        except Exception:  # noqa: BLE001
            pass
    return out[-3:]


NEXT_NOTHING = "Nothing to do."


def untouched(st):
    """True only when the run's record shows that nothing was stopped, moved or switched: the run failed, no switch step began,
    the service was never stopped by it, and it was not a restore (which moves the archive). "Nothing was switched" and "not
    touched" may be said only when this holds; the result word alone does not show it."""
    if st.get("result") != "failed" or st.get("switched") or st.get("stopped_at") or st.get("action") == "restore":
        return False
    return not any(d.get("step") in ("switching", "restarting") for d in st.get("steps_done") or [])


def final_facts(st, selected, running, service_state, service_since, check_names, health_total, health_done):
    """The final_state facts for a finished run, from the run state `st` (see ocw_activate). `check_names` maps 'code', 'service'
    and 'archive' to the check each line comes from."""
    res = st.get("result")
    reason = st.get("reason_code")
    result = {"completed": "completed", "rolled_back": "rolled_back", "failed": "failed",
              "failed_needs_operator": "failed_needs_operator"}.get(res, "failed")
    if res == "rolled_back" and reason == "archive_restored":
        result = "restored_stayed_on_old"
    if reason == "interrupted":
        result = "interrupted" if res is None else result
    arch = dict(st.get("archive") or {})
    if not arch:
        arch = {"state": "not_touched" if untouched(st) else "not_checked"}
    arch.setdefault("check", check_names.get("archive"))
    nc = []
    if health_done is not None and health_done < health_total:
        nc.append({"check": "health checks %d to %d" % (health_done + 1, health_total), "why": "the run stopped at the first failure"})
    return {"result": result,
            "code": {"selected": selected, "running": running, "check": check_names.get("code")},
            "service": {"state": service_state, "since": service_since, "check": check_names.get("service")},
            "archive": arch,
            "next": {"code": reason, "text": st.get("next_step") or NEXT_NOTHING},
            "not_checked": nc, "reference": st.get("correlation_id")}
