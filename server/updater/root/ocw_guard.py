"""What the updater reads and decides around the archive (5.60.0). THIS RUNS AS ROOT; standard library only.

* `restore_evidence`: the proof an automatic restore needs (spec 5.2). Every item is a fact the updater already holds or reads
  from the application's own log; nothing here opens the archive (that is the database tool's job, as the application account).
* `app_errors`: the application's own start-up error, read after a failed start (the app log's lifecycle.crash line, else the
  run marker, else the journal), bounded, as DATA only. The caller scrubs it with the one redactor before it is written.
* `final_facts`: the RESULT block of the report (Code, Service, Archive, Next), each line tied to the check it comes from.
"""
import json
import os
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


def write_window(cfg, t0_iso, t1_iso):
    """(held, detail): True only when the app log is readable, covers the window, and shows no write between t0 and t1 (ISO UTC)."""
    path = app_log_path(cfg)
    try:
        recs, truncated = _records(path)
    except OSError as exc:
        return False, "the application log could not be read (%s)" % (getattr(exc, "strerror", None) or exc)
    if not recs:
        return False, "the application log is empty"
    if truncated and recs[0]["ts"] > t0_iso:
        return False, "the application log does not reach back to the start of the backup"
    hits = [r for r in recs if t0_iso <= r["ts"] <= t1_iso and is_write(r)]
    if hits:
        return False, "%d write(s) were logged, the first at %s (%s)" % (len(hits), hits[0]["ts"][11:19], hits[0].get("event"))
    return True, "no write was logged between %s and %s" % (t0_iso[11:19], t1_iso[11:19])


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
    add("writes_paused", bool(st.get("writes_paused_from") and b.get("started_at") and st["writes_paused_from"] <= b["started_at"]
                              and q.get("correlation_id") == cid),
        "pause file", "syncs paused from %s" % (st.get("writes_paused_from") or "never"))
    add("no_sync_at_backup", b.get("sync_running_at_start") is False, "snapshot before the backup", "")
    if b.get("started_at"):
        held, detail = write_window(cfg, b["started_at"], stop_iso)
    else:
        held, detail = False, "the backup start time was not recorded"
    add("no_write_logged", held, "application log", detail)
    heads_b, heads_p = b.get("chain_heads"), st.get("chain_heads_before")
    add("chain_heads_equal", heads_b is not None and heads_p is not None and heads_b == heads_p, "backup and snapshot",
        "%s environment(s)" % len(heads_p or {}))
    return ev


def app_errors(cfg, host, since_iso, unit, read_json):
    """Up to a few {source, quote, at} for the failed start: lifecycle.crash lines of the app log since `since_iso`, else the run
    marker, else CRITICAL / Traceback lines of the unit's journal. Bounded; never raises."""
    out = []
    try:
        recs, _t = _records(app_log_path(cfg), 2 * 1024 * 1024)
        for r in recs:
            if r.get("event") == "lifecycle.crash" and r["ts"] >= since_iso:
                q = str(r.get("msg") or "") + ((" (" + str(r["err"]) + ")") if r.get("err") else "")
                out.append({"source": "app_log", "quote": q[:QUOTE_MAX], "at": r["ts"]})
    except OSError:
        pass
    if not out:
        try:
            marker = os.path.join(cfg.data, "logs", "run.json")
            data, _t = _read_plain_tail(marker, 64 * 1024)
            m = json.loads(data.decode("utf-8", "replace"))
            reason = m.get("stop_reason") or m.get("last_error") or m.get("crash")
            if isinstance(m, dict) and reason and str(m.get("updated_at") or m.get("started_at") or "9") >= since_iso[:19]:
                out.append({"source": "run_marker", "quote": str(reason)[:QUOTE_MAX], "at": str(m.get("updated_at") or m.get("started_at"))})
        except (OSError, ValueError, AttributeError):
            pass
    if not out:
        try:
            text = host.journal(unit, 50, None) or ""
            lines = [ln for ln in text.splitlines() if "CRITICAL" in ln or "Traceback" in ln or "could not start" in ln]
            if lines:
                out.append({"source": "journal", "quote": "\n".join(lines[-5:])[:QUOTE_MAX], "at": since_iso})
        except Exception:  # noqa: BLE001
            pass
    return out[-3:]


NEXT_NOTHING = "Nothing to do."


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
        arch = {"state": "not_touched" if not st.get("switched") else "not_checked"}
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
