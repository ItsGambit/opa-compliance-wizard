"""The upgrade report: one per-run record (JSON lines) and the one renderer that turns it into plain language (5.60.0).

Runs as ROOT inside the updater (stdlib only, imports nothing from the release or the data directory) and is also loaded by the
application (like ocw_scrub) so the Updates page, `ocw-updater status --report`, the maintenance page, alerts and the support bundle all show
the words of THIS module and none words its own version.

RECORD  <data>/upgrade/reports/<run>/report.jsonl   (one JSON object per line, appended and fsynced as each event happens, so a
        report exists even when the updater is killed; mode 0640; created with exclusive create, links never followed; at most
        MAX_JSONL bytes: the last event is then `truncated`, never silent)
        <data>/upgrade/reports/<run>/report.txt     (render(read_events(...)); rewritten atomically at every end state)

EVENT FIELDS (schema v = 1; unknown fields are ignored by readers, so v1 can grow)
    v        1
    t        UTC time, "YYYY-MM-DDTHH:MM:SS.mmmZ"
    seq      0, 1, 2 ... (per run; a gap means a lost line)
    run      correlation id, "upg-xxxxxxxx" (or "sched-xxxxxxxx")
    event    one of EVENTS below
    step     one of STEPS below (or null for run-wide events)
    ok       true | false | null (null = not a pass/fail event)
    seconds  duration for step.finished / check events, else null
    facts    small typed dict (see below); every string in it has gone through the redactor
    text     the plain sentence for this event (past tense, no jargon); already redacted

EVENTS
    run.started    facts: version_from, version_to, how ("page"|"schedule"|"command"|"resume"|"rollback"|"restore"),
                   signature ("verified"|...), key_id, sha256_prefix, updater_version, schema_before
    step.started   step begins (facts optional)
    step.finished  step ends. ok=false names the failure; facts.detail is the short reason
    check          a named check and its verdict; facts: check (CHECKS name), verdict ("ok"|"damaged"|"not_checked"|"failed"),
                   detail, tier (1 = before start: header, page size/count, free pages, schema, every root page, seconds;
                   2 = full quick_check after the start, in the background; step "deep_check"), plus per-check facts
    evidence       one line of the auto-restore proof; facts: item (EVIDENCE name), held (bool), source, detail
    app_error      the application's own start-up error; facts: source ("app_log"|"run_marker"|"journal"), unit_version,
                   quote (<= 2 KB, scrubbed), at (time of the quote); at most MAX_QUOTES per run
    decision       what the updater chose and why; facts: decision (DECISIONS name), reason
    final_state    exactly one per finished run; facts below
    truncated      the file hit its size cap

STEPS (in the order a forward run uses them; rollback_* repeat the pattern)
    validate         checked the request and the release signature
    preflight        checked free space, waited for syncs, took the chain heads
    pause_writes     syncs paused and the maintenance page shown (from the start of the backup)
    backup           backed up the archive; facts: name, size, integrity, finished_at
    switch           moved the code link to the new version
    stop             stopped the application; facts: unit, how ("clean"|"timed_out"|"killed"), inactive_at
    archive_check    the post-stop integrity check (CHECK archive_after_stop)
    restore          automatic restore of the same run's backup; facts: backup, backup_at, damaged_copy, window_start, window_end
    start            started the new version (units each)
    health           the health checks (CHECK health.<id> per check; the ones not reached are listed in final_state)
    rollback_switch  rollback_stop  rollback_archive_check  rollback_start  rollback_health
    bundle           built the support bundle; facts: name, size
    self_update      replaced the updater's own files (only after a completed run)

CHECKS
    archive_full_check   TIER 2 (step deep_check), appended AFTER final_state when the full check ends; verdict ok|damaged|not_checked
    archive_after_stop   TIER 1. facts: verdict, seconds, error (SQLite's own message), writers_seen (bool)
    archive_before_start (rollback / restore variants use the same shape)
    archive_restored     the restored file's check
    health.<id>          one per HEALTH_CHECKS name

EVIDENCE  (all must hold for an automatic restore)
    backup_this_run, backup_integrity, writes_paused, no_sync_at_backup, no_write_logged, chain_heads_equal

DECISIONS
    start_new_version, auto_restore, no_auto_restore (facts.missing = list of EVIDENCE names), stay_on_old_version,
    start_without_check (check could not run), rollback, needs_operator

final_state facts (the RESULT block; each line names its check in `check`):
    result        completed | rolled_back | failed | failed_needs_operator | restored_stayed_on_old | interrupted
    code          {"selected": ver, "running": ver|null, "check": CODE_CHECKS name}
    service       {"state": "running"|"stopped"|"running_unverified"|"unknown", "since": time|null, "check": SERVICE_CHECKS name}
    archive       {"state": ARCHIVE_STATES name, "check": ARCHIVE_CHECKS name|null, "at": time, "backup_at": time|null,
                   "name": backup file name|null, "damaged_copy": path|null, "lost_window": null (nothing was lost) }
    CODE_CHECKS     "health.version" | "run state" | "the run stopped before the switch"
    SERVICE_CHECKS  "health.unit_active" | "systemctl stop" | "unit state" | "run state" | "the run stopped before the switch"
    ARCHIVE_CHECKS  "archive_after_stop" | "archive_before_start" | "archive_restored"
    next          {"code": reason code, "text": the one next step (same words on every screen)}
    not_checked   [ {"check": name, "why": text} ]
    reference     the run id

summary(events) also returns archive_restored (bool: the archive was put back from this run's backup), backup_name, backup_at and
archive_state, so the Updates page and Activity can flag a restored run without parsing text.
"""

import json
import os
import re
import stat
import time

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
# Every control character, the line breaks and tabs included, and the Unicode line and paragraph separators. A value that reaches a
# rendered line (a step's detail, a quote, a reason from an older record) may hold none of them: the renderer alone decides where a
# line ends, so no value can add a line that reads like the report's own (a second RESULT block), or send an escape sequence to a
# terminal.
_LINE_CTRL = re.compile("[\\x00-\\x1f\\x7f-\\x9f\u2028\u2029]")


def one_line(value, depth=0):
    """`value` with every string in it made safe to put on one rendered line (see _LINE_CTRL). Other values are kept."""
    if isinstance(value, str):
        return _LINE_CTRL.sub(" ", value)
    if isinstance(value, dict) and depth < 6:
        return {one_line(k, depth + 1) if isinstance(k, str) else k: one_line(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)) and depth < 6:
        return [one_line(v, depth + 1) for v in value]
    return value

SCHEMA = 1
MAX_JSONL = 1024 * 1024
MAX_TXT = 256 * 1024
MAX_QUOTES = 5
MAX_QUOTE = 2048
RUN_ID = re.compile(r"^(upg|sched)-[0-9a-f]{8}$")

EVENTS = ("run.started", "step.started", "step.finished", "check", "evidence", "app_error", "decision", "final_state", "truncated")
STEPS = ("validate", "preflight", "pause_writes", "backup", "switch", "stop", "archive_check", "restore", "start", "health",
         "rollback_switch", "rollback_stop", "rollback_archive_check", "rollback_start", "rollback_health", "bundle", "self_update", "updater_refresh")
EVIDENCE = ("backup_this_run", "backup_integrity", "writes_paused", "no_sync_at_backup", "no_write_logged", "chain_heads_equal")
ARCHIVE_STATES = ("intact", "restored", "damaged_not_restored", "not_checked", "not_touched", "unknown_interrupted")
CODE_CHECKS = ("health.version", "run state", "the run stopped before the switch")
SERVICE_CHECKS = ("health.unit_active", "systemctl stop", "unit state", "run state", "the run stopped before the switch")
ARCHIVE_CHECKS = ("archive_after_stop", "archive_before_start", "archive_restored")
RESULTS = ("completed", "rolled_back", "failed", "failed_needs_operator", "restored_stayed_on_old", "interrupted")

EVIDENCE_TEXT = {
    "backup_this_run": "the backup was taken in this run",
    "backup_integrity": "the backup passed its integrity check",
    "writes_paused": "syncs were paused before the backup started and stayed paused",
    "no_sync_at_backup": "no sync or job was running when the backup started",
    "no_write_logged": "no write was logged between the backup and the stop",
    "chain_heads_equal": "the backup's audit-chain heads equal the heads read before the backup",
}
ARCHIVE_WORD = {"intact": "intact", "restored": "restored from the backup", "damaged_not_restored": "damaged, not restored",
                "restored_by_operator": "restored from a backup by an operator",
                "not_checked": "not checked", "not_touched": "not touched", "unknown_interrupted": "not checked since the updater stopped"}
RESULT_HEAD = {"completed": "Completed.", "rolled_back": "Failed. The previous version was put back.",
               "failed": "Failed. Nothing was switched.", "failed_after_stop": "Failed.", "failed_needs_operator": "Failed. An operator is needed.",
               "restored_stayed_on_old": "Failed. The archive was restored and the previous version is still running.",
               "interrupted": "The updater stopped before the run finished."}
# an operator's own action is not an upgrade and not a failure: its report says what it was
KIND_TITLE = {"restore": "Restore report", "rollback": "Rollback report"}
ACTION_HEAD = {("restore", "completed"): "Completed. An operator put a backup of the archive back.",
               ("restore", "failed"): "Failed. The restore was not done.",
               ("restore", "failed_needs_operator"): "Failed. The backup was put back, and an operator is needed.",
               ("restore", "interrupted"): "The updater stopped before the restore finished. What runs now was not checked.",
               ("rollback", "rolled_back"): "Completed. The previous version is running."}


def result_head(fx, action=None):
    """The RESULT sentence. "Nothing was switched" is said only when the record's own lines say so (the code line's check); an
    operator's rollback or restore gets its own sentence."""
    res = fx.get("result", "failed")
    action = fx.get("action") or action
    nxt = fx.get("next") or {}
    if action == "rollback" and res == "rolled_back" and nxt.get("code") != "operator":
        action = None      # a rollback that was not the operator's request reads as before
    if (action, res) in ACTION_HEAD:
        return ACTION_HEAD[(action, res)]
    if res == "failed" and (fx.get("archive") or {}).get("state") != "not_touched":
        return RESULT_HEAD["failed_after_stop"]
    return RESULT_HEAD.get(res, res)


# phrases that may only appear next to a named check and a time (lint test: tests/test_upgrade_report_5600.py)
BANNED_PHRASES = ("Your data has not been changed", "Nothing has been changed", "data is safe", "no data was lost")


# --- time ----------------------------------------------------------------------------------------------------------------

def iso_ms(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(ts)) + ".%03dZ" % int((ts % 1) * 1000)


def parse_iso(text):
    try:
        import calendar
        return calendar.timegm(time.strptime(str(text)[:19], "%Y-%m-%dT%H:%M:%S"))
    except (ValueError, TypeError):
        return None


def clock(text):
    """HH:MM:SS of an ISO time (UTC; the heading says so)."""
    return str(text)[11:19] if text and len(str(text)) >= 19 else "?"


def human_seconds(s):
    if s is None:
        return ""
    s = float(s)
    if s < 10:
        return "%.1f s" % s if s != int(s) else "%d s" % int(s)
    s = int(round(s))
    if s < 60:
        return "%d s" % s
    m, sec = divmod(s, 60)
    if m < 60:
        return "%d min %d s" % (m, sec)
    h, m = divmod(m, 60)
    return "%d h %d min" % (h, m)


def human_bytes(n):
    try:
        n = float(n)
    except (TypeError, ValueError):
        return ""
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024.0


# --- the writer (root) ---------------------------------------------------------------------------------------------------

class ReportWriter:
    """Appends events to <dir>/report.jsonl. `scrub` is the ONE redactor (a callable text -> text; ocw_scrub.Redactor.redact);
    every string in `text` and `facts` goes through it before it is written. Failure to write never raises into the upgrade
    (it sets `.broken`): an upgrade is never blocked by its own paperwork."""

    def __init__(self, directory, run, scrub=None, now=time.time, gid=None):
        if not RUN_ID.match(str(run)):
            raise ValueError("bad run id")
        self.dir, self.run, self.scrub, self.now, self.gid = directory, run, scrub or (lambda s: s), now, gid
        self.path = os.path.join(directory, "report.jsonl")
        self.seq, self.size, self.fd, self.broken, self.quotes = 0, 0, None, None, 0
        self._open()

    def _open(self):
        try:
            parent = os.path.dirname(self.dir)
            for d in (parent, self.dir):   # one level at a time, each checked BEFORE anything is made inside it: a link is refused
                try:
                    os.mkdir(d, 0o750)
                except FileExistsError:
                    pass
                if not stat.S_ISDIR(os.lstat(d).st_mode):
                    raise OSError("not a plain folder")
                os.chmod(d, 0o750)
                if self.gid is not None and hasattr(os, "chown") and os.geteuid() == 0:
                    os.chown(d, 0, self.gid)
            flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
            self.fd = os.open(self.path, flags, 0o640)
            st = os.fstat(self.fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise OSError("report file is not a plain file")
            os.fchmod(self.fd, 0o640)
            if self.gid is not None and hasattr(os, "fchown") and os.geteuid() == 0:
                os.fchown(self.fd, 0, self.gid)
            self.size = st.st_size
            if self.size:   # a resumed run continues the numbering
                self.seq = len(read_events(self.path))
        except OSError as exc:
            self.broken = "cannot open the report: %s" % (exc.strerror or exc)
            self.fd = None

    def _clean(self, value, depth=0):
        if isinstance(value, str):
            return _CTRL.sub(" ", self.scrub(value[:MAX_QUOTE * 4]))[:MAX_QUOTE * 2]
        if isinstance(value, dict) and depth < 4:
            return {str(k)[:60]: self._clean(v, depth + 1) for k, v in list(value.items())[:60]}
        if isinstance(value, (list, tuple)) and depth < 4:
            return [self._clean(v, depth + 1) for v in list(value)[:60]]
        if isinstance(value, (bool, int, float)) or value is None:
            return value
        return self.scrub(str(value))[:200]

    def emit(self, event, step=None, ok=None, seconds=None, facts=None, text=""):
        if self.fd is None:
            return None
        if event == "app_error":
            if self.quotes >= MAX_QUOTES:
                return None
            self.quotes += 1
        rec = {"v": SCHEMA, "t": iso_ms(self.now()), "seq": self.seq, "run": self.run, "event": event, "step": step, "ok": ok,
               "seconds": None if seconds is None else round(float(seconds), 1), "facts": self._clean(facts or {}),
               "text": self._clean(text or "")}
        line = (json.dumps(rec, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
        if self.size + len(line) > MAX_JSONL:
            if self.size + 200 < MAX_JSONL + 4096:
                tail = {"v": SCHEMA, "t": rec["t"], "seq": self.seq, "run": self.run, "event": "truncated", "step": None, "ok": None,
                        "seconds": None, "facts": {}, "text": "The record reached its size limit; later events were not recorded."}
                try:
                    os.write(self.fd, (json.dumps(tail) + "\n").encode())
                except OSError:
                    pass
            os.close(self.fd)
            self.fd, self.broken = None, "size limit"
            return None
        try:
            os.write(self.fd, line)
            os.fsync(self.fd)
        except OSError as exc:
            self.broken = "cannot write the report: %s" % (exc.strerror or exc)
            return None
        self.size += len(line)
        self.seq += 1
        return rec

    def close(self):
        if self.fd is not None:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = None


# --- the reader (root or the application) ------------------------------------------------------------------------------------

def _open_regular(path):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise OSError("not a plain file")
    return fd


def read_events(path, max_bytes=MAX_JSONL + 8192):
    """The events of a record: links not followed, bounded, a damaged line skipped (a killed updater may leave half a line)."""
    try:
        fd = _open_regular(path)
    except OSError:
        return []
    try:
        raw = os.read(fd, max_bytes)
    finally:
        os.close(fd)
    out = []
    for line in raw.decode("utf-8", "replace").splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict) and rec.get("v") == SCHEMA and rec.get("event") in EVENTS:
            if not isinstance(rec.get("facts"), dict):
                rec["facts"] = {}
            out.append(rec)
    return out


# --- the renderer -------------------------------------------------------------------------------------------------------------

def _f(rec, key, default=None):
    return (rec.get("facts") or {}).get(key, default)


def _lead(events):
    start = next((e for e in events if e["event"] == "run.started"), None)
    return start


def _step_label(rec):
    return str(rec.get("text") or rec.get("step") or "").strip()


def render(events, final=None):
    """The human report for a record: plain text with light headings, readable in a terminal, an email and a <pre>.
    Same input, same bytes, wherever it is called. A record without a final_state (the updater was killed) renders as such:
    the RESULT block says what is not known. Capped at MAX_TXT."""
    events = [one_line(e) for e in (events or []) if isinstance(e, dict)]
    final = one_line(final) if final else final
    if not events:
        return "Upgrade report: no record was found for this run.\n"
    run = events[0].get("run", "")
    start = _lead(events)
    fs = final or next((e for e in reversed(events) if e["event"] == "final_state"), None)
    vf, vt = _f(start or {}, "version_from", "?"), _f(start or {}, "version_to", "?")
    t0 = (start or events[0])["t"]
    t1 = (fs or events[-1])["t"]
    a, b = parse_iso(t0), parse_iso(t1)
    dur = " (%s)" % human_seconds(b - a) if a is not None and b is not None and b >= a else ""
    action = _f(start or {}, "action") or ((fs or {}).get("facts") or {}).get("action") or (
        _f(start or {}, "how") if _f(start or {}, "how") in KIND_TITLE else None)
    title = "%s: %s to %s" % (KIND_TITLE.get(action, "Upgrade report"), vf, vt)
    if action == "restore":
        title = "%s: the archive on %s" % (KIND_TITLE["restore"], vf)
    lines = ["%s  (reference %s)" % (title, run),
             "Started %s UTC. %s %s UTC%s." % (str(t0)[:10] + ", " + clock(t0), "Ended" if fs else "Last event", clock(t1), dur), ""]
    # RESULT
    if fs:
        fx = fs["facts"]
        res = fx.get("result", "failed")
        code, svc, arc, nxt = (fx.get(k) or {} for k in ("code", "service", "archive", "next"))
        lines += ["RESULT: " + result_head(fx, action)]
        lines.append("  Code:     %s" % _code_line(code))
        lines.append("  Service:  %s" % _service_line(svc))
        lines.append("  Archive:  %s" % _archive_line(arc))
        lines.append("  Next:     %s" % (nxt.get("text") or "Nothing to do."))
        deep = [e for e in events if e.get("step") == "deep_check" and e["event"] == "check"]
        if deep:
            lines.append("  Full check: %s" % _deep_word(deep[-1]))
    else:
        last = events[-1]
        lines += ["RESULT: " + RESULT_HEAD["interrupted"],
                  "  The updater stopped during \"%s\" at %s UTC. What state the code, the service and the archive are in is not known" %
                  (last.get("step") or "the run", clock(last["t"])),
                  "  from this record. The updater finishes or undoes an interrupted run by itself when its service next starts (at boot, or",
                  "  `sudo systemctl start ocw-upgrade`); it checks the archive before it starts anything. See `sudo ocw-updater status`."]
    lines.append("")
    # WHY
    errs = [e for e in events if e["event"] == "app_error"]
    failed = [e for e in events if e["event"] in ("step.finished", "check") and e.get("ok") is False]
    if errs or failed:
        lines.append("WHY IT FAILED" if (fs and _f(fs, "result") != "completed") or not fs else "WHAT WENT WRONG ALONG THE WAY")
        if errs:
            e = errs[0]
            lines.append("  The application reported (%s, %s UTC):" % (_f(e, "source", "log"), clock(_f(e, "at") or e["t"])))
            lines.append('    "%s"' % str(_f(e, "quote", "")).strip().replace("\n", " ")[:MAX_QUOTE])
            for e2 in errs[1:3]:
                lines.append("  The %s version reported (%s UTC): \"%s\"" % (_f(e2, "unit_version", "later"), clock(_f(e2, "at") or e2["t"]),
                                                                          str(_f(e2, "quote", "")).strip().replace("\n", " ")[:300]))
        for e in failed[:3]:
            lines.append("  %s%s" % (_step_label(e), (": " + str(_f(e, "detail"))) if _f(e, "detail") else ""))
        rc = _f(fs, "reason_code") if fs else None
        if not rc:
            rc = next((_f(e, "reason_code") for e in failed if _f(e, "reason_code")), None)
        if rc:
            lines.append("  Reason code: %s (the same code the Updates page shows)" % rc)
        lines.append("")
    # STEPS
    lines.append("WHAT HAPPENED, STEP BY STEP")
    open_steps = {}
    for e in events:
        if e["event"] == "step.started":
            open_steps[e.get("step")] = e
        elif e["event"] in ("step.finished", "check"):
            word = {True: "ok", False: _fail_word(e), None: _fail_word(e) if _f(e, "verdict") else "done"}[e.get("ok")]
            tail = " (%s)" % human_seconds(e["seconds"]) if e.get("seconds") is not None else ""
            lines.append("  %s  %s ... %s%s" % (clock(e["t"]), _step_label(e), word, tail))
            if _f(e, "detail") and e.get("ok") is False:
                lines.append("            " + str(_f(e, "detail")))
            open_steps.pop(e.get("step"), None)
        elif e["event"] == "decision":
            lines.append("  %s  Decision: %s" % (clock(e["t"]), _step_label(e)))
    for st, e in open_steps.items():
        lines.append("  %s  %s ... did not finish" % (clock(e["t"]), _step_label(e)))
    lines.append("")
    # ARCHIVE evidence
    ev = [e for e in events if e["event"] == "evidence"]
    if fs or ev:
        lines.append("ARCHIVE")
        lines.append("  " + _archive_line((fs or {}).get("facts", {}).get("archive") or {}, full=True))
        for e in [x for x in events if x.get("step") == "deep_check"]:
            lines.append("  %s  %s" % (clock(e["t"]), _step_label(e)))
        for e in ev:
            lines.append("  - %s: %s%s" % ("held" if _f(e, "held") else "NOT held", EVIDENCE_TEXT.get(_f(e, "item"), _f(e, "item")),
                                          (" (" + str(_f(e, "source")) + ")") if _f(e, "source") else "") + (
                         ": " + str(_f(e, "detail")) if _f(e, "detail") and _f(e, "item") in ("no_write_logged", "writes_paused") else ""))
        lines.append("")
    nc = (fs or {}).get("facts", {}).get("not_checked") or []
    if nc:
        lines.append("WHAT WAS NOT CHECKED")
        for item in nc[:20]:
            lines.append("  - %s: %s" % (item.get("check"), item.get("why")))
        lines.append("")
    sup = {}
    for src in ((start or {}).get("facts") or {}, ((fs or {}).get("facts") or {}).get("support") or {}):
        sup.update({k: v for k, v in src.items() if v not in (None, "", "?")})
    if start:
        parts = []
        if sup.get("signature") == "verified":
            parts.append("Release signature verified" + (" with key %s" % sup["key_id"] if sup.get("key_id") else ""))
        elif sup.get("signature"):
            parts.append("Release signature not checked in this run")
        if sup.get("sha256_prefix"):
            parts.append("release sha256 %s" % sup["sha256_prefix"])
        if sup.get("updater_version"):
            parts.append("updater %s" % sup["updater_version"])
        elif sup.get("updater_marker"):
            parts.append("updater release not known")
        if sup.get("installer_version"):
            parts.append("installer version %s%s" % (sup["installer_version"], " (installed with %s)" % sup["install_method"] if sup.get("install_method") else ""))
        elif sup.get("updater_marker"):
            parts.append("installer version not recorded (updater install marker %s)" % sup["updater_marker"])
        if sup.get("schema_before") is not None:
            parts.append("schema version before: %s" % sup["schema_before"])
        lines += ["FOR SUPPORT", "  " + ("; ".join(parts) + "." if parts else "Nothing further was recorded."),
                  "  Machine-readable twin: reports/%s/report.jsonl" % run]
    text = "\n".join(lines).rstrip() + "\n"
    if len(text) > MAX_TXT:
        text = text[:MAX_TXT - 80].rstrip() + "\n[The report was cut here to keep it small.]\n"
    return text


def _deep_word(e):
    v = _f(e, "verdict")
    took = _f(e, "seconds")
    took = " It took %s." % human_seconds(took) if took not in (None, "") else ""
    return {"ok": "ok at %s (the whole archive was read after the start).%s" % (clock(e["t"]), took),
            "damaged": "FAILED at %s (see ARCHIVE).%s" % (clock(e["t"]), took)}.get(v, "not completed (%s).%s" % (_f(e, "detail") or v, took))


def _fail_word(e):
    return "DAMAGED" if _f(e, "verdict") == "damaged" else ("not checked" if _f(e, "verdict") == "not_checked" else "FAILED")


def _code_line(c):
    if not c:
        return "not known."
    run = c.get("running")
    return "%s is selected. %s%s" % (c.get("selected", "?"), ("It is running." if run and run == c.get("selected") else
                                                           ("%s is running." % run) if run else "It is not running."),
                                     " (check: %s)" % c["check"] if c.get("check") else "")


def _service_line(s):
    if not s:
        return "not known."
    st = s.get("state")
    base = {"running": "Running.", "stopped": "Stopped%s. Users see the maintenance page." % (
        " since " + clock(s["since"]) if s.get("since") else ""), "unknown": "Not known.",
        "running_unverified": "Started again, but not confirmed healthy: the service is active, and no health check passed after it started."
        }.get(st, "Not known.")
    return base + (" (check: %s)" % s["check"] if s.get("check") else "")


def _archive_line(a, full=False):
    if not a:
        return "not known."
    st = a.get("state")
    word = ARCHIVE_WORD.get(st, "not known")
    bits = []
    if st == "intact":
        bits.append("Checked at %s before the application started (header, schema, root pages); the full check follows after the start."
                    % clock(a.get("at")) if a.get("at") else "")
    if st == "restored":
        bits.append("The backup taken at %s was put back; the archive was damaged when %s at %s." % (
            clock(a.get("backup_at")), "the application started" if a.get("found_by") == "app_start" else "checked", clock(a.get("at"))))
        if a.get("damaged_copy"):
            bits.append("The damaged file is kept at %s." % a["damaged_copy"])
        if a.get("lost_window") is None:
            how = ""
            if a.get("window_from") and a.get("window_to"):   # how it was shown: the pause marker and the application's own log
                how = ": syncs were paused from %s (the pause file), and the application log shows no write between %s and %s" % (
                    clock(a.get("paused_from") or a.get("window_from")), clock(a["window_from"]), clock(a["window_to"]))
            bits.append("Nothing archived after %s was lost%s (evidence below)." % (clock(a.get("backup_at")), how))
    if st == "restored_by_operator":
        bits.append("The backup %staken at %s, was put back at an operator's request. Anything archived after %s is not in it." % (
            (a["name"] + ", ") if a.get("name") else "", (clock(a["backup_at"]) + " UTC on " + str(a["backup_at"])[:10]) if a.get("backup_at") else "a time that is not recorded",
            clock(a["backup_at"]) if a.get("backup_at") else "that backup was made"))
        if a.get("moved_aside"):
            bits.append("The archive that was in place is kept as %s%s." % (a["moved_aside"], (" in " + a["kept_in"]) if a.get("kept_in") else ""))
        if a.get("at"):
            bits.append("The restored file was checked at %s before the application started (header, schema, root pages)." % clock(a["at"]))
    if a.get("note"):
        bits.append(str(a["note"]))
    if a.get("found_by") == "app_start":
        bits.append("The application reported the damage when it started%s; the check before the start passed (header, schema, root pages), "
                    "so the damage is deeper in the file." % ((" (at %s)" % clock(a.get("app_reported_at") or a.get("at"))) if (a.get("app_reported_at") or a.get("at")) else ""))
    if st == "restored" and a.get("deep_check") == "pending":
        bits.append("The full check of the restored file is pending; it runs after the start.")
    if st == "restored" and a.get("deep_check") == "ok":
        bits.append("The full check of the restored file passed.")
    if st == "damaged_not_restored" and a.get("backup_at"):
        bits.append("A restore from the %s backup would lose anything archived after it; that could not be ruled out." % clock(a["backup_at"]))
    if st == "not_touched":
        bits.append("The upgrade stopped before the service was stopped.")
    if a.get("check"):
        bits.append("(check: %s)" % a["check"])
    out = word[0].upper() + word[1:] + ". " + " ".join(b for b in bits if b)
    return out.strip()


def summary(events):
    """The short form the maintenance page, alerts and the CLI status use: (result, code line, service line, archive line,
    next text, reference). Same facts as the report, no extra words."""
    events = [one_line(e) for e in (events or []) if isinstance(e, dict)]
    fs = next((e for e in reversed(events or []) if e["event"] == "final_state"), None)
    run = (events[0].get("run") if events else "") or ""
    if not fs:
        return {"result": "interrupted", "code": "", "service": "", "archive": "", "next": "Run `sudo ocw-updater status`.", "reference": run}
    fx = fs["facts"]
    arch = fx.get("archive") or {}
    return {"result": fx.get("result"), "head": result_head(fx, _f(events[0], "action") if events else None),
            "action": fx.get("action") or (_f(events[0], "action") if events else None), "archive_restored": arch.get("state") == "restored", "backup_name": arch.get("name"),
            "backup_at": arch.get("backup_at"), "archive_state": arch.get("state"), "code": _code_line(fx.get("code") or {}), "service": _service_line(fx.get("service") or {}),
            "archive": _archive_line(fx.get("archive") or {}),
            "deep_check": next(({"verdict": _f(e, "verdict"), "at": e["t"]} for e in reversed(events) if e.get("step") == "deep_check" and e["event"] == "check"), None),
            "next": (fx.get("next") or {}).get("text", ""), "reference": run,
            "why": next((str(_f(e, "quote", "")) for e in events if e["event"] == "app_error"), "")}
