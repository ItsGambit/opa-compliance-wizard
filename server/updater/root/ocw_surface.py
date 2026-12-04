"""Where the upgrade report reaches people: the log command, the maintenance page, the alert text and the support bundle (5.60.0).

stdlib only. Root imports it inside the updater; the application loads the alert helper the same way it loads ocw_scrub.
Every sentence about a run comes from ocw_report (render / summary); this module only chooses what to show where, and words the
short maintenance page. A run that has no record (one made by an updater older than 5.60.0) is turned into the same events with
every check marked as not recorded, so no screen can claim more than the old record proves.
"""

import html
import json
import os
import re
import time

import ocw_report as rep

RUN_ARG = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
MODES = ("upgrading", "backing_up", "rolling_back", "restoring", "rolled_back", "restored", "needs_operator")
LONG_MODES = ("backing_up", "restoring")   # phases whose length depends on the archive: no step count, an estimate from its size
# What each maintenance state says. Short, no version numbers and no claim about stored data: end users cannot act on it and the
# archive's state belongs in the report. "restoring" and "restored" describe an action the updater took, not a finding.
PAGE_COPY = {
    "backing_up": ("Upgrading. Back shortly.",
                   "An administrator started an upgrade. The updater is making a safety copy of the stored data first. This takes longer "
                   "for a large archive. This page refreshes itself every 5 seconds."),
    "upgrading": ("Upgrading. Back shortly.",
                  "An administrator started an upgrade. The service is restarting. This page refreshes itself every 5 seconds."),
    "rolling_back": ("Putting the previous version back. Back shortly.",
                     "The upgrade did not pass its checks. The previous version is being put back. This page refreshes itself every 5 seconds."),
    "restoring": ("Restoring a backup. Back shortly.",
                  "The upgrade found a problem with the stored data. The updater is putting back the backup it made at the start of the "
                  "upgrade. This page refreshes itself every 5 seconds."),
    "rolled_back": ("Back shortly.",
                    "The upgrade did not finish. The previous version has been put back and is starting. This page refreshes itself every 5 seconds."),
    "restored": ("Back shortly.",
                 "The backup from the start of the upgrade has been put back. The previous version is starting. This page refreshes itself "
                 "every 5 seconds."),
    "needs_operator": ("Temporarily unavailable.",
                       "An upgrade did not finish and the service is stopped. An administrator needs to act."),
}
ADMIN_LINE = "Administrators: run <code>sudo ocw-updater status --report</code> on the server to see what happened and what to do."


# --- finding a run's events ---------------------------------------------------------------------------------------------------

def reports_dir(cfg):
    return os.path.join(cfg.upgrade, "reports")


def _read_jsonl(path, limit=8 * 1024 * 1024):
    out = []
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return out
    try:
        raw = os.read(fd, limit)
    except OSError:
        raw = b""
    finally:
        os.close(fd)
    for line in raw.decode("utf-8", "replace").splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict):
            out.append(rec)
    return out


def list_runs(cfg, limit=20):
    """Newest first: [{"run", "result", "version_from", "version_to", "started_at"}] from the run history (and the current state)."""
    rows = _read_jsonl(cfg.history_path)
    st = _read_json(cfg.state_path)
    if isinstance(st, dict) and st.get("correlation_id") and not any(r.get("correlation_id") == st["correlation_id"] for r in rows):
        rows.append(st)
    runs = [{"run": r.get("correlation_id"), "result": r.get("result") or ("in progress" if r.get("step") else "none"),
             "version_from": r.get("version_from"), "version_to": r.get("version_to"), "started_at": r.get("started_at")}
            for r in rows if r.get("correlation_id") and r.get("action") in (None, "apply", "rollback", "restore", "resume")]
    return list(reversed(runs))[:limit]


def _read_json(path):
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    try:
        return json.loads(os.read(fd, 4 * 1024 * 1024).decode("utf-8", "replace"))
    except ValueError:
        return None
    finally:
        os.close(fd)


def events_for(cfg, run, scrub=None):
    """The events of a run: its record when one exists, else the same events built from the older state and history files."""
    if not isinstance(run, str) or not RUN_ARG.match(run):
        return []
    if rep.RUN_ID.match(run):
        ev = rep.read_events(os.path.join(reports_dir(cfg), run, "report.jsonl"))
        if ev:
            return ev
    st = _read_json(cfg.state_path)
    rec = st if isinstance(st, dict) and st.get("correlation_id") == run else None
    if rec is None:
        for r in reversed(_read_jsonl(cfg.history_path)):
            if r.get("correlation_id") == run:
                rec = r
                break
    return legacy_events(rec, scrub) if rec else []


def newest_run(cfg):
    st = _read_json(cfg.state_path)
    if isinstance(st, dict) and st.get("correlation_id") and (st.get("result") or st.get("step")) and st.get("action") in (None, "apply", "rollback", "restore", "resume"):
        return st["correlation_id"]
    runs = list_runs(cfg, 1)
    return runs[0]["run"] if runs else None


def legacy_events(st, scrub=None):
    """Events for a run recorded before 5.60.0. Nothing is claimed that the old record did not check: the archive is "not checked"
    (or "not touched" when the run was refused before anything was switched) and each unknown line says "not known"."""
    sc = scrub or (lambda s: s)
    run = str(st.get("correlation_id") or "")
    t0 = st.get("started_at") or ""
    t1 = st.get("updated_at") or t0
    def mk(event, t, step=None, ok=None, seconds=None, facts=None, text=""):
        # an older record was written without the report's cleaning: no control character or line break leaves here
        return rep.one_line({"v": 1, "t": t or t0, "seq": 0, "run": run, "event": event, "step": step, "ok": ok, "seconds": seconds,
                             "facts": facts or {}, "text": sc(text)})
    out = [mk("run.started", t0, facts={"version_from": st.get("version_from"), "version_to": st.get("version_to"),
                                        "how": st.get("action") or "page", "signature": "verified" if st.get("signed_by") else "not recorded",
                                        "key_id": st.get("signed_by") or "not recorded", "sha256_prefix": str(st.get("sha256") or "")[:8] or "not recorded"})]
    for s in st.get("steps_done") or []:
        out.append(mk("step.finished", s.get("at"), step=s.get("step"), ok=True, seconds=s.get("seconds"),
                      text=str(s.get("step") or "").replace("_", " ").capitalize()))
    res = st.get("result")
    if res in ("failed", "rolled_back", "failed_needs_operator"):
        out.append(mk("step.finished", t1, step=st.get("failed_step") or st.get("step"), ok=False,
                      facts={"detail": st.get("operator_reason") or st.get("error") or ""},
                      text=(st.get("reason_text") or "The upgrade did not finish.").rstrip(".")))
    if not res:
        return out   # no end state: the renderer says the updater stopped
    ver_from, ver_to = st.get("version_from"), st.get("version_to")
    code, service, archive = {}, {}, {"state": "not_checked"}
    if res == "completed":
        code = {"selected": ver_to, "running": ver_to, "check": "health.version"}
        service = {"state": "running", "since": None, "check": "health.unit_active"}
    elif res == "rolled_back":
        code = {"selected": ver_from, "running": st.get("rolled_back_to") or ver_from, "check": "rollback_health"}
        service = {"state": "running", "since": None, "check": "rollback_health"}
    elif res == "failed":
        archive = {"state": "not_touched"}
        code = {"selected": ver_from, "running": ver_from, "check": "nothing was switched"}
    nxt = st.get("next_step") or ("Nothing to do." if res == "completed" else "Run `sudo ocw-updater status`.")
    if res == "failed_needs_operator":   # this record has no check of the archive: do not send the reader round in a circle
        nxt = ("Check the service with `sudo ocw-updater status` and the archive before restoring anything. "
               "If unsure, send the support bundle to support.")
    out.append(mk("final_state", t1, facts={"result": res, "code": code, "service": service, "archive": archive,
                                            "next": {"code": st.get("reason_code") or "", "text": sc(nxt)},
                                            "not_checked": [{"check": "archive_after_stop",
                                                             "why": "this run was recorded by an updater that did not check the archive after the stop"}]
                                            if archive["state"] == "not_checked" else []}, text=""))
    return out


# --- the log command ----------------------------------------------------------------------------------------------------------

LOG_RC = {"completed": 0, "interrupted": 4, "failed": 2, "rolled_back": 3, "restored_stayed_on_old": 3, "failed_needs_operator": 4}


def log_exit_code(events):
    return LOG_RC.get(rep.summary(events).get("result"), 4)


def list_text(runs):
    if not runs:
        return "No upgrade has been run on this server.\n"
    return "".join("%s  %s to %s  %s%s\n" % (r["run"], r["version_from"] or "?", r["version_to"] or "?", r["result"],
                                             ("  started " + r["started_at"]) if r.get("started_at") else "") for r in runs)


# --- the maintenance page -----------------------------------------------------------------------------------------------------

def page_body(mode, reference=None, stopped_at=None):
    """(title, paragraph text, extra lines) for the page; plain text, escaped by the caller."""
    title, body = PAGE_COPY.get(mode, PAGE_COPY["upgrading"])
    return title, body


NO_RATE = "A few minutes for a large archive"
PROGRESS_LABEL = {"backup": "Backup", "restore": "Putting the backup back"}


def eta_text(seconds):
    """'about 20 s left' under a minute (to the next 5 seconds, so it does not flicker), 'about 2 min left' above."""
    seconds = max(0, int(seconds))
    if seconds < 60:
        return "about %d s left" % max(5, 5 * ((seconds + 4) // 5))
    return "about %d min left" % max(1, round(seconds / 60.0))


def elapsed_text(seconds):
    seconds = max(0, int(seconds))
    return "elapsed %d:%02d" % (seconds // 60, seconds % 60)


def progress_text(progress):
    """'Backup: copying 62 % · about 20 s left' while the copy is measured, then 'Backup: checking the copy · elapsed 0:14': a check
    has no measurable end, so it shows no percent and no time left. The percent is the copy's, and is never shown as 100 while the
    step is still working. None when nothing has been measured yet."""
    if not isinstance(progress, dict):
        return None
    label = PROGRESS_LABEL.get(progress.get("phase"), "Progress")
    if progress.get("stage") == "check":
        el = progress.get("elapsed_s")
        return "%s: checking the copy" % label + (" · " + elapsed_text(el) if isinstance(el, (int, float)) and not isinstance(el, bool) else "")
    if progress.get("pct") is None:
        return None
    eta = progress.get("eta_s")
    return "%s: copying %d %%" % (label, min(99, progress["pct"])) + (" · " + eta_text(eta) if eta is not None else "")


def facts_html(mode, started_at, reference, step_no, step_total, expected_seconds, progress=None):
    """The facts box of the page. A time is shown only when it was measured (`progress`); before that, and in the steps that have no
    measurement, the page says plainly that a large archive takes a few minutes. `expected_seconds` is accepted and not shown."""
    started = time.strftime("%d %b %Y, %H:%M UTC", time.gmtime(started_at))
    ref = ('<span class="lbl">Reference</span><span class="v">%s</span>' % html.escape(reference)) if reference and RUN_ARG.match(reference) else ""
    if mode == "needs_operator":
        return '<span class="lbl">Stopped</span><span class="v">%s</span>%s' % (started, ref)
    measured = progress_text(progress)
    now = ('<span class="lbl">Now</span><span class="v">%s</span>' % html.escape(measured)) if measured else ""
    wait = '<span class="lbl">Expected</span><span class="v">%s</span>' % (html.escape("Measured above" if measured else NO_RATE))
    if mode in LONG_MODES:   # the step count would stand still for minutes: say how far it is instead
        return '<span class="lbl">Started</span><span class="v">%s</span>%s%s%s' % (started, now, "" if measured else wait, ref)
    return ('<span class="lbl">Started</span><span class="v">%s</span><span class="lbl">Step</span><span class="v">%s of %s</span>%s%s%s'
            % (started, step_no, step_total, now, "" if measured else wait, ref))


# --- alerts (the application side) -------------------------------------------------------------------------------------------

def alert_texts(run):
    """(what, todo) for a failed or operator-needed upgrade, from the run's state fields. A summary, the reference and the next
    step; never the report body, a path or a free-text reason. None when the run is not a failure."""
    if not isinstance(run, dict) or run.get("result") not in ("failed", "failed_needs_operator", "rolled_back"):
        return None
    ref = run.get("correlation_id")
    ref = ref if isinstance(ref, str) and RUN_ARG.match(ref) else None
    res = run.get("result")
    head = {"failed_needs_operator": "The last upgrade failed and an operator is needed.",
            "failed": "The last upgrade failed and nothing was switched.",
            "rolled_back": "The last upgrade failed and was rolled back."}[res]
    if res == "failed" and (run.get("action") == "restore" or not str(run.get("changed") or "").startswith("The updater refused it before")):
        # "nothing was switched" is said only when the run's record says so
        head = ("The restore of the archive did not finish. An operator must check the server." if run.get("action") == "restore"
                else "The last upgrade failed.")
    if res == "failed_needs_operator" and run.get("action") == "restore":
        head = "The backup was put back, but the application did not pass its health checks. An operator is needed."
    if res == "rolled_back" and run.get("reason_code") == "archive_restored":
        head = "The last upgrade failed. The archive was restored and the previous version is still running."
    what = head + (" Reference %s." % ref if ref else "")
    nxt = run.get("next_step") if isinstance(run.get("next_step"), str) else ""
    todo = nxt[:600] if nxt else "On the server, run `sudo ocw-updater status --report`."   # the same sentence the report, the page and the CLI give
    return what, todo


ARCHIVE_ALERT_NEXT = ("On the server, run `sudo ocw-updater status --report`. Send the support bundle before you put back the backup from that "
                      "upgrade (`sudo ocw-updater restore --confirm RESTORE`): anything archived after the backup would be lost.")


def archive_alert_texts(alert):
    """(what, todo) for the full archive check that failed after an upgrade (the file the updater leaves in upgrade/archive-alert.json).
    A summary, the reference and the next step; never the free-text detail. None when `alert` is not a failed check."""
    if not isinstance(alert, dict) or alert.get("verdict") != "damaged":
        return None
    ref = alert.get("run")
    ref = ref if isinstance(ref, str) and RUN_ARG.match(ref) else None
    what = "The full check of the archive, run after the last upgrade started the application, found damage." + (" Reference %s." % ref if ref else "")
    return what, ARCHIVE_ALERT_NEXT
