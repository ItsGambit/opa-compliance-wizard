"""`ocw-updater`: the operator's command line for upgrades (root-owned, stdlib only).

    ocw-updater status [--json]
    ocw-updater stage <ocw-X.Y.Z.tar.gz | X.Y.Z>        verify + stage (air-gapped: from a file)
    ocw-updater apply <X.Y.Z> [--at "YYYY-MM-DD HH:MM" [--tz ZONE]] [--yes] [--json]
    ocw-updater cancel                                    cancel a scheduled upgrade
    ocw-updater rollback                                  code-only, typed ROLLBACK
    ocw-updater restore --confirm RESTORE                 put the pre-upgrade archive copy back
    ocw-updater bundle [--correlation ID] [--include-hosts]
    ocw-updater trust list | seed | add <entry.json> | apply <revocation.json>
    ocw-updater clear-failure
    ocw-updater addon status | install <name> [--from-file F] | uninstall <name>     (5.62.0: add-ons, root only)
    ocw-updater prune-backups --keep N | --name FILE ... --confirm PRUNE   delete old pre-upgrade copies (never the newest)
    ocw-updater backup-key list | add | remove | backup-destination set | backup keep N | backup delete   (5.72.0: encrypted backups, root only)
    ocw-updater restore-prepare --from-tar - --sha256 HEX | FILE --identity-from-tty   stage an encrypted backup and check it (changes nothing live)
    ocw-updater check-backup-library                      the encryption check the Backups page runs, as the application account (changes nothing)

The read-only commands of the update check (check, verify, enable-check,
audit, keys list) are `python -m server.updater ...`, run as the application
user by the same `ocw-updater` wrapper. Everything here that changes anything
needs root and takes the same lock as the systemd path; `apply` writes the
same request file the in-app flow will write and follows state.json, so the
manual and in-app upgrades are one code path.

Exit status: 0 ok, 2 refused (signature, version, key, sync running, one in
flight, bad usage), 3 failed and rolled back, 4 failed and an operator is
needed. `--json` where it makes sense.
"""

import argparse
import getpass
import hashlib
import json
import os
import re
import secrets as _secrets
import shutil
import stat
import subprocess
import sys
import time
import uuid

import ocw_activate as act
import ocw_addon
import ocw_backupkeys as bk
import ocw_refresh
import ocw_report
import ocw_surface
import ocw_trust
import ocw_wrapper

EXIT_OK, EXIT_REFUSED, EXIT_ROLLED_BACK, EXIT_OPERATOR = 0, 2, 3, 4


def _actor():
    try:
        return "cli:" + (os.environ.get("SUDO_USER") or getpass.getuser())
    except Exception:  # noqa: BLE001
        return "cli:unknown"


def _need_root(cfg):
    if os.geteuid() != 0 and not cfg.fast:
        print("This command changes the installation and must run as root: use sudo.", file=sys.stderr)
        return False
    return True


def _say(a, text=""):
    if not getattr(a, "json", False):
        print(text)


def _emit(a, rc, **data):
    """--json: one object with the exit code and what happened (every command accepts --json)."""
    if getattr(a, "json", False):
        print(json.dumps({"exit_code": rc, **data}, default=str))
    return rc


STEP_TOKENS = {
    "validated": lambda d: "received   ✓ validated",
    "downloaded": lambda d: None,
    "staged": lambda d: "staged (re-verified)",
    "preflight": lambda d: "preflight",
    "backup": lambda d: f"backup {d.get('detail', {}).get('size', 0) / 1e9:.1f} GB (integrity {d.get('detail', {}).get('integrity', '?')})"
    if d.get("detail", {}).get("size", 0) >= 1e8 else f"backup {d.get('detail', {}).get('size', 0) / 1e6:.1f} MB (integrity {d.get('detail', {}).get('integrity', '?')})",
    "switching": lambda d: "switching",
    "restarting": lambda d: f"restarting ({d.get('seconds', 0):.0f} s)",
    "health_check": lambda d: f"health {d.get('detail', {}).get('passed', '?')}/{d.get('detail', {}).get('total', '?')}",
}


def _updater(cfg, host):
    return act.Updater(cfg, host)


def _audit(cfg, host, action, details):
    up = _updater(cfg, host)
    up.st = {"correlation_id": details.get("correlation_id")}
    return up.audit(action, details, actor_email=_actor())


# --- status ------------------------------------------------------------------------------------


def _denied(path):
    """True when this process cannot look at `path` (a person who is not root, looking into a folder only root can open)."""
    try:
        os.stat(path)
    except PermissionError:
        return True
    except OSError:
        return False
    return False


def encrypted_backups_summary(cfg):
    """What `status` says about encrypted backups, read only: the key file (world-readable) and the refusal marker root leaves when the folder
    failed its rules. {"state": "not_set_up" | "ok" | "unreadable", ...}. Never raises."""
    try:
        store = bk.Store(cfg.updater_dir, owner=None)
        if not os.path.lexists(store.path):
            return {"state": "not_set_up"}
        cur = store.read()
    except (bk.BackupKeyError, OSError):
        return {"state": "unreadable"}
    out = {"state": "ok", "keys": len(cur["keys"]), "folder": cur["destination"], "keep": cur["retention"].get("keep"), "version": cur["serial"],
           "refused": None}
    try:
        with open(os.path.join(cfg.updater_dir, bk.REFUSED_MARKER), encoding="utf-8") as fh:
            code = json.load(fh).get("reason_code")
        out["refused"] = code if code in bk.REFUSAL_CODES else "unknown"
    except FileNotFoundError:
        pass
    except (OSError, ValueError, AttributeError):
        out["refused"] = "unknown"
    # P4 A-M6: what the application wrote for root (fixed words only): the schedule, whether a backup is running, the last good one and the last try
    app = bk.read_app_state(cfg.data) if getattr(cfg, "data", None) else None
    out["app_state"] = bool(app)
    out["backup_running"] = bool(app.get("running")) if app else None
    out["schedule"] = ({"on": bool(app.get("schedule_on")), "time": app.get("schedule_time") if re.fullmatch(r"[0-2]\d:[0-5]\d", str(app.get("schedule_time"))) else None}
                       if app else None)
    out["last_ok"] = app.get("last_ok_at") if app and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", str(app.get("last_ok_at"))) else None
    out["last_try"] = app.get("last_try") if app and app.get("last_try") in ("ok", "failed", "skipped", "interrupted") else None
    out["last_reason"] = app.get("last_reason") if app and re.fullmatch(r"[a-z_]{1,40}", str(app.get("last_reason"))) else None
    return out


def collect_status(cfg):
    needs_root = []
    st = act.read_json(cfg.state_path)
    hist = []
    try:
        with open(cfg.history_path, encoding="utf-8") as fh:
            hist = [json.loads(line) for line in fh if line.strip()]
    except (OSError, ValueError):
        pass
    cur, prev = act.installed_version(cfg), act.link_version(cfg.previous)
    staged = []
    try:
        for d in sorted(os.listdir(cfg.staging)):
            m = act.read_json(os.path.join(cfg.staging, d, ".staged"))
            if isinstance(m, dict) and d not in (cur, prev):
                staged.append({"version": d, "sha256": m.get("sha256"), "key_id": m.get("key_id"), "staged_at": m.get("staged_at")})
    except OSError:
        pass
    cur_staged = act.read_json(os.path.join(cfg.releases, cur or "-", ".staged"), {}) or {}
    since = None
    try:
        since = act.iso(os.lstat(cfg.current).st_mtime)
    except OSError:
        pass
    sched = []
    try:
        for n in sorted(os.listdir(cfg.schedule)):
            r = act.read_json(os.path.join(cfg.schedule, n))
            if r:
                sched.append({"version": r.get("version"), "not_before": r.get("not_before"), "entered": r.get("entered"),
                              "by": r.get("actor"), "correlation_id": r.get("correlation_id")})
    except OSError:
        pass
    uc = (act.read_json(os.path.join(cfg.data, "update_check.json"), {}) or {}).get("state", {})
    try:
        trust = ocw_trust.load_trust(cfg.trust_path)
    except ocw_trust.TrustError as exc:
        trust = {"keys": [], "revoked": [], "error": str(exc)}
        if _denied(cfg.trust_path) or _denied(os.path.dirname(cfg.trust_path)):
            trust = {"keys": [], "revoked": [], "error": None}
            needs_root.append("release keys")
    backups = []
    try:
        backups = [f for f in os.listdir(cfg.backups) if f.endswith(".db")]
        bsize = sum(os.path.getsize(os.path.join(cfg.backups, f)) for f in backups)
    except OSError:
        bsize = None
        if _denied(cfg.backups):
            needs_root.append("backups")
    inbox = True if os.path.lexists(cfg.requests) else (None if _denied(os.path.dirname(cfg.requests)) or _denied(cfg.requests) else False)
    if inbox is None:
        needs_root.append("inbox")
    journal = ocw_refresh.journal_state(cfg)
    if journal == "unreadable":
        needs_root.append("refresh record")
    _eb = encrypted_backups_summary(cfg)
    return {"installed": cur, "installed_since": since, "installed_signed_by": cur_staged.get("key_id"), "previous": prev,
            "latest": uc.get("latest_version"), "latest_checked": uc.get("last_check_at"), "staged": staged, "schedule": sched,
            "updater": {"activator": act.ACTIVATOR_VERSION, "release": act.updater_release(cfg), "installer": cfg.install_sh_version or None,
                        "install_method": cfg.install_method or None, "inbox_exists": inbox,
                        "inbox_state": ocw_refresh.inbox_look(cfg) if inbox is not None else None,
                        "files_version": cfg.updater_files_version or None, "self_refresh": cfg.self_refresh,
                        "refresh": {"journal": journal, "state": ocw_refresh.read_state(cfg)},
                        "stage_unit": os.path.exists("/etc/systemd/system/ocw-stage@.service")},
            "keys": [{"key_id": k["key_id"], "role": k["role"], "status": k["status"], "since": k["since"]} for k in trust["keys"]],
            "keys_error": trust.get("error"), "backups": {"count": len(backups), "bytes": bsize},
            "state": st, "last_run": hist[-1] if hist else None, "failures": act.read_json(cfg.failures_path, {}),
            "encrypted_backups": _eb, "backup_running": _eb.get("backup_running"), "needs_root": needs_root}


def _older_than_installed_note(latest, installed):
    """5.52.0: a stored 'latest stable' made before newer releases existed can be OLDER than what is installed; say so."""
    try:
        if installed and ocw_trust.version_tuple(latest) < ocw_trust.version_tuple(installed):
            return "; older than installed, check again"
    except ocw_trust.TrustError:
        pass
    return ""


def cmd_log(a, cfg, host):
    """The plain-language report of an upgrade run (the last one, or the one named). Works with the application stopped.
    Exit codes: 0 the run completed, 2 it was refused before anything was switched, 3 it failed and the previous version is
    running, 4 an operator is needed or the run did not finish, 1 nothing to show."""
    if not _need_root(cfg):
        return EXIT_REFUSED
    if a.list:
        runs = ocw_surface.list_runs(cfg)
        if a.json:
            print(json.dumps({"runs": runs}, default=str))
        else:
            sys.stdout.write(ocw_surface.list_text(runs))
        return EXIT_OK
    run = a.run if a.run and a.run != "--last" else ocw_surface.newest_run(cfg)
    if a.run and not ocw_surface.RUN_ARG.match(a.run):
        print("That is not a run reference. `sudo ocw-updater status --report --list` shows them.", file=sys.stderr)
        return EXIT_REFUSED
    try:
        secrets = [v for k, v in cfg.env_values().items() if act.ocw_bundle.SENSITIVE_NAME.search(k)]
        scrub = act.ocw_bundle.Redactor(secret_values=secrets, include_hosts=True, path_roots=cfg.path_roots()).redact
    except Exception:  # noqa: BLE001 - never print unscrubbed text if the redactor could not be built
        scrub = None
    events = ocw_surface.events_for(cfg, run, scrub) if run and scrub else []
    if not events:
        print("No upgrade report was found." + (" `sudo ocw-updater status --report --list` shows the runs on this server." if run else
                                                " No upgrade has been run on this server."), file=sys.stderr)
        return 1
    if a.json:
        print(json.dumps({"run": run, "summary": ocw_report.summary(events), "events": events}, default=str))
    else:
        sys.stdout.write(ocw_report.render(events))
    return ocw_surface.log_exit_code(events)


def cmd_service_settings(a, cfg, host):
    """server/install.sh runs this (as root, outside the upgrade sandbox) to create the drop-in folder for the installed service
    and write the managed drop-in from a release's service file: the very function the upgrade runs (Updater.apply_service_settings)."""
    import ocw_activate
    # 5.59.1: the version must be a plain MAJOR.MINOR.PATCH (it becomes a folder name), and its release must be installed: a refresh run
    # before the upgrade, or from a newer tarball than the installed releases, used to say "none in this release" and exit 0.
    try:
        ocw_trust.version_tuple(a.version)
        if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", a.version):   # `$` would let a trailing newline through
            raise ocw_trust.TrustError("bad_version", "not a plain version")
    except ocw_trust.TrustError:
        print(f"service settings: {a.version!r} is not a version like 5.59.1. Nothing was changed.", file=sys.stderr)
        return EXIT_REFUSED
    if not os.path.isdir(os.path.join(cfg.releases, a.version)):
        print(f"service settings: release {a.version} is not installed (there is no releases/{a.version} folder), so its settings cannot be "
              f"applied. Upgrade to {a.version} first (ocw-updater status shows what is installed), then run install.sh --refresh-updater "
              f"again from that release's folder. Nothing was changed.", file=sys.stderr)
        return EXIT_REFUSED
    up = ocw_activate.Updater(cfg, host)
    up.st = {}
    up.persist = lambda: None   # an install run has no upgrade state to save
    up.audit = lambda *args, **kw: None
    up.apply_service_settings(a.version)
    result = up.st.get("service_settings")
    print("service settings: " + (result or "none in this release"))
    return EXIT_REFUSED if str(result or "").startswith("not applied") else EXIT_OK


def cmd_status(a, cfg, host):
    if getattr(a, "report", False) or getattr(a, "list", False) or getattr(a, "run", None) or getattr(a, "last", False):
        # The root wrapper forwards a fixed list of commands, and `log` is not in the list installed servers have: the report is
        # reached through `status --report`, which every installed wrapper forwards with its arguments.
        if not getattr(a, "report", False):
            print("Add --report to read a run's report: `sudo ocw-updater status --report [<reference>|--last|--list] [--json]`.", file=sys.stderr)
            return EXIT_REFUSED
        return cmd_log(a, cfg, host)
    s = collect_status(cfg)
    s["service"] = {"unit": cfg.backend_service, "open_file_limit": host.open_file_limit(cfg.backend_service) or None}
    since = maintenance_flag_since(cfg)
    healthy = app_answers_healthy(cfg, host) if since else None
    s["maintenance_page"] = {"on": since is not None, "since": since, "problem": bool(since and healthy and not run_in_progress(cfg))}
    if a.json:
        print(json.dumps(s, indent=2, default=str))
        return EXIT_OK
    since = f", since {s['installed_since']}" if s["installed_since"] else ""
    signed = f", signed by {s['installed_signed_by']}" if s["installed_signed_by"] else ""
    if s["installed"]:
        print(f"installed      {s['installed']}   (releases/{s['installed']}{since}{signed})")
    else:
        print("installed      none (no current release; a migration was rolled back or never finished)")
    if s["latest"]:
        print(f"latest stable  {s['latest']}   (checked {s['latest_checked'] or 'never'}{_older_than_installed_note(s['latest'], s['installed'])})")
    last_target = (s.get("state") or {}).get("version_to")
    for r in s["staged"]:
        # A tree staged by an earlier attempt stays on disk until it is applied or pruned: say so when the last run was about another version.
        earlier = f"   (staged earlier, not part of the last run: {r['version']})" if last_target and last_target != r["version"] else ""
        print(f"staged         {r['version']}   verified ok, venv built, sha256 {str(r['sha256'])[:8]}…{str(r['sha256'])[-4:]}{earlier}")
    for r in s["schedule"]:
        print(f"schedule       {r['not_before']} (entered as {r['entered'] or 'UTC'}) by {r['by']}, upgrade {r['correlation_id']}")
    u = s["updater"]
    installer = (f"installer {u['installer']}" + (f" ({u['install_method']})" if u.get("install_method") else "")) if u.get("installer") \
        else f"installer version not recorded (install marker {u['activator']})"
    if u["inbox_exists"] is None:
        print(f"updater        not readable (run as root)    {installer}, " + (f"code release {u['release']}, " if u.get("release") else "") +
              f"ocw-stage@ template {'installed' if u['stage_unit'] else 'MISSING'}")
    else:
        print(f"updater        {'ready' if u['inbox_exists'] and u['stage_unit'] and u.get('inbox_state') in (None, 'ok') else 'NOT READY'}    {installer}, "
              + (f"code release {u['release']}, " if u.get("release") else "") +
              f"ocw-stage@ template {'installed' if u['stage_unit'] else 'MISSING'}, inbox {'present' if u['inbox_exists'] and u.get('inbox_state') in (None, 'ok') else 'NOT USABLE' if u['inbox_exists'] else 'MISSING'}")
        word = u.get("inbox_state")
        if word in ocw_refresh.INBOX_PROBLEM_TEXT:
            print(f"               inbox: {ocw_refresh.INBOX_PROBLEM_TEXT[word]}. To put it right: {ocw_refresh.INBOX_FIX_TEXT[word]}")
    rf = u.get("refresh") or {}
    rs = rf.get("state") or {}
    refresh_line = (f"installer {u.get('installer') or 'not recorded'}, updater files {u.get('files_version') or 'not recorded'}, "
                    f"self-refresh {u.get('self_refresh')}")
    if u.get("files_version") and u.get("release") and u["files_version"] != u["release"]:
        refresh_line += f" (the code is release {u['release']}; the units and the command were last changed in {u['files_version']})"
    if rf.get("journal") == "unreadable":
        refresh_line += "; refresh record not readable (run as root)"
    elif rf.get("journal") == "corrupt":
        # --recover cannot use an unreadable record or a refresh folder that is not as it should be (it changes nothing and says to run the installer), so the status names the same step as the refusal
        refresh_line += ("; REFRESH RECORD UNUSABLE (the refresh folder or its record is damaged), so upgrades are paused: "
                         + ocw_refresh.INSTALLER_MESSAGE)
    elif rf.get("journal") not in (None, "none"):
        refresh_line += f"; INTERRUPTED REFRESH ({rf['journal']}): run `sudo ocw-updater refresh-updater --recover`"
    elif rs.get("state") in ("failed", "skipped"):
        refresh_line += (f"; THE LAST REFRESH WAS {rs['state'].upper()}: {rs.get('message')}. Nothing is broken, but the next upgrade that changes these files will "
                         f"ask for the installer. Fix: `sudo ocw-updater refresh-updater`; if that is refused: "
                         + ocw_refresh.installer_hint(getattr(cfg, "install_method", ""), rs.get("version") or "X.Y.Z"))
    print(f"updater files  {refresh_line}")
    eb = s["encrypted_backups"]
    if eb["state"] == "not_set_up":
        print("encrypted backups  not set up (no backup key file yet)")
    elif eb["state"] == "unreadable":
        print("encrypted backups  the backup key file cannot be read: run `sudo ocw-updater backup-key list` for the reason")
    else:
        print(f"encrypted backups  {eb['keys']} keys, the newest {eb['keep']} daily backups kept, key file version {eb['version']}, folder {eb['folder']}"
              + (f"; BACKUPS PAUSED, the folder was refused ({eb['refused']}): run `sudo ocw-updater backup-key list`" if eb["refused"] else ""))
        if eb.get("app_state"):
            sched = eb.get("schedule") or {}
            line = ("schedule on, daily %s UTC" % (sched.get("time") or "?")) if sched.get("on") else "schedule off"
            line += "; last ok %s" % (eb.get("last_ok") or "never")
            if eb.get("last_try") and eb["last_try"] != "ok":
                line += "; last try %s%s" % (eb["last_try"], (" (%s)" % eb["last_reason"]) if eb.get("last_reason") else "")
            if eb.get("backup_running"):
                line += "; a backup is running now"
            print(f"backup state       {line}")
    if "release keys" in s["needs_root"]:
        print("keys           not readable (run as root)")
    elif s["keys_error"]:
        print(f"keys           PROBLEM: {s['keys_error']}")
    else:
        rel = [f"{k['key_id']} {k['status']} (since {k['since']})" for k in s["keys"] if k["role"] == "release"]
        sb = [k["key_id"] for k in s["keys"] if k["role"] == "standby" and k["status"] == "active"]
        print(f"keys           primary {'; '.join(rel) or 'none'}; standby {', '.join(sb) or 'none'}")
    print(f"service        {cfg.backend_service}: open-file limit {s['service']['open_file_limit'] or 'unknown'} (the running service)")
    b = s["backups"]
    print("backups        " + (f"{b['count']} kept, {b['bytes'] / 2**30:.1f} GB  (never pruned automatically)" if b["bytes"] is not None
                              else "not readable (run as root)"))
    st = s["state"]
    if st:
        # A state with neither a result nor a step was written by a maintenance action (e.g. nginx-sync), not an upgrade run.
        res = st.get("result") or (f"IN PROGRESS at step {st.get('step')}" if st.get("step") else "no upgrade in progress")
        print(f"last run       {st.get('correlation_id')} {st.get('version_from')}→{st.get('version_to')} {res}"
              + (f" in {st['seconds']:.0f} s" if st.get("seconds") else "") + (f"  [{st['reason_code']}]" if st.get("reason_code") else ""))
        if st.get("reason_text"):
            print(f"               {st['reason_text']} {st.get('changed')} Next: {st.get('next_step')}")
        if st.get("result") == "failed_needs_operator":
            print(f"               AN OPERATOR IS NEEDED: {st.get('operator_reason')}")
        if st.get("correlation_id") and (st.get("result") or st.get("step")):
            print(f"               Report: sudo ocw-updater status --report {st['correlation_id']}")
        if st.get("bundle"):
            print(f"               support bundle: {st['bundle']['name']} ({st['bundle']['size'] / 1e6:.1f} MB) in {cfg.bundles}")
    fails = {v: r for v, r in (s["failures"] or {}).get("versions", {}).items() if r.get("count")}
    if fails:
        print("failures       " + ", ".join(f"{v} ({r['last_code']})" for v, r in fails.items()) + "  -> `ocw-updater clear-failure` to allow a retry")
    mp = s["maintenance_page"]
    if mp["on"]:
        print("Maintenance page: ON (since %s UTC)" % mp["since"][11:19])
        if mp["problem"]:
            print("               PROBLEM: the application answers healthy and no upgrade is running, so users still see the maintenance page. "
                  "Run `sudo ocw-updater clear-failure` to remove it.")
    else:
        print("Maintenance page: off")
    if s["needs_root"]:
        print("Some parts need root: run sudo ocw-updater status    (not readable here: " + ", ".join(s["needs_root"]) + ")")
    return EXIT_OK


# --- stage -----------------------------------------------------------------------------------------


def _drop_in_handoff(cfg, tar_path):
    """Give the operator's file to the staging step WITHOUT touching anything that account owns: root writes fresh copies
    into the root-owned handoff directory (exclusive create, no links followed, group-readable by the staging account)
    and the staging step copies them from there."""
    base = os.path.basename(tar_path)
    m = re.match(r"^ocw-(\d+\.\d+\.\d+)\.tar\.gz$", base)
    if not m:
        raise act.StepFailed("name_mismatch", f"{base} must keep its original name ocw-X.Y.Z.tar.gz")
    sig = tar_path + ".minisig"
    if not os.path.exists(sig):
        raise act.StepFailed("signature_invalid", f"{sig} is missing: bring the .minisig file next to the tarball")
    gid = _stage_gid(cfg)
    os.makedirs(cfg.handoff, mode=0o750, exist_ok=True)
    if os.geteuid() == 0:  # this directory is root's: it is created and fixed by install.sh; correct it if someone loosened it
        os.chown(cfg.handoff, 0, gid if gid is not None else 0)
        os.chmod(cfg.handoff, 0o750)
    for src in (tar_path, sig):
        dst = os.path.join(cfg.handoff, os.path.basename(src))
        act.safe_copy(src, dst, 0o640, 0 if gid is not None and os.geteuid() == 0 else None, gid)
    return m.group(1)


def _stage_gid(cfg):
    import pwd
    try:
        return pwd.getpwnam(cfg.stage_user).pw_gid
    except KeyError:
        return None


def _clear_handoff(cfg, version):
    for n in (f"ocw-{version}.tar.gz", f"ocw-{version}.tar.gz.minisig"):
        try:
            os.unlink(os.path.join(cfg.handoff, n))
        except OSError:
            pass


def _hand_off_addons(cfg, tar_path, version):
    """Air-gapped carry-over: add-on packages named for this version that sit next to the release file are handed to staging too, for
    the add-ons that are installed here (the same copy rules as the release file; the staging step re-verifies them and root verifies
    them again before installing)."""
    handed = []
    for name in ocw_addon.installed_names(cfg.opt):
        base = os.path.join(os.path.dirname(os.path.abspath(tar_path)), ocw_addon.package_file_name(name, version))
        if not (os.path.isfile(base) and os.path.isfile(base + ".minisig")):
            continue
        gid = _stage_gid(cfg)
        os.makedirs(cfg.handoff, mode=0o750, exist_ok=True)
        for src in (base, base + ".minisig"):
            act.safe_copy(src, os.path.join(cfg.handoff, os.path.basename(src)), 0o640, 0 if gid is not None and os.geteuid() == 0 else None, gid)
        handed.append(name)
    return handed


def _clear_addon_handoff(cfg, version):
    for name in ocw_addon.ADDONS:
        for n in (ocw_addon.package_file_name(name, version), ocw_addon.package_file_name(name, version) + ".minisig"):
            try:
                os.unlink(os.path.join(cfg.handoff, n))
            except OSError:
                pass


def _refresh_blocks(cfg):
    """apply and stage stop while an interrupted or unreadable refresh is not dealt with; everything else keeps working."""
    why = ocw_refresh.blocks_apply(cfg)
    if why:
        print(why, file=sys.stderr)
    return bool(why)


def cmd_stage(a, cfg, host):
    if not _need_root(cfg):
        return EXIT_REFUSED
    if _refresh_blocks(cfg):
        return EXIT_REFUSED
    cid = "upg-" + uuid.uuid4().hex[:8]
    act._cid[0] = cid
    target = a.target
    trust = ocw_trust.load_trust(cfg.trust_path)
    installed = act.installed_version(cfg)
    try:
        if re.match(r"^\d+\.\d+\.\d+$", target):
            version = target
            ok, out = host.start(f"ocw-stage@{version}.service")
            err = act.read_json(os.path.join(cfg.artifacts, f"{version}.stage-error.json"))
            if not ok:
                raise act.StepFailed((err or {}).get("code", "stage_failed"), (err or {}).get("message") or out[-300:])
        else:
            if not os.path.isfile(target):
                raise act.StepFailed("not_staged", f"{target} does not exist")
            tar = os.path.abspath(target)
            checked = ocw_trust.verify_release(tar, tar + ".minisig", trust, installed)  # root's own check first
            version = checked["version"]
            _drop_in_handoff(cfg, tar)
            _hand_off_addons(cfg, tar, version)
            try:
                ok, out = host.start(f"ocw-stage@{version}.service")
            finally:
                _clear_handoff(cfg, version)
                _clear_addon_handoff(cfg, version)
            err = act.read_json(os.path.join(cfg.artifacts, f"{version}.stage-error.json"))
            if not ok:
                raise act.StepFailed((err or {}).get("code", "stage_failed"), (err or {}).get("message") or out[-300:])
    except (act.StepFailed, ocw_trust.TrustError) as exc:
        code = getattr(exc, "code", "stage_failed")
        _audit(cfg, host, "upgrade.verify_failed", {"correlation_id": cid, "reason_code": code, "message": str(exc)[:300], "via": "cli"})
        print(f"refused: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    marker = act.read_json(os.path.join(cfg.staging, version, ".staged"), {}) or {}
    _audit(cfg, host, "upgrade.staged", {"correlation_id": cid, "version": version, "sha256": marker.get("sha256"),
                                        "signed_by": marker.get("key_id"), "via": "cli"})
    print(f"staged {version}: signature verified, venv built, sha256 {str(marker.get('sha256'))[:8]}…")
    print(f"next: ocw-updater apply {version}")
    return EXIT_OK


# --- add-ons (5.62.0) -------------------------------------------------------------------------------------


def _addon_status_rows(cfg):
    core = act.installed_version(cfg)
    rows = []
    for name in sorted(ocw_addon.ADDONS):
        versions = ocw_addon.installed_versions(cfg.opt, name)
        signed_by = None
        if core in versions:
            try:
                sig = os.path.join(ocw_addon.addons_dir(cfg.opt), name, core, ocw_addon.SIGNED_DIR, ocw_addon.package_file_name(name, core) + ".minisig")
                with open(sig, encoding="utf-8") as fh:
                    signed_by = ocw_trust.parse_signature(fh.read(20000))["key_id"]
            except (OSError, ocw_trust.TrustError):
                signed_by = None
        rows.append({"name": name, "installed_versions": versions, "for_installed_release": core in versions, "installed_release": core,
                     "signed_by": signed_by})
    return rows


def cmd_addon(a, cfg, host):
    if a.addon_cmd == "status":
        rows = _addon_status_rows(cfg)
        if getattr(a, "json", False):
            print(json.dumps({"addons": rows}))
            return EXIT_OK
        for r in rows:
            if not r["installed_versions"]:
                print(f"{r['name']}: not installed (this server can only read from OPA and Okta)")
            elif r["for_installed_release"]:
                print(f"{r['name']}: installed for {r['installed_release']}, signed with key {r['signed_by'] or 'unknown'}. "
                      "Turn it on or off in Settings > Add-ons.")
            else:
                print(f"{r['name']}: installed for {', '.join(r['installed_versions'])}, but this server runs {r['installed_release']}: "
                      f"it will not load. Run `sudo ocw-updater addon install {r['name']}`.")
        return EXIT_OK
    if not _need_root(cfg):
        return EXIT_REFUSED
    name = a.name
    cid = "add-" + uuid.uuid4().hex[:8]
    act._cid[0] = cid
    if name not in ocw_addon.ADDONS:
        print(f"refused: '{name}' is not an add-on this version knows (known: {', '.join(sorted(ocw_addon.ADDONS))}).", file=sys.stderr)
        return EXIT_REFUSED
    if a.addon_cmd == "uninstall":
        versions = ocw_addon.installed_versions(cfg.opt, name)
        if not versions:
            print(f"{name} is not installed.")
            return EXIT_OK
        if not _confirm(a, f"This removes the {name} add-on's code from this server. Everything it created in OPA and Okta, and its audit log\n"
                           f"entries, stay. Type the name to continue ({name}): ", name):
            print("not confirmed; nothing removed.", file=sys.stderr)
            return EXIT_REFUSED
        try:
            removed = ocw_addon.remove_all(cfg.opt, name)
        except (ocw_addon.AddonError, OSError) as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return EXIT_REFUSED
        uid, gid = cfg.ids()
        try:
            off = ocw_addon.mark_disabled(cfg.data, name, uid, gid)
        except Exception:                                  # never lets a hostile settings file stop the audit entry below
            off = "error"
        _audit(cfg, host, "addon.uninstalled", {"correlation_id": cid, "name": name, "versions": removed, "via": "cli", "turned_off": off})
        off = off == "ok"
        print(f"removed {name} ({', '.join(removed)}).")
        print("The running service notices the folder is gone on its next request: the add-on's routes answer 'not found' and Settings says it is "
              "not installed, with no restart." + ("" if off else " (Its setting could not be changed from here; Settings shows it as removed.)"))
        print("Its write credential is kept in the application's credential store: remove it under Settings > Add-ons first, or it stays there "
              "until the add-on is installed again and removed.")
        return EXIT_OK
    # install
    installed = act.installed_version(cfg)
    if not installed:
        print("refused: cannot read the installed version.", file=sys.stderr)
        return EXIT_REFUSED
    import shutil
    import tempfile
    base = ocw_addon.addons_dir(cfg.opt)
    try:
        ocw_addon._require_dir(base)
        work = tempfile.mkdtemp(prefix=".dl-", dir=base)
        os.chmod(work, 0o700)
    except (ocw_addon.AddonError, OSError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    try:
        trust = ocw_trust.load_trust(cfg.trust_path)
        if a.from_file:
            tar, sig, source = a.from_file, a.from_file + ".minisig", "file"
        else:
            tar, sig = ocw_addon.download(name, installed, work, os.environ.get("OPA_RELEASE_BASE_URL") if act.env_overrides_allowed() else None)
            source = "download"
        info = ocw_addon.install_from_files(cfg.opt, trust, name, tar, sig, installed)
    except (ocw_addon.AddonError, ocw_trust.TrustError) as exc:
        code = getattr(exc, "code", "bad_release")
        _audit(cfg, host, "addon.refused", {"correlation_id": cid, "name": name, "reason_code": code, "message": str(exc)[:300], "via": "cli",
                                            "when": "install"})
        print(f"refused: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    finally:
        shutil.rmtree(work, ignore_errors=True)
    _audit(cfg, host, "addon.installed", {"correlation_id": cid, "name": name, "version": info["version"], "sha256": info["sha256"],
                                          "signed_by": info["key_id"], "source": source, "via": "cli"})
    print(f"installed {name} {info['version']}: signature verified (key {info['key_id']}), {len(info['manifest']['files'])} files, sha256 {info['sha256'][:8]}...")
    print("next: turn it on in Settings > Add-ons (an administrator, with MFA).")
    return EXIT_OK


# --- apply / cancel -------------------------------------------------------------------------------------


def _archive_bytes(cfg):
    """The archive's size from its directory entry (a stat: the file is never opened here)."""
    try:
        return os.lstat(cfg.db_path()).st_size
    except OSError:
        return None


BACKUP_SECONDS_PER_GB = 80   # the guide's figure: about 2 minutes for every 1.5 GB of archive


def _downtime_text(manifest, db_bytes):
    """The downtime to expect, with the backup in it: the maintenance page is up from the start of the backup."""
    restart = int(manifest.get("downtime_estimate_seconds") or 60)
    if not db_bytes or db_bytes <= 0:
        return f"~{restart} s downtime for the switch and the restart, plus the backup (about 2 minutes for every 1.5 GB of archive)."
    backup = int(-(-db_bytes * BACKUP_SECONDS_PER_GB // 1_000_000_000))
    total = restart + backup
    shown = f"~{total} s" if total < 90 else f"about {round(total / 60)} min"
    return (f"{shown} downtime: ~{backup} s for the backup (estimated from the archive's size, {db_bytes / 1e9:.1f} GB) and ~{restart} s for the switch "
            "and the restart. A slow disk takes longer.")


def _summary_line(manifest, installed, version, schema_now=None, db_bytes=None):
    migs = [m for m in (manifest.get("migrations") or []) if schema_now is None or m.get("version", 0) > schema_now]
    parts = f"This upgrades {installed} → {version}"
    if migs:
        names = [str(m.get("version")) for m in migs]
        unsafe = [str(m.get("version")) for m in migs if m.get("rollback_safe") is False]
        parts += f", applies migration{'s' if len(names) > 1 else ''} {' and '.join(names)}"
        if unsafe:
            parts += f" ({', '.join(unsafe)} {'is' if len(unsafe) == 1 else 'are'} NOT rollback-safe)"
    return parts + ". Expect " + _downtime_text(manifest, db_bytes)


def _local_to_utc(text, tz):
    import calendar
    from datetime import datetime
    try:
        naive = datetime.strptime(text, "%Y-%m-%d %H:%M")
    except ValueError:
        naive = datetime.strptime(text, "%Y-%m-%dT%H:%M")
    if tz and tz.upper() != "UTC":
        try:
            from zoneinfo import ZoneInfo
            naive = naive.replace(tzinfo=ZoneInfo(tz))
            return act.iso(naive.timestamp()), f"{tz} {naive.strftime('%H:%M')}"
        except Exception:  # noqa: BLE001
            raise act.StepFailed("request_invalid", f"unknown time zone {tz!r}")
    return act.iso(calendar.timegm(naive.timetuple())), "UTC"


def _confirm(a, prompt, expected):
    if getattr(a, "confirm_text", None) == expected:
        return True
    try:
        typed = input(prompt)
    except EOFError:
        return False
    return typed.strip() == expected


def _stdin_is_tty():
    return sys.stdin.isatty()


def _confirm_from_terminal(prompt, expected):
    """C6 (R1 L5): adding or removing a backup key is typed by a person at a terminal. `--confirm-text` and piped input are not accepted
    (R2 MH1: no environment variable relaxes this; tests replace `_stdin_is_tty`)."""
    if not _stdin_is_tty():
        print("refused: this needs you to type %s at a terminal. Run the command in an interactive session." % expected, file=sys.stderr)
        return False
    try:
        typed = input(prompt)
    except EOFError:
        return False
    return typed.strip() == expected


def cmd_refresh_apply(a, cfg, host):
    """What ocw-refresh.service runs (no arguments): recover an interrupted refresh, or apply the plan the upgrade run left. Writes its outcome to
    result.json for the caller, whatever happens. It writes only inside the refresh folder, the unit directory and the bin directory."""
    if not _need_root(cfg):
        return EXIT_REFUSED
    try:
        fd = ocw_refresh.take_refresh_lock(cfg)
    except (ocw_refresh.RefreshError, OSError) as exc:
        print(f"the refresh folder is not usable: {getattr(exc, 'message', None) or getattr(exc, 'strerror', None) or exc}", file=sys.stderr)
        return EXIT_REFUSED
    if fd is None:
        print("another refresh is running", file=sys.stderr)
        return 75
    ok, code, msg, run_id, plan = False, "internal_error", "the refresh did not finish", None, None
    try:
        try:
            state = ocw_refresh.journal_state(cfg)
            if state == "corrupt":
                msg = "The record of an interrupted refresh cannot be used; nothing was changed. " + ocw_refresh.INSTALLER_MESSAGE.capitalize() + "."
                ocw_refresh.write_result(cfg, False, "corrupt", msg)
                print(msg, file=sys.stderr)
                return EXIT_REFUSED
            if state in ("applying", "committed"):
                what = ocw_refresh.recover(cfg, host)
                print(f"interrupted refresh: {what}")
                return EXIT_OK if what != "undo_failed" else EXIT_REFUSED
            try:
                plan = ocw_refresh.read_json_file(ocw_refresh.plan_path(cfg))
            except ocw_refresh.RefreshError:
                plan = None
            run_id = (plan or {}).get("run_id")
            ok, code, msg = ocw_refresh.apply_plan(cfg, host)
        except ocw_refresh.RefreshError as exc:
            ok, code, msg = False, exc.code, exc.message
        except Exception as exc:  # noqa: BLE001 - always leave a result the caller can read
            ok, code, msg = False, "internal_error", f"{type(exc).__name__}"
        try:
            ocw_refresh.write_result(cfg, ok, code, msg, run_id=run_id, version=(plan or {}).get("version"), verify=ocw_refresh.LAST.get("verify"))
        except Exception:  # noqa: BLE001
            pass
        print(msg, file=sys.stdout if ok else sys.stderr)
        return EXIT_OK if ok else EXIT_REFUSED
    finally:
        os.close(fd)


def cmd_refresh_updater(a, cfg, host):
    """The command, then the readiness record for the application (5.72.0, H9); a record that cannot be written never changes the command's result."""
    rc = _refresh_updater(a, cfg, host)
    if os.geteuid() == 0 or cfg.fast:
        ocw_refresh.write_ready(cfg, host, log=act.log)
    return rc


def _refresh_updater(a, cfg, host):
    """The one-command repair: --recover puts everything back after an interrupted refresh; without it, refresh the updater's own units and command
    from the INSTALLED release (its signed file is verified again, every file checked against its signed list, then the same checks and the same
    apply as at the end of an upgrade). Runs outside the upgrade sandbox, so it applies directly; needs no helper unit."""
    if not _need_root(cfg):
        return EXIT_REFUSED
    ufd = act.take_lock(cfg)
    if ufd is None:
        print("An upgrade is running; run this again when it has finished.", file=sys.stderr)
        return EXIT_REFUSED
    try:
        try:
            rfd = ocw_refresh.take_refresh_lock(cfg)
        except (ocw_refresh.RefreshError, OSError):
            print(ocw_refresh.blocks_apply(cfg) or "The updater's refresh folder is not usable.", file=sys.stderr)
            return EXIT_OPERATOR
        if rfd is None:
            print("Another refresh is running.", file=sys.stderr)
            return EXIT_REFUSED
        try:
            if a.recover:
                state = ocw_refresh.journal_state(cfg)
                if state == "none":
                    if ocw_refresh.clear_orphan_state(cfg):
                        _audit(cfg, host, "upgrade.step", {"step": "updater_refresh_record_cleared", "detail": "no record of the interrupted refresh was found; the state note was replaced and the files were not checked", "via": "cli"})
                        print("Nothing to recover: no record of an interrupted refresh was found (the installer can remove it). The page still said "
                              "the refresh did not finish, so that note was replaced; the updater's files were not checked. Run "
                              "`sudo ocw-updater refresh-updater` to check and refresh them.")
                        return EXIT_OK
                    print("Nothing to recover: no refresh was interrupted.")
                    return EXIT_OK
                what = ocw_refresh.recover(cfg, host)
                if what == "corrupt":
                    print("The record of the interrupted refresh cannot be used, so this command changed nothing. Some of the updater's own files can be "
                          "partly replaced. One step: " + ocw_refresh.INSTALLER_MESSAGE + ".", file=sys.stderr)
                    return EXIT_OPERATOR
                ocw_refresh.note_recovery(cfg, what)
                result = ocw_refresh.read_json_file(ocw_refresh.result_path(cfg)) or {}
                _audit(cfg, host, "upgrade.step", {"step": "updater_refresh_recovered", "result": what, "detail": str(result.get("message") or "")[:300], "via": "cli"})
                if what == "undo_failed":
                    print(result.get("message") or "The undo did not finish; the record was kept.", file=sys.stderr)
                    return EXIT_OPERATOR
                print(result.get("message") if what == "undone" else "The refresh had finished; leftovers were removed.")
                return EXIT_OK
            why = ocw_refresh.blocks_apply(cfg)
            if why:
                print(why, file=sys.stderr)
                return EXIT_REFUSED
            if cfg.self_refresh != "on":
                print("The updater's own refresh is switched off here (`self_refresh` in config.json); run the installer instead, or `sudo server/install.sh "
                      "--self-refresh` to switch it on.", file=sys.stderr)
                return EXIT_REFUSED
            ver = act.installed_version(cfg)
            if not ver:
                print("No release is installed.", file=sys.stderr)
                return EXIT_REFUSED
            tar = os.path.join(cfg.artifacts, f"ocw-{ver}.tar.gz")
            if not (os.path.isfile(tar) and os.path.isfile(tar + ".minisig")):
                print(f"The signed release file for {ver} is no longer on this server, so its files cannot be checked. Run `sudo server/install.sh "
                      "--refresh-updater` from the unpacked release folder (or `sudo bash get-ocw.sh --refresh-updater --version " + ver + "`).", file=sys.stderr)
                return EXIT_REFUSED
            try:   # the staging account can write that folder: verify a private copy that is read once, as the upgrade does
                priv_tar, priv_sig = act.Updater(cfg, host).snapshot_artifact(tar)
                info = ocw_trust.verify_release(priv_tar, priv_sig, ocw_trust.load_trust(cfg.trust_path), None, expect_version=ver)
            except ocw_trust.TrustError as exc:
                print(f"The signed release file did not verify: {exc}", file=sys.stderr)
                return EXIT_REFUSED
            files = info["manifest"].get("files") or {}
            sources = {}
            root = os.path.join(cfg.releases, ver)
            try:
                for src in [ocw_refresh.WRAPPER_SOURCE] + ["server/" + n for n in ocw_refresh.UNIT_NAMES]:
                    data = ocw_refresh.read_plain(os.path.join(root, src), ocw_refresh.MAX_UNIT_BYTES)
                    if data is None or files.get(src) != ocw_refresh.sha(data):
                        raise ocw_refresh.RefreshError("hash_mismatch", f"{src} does not match the signed file list")
                    sources[src] = data
                plan = ocw_refresh.build_plan(cfg, sources, ver, key_id=info.get("key_id"), run_id="cli")
                ocw_refresh.remove_quietly(ocw_refresh.plan_path(cfg))
                ocw_refresh.write_plan(cfg, plan)
                ok, code, msg = ocw_refresh.apply_plan(cfg, host, expect_run_id="cli")
                if ok:
                    ocw_refresh.set_files_version(cfg, ver)      # the helper unit cannot write config.json: the caller records it
            except ocw_refresh.RefreshError as exc:
                ok, code, msg = False, exc.code, exc.message
                ocw_refresh.remove_plan(cfg)
            ocw_refresh.write_result(cfg, ok, code, msg, version=ver)
            if ok:
                ocw_refresh.write_state(cfg, "ok", "refreshed", msg, ver)
                _audit(cfg, host, "upgrade.step", {"step": "updater_refresh", "detail": msg, "version_to": ver, "via": "cli"})
                print(f"Refreshed the updater's own files from release {ver}: {msg}.")
                return EXIT_OK
            ocw_refresh.write_state(cfg, "failed", code, msg, ver, command="sudo server/install.sh --refresh-updater")
            _audit(cfg, host, "upgrade.step", {"step": "updater_refresh_skipped", "detail": f"{code}: {msg}", "version_to": ver, "via": "cli"})
            print(f"Not refreshed: {msg}. Nothing was changed. Run `sudo server/install.sh --refresh-updater` from the release folder.", file=sys.stderr)
            return EXIT_REFUSED
        finally:
            os.close(rfd)
    finally:
        os.close(ufd)


def cmd_apply(a, cfg, host):
    if not _need_root(cfg):
        return EXIT_REFUSED
    if _refresh_blocks(cfg):
        return EXIT_REFUSED
    version = a.version
    installed = act.installed_version(cfg)
    artifact = os.path.join(cfg.artifacts, f"ocw-{version}.tar.gz")
    staged_ok = os.path.isfile(os.path.join(cfg.staging, version, ".staged")) and os.path.exists(artifact)
    if not staged_ok:
        _say(a, f"{version} is not staged yet: staging it now (verify, unpack, build the environment)...")
        s = argparse.Namespace(target=version, json=a.json)
        rc = cmd_stage(s, cfg, host)
        if rc != EXIT_OK:
            return rc
    try:
        info = ocw_trust.verify_release(artifact, artifact + ".minisig", ocw_trust.load_trust(cfg.trust_path), installed, expect_version=version)
    except ocw_trust.TrustError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    snap = host.db_tool(["snapshot", cfg.db_path()])
    _say(a, _summary_line(info["manifest"], installed, version, snap.get("schema_version") if snap.get("ok") else None, _archive_bytes(cfg)))
    if not _confirm(a, "Type the version to confirm: ", version):
        print("not confirmed; nothing was changed.", file=sys.stderr)
        return EXIT_REFUSED
    cid = "upg-" + uuid.uuid4().hex[:8]
    now = host.now()
    req = {"schema": 1, "action": "apply", "correlation_id": cid, "version": version, "sha256": info["sha256"], "action_id": None,
           "requested_at": act.iso(now), "not_before": None, "origin": "cli", "actor": _actor(), "trigger_kind": "cli"}
    if a.at:
        when, entered = _local_to_utc(a.at, a.tz)
        req.update(not_before=when, entered=entered, trigger_kind="schedule " + when)
        os.makedirs(cfg.schedule, exist_ok=True)
        os.chmod(cfg.schedule, 0o700)
        act.write_json_atomic(os.path.join(cfg.schedule, f"{cid}.json"), req, 0o600)
        _audit(cfg, host, "upgrade.scheduled", {"correlation_id": cid, "version": version, "sha256": info["sha256"], "when_utc": when,
                                               "entered": entered, "via": "cli"})
        host.systemctl("enable", "--now", "ocw-upgrade-due.timer")
        print(f"staged {version} (already verified)  →  scheduled for {when} ({entered})")
        return EXIT_OK
    _audit(cfg, host, "upgrade.requested", {"correlation_id": cid, "version": version, "sha256": info["sha256"], "via": "cli",
                                           "acknowledged": ["rollback is code-only"]})
    try:
        _write_request(cfg, cid, req)
    except (OSError, act.StepFailed) as exc:
        print(f"refused: cannot write the request into the inbox: {getattr(exc, 'strerror', None) or exc} (run server/install.sh)", file=sys.stderr)
        return EXIT_REFUSED
    _wake_updater(cfg, host)
    return follow(a, cfg, host, cid)


def _write_request(cfg, cid, req):
    """Put the request file into the application-owned inbox without trusting it: each directory on the way is opened without
    following a link (relative to the one before), its owner is checked, the file gets a random temporary name created
    exclusively, and is renamed into place within that directory."""
    import secrets
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    uid, _gid = cfg.ids()
    allowed = {0, os.geteuid()} | ({uid} if uid is not None else set())
    rel = os.path.relpath(cfg.requests, cfg.upgrade).split(os.sep)
    fd = os.open(cfg.upgrade, flags)
    try:
        for part in rel:
            nxt = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = nxt
        if os.fstat(fd).st_uid not in allowed:
            raise act.StepFailed("request_invalid", "the request inbox belongs to an unexpected account; refusing to write into it")
        data = (json.dumps(req, indent=2, sort_keys=True, default=str)).encode("utf-8")
        tmp = f".{cid}.{secrets.token_hex(6)}.tmp"
        ffd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=fd)
        with os.fdopen(ffd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.rename(tmp, f"{cid}.json", src_dir_fd=fd, dst_dir_fd=fd)
        os.fsync(fd)
    finally:
        os.close(fd)


def history_entry(cfg, cid):
    """This run's record in history.jsonl (written when a run ends), or None. Never raises."""
    try:
        data = act.read_tail(cfg.history_path, 2 * 1024 * 1024)
    except (OSError, ValueError):
        return None
    for line in reversed(data.decode("utf-8", "replace").splitlines()):
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict) and rec.get("correlation_id") == cid:
            return rec
    return None


def _request_consumed(cfg, cid):
    """True once the updater has taken this request's file out of the inbox (it moves it to requests-done/)."""
    try:
        return any(n.startswith(cid + ".") for n in os.listdir(cfg.done))
    except OSError:
        return False


def finish_from_history(a, cfg, rec):
    """The live state moved on to another request before this command saw its own result: report the result recorded in the history."""
    res = rec.get("result")
    what = f"{rec.get('version_from')} to {rec.get('version_to')}"
    print()
    if getattr(a, "json", False):
        print(json.dumps(rec, indent=2, default=str))
    elif res == "completed":
        print(f"✓ completed in {float(rec.get('seconds') or 0):.0f} s ({what}). Another request started before this command saw the end, so this is from the history.")
    elif res == "rolled_back":
        print(f"Rolled back ({what}): {rec.get('reason_text') or rec.get('reason_code')}. Another request started before this command saw the end, so this is from the history. "
              f"Details: `sudo ocw-updater status --report {rec.get('correlation_id')}`")
    elif res == "failed":
        print(f"Refused or failed before anything was switched ({what}): {rec.get('reason_text') or rec.get('reason_code')} (reason code {rec.get('reason_code')}). "
              f"Another request started before this command saw the end, so this is from the history.")
    else:
        print(f"This run ended as {res} ({what}). An operator must act: run `sudo ocw-updater status --report {rec.get('correlation_id')}`.")
    return {"completed": EXIT_OK, "rolled_back": EXIT_ROLLED_BACK, "failed": EXIT_REFUSED}.get(res, EXIT_OPERATOR)


def _wake_updater(cfg, host):
    """Start the service that takes the request. A service or path unit that systemd stopped for starting too often is reset first: without that
    the start is refused and nothing ever takes the request (found by a real rollback, 5.72.0)."""
    host.systemctl("reset-failed", "ocw-upgrade.service")
    ocw_refresh.repair_units(cfg, host, log=act.log)
    host.systemctl("start", "--no-block", "ocw-upgrade.service")


UNCLAIMED_REPAIR_S = 15      # a request nobody has taken for this long, with the service idle: try the repair once
UNCLAIMED_GIVE_UP_S = 120    # and after this long: say what is wrong and stop waiting


def follow(a, cfg, host, cid):
    """Print state.json steps until this correlation id reaches a result. If the updater stops without one (killed, power
    loss) say so instead of waiting for hours: it resumes by itself at boot, or by starting ocw-upgrade.service. If the live state
    has moved on to another request (a second request started first), the result is read from history.jsonl; if it is recorded
    nowhere and the updater is idle, say the request was superseded."""
    printed = set()
    other = waited = idle = 0
    unclaimed, repaired = 0, False
    limit = 3 * 3600
    last_seen = None
    while waited < limit:
        rej = act.read_json(os.path.join(cfg.rejections, f"{cid}.json"))
        if rej:
            print(f"refused: {rej['message']} ({rej['code']})", file=sys.stderr)
            return EXIT_REFUSED
        st = act.read_json(cfg.state_path)
        if st and st.get("correlation_id") == cid:
            for d in st.get("steps_done", []):
                if d["step"] not in printed:
                    printed.add(d["step"])
                    token = STEP_TOKENS.get(d["step"], lambda x: d["step"])(d)
                    if token and not getattr(a, "json", False):
                        print(f"✓ {token}", end="   ", flush=True)
            res = st.get("result")
            if res and not st.get("settling"):   # the updater is still writing the report and the support bundle
                return finish_report(a, cfg, st)
            if st.get("updated_at") == last_seen and host.unit_prop("ocw-upgrade.service", "ActiveState") not in ("active", "activating", "reloading"):
                idle += 1
            else:
                idle = 0
            last_seen = st.get("updated_at")
            if idle >= 20:
                print("The updater stopped before finishing (this upgrade is mid-way). It resumes by itself when the server boots, or now with:\n"
                      "  sudo systemctl start ocw-upgrade.service\nThen check `ocw-updater status`.", file=sys.stderr)
                return EXIT_OPERATOR
        else:
            # not this request's state: it has ended and another request replaced the live state, or it has not started yet
            rec = history_entry(cfg, cid)
            if rec and rec.get("result"):
                return finish_from_history(a, cfg, rec)
            if _request_consumed(cfg, cid) and host.unit_prop("ocw-upgrade.service", "ActiveState") not in ("active", "activating", "reloading"):
                other += 1
                if other >= 10:
                    print("superseded by another request: this request was taken by the updater, but no result for it was recorded and the updater is idle. "
                          "Check `sudo ocw-updater status` and `sudo ocw-updater status --report`.", file=sys.stderr)
                    return EXIT_OPERATOR
            else:
                other = 0
            # Nothing has taken this request and the service is idle: the updater's watcher may have stopped (systemd's start limit). Try the repair
            # once, then say what is wrong instead of waiting for hours. While the service is busy with an earlier request this does not count.
            if not _request_consumed(cfg, cid) and host.unit_prop("ocw-upgrade.service", "ActiveState") not in ("active", "activating", "reloading"):
                unclaimed += 1
                if unclaimed >= UNCLAIMED_REPAIR_S and not repaired:
                    repaired = True
                    _wake_updater(cfg, host)
                if unclaimed >= UNCLAIMED_GIVE_UP_S:
                    # P4 S-M8: a request the command gave up on is withdrawn, so it cannot start an upgrade hours later with nobody watching
                    took = "The updater took the request while this command was giving up: check `sudo ocw-updater status`."
                    try:
                        os.unlink(os.path.join(cfg.requests, f"{cid}.json"))
                        withdrawn = "The request was withdrawn: nothing will start by itself. Run the command again after the watcher is started."
                        # P4b (L3): the updater can read the file an instant before it is removed; look once more before saying nothing will start
                        host.sleep(1)
                        if _request_consumed(cfg, cid) or host.unit_prop("ocw-upgrade.service", "ActiveState") in ("active", "activating", "reloading"):
                            withdrawn = took
                    except FileNotFoundError:
                        withdrawn = took
                    except OSError:
                        withdrawn = "The request could not be withdrawn and stays in the inbox: it is taken once the updater runs, within 24 hours."
                    print("The updater has not picked up this request in %d seconds. Its watcher unit is not taking requests (systemd stops a unit that starts too often). "
                          "Run:\n  sudo systemctl reset-failed ocw-upgrade.path ocw-upgrade.service && sudo systemctl start ocw-upgrade.path\n"
                          "then `sudo ocw-updater status`. %s" % (unclaimed, withdrawn), file=sys.stderr)
                    return EXIT_OPERATOR
            else:
                unclaimed = 0
        host.sleep(1)
        waited += 1
        if cfg.fast:
            break
    print("still running; follow it with `ocw-updater status`", file=sys.stderr)
    return EXIT_OK


def finish_report(a, cfg, st):
    res = st["result"]
    if getattr(a, "json", False):
        print(json.dumps(st, indent=2, default=str))
    elif res == "completed":
        print(f"✓ completed in {st.get('seconds', 0):.0f} s")
        print(f"audit: upgrade.started … upgrade.completed  correlation={st['correlation_id']}")
    elif res == "rolled_back":
        print()
        if st.get("reason_text"):
            print(f"Rolled back to {st.get('rolled_back_to')}: {st['reason_text']} {st.get('changed')} Next: {st.get('next_step')} "
                  f"(reason code {st.get('reason_code')}; audit: upgrade.rolled_back)")
        else:  # a run recorded by an earlier release
            print(f"rolled back to {st.get('rolled_back_to')}  (reason {st.get('reason_code')}; audit: upgrade.rolled_back)")
        b = st.get("bundle")
        print(f"support bundle: {b['name'] if b else 'not created'}  (in {cfg.bundles}; download it from the Audit Log entry too)")
    elif res == "failed":
        if st.get("reason_text"):
            print(f"Refused before anything was switched: {st['reason_text']} Next: {st.get('next_step')} (reason code {st.get('reason_code')})")
            if st.get("error"):
                print(f"Detail: {st['error']}")
        else:  # a run recorded by an earlier release
            print(f"failed before anything was switched: {st.get('reason_code')} — {st.get('error')}")
    else:
        print(f"FAILED and could not be rolled back automatically: {st.get('operator_reason')}")
        print("An operator must act: run `sudo ocw-updater status --report` to see what happened and what to do.")
    return {"completed": EXIT_OK, "rolled_back": EXIT_ROLLED_BACK, "failed": EXIT_REFUSED}.get(res, EXIT_OPERATOR)


def cmd_cancel(a, cfg, host):
    if not _need_root(cfg):
        return EXIT_REFUSED
    n = 0
    try:
        for f in os.listdir(cfg.schedule):
            r = act.read_json(os.path.join(cfg.schedule, f), {}) or {}
            os.unlink(os.path.join(cfg.schedule, f))
            n += 1
            _audit(cfg, host, "upgrade.cancelled", {"correlation_id": r.get("correlation_id"), "version": r.get("version"), "via": "cli"})
            print(f"cancelled schedule {r.get('correlation_id')} (actor={_actor()}); staged files kept")
    except OSError:
        pass
    if not n:
        print("nothing is scheduled")
    host.systemctl("disable", "--now", "ocw-upgrade-due.timer")
    return EXIT_OK


# --- rollback / restore / bundle / clear-failure -----------------------------------------------------------------


def _locked(cfg, fn):
    fd = act.take_lock(cfg)
    if fd is None:
        print("refused: another upgrade action is running (in_flight)", file=sys.stderr)
        return EXIT_REFUSED
    try:
        return fn()
    finally:
        os.close(fd)


def cmd_rollback(a, cfg, host):
    if not _need_root(cfg):
        return EXIT_REFUSED
    cur, prev = act.installed_version(cfg), act.link_version(cfg.previous)
    st = act.read_json(cfg.state_path) or {}
    if not prev or prev == cur:
        print("refused: there is no previous release to roll back to.", file=sys.stderr)
        return EXIT_REFUSED
    if prev in act.UNSAFE_VERSIONS:
        print("refused: " + act.UNSAFE_WHY % prev, file=sys.stderr)
        return EXIT_REFUSED
    done = act.parse_iso(st.get("updated_at"))
    if st.get("result") == "completed" and done and host.now() - done > 24 * 3600:
        print("refused: the 24-hour rollback window after the last upgrade has passed. Use `apply` with a fixed release.", file=sys.stderr)
        return EXIT_REFUSED
    schema = st.get("schema_after")
    print(f"current {cur} → previous {prev}. Schema stays at {schema if schema is not None else 'its current version'}"
          " (a code rollback never touches data). Data is not touched.")
    if not _confirm(a, "Type ROLLBACK to confirm: ", "ROLLBACK"):
        print("not confirmed; nothing was changed.", file=sys.stderr)
        return EXIT_REFUSED

    def go():
        up = _updater(cfg, host)
        try:
            res = up.rollback_action(_actor())
        except act.StepFailed as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return EXIT_REFUSED
        print(f"✓ switched  ✓ restarted  → {res.replace('_', ' ')} to {prev}" if res == "rolled_back" else f"FAILED: {res}")
        return EXIT_OK if res == "rolled_back" else EXIT_OPERATOR
    rc = _locked(cfg, go)
    # The app restarted inside the lock and asked for a storage check while the command held it: the watcher units may have hit systemd's start
    # limit meanwhile. Put them back now that the lock is free (5.72.0, found by a real rollback).
    host.systemctl("reset-failed", "ocw-upgrade.service")
    ocw_refresh.repair_units(cfg, host, log=act.log)
    return rc


def cmd_restore(a, cfg, host):
    if not _need_root(cfg):
        return EXIT_REFUSED
    if a.confirm != "RESTORE":
        print("refused: pass --confirm RESTORE. This replaces the archive with the copy taken before the last upgrade; every event "
              "archived since then disappears (the current database is moved aside, never deleted).", file=sys.stderr)
        return EXIT_REFUSED

    def go():
        up = _updater(cfg, host)
        try:
            res = up.restore_action(_actor())
        except act.StepFailed as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return EXIT_REFUSED
        print("restored: the pre-upgrade archive copy is in place (the previous database was moved aside)." if res == "restored"
              else "the restore was not done and the archive that was in place is still in place: see `ocw-updater status`" if res == "failed"
              else "the restore finished but the health checks failed: see `ocw-updater status`")
        return EXIT_OK if res == "restored" else EXIT_OPERATOR
    return _locked(cfg, go)


def cmd_bundle(a, cfg, host):
    if not _need_root(cfg):
        return EXIT_REFUSED

    def go():
        up = _updater(cfg, host)
        st = act.read_json(cfg.state_path) or {}
        cid = a.correlation or st.get("correlation_id")
        same = bool(cid) and st.get("correlation_id") == cid
        # a bundle for an older run is built from a throw-away state and never written over the real one
        up.st = dict(st) if same else {"correlation_id": cid}
        have = st.get("bundle") if same else None
        if isinstance(have, dict) and have.get("name") and bool(have.get("include_hosts")) == bool(a.include_hosts) \
                and os.path.isfile(os.path.join(cfg.bundles, str(have["name"]))):
            # one bundle per run: the run already built it (report first) when it ended
            print(f"This run's support bundle is already built: {os.path.join(cfg.bundles, have['name'])}  {have.get('size', 0) / 1e6:.1f} MB")
            print(f"sha256 {str(have.get('sha256', ''))[:6]}…{str(have.get('sha256', ''))[-4:]}   Email it to the address in SECURITY.md. Nothing is sent automatically.")
            return EXIT_OK
        info = up.make_bundle(include_hosts=a.include_hosts, correlation_id=cid, record=same, touch=False)
        if not info:
            print("could not build the bundle; see the journal", file=sys.stderr)
            return EXIT_OPERATOR
        names = {"secrets": "secrets", "headers": "cookies/headers", "tokens": "tokens", "emails": "e-mails", "sub_ids": "sub ids",
                 "hosts": "hosts/IPs", "env_names": "env names"}
        r = info["redaction"]
        print("redaction: " + ", ".join(f"{v} {names.get(k, k)}" for k, v in r.items()) + "  (see redaction-report.txt)")
        print(f"wrote {info['path']}  {info['size'] / 1e6:.1f} MB")
        print(f"sha256 {info['sha256'][:6]}…{info['sha256'][-4:]}   Email it to the address in SECURITY.md. Nothing is sent automatically.")
        return EXIT_OK
    return _locked(cfg, go)


def maintenance_flag_since(cfg):
    """ISO time since when the maintenance page has been up, or None when it is not up. The run's state records when the page went
    up (`maintenance_page_since`); the file's own time moves with every rewrite of the page, so it is used only when nothing was
    recorded (a page put up by an older updater) or the record cannot be about this page (it is later than the file)."""
    try:
        st = os.lstat(cfg.maintenance_page)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    run = act.read_json(cfg.state_path)
    rec = run.get("maintenance_page_since") if isinstance(run, dict) else None
    at = act.parse_iso(rec) if isinstance(rec, str) else None
    if at is not None and at <= st.st_mtime + 1:
        return rec
    return act.iso(st.st_mtime)


def app_answers_healthy(cfg, host):
    try:
        status, body = host.http_get(cfg.backend_port, "/healthz")
    except Exception:  # noqa: BLE001
        return False
    return status == 200 and act._healthz_status(body) in ("ok", "degraded")


def run_in_progress(cfg):
    st = act.read_json(cfg.state_path)
    return isinstance(st, dict) and st.get("step") not in (None, "") and st.get("result") is None


def remove_maintenance_page(cfg, host):
    """Take the maintenance page down when the application answers healthy and no run is going. Returns the sentence to print: it
    always says what was done or why not, so an operator never has to guess whether the public address is still behind it."""
    since = maintenance_flag_since(cfg)
    if since is None:
        return "The maintenance page is not up."
    if run_in_progress(cfg):
        return "The maintenance page is up (since %s UTC) and an upgrade run is in progress: left as it is." % since[11:19]
    if not app_answers_healthy(cfg, host):
        return ("The maintenance page is up (since %s UTC) and the application does not answer /healthz, so it was left up. "
                "Start the application, then run this again." % since[11:19])
    up = _updater(cfg, host)
    up.st = {"correlation_id": None}
    up.page_off()
    _audit(cfg, host, "upgrade.maintenance_removed", {"since": since, "via": "cli"})
    return ("The maintenance page was removed (it had been up since %s UTC) because the application answers healthy. Open a signed-in "
            "page to check, not only the public address." % since[11:19])


def cmd_clear_failure(a, cfg, host):
    if not _need_root(cfg):
        return EXIT_REFUSED
    f = act.read_json(cfg.failures_path, {}) or {}
    cleared = sorted((f.get("versions") or {}))
    act.write_json_atomic(cfg.failures_path, {"versions": {}, "cleared_at": act.iso(host.now())})
    st = act.read_json(cfg.state_path)
    closed = None
    if isinstance(st, dict) and st.get("result") in ("failed", "rolled_back", "failed_needs_operator") and not st.get("operator_closed_at"):
        # The run keeps its true result: only the fact that an operator closed it is added. No banner is shown for a closed run, and
        # new requests are allowed again.
        st.update(operator_closed_at=act.iso(host.now()), operator_closed_by=_actor())
        act.write_json_atomic(cfg.state_path, st)
        closed = st.get("correlation_id")
    _audit(cfg, host, "upgrade.clear_failure", {"cleared": cleared, "via": "cli", "closed_run": closed, "correlation_id": None})
    if cleared:
        print(f"failure record cleared ({', '.join(cleared)} can be staged and applied again)")
    elif closed:
        print(f"nothing was recorded against a version; the failed run {closed} was closed by you ({st.get('result')})")
    else:
        res = (st or {}).get("result") if isinstance(st, dict) else None
        print("nothing to clear: no failure is recorded against a version, and the last run " +
              ("was already closed." if isinstance(st, dict) and st.get("operator_closed_at") else
               ("ended %s." % res if res else "has no result (no run, or one in progress).")))
    print(remove_maintenance_page(cfg, host))
    return EXIT_OK


def cmd_prune_backups(a, cfg, host):
    if not _need_root(cfg):
        return EXIT_REFUSED
    if a.confirm != "PRUNE":
        print("refused: pass --confirm PRUNE. This deletes pre-upgrade archive copies; the newest one and the one the last upgrade "
              "took are always kept.", file=sys.stderr)
        return EXIT_REFUSED
    if (a.keep is None) == (not a.name):
        print("refused: give exactly one of --keep N (keep the newest N) and --name FILE (repeatable).", file=sys.stderr)
        return EXIT_REFUSED
    req = {"confirm": a.confirm, "keep_last": a.keep, "names": list(a.name) if a.name else None}

    def go():
        up = _updater(cfg, host)
        up.st = {"correlation_id": None}
        try:
            up.validate_prune(req)
            up.prune_backups(req, _actor())
        except act.StepFailed as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return EXIT_REFUSED
        print("done: " + ", ".join(f"{n} {s / 1e6:.1f} MB" for n, s, _m in up.backup_files()) + " remain")
        return EXIT_OK
    return _locked(cfg, go)



HISTORY_NAMES_MAX = 200      # names kept in one history line; the count stays exact


# --- encrypted backups (5.72.0): keys, destination, how many are kept, deleting named backups -----------------------------------------
# Everything here is root's. The web application only reads the file these commands write (server/backup_keys.py) and can ask root to RAISE
# the number kept; it cannot add a reader, change the folder, lower the number or delete a backup.

def _bk_store(cfg):
    store = bk.Store(cfg.updater_dir, owner=(0, 0) if os.geteuid() == 0 else None)
    seen = (bk.read_app_state(cfg.data) or {}).get("serial_seen")
    store.app_seen_serial = seen if isinstance(seen, int) and not isinstance(seen, bool) else 0
    return store


def _bk_audit(cfg, action, store_file, actor, extra):
    d = {"via": "cli", "serial": store_file.get("serial")}
    d.update({k: actor[k] for k in ("actor", "actor_uid", "loginuid")})
    d.update(extra)
    try:
        act.audit_append(cfg, action, d)
    except Exception as exc:  # noqa: BLE001  the history file already holds the change; say so rather than lose the command
        print("note: the change is recorded in the key history, but the audit log could not be written: %s" % type(exc).__name__, file=sys.stderr)


def _bk_app_uid(cfg):
    uid, _gid = cfg.ids()
    return uid


def _bk_read_text_arg(a):
    if a.file:
        try:
            with open(a.file, "r", encoding="utf-8") as fh:
                raw = fh.read(4096)
        except (OSError, UnicodeDecodeError) as exc:
            print("refused: cannot read %s: %s" % (a.file, type(exc).__name__), file=sys.stderr)
            return None
        lines = [l for l in raw.split("\n") if l.strip()]
        if len(lines) != 1:
            print("refused: the key file must hold the one public key line that age-keygen -y prints.", file=sys.stderr)
            return None
        return lines[0].rstrip("\r")
    return a.recipient


_RESTART_NOTE = [None]     # set by cmd_backup_key before the list is printed (R5)


def _print_key_list(store, cur, state):
    print("Backup key file: %s  (key file version %d, changed %s by %s)" % (store.path, cur["serial"], cur.get("changed_at") or "never", cur.get("changed_by") or "-"))
    print("Backup folder:   %s" % cur["destination"])
    print("Backups kept:    the newest %s daily backups (the newest backup of each UTC day)" % cur["retention"].get("keep"))
    if _RESTART_NOTE[0]:
        print(_RESTART_NOTE[0])
    checked = set((state or {}).get("checked") or []) if isinstance(state, dict) else set()
    if not cur["keys"]:
        print("No backup keys yet. Add one with: sudo ocw-updater backup-key add --file key.pub --label 'Security team cabinet'")
    for k in cur["keys"]:
        st = "checked in the app" if k["fingerprint"] in checked else ("not checked" if state is not None else "not checked (the app's state is not readable)")
        print("- %s\n  fingerprint %s\n  added by %s on %s (key file version %s), %s" % (k["label"], bk.fingerprint_groups(k["fingerprint"]), k["added_by"], k["added_at"], k["add_serial"], st))


def cmd_backup_key(a, cfg, host):
    store = _bk_store(cfg)
    try:
        cur = store.read()
    except bk.BackupKeyError as exc:
        print("refused: " + exc.message, file=sys.stderr)
        return EXIT_REFUSED
    state = bk.read_app_state(cfg.data)
    _RESTART_NOTE[0] = None
    if a.bk_cmd == "list":
        try:
            if _restart_pending(cfg, host):
                _RESTART_NOTE[0] = ("Restart pending: the service started before the backup folder's write grant changed, so it cannot write there yet. "
                                    "Restart it: sudo systemctl restart %s" % cfg.backend_service)
        except Exception:    # noqa: BLE001
            pass
    if a.bk_cmd == "list" and getattr(a, "ack_serial", False):
        # 5.72.0: after the application paused backups because the file went back to an older version. Writes a new, higher serial (the
        # history keeps a line saying who acknowledged) so the application accepts the file again.
        # R3 design H2: the keys are listed first and a person types ACK at a terminal, like ADD and REMOVE: an old file can bring back a key that
        # was removed because it was exposed, so acknowledging is never one blind command.
        if not _need_root(cfg):
            return EXIT_REFUSED
        _print_key_list(store, cur, state)
        print("\nThis is the key file as it is now. Acknowledge it only if you know every key above and none of them is one you removed on purpose.\n"
              "If a key is not yours, do not acknowledge: remove it first (docs/hosting.md, An exposed key).")
        if not _confirm_from_terminal("Type ACK to continue: ", "ACK"):
            print("Nothing was changed.", file=sys.stderr)
            return EXIT_REFUSED
        actor = bk.actor_fields()
        def go_ack():
            new = store.acknowledge_serial(actor)
            _bk_audit(cfg, "backup.serial_acknowledged", new, actor, {})
            print("Acknowledged (key file version %d). The application accepts the key file again the next time it reads it." % new["serial"])
            return EXIT_OK
        return _locked(cfg, go_ack)
    if a.bk_cmd == "list":
        if getattr(a, "json", False):
            print(json.dumps({"serial": cur["serial"], "destination": cur["destination"], "keep": cur["retention"].get("keep"),
                              "keys": [{k: v for k, v in key.items() if k != "recipient"} for key in cur["keys"]]}, indent=1))
            return EXIT_OK
        _print_key_list(store, cur, state)
        return EXIT_OK
    if not _need_root(cfg):
        return EXIT_REFUSED
    actor = bk.actor_fields()
    if a.bk_cmd == "add":
        text = _bk_read_text_arg(a)
        if text is None:
            return EXIT_REFUSED
        try:
            bk.parse_recipient(text)
            bk.check_label(a.label)
            if len(cur["keys"]) >= bk.MAX_KEYS:
                raise bk.BackupKeyError(bk.MSG_TOO_MANY, "too_many")
        except bk.BackupKeyError as exc:
            print("refused: " + exc.message, file=sys.stderr)
            return EXIT_REFUSED
        fp = bk.fingerprint(text)
        print("Key:         %s ... %s" % (text[:24], text[-12:]))
        print("Fingerprint: %s" % bk.fingerprint_groups(fp))
        print("Label:       %s" % a.label)
        print("Compare this fingerprint with the one you computed yourself on the computer that holds the private key "
              "(run: age-keygen -y backup-key.txt | tr -d '\\n' | sha256sum). Type ADD only if they match.")
        if not _confirm_from_terminal("Type ADD to continue: ", "ADD"):
            print("not added", file=sys.stderr)
            return EXIT_REFUSED

        def go():
            ok, line = _first_run_folder(cfg, host, actor, store.read())
            if not ok:
                print("refused: " + line + " Nothing was added.", file=sys.stderr)
                return EXIT_REFUSED
            if line:
                print(line)
            try:
                new = store.add_key(text, a.label, actor)
            except bk.BackupKeyError as exc:
                print("refused: " + exc.message, file=sys.stderr)
                return EXIT_REFUSED
            _bk_audit(cfg, "backup.key_added", new, actor, {"fingerprint": fp})
            print("Added (key file version %d). OCW checks that this is a usable post-quantum key when it reads the file. The key is Waiting for its check: "
                  "backups don't use it until its holder opens a check file in the app (Settings > Backups)." % new["serial"])
            return EXIT_OK
        return _locked(cfg, go)
    if a.bk_cmd == "remove":
        if not bk.FINGERPRINT_RE.match(a.fingerprint or "") or not any(k.get("fingerprint") == a.fingerprint for k in cur["keys"]):
            print("refused: no backup key has that fingerprint. Give the full 64-character fingerprint that `backup-key list` shows.", file=sys.stderr)
            return EXIT_REFUSED
        print("Remove backup key %s" % bk.fingerprint_groups(a.fingerprint))
        print("Backups made from then on won't open with this key. Older backups still do. Don't destroy the private key while you keep backups that need it.")
        if not _confirm_from_terminal("Type REMOVE to continue: ", "REMOVE"):
            print("not removed", file=sys.stderr)
            return EXIT_REFUSED

        def go():
            try:
                new = store.remove_key(a.fingerprint, actor, state, stop_backups=a.stop_backups)
            except bk.BackupKeyError as exc:
                print("refused: " + exc.message, file=sys.stderr)
                return EXIT_REFUSED
            extra = {"fingerprint": a.fingerprint}
            if a.stop_backups:
                extra["stopped_backups"] = True
            _bk_audit(cfg, "backup.key_removed", new, actor, extra)
            print("Removed (key file version %d)." % new["serial"] + (" Scheduled backups will be turned off the next time the app reads the file." if a.stop_backups else ""))
            return EXIT_OK
        return _locked(cfg, go)
    return EXIT_REFUSED


_DESTINATION_STRICT = True        # the R5 rules; a test replaces this constant (no environment variable relaxes it)


def _ocw_folders(cfg):
    """OCW's own places: never a backup folder, never an ancestor of one."""
    import pwd
    out = [cfg.opt, cfg.data, cfg.updater_dir, cfg.systemd_dir, cfg.bin_dir]
    try:
        out.append(pwd.getpwnam(cfg.app_user).pw_dir)
    except (KeyError, TypeError):
        pass
    return [x for x in out if isinstance(x, str) and x]


def _active_since(host, unit):
    """The unit's start as a Unix time, or None."""
    v = host.unit_prop(unit, "ActiveEnterTimestampMonotonic")
    try:
        micro = int(v)
    except (TypeError, ValueError):
        return None
    return (time.time() - time.monotonic()) + micro / 1e6 if micro > 0 else None


def _restart_pending(cfg, host):
    since = _active_since(host, cfg.backend_service)
    return bool(since) and bk.restart_pending(bk.grant_path(cfg.systemd_dir, cfg.backend_service), since)


def cmd_backup_destination(a, cfg, host):
    if not _need_root(cfg):
        return EXIT_REFUSED
    actor = bk.actor_fields()
    uid = _bk_app_uid(cfg)
    if uid is None:
        print("refused: the application account is not known (config.json has no valid app_user).", file=sys.stderr)
        return EXIT_REFUSED
    try:
        path = bk.validate_destination(a.path, uid, cfg.data, _ocw_folders(cfg), _DESTINATION_STRICT)
    except bk.BackupKeyError as exc:
        print("refused: " + exc.message, file=sys.stderr)
        return EXIT_REFUSED
    print("New backup folder: %s" % path)
    print("Every backup from now on is written there. Backups already made stay where they are. Every admin is alerted.")
    print("The OCW service is read-only outside its own folders. This command also lets the service write to this one folder and nothing else "
          "(a systemd setting, %s)." % bk.grant_path(cfg.systemd_dir, cfg.backend_service))
    if not _confirm(a, "Type SET to continue: ", "SET"):
        print("not changed", file=sys.stderr)
        return EXIT_REFUSED

    def go():
        unit = cfg.backend_service
        res = _set_destination_core(cfg, host, actor, uid, path)
        if res["status"] == "grant_failed":
            print("refused: the service's write grant could not be written (%s). Nothing was changed." % res["why"], file=sys.stderr)
            return EXIT_REFUSED
        if res["status"] == "refused":
            print("refused: " + res["why"], file=sys.stderr)
            return EXIT_REFUSED
        grant, reloaded = res["grant"], res["reloaded"]
        if res["status"] == "unchanged":
            # the same folder again: this is how a missing or edited grant is repaired. The key file is untouched; the grant was (re)written above.
            print("The backup folder is already %s. The service's write grant for it is in place (%s)%s." % (path, grant, "" if reloaded else "; systemd could not be reloaded: run `sudo systemctl daemon-reload` first"))
            print("If the service was started before the grant changed, restart it:  sudo systemctl restart %s" % unit)
            return EXIT_OK
        new = res["new"]
        print("Backup folder set (key file version %d)." % new["serial"])
        print("The service can write to %s after it is restarted (the grant was %s%s)." % (path, grant, "" if reloaded else "; systemd could not be reloaded: run `sudo systemctl daemon-reload` first"))
        print("Restart it when you are ready:  sudo systemctl restart %s" % unit)
        print("On a large archive the service takes about a minute to answer again. Until it is restarted, backups to this folder fail with "
              "\"The backup folder isn't writable by the OCW service\". The grant for the previous folder ends at the same restart.")
        return EXIT_OK
    return _locked(cfg, go)


def _set_destination_core(cfg, host, actor, uid, path):
    """The one place a backup folder is set (P4, MD1): used by `backup-destination set` and by `backup-key add` on a first run. The grant first (a
    crash after it leaves a grant nobody uses, which the next reconcile corrects), then the key file, then the marker and the reload; the caller holds
    root's lock and has validated `path`. Returns {"status": "set" | "unchanged" | "grant_failed" | "refused", ...}."""
    unit = cfg.backend_service
    gpath = bk.grant_path(cfg.systemd_dir, unit)
    try:
        had, prev = bk.read_grant(gpath)
    except OSError:
        had, prev = False, None
    try:
        grant = bk.write_grant(cfg.systemd_dir, unit, path)
    except (OSError, bk.BackupKeyError) as exc:
        return {"status": "grant_failed", "why": getattr(exc, "strerror", None) or getattr(exc, "message", None) or type(exc).__name__}
    try:
        new = _bk_store(cfg).set_destination(path, actor, uid, cfg.data, _ocw_folders(cfg), _DESTINATION_STRICT)
    except bk.BackupKeyError as exc:
        if exc.kind == "unchanged":
            bk.clear_refusal_marker(cfg.updater_dir)
            reloaded = host.daemon_reload()
            _bk_audit(cfg, "backup.destination_grant", _bk_store(cfg).read(), actor, {"path": path, "grant": grant})
            _ready_after_grant(cfg, host, grant, reloaded)
            return {"status": "unchanged", "grant": grant, "reloaded": reloaded}
        _put_back_grant(cfg, had, prev)
        return {"status": "refused", "why": exc.message}
    bk.clear_refusal_marker(cfg.updater_dir)
    reloaded = host.daemon_reload()
    _bk_audit(cfg, "backup.destination_changed", new, actor, {"path": path, "grant": grant})
    _ready_after_grant(cfg, host, grant, reloaded)
    return {"status": "set", "new": new, "grant": grant, "reloaded": reloaded}


def _ready_after_grant(cfg, host, grant, reloaded):
    """P4b (MP3): the grant was just written and checked by this very command, so the readiness record says so. The application's "could not check the
    service's permission" warning (A14) tells the operator to run this command; without this line it stayed open until the next upgrade's own check.
    A reload that failed is recorded as such (the warning stays, and says so). Never raises."""
    word = grant if grant in ("written", "remade", "unchanged") else "written"
    ocw_refresh.write_ready(cfg, host, backup_grant=word if reloaded else "reload_failed", log=act.log)


def _make_default_folder(path, uid, gid):
    """Makes the default backup folder when it is not there: 0700, owned by the application account, created through a handle on its parent that
    follows no link. Returns "made" or "there"; raises bk.BackupKeyError with the reason when it cannot be made."""
    parent, base = os.path.split(path)
    try:
        pst = os.lstat(parent)
    except OSError:
        raise bk.BackupKeyError("%s does not exist, so the default backup folder cannot be made." % parent, "dest_missing")
    if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
        raise bk.BackupKeyError("%s is a link or not a folder, so the default backup folder is not made there." % parent, "dest_symlink")
    try:
        pfd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise bk.BackupKeyError("%s cannot be opened (%s), so the default backup folder cannot be made." % (parent, exc.strerror or type(exc).__name__), "dest_missing")
    try:
        try:
            os.mkdir(base, 0o700, dir_fd=pfd)
        except FileExistsError:
            return "there"
        except OSError as exc:
            raise bk.BackupKeyError("The default backup folder could not be made (%s)." % (exc.strerror or type(exc).__name__), "dest_missing")
        try:
            # P4b (M7): through a handle on the new folder itself (opened relative to the parent, no link followed), never by name
            nfd = os.open(base, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0), dir_fd=pfd)
            try:
                os.fchown(nfd, uid, gid if gid is not None else -1)
                os.fchmod(nfd, 0o700)
            finally:
                os.close(nfd)
        except OSError as exc:
            raise bk.BackupKeyError("The default backup folder was made but its owner could not be set (%s)." % (exc.strerror or type(exc).__name__), "dest_owner")
    finally:
        os.close(pfd)
    return "made"


def _first_run_folder(cfg, host, actor, cur):
    """`backup-key add` on a key file with no folder set up: the default folder is made if missing, checked and given its write grant by the same
    code as `backup-destination set` (MD1). Returns (True, one line to print) or (False, the refusal text with the two commands). A folder that is
    already set up (not the default, or the grant is in place) is left alone: (True, None)."""
    path = bk.DEFAULT_DESTINATION
    if cur.get("destination") != path:
        return True, None
    try:
        had, text = bk.read_grant(bk.grant_path(cfg.systemd_dir, cfg.backend_service))
    except OSError:
        had, text = False, None
    if had and bk.folder_of_grant(text) == path:
        return True, None
    uid, gid = _bk_app_uid(cfg), cfg.ids()[1]
    account = getattr(cfg, "app_user", None) or "the application account"
    hint = ("Fix it, or choose another folder, then add the key again:\n  sudo install -d -o %s -g %s -m 0700 <folder>\n  sudo ocw-updater backup-destination set <folder>"
            % (account, account))
    if uid is None:
        return False, "the application account is not known (config.json has no valid app_user), so the default backup folder cannot be set up. " + hint
    try:
        # P4b (M7): the rules for the folders above come first, so nothing is made (and no mode is set) under a parent the application account can change
        bk.validate_destination(path, uid, cfg.data, _ocw_folders(cfg), _DESTINATION_STRICT, parents_only=True)
        made = _make_default_folder(path, uid, gid)
        bk.validate_destination(path, uid, cfg.data, _ocw_folders(cfg), _DESTINATION_STRICT)
    except bk.BackupKeyError as exc:
        return False, "the default backup folder %s cannot be used: %s %s" % (path, exc.message, hint)
    res = _set_destination_core(cfg, host, actor, uid, path)
    if res["status"] == "grant_failed":
        return False, "the default backup folder %s is ready but the service's write grant could not be written (%s). %s" % (path, res["why"], hint)
    if res["status"] == "refused":
        return False, "the default backup folder %s cannot be used: %s %s" % (path, res["why"], hint)
    return True, ("Set up the default backup folder %s (%s, owned by the application account) and the service's write grant. "
                  "Restart the service when you are ready: sudo systemctl restart %s" % (path, "made" if made == "made" else "it was already there", cfg.backend_service))


def _put_back_grant(cfg, had, prev):
    """Undo a grant written for a change that was then refused."""
    unit = cfg.backend_service
    try:
        if had and prev is not None:
            folder = bk.folder_of_grant(prev)
            if folder:
                bk.write_grant(cfg.systemd_dir, unit, folder)
                return
        bk.remove_grant(cfg.systemd_dir, unit)
    except (OSError, bk.BackupKeyError):
        pass


def cmd_check_backup_library(a, cfg, host):
    """P4b (MP4): runs the application's own encryption check as the application account (the check the Backups page ran) and says the result in one
    line. Changes nothing. Exit 0 when the library works, 2 when it does not."""
    if not _need_root(cfg):
        return EXIT_REFUSED
    res = _bk_child(cfg, ["library-check"])
    if res is None:
        return EXIT_REFUSED
    word = res.get("library")
    if word == "ok":
        print("ok: the encryption library can make post-quantum backups.")
        return EXIT_OK
    print("The encryption library can't make post-quantum backups here (%s). Install the next release from the Updates page: it rebuilds the libraries from its "
          "signed list. If there is no newer release, restore the application folder from your own backup." % ("it has no post-quantum support" if word == "no_post_quantum" else "the check itself failed"),
          file=sys.stderr)
    return EXIT_REFUSED


def cmd_backup(a, cfg, host):
    if not _need_root(cfg):
        return EXIT_REFUSED
    actor = bk.actor_fields()
    store = _bk_store(cfg)
    if a.backup_cmd == "keep":
        try:
            cur = store.read()
        except bk.BackupKeyError as exc:
            print("refused: " + exc.message, file=sys.stderr)
            return EXIT_REFUSED
        old = cur["retention"].get("keep", bk.KEEP_DEFAULT)
        if not bk.KEEP_MIN <= a.n <= bk.KEEP_MAX:
            print("refused: the number of backups to keep is from %d to %d." % (bk.KEEP_MIN, bk.KEEP_MAX), file=sys.stderr)
            return EXIT_REFUSED
        if a.n < old:
            print("This keeps the newest %d daily backups (the newest backup of each day). At the next run, older backups will be deleted from %s. Copies outside this server are not touched. "
                  "Every admin is alerted." % (a.n, cur["destination"]))
            if not _confirm(a, "Type LOWER to continue: ", "LOWER"):
                print("not changed", file=sys.stderr)
                return EXIT_REFUSED

        def go():
            try:
                new = store.set_keep(a.n, actor)
            except bk.BackupKeyError as exc:
                print("refused: " + exc.message, file=sys.stderr)
                return EXIT_REFUSED
            _bk_audit(cfg, "backup.keep_changed", new, actor, {"from": old, "to": a.n})
            print("Backups kept: the newest %d daily backups (key file version %d)." % (a.n, new["serial"]))
            return EXIT_OK
        return _locked(cfg, go)
    if a.backup_cmd == "delete":
        if bool(a.names) == bool(a.key):
            print("refused: give backup names, or --key FINGERPRINT, not both and not neither.", file=sys.stderr)
            return EXIT_REFUSED
        for n in a.names:
            if not bk.BACKUP_NAME_RE.match(n):
                print("refused: %r is not the name of a backup made by OCW (ocw-backup-YYYYMMDDTHHMMSSZ.tar.gz.age)." % n, file=sys.stderr)
                return EXIT_REFUSED
        if a.key and not bk.FINGERPRINT_RE.match(a.key):
            print("refused: give the full 64-character fingerprint.", file=sys.stderr)
            return EXIT_REFUSED
        # The application account does the deleting (root never unlinks the files itself, as with db_tool); `plan` only counts.
        plan = _bk_child(cfg, ["delete-plan"] + (["--key", a.key] if a.key else list(a.names)))
        if plan is None:
            return EXIT_REFUSED
        # P4 S-M9: what root records is what root asked for. The plan comes from the application account's code: a list that holds a name root did not
        # type, or a count that does not match its list, is refused before anything is written or deleted.
        if a.names and not set(plan["names"]) <= set(a.names):
            print("refused: the backup tool named a backup that was not asked for. Nothing was deleted.", file=sys.stderr)
            return EXIT_REFUSED
        if plan["count"] != len(plan["names"]):
            print("refused: the backup tool's count does not match its list. Nothing was deleted.", file=sys.stderr)
            return EXIT_REFUSED
        if plan["count"] == 0:
            print("There are no backups to delete.")
            return EXIT_OK
        print("Delete %d backups (%s) from %s? Copies outside this server are not touched." % (plan["count"], _human(plan["bytes"]), plan["folder"]))
        if a.key and type(plan.get("not_in_index")) is int and plan["not_in_index"] > 0:
            print("Note: %d backup file(s) in that folder are not in OCW's list, so OCW can't tell whether this key can open them. They are NOT deleted by --key; "
                  "name them yourself to delete them." % plan["not_in_index"])
        if not _confirm(a, "Type DELETE to continue: ", "DELETE"):
            print("not deleted", file=sys.stderr)
            return EXIT_REFUSED
        if plan.get("includes_newest_good") and plan.get("schedule_on"):
            print("This includes the newest good backup, and scheduled backups are on. Type DELETE again to confirm.")
            if not _confirm(a, "Type DELETE again: ", "DELETE"):
                print("not deleted", file=sys.stderr)
                return EXIT_REFUSED
        # The evidence goes first, in the file the service cannot write (5.72.0): the request line is on disk before the child deletes anything, and a
        # request line with no result line means the deletion was refused or interrupted. Without the line, nothing is deleted.
        req_id = _secrets.token_hex(8)
        plan_names = plan.get("names") or []
        hist = {"req": req_id, "count": plan["count"], "names": plan_names[:HISTORY_NAMES_MAX], "names_truncated": len(plan_names) > HISTORY_NAMES_MAX,
                "key": a.key or None}
        try:
            store.append_history("backup.delete_requested", actor, hist)
        except OSError as exc:
            print("refused: the history line that records this deletion could not be written (%s). Nothing was deleted." % (exc.strerror or type(exc).__name__), file=sys.stderr)
            return EXIT_REFUSED
        res = _bk_child(cfg, ["delete"] + ["--via", "cli", "--actor", actor["actor"], "--actor-uid", str(actor["actor_uid"]),
                                                      "--loginuid", str(actor["loginuid"])] + list(plan_names))
        if res is None:
            return EXIT_REFUSED
        planned = set(plan_names)
        done_names = [n for n in (res.get("names") or []) if isinstance(n, str) and n in planned]
        freed = res.get("bytes_freed")
        try:
            store.append_history("backup.deleted", actor, {"req": req_id, "count": len(done_names), "names": done_names[:HISTORY_NAMES_MAX],
                                                           "names_truncated": len(done_names) > HISTORY_NAMES_MAX, "key": a.key or None,
                                                           "bytes_freed": freed if type(freed) is int and 0 <= freed < 1 << 50 else None})
        except OSError as exc:
            print("note: the deletion happened, but its result line could not be written to the history: %s" % (exc.strerror or type(exc).__name__), file=sys.stderr)
        _bk_audit(cfg, "backup.deleted", {"serial": None}, actor, {"names": res.get("names"), "bytes_freed": res.get("bytes_freed"), "key": a.key, "req": req_id})
        print("Deleted %d backups." % len(res.get("names") or []))
        return EXIT_OK
    return EXIT_REFUSED


def _human(n):
    for unit in ("bytes", "KB", "MB", "GB", "TB"):
        if n < 1000 or unit == "TB":
            return ("%d %s" % (n, unit)) if unit == "bytes" else ("%.1f %s" % (n, unit))
        n /= 1000.0


def _sha256_of_file(path):
    """sha256 of a regular file opened without following a link, or None when it can't be read as one."""
    try:
        fd = os.open(os.path.abspath(path), os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        h = hashlib.sha256()
        with os.fdopen(fd, "rb", closefd=False) as fh:
            for block in iter(lambda: fh.read(1 << 20), b""):
                h.update(block)
        return h.hexdigest()
    finally:
        os.close(fd)


def _read_identity_tty():
    """The key typed at this process's own terminal with echo off, or None after printing why."""
    import getpass
    try:
        fd = os.open("/dev/tty", os.O_RDWR | getattr(os, "O_NOCTTY", 0))
    except OSError:
        print("refused at identity: There is no terminal to type the key into. Use the primary path (decrypt on your own computer).", file=sys.stderr)
        return None
    os.close(fd)
    # R5 G7(a), the real cause: open("/dev/tty", "r+") raises io.UnsupportedOperation ("not seekable", an OSError) on a terminal, which the old code
    # reported as "no terminal". getpass opens the terminal the right way itself (and reads with echo off).
    line = getpass.getpass("Backup key (AGE-SECRET-KEY-PQ-1...): ").strip()
    if not line or len(line) > 4000 or "\n" in line or "\x00" in line:
        print("refused at identity: No usable key was entered. Nothing was changed.", file=sys.stderr)
        return None
    return line


def _audit_restore_refused(cfg, a, step):
    try:
        actor = bk.actor_fields()
        d = {"via": "cli", "step": step, "sha256": a.sha256 if isinstance(a.sha256, str) and re.fullmatch(r"[0-9a-f]{64}", a.sha256) else None}
        d.update({k: actor[k] for k in ("actor", "actor_uid", "loginuid")})
        act.audit_append(cfg, "backup.restore_refused", d)
    except Exception:  # noqa: BLE001
        pass


def cmd_restore_prepare(a, cfg, host):
    """5.72.0: stages an encrypted backup into a private folder (the application account does the work: `python -m server.restore_prepare`).
    Standard input goes straight to it (the primary path pipes the plain tar in); nothing live is touched. Root records the event."""
    argv = ["--env-file", cfg.env_file]           # R2 M3: the child merges against THIS server's configured settings file, never a default
    if a.from_tar and not a.from_pipe:
        argv += ["--from-tar", a.from_tar]
    if a.sha256:
        argv += ["--sha256", a.sha256]
    identity_text = None
    if a.identity_from_tty:
        # R5 G7(a): the application account's child runs under `runuser`, which starts it in a NEW session, so it has no controlling terminal and
        # its /dev/tty fails ("There is no terminal") even in a real ssh -tt session. This process (root, in the operator's terminal) asks for the
        # key itself, AFTER it has hashed the file (the key is asked for only once the file matches the value you gave), and hands it to the child
        # on its standard input (--identity-stdin): never argv, never the environment, never a file. The child hashes the file again itself.
        if not (a.file and a.sha256 and re.fullmatch(r"[0-9a-f]{64}", a.sha256)):
            argv.append("--identity-from-tty")           # the child refuses the arguments, as before
        else:
            got = _sha256_of_file(a.file)
            if got is None or got != a.sha256:
                print("refused at file: %s. Nothing was changed." % ("The backup file can't be opened here (give the full path to a regular file the application account can read)"
                                                                      if got is None else "The file's sha256 is not the value you gave"), file=sys.stderr)
                _audit_restore_refused(cfg, a, "file")
                return EXIT_OPERATOR
            identity_text = _read_identity_tty()
            if identity_text is None:
                _audit_restore_refused(cfg, a, "identity")
                return EXIT_OPERATOR
            argv.append("--identity-stdin")
    if a.file:
        # R2 M2: the child runs in the release folder, so a relative name is made absolute against the operator's own folder here
        argv += ["--", os.path.abspath(a.file)]
    result = {}
    pipe = {"fh": None, "dir": None}
    lock_fd = None
    if os.geteuid() == 0:
        lock_fd = act.take_lock(cfg)                 # R2 L7: not while an upgrade or another updater job holds the updater's lock
        if lock_fd is None:
            print("refused: the updater is busy (an upgrade or another updater job is running). Try again when it has finished.", file=sys.stderr)
            return EXIT_REFUSED
    refusal = {}
    if identity_text is not None:
        r_fd, w_fd = os.pipe()
        os.write(w_fd, (identity_text + "\n").encode("utf-8"))
        os.close(w_fd)
        pipe["fh"] = os.fdopen(r_fd, "rb")
    if a.from_pipe:
        # The two-session form: no sudoers entry, no `sudo -S`, no stored password. This session (where sudo could ask) makes a named pipe the
        # operator's own account can write to; root opens the read end and hands it to the application account's child as standard input.
        if not a.sha256:
            print("refused: --sha256 is required with --from-pipe: it is the value the one-liner checks the file against.", file=sys.stderr)
            return EXIT_REFUSED
        try:
            uid = _pipe_operator(os.environ)
        except ValueError as exc:
            print("refused: %s" % exc, file=sys.stderr)
            return EXIT_REFUSED
        import tempfile
        d = tempfile.mkdtemp(prefix="ocw-restore-", dir=a.pipe_dir or "/var/tmp")
        pipe["dir"] = d
        fifo = os.path.join(d, "tar.pipe")
        try:
            os.chmod(d, 0o711)                       # root's folder: the operator can pass through it but can not add, remove or replace anything in it
            os.mkfifo(fifo, 0o600)
            if os.geteuid() == 0:
                os.chown(fifo, uid, -1)              # only the pipe is the operator's, so the second session's `cat >` works
            print("Waiting for the backup on the pipe %s" % fifo)
            print("In a second session on your own computer, run the one-liner with its last part ending:  ... | ssh <server> 'cat > %s'" % fifo, flush=True)
            print("(If the one-liner stops before it opens the pipe, for example on a sha256 that does not match, press Ctrl-C here.)", flush=True)
            argv += ["--from-tar", "-"]
            with _pipe_signals():
                pipe["fh"] = _open_pipe_for_read(fifo)
        except BaseException:
            shutil.rmtree(d, ignore_errors=True)
            raise

    def run(cmd, env=None, cwd=None):
        p = subprocess.Popen(cmd, env=env, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=pipe["fh"])
        lines = []
        for raw in p.stdout:
            lines.append(raw.decode("utf-8", "replace").rstrip("\n"))
            if len(lines) > 2000:
                lines = lines[-2000:]
            # R2 M5: what the application account's child prints reaches root's terminal only as plain text. A line that looks like the result marker is
            # held back; only the LAST line of the output can be the result, and only the named fields, as short plain strings, are used.
            if not lines[-1].startswith("RESULT "):
                sys.stdout.write((_plain(lines[-1], 8000) if len(lines[-1]) <= 8000 else "(a line of this output was too long to show; nothing was run)") + "\n")      # the printed `sudo sh -c '...'` steps are over 400 characters: a cut line is a broken command (G9-real)
                sys.stdout.flush()
        err = p.stderr.read(65536).decode("utf-8", "replace")
        p.wait()
        for eline in [x for x in err.split("\n") if x][:40]:      # R3 M1: split on the line feed only, so a text from the backup cannot become several lines
            sys.stderr.write(_plain(eline, 400) + "\n")
            m = re.match(r"refused at ([a-z_]{1,20}):", eline)
            if m and "step" not in refusal:
                refusal["step"] = m.group(1)
        if lines and lines[-1].startswith("RESULT "):
            try:
                doc = json.loads(lines[-1][7:])
            except ValueError:
                doc = None
            if isinstance(doc, dict):
                for k in ("name", "created_at", "source_server", "sha256", "sha256_confirmed", "path"):
                    v = doc.get(k)
                    if v is None or (isinstance(v, str) and len(v) <= 300):
                        result[k] = None if v is None else _plain(v, 300)
                st = doc.get("staging")
                result["path"] = result.get("path") if result.get("path") in ("from_tar", "identity") else None
                if isinstance(st, str) and len(st) <= 300:
                    result["staging"] = _plain(st, 300)
        return p
    try:
        rc = run_app_command_module("server.restore_prepare", argv, cfg, run)
    finally:
        if pipe["fh"]:
            pipe["fh"].close()
        if pipe["dir"]:
            shutil.rmtree(pipe["dir"], ignore_errors=True)
        if lock_fd is not None:
            os.close(lock_fd)
    if rc != 0:
        # R2 L7: a refused run is audited too, with the step that stopped it (never the content of what was refused)
        try:
            actor = bk.actor_fields()
            d = {"via": "cli", "step": refusal.get("step", "unknown"), "sha256": a.sha256 if isinstance(a.sha256, str) and re.fullmatch(r"[0-9a-f]{64}", a.sha256) else None}
            d.update({k: actor[k] for k in ("actor", "actor_uid", "loginuid")})
            act.audit_append(cfg, "backup.restore_refused", d)
        except Exception:  # noqa: BLE001
            pass
    if rc == 0 and result:
        actor = bk.actor_fields()
        d = {"via": "cli"}
        d.update({k: actor[k] for k in ("actor", "actor_uid", "loginuid")})
        d.update({k: result.get(k) for k in ("name", "created_at", "source_server", "sha256", "sha256_confirmed", "path")})
        try:
            act.audit_append(cfg, "backup.restore_prepared", d)
        except Exception as exc:  # noqa: BLE001
            print("note: the audit log could not be written: %s" % type(exc).__name__, file=sys.stderr)
    return EXIT_OK if rc == 0 else EXIT_OPERATOR


def _bk_child(cfg, argv):
    """Runs `python -m server.backup <argv>` as the application account and returns its one JSON line (or None, after printing why)."""
    captured = {}

    def run(cmd, env=None, cwd=None):
        p = subprocess.run(cmd, env=env, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=3600)
        captured["out"], captured["err"] = p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")
        return p
    rc = run_app_command_module("server.backup", argv, cfg, run)
    if rc != 0:
        print("refused: " + _plain((captured.get("err", "").strip().splitlines() or ["the backup tool failed"])[-1]), file=sys.stderr)
        return None
    try:
        out = json.loads(captured["out"].strip().splitlines()[-1])
    except (ValueError, IndexError, KeyError):
        print("refused: the backup tool gave no answer.", file=sys.stderr)
        return None
    if not isinstance(out, dict):
        print("refused: the backup tool gave no answer.", file=sys.stderr)
        return None
    # The child is the application account's code: what it says is checked before it reaches root's terminal (R1 L4).
    out["folder"] = _plain(out.get("folder"))
    out["count"] = out["count"] if type(out.get("count")) is int else 0
    out["bytes"] = out["bytes"] if type(out.get("bytes")) is int else 0
    out["includes_newest_good"] = out.get("includes_newest_good") is not False        # a missing flag is read as true
    out["schedule_on"] = out.get("schedule_on") is not False
    names = out.get("names")
    out["names"] = [n for n in names if isinstance(n, str) and bk.BACKUP_NAME_RE.match(n)] if isinstance(names, list) else []
    return out


def _plain(text, limit=300):
    """Printable ASCII and ordinary letters only: control characters and escapes from the application account's output are dropped."""
    return "".join(ch if (ch >= " " and ch != "\x7f" and ch.isprintable()) else "?" for ch in str(text or ""))[:limit]


def _pipe_operator(environ):
    """R2 H1: the person who ran sudo, from SUDO_USER (the one name the installed trampoline passes on after `env -i`), resolved with pwd.
    Refuses a missing, unknown or root name. Without root (the test suite, a direct run) the pipe stays the caller's own."""
    import pwd
    if os.geteuid() != 0:
        return os.getuid()
    name = environ.get("SUDO_USER", "")
    if not name or name == "root":
        raise ValueError("the two-session form needs to know who ran sudo (SUDO_USER is missing or root). Log in as your own account and run `sudo ocw-updater restore-prepare --from-pipe ...`.")
    try:
        pw = pwd.getpwnam(name)
    except KeyError:
        raise ValueError("the account named by SUDO_USER is not known on this server.")
    if pw.pw_uid == 0:
        raise ValueError("the two-session form can not hand the pipe to root.")
    return pw.pw_uid


def _open_pipe_for_read(fifo):
    """R2 H1: opens the pipe for reading without following a link, waits for the writer, then checks that what was opened is a FIFO."""
    fd = os.open(fifo, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        if not stat.S_ISFIFO(os.fstat(fd).st_mode):
            raise ValueError("the pipe was replaced by something that is not a pipe")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


class _pipe_signals(object):
    """R2 L6: a dropped ssh session (SIGHUP) or a termination while waiting removes the pipe's folder like any other failure."""

    def __enter__(self):
        import signal
        self.old = {}
        try:
            for sig in (signal.SIGTERM, signal.SIGHUP):
                self.old[sig] = signal.signal(sig, lambda n, f: (_ for _ in ()).throw(SystemExit(128 + n)))
        except ValueError:
            self.old = {}

    def __exit__(self, *exc):
        import signal
        for sig, h in self.old.items():
            signal.signal(sig, h)
        return False


def run_app_command_module(module, argv, cfg, run):
    py = os.path.join(cfg.opt, "current", ".venv", "bin", "python")
    name = _caller_name()
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "OPA_DATA_DIR": cfg.data, "PYTHONDONTWRITEBYTECODE": "1", "LOGNAME": name, "USER": name}
    env.update(read_app_settings(cfg.env_file))
    cmd = [py, "-m", module] + list(argv)
    if os.geteuid() == 0:
        if not cfg.app_user:
            print("The updater's config.json has no application account: re-run server/install.sh --refresh-updater.", file=sys.stderr)
            return EXIT_REFUSED
        cmd = ["runuser", "-u", cfg.app_user, "--"] + cmd
    try:
        return run(cmd, env=env, cwd=os.path.join(cfg.opt, "current")).returncode
    except OSError as exc:
        print("ocw-updater: could not run the backup tool: %s" % (exc.strerror or type(exc).__name__), file=sys.stderr)
        return EXIT_REFUSED


# --- trust -------------------------------------------------------------------------------------------------------


def cmd_trust(a, cfg, host):
    if a.trust_cmd == "list":
        try:
            t = ocw_trust.load_trust(cfg.trust_path)
        except ocw_trust.TrustError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return EXIT_REFUSED
        rev = {r["key_id"]: r for r in t["revoked"]}
        for k in t["keys"]:
            r = rev.get(k["key_id"])
            role = "primary" if k["role"] == "release" else "standby"
            print(f"{role:8} {k['key_id']}  {k['status']:8} since {k['since']}" + (f"  revoked {r['revoked_at']}, signed by standby" if r else ""))
        print(f"last revocation serial applied: {t['serial']}")
        return EXIT_OK
    if not _need_root(cfg):
        return EXIT_REFUSED
    if a.trust_cmd == "seed":
        if os.path.exists(cfg.trust_path) and not a.force:
            print("trust list already exists; use --force to replace it (the revocation history is lost).", file=sys.stderr)
            return EXIT_REFUSED
        src = a.source or os.path.join(cfg.current, "server", "release_keys.json")
        try:
            with open(src, "rb") as fh:
                keys = ocw_trust.parse_key_list(fh.read())
        except (OSError, ocw_trust.TrustError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return EXIT_REFUSED
        trust = {"schema": 1, "serial": 0, "keys": keys, "revoked": []}
        if a.local_state:
            # The application's own key state (release_keys.local.json): the application account can write it, so only
            # what makes root's list STRICTER is taken from it (statuses toward revoked, revocation records). Keys that
            # exist only there (added by a past revocation) are imported only on the operator's explicit say-so.
            try:
                st = json.loads(open(a.local_state, encoding="utf-8").read(70000))
                extra = [ocw_trust._check_entry(e) for e in st.get("keys", []) if e["key_id"] not in {k["key_id"] for k in keys}]
                revoked = [{"key_id": r["key_id"], "revoked_at": r["revoked_at"], "last_good_version": r.get("last_good_version"),
                            **({"known_good": ocw_trust._check_known_good(r["known_good"])} if r.get("known_good") else {})}
                           for r in st.get("revoked", [])]
                if extra and not a.import_local_keys:
                    print("refused: this install's key state holds key(s) that are not in the release's key list ("
                          + ", ".join(e["key_id"] for e in extra) + ").\nThey came from a past revocation. Re-apply that revocation file after "
                          "installing (`ocw-updater trust apply FILE`), or, if you trust this install's key state, pass --import-local-keys.",
                          file=sys.stderr)
                    return EXIT_REFUSED
                if a.import_local_keys:
                    trust["keys"] = sorted(trust["keys"] + extra, key=lambda k: k["key_id"])
                trust["revoked"] = revoked
                trust["serial"] = int(st.get("serial", 0)) if (a.import_local_keys or not extra) else 0
                trust = ocw_trust.merge(trust, [e for e in (st.get("keys") or []) if e["key_id"] in {k["key_id"] for k in trust["keys"]}])
            except (OSError, ValueError, KeyError, TypeError, ocw_trust.TrustError) as exc:
                print(f"ERROR: cannot use the local key state {a.local_state}: {exc}", file=sys.stderr)
                return EXIT_REFUSED
        act.write_json_atomic(cfg.trust_path, trust, 0o644)
        print(f"trust list written with {len(trust['keys'])} key(s), {len(trust['revoked'])} revocation record(s), from {src}")
        return EXIT_OK
    if a.trust_cmd == "apply":
        try:
            with open(a.file, "rb") as fh:
                raw = fh.read(70000)
            t = ocw_trust.load_trust(cfg.trust_path)
            new, d = ocw_trust.apply_revocation(t, raw)
        except (OSError, ocw_trust.TrustError) as exc:
            if getattr(exc, "code", "") == "replayed":
                print(f"Nothing to do: {exc}")
                return EXIT_OK
            print(f"ERROR: {exc}", file=sys.stderr)
            return EXIT_REFUSED
        act.write_json_atomic(cfg.trust_path, new, 0o644)
        _audit(cfg, host, "release_keys.revocation_applied", {**d, "source": "ocw-updater trust apply", "via": "cli", "correlation_id": None})
        print(f"Revocation applied: serial {d['from_serial']} → {d['to_serial']}. Reason: {d['reason']}")
        print("  revoked: " + (", ".join(d["revoked"]) or "none") + "   new keys: " + (", ".join(d["added"]) or "none"))
        app = _apply_to_application(cfg, host, a.file)
        print(app)
        return EXIT_OK
    if a.trust_cmd == "add":
        try:
            with open(a.file, "rb") as fh:
                entry = json.loads(fh.read(8192).decode("utf-8"))
            entry = ocw_trust._check_entry(entry)
            t = ocw_trust.load_trust(cfg.trust_path)
        except (OSError, ValueError, ocw_trust.TrustError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return EXIT_REFUSED
        if entry["role"] != "release" or entry["status"] != "active":
            print("refused: only an active RELEASE key can be added by hand (the standby changes only by a signed revocation).", file=sys.stderr)
            return EXIT_REFUSED
        if any(k["key_id"] == entry["key_id"] or k["public_key"] == entry["public_key"] for k in t["keys"]):
            print("refused: that key is already pinned.", file=sys.stderr)
            return EXIT_REFUSED
        print(f"This trusts key {entry['key_id']} to sign releases for this server. Only do this with a key from a source you trust "
              "(README: 'If the signing key is compromised').")
        if not _confirm(a, "Type TRUST to confirm: ", "TRUST"):
            print("not confirmed; nothing was changed.", file=sys.stderr)
            return EXIT_REFUSED
        t["keys"] = sorted(t["keys"] + [entry], key=lambda k: k["key_id"])
        act.write_json_atomic(cfg.trust_path, t, 0o644)
        _audit(cfg, host, "release_keys.updated", {"added": entry["key_id"], "source": "ocw-updater trust add", "via": "cli", "correlation_id": None})
        print(f"key {entry['key_id']} added.")
        return EXIT_OK
    return EXIT_REFUSED


def _apply_to_application(cfg, host, path):
    """Keep the application's own key list (used by the update check and the Updates screen) in step with root's:
    run its CLI as the application account (never as root)."""
    if not cfg.app_user:
        return f"Note: run `sudo ocw-updater keys apply-revocation {path}` too, so the application's own key list matches."
    py = os.path.join(cfg.current, ".venv", "bin", "python")
    # from the release directory (`server` is importable only there; root's own working directory may be unreadable to the
    # application account), exactly as the ocw-updater command does it
    rc, out = host.run(["runuser", "-u", cfg.app_user, "--", "sh", "-c", 'cd "$1" && shift && exec "$@"', "sh", cfg.current,
                        "env", f"OPA_DATA_DIR={cfg.data}", "PYTHONDONTWRITEBYTECODE=1", py, "-m", "server.updater", "keys",
                        "apply-revocation", path], timeout=120)
    return ("The application's own key list was updated too." if rc == 0 else
            "Root's list is updated, but the application's own key list was not (" + out.strip()[-120:] +
            "); run `sudo ocw-updater keys apply-revocation " + path + "`.")


def cmd_storage_check(a, cfg, host):
    """5.69.0: look at the storage as root and write <data>/upgrade/storage-status.json (what the application merges with its own reading)."""
    if not _need_root(cfg):
        return EXIT_REFUSED

    def go():
        up = _updater(cfg, host)
        try:
            res = up.run_storage_check()
        except (OSError, ValueError) as exc:
            print(f"refused: the storage check could not be written ({type(exc).__name__}).", file=sys.stderr)
            return EXIT_REFUSED
        words = {"encrypted": "Encrypted", "not_encrypted": "Not encrypted", "cant_tell": "Can't tell"}
        print(f"Storage: {words.get(res['overall'], res['overall'])}" + (f" ({res['method']})" if res.get("method") else "") + (f": {res['reason']}" if res.get("reason") else ""))
        for p in res["paths"]:
            print(f"  {p['kind']:<9} {words.get(p['status'], p['status'])}" + (f", {p['method']}" if p.get("method") else "") + (f", {p['reason']}" if p.get("reason") else ""))
        return EXIT_OK
    return _locked(cfg, go)


def cmd_nginx_sync(a, cfg, host):
    if not _need_root(cfg):
        return EXIT_REFUSED
    cid = "upg-" + uuid.uuid4().hex[:8]

    def go():
        up = _updater(cfg, host)
        cur = act.installed_version(cfg)
        up.st = {"correlation_id": cid, "version_to": cur, "version_from": cur, "manifest": {"nginx_template_changed": True, "nginx_change_required": True}}
        try:
            up.nginx_prepare()
            changed = up.nginx_apply()
        except act.StepFailed as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return EXIT_REFUSED
        up.audit("upgrade.nginx_synced", {"changed": changed, "version": cur, "via": "cli"}, actor_email=_actor())
        print("nginx site updated and reloaded (maintenance page support)." if changed else "the nginx site already matches this release's template.")
        return EXIT_OK
    return _locked(cfg, go)


# --- argument parsing ------------------------------------------------------------------------------------------------


def build_parser():
    p = argparse.ArgumentParser(prog="ocw-updater", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("status")
    s.add_argument("--json", action="store_true")
    s.add_argument("--report", action="store_true", help="print the report of an upgrade run instead (the last one, or the one named)")
    s.add_argument("run", nargs="?", help="with --report: a run reference such as upg-1a2b3c4d (default: the last run)")
    s.add_argument("--last", action="store_true", help="with --report: the last run (the default)")
    s.add_argument("--list", action="store_true", help="with --report: list the runs instead")
    s.set_defaults(fn=cmd_status)
    s = sub.add_parser("log")
    s.add_argument("run", nargs="?", help="a run reference such as upg-1a2b3c4d (default: the last run)")
    s.add_argument("--last", action="store_true", help="the last run (the default)")
    s.add_argument("--list", action="store_true", help="list the runs instead")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_log)
    s = sub.add_parser("service-settings")
    s.add_argument("--version", required=True)
    s.set_defaults(fn=cmd_service_settings)
    s = sub.add_parser("stage")
    s.add_argument("target")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_stage)
    s = sub.add_parser("apply")
    s.add_argument("version")
    s.add_argument("--at")
    s.add_argument("--tz", default="UTC")
    s.add_argument("--yes", action="store_true", help="with --confirm-text: do not prompt (the text must still match)")
    s.add_argument("--confirm-text", dest="confirm_text")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_apply)
    s = sub.add_parser("cancel")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_cancel)
    s = sub.add_parser("rollback")
    s.add_argument("--json", action="store_true")
    s.add_argument("--confirm-text", dest="confirm_text")
    s.set_defaults(fn=cmd_rollback)
    s = sub.add_parser("restore")
    s.add_argument("--json", action="store_true")
    s.add_argument("--confirm")
    s.set_defaults(fn=cmd_restore)
    s = sub.add_parser("bundle")
    s.add_argument("--json", action="store_true")
    s.add_argument("--correlation")
    s.add_argument("--include-hosts", action="store_true")
    s.set_defaults(fn=cmd_bundle)
    ad = sub.add_parser("addon")
    ads = ad.add_subparsers(dest="addon_cmd", required=True)
    ast_ = ads.add_parser("status")
    ast_.add_argument("--json", action="store_true")
    ai = ads.add_parser("install")
    ai.add_argument("name")
    ai.add_argument("--from-file", dest="from_file", help="the add-on package (its .minisig must sit next to it); default: download it for the installed version")
    au = ads.add_parser("uninstall")
    au.add_argument("name")
    au.add_argument("--confirm-text", dest="confirm_text")
    ad.set_defaults(fn=cmd_addon)
    s = sub.add_parser("refresh-apply")
    s.set_defaults(fn=cmd_refresh_apply)
    s = sub.add_parser("refresh-updater")
    s.add_argument("--recover", action="store_true")
    s.set_defaults(fn=cmd_refresh_updater)
    s = sub.add_parser("clear-failure")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_clear_failure)
    s = sub.add_parser("prune-backups")
    s.add_argument("--json", action="store_true")
    s.add_argument("--keep", type=int)
    s.add_argument("--name", action="append")
    s.add_argument("--confirm")
    s.set_defaults(fn=cmd_prune_backups)
    s = sub.add_parser("backup-key")
    s.add_argument("--json", action="store_true")
    bs = s.add_subparsers(dest="bk_cmd", required=True)
    bl = bs.add_parser("list")
    bl.add_argument("--json", action="store_true")
    bl.add_argument("--ack-serial", "--ack-version", action="store_true", dest="ack_serial")
    ba = bs.add_parser("add")
    ba.add_argument("recipient", nargs="?")
    ba.add_argument("--file")
    ba.add_argument("--label", required=True)
    ba.add_argument("--confirm-text", dest="confirm_text")
    br = bs.add_parser("remove")
    br.add_argument("fingerprint")
    br.add_argument("--stop-backups", action="store_true", dest="stop_backups")
    br.add_argument("--confirm-text", dest="confirm_text")
    s.set_defaults(fn=cmd_backup_key)
    s = sub.add_parser("backup-destination")
    ds = s.add_subparsers(dest="bd_cmd", required=True)
    dset = ds.add_parser("set")
    dset.add_argument("path")
    dset.add_argument("--confirm-text", dest="confirm_text")
    s.set_defaults(fn=cmd_backup_destination)
    s = sub.add_parser("backup")
    bb = s.add_subparsers(dest="backup_cmd", required=True)
    bkeep = bb.add_parser("keep")
    bkeep.add_argument("n", type=int)
    bkeep.add_argument("--confirm-text", dest="confirm_text")
    bdel = bb.add_parser("delete")
    bdel.add_argument("names", nargs="*")
    bdel.add_argument("--key")
    bdel.add_argument("--confirm-text", dest="confirm_text")
    s.set_defaults(fn=cmd_backup)
    s = sub.add_parser("check-backup-library")
    s.set_defaults(fn=cmd_check_backup_library)
    s = sub.add_parser("restore-prepare")
    s.add_argument("file", nargs="?")
    s.add_argument("--from-tar", dest="from_tar")
    s.add_argument("--sha256")
    s.add_argument("--identity-from-tty", action="store_true", dest="identity_from_tty")
    s.add_argument("--from-pipe", action="store_true", dest="from_pipe")
    s.add_argument("--pipe-dir", dest="pipe_dir")
    s.set_defaults(fn=cmd_restore_prepare)
    s = sub.add_parser("storage-check")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_storage_check)
    s = sub.add_parser("nginx-sync")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_nginx_sync)
    t = sub.add_parser("trust")
    t.add_argument("--json", action="store_true")
    ts = t.add_subparsers(dest="trust_cmd", required=True)
    ts.add_parser("list")
    sd = ts.add_parser("seed")
    sd.add_argument("--source")
    sd.add_argument("--force", action="store_true")
    sd.add_argument("--local-state")
    sd.add_argument("--import-local-keys", action="store_true")
    ap = ts.add_parser("apply")
    ap.add_argument("file")
    ad = ts.add_parser("add")
    ad.add_argument("file")
    ad.add_argument("--confirm-text", dest="confirm_text")
    t.set_defaults(fn=cmd_trust)
    return p


USAGE = """\
ocw-updater status [--json]                         what is installed, staged, scheduled; last run; keys; backups
ocw-updater stage <ocw-X.Y.Z.tar.gz | X.Y.Z>        verify + stage a signed release (air-gapped: from a file)   [root]
ocw-updater apply <X.Y.Z> [--at "YYYY-MM-DD HH:MM" [--tz ZONE]]   install a staged release (typed confirmation) [root]
ocw-updater cancel                                  cancel a scheduled upgrade                               [root]
ocw-updater rollback                                put the previous CODE back (typed ROLLBACK)              [root]
ocw-updater restore --confirm RESTORE               put the pre-upgrade ARCHIVE copy back, not an encrypted backup (loses newer data) [root]
ocw-updater bundle [--correlation ID] [--include-hosts]   build a redacted support bundle                    [root]
ocw-updater clear-failure                           allow a version that failed to be tried again            [root]
ocw-updater prune-backups --keep N | --name FILE ... --confirm PRUNE   delete old pre-upgrade copies, not encrypted backups: see backup keep / delete (never the newest) [root]
ocw-updater restore-prepare --from-tar - --sha256 HEX | --from-pipe --sha256 HEX | FILE --identity-from-tty   stage and check an encrypted backup; changes nothing live [root]
ocw-updater trust list | seed | add FILE | apply FILE   the signing keys root trusts                          [root to change]
ocw-updater addon status | install NAME [--from-file F] | uninstall NAME   add-ons such as Folder Builder (signed, root only)  [root to change]
ocw-updater backup-key list | add --file F --label T | remove FINGERPRINT [--stop-backups]   backup keys (public halves), root only
ocw-updater backup-destination set FOLDER           where backups are written [root]
ocw-updater backup keep N | backup delete NAME... | --key FINGERPRINT   how many encrypted backups are kept (N is 3 to 365); delete named ones [root]
ocw-updater check-backup-library                    run the encryption check the Backups page runs, as the application account; changes nothing [root]
ocw-updater storage-check                           look at the storage as root and record it (what System health shows)         [root]
ocw-updater storage status | check | require on|off   the storage status, a re-check, and the break-glass switch of "Require encrypted storage" (run as the application account)
ocw-updater nginx-sync                              apply the current release's nginx template (maintenance page) [root]
ocw-updater refresh-updater [--recover]             refresh the updater's own units and command from the installed release; --recover puts them back after an interrupted refresh [root]
ocw-updater check [--force] | enable-check | disable-check | verify TAR SIG | audit | keys list | keys apply-revocation FILE
                                                    the update check and key tools (run as the application account)
"""

# The update check, `verify`, `audit` and `keys` are the application's own `python -m server.updater`, run as the APPLICATION account (as root
# this drops to it with runuser, so files are never created root-owned). Before the trampoline the shell wrapper did this; the wrapper is now a fixed
# trampoline and this is where the choice lives.
APP_COMMANDS = ("check", "enable-check", "disable-check", "verify", "audit", "keys", "storage")


# What the update check reads from the application's own settings file (the service's EnvironmentFile): the names that decide where it looks
# and how it reaches the network. Nothing else in that file (it holds secrets) is passed on. The trampoline carries only the proxy names from
# the caller; these come from the file, so the command line behaves like the service does.
APP_SETTING_NAMES = ("OPA_UPDATE_CHECK", "OPA_UPDATE_CHANNEL", "OPA_RELEASE_API_URL", "OPA_RELEASE_LIST_URL", "OPA_REVOCATION_URL_BASE",
                     "OPA_REVOCATION_URL", "OPA_RELEASE_BASE_URL", "SSL_CERT_FILE", "SSL_CERT_DIR", "OPA_AUDIT_DB_PATH") + ocw_wrapper.PROXY_VARS
_SETTING_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")


def read_app_settings(path, max_bytes=64 * 1024):
    """{name: value} for the allow-listed names in the settings file: a plain file (a link is refused), at most 64 KiB, `NAME=value` lines with
    optional single or double quotes, values without control characters. Anything unreadable gives {}."""
    out = {}
    if not path:
        return out
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return out
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return out
        raw = os.read(fd, max_bytes + 1)
    except OSError:
        return out
    finally:
        os.close(fd)
    if len(raw) > max_bytes:
        return out
    for line in raw.decode("utf-8", "replace").splitlines():
        if line.lstrip().startswith("#"):
            continue
        m = _SETTING_LINE.match(line)
        if not m or m.group(1) not in APP_SETTING_NAMES:
            continue
        value = m.group(2)
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        if value and len(value) <= 2048 and all(" " <= c <= "~" for c in value):
            out[m.group(1)] = value
    return out


def _caller_name():
    try:
        import pwd
        return pwd.getpwuid(os.geteuid()).pw_name
    except (ImportError, KeyError):
        return "root" if os.geteuid() == 0 else "unknown"


def run_app_command(argv, cfg, run=None):
    """Run `python -m server.updater <argv>` from the current release as the application account. The child gets a fixed small environment, the
    allow-listed settings of the application's own settings file, and the caller's proxy settings (which win); nothing else of the caller's."""
    py = os.path.join(cfg.opt, "current", ".venv", "bin", "python")
    name = _caller_name()
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "OPA_DATA_DIR": cfg.data, "PYTHONDONTWRITEBYTECODE": "1",
           "LOGNAME": name, "USER": name}   # the update check's audit entries name the person who ran it (under sudo, root), as before
    env.update(read_app_settings(cfg.env_file))
    env.update({k: os.environ[k] for k in ocw_wrapper.PROXY_VARS if os.environ.get(k)})
    cmd = [py, "-m", "server.updater"] + list(argv)
    run = run or subprocess.run
    if os.geteuid() == 0:
        if not cfg.app_user:
            print("The updater's config.json has no application account: re-run server/install.sh --refresh-updater.", file=sys.stderr)
            return EXIT_REFUSED
        cmd = ["runuser", "-u", cfg.app_user, "--"] + cmd
    try:
        rc = run(cmd, env=env, cwd=os.path.join(cfg.opt, "current")).returncode
    except KeyboardInterrupt:
        return 130
    except OSError as exc:
        print(f"ocw-updater: could not run {argv[0]}: {exc.strerror or type(exc).__name__}", file=sys.stderr)
        return EXIT_REFUSED
    return 128 - rc if rc < 0 else rc    # a child killed by a signal exits like a shell would (128 + n)


JSON_SELF = ("status", "log", "addon", "backup-key")


def main(argv, cfg, host):
    argv = list(argv) or ["status"]
    if argv[0] in ("help", "-h", "--help"):
        print(USAGE, end="")
        return EXIT_OK
    if argv[0] in APP_COMMANDS:
        return run_app_command(argv, cfg)
    for name in ocw_wrapper.PROXY_VARS:      # proxy settings are for the update check only: no command that changes the installation sees them
        os.environ.pop(name, None)
    try:
        a = build_parser().parse_args(argv)
    except SystemExit as e:
        return EXIT_REFUSED if e.code else EXIT_OK
    if getattr(a, "json", False) and a.cmd not in JSON_SELF:
        # --json: the human text goes to stderr; stdout carries one JSON object (the exit code and the final state, if any)
        import contextlib
        with contextlib.redirect_stdout(sys.stderr):
            rc = a.fn(a, cfg, host)
        print(json.dumps({"command": a.cmd, "exit_code": rc, "state": act.read_json(cfg.state_path)}, default=str))
        return rc
    return a.fn(a, cfg, host)
