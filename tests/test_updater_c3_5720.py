"""5.72.0 P2 lane C3: the root side of the backup observability build.

Root history lines for deletions, the readiness file the updater writes for the application, `ocw-updater status` for a person who is not
root, the files version after an apply, the root support bundle's path roots, and the wording of the backup commands."""
import json
import os
import re
import stat
import sys

import pytest

import updater_fakes as uf
from updater_fakes import act
import ocw_backupkeys as bk
import ocw_cli
import ocw_refresh

FOLDER = "/mnt/vault-example/ocw-backups"          # a made-up folder: the tests look for it in places it must not appear
NAME = "ocw-backup-2026121%dT020000Z.tar.gz.age"
IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0


@pytest.fixture
def m(tmp_path):
    return uf.Machine(tmp_path)


def _history(m):
    path = m.opt / "updater" / bk.HISTORY_NAME
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]


def _key_file(m, destination=FOLDER, keep=14, serial=3):
    doc = {"schema": 1, "serial": serial, "keys": [], "destination": destination, "retention": {"keep": keep},
           "changed_at": "2026-12-01T00:00:00Z", "changed_by": "cli:someone"}
    (m.opt / "updater" / bk.FILE_NAME).write_text(json.dumps(doc))
    return doc


# ---- root history lines for deletions (F-M1) ------------------------------------------------------------------------------------------

def _delete(m, monkeypatch, names, plan_names=None, result=None, seen=None):
    """Runs `backup delete --key <fp>` with the application child replaced by a stub that records the history file as it finds it."""
    monkeypatch.setattr(ocw_cli, "_need_root", lambda c: True)
    plan_names = names if plan_names is None else plan_names

    def child(cfg, argv):
        if seen is not None:
            seen.append((argv[0], [dict(l) for l in _history(m)]))
        if argv[0] == "delete-plan":
            return {"folder": FOLDER, "count": len(plan_names), "bytes": 1000, "names": list(plan_names), "includes_newest_good": False,
                    "schedule_on": False, "not_in_index": 0}
        return result if result is not None else {"names": list(plan_names), "bytes_freed": 4096}
    monkeypatch.setattr(ocw_cli, "_bk_child", child)
    return ocw_cli.main(["backup", "delete", "--key", "a" * 64, "--confirm-text", "DELETE"], m.cfg(), m.host)


def test_root_delete_writes_history_before_child(m, monkeypatch):
    names = [NAME % i for i in range(3)]
    seen = []
    assert _delete(m, monkeypatch, names, seen=seen) == 0
    before_delete = dict(seen)["delete"]
    assert [l["change"] for l in before_delete] == ["backup.delete_requested"], "the request line is on disk before the child deletes"
    req, done = _history(m)
    assert req["change"] == "backup.delete_requested" and done["change"] == "backup.deleted"
    assert req["names"] == names and req["count"] == 3 and req["key"] == "a" * 64 and req["names_truncated"] is False
    assert done["names"] == names and done["count"] == 3 and done["bytes_freed"] == 4096 and done["names_truncated"] is False
    assert req["req"] == done["req"] and re.fullmatch(r"[0-9a-f]{16,32}", req["req"])
    for l in (req, done):
        assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", l["at"]) and "actor" in l and "loginuid" in l and "new_serial" not in l


def test_two_deletes_get_different_request_ids(m, monkeypatch):
    assert _delete(m, monkeypatch, [NAME % 1]) == 0
    assert _delete(m, monkeypatch, [NAME % 2]) == 0
    lines = _history(m)
    assert len(lines) == 4 and len({l["req"] for l in lines}) == 2


def test_delete_lines_never_move_the_key_file_version(m, monkeypatch):
    store = bk.Store(str(m.opt / "updater"), owner=None)
    before = store.highest_serial()
    assert _delete(m, monkeypatch, [NAME % 1]) == 0
    assert store.highest_serial() == before


def test_long_delete_lists_are_cut_at_200_names_with_an_exact_count(m, monkeypatch):
    names = ["ocw-backup-2025%02d%02dT020000Z.tar.gz.age" % (1 + i // 28, 1 + i % 28) for i in range(250)]
    assert _delete(m, monkeypatch, names) == 0
    req, done = _history(m)
    assert req["count"] == 250 and len(req["names"]) == 200 and req["names_truncated"] is True
    assert done["count"] == 250 and len(done["names"]) == 200 and done["names_truncated"] is True


def test_delete_is_refused_when_the_request_line_cannot_be_written(m, monkeypatch, capsys):
    seen = []
    monkeypatch.setattr(bk.Store, "append_history", lambda *a, **k: (_ for _ in ()).throw(OSError(28, "No space left on device")))
    assert _delete(m, monkeypatch, [NAME % 1], seen=seen) == ocw_cli.EXIT_REFUSED
    assert [a for a, _h in seen] == ["delete-plan"], "the child that deletes never ran"
    assert "history" in capsys.readouterr().err


def test_a_refused_delete_leaves_the_request_line_and_no_result_line(m, monkeypatch):
    monkeypatch.setattr(ocw_cli, "_need_root", lambda c: True)
    calls = []

    def child(cfg, argv):
        calls.append(argv[0])
        if argv[0] == "delete-plan":
            return {"folder": FOLDER, "count": 1, "bytes": 5, "names": [NAME % 1], "includes_newest_good": False, "schedule_on": False, "not_in_index": 0}
        return None
    monkeypatch.setattr(ocw_cli, "_bk_child", child)
    assert ocw_cli.main(["backup", "delete", NAME % 1, "--confirm-text", "DELETE"], m.cfg(), m.host) == ocw_cli.EXIT_REFUSED
    assert [l["change"] for l in _history(m)] == ["backup.delete_requested"]


# ---- wording (SW-M7, SW-M8) --------------------------------------------------------------------------------------------------------------

def test_cli_says_key_file_version(m, monkeypatch, capsys):
    monkeypatch.setattr(ocw_cli, "_need_root", lambda c: True)
    _key_file(m, destination="/var/backups/opa-compliance-wizard", serial=2)
    assert ocw_cli.main(["backup-key", "list"], m.cfg(), m.host) == 0
    out = capsys.readouterr().out
    assert "key file version 2" in out and "serial" not in out.lower()
    assert ocw_cli.main(["backup", "keep", "30"], m.cfg(), m.host) == 0
    out = capsys.readouterr().out
    assert "key file version 3" in out and "serial" not in out.lower()


def test_no_days_wording_for_keep(m, monkeypatch, capsys):
    monkeypatch.setattr(ocw_cli, "_need_root", lambda c: True)
    _key_file(m, destination="/var/backups/opa-compliance-wizard", keep=30)
    ocw_cli.main(["backup-key", "list"], m.cfg(), m.host)
    out = capsys.readouterr().out
    assert "the newest 30 daily backups" in out and " days" not in out
    ocw_cli.main(["backup", "keep", "10", "--confirm-text", "LOWER"], m.cfg(), m.host)
    out = capsys.readouterr().out
    assert "the newest 10 daily backups" in out and "days" not in out
    assert "the newest 10 daily backups (key file version 4)" in out


def test_ack_version_alias(m):
    ns = ocw_cli.build_parser().parse_args(["backup-key", "list", "--ack-version"]) if hasattr(ocw_cli, "build_parser") else None
    assert ns is not None and ns.ack_serial is True
    assert ocw_cli.build_parser().parse_args(["backup-key", "list", "--ack-serial"]).ack_serial is True


# ---- the readiness file (H9, SW-H7, F-L7) ------------------------------------------------------------------------------------------------

def _ready(m):
    p = m.data / "upgrade" / "updater-ready.json"
    return json.loads(p.read_text()) if p.exists() else None


WORDS = {"inbox_ok": {"ok", "missing", "wrong_owner", "wrong_mode", "unsafe", "unknown"},
         "journal_state": {"none", "applying", "committed", "corrupt", "unknown"},
         "refresh_dir_ok": {"ok", "bad"},
         "path_unit_active": {"active", "stopped", "off", "unknown"},
         "due_timer": {"active", "stopped", "off", "unknown"},
         "backup_grant": {"none", "written", "remade", "unchanged", "removed", "refused", "not_reconciled", "reload_failed"},
         "upgrade_service": {"ok", "failed", "unknown"}}


def test_readiness_file_fixed_words_only(m):
    ocw_refresh.write_ready(m.cfg(), m.host)
    doc = _ready(m)
    assert doc["schema"] == 1 and set(doc) == set(WORDS) | {"schema", "files_version", "written_at", "stale_after_s"}
    for k, allowed in WORDS.items():
        assert doc[k] in allowed, (k, doc[k])
    assert doc["inbox_ok"] == "ok" or not IS_ROOT
    assert isinstance(doc["written_at"], int) and doc["stale_after_s"] == 8 * 86400
    assert stat.S_IMODE(os.stat(m.data / "upgrade" / "updater-ready.json").st_mode) == 0o644


def test_readiness_file_never_carries_text_from_files_an_attacker_can_write(m):
    path = m.opt / "updater" / "config.json"
    cfgdoc = json.loads(path.read_text())
    cfgdoc["updater_files_version"] = "5.1.0 /etc/shadow"
    path.write_text(json.dumps(cfgdoc))
    (m.data / "upgrade" / "backup-grant-state.json").write_text("{\"x\": \"/mnt/secret\"}")
    ocw_refresh.write_ready(m.cfg(), m.host, backup_grant="/mnt/vault-example/x")
    doc = _ready(m)
    assert doc["files_version"] == "" and doc["backup_grant"] == "none"
    assert "/" not in json.dumps(doc)


def test_readiness_file_is_written_at_the_end_of_an_apply_a_refresh_and_a_due_run(m):
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    assert m.updater().apply(m.request("5.47.0")) == "completed"
    first = _ready(m)
    assert first is not None and first["journal_state"] == "none"
    os.unlink(m.data / "upgrade" / "updater-ready.json")
    act.run(m.cfg(), m.host)                                    # what the daily timer starts
    assert _ready(m) is not None
    os.unlink(m.data / "upgrade" / "updater-ready.json")
    ocw_refresh.write_ready(m.cfg(), m.host)
    assert _ready(m) is not None


def test_readiness_file_reports_a_stopped_timer_and_a_bad_refresh_folder(m):
    m.host.stopped_units.add("ocw-upgrade-due.timer")
    os.makedirs(m.opt / "updater" / "refresh", exist_ok=True)
    os.chmod(m.opt / "updater" / "refresh", 0o755)
    ocw_refresh.write_ready(m.cfg(), m.host)
    doc = _ready(m)
    assert doc["due_timer"] == "stopped" and doc["refresh_dir_ok"] == "bad" and doc["path_unit_active"] == "active"


def test_readiness_write_failure_never_fails_the_run_and_is_logged(m, monkeypatch, capsys):
    monkeypatch.setattr(ocw_refresh, "write_ready_file", lambda *a, **k: (_ for _ in ()).throw(OSError(30, "Read-only file system")))
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    assert m.updater().apply(m.request("5.47.0")) == "completed"
    seen = capsys.readouterr()
    assert "updater.ready_not_written" in seen.out + seen.err


def test_a_missing_inbox_is_recreated_for_the_application_account(m, monkeypatch):
    import shutil
    shutil.rmtree(m.data / "upgrade" / "inbox")
    chowned = []
    monkeypatch.setattr(ocw_refresh, "_chown_fd", lambda fd, u, g: chowned.append((u, g)))
    monkeypatch.setattr(act.Cfg, "ids", lambda self: (4321, 4322))
    monkeypatch.setattr(ocw_refresh, "_is_root", lambda: True)
    ocw_refresh.write_ready(m.cfg(), m.host)
    inbox = m.data / "upgrade" / "inbox"
    assert stat.S_IMODE(os.stat(inbox).st_mode) == 0o700 and (inbox / "requests").is_dir()
    assert chowned == [(4321, 4322), (4321, 4322)]
    assert _ready(m)["inbox_ok"] == "ok"


def test_a_wrong_owner_is_put_back_and_a_link_is_never_followed(m, monkeypatch):
    chowned = []
    monkeypatch.setattr(ocw_refresh, "_chown_fd", lambda fd, u, g: chowned.append((u, g)))
    monkeypatch.setattr(act.Cfg, "ids", lambda self: (os.getuid() + 1, os.getgid()))
    monkeypatch.setattr(ocw_refresh, "_is_root", lambda: True)
    assert ocw_refresh.ensure_inbox(m.cfg()) == ("ok", True) and len(chowned) == 2
    requests = m.data / "upgrade" / "inbox" / "requests"
    other = m.root / "elsewhere"
    other.mkdir()
    requests.rmdir()
    os.symlink(other, requests)
    chowned.clear()
    assert ocw_refresh.ensure_inbox(m.cfg())[0] == "unsafe" and len(chowned) == 1, "only the folder, never the link's target"


def test_a_link_at_the_readiness_temp_name_is_never_written_through(m):
    victim = m.root / "victim.txt"
    victim.write_text("keep")
    os.symlink(victim, m.data / "upgrade" / ("updater-ready.json.tmp-%d" % os.getpid()))
    ocw_refresh.write_ready(m.cfg(), m.host)
    assert victim.read_text() == "keep" and _ready(m) is not None


def test_run_makes_the_inbox_for_the_application_not_for_root(m, monkeypatch):
    import shutil
    shutil.rmtree(m.data / "upgrade" / "inbox")
    chowned = []
    monkeypatch.setattr(ocw_refresh, "_chown_fd", lambda fd, u, g: chowned.append((u, g)))
    monkeypatch.setattr(act.Cfg, "ids", lambda self: (4321, 4322))
    monkeypatch.setattr(ocw_refresh, "_is_root", lambda: True)
    act.run(m.cfg(), m.host)
    assert len(chowned) >= 2 and set(chowned) == {(4321, 4322)}


def test_the_key_file_version_survives_a_history_file_over_8_mb(m):
    store = bk.Store(str(m.opt / "updater"), owner=None)
    with open(store.history_path, "w") as fh:
        fh.write(json.dumps({"change": "key_added", "new_serial": 41}) + "\n")
        fh.write(json.dumps({"change": "backup.delete_requested", "names": ["x" * 90] * 100}) + "\n" * 1)
        for _ in range(1000):
            fh.write(json.dumps({"change": "backup.deleted", "names": ["ocw-backup-20260101T020000Z.tar.gz.age"] * 200}) + "\n")
        fh.write(json.dumps({"change": "key_removed", "new_serial": 77}) + "\n")
    assert os.path.getsize(store.history_path) > 8 << 20
    assert store.highest_serial() == 77


# ---- status (H9, H10, D7, B9) --------------------------------------------------------------------------------------------------------------

def test_status_has_an_encrypted_backups_line(m, capsys):
    ocw_cli.main(["status"], m.cfg(), m.host)
    assert re.search(r"^encrypted backups +not set up", capsys.readouterr().out, re.M)
    _key_file(m, keep=21, serial=5)
    ocw_cli.main(["status"], m.cfg(), m.host)
    line = [l for l in capsys.readouterr().out.splitlines() if l.startswith("encrypted backups")][0]
    assert "0 keys" in line and "the newest 21 daily backups" in line and "key file version 5" in line


def test_status_names_a_refused_backup_folder_by_its_code(m, capsys):
    _key_file(m)
    bk.write_refusal_marker(str(m.opt / "updater"), bk.RefusalReason("the folder %s is owned by someone else" % FOLDER, "dest_owner"), 1)
    ocw_cli.main(["status"], m.cfg(), m.host)
    out = capsys.readouterr().out
    assert "dest_owner" in out and "sudo ocw-updater backup-key list" in out


@pytest.mark.skipif(IS_ROOT, reason="root can read every folder, so nothing is unreadable")
def test_status_as_normal_user_has_no_false_alarms(m, capsys):
    refresh = m.opt / "updater" / "refresh"
    os.makedirs(refresh, mode=0o700, exist_ok=True)
    (refresh / "journal.json").write_text("{}")
    os.chmod(refresh / "journal.json", 0)                     # what a person who is not root meets: a record only root may open
    os.chmod(m.data / "upgrade" / "inbox", 0)
    try:
        assert ocw_cli.main(["status"], m.cfg(), m.host) == 0
        out = capsys.readouterr().out
        for bad in ("NOT READY", "inbox MISSING", "UNUSABLE", "PROBLEM", "INTERRUPTED"):
            assert bad not in out, bad
        assert "not readable (run as root)" in out and "Some parts need root: run sudo ocw-updater status" in out
        ocw_cli.main(["status", "--json"], m.cfg(), m.host)
        doc = json.loads(capsys.readouterr().out)
        assert "inbox" in doc["needs_root"] and "refresh record" in doc["needs_root"] and doc["updater"]["inbox_exists"] is None
    finally:
        os.chmod(m.data / "upgrade" / "inbox", 0o700)
        os.chmod(refresh / "journal.json", 0o600)


def test_status_as_root_with_a_missing_inbox_still_says_so(m, capsys):
    import shutil
    shutil.rmtree(m.data / "upgrade" / "inbox")
    ocw_cli.main(["status"], m.cfg(), m.host)
    out = capsys.readouterr().out
    assert "NOT READY" in out and "inbox MISSING" in out and "Some parts need root" not in out
    ocw_cli.main(["status", "--json"], m.cfg(), m.host)
    doc = json.loads(capsys.readouterr().out)
    assert doc["needs_root"] == [] and doc["updater"]["inbox_exists"] is False     # missing for root is False; None means "could not look"


def test_status_files_version_is_current_after_an_apply_that_needed_no_refresh(m, capsys):
    path = m.opt / "updater" / "config.json"
    cfgdoc = json.loads(path.read_text())
    cfgdoc.update(install_sh_version="5.46.0", updater_files_version="5.46.0")
    path.write_text(json.dumps(cfgdoc))
    m.build_release("5.47.0", manifest_over={"install_sh_min_version": "5.46.0"})
    m.put_artifacts("5.47.0")
    assert m.updater().apply(m.request("5.47.0")) == "completed"
    ocw_cli.main(["status"], m.cfg(), m.host)
    out = capsys.readouterr().out
    assert "updater files 5.47.0" in out and "updater files 5.46.0" not in out
    assert _ready(m)["files_version"] == "5.47.0"


def test_files_version_is_not_raised_when_the_manifest_says_nothing_about_the_files(m):
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    assert m.updater().apply(m.request("5.47.0")) == "completed"
    assert m.cfg().updater_files_version == ""


def test_status_says_when_the_files_are_older_than_the_code(m, capsys):
    path = m.opt / "updater" / "config.json"
    cfgdoc = json.loads(path.read_text())
    cfgdoc["updater_files_version"] = "5.40.0"
    path.write_text(json.dumps(cfgdoc))
    os.makedirs(m.opt / "updater" / "lib" / "v5.46.0", exist_ok=True)
    os.symlink("lib/v5.46.0", m.opt / "updater" / "current")             # the installed updater code is release 5.46.0
    ocw_cli.main(["status"], m.cfg(), m.host)
    out = capsys.readouterr().out
    assert "updater files 5.40.0" in out
    assert "the units and the command were last changed in 5.40.0" in out and "(the code is release 5.46.0; " in out


# ---- journal and bundle: no backup folder (F-H2) ---------------------------------------------------------------------------------------------

def test_grant_journal_line_has_no_folder_path(m, capsys):
    _key_file(m, destination=str(m.root / "vault-example" / "backups"))
    os.makedirs(m.root / "systemd", exist_ok=True)
    (m.root / "vault-example" / "backups").mkdir(parents=True, exist_ok=True)
    up = m.updater()
    up.st = {"correlation_id": "upg-00000001"}
    up.persist = lambda: None
    up.audit("backup.destination_grant", {"action": "written", "path": str(m.root / "vault-example" / "backups"), "reason_code": None})
    out = capsys.readouterr()
    assert "vault-example" not in out.out + out.err
    entries = [json.loads(l) for l in (m.data / "audit_log.jsonl").read_text().splitlines()]
    assert any(e["action"] == "backup.destination_grant" and "vault-example" in e["details"].get("path", "") for e in entries), "the Audit Log keeps the path"


def test_bundle_redacts_the_backup_folder_and_updater_folder(m):
    import ocw_bundle
    _key_file(m)
    roots = m.cfg().path_roots()
    labels = dict(roots)
    assert labels[FOLDER] == "<backup-folder>" and labels[str(m.opt / "updater")] == "<updater>"
    red = ocw_bundle.Redactor(secret_values=[], include_hosts=True, path_roots=roots)
    text = red.redact("failed writing %s/ocw-backup-x.part and read %s/backup-keys.json" % (FOLDER, m.opt / "updater"))
    assert FOLDER not in text and "<backup-folder>/ocw-backup-x.part" in text and "<updater>/backup-keys.json" in text


def test_a_failed_upgrade_bundle_holds_no_backup_folder(m):
    import tarfile
    _key_file(m)
    m.host.fake_journal["ocw-upgrade"] = "could not write to %s: Permission denied\n" % FOLDER
    m.host.fake_journal["opa-compliance-wizard"] = '{"level":"ERROR","msg":"backup folder %s"}\n' % FOLDER
    act.audit_append(m.cfg(), "backup.destination_changed", {"correlation_id": "upg-ffff0002", "path": FOLDER, "serial": 3})
    m.host.unhealthy_versions.add("5.47.0")
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    assert m.updater().apply(m.request("5.47.0", correlation_id="upg-ffff0002")) == "rolled_back"
    name = m.read_state()["bundle"]["name"]
    blob = ""
    with tarfile.open(m.data / "upgrade" / "bundles" / name, "r:gz") as t:
        for mem in t:
            blob += t.extractfile(mem).read().decode("utf-8", "replace")
    assert FOLDER not in blob and "vault-example" not in blob
    assert "<backup-folder>" in blob


def test_every_root_redactor_gets_the_path_roots():
    import ast
    base = os.path.dirname(act.__file__)
    for fn in ("ocw_activate.py", "ocw_cli.py"):
        tree = ast.parse(open(os.path.join(base, fn)).read())
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "attr", getattr(n.func, "id", "")) == "Redactor"]
        assert calls, fn
        for c in calls:
            assert "path_roots" in {k.arg for k in c.keywords}, (fn, c.lineno)


# ---- found by the real rollback on a lab VM: a busy lock must not make the path unit spin until systemd gives up ---------------------------------

def _hold_lock(m):
    return act.take_lock(m.cfg())


def test_a_busy_lock_with_a_waiting_request_waits_instead_of_spinning(m):
    fd = _hold_lock(m)
    try:
        (m.data / "upgrade" / "inbox" / "requests" / "upg-00000009.json").write_text("{}")
        t0 = m.host.clock
        assert act.run(m.cfg(), m.host) == 0
        assert m.host.clock - t0 >= 5, "a run that finds the lock taken and a request waiting pauses, so ocw-upgrade.path is not triggered again at once"
        assert (m.data / "upgrade" / "inbox" / "requests" / "upg-00000009.json").exists()
    finally:
        os.close(fd)


def test_a_busy_lock_with_nothing_waiting_returns_at_once(m):
    fd = _hold_lock(m)
    try:
        t0 = m.host.clock
        assert act.run(m.cfg(), m.host) == 0 and m.host.clock == t0
    finally:
        os.close(fd)


def test_the_daily_run_restarts_a_path_unit_that_gave_up(m, capsys):
    m.host.stopped_units.add("ocw-upgrade.path")
    assert act.run(m.cfg(), m.host) == 0
    assert "ocw-upgrade.path" not in m.host.stopped_units
    assert ("systemctl", "reset-failed", "ocw-upgrade.path") in m.host.calls and ("start", "ocw-upgrade.path") in m.host.calls
    assert "updater.repaired" in capsys.readouterr().out
    assert _ready(m)["path_unit_active"] == "active"


def test_a_unit_that_is_switched_off_is_left_off(m):
    m.host.broken_units.add("ocw-upgrade-due.timer")           # the fake's "not enabled"
    act.run(m.cfg(), m.host)
    assert ("start", "ocw-upgrade-due.timer") not in m.host.calls
    assert _ready(m)["due_timer"] == "off"


def test_the_readiness_file_says_when_the_upgrade_service_failed(m):
    real = m.host.unit_prop
    m.host.unit_prop = lambda unit, prop: "failed" if (unit, prop) == ("ocw-upgrade.service", "ActiveState") else real(unit, prop)
    ocw_refresh.write_ready(m.cfg(), m.host)
    assert _ready(m)["upgrade_service"] == "failed"


def test_rollback_leaves_the_updater_code_where_it_is(m):
    """The updater runs from <updater>/current, not from a release: a rollback changes `current` of the application only, so the fixes in the
    updater's code stay in force on a rolled-back server."""
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    assert m.updater().apply(m.request("5.47.0")) == "completed"
    before = act.updater_release(m.cfg())
    assert before == "5.47.0"
    assert ocw_cli.main(["rollback", "--confirm-text", "ROLLBACK"], m.cfg(), m.host) == 0
    assert os.readlink(m.opt / "current") == "releases/5.46.0" and act.updater_release(m.cfg()) == before


def test_rollback_restarts_a_path_unit_that_gave_up(m):
    m.build_release("5.47.0")
    m.put_artifacts("5.47.0")
    assert m.updater().apply(m.request("5.47.0")) == "completed"
    m.host.stopped_units.add("ocw-upgrade.path")
    assert ocw_cli.main(["rollback", "--confirm-text", "ROLLBACK"], m.cfg(), m.host) == 0
    assert "ocw-upgrade.path" not in m.host.stopped_units and ("start", "ocw-upgrade.path") in m.host.calls


def test_cli_apply_resets_a_start_limited_service_before_it_starts_it(m, capsys):
    m.build_release("5.47.0")
    m.host.schema_on_start["5.47.0"] = 10
    assert ocw_cli.main(["stage", str(m.releases_dir / "ocw-5.47.0.tar.gz")], m.cfg(), m.host) == 0
    state = {"limit": True}
    orig = m.host._systemctl

    def sysctl(args):
        words = [a for a in args if not a.startswith("-")]
        if words[:1] == ["reset-failed"] and "ocw-upgrade.service" in words:
            state["limit"] = False
        if words[:2] == ["start", "ocw-upgrade.service"] and state["limit"]:
            return 1, "start-limit-hit"
        return orig(args)
    m.host._systemctl = sysctl
    assert ocw_cli.main(["apply", "5.47.0", "--confirm-text", "5.47.0"], m.cfg(), m.host) == 0, capsys.readouterr()
    assert os.readlink(m.opt / "current") == "releases/5.47.0", "the request was taken: the service started after the reset"


def _slow_cfg(m):
    return act.Cfg({**m.env, "OCW_FAST": "0"})


def test_apply_does_not_wait_for_hours_when_the_updater_never_picks_the_request_up(m, capsys):
    import argparse
    m.host.unit_prop = lambda unit, prop: "failed" if prop == "ActiveState" else ""
    t0 = m.host.clock
    rc = ocw_cli.follow(argparse.Namespace(json=False), _slow_cfg(m), m.host, "upg-0badc0de")
    seen = capsys.readouterr().err
    assert rc == ocw_cli.EXIT_OPERATOR and m.host.clock - t0 <= 150
    assert "has not picked up" in seen and "sudo systemctl reset-failed ocw-upgrade.path ocw-upgrade.service" in seen
    assert sum(1 for c in m.host.calls if c[:3] == ("systemctl", "reset-failed", "ocw-upgrade.service")) >= 1, "one repair try on the way"


def test_apply_keeps_waiting_while_the_service_is_busy_with_an_earlier_request(m):
    import argparse
    m.host.unit_prop = lambda unit, prop: "active" if prop == "ActiveState" else ""
    cfg = _slow_cfg(m)
    t0 = m.host.clock
    calls = []
    orig_sleep = m.host.sleep

    def sleep(sec):
        orig_sleep(sec)
        if m.host.clock - t0 > 600:
            raise KeyboardInterrupt
    m.host.sleep = sleep
    with pytest.raises(KeyboardInterrupt):
        ocw_cli.follow(argparse.Namespace(json=False), cfg, m.host, "upg-0badc0de")
