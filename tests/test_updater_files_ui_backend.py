"""Updater self-refresh, the application side: the preflight line on the approval screen, the Updates page state, and the System health item. The
approval screen's rule is pinned to the root updater's own decision table, so the two cannot drift."""
import json
import sys
from pathlib import Path

import pytest

import updater_fakes as uf  # noqa: F401  (puts the root updater's modules on the path)
import ocw_activate as act
from server.updater import service, upgrade

B = {"install_sh_min_version": "5.65.0", "install_sh_operator_version": "5.62.0", "updater_refresh": {"version": 1}}
VIEW_B = {"install_sh_min_version": "5.65.0", "install_sh_operator_version": "5.62.0", "updater_refresh_version": 1, "requires_install_sh": False}


@pytest.fixture
def app(tmp_path, monkeypatch):
    opt = tmp_path / "opt"
    (opt / "updater").mkdir(parents=True)
    data = tmp_path / "data"
    (data / "upgrade").mkdir(parents=True)
    monkeypatch.setenv(upgrade.OPT_DIR_ENV, str(opt))
    monkeypatch.setenv("OPA_DATA_DIR", str(data))
    monkeypatch.delenv("OPA_UPGRADE_DIR", raising=False)
    monkeypatch.setenv("OPA_SYSTEMD_DIR", str(tmp_path / "units"))
    (tmp_path / "units").mkdir()

    class A:
        pass
    a = A()
    a.opt, a.data, a.units = opt, data, tmp_path / "units"

    def records(**kw):
        (opt / "updater" / "config.json").write_text(json.dumps(kw))

    def helper(on=True):
        p = a.units / "ocw-refresh.service"
        p.unlink(missing_ok=True)
        if on:
            p.write_text("x")
    a.records, a.helper = records, helper
    return a


def test_the_approval_rule_is_the_root_updaters_rule(app):
    table = [
        (VIEW_B, B, {"install_sh_version": "5.65.0"}, True), (VIEW_B, B, {"updater_files_version": "5.65.0", "install_sh_version": "5.50.0"}, True),
        (VIEW_B, B, {"install_sh_version": "5.62.0"}, True), (VIEW_B, B, {"install_sh_version": "5.62.0"}, False),
        (VIEW_B, B, {"install_sh_version": "5.62.0", "self_refresh": "off"}, True), (VIEW_B, B, {"install_sh_version": "5.62.0", "self_refresh": "Off"}, True),
        (VIEW_B, B, {"install_sh_version": "5.61.0"}, True), ({**VIEW_B, "updater_refresh_version": 2}, {**B, "updater_refresh": {"version": 2}}, {"install_sh_version": "5.62.0"}, True),
        ({k: v for k, v in VIEW_B.items() if k != "install_sh_operator_version"}, {k: v for k, v in B.items() if k != "install_sh_operator_version"},
         {"install_sh_version": "5.62.0"}, True),
        ({**VIEW_B, "updater_refresh_version": None}, {"install_sh_min_version": "5.65.0"}, {"install_sh_version": "5.62.0"}, True),
        ({"requires_install_sh": True}, {"requires_install_sh": True}, {"install_sh_version": "5.47.0"}, False), ({}, {}, {}, True),
    ]
    for view, root_manifest, rec, capable in table:
        want = act.install_sh_decision(root_manifest, "5.65.0", rec.get("install_sh_version", ""), rec.get("updater_files_version", ""), "off" if rec.get("self_refresh", "on") != "on" else "on", capable)
        got = upgrade.installer_decision(view, "5.65.0", rec, capable)
        assert got == want, (view, rec, capable, got, want)


def test_the_preflight_says_the_updater_will_do_it_itself(app):
    app.records(install_sh_version="5.62.0")
    app.helper(True)
    item = upgrade.installer_step({**VIEW_B, "version": "5.65.0"}, "5.65.0")
    assert item["id"] == "installer" and item["ok"] is True
    assert "The updater does this itself after the upgrade passes its health checks." in item["text"]
    assert "If the refresh fails, it puts the old files back; if it cannot, it says so and pauses upgrades." in item["text"]
    assert "If it is interrupted, this page says how to finish it. You should not need to run the installer." in item["text"]


@pytest.mark.parametrize("method,expect,absent", [
    ("get-ocw", "`sudo bash get-ocw.sh --refresh-updater --version 5.65.0`", "install.sh"),
    ("release-folder", "`sudo server/install.sh --refresh-updater` from the unpacked release folder", "get-ocw"),
])
def test_the_preflight_names_the_exact_command_for_the_install_method(app, method, expect, absent):
    app.records(install_sh_version="5.62.0", install_method=method)
    app.helper(False)                                      # an updater that cannot refresh itself yet
    item = upgrade.installer_step(VIEW_B, "5.65.0")
    assert item["ok"] is False and expect in item["text"] and absent not in item["text"]
    assert "needs installer version 5.65.0 or newer; this server's installer is 5.62.0" in item["text"] and "cannot refresh its own files itself yet" in item["text"]


def test_an_unrecorded_method_names_both_commands_and_never_the_bare_installer(app):
    app.records(install_sh_version="5.62.0")
    app.helper(False)
    text = upgrade.installer_step(VIEW_B, "5.65.0")["text"]
    assert "get-ocw.sh --refresh-updater --version 5.65.0" in text and "`sudo server/install.sh --refresh-updater` from the unpacked release folder" in text
    assert "`sudo server/install.sh`" not in text


def test_a_release_that_changes_nothing_there_adds_no_line_and_the_preview_view_carries_the_fields(app):
    app.records(install_sh_version="5.65.0")
    assert upgrade.installer_step(VIEW_B, "5.65.0") is None and upgrade.installer_step({}, "5.65.0") is None
    raw = json.dumps({"schema": 1, "version": "5.65.0", **B, "requires_install_sh": True}).encode()
    view = upgrade._manifest_view(raw, "5.65.0")
    assert view["install_sh_min_version"] == "5.65.0" and view["updater_refresh_version"] == 1 and view["install_sh_operator_version"] == "5.62.0"
    bad = json.dumps({"schema": 1, "version": "5.65.0", "updater_refresh": {"version": True}}).encode()
    assert upgrade._manifest_view(bad, "5.65.0")["updater_refresh_version"] is None


def test_the_updates_page_state_shows_only_a_failed_or_skipped_refresh_with_fixed_sentences(app):
    assert upgrade.updater_files_view() is None
    path = app.data / "upgrade" / "refresh-state.json"
    path.write_text(json.dumps({"schema": 1, "state": "ok", "code": "refreshed", "message": "fine", "version": "5.65.0", "at": 1, "command": None}))
    assert upgrade.updater_files_view() is None
    app.records(install_sh_version="5.62.0", install_method="get-ocw")
    path.write_text(json.dumps({"schema": 1, "state": "failed", "code": "unit_not_loaded", "message": "/opt/x/updater/refresh/plan.json " + "x" * 900,
                               "version": "5.65.0", "at": 7, "command": "rm -rf /"}))
    v = upgrade.updater_files_view()
    assert v["state"] == "failed" and v["unfinished"] is False and v["reason"] == "a unit did not load after the change"
    assert "/opt" not in json.dumps(v) and "message" not in v                          # the raw text (it can carry paths) is never sent
    assert v["command"] == "sudo ocw-updater refresh-updater"                           # fixed, never the file's text
    assert v["installer_command"] == "`sudo bash get-ocw.sh --refresh-updater --version 5.65.0`"
    path.write_text("not json")
    assert upgrade.updater_files_view() is None


@pytest.mark.parametrize("code", ["undo_failed", "helper_failed", "no_result", "internal_error", "corrupt"])
def test_a_refresh_that_did_not_finish_gets_the_recover_command(app, code):
    (app.data / "upgrade" / "refresh-state.json").write_text(json.dumps({"schema": 1, "state": "failed", "code": code, "message": "x", "version": "5.65.0"}))
    v = upgrade.updater_files_view()
    assert v["unfinished"] is True and v["command"] == "sudo ocw-updater refresh-updater --recover"


def test_the_version_in_the_state_file_is_checked_before_it_goes_into_a_command(app):
    app.records(install_sh_version="5.62.0", install_method="get-ocw")
    (app.data / "upgrade" / "refresh-state.json").write_text(json.dumps({"schema": 1, "state": "failed", "code": "smoke_failed", "message": "x",
                                                                          "version": "5.47.0; rm -rf /", "at": 1}))
    v = upgrade.updater_files_view()
    assert v["version"] is None and "rm -rf" not in json.dumps(v) and "--version X.Y.Z" in v["installer_command"]


def test_the_installer_options_are_plain_commands_for_the_copyable_boxes(app):
    assert upgrade.installer_options("get-ocw", "5.67.0") == [{"when": "installed with get-ocw.sh", "command": "sudo bash get-ocw.sh --refresh-updater --version 5.67.0", "where": ""}]
    assert [o["command"] for o in upgrade.installer_options("release-folder", "5.67.0")] == ["sudo server/install.sh --refresh-updater"]
    both = upgrade.installer_options(None, "5.67.0")
    assert len(both) == 2 and all("`" not in o["command"] and "`" not in o["when"] for o in both)
    app.records(install_sh_version="5.62.0", install_method="get-ocw")
    (app.data / "upgrade" / "refresh-state.json").write_text(json.dumps({"schema": 1, "state": "skipped", "code": "skipped", "message": "x", "version": "5.67.0", "at": 1}))
    assert upgrade.updater_files_view()["installer_options"][0]["command"] == "sudo bash get-ocw.sh --refresh-updater --version 5.67.0"


def test_an_unfinished_refresh_fails_the_preflight_with_the_recover_command(app, monkeypatch):
    """The root updater refuses every apply while a refresh is unfinished (refresh_blocked, after the MFA): the page says so before that."""
    import shutil
    monkeypatch.setattr(upgrade, "unset_gate_with_old_activator", lambda: False)
    monkeypatch.setattr(upgrade, "updater_state", lambda: {"ready": True, "activator": None, "message": ""})
    (app.data / "upgrade" / "refresh-state.json").write_text(json.dumps({"schema": 1, "state": "failed", "code": "helper_failed", "message": "x", "version": "5.67.0", "at": 1}))
    items = upgrade.preflight({"version": "5.67.0"}, 1000, {"installed_version": "5.66.1", "target_version": "5.67.0"}, None)
    item = next(i for i in items if i["id"] == "updater_files_refresh")
    assert item["ok"] is False and item["text"] == ("A refresh of the updater's own files did not finish. Upgrades are paused until you run "
                                                     "`sudo ocw-updater refresh-updater --recover` on the server.")
    (app.data / "upgrade" / "refresh-state.json").write_text(json.dumps({"schema": 1, "state": "failed", "code": "undone_after_interrupt", "message": "x", "version": "5.67.0", "at": 1}))
    assert "updater_files_refresh" not in {i["id"] for i in upgrade.preflight({"version": "5.67.0"}, 1000, {"installed_version": "5.66.1"}, None)}
    # 5.67.0 round 4: the page can tell a cleared record (files not checked) from an undone refresh
    assert upgrade.updater_files_view()["code"] == "undone_after_interrupt" and upgrade.updater_files_view()["unchecked"] is False
    (app.data / "upgrade" / "refresh-state.json").write_text(json.dumps({"schema": 1, "state": "failed", "code": "record_cleared", "message": "x", "version": "5.67.0", "at": 1}))
    view = upgrade.updater_files_view()
    assert view["code"] == "record_cleared" and view["unchecked"] is True and view["unfinished"] is False
