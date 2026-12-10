"""Updater self-refresh, step 1 (ADR revision 2): the release tool's classification of install.sh changes (fail closed), the operator marker, the
manifest fields, and the updater's two-record decision table."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

import updater_fakes as uf
from updater_fakes import act
from test_updater_hardening import _git_repo, _files

REPO = Path(__file__).resolve().parent.parent


def install_sh(required="1.0.0", operator="1.0.0", extra="", no_op=None):
    text = f'OCW_INSTALL_SH_REQUIRED_SINCE="{required}"\nOCW_INSTALL_SH_OPERATOR_SINCE="{operator}"\n{extra}'
    if no_op is not None:
        text += f'OCW_INSTALL_SH_NO_OPERATOR_ACTION="{no_op}"\n'
    return text


def tool_for(tmp_path, tags):
    tool, repo, state = _git_repo(tmp_path, tags)
    return tool, repo, state


# ---- the classification gate (fail closed) --------------------------------------------------------------------------------------
def test_an_unchanged_install_sh_needs_no_statement(tmp_path):
    tool, repo, state = tool_for(tmp_path, {"1.0.0": {"server/install.sh": install_sh()}})
    assert tool._install_sh_operator_version(repo, _files(state), "1.1.0") == "1.0.0"


def test_a_changed_install_sh_with_no_statement_stops_the_build(tmp_path):
    tool, repo, state = tool_for(tmp_path, {"1.0.0": {"server/install.sh": install_sh()}})
    changed = dict(state, **{"server/install.sh": install_sh(extra="# a fix\n")})
    with pytest.raises(tool.ReleaseError, match="has no classification"):
        tool._install_sh_operator_version(repo, _files(changed), "1.1.0")


def test_raising_the_operator_marker_to_this_release_is_a_statement(tmp_path):
    tool, repo, state = tool_for(tmp_path, {"1.0.0": {"server/install.sh": install_sh()}})
    changed = dict(state, **{"server/install.sh": install_sh(operator="1.1.0", extra="# new directory\n")})
    assert tool._install_sh_operator_version(repo, _files(changed), "1.1.0") == "1.1.0"


def test_no_operator_action_is_bound_to_the_exact_bytes(tmp_path):
    tool, repo, state = tool_for(tmp_path, {"1.0.0": {"server/install.sh": install_sh()}})
    body = install_sh(extra="# a fresh-install-only addition\n")
    digest = tool.install_sh_classification_hash(body.encode())
    ok = dict(state, **{"server/install.sh": body + f'OCW_INSTALL_SH_NO_OPERATOR_ACTION="{digest}"\n'})
    assert tool.install_sh_classification_hash(ok["server/install.sh"].encode()) == digest      # the line does not hash itself
    assert tool._install_sh_operator_version(repo, _files(ok), "1.1.0") == "1.0.0"
    edited = dict(ok, **{"server/install.sh": ok["server/install.sh"] + "# edited afterwards\n"})
    with pytest.raises(tool.ReleaseError, match="does not match this install.sh"):
        tool._install_sh_operator_version(repo, _files(edited), "1.1.0")


def test_a_missing_or_malformed_or_future_operator_marker_stops_the_build(tmp_path):
    tool, repo, state = tool_for(tmp_path, {"1.0.0": {"server/install.sh": install_sh()}})
    for text in ('OCW_INSTALL_SH_REQUIRED_SINCE="1.0.0"\n', install_sh(operator="soon")):
        with pytest.raises(tool.ReleaseError, match="OCW_INSTALL_SH_OPERATOR_SINCE"):
            tool._install_sh_operator_version(repo, _files(dict(state, **{"server/install.sh": text})), "1.1.0")
    with pytest.raises(tool.ReleaseError, match="newer than the release"):
        tool._install_sh_operator_version(repo, _files(dict(state, **{"server/install.sh": install_sh(operator="9.0.0")})), "1.1.0")


def test_a_tree_without_install_sh_has_no_operator_field(tmp_path):
    tool, repo, state = tool_for(tmp_path, {"1.0.0": {}})
    files = {k: v for k, v in _files(state).items() if k != "server/install.sh"}
    assert tool._install_sh_operator_version(repo, files, "1.1.0") is None


# ---- units: added, removed, renamed or [Install] changed is always the operator's ---------------------------------------------
UNIT = "[Unit]\nDescription=x\n\n[Service]\nExecStart=/bin/true\n\n[Install]\nWantedBy=multi-user.target\n"


def test_unit_structure_changes_force_the_operator_marker_to_this_release(tmp_path):
    tool, repo, state = tool_for(tmp_path, {"1.0.0": {"server/install.sh": install_sh(), "server/ocw-upgrade.service": UNIT}})
    files = _files(state)
    assert tool._units_structure_changed(repo, files, "1.1.0") is False
    added = dict(files, **{"server/ocw-refresh.service": (0o644, b"[Service]\nExecStart=/bin/true\n")})
    assert tool._units_structure_changed(repo, added, "1.1.0") is True
    assert tool._install_sh_operator_version(repo, added, "1.1.0") == "1.1.0"
    removed = {k: v for k, v in files.items() if k != "server/ocw-upgrade-due.timer"}
    assert tool._units_structure_changed(repo, removed, "1.1.0") is True
    install_changed = dict(files, **{"server/ocw-upgrade.service": (0o644, UNIT.replace("multi-user", "graphical").encode())})
    assert tool._units_structure_changed(repo, install_changed, "1.1.0") is True
    other = dict(files, **{"server/ocw-upgrade.service": (0o644, UNIT.replace("/bin/true", "/bin/false").encode())})
    assert tool._units_structure_changed(repo, other, "1.1.0") is False       # a change outside [Install] is what the refresh may carry


def test_the_manifest_names_what_the_refresh_may_replace(tmp_path):
    tool, repo, state = tool_for(tmp_path, {"1.0.0": {"server/install.sh": install_sh()}})
    block = tool._updater_refresh_block(_files(state))
    assert block["version"] == 1 and block["command"] == "server/ocw-updater.sh"
    assert block["units"] == sorted(n.split("/")[-1] for n in state if n.startswith("server/ocw-") and not n.endswith(".sh"))
    assert tool._updater_refresh_block({}) is None


def test_the_repo_install_sh_carries_both_markers():
    text = (REPO / "server" / "install.sh").read_text()
    tool = __import__("release")
    files = {"server/install.sh": (0o644, text.encode())}
    assert tool._install_sh_operator_marker(files, "99.0.0") is not None
    assert tool._install_sh_marker(files, "99.0.0") is not None


# ---- the updater's decision table (the two records) ---------------------------------------------------------------------------
B = {"install_sh_min_version": "5.65.0", "install_sh_operator_version": "5.62.0", "updater_refresh": {"version": 1}}


@pytest.mark.parametrize("manifest,isv,ufv,sr,capable,expected", [
    # nothing to do: either record has reached the minimum
    (B, "5.65.0", "", "on", False, ("proceed", None)),
    (B, "5.62.0", "5.65.0", "on", False, ("proceed", None)),
    (B, "5.66.0", "5.60.0", "on", True, ("proceed", None)),
    # refresh: the install.sh record reached the operator version, the updater can, the switch is on
    (B, "5.62.0", "", "on", True, ("refresh", None)),
    (B, "5.62.0", "5.62.0", "on", True, ("refresh", None)),
    # refused
    (B, "5.62.0", "", "on", False, ("refuse", "not_capable")),          # no helper: today's behaviour
    (B, "5.62.0", "", "off", True, ("refuse", "switch_off")),
    (B, "5.61.0", "", "on", True, ("refuse", "operator_needed")),       # install.sh itself is too old: a person must run it
    (B, "", "5.64.0", "on", True, ("refuse", "operator_needed")),       # a refresh record alone never satisfies the operator version
    ({**B, "install_sh_operator_version": "5.65.0"}, "5.62.0", "", "on", True, ("refuse", "operator_needed")),
    ({k: v for k, v in B.items() if k != "install_sh_operator_version"}, "5.62.0", "", "on", True, ("refuse", "operator_unknown")),
    ({**B, "install_sh_operator_version": "soon"}, "5.62.0", "", "on", True, ("refuse", "operator_unknown")),
    ({k: v for k, v in B.items() if k != "updater_refresh"}, "5.62.0", "", "on", True, ("refuse", "no_refresh_block")),   # an older release's manifest
    ({"install_sh_min_version": "nope"}, "5.62.0", "", "on", True, ("refuse", "bad_min")),
    # old manifests
    ({}, "", "", "on", True, ("proceed", None)),
    ({"requires_install_sh": True}, "", "", "on", True, ("refuse", "no_refresh_block")),
    ({"requires_install_sh": True}, "5.47.0", "", "on", False, ("refuse", "no_refresh_block")),
])
def test_decision_table(manifest, isv, ufv, sr, capable, expected):
    assert act.install_sh_decision(manifest, "5.65.0", isv, ufv, sr, capable) == expected


def test_no_updater_can_refresh_yet():
    assert act.refresh_capable() is False


# ---- the machine: both records are read, the switch defaults on, and the refusal is unchanged --------------------------------
@pytest.fixture
def m(tmp_path):
    return uf.Machine(tmp_path)


def _cfg_set(m, **kw):
    path = m.opt / "updater" / "config.json"
    cfg = json.loads(path.read_text())
    cfg.update(kw)
    path.write_text(json.dumps(cfg))


def test_cfg_reads_both_records_and_the_switch(m):
    assert m.cfg().updater_files_version == "" and m.cfg().self_refresh == "on"
    _cfg_set(m, updater_files_version="5.65.0", self_refresh="off")
    assert m.cfg().updater_files_version == "5.65.0" and m.cfg().self_refresh == "off"
    _cfg_set(m, self_refresh="whatever")
    assert m.cfg().self_refresh == "on"


def test_the_updater_files_record_satisfies_the_minimum_but_a_refused_release_stays_refused_without_a_helper(m):
    from test_updater_hardening import _apply_5_47_0, _set_install_sh_version
    _set_install_sh_version(m, "5.46.0")
    _cfg_set(m, updater_files_version="5.47.0")
    assert _apply_5_47_0(m, {"install_sh_min_version": "5.47.0"}, "upg-00006501") == "completed"


def test_with_neither_record_new_enough_the_release_is_refused_as_before(m):
    from test_updater_hardening import _apply_5_47_0, _set_install_sh_version
    _set_install_sh_version(m, "5.46.0")
    assert _apply_5_47_0(m, {"install_sh_min_version": "5.47.0", "updater_refresh": {"version": 1}, "install_sh_operator_version": "5.46.0"}, "upg-00006502") == "failed"
    assert m.read_state()["reason_code"] == "needs_install_sh"


# ---- install.sh keeps the records and the switch ---------------------------------------------------------------------------
def test_install_sh_keeps_the_switch_and_both_records_and_has_the_flags():
    text = (REPO / "server" / "install.sh").read_text()
    assert "--no-self-refresh" in text and "--self-refresh" in text and '"self_refresh"' in text and "updater_files_version" in text
    assert 'cfg["updater_files_version"] = version' in text
