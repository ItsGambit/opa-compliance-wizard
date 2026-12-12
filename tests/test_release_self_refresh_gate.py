"""Updater self-refresh, step 1 (ADR revision 2): the release tool's classification of install.sh changes (fail closed), the operator marker, the
manifest fields, and the updater's two-record decision table."""
import hashlib
import json
import os
import re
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
def classify(tool, repo, state, version, **kw):
    return tool._install_sh_operator_version(repo, _files(state), version, **kw)


def test_an_unchanged_installer_needs_no_statement(tmp_path):
    tool, repo, state = tool_for(tmp_path, {"1.0.0": {"server/install.sh": install_sh()}})
    assert classify(tool, repo, state, "1.1.0") == "1.0.0"


def test_a_changed_install_sh_with_no_statement_stops_the_build(tmp_path):
    tool, repo, state = tool_for(tmp_path, {"1.0.0": {"server/install.sh": install_sh()}})
    changed = dict(state, **{"server/install.sh": install_sh(extra="# a fix\n")})
    with pytest.raises(tool.ReleaseError, match="no classification"):
        classify(tool, repo, changed, "1.1.0")


def test_raising_the_operator_marker_to_this_release_is_a_statement(tmp_path):
    tool, repo, state = tool_for(tmp_path, {"1.0.0": {"server/install.sh": install_sh()}})
    changed = dict(state, **{"server/install.sh": install_sh(operator="1.1.0", extra="# new directory\n")})
    assert classify(tool, repo, changed, "1.1.0") == "1.1.0"


def stated(tool, state, extra_files=None):
    """`state` with install.sh carrying a NO_OPERATOR_ACTION line for the installer files as they are."""
    state = dict(state, **(extra_files or {}))
    digest = tool.installer_classification_hash(_files(state))
    state["server/install.sh"] = state["server/install.sh"] + f'OCW_INSTALL_SH_NO_OPERATOR_ACTION="{digest}"\n'
    assert tool.installer_classification_hash(_files(state)) == digest        # the line does not hash itself
    return state


def test_no_operator_action_is_bound_to_the_exact_bytes(tmp_path):
    tool, repo, state = tool_for(tmp_path, {"1.0.0": {"server/install.sh": install_sh()}})
    ok = stated(tool, dict(state, **{"server/install.sh": install_sh(extra="# a fresh-install-only addition\n")}))
    assert classify(tool, repo, ok, "1.1.0") == "1.0.0"
    edited = dict(ok, **{"server/install.sh": ok["server/install.sh"] + "# edited afterwards\n"})
    with pytest.raises(tool.ReleaseError, match="does not match"):
        classify(tool, repo, edited, "1.1.0")


def test_a_missing_or_malformed_or_future_operator_marker_stops_the_build(tmp_path):
    tool, repo, state = tool_for(tmp_path, {"1.0.0": {"server/install.sh": install_sh()}})
    for text in ('OCW_INSTALL_SH_REQUIRED_SINCE="1.0.0"\n', install_sh(operator="soon")):
        with pytest.raises(tool.ReleaseError, match="OCW_INSTALL_SH_OPERATOR_SINCE"):
            classify(tool, repo, dict(state, **{"server/install.sh": text}), "1.1.0")
    with pytest.raises(tool.ReleaseError, match="newer than the release"):
        classify(tool, repo, dict(state, **{"server/install.sh": install_sh(operator="9.0.0")}), "1.1.0")


def test_a_tree_without_install_sh_has_no_operator_field(tmp_path):
    tool, repo, state = tool_for(tmp_path, {"1.0.0": {}})
    files = {k: v for k, v in _files(state).items() if k != "server/install.sh"}
    assert tool._install_sh_operator_version(repo, files, "1.1.0") is None


# fix 1: an operator version above the minimum raises the minimum
def test_an_operator_version_above_the_minimum_raises_the_minimum(tmp_path):
    tool, repo, state = tool_for(tmp_path, {"1.0.0": {"server/install.sh": install_sh()}})
    changed = dict(state, **{"server/install.sh": install_sh(required="1.0.0", operator="1.1.0", extra="# new directory\n")})
    assert tool._install_sh_min_version(repo, _files(changed), "1.1.0") == "1.0.0"            # nothing else raised it
    op = classify(tool, repo, changed, "1.1.0")
    assert tool._min_with_operator("1.0.0", op) == "1.1.0" and tool._min_with_operator("1.2.0", op) == "1.2.0" and tool._min_with_operator("1.0.0", None) == "1.0.0"
    assert tool._requires_install_sh(repo, _files(changed), "1.1.0") is True                   # a 5.47.0 updater refuses too


# fix 2: units from the tree, and the stop when the structure changes
UNIT = "[Unit]\nDescription=x\n\n[Service]\nExecStart=/bin/true\n\n[Install]\nWantedBy=multi-user.target\n"
NEW_UNIT = "[Unit]\nDescription=new\n\n[Service]\nExecStart=/bin/true\n"


def test_a_unit_added_stops_the_build_until_the_marker_is_raised_and_the_minimum_remembers_it(tmp_path):
    tool, repo, state = tool_for(tmp_path, {"1.0.0": {"server/install.sh": install_sh(), "server/ocw-upgrade.service": UNIT},
                                            "1.1.0": {"server/install.sh": install_sh(operator="1.1.0"), "server/ocw-extra.service": NEW_UNIT},
                                            "1.2.0": {}})
    # building 1.1.0 again from the 1.1.0 tree: the unit is new against 1.0.0
    state_110 = dict(state)
    unraised = dict(state_110, **{"server/install.sh": install_sh()})
    with pytest.raises(tool.ReleaseError, match="added, removed or renamed"):
        classify(tool, repo, unraised, "1.1.0")
    assert classify(tool, repo, state_110, "1.1.0") == "1.1.0"
    # 1.2.0 changes nothing: the marker persists, and the walk (which reads units from the tree, not a fixed five) finds 1.1.0 as the minimum
    assert classify(tool, repo, state, "1.2.0") == "1.1.0"
    assert tool._install_sh_min_version(repo, _files(state), "1.2.0") == "1.1.0"


def test_an_unit_removed_or_an_install_section_changed_stops_the_build_too(tmp_path):
    tool, repo, state = tool_for(tmp_path, {"1.0.0": {"server/install.sh": install_sh(), "server/ocw-upgrade.service": UNIT}})
    removed = {k: v for k, v in state.items() if k != "server/ocw-upgrade-due.timer"}
    with pytest.raises(tool.ReleaseError, match="added, removed or renamed"):
        classify(tool, repo, removed, "1.1.0")
    install_changed = dict(state, **{"server/ocw-upgrade.service": UNIT.replace("multi-user", "graphical")})
    with pytest.raises(tool.ReleaseError, match="added, removed or renamed"):
        classify(tool, repo, install_changed, "1.1.0")
    other = dict(state, **{"server/ocw-upgrade.service": UNIT.replace("/bin/true", "/bin/false")})
    assert classify(tool, repo, other, "1.1.0") == "1.0.0"       # a change outside [Install] is what the refresh may carry


def test_an_install_section_change_is_remembered_by_the_next_release(tmp_path):
    tool, repo, state = tool_for(tmp_path, {"1.0.0": {"server/install.sh": install_sh(), "server/ocw-upgrade.service": UNIT},
                                            "1.1.0": {"server/install.sh": install_sh(operator="1.1.0"), "server/ocw-upgrade.service": UNIT.replace("multi-user", "graphical")},
                                            "1.2.0": {}})
    assert classify(tool, repo, state, "1.2.0") == "1.1.0"
    assert tool._min_with_operator(tool._install_sh_min_version(repo, _files(state), "1.2.0"), "1.1.0") == "1.1.0"


# fix 3: no visible history stops the build
def test_no_tag_stops_the_build_unless_it_is_the_first_release(tmp_path):
    tool, repo, state = tool_for(tmp_path, {"1.0.0": {"server/install.sh": install_sh()}})
    subprocess.run(["git", "-C", str(repo), "tag", "-d", "v1.0.0"], check=True, capture_output=True)
    changed = dict(state, **{"server/install.sh": install_sh(extra="# a fix\n")})
    with pytest.raises(tool.ReleaseError, match="no earlier release tag"):
        classify(tool, repo, changed, "1.1.0")
    assert classify(tool, repo, changed, "1.1.0", first_release=True) == "1.0.0"


def test_an_unreadable_previous_tag_stops_the_build(tmp_path, monkeypatch):
    tool, repo, state = tool_for(tmp_path, {"1.0.0": {"server/install.sh": install_sh()}})
    real = tool._git

    def broken(repo_, *args, **kw):
        if args and args[0] == "ls-tree":
            raise tool.ReleaseError("fatal: bad tree")
        return real(repo_, *args, **kw)
    monkeypatch.setattr(tool, "_git", broken)
    with pytest.raises(tool.ReleaseError, match="cannot read the files of"):
        classify(tool, repo, state, "1.1.0")


# fix 4: what the installer takes besides install.sh
def test_a_changed_helper_or_launcher_with_the_same_install_sh_is_an_installer_change(tmp_path):
    tool, repo, state = tool_for(tmp_path, {"1.0.0": {"server/install.sh": install_sh(), "server/install_helpers.py": "a = 1\n",
                                                      "server/updater/root/ocw_launcher.py": "l = 1\n"}})
    helper = dict(state, **{"server/install_helpers.py": "a = 2\n"})
    with pytest.raises(tool.ReleaseError, match="install_helpers.py"):
        classify(tool, repo, helper, "1.1.0")
    assert classify(tool, repo, stated(tool, helper), "1.1.0") == "1.0.0"                       # may be stated as "no operator needed"
    launcher = dict(state, **{"server/updater/root/ocw_launcher.py": "l = 2\n"})
    with pytest.raises(tool.ReleaseError, match="ocw_launcher.py"):
        classify(tool, repo, launcher, "1.1.0")
    with pytest.raises(tool.ReleaseError, match="ocw_launcher.py"):                           # a statement is not enough for the launcher
        classify(tool, repo, stated(tool, launcher), "1.1.0")
    raised = dict(launcher, **{"server/install.sh": install_sh(operator="1.1.0")})
    assert classify(tool, repo, raised, "1.1.0") == "1.1.0"


def test_every_name_install_sh_reads_from_the_source_is_classified_or_explained():
    import re
    tool = __import__("release")
    text = (REPO / "server" / "install.sh").read_text()
    names = set(re.findall(r'\$SOURCE_DIR/([A-Za-z0-9_./-]*[A-Za-z0-9_])', text))
    known = set(tool.INSTALLER_FILES) | set(tool.INSTALLER_NOT_BEHAVIOUR)
    unknown = sorted(n for n in names if n not in known and not any(k.startswith(n + "/") for k in known))
    assert not unknown, f"install.sh takes {unknown} from the source tree: add each to INSTALLER_FILES or INSTALLER_NOT_BEHAVIOUR (tools/release.py)"
    for n in tool.INSTALLER_FILES:
        assert (REPO / n).is_file(), n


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


# a whole build: all four manifest fields together
def test_a_full_build_carries_the_four_fields_and_stops_on_an_unclassified_change(tmp_path):
    import os, json
    tool = __import__("release")
    from release_helpers import key_list
    r = tmp_path / "repo"
    (r / "server" / "updater" / "root").mkdir(parents=True)
    (r / "frontend").mkdir()
    (r / "create_secret_folders.py").write_text('SCRIPT_VERSION = "5.70.0"\n')
    (r / "server" / "release_keys.json").write_text(json.dumps(key_list()))
    (r / "frontend" / "package-lock.json").write_text("{}")
    (r / "CHANGELOG.md").write_text("5.70.0 — **Thing**\nSummary line.\n- **Added.** detail\n")
    for n in ("server/ocw-stage@.service", "server/ocw-upgrade.service", "server/ocw-upgrade.path", "server/ocw-upgrade-due.service", "server/ocw-upgrade-due.timer",
              "server/ocw-updater.sh"):
        (r / n).write_text("base\n")
    (r / "server" / "install.sh").write_text(install_sh(required="5.60.0", operator="5.60.0"))
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"}
    git = lambda *a: subprocess.run(["git", "-C", str(r), *a], check=True, env=env, capture_output=True)  # noqa: E731
    git("init", "-q"); git("add", "."); git("commit", "-q", "-m", "a"); git("tag", "v5.60.0")
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "index.html").write_text("built")
    (r / "server" / "install.sh").write_text(install_sh(required="5.60.0", operator="5.70.0", extra="# a new directory\n"))
    git("add", "."); git("commit", "-q", "-m", "b"); git("tag", "v5.70.0")
    _tar, manifest = tool.build_release("5.70.0", r, tmp_path / "out", dist, built_at="2026-05-01T00:00:00Z")
    assert manifest["install_sh_operator_version"] == "5.70.0" and manifest["install_sh_min_version"] == "5.70.0"
    assert manifest["requires_install_sh"] is True
    assert manifest["updater_refresh"] == {"version": 1, "command": "server/ocw-updater.sh", "units": sorted(
        ["ocw-stage@.service", "ocw-upgrade.service", "ocw-upgrade.path", "ocw-upgrade-due.service", "ocw-upgrade-due.timer"])}
    # an unclassified change in the next release stops the build
    (r / "server" / "install.sh").write_text(install_sh(required="5.60.0", operator="5.70.0", extra="# a new directory\n# another fix\n"))
    (r / "create_secret_folders.py").write_text('SCRIPT_VERSION = "5.71.0"\n')
    (r / "CHANGELOG.md").write_text("5.71.0 — **Thing**\nSummary line.\n- **Added.** detail\n")
    git("add", "."); git("commit", "-q", "-m", "c"); git("tag", "v5.71.0")
    with pytest.raises(tool.ReleaseError, match="no classification"):
        tool.build_release("5.71.0", r, tmp_path / "out2", dist, built_at="2026-05-01T00:00:00Z")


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
    # fixes 6 and 7: an unknown refresh layout is refused; the minimum equal to the operator version still needs the operator
    ({**B, "updater_refresh": {"version": 2}}, "5.62.0", "", "on", True, ("refuse", "no_refresh_block")),
    ({**B, "updater_refresh": {"version": True}}, "5.62.0", "", "on", True, ("refuse", "no_refresh_block")),
    ({**B, "updater_refresh": {}}, "5.62.0", "", "on", True, ("refuse", "no_refresh_block")),
    ({**B, "install_sh_operator_version": "5.65.0"}, "5.65.0", "", "on", True, ("proceed", None)),
    # old manifests
    ({}, "", "", "on", True, ("proceed", None)),
    ({"requires_install_sh": True}, "", "", "on", True, ("refuse", "no_refresh_block")),
    ({"requires_install_sh": True}, "5.47.0", "", "on", False, ("refuse", "no_refresh_block")),
])
def test_decision_table(manifest, isv, ufv, sr, capable, expected):
    assert act.install_sh_decision(manifest, "5.65.0", isv, ufv, sr, capable) == expected


# ---- the machine: both records are read, the switch defaults on, and the refusal is unchanged --------------------------------
@pytest.fixture
def m(tmp_path):
    return uf.Machine(tmp_path)


def _cfg_set(m, **kw):
    path = m.opt / "updater" / "config.json"
    cfg = json.loads(path.read_text())
    cfg.update(kw)
    path.write_text(json.dumps(cfg))


def test_cfg_reads_both_records_and_the_switch_and_the_switch_fails_closed(m):
    assert m.cfg().updater_files_version == "" and m.cfg().self_refresh == "on"
    _cfg_set(m, updater_files_version="5.65.0", self_refresh="off")
    assert m.cfg().updater_files_version == "5.65.0" and m.cfg().self_refresh == "off"
    for bad in ("Off", "false", "", "whatever", None, False, 0, ["on"]):
        _cfg_set(m, self_refresh=bad)
        assert m.cfg().self_refresh == "off", repr(bad)
    _cfg_set(m, self_refresh="on")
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


# ---- the real tree: the classification gate must pass for the version in the tree, before release day --------------------------
def _release_tool_real():
    from test_updater_hardening import _release_tool
    return _release_tool()


def test_the_real_tree_passes_the_install_sh_classification_gate():
    tool = _release_tool_real()
    version = re.search(r'^SCRIPT_VERSION = "([^"]+)"', (REPO / "create_secret_folders.py").read_text(), re.M).group(1)
    tags = subprocess.run(["git", "-C", str(REPO), "tag", "--list", "v*"], capture_output=True, text=True).stdout.split()
    if not tags:
        if os.environ.get("CI"):
            pytest.fail("no release tags are visible in CI: check out with fetch-depth 0")
        pytest.skip("no release tags in this checkout")
    names = set(tool.INSTALLER_FILES) | set(tool.UPDATER_FILES) | {
        p.relative_to(REPO).as_posix() for pat in ("ocw-*.service", "ocw-*.path", "ocw-*.timer") for p in (REPO / "server").glob(pat)}
    files = {n: (0o644, (REPO / n).read_bytes()) for n in names if (REPO / n).is_file()}
    operator = tool._install_sh_operator_version(REPO, files, version)       # raises ReleaseError when the build would stop
    assert operator is not None and tuple(map(int, operator.split("."))) <= tuple(map(int, version.split(".")))


def test_min_python_in_the_manifest_is_a_dotted_string_and_the_real_tree_has_one():
    tool = _release_tool_real()
    files = {"server/updater/upgrade.py": (0o644, b"_PY_MIN = (3, 9, 2)\n")}
    assert tool._min_python(files) == "3.9.2"
    assert isinstance(tool._min_python(files), str) and re.fullmatch(r"\d+\.\d+\.\d+", tool._min_python(files))
    assert tool._min_python({}) is None
    real = {"server/updater/upgrade.py": (0o644, (REPO / "server/updater/upgrade.py").read_bytes())}
    assert re.fullmatch(r"\d+\.\d+\.\d+", tool._min_python(real))
