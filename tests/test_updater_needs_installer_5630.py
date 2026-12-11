"""5.63.0 (tracker 163): the refusal that says a release needs a newer installer tells support and the operator everything:
the exact command for how the server was installed, the version comparison, the reason code, the signature line, the docs link."""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

import updater_fakes as uf
import ocw_cli
from updater_fakes import act
from test_updater_hardening import _apply_5_47_0, _set_install_sh_version

REPO = Path(__file__).resolve().parent.parent


@pytest.fixture
def m(tmp_path):
    return uf.Machine(tmp_path)


def _set_method(m, method):
    path = m.opt / "updater" / "config.json"
    cfg = json.loads(path.read_text())
    if method is None:
        cfg.pop("install_method", None)
    else:
        cfg["install_method"] = method
    path.write_text(json.dumps(cfg))


def _refuse(m, method, cid="upg-00005630"):
    _set_install_sh_version(m, "5.46.0")
    _set_method(m, method)
    assert _apply_5_47_0(m, {"install_sh_min_version": "5.47.0"}, cid) == "failed"
    return m.read_state(), (m.data / "upgrade" / "reports" / cid / "report.txt").read_text()


@pytest.mark.parametrize("method,has,hasnt", [
    ("get-ocw", "sudo bash get-ocw.sh --refresh-updater --version 5.47.0", "sudo server/install.sh --refresh-updater"),
    ("release-folder", "sudo server/install.sh --refresh-updater", "get-ocw.sh"),
])
def test_next_step_names_the_one_command_for_the_install_method(m, method, has, hasnt):
    st, _ = _refuse(m, method)
    step = st["next_step"]
    assert has in step and hasnt not in step
    assert "sudo ocw-updater clear-failure" in step and "upgrade again" in step
    assert "docs/upgrading.md#if-an-upgrade-says-it-needs-a-newer-installer" in step
    assert not re.search(r"`sudo server/install\.sh`", step)          # never the bare, full reinstall
    assert len(step) <= 600                                           # the page cuts next_step there


def test_an_unrecorded_install_method_names_both_commands_and_never_the_bare_one(m):
    st, _ = _refuse(m, None)
    step = st["next_step"]
    assert "sudo bash get-ocw.sh --refresh-updater --version 5.47.0" in step and "sudo server/install.sh --refresh-updater" in step
    assert not re.search(r"`sudo server/install\.sh`", step)


def test_reason_text_states_the_comparison(m):
    st, _ = _refuse(m, "get-ocw")
    assert st["reason_text"] == "5.47.0 needs installer version 5.47.0 or newer; this server's installer is 5.46.0."
    st, _ = _refuse(uf.Machine(m.opt.parent / "second"), "get-ocw", "upg-00005631")  # recorded version missing
    assert "5.46.0" in st["reason_text"]


def test_a_server_that_never_recorded_a_version_says_not_recorded(tmp_path):
    mm = uf.Machine(tmp_path)
    _set_install_sh_version(mm, None)
    _set_method(mm, "get-ocw")
    assert _apply_5_47_0(mm, {"install_sh_min_version": "5.47.0"}, "upg-00005632") == "failed"
    assert "this server's installer is not recorded." in mm.read_state()["reason_text"]


def test_the_report_has_the_reason_code_and_the_signature_line_agrees_with_the_steps(m):
    _st, text = _refuse(m, "release-folder")
    assert "Reason code: needs_install_sh" in text
    why = text.split("WHY IT FAILED", 1)[1].split("WHAT HAPPENED", 1)[0]
    assert "needs installer version 5.47.0 or newer; this server's installer is 5.46.0." in why
    nxt = next(ln for ln in text.splitlines() if ln.startswith("  Next:"))
    assert "sudo server/install.sh --refresh-updater" in nxt and "clear-failure" in nxt
    support = text.split("FOR SUPPORT", 1)[1]
    assert "Release signature verified with key" in support          # the check ran and passed: no "not checked"
    assert "Release signature not checked" not in text
    assert "installer version 5.46.0 (installed with release-folder)" in support


def test_the_machine_readable_report_carries_the_code_and_the_installer(m):
    _refuse(m, "get-ocw", "upg-00005633")
    events = [json.loads(line) for line in (m.data / "upgrade" / "reports" / "upg-00005633" / "report.jsonl").read_text().splitlines()]
    final = next(e for e in events if e["event"] == "final_state")
    assert final["facts"]["reason_code"] == "needs_install_sh"
    assert final["facts"]["support"]["signature"] == "verified" and final["facts"]["support"]["installer_version"] == "5.46.0"
    assert final["facts"]["support"]["install_method"] == "get-ocw"


def test_status_shows_the_installer_version_not_the_stale_marker(m, capsys):
    _set_install_sh_version(m, "5.62.0")
    _set_method(m, "get-ocw")
    assert ocw_cli.main(["status"], m.cfg(), m.host) == 0
    line = next(ln for ln in capsys.readouterr().out.splitlines() if ln.startswith("updater "))
    assert "installer 5.62.0 (get-ocw)" in line and "install marker" not in line and "not known" not in line


def test_status_says_when_no_installer_version_was_recorded(m, capsys):
    _set_install_sh_version(m, None)
    assert ocw_cli.main(["status"], m.cfg(), m.host) == 0
    line = next(ln for ln in capsys.readouterr().out.splitlines() if ln.startswith("updater "))
    assert "installer version not recorded" in line


def test_the_generic_reason_text_no_longer_sends_anyone_to_the_bare_installer():
    text, step = act.REASON_TEXT["needs_install_sh"]
    assert "--refresh-updater" in step and not re.search(r"`sudo server/install\.sh`", step)


def test_install_sh_records_the_method_in_the_config_it_writes():
    src = (REPO / "server" / "install.sh").read_text()
    assert '"install_method": "$INSTALL_METHOD"' in src
    assert '--install-method) ' in src and 'get-ocw | release-folder' in src
    # get-ocw.sh always passes --release-info: that alone selects get-ocw when the flag is absent
    assert '"") if [ -n "$RELEASE_INFO" ]; then INSTALL_METHOD="get-ocw"' in src
