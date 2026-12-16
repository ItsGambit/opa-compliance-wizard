"""5.69.0: the platform support table, the Platform support health item, the platform_floor reader and the Python 3.10 floor."""
import json
import re
import sys
from datetime import date, datetime, timezone
from pathlib import Path

import pytest

from server import platform_support as ps

ROOT = Path(__file__).resolve().parent.parent
U22 = "ID=ubuntu\nVERSION_ID=\"22.04\"\nPRETTY_NAME=\"Ubuntu 22.04.5 LTS\"\n"
U24 = "ID=ubuntu\nVERSION_ID=\"24.04\"\n"
D11 = "ID=debian\nVERSION_ID=\"11\"\n"
UNKNOWN = "ID=arch\nPRETTY_NAME=\"Arch Linux\"\n"


def linux(text, py=(3, 12, 3), prefix="/usr"):
    return ps.detect(text, py, prefix, "Linux")


def test_ubuntu_24_with_python_312_is_ok_and_names_the_date():
    state, reading, todo = ps.evaluate(date(2026, 12, 15), linux(U24))
    assert (state, todo) == ("ok", None)
    assert reading == "Ubuntu 24.04 and Python 3.12: both get security fixes (Ubuntu until May 2029)."


@pytest.mark.parametrize("day,state", [(date(2027, 2, 27), "ok"), (date(2027, 2, 28), "ok"), (date(2027, 3, 1), "warning"), (date(2027, 5, 31), "warning"),
                                        (date(2027, 6, 1), "warning"), (date(2028, 1, 1), "warning")])
def test_ubuntu_2204_boundaries_at_92_days(day, state):
    got, reading, todo = ps.evaluate(day, linux(U22, (3, 10, 12)))
    assert got == state
    if state == "warning" and day < date(2027, 6, 1):
        assert reading == ("Ubuntu 22.04 stops getting security fixes on 1 June 2027. The first OCW release after that date won't install on it. "
                           "Move this server before then: see Supported platforms.")
    if day >= date(2027, 6, 1):
        assert "stopped getting security fixes on 1 June 2027" in reading


def test_python_310_from_python_org_is_past_its_end_but_ubuntu_22_04s_own_is_not():
    got, reading, _ = ps.evaluate(date(2026, 12, 15), linux(U24, (3, 10, 14), prefix="/usr/local"))
    assert got == "warning" and "Python 3.10 from python.org stopped getting security fixes on 1 October 2026. Install Python 3.12 or newer." == reading
    assert ps.evaluate(date(2026, 12, 15), linux(U22, (3, 10, 12), prefix="/usr"))[0] == "ok"
    assert ps.evaluate(date(2026, 12, 15), linux(U22, (3, 10, 12), prefix="/usr/local"))[0] == "warning"      # not the distribution's own


def test_debian_11_and_old_mac_and_windows_10_are_past_their_end():
    assert ps.evaluate(date(2026, 12, 15), linux(D11, (3, 9, 2)))[0] == "warning"
    assert ps.evaluate(date(2026, 12, 15), ps.detect(None, (3, 12, 1), "/x", "Darwin", mac_ver="14.7.1"))[0] == "warning"
    assert ps.evaluate(date(2026, 12, 15), ps.detect(None, (3, 12, 1), "/x", "Darwin", mac_ver="27.1"))[0] == "ok"
    assert ps.evaluate(date(2026, 12, 15), ps.detect(None, (3, 12, 1), "/x", "Windows", win_build=19045))[0] == "warning"
    assert ps.evaluate(date(2026, 12, 15), ps.detect(None, (3, 12, 1), "/x", "Windows", win_build=26100))[0] == "ok"


def test_an_unknown_system_is_ok_with_a_note():
    state, reading, _ = ps.evaluate(date(2026, 12, 15), linux(UNKNOWN, (3, 13, 1), prefix="/usr/local"))
    assert state == "ok" and reading.startswith("Arch Linux isn't on OCW's tested list.") and "use a release its vendor still patches" in reading


def test_the_table_is_complete_and_the_site_and_docs_agree_with_it():
    t = ps.table()
    assert t["warn_days"] == 92 and t["checked"] >= "2026-12-10"
    by = {e["label"]: e["ends"] for e in t["entries"]}
    docs = (ROOT / "docs" / "supported-platforms.md").read_text(encoding="utf-8")
    site = (ROOT / "website" / "build" / "pages.py").read_text(encoding="utf-8")
    months = {"2025-10-31": "31 October 2025", "2026-10-01": "1 October 2026", "2026-08-31": "31 August 2026", "2028-06-30": "30 June 2028",
              "2030-06-30": "30 June 2030"}
    for label, ends in by.items():
        if ends in months and label in ("Python 3.9", "Python 3.10", "Debian 11", "Debian 12", "Debian 13"):
            assert months[ends] in docs, (label, ends)
    for text in (docs, site):
        assert "since OCW 5.69.0" in text or "since 5.69.0" in text, "the docs and the site say since when Python 3.9 is dropped"
    assert "May 2027" in docs and "May 2029" in docs and "May 2031" in docs
    assert re.search(r"3\.9", docs)


# ---- platform_floor reader -------------------------------------------------------------------------------------------------------

def test_the_platform_floor_reader_declines_below_and_passes_at_or_above():
    manifest = {"platform_floor": {"ubuntu": "24.04", "debian": "12"}}
    text = ps.floor_decline(manifest, "5.80.0", "5.69.0", linux(U22, (3, 10, 12)))
    assert text.startswith("OCW 5.80.0 needs Ubuntu 24.04 or newer, or Debian 12 or newer. This server runs Ubuntu 22.04, which ")
    assert "Nothing was changed, and this server keeps running 5.69.0." in text and text.endswith("see Supported platforms.")
    assert ps.floor_decline(manifest, "5.80.0", "5.69.0", linux(U24)) is None
    assert ps.floor_decline(manifest, "5.80.0", "5.69.0", linux("ID=debian\nVERSION_ID=\"12\"\n")) is None
    assert ps.floor_decline(manifest, "5.80.0", "5.69.0", linux(D11)) is not None
    assert ps.floor_decline({}, "5.80.0", "5.69.0", linux(U22)) is None                  # 5.69.0 itself sets no floor
    assert ps.floor_decline({"platform_floor": "garbage"}, "5.80.0", "5.69.0", linux(U22)) is None
    assert ps.floor_decline({"platform_floor": {"ubuntu": "x.y"}}, "5.80.0", "5.69.0", linux(U22)) is None
    assert ps.floor_decline(manifest, "5.80.0", "5.69.0", linux(UNKNOWN)) is None


# ---- the floor itself --------------------------------------------------------------------------------------------------------------

def test_the_python_floor_is_3_10_everywhere():
    from server import obs_health
    from server.updater import upgrade
    import launch
    assert upgrade._PY_MIN == (3, 10, 0) and obs_health.MIN_PYTHON == (3, 10, 0) and launch.MIN_PYTHON == (3, 10, 0)
    for rel in ("server/install.sh", "server/get-ocw.sh.in", "start-wizard.sh", "Start OPA Compliance Wizard.bat"):
        floors = re.findall(r"sys\.version_info >= \(([\d, ]+)\)", (ROOT / rel).read_text(encoding="utf-8"))
        assert floors and all(tuple(int(x) for x in f.split(",")) == (3, 10, 0) for f in floors), rel
    assert "python3.10 python3 python" in (ROOT / "start-wizard.sh").read_text(encoding="utf-8")


def test_the_launcher_message_for_the_macs_built_in_python(monkeypatch, capsys):
    import launch
    monkeypatch.setattr(launch.sys, "version_info", (3, 9, 6, "final", 0))
    monkeypatch.setattr(launch.sys, "platform", "darwin")
    monkeypatch.setattr(launch, "_offer_install_or_upgrade", lambda *a, **k: False)
    assert launch.check_python() is False
    out = capsys.readouterr().out
    assert out.startswith("This Mac's built-in Python is 3.9, which no longer gets security fixes, and OCW needs 3.10 or newer.")
    assert "Your data in this folder is not changed." in out




def test_the_desktop_and_web_preflight_read_a_platform_floor(monkeypatch):
    from server.updater import localupgrade, upgrade
    info = linux(U22, (3, 10, 12))
    monkeypatch.setattr(ps, "detect", lambda *a, **k: info)
    with pytest.raises(localupgrade.Refused) as e:
        localupgrade._platform_floor_check({"platform_floor": {"ubuntu": "24.04"}}, "5.80.0", "5.69.0")
    assert e.value.code == "platform_too_old" and "This computer runs Ubuntu 22.04" in str(e.value)
    localupgrade._platform_floor_check({}, "5.80.0", "5.69.0")
    items = {i["id"]: i for i in upgrade.preflight({"platform_floor": {"ubuntu": "24.04"}, "version": "5.80.0"}, 1000,
                                                    {"installed_version": "5.69.0"}, datetime.now(timezone.utc))}
    assert items["platform"]["ok"] is False and "This server runs Ubuntu 22.04" in items["platform"]["text"]
    assert "platform" not in {i["id"] for i in upgrade.preflight({}, 1000, {}, datetime.now(timezone.utc))}


def test_the_desktop_python_decline_writes_the_audit_line(monkeypatch):
    from server.updater import localupgrade
    seen = []
    monkeypatch.setattr(localupgrade, "_audit_here", lambda action, details: seen.append((action, details)))
    with pytest.raises(localupgrade.Refused):
        localupgrade._python_floor_check({"min_python": "3.10.0"}, "5.69.0", "5.68.0", have=(3, 9, 6))
    assert seen == [("upgrade.declined_platform", {"target": "5.69.0", "have": "3.9.6", "need": "3.10", "path": "desktop"})]


def test_the_release_tool_reads_the_new_floor_and_drops_3_9_from_the_offline_bundle():
    sys.path.insert(0, str(ROOT / "tools"))
    import release as rel
    assert rel._min_python({"server/updater/upgrade.py": (0o644, b"_PY_MIN = (3, 10, 0)\n")}) == "3.10.0"
    assert "3.9" not in rel.OFFLINE_PYTHONS and "3.10" in rel.OFFLINE_PYTHONS


def test_tracker_191_16_the_preflight_says_updater_present_once(monkeypatch):
    from server.updater import upgrade
    monkeypatch.setattr(upgrade, "updater_activator_version", lambda: "5.68.0")
    monkeypatch.setattr(upgrade, "updater_state", lambda *a, **k: {"ready": True, "reason": None, "activator": "5.68.0", "message": ""})
    items = {i["id"]: i for i in upgrade.preflight({"activator_version": "5.69.0"}, 1000, {}, datetime.now(timezone.utc))}
    text = items["updater"]["text"]
    assert text.startswith("Updater present.") and text.count("5.68.0") == 0 and "update itself" in text


def test_m9_something_already_past_its_end_is_said_before_something_about_to_end(monkeypatch):
    info = linux(U22, (3, 10, 12), prefix="/usr/local")                    # python.org 3.10 is past its end; Ubuntu 22.04 ends in 80 days
    state, reading, _ = ps.evaluate(date(2027, 3, 13), info)
    assert state == "warning" and reading.startswith("Python 3.10 from python.org stopped getting security fixes")


def test_m9_a_windows_server_edition_is_not_judged_as_windows_10():
    info = ps.detect(None, (3, 12, 1), "/x", "Windows", win_build=20348, win_product=3)
    assert info["os_id"] == "windows_server"
    assert ps.evaluate(date(2026, 12, 15), info)[1].startswith("Windows Server isn't on OCW's tested list.")
    assert ps.evaluate(date(2026, 12, 15), ps.detect(None, (3, 12, 1), "/x", "Windows", win_build=19045, win_product=1))[0] == "warning"


def test_m9_the_floor_text_uses_the_clock_it_is_given():
    manifest = {"platform_floor": {"ubuntu": "24.04"}}
    before = ps.floor_decline(manifest, "5.80.0", "5.69.0", linux(U22, (3, 10, 12)), today=date(2027, 5, 1))
    after = ps.floor_decline(manifest, "5.80.0", "5.69.0", linux(U22, (3, 10, 12)), today=date(2027, 6, 2))
    assert "which stops getting security fixes on 1 June 2027" in before and "which stopped getting security fixes on 1 June 2027" in after


def test_a_system_python_on_a_cutoff_gets_a_move_the_server_todo_not_install_a_newer_python():
    info = linux(U24, (3, 10, 12), prefix="/usr")                   # a distribution's own Python that is past its end, on a system that is not
    state, reading, todo = ps.evaluate(date(2027, 6, 2), info)
    assert state == "warning" and "Move this server to a supported system" in todo
