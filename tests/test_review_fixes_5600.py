"""5.60.0 review fixes: the documents and the command help say only what is safe and what exists."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _section(text, heading):
    start = text.index(heading)
    nxt = text.find("\n### ", start + len(heading))
    return text[start:nxt if nxt != -1 else len(text)]


def test_the_steps_from_the_faulty_versions_never_start_them_again():
    sec = _section((ROOT / "docs" / "upgrading.md").read_text(), "### Upgrading from 5.59.0 or 5.59.1")
    assert "systemctl start" not in sec, "the route from 5.59.x must not start the faulty version"
    assert "Start the service again" not in sec and "leaves a whole archive" not in sec
    stop, copy, check, apply = (sec.index(x) for x in ("systemctl stop", "Copy the archive", "Check the copy", "ocw-updater apply 5.60.0"))
    assert stop < copy < check < apply
    assert "do not move, rename or delete" in sec and "with the service stopped" in sec.lower()
    assert "do not start 5.59.0 or" in sec


def test_the_changelog_says_how_to_check_and_does_not_send_a_running_faulty_server_through_a_restart():
    entry = (ROOT / "CHANGELOG.md").read_text().split("\n5.59.1 ", 1)[0]
    lead = entry.split("- **Fixed (data safety", 1)[0]
    for needle in ("do not restart it", "with the service stopped", "Check now", "file is not a database", "database disk image is malformed",
                   "docs/upgrading.md#upgrading-from-5590-or-5591"):
        assert needle in lead, needle
    assert "from the upgrade after this one" in entry


def test_hosting_and_troubleshooting_agree_with_the_stopped_route():
    assert "do not start it again" in (ROOT / "docs" / "hosting.md").read_text()
    assert "upgraded with the service\nstopped" in (ROOT / "docs" / "troubleshooting.md").read_text()


def test_no_document_table_lists_a_log_command():
    for p in list((ROOT / "docs").rglob("*.md")) + [ROOT / "CHANGELOG.md", ROOT / "README.md"]:
        if not p.exists():
            continue
        for line in p.read_text().splitlines():
            assert not re.match(r"\|\s*`log\b", line), "%s lists a `log` command: %s" % (p.name, line[:80])
    assert "| `status --report [<reference>] [--list] [--json]` |" in (ROOT / "docs" / "upgrading.md").read_text()


def test_the_wrapper_help_lists_the_report_command():
    sh = (ROOT / "server" / "ocw-updater.sh").read_text()
    usage = sh[sh.index("usage() {"):sh.index("as_app() {")]
    assert "ocw-updater status --report" in usage
