"""5.72.0 P4b (lane A): the docs say what the code does for the pieces this round changed."""
import os
import re

import test_backup_5720  # noqa: F401  (puts the root updater's folder on the path)
import ocw_backupkeys as bk
import ocw_refresh
from server import backup, obs_alerts, obs_health

ROOT = os.path.join(os.path.dirname(__file__), "..")


def _doc(name):
    return open(os.path.join(ROOT, "docs", name), encoding="utf-8").read()


def test_p4b_the_hosting_guide_names_the_real_service_drop_in_file_and_the_unit():
    text = _doc("hosting.md")
    assert "/etc/systemd/system/%s.service.d/%s" % (backup.SERVICE_UNIT, bk.GRANT_FILE) in text


def test_p4b_the_monitoring_guide_names_the_install_marker_and_the_library_check_command_the_code_uses():
    text = _doc("monitoring.md")
    assert "updater-installed.json" in text and ocw_refresh.INSTALLED_NAME == "updater-installed.json"
    assert "check-backup-library" in _doc("troubleshooting.md")
    assert "sudo ocw-updater check-backup-library" in backup.pq_pause("5.72.0")[1]


def test_p4b_the_monitoring_guide_uses_the_one_channel_name():
    text = _doc("monitoring.md")
    assert "**Email**" in text and "**E-mail**" not in text
