"""5.60.0: the files that make an in-app upgrade need the installer first must not change by accident.

tools/release.py raises `install_sh_min_version` to the release being built whenever one of these files differs from the
previous release, and every existing server's updater then refuses the upgrade until an operator runs
`install.sh --refresh-updater`. The final lab caught exactly that on a real install: one help line added to the
`ocw-updater` wrapper blocked the upgrade. This test does not depend on git tags (CI has none), so it cannot skip.

To change one of these files on purpose: decide that the release may require the installer step, say so in the changelog
and the upgrading guide, raise OCW_INSTALL_SH_REQUIRED_SINCE, and update the pin here in the same change.
"""
import hashlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PINNED = {
    "server/ocw-stage@.service": "22b2868abe12e61947ec71420d74bee390815f320c4d47a0991c2ca7f61d604f",
    # 5.62.0: the `addon` command was added on purpose (existing installs run `install.sh --refresh-updater` once before upgrading to 5.62.0;
    # install.sh OCW_INSTALL_SH_REQUIRED_SINCE, the changelog and docs/upgrading.md say so)
    # 5.65.0: the command became a fixed trampoline on purpose (dispatch moved into ocw_cli); the release that ships it needs the installer once
    "server/ocw-updater.sh": "6d1b02729edbe6f621f1d932d216fee3a1fed9b9b317e21ff0b8adec8469c04b",
    "server/ocw-upgrade-due.service": "73e2494ed968d451c9650e021ed456b5e29b063ca4dfdb1de62838fb26c5c198",
    "server/ocw-upgrade-due.timer": "48403a8e03b106725354a229ec923e0d8e6fe7ed1994c3f911f0ef930760f168",
    "server/ocw-upgrade.path": "efc7c6c83ea8be112a7925bc5de5ce677ae1dcd0a48ce27448b8989213567f42",
    "server/ocw-upgrade.service": "d9d689668900fc18742cd5ce3be571445f22d4a8e6fb601ffbfa233a60b893d9",   # updater self-refresh: the backend drop-in folder in ReadWritePaths (tracker 114)
    "server/ocw-refresh.service": "747d44ce71859d00268471c7daa0b9698ed4ff5a5e87ed69c2c2d3ee0e7e52ee",   # updater self-refresh: the helper unit (new)
}


@pytest.mark.parametrize("name", sorted(PINNED))
def test_updater_file_is_unchanged(name):
    got = hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
    assert got == PINNED[name], (
        f"{name} changed. Existing servers would refuse the next upgrade until an operator runs install.sh --refresh-updater. "
        "If that is intended, follow the steps in this file's docstring.")


def test_the_pins_cover_every_file_the_release_tool_watches():
    import re
    src = (ROOT / "tools" / "release.py").read_text()
    unit = re.search(r"UNIT_FILES = \((.*?)\)", src, re.S).group(1)
    watched = set(re.findall(r'"([^"]+)"', unit)) | {"server/ocw-updater.sh"}
    assert watched == set(PINNED)
