"""5.72.1 review F8: every place that copies or syncs the app folder must leave the updates settings file's companions alone: the
two-person marker and the kept damaged copies. deploy.sh (rsync --delete) deleted them; install.sh's migrate list and its tar excludes
did not name them. localswap.py is the reference list; this test reads the other three from the shell files, so a name added to
localswap's lists for this file family and missed elsewhere fails here.

Scope: the update_check.json family only. Other names in localswap's lists are older and are not compared here."""

import fnmatch
import re
from pathlib import Path

from server.updater import localswap

SERVER = Path(__file__).resolve().parent.parent / "server"
FAMILY = "update_check.json"


def _family():
    names = [n for n in localswap.DATA_FILES if n.startswith(FAMILY)]
    globs = [g for g in localswap.DATA_GLOBS if g.startswith(FAMILY)]
    assert FAMILY in names and FAMILY + ".two-person" in names and FAMILY + ".damaged-*" in globs
    return names, globs


def _deploy_excludes():
    text = (SERVER / "deploy.sh").read_text()
    block = text[text.index("rsync -a --delete"):]
    block = block[:block.index('"$SRC/"')]
    return re.findall(r"--exclude '([^']+)'", block)


def _install_data_files():
    text = (SERVER / "install.sh").read_text()
    names = re.search(r'^DATA_FILES="([^"]*)"', text, re.M).group(1).split()
    return names, text


def _tar_excludes():
    text = (SERVER / "install.sh").read_text()
    block = text[text.index('tar -C "$SOURCE_DIR"'):]
    block = block[:block.index("-cf - .")]
    return [a.strip("'\"") for a in re.findall(r"--exclude=(\S+)", block)]


def _covered(item, patterns):
    """True when one of the exclude patterns (rsync or tar style, with or without a leading ./) matches the name or glob."""
    probe = item.replace("*", "x")
    return any(p.replace("./", "", 1) == item or fnmatch.fnmatchcase(probe, p.replace("./", "", 1)) for p in patterns)


def test_deploy_sh_keeps_the_marker_and_the_damaged_copies():
    names, globs = _family()
    ex = _deploy_excludes()
    for item in names + globs:
        assert _covered(item, ex), "deploy.sh's rsync --delete would delete %s" % item


def test_install_sh_tar_excludes_the_marker_and_the_damaged_copies():
    names, globs = _family()
    ex = _tar_excludes()
    for item in names + globs:
        assert _covered(item, ex), "install.sh's tar would copy %s into the new folder" % item


def test_install_sh_migrate_moves_the_marker_and_the_kept_copies():
    names, text = _install_data_files()
    assert FAMILY + ".two-person" in names
    assert FAMILY + ".damaged-" in text, "the migrate step must also pick up the kept damaged copies (a glob loop over the old folder)"
