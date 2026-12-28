#!/usr/bin/env python3
"""Install the push check on this computer: copy tools/push_check.py into ~/.config/private-words/ (mode 0700) and write the hook folder git can
use for every repository under one folder. It changes no git configuration; it prints the one command that switches the check on.

    python3 tools/install_push_check.py [--folder ~/Projects]

Each hook in the folder runs the repository's own hook of the same name (.git/hooks/<name>) afterwards, so existing hooks keep working; pre-push runs
the push check AND the repository's pre-push, and refuses when either does. Run it again after tools/push_check.py changes."""
import argparse
import os
import shutil
from pathlib import Path

HOOKS = ("applypatch-msg", "pre-applypatch", "post-applypatch", "pre-commit", "pre-merge-commit", "prepare-commit-msg", "commit-msg", "post-commit",
         "pre-rebase", "post-checkout", "post-merge", "pre-push", "post-rewrite", "sendemail-validate", "pre-auto-gc")

PASS_THROUGH = """#!/bin/bash
# Written by tools/install_push_check.py. Runs the repository's own hook of this name, if it has one.
own="$(git rev-parse --git-common-dir)/hooks/$(basename "$0")"
if [ -x "$own" ]; then exec "$own" "$@"; fi
exit 0
"""

PRE_PUSH = """#!/bin/bash
# Written by tools/install_push_check.py. Runs the push check, then the repository's own pre-push hook; either one refuses the push.
set -u
input=$(mktemp) || exit 1
trap 'rm -f "$input"' EXIT
cat > "$input" || exit 1
rc=0
/usr/bin/python3 -I "$(dirname "$0")/../push_check.py" hook "${1:-}" "${2:-}" < "$input" || rc=1
own="$(git rev-parse --git-common-dir)/hooks/pre-push"
if [ -x "$own" ]; then "$own" "$@" < "$input" || rc=1; fi
exit $rc
"""


def install(home):
    base = Path(home) / ".config" / "private-words"
    hooks = base / "hooks"
    hooks.mkdir(parents=True, exist_ok=True)
    for folder in (base, hooks):
        os.chmod(folder, 0o700)
    shutil.copyfile(Path(__file__).resolve().parent / "push_check.py", base / "push_check.py")
    for name in HOOKS:
        path = hooks / name
        path.write_text(PRE_PUSH if name == "pre-push" else PASS_THROUGH)
        os.chmod(path, 0o700)
    config = base / "gitconfig"
    config.write_text("[core]\n\thooksPath = %s\n" % hooks)
    return config


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--folder", default="~/Projects", help="the check applies to repositories whose .git is under this folder (worktrees included)")
    a = ap.parse_args()
    config = install(Path.home())
    print("Installed. Nothing runs until git is told to use it. To switch it on:")
    print("  git config --global 'includeIf.gitdir:%s/.path' '%s'" % (a.folder.rstrip("/"), config))
    print("To switch it off:")
    print("  git config --global --unset 'includeIf.gitdir:%s/.path'" % a.folder.rstrip("/"))
    if not (config.parent / "terms.txt").exists():
        print("NOTE: %s does not exist yet. Until it does, every push is refused." % (config.parent / "terms.txt"))


if __name__ == "__main__":
    main()
