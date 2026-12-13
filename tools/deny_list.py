"""The deny-list check (5.68.0): tracked files must not hold names the owner keeps out of the repository (people, test tenants, hosts).

The list lives OUTSIDE the repository (one term per line, blank lines and lines starting with # ignored, matched ignoring case as plain text) and is
passed in: `tools/release.py build --deny-list FILE` (or OCW_DENY_LIST) at release time, and the same variable for tests/test_deny_list_5680.py.
Hits are reported as file:line only, never with the matched text, so the report cannot carry a name into a log."""
import subprocess
from pathlib import Path


def load_terms(path):
    terms = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            terms.append(line)
    return terms


def scan_files(files, terms):
    """[(path, line number)] of every line of `files` ({path: text}) that holds a term, ignoring case."""
    lowered = [t.lower() for t in terms]
    hits = []
    for path, text in files.items():
        for number, line in enumerate(text.splitlines(), 1):
            low = line.lower()
            if any(t in low for t in lowered):
                hits.append((path, number))
    return hits


def scan_repo(repo, list_path, rev=None):
    """The hits in the tracked files of `repo` (the working tree, or the tree of `rev`). Binary files are skipped. Uses git, so untracked files are never read."""
    terms = load_terms(list_path)
    if not terms:
        return []
    cmd = ["git", "-C", str(repo), "grep", "-n", "-I", "-i", "-F", "-e", terms[0]]
    for t in terms[1:]:
        cmd += ["-e", t]
    if rev:
        cmd.append(rev)
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode not in (0, 1):
        raise RuntimeError("git grep failed: " + proc.stderr.strip()[:200])
    hits = []
    for line in proc.stdout.splitlines():
        parts = line.split(":")
        if rev and parts and parts[0] == rev:
            parts = parts[1:]
        if len(parts) >= 2:
            hits.append((parts[0], int(parts[1]) if parts[1].isdigit() else 0))
    return hits
