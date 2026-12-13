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
    """The hits in the tracked files of `repo` (the working tree, or the tree of `rev`): lines of text files AND file names.
    -> [(place, line)]. A text hit's place is the file path (never the text). A file NAME hit is reported as "a tracked file name matches term #n
    (path sha256:xxxxxxxx)" with line 0, so the report never carries the name. The terms git reads are the STRIPPED ones (a padded line in the list file
    would otherwise never match), from a 0600 temporary file outside the repository, never from a command line. Binary files are skipped; untracked
    files are never read."""
    import hashlib
    import os
    import tempfile
    terms = load_terms(list_path)
    if not terms:
        return []
    hits = []
    fd, tmp = tempfile.mkstemp(prefix="ocw-deny-", suffix=".txt")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(terms) + "\n")
        cmd = ["git", "-C", str(repo), "grep", "-n", "-I", "-i", "-F", "-f", tmp]
        if rev:
            cmd.append(rev)
        proc = subprocess.run(cmd, capture_output=True, text=True)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    if proc.returncode not in (0, 1):
        raise RuntimeError("git grep failed: " + proc.stderr.strip()[:200])
    for line in proc.stdout.splitlines():
        parts = line.split(":")
        if rev and parts and parts[0] == rev:
            parts = parts[1:]
        if len(parts) >= 2:
            hits.append((parts[0], int(parts[1]) if parts[1].isdigit() else 0))
    lister = ["git", "-C", str(repo), "ls-tree", "-r", "--name-only", rev] if rev else ["git", "-C", str(repo), "ls-files"]
    names = subprocess.run(lister, capture_output=True, text=True)
    if names.returncode != 0:
        raise RuntimeError("git could not list the files: " + names.stderr.strip()[:200])
    lowered = [t.lower() for t in terms]
    for name in names.stdout.splitlines():
        for number, term in enumerate(lowered, 1):
            if term in name.lower():
                hits.append((f"a tracked file name matches term #{number} (path sha256:{hashlib.sha256(name.encode()).hexdigest()[:8]})", 0))
                break
    return hits
