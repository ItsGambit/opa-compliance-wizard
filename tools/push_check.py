#!/usr/bin/env python3
"""Check what is about to be published for names of real people, hosts and accounts (and the shapes real data has).

Two checks, over every commit in a pushed range (added lines, file names, commit messages), and over branch and tag names and tag messages:
  words   the private list ~/.config/private-words/terms.txt (never in a repository, never printed). Missing, empty or unreadable list: FAIL.
  secrets age private keys and PEM private-key headers in added lines (always on, no allow file needed, cannot be allowed).
  shapes  email addresses, IP addresses, Okta org addresses, Okta/OPA ids, host names, account names and quoted examples that name a person.
          Runs where the repository holds tools/push_check_allow.txt. Needs no list, so it also runs in public CI.
A finding is "commit, place, rule" only, never the matched text.

    push_check.py hook <remote> <url>        as a git pre-push hook (reads git's lines on stdin): words and shapes
    push_check.py range <rev-range>...       both checks over `git rev-list <rev-range>` (--shapes-only / --words-only)
    push_check.py ci                         shapes only, over PUSH_BASE..HEAD (public CI and the mirror)

Python 3.9 compatible, standard library only (the hook runs on the Mac's own Python)."""
import fnmatch
import hashlib
import io
import ipaddress
import os
import re
import stat
import subprocess
import sys
import tokenize

ALLOW_PATH = "tools/push_check_allow.txt"
WORDS_DEFAULT = os.path.join("~", ".config", "private-words", "terms.txt")


class CheckError(Exception):
    """The check could not be done. Always a refusal, never a pass."""


def git(*args, ok=(0,)):
    proc = subprocess.run(["git", "--no-replace-objects", *args], capture_output=True)
    if proc.returncode not in ok:
        raise CheckError("git %s failed (exit %d)" % (args[0], proc.returncode))
    return proc.stdout


def text_of(data):
    return data.decode("utf-8", "replace")


# ---------------------------------------------------------------------------------------------------------------- the private list

def words_path():
    return os.environ.get("PRIVATE_WORDS_FILE") or os.path.expanduser(WORDS_DEFAULT)


def load_words(path=None):
    """[(number, compiled pattern)] from the private list. Raises when there is nothing to check against."""
    path = path or words_path()
    try:
        mode = os.stat(path).st_mode
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise CheckError("the private word list cannot be read (%s): nothing is pushed without it" % type(exc).__name__)
    if stat.S_IMODE(mode) & 0o077:
        raise CheckError("the private word list is readable by others: chmod 600 it")
    terms = [t for t in (line.strip() for line in lines) if t and not t.startswith("#")]
    if not terms:
        raise CheckError("the private word list is empty")
    words = []
    for number, term in enumerate(terms, 1):
        parts = [re.escape(p) for p in term.casefold().split()]
        body = r"[\s._+-]*".join(parts)              # "first last", "first.last", "firstlast", and a line break between them
        if len(term) <= 4:                           # a very short term only as a word of its own
            body = r"(?<![^\W_])" + body + r"(?![^\W_])"
        words.append((number, re.compile(body)))
    return words


LEADER = re.compile(r"^\s*(?:#+|//+|/\*+|\*+|>+|--)?\s*")


def flatten(lines):
    """One casefolded string for the whole text, comment markers and line breaks taken out, and the line number of each character."""
    out, where = [], []
    for number, line in enumerate(lines, 1):
        piece = LEADER.sub("", line).rstrip().casefold()
        if not piece:
            continue
        if out and not out[-1].endswith("-"):
            out.append(" ")
            where.append(number)
        out.append(piece)
        where.extend([number] * len(piece))
    return "".join(out), where


def word_hits(lines, added, words):
    """{(line, term number)} for every term that touches an added line."""
    flat, where = flatten(lines)
    hits = set()
    for number, pattern in words:
        for m in pattern.finditer(flat):
            span = set(where[m.start():m.end()])
            if span & added:
                hits.add((min(span & added), number))
    return hits


def matches_word(value, words):
    low = value.casefold()
    return next((n for n, p in words if p.search(low)), None)


# ---------------------------------------------------------------------------------------------------------------- the shapes

EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})(?![\w-])")
NOT_MAIL_TLD = {"service", "socket", "timer", "png", "jpg", "jpeg", "svg", "webp", "js", "ts", "tsx", "css", "py", "json", "md", "sh"}
IPV4 = re.compile(r"(?<![\w.])(?<![A-Za-z]/)((?:\d{1,3}\.){3}\d{1,3})(?![\w]|\.\d)")
IPV6 = re.compile(r"(?<![\w:.])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?![\w:])")
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "169.254.0.0/16", "2001:db8::/32")]
OKTA_HOST = re.compile(r"(?<![\w.-])([a-z0-9-]+)\.(?:pam\.)?(?:okta|oktapreview|okta-emea|okta-gov|oktapam)\.com(?![\w-])", re.I)
OKTA_OK = re.compile(r"example|^your|acme|^(?:developer|support|help|status|pam|www|login|id|x|org|tenant)$", re.I)
OKTA_ID = re.compile(r"(?<![\w])(?:00[ugop]|0oa|0pr|aus|rul|nzo|lae|guo|gaa)[A-Za-z0-9]{17}(?![\w])")
UUID = re.compile(r"(?<![\w-])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![\w-])", re.I)
INTERNAL_HOST = re.compile(r"(?<![\w.-])(?:[a-z0-9-]+\.)+(?:lan|corp|intranet|internal|pw|home\.arpa|ts\.net)(?![\w(-]|\.\w)", re.I)
URL_HOST = re.compile(r"(?:https?|wss?|ssh|ldaps?|smb)://(?:[^/\s@\"'`]*@)?((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})")
RESERVED_HOST = re.compile(r"(?:^|\.)(?:example\.(?:com|org|net|edu)|example|test|invalid|localhost)$|(?:^|[.-])example(?:[.-]|$)", re.I)
# prose only (documentation, comments, docstrings, commit messages): there a code identifier is rare, and a copied example is not
HOST_NAME = re.compile(r"(?<![\w.-])(?!(?:server|example|demo|test)[-_])[a-z]{2,10}[-_](?:(?:srv|svr|dc|sql)[-_]?\d{0,3}|(?:vm|host|node)[-_]?\d{1,3})(?![\w-])", re.I)
ACCOUNT_NAME = re.compile(r"(?<![\w.])(?:[a-z]{1,4}_(?:admin|adm|svc)_[a-z0-9]+|[a-z]+_(?:admin|adm|svc)_shared)(?![\w(]|\.\w)")
NAMED_PERSON = re.compile(r"[\"“]([A-Z][a-z]{2,}) ([A-Z][a-z]{2,}) (?:is |was |has )?(?:requesting|requested|approved|denied|logged|signed|connected|added|removed|created|deleted)\b")
NOT_A_NAME = {"Access", "Admin", "Example", "Doe", "Log", "Okta", "System", "Server", "Policy", "Request", "Group", "User", "Settings", "The", "This", "Privilege", "Advanced"}


SECRET_SHAPES = [
    ("age-secret-key", re.compile(r"AGE-SECRET-KEY-(?:PQ-)?1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{50,}", re.I)),
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]


def secrets_in(line):
    """[rule] for one line (a rule once per line). Only the rule name is ever reported, never the matched text."""
    return [rule for rule, rx in SECRET_SHAPES if rx.search(line)]


def patterned(value):
    """True for a made-up id: long runs, few different characters, groups of one character, or a readable placeholder."""
    low = value.lower()
    if re.search(r"(.)\1{5}|([a-z]{3,7})\2\2|0000|example|abcde|1a2b3c|9z8y7x", low):
        return True
    if all(len(set(group)) == 1 for group in low.split("-")):
        return True
    if "-" in low:
        return len(set(low.replace("-", ""))) <= 6
    tail = value[3:]
    return not any(c.isdigit() for c in tail) and tail.isupper()


def bad_ip(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or any(ip in net for net in DOC_NETS if net.version == ip.version):
        return False
    if ip.version == 4:
        return not value.startswith(("255.", "0."))
    return ip in ipaddress.ip_network("2000::/3") or ip in ipaddress.ip_network("fc00::/7")


def shapes_in(line, prose):
    """[(rule, matched value)] for one line. The value is only ever compared with the allow file, never printed."""
    found = []
    for m in EMAIL.finditer(line):
        domain = m.group(1).lower()
        value = m.group(0)
        if RESERVED_HOST.search(domain) or domain.rsplit(".", 1)[1] in NOT_MAIL_TLD or domain.endswith(".local"):
            continue
        if value.lower() in ("noreply@anthropic.com", "git@github.com") or domain == "users.noreply.github.com":
            continue
        found.append(("email", value))
    for pattern in (IPV4, IPV6):
        for m in pattern.finditer(line):
            if bad_ip(m.group(1)):
                found.append(("ip-address", m.group(1)))
    for m in OKTA_HOST.finditer(line):
        if not OKTA_OK.search(m.group(1)):
            found.append(("okta-org", m.group(0)))
    for pattern, rule in ((OKTA_ID, "okta-id"), (UUID, "object-id")):
        for m in pattern.finditer(line):
            if not patterned(m.group(0)):
                found.append((rule, m.group(0)))
    for m in INTERNAL_HOST.finditer(line):
        if not RESERVED_HOST.search(m.group(0)):
            found.append(("host-name", m.group(0)))
    for m in URL_HOST.finditer(line):
        host = m.group(1)
        if not RESERVED_HOST.search(host) and not OKTA_HOST.search(host):
            found.append(("url-host", host))
    if prose:
        for pattern, rule in ((HOST_NAME, "host-name"), (ACCOUNT_NAME, "account-name")):
            for m in pattern.finditer(line):
                found.append((rule, m.group(0)))
        for m in NAMED_PERSON.finditer(line):
            if not {m.group(1), m.group(2)} & NOT_A_NAME:
                found.append(("quoted-person", m.group(1) + " " + m.group(2)))
    return found


def prose_lines(path, lines):
    """The line numbers that are written for a reader: documents whole, comments and docstrings in code."""
    ext = os.path.splitext(path)[1].lower()
    numbers = set(range(1, len(lines) + 1))
    if ext in (".md", ".txt", ".rst", ".html", ""):
        return numbers
    if ext == ".py":
        out = set()
        try:
            for tok in tokenize.generate_tokens(io.StringIO("\n".join(lines) + "\n").readline):
                docstring = tok.type == tokenize.STRING and tok.line.lstrip().startswith(('"""', "'''", 'r"""'))
                if tok.type == tokenize.COMMENT or docstring:
                    out.update(range(tok.start[0], tok.end[0] + 1))
            return out
        except (tokenize.TokenError, SyntaxError, IndentationError, ValueError):
            return numbers
    marker = r"//|/\*|^\s*\*" if ext in (".ts", ".tsx", ".js", ".jsx", ".css", ".mjs", ".php") else r"(?:^|\s)#"
    return {n for n in numbers if re.search(marker, lines[n - 1])}


def load_allow(data):
    """Allow-file lines: rule | path glob | regular expression for the whole matched value | reason. A reason is required."""
    entries = []
    for number, line in enumerate(data.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = [p.strip() for p in line.split(" | ")]
        if len(parts) != 4 or not all(parts):
            raise CheckError("%s line %d is not 'rule | path | value | reason'" % (ALLOW_PATH, number))
        try:
            entries.append((parts[0], parts[1], re.compile(parts[2])))
        except re.error:
            raise CheckError("%s line %d: the value is not a regular expression" % (ALLOW_PATH, number))
    return entries


def allowed(allow, rule, path, value):
    return any(r == rule and fnmatch.fnmatchcase(path, glob) and rx.fullmatch(value) for r, glob, rx in allow)


# ---------------------------------------------------------------------------------------------------------------- what a commit adds

def changed_files(sha, parents):
    """[(path, new blob, [old blobs], is new)] of the files a commit changes (for a merge: those that differ from every parent)."""
    merge = len(parents) > 1
    raw = git("diff-tree", "-r", "-z", "--root", "--no-renames", "--no-commit-id", "--full-index", *(["-c"] if merge else []), sha)
    fields = raw.split(b"\0")
    out = []
    for i in range(0, len(fields) - 1, 2):
        meta, path = fields[i].decode(), os.fsdecode(fields[i + 1])
        count = len(meta) - len(meta.lstrip(":"))
        items = meta.lstrip(":").split()
        modes, blobs = items[:count + 1], items[count + 1:2 * count + 2]
        new, mode = blobs[-1], modes[-1]
        if set(new) == {"0"} or mode == "160000":          # deleted, or a submodule pointer
            continue
        olds = blobs[:-1]
        out.append((path, new, olds, all(set(o) == {"0"} for o in olds)))
    return out


def added_lines(new, olds, total):
    added = set(range(1, total + 1))
    for old in olds:
        if set(old) == {"0"}:
            continue
        diff = git("diff", "--no-color", "--no-ext-diff", "--no-textconv", "--text", "-U0", old, new)
        mine = set()
        for m in re.finditer(rb"^@@ -\S+ \+(\d+)(?:,(\d+))? @@", diff, re.M):
            start, count = int(m.group(1)), int(m.group(2) or 1)
            mine.update(range(start, start + count))
        added &= mine
    return added


class Checker:
    def __init__(self, words, allow):
        self.words, self.allow, self.findings = words, allow, []

    def place(self, path):
        """A path as printed: hidden behind a hash when the path itself is a finding."""
        if (self.words and matches_word(path, self.words)) or (self.allow is not None and shapes_in(path, False)):
            return "<file sha256:%s>" % hashlib.sha256(path.encode("utf-8", "surrogateescape")).hexdigest()[:8]
        return path

    def text(self, label, path, lines, added, prose):
        if self.words:
            for line, number in sorted(word_hits(lines, added, self.words)):
                self.findings.append("%s%s: private word #%d" % (label, line, number))
        for line in sorted(added):                          # secrets: always checked, never allowed
            for rule in secrets_in(lines[line - 1]):
                self.findings.append("%s%s: secret (%s)" % (label, line, rule))
        if self.allow is not None:
            for line in sorted(added):
                for rule, value in shapes_in(lines[line - 1], line in prose):
                    if not allowed(self.allow, rule, path, value):
                        self.findings.append("%s%s: %s" % (label, line, rule))

    def message(self, what, body):
        lines = body.split("\n")
        every = set(range(1, len(lines) + 1))
        self.text("%s: message line " % what, "COMMIT_MESSAGE", lines, every, every)

    def name(self, what, value):
        if self.words:
            number = matches_word(value, self.words)
            if number:
                self.findings.append("%s: private word #%d" % (what, number))
        for rule in secrets_in(value):
            self.findings.append("%s: secret (%s)" % (what, rule))
        if self.allow is not None:
            for rule, found in shapes_in(value, False):
                if not allowed(self.allow, rule, "NAME", found):
                    self.findings.append("%s: %s" % (what, rule))

    def commit(self, sha):
        head, _, body = text_of(git("cat-file", "commit", sha)).partition("\n\n")
        parents = re.findall(r"^parent (\S+)", head, re.M)
        what = "commit " + sha[:10]
        self.message(what, body.rstrip("\n"))
        for path, new, olds, is_new in changed_files(sha, parents):
            shown = self.place(path)
            if is_new:
                self.name("%s: name of %s" % (what, shown), path)
            data = git("cat-file", "blob", new)
            if b"\0" in data[:8000]:
                if self.words:                              # a binary file: the list only, over its bytes as they are
                    haystack = data.decode("utf-8", "ignore").casefold() + "\n" + data.decode("utf-16-le", "ignore").casefold()
                    for number, pattern in self.words:
                        if pattern.search(haystack):
                            self.findings.append("%s: %s (binary): private word #%d" % (what, shown, number))
                continue
            lines = text_of(data).split("\n")
            if lines and lines[-1] == "":
                lines.pop()
            added = added_lines(new, olds, len(lines))
            if added:
                self.text("%s: %s:" % (what, shown), path, lines, added, prose_lines(path, lines) if self.allow is not None else set())


# ---------------------------------------------------------------------------------------------------------------- entry points

def show_blob(rev, path):
    proc = subprocess.run(["git", "cat-file", "blob", "%s:%s" % (rev, path)], capture_output=True)
    return text_of(proc.stdout) if proc.returncode == 0 else None


def allow_for(*revs):
    for rev in revs:
        data = show_blob(rev, ALLOW_PATH)
        if data is not None:
            return load_allow(data)
    return None


def is_build_box(url):
    """`bt` sends commits to the build box's own bare repository: that is not publishing (the mirror check skips it too)."""
    return bool(re.search(r"(?:^|[:/])bt-repos/[^/]+\.git$", url))


def exempt_numbers(url):
    """~/.config/private-words/exempt.txt: '<text in the remote URL> <term number>' per line, for a PRIVATE repository that must hold a term."""
    path = os.path.join(os.path.dirname(words_path()), "exempt.txt")
    if not os.path.exists(path):
        return set()
    out = set()
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) == 2 and not parts[0].startswith("#") and parts[1].isdigit() and re.search(re.escape(parts[0]) + r"(?:\.git)?/?$", url):
                out.add(int(parts[1]))
    return out


def has_object(sha):
    return subprocess.run(["git", "cat-file", "-e", sha], capture_output=True).returncode == 0


def run_hook(remote, url, stdin):
    if is_build_box(url):
        return 0
    words = load_words()                                     # before anything else: no list, no push
    skip = exempt_numbers(url)
    words = [w for w in words if w[0] not in skip]
    findings, done = [], set()
    for index, line in enumerate(stdin.splitlines(), 1):
        if not line.strip():
            continue
        lref, lsha, rref, rsha = line.split()
        if set(lsha) == {"0"}:                               # deleting a ref publishes nothing
            continue
        args = ["rev-list", "--reverse", lsha, "--not", "--remotes=%s" % remote]
        if set(rsha) != {"0"} and has_object(rsha):
            args.append(rsha)
        commits = text_of(git(*args)).split()
        default = "refs/remotes/%s/HEAD" % remote
        checker = Checker(words, allow_for(lsha, default, "refs/remotes/%s/main" % remote))
        for ref in sorted({lref, rref}):
            checker.name("the name of pushed ref %d" % index, re.sub(r"^refs/(?:heads|tags)/", "", ref))
        obj = lsha
        while text_of(git("cat-file", "-t", obj)).strip() == "tag":
            head, _, body = text_of(git("cat-file", "tag", obj)).partition("\n\n")
            checker.message("tag object %s" % obj[:10], body.rstrip("\n"))
            obj = re.search(r"^object (\S+)", head, re.M).group(1)
        for sha in commits:
            if sha not in done:
                done.add(sha)
                checker.commit(sha)
        findings += checker.findings
    return report(findings)


def run_range(revs, use_words, use_shapes):
    words = load_words() if use_words else None
    allow = None
    if use_shapes:
        allow = allow_for("HEAD")
        if allow is None:
            raise CheckError("%s is not in HEAD" % ALLOW_PATH)
    checker = Checker(words, allow)
    for sha in text_of(git("rev-list", "--reverse", *revs)).split():
        checker.commit(sha)
    return report(checker.findings)


def ci_base():
    """The commit the pushed work starts from: PUSH_BASE (the workflow sets it), else where this commit left origin/main, else the last release."""
    base = os.environ.get("PUSH_BASE", "")
    head = text_of(git("rev-parse", "HEAD")).strip()
    if base and set(base) != {"0"} and has_object(base):
        return base
    proc = subprocess.run(["git", "merge-base", "HEAD", "origin/main"], capture_output=True)
    if proc.returncode == 0 and text_of(proc.stdout).strip() != head:
        return text_of(proc.stdout).strip()
    proc = subprocess.run(["git", "describe", "--tags", "--abbrev=0", "--match", "v[0-9]*", "HEAD^"], capture_output=True)
    if proc.returncode == 0:
        return text_of(proc.stdout).strip()
    raise CheckError("no starting commit found (a shallow checkout?): set PUSH_BASE")


def report(findings):
    if not findings:
        return 0
    for f in findings[:100]:
        print("push check: " + f, file=sys.stderr)
    print("push check: %d finding(s), places only. Refused. Take the value out of EVERY commit being pushed (amend or squash before pushing). "
          "A false alarm from a shape rule goes into %s with its reason." % (len(findings), ALLOW_PATH), file=sys.stderr)
    return 1


def main(argv):
    try:
        if len(argv) >= 1 and argv[0] == "hook":
            return run_hook(argv[1] if len(argv) > 1 else "", argv[2] if len(argv) > 2 else "", sys.stdin.read())
        if len(argv) >= 2 and argv[0] == "range":
            flags = {a for a in argv[1:] if a in ("--shapes-only", "--words-only")}
            revs = [a for a in argv[1:] if a not in flags]
            return run_range(revs, "--shapes-only" not in flags, "--words-only" not in flags)
        if argv == ["ci"]:
            return run_range(["%s..HEAD" % ci_base()], False, True)
        print(__doc__, file=sys.stderr)
        return 2
    except CheckError as exc:
        print("push check: %s. Refused." % exc, file=sys.stderr)
        return 1
    except Exception as exc:  # anything unexpected is a refusal too; the type only, a message could carry a value
        print("push check: failed (%s). Refused." % type(exc).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
