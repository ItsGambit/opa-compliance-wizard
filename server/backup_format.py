"""5.72.0: the rules the backup WRITER and the restore READER share, in one place (R2 M1, M3, M5).

Standard library only, so the root updater's child (the root updater's child) and the application (`server.backup`) can both import it. A name,
size or value that the reader would refuse is refused by the writer first, so a backup that was made can always be read back by a restore.
"""
import os
import re
import stat

CHECK_NAME, MANIFEST_NAME = "backup-check.json", "backup-manifest.json"
DB_NAME, LOG_NAME, ENV_NAME = "archive/audit_store.db", "data/audit_log.jsonl", "settings/restore.env"
DATA_NAMES = ("access_control.json", "banner_config.json", "release_keys.local.json", "storage_policy.json")
FIXED_NAMES = frozenset([CHECK_NAME, MANIFEST_NAME, DB_NAME, LOG_NAME, ENV_NAME] + ["data/" + n for n in DATA_NAMES])
_PART = r"[A-Za-z0-9][A-Za-z0-9._\-]{0,127}"
KEYRING_NAME_RE = re.compile(r"keyring/%s(?:/%s){0,3}" % (_PART, _PART))
MAX_SMALL = 16 << 20
MAX_LOG = 64 << 30
MAX_DB = 4 << 40
MAX_KEYRING_FILES = 1000
MAX_MEMBERS = MAX_KEYRING_FILES + 16


class MemberRefused(Exception):
    """`name` is the offending member; the message says what is wrong, in words a person can act on."""

    def __init__(self, name, text):
        super().__init__(text)
        self.name, self.text = name, text


def member_allowed(name):
    if not isinstance(name, str) or not name or "\x00" in name or "\\" in name or name.startswith("/") or ".." in name.split("/"):
        return False
    return name in FIXED_NAMES or bool(KEYRING_NAME_RE.fullmatch(name))


def member_cap(name):
    if name == DB_NAME:
        return MAX_DB
    if name == LOG_NAME:
        return MAX_LOG
    return MAX_SMALL


def printable(text, limit=120):
    """Plain text for a message or a log line: control characters, escapes and anything not printable become `?`; the length is capped."""
    s = "".join(ch if (ch >= " " and ch != "\x7f" and ch.isprintable()) else "?" for ch in str(text if text is not None else ""))
    return s[:limit] + ("..." if len(s) > limit else "")


def keyring_members(keyring_dir):
    """Every regular file under the keyring folder as (member name, path), after the reader's rules. Raises MemberRefused for the first file
    the reader would not accept (name, depth, size, or too many files). Links are skipped, as they always were."""
    out = []
    if not keyring_dir or not os.path.isdir(keyring_dir):
        return out
    for root, dirs, files in os.walk(keyring_dir):
        dirs[:] = [d for d in sorted(dirs) if not os.path.islink(os.path.join(root, d))]
        for fn in sorted(files):
            p = os.path.join(root, fn)
            st = os.lstat(p)
            if not stat.S_ISREG(st.st_mode):
                continue
            name = "keyring/" + os.path.relpath(p, keyring_dir).replace(os.sep, "/")
            if not member_allowed(name):
                raise MemberRefused(name, "The keyring folder holds a file whose name a restore would refuse: %s. Names may use letters, digits, dot, dash and "
                                          "underscore, must start with a letter or digit, and may be at most four folders deep. Rename or move the file." % printable(name, 100))
            if st.st_size > MAX_SMALL:
                raise MemberRefused(name, "The keyring file %s is larger than a backup can carry (%d bytes)." % (printable(name, 100), st.st_size))
            out.append((name, p))
            if len(out) > MAX_KEYRING_FILES:
                raise MemberRefused(name, "The keyring folder holds more than %d files, more than a restore accepts." % MAX_KEYRING_FILES)
    return out


# --- settings values (M3) -------------------------------------------------------------------------------------------
_URL = r"https?://[A-Za-z0-9.\-]{1,253}(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~%/\-]{0,200})?"
_ID = r"[A-Za-z0-9_.\-]{1,128}"


def password_ok(value):
    """Printable ASCII; no quote, backslash or `#`; no space at either end. systemd reads the value as written, so anything else would not come
    back the same (a trailing backslash joins the next line)."""
    return (isinstance(value, str) and 1 <= len(value) <= 256 and value == value.strip(" ") and all(" " <= c <= "~" and c not in "\"'\\#" for c in value))


ENV_PATTERNS = {
    "EXTRA_ALLOWED_ORIGINS": re.compile(r"%s(?:, ?%s)*" % (_URL, _URL)),
    "DASHBOARD_ORIGIN": re.compile(_URL),
    "OPA_BACKEND_PORT": re.compile(r"[0-9]{1,5}"),
    "OPA_REVOCATION_URL": re.compile(_URL),
    "OKTA_ORG_URL": re.compile(_URL),
    "OKTA_OIDC_CLIENT_ID": re.compile(_ID),
    "OKTA_ADMIN_GROUP_ID": re.compile(_ID),
    "OKTA_ENV_NAME": re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._\-]{0,63}"),
}
# DEPLOYMENT_MODE is never carried by a backup: the sign-in mode belongs to the server being restored (R2 M3).
ENV_ALLOW = ("KEYRING_UNLOCK_PASSWORD",) + tuple(ENV_PATTERNS)


def env_value_ok(name, value):
    if name == "KEYRING_UNLOCK_PASSWORD":
        return password_ok(value)
    pat = ENV_PATTERNS.get(name)
    if pat is None or not isinstance(value, str) or not pat.fullmatch(value):
        return False
    return 1 <= int(value) <= 65535 if name == "OPA_BACKEND_PORT" else True


STAGING_NAME_RE = re.compile(r"restore-staging-[0-9]{8}T[0-9]{6}Z")      # the one name restore-prepare makes (R3 M2): only this is ever put in a command


# --- manifest fields (M5) -------------------------------------------------------------------------------------------
TIME_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
VERSION_RE = re.compile(r"[0-9A-Za-z.\-+]{1,40}")
SERVER_NAME_RE = re.compile(r"(?:%s|[A-Za-z0-9.\-]{1,253})?" % _URL)
ENV_ID_RE = re.compile(r"[A-Za-z0-9_.\-]{1,64}")
HEAD_RE = re.compile(r"[0-9a-f]{64}")
