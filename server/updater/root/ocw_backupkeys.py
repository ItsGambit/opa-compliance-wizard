"""Backup keys, the backup destination and the number of backups kept: the root-owned file and the rules for changing it (standard library only).

This file is part of the small ROOT-OWNED updater: root never imports code from a release tree or from the application's virtualenv
(ocw_crypto.py explains why), so the Bech32 reader, the recipient rules and the low-order X25519 list are written out here again and a
test compares them with the application's own copy (server/age_lite.py) on random and hostile input.

The file is /opt/opa-compliance-wizard/updater/backup-keys.json (root:root 0644, in the 0755 updater folder). Only root's commands change it:
    ocw-updater backup-key add|remove|list      ocw-updater backup-destination set      ocw-updater backup keep N
and root applying a `backup_keep_raise` request from the inbox when the number goes UP. The application only reads it, and refuses it
unless it and every folder above it belong to root and nobody else can write to them (server/backup_keys.py).
Every change first appends one line to backup-keys-history.jsonl, then replaces the file atomically (temp file, fsync, rename, fsync of
the folder). The serial rises by one on every change; the application treats a lower serial, or the same serial with a different set of
keys, as tampering.
"""
import hashlib
import json
import os
import re
import stat
import time

SCHEMA = 1
FILE_NAME = "backup-keys.json"
HISTORY_NAME = "backup-keys-history.jsonl"
DEFAULT_DESTINATION = "/var/backups/opa-compliance-wizard"
KEEP_MIN, KEEP_MAX, KEEP_DEFAULT = 3, 365, 14
MAX_KEYS = 8
RECIPIENT_HRP = "age1pq"
RECIPIENT_BYTES = 1216
LABEL_RE = re.compile(r"^[A-Za-z0-9 \-_.,()]{1,60}\Z")
BACKUP_NAME_RE = re.compile(r"^ocw-backup-\d{8}T\d{6}Z\.tar\.gz\.age\Z")
FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}\Z")
FORBIDDEN_DESTINATIONS = ("/etc", "/opt/opa-compliance-wizard", "/proc", "/sys", "/dev", "/boot", "/run")

# The same sentences as server/age_lite.py (a test keeps them equal).
MSG_X25519 = ("This is an older age key (X25519). OCW backups use post-quantum keys only. Make a new key with age 1.4 or newer "
              "(`age-keygen`), or age 1.3 with `age-keygen -pq`, and {verb} its public half (it starts with age1pq1).")
MSG_SSH = "This is an SSH key. OCW backups use age post-quantum keys only (they start with age1pq1)."
MSG_MALFORMED = "This doesn't look like a complete age post-quantum public key. Copy the whole line that `age-keygen -y` prints."
MSG_TOO_MANY = "The server holds the most backup keys it allows (%d). Remove one on the server first." % MAX_KEYS


class BackupKeyError(Exception):
    """A change was refused. `.message` is the plain sentence printed to the operator; `.kind` is a short word for the audit line."""
    def __init__(self, message, kind="refused"):
        super().__init__(message)
        self.message = message
        self.kind = kind


# -- Bech32 (BIP-173 checksum, lower case only, no 90-character limit) ------------------------------------------------------------------
_B32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_B32_REV = {c: i for i, c in enumerate(_B32)}
_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)


def _polymod(values):
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= _GEN[i]
    return chk


def _hrp_expand(hrp):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _to_bytes(five):
    acc = bits = 0
    out = bytearray()
    for v in five:
        acc = (acc << 5) | v
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    if bits >= 5 or (acc << (8 - bits)) & 0xFF:
        raise ValueError("non-zero padding")
    return bytes(out)


def bech32_decode(text, hrp_expected):
    if not isinstance(text, str) or not text.isascii() or text != text.lower():
        raise ValueError("not lower-case ascii")
    pos = text.rfind("1")
    if pos < 1 or pos + 7 > len(text) or text[:pos] != hrp_expected:
        raise ValueError("wrong prefix or too short")
    try:
        values = [_B32_REV[c] for c in text[pos + 1:]]
    except KeyError:
        raise ValueError("bad character")
    if _polymod(_hrp_expand(hrp_expected) + values) != 1:
        raise ValueError("bad checksum")
    return _to_bytes(values[:-6])


_P = 2 ** 255 - 19
_LOW_ORDER = frozenset({0, 1, _P - 1,
                        325606250916557431795983626356110631294008115727848805560023387167927233504,
                        39382357235489614581723060781553021112529911719440698176882885853963445705823})


def is_low_order_x25519(share):
    return (int.from_bytes(share, "little") & (2 ** 255 - 1)) % _P in _LOW_ORDER


def parse_recipient(text, verb="add"):
    """The 1,216 key bytes of an `age1pq1...` recipient, or BackupKeyError with the sentence to print. Root cannot check that the ML-KEM half is a
    valid encapsulation key (no ML-KEM in the standard library); the application does, and shows a bad one as "Not usable"."""
    if not isinstance(text, str) or text != text.strip() or not text:
        raise BackupKeyError(MSG_MALFORMED, "malformed")
    if text.startswith(("ssh-", "ecdsa-", "sk-ssh", "sk-ecdsa")):
        raise BackupKeyError(MSG_SSH, "ssh")
    if text.startswith("age1") and not text.startswith("age1pq1"):
        if text == text.lower() and 55 <= len(text) <= 70:
            raise BackupKeyError(MSG_X25519.format(verb=verb), "x25519")
        raise BackupKeyError(MSG_MALFORMED, "malformed")
    if not text.startswith("age1pq1") or len(text) != 1959:
        raise BackupKeyError(MSG_MALFORMED, "malformed")
    try:
        raw = bech32_decode(text, RECIPIENT_HRP)
    except ValueError:
        raise BackupKeyError(MSG_MALFORMED, "malformed")
    if len(raw) != RECIPIENT_BYTES or is_low_order_x25519(raw[1184:]):
        raise BackupKeyError(MSG_MALFORMED, "malformed")
    return raw


def fingerprint(recipient):
    return hashlib.sha256(recipient.encode("ascii")).hexdigest()


def fingerprint_groups(fp):
    return " ".join(fp[i:i + 4] for i in range(0, len(fp), 4))


def check_label(label):
    if not isinstance(label, str) or not LABEL_RE.match(label) or label != label.strip():
        raise BackupKeyError("The label is 1 to 60 characters: letters, digits, spaces and - _ . , ( )", "label")
    return label


# -- who is acting ----------------------------------------------------------------------------------------------------------------------
def actor_fields(env=None, loginuid_path="/proc/self/loginuid"):
    """The actor of a command-line change, best effort. `SUDO_USER` can be set by root and a root shell has none; the real record of who ran
    sudo is sudo's own log. The raw login uid is stored as read (4294967295 means unset) and nothing depends on it."""
    env = os.environ if env is None else env
    user = env.get("SUDO_USER") or ""
    try:
        import getpass
        user = user or getpass.getuser()
    except Exception:  # noqa: BLE001
        user = user or "unknown"
    uid = env.get("SUDO_UID", "")
    try:
        with open(loginuid_path) as fh:
            raw = fh.read().strip()[:16]
    except OSError:
        raw = None
    return {"actor": "cli:" + user, "actor_uid": int(uid) if uid.isdigit() else os.geteuid(), "loginuid": raw}


# -- the file ---------------------------------------------------------------------------------------------------------------------------
def _now_iso(t=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() if t is None else t))


def _fsync_dir(path):
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Store(object):
    """`Store(updater_dir)`. `owner` is (uid, gid) the written files get (root:root in production; tests pass None to skip chown)."""

    def __init__(self, updater_dir, now=None, owner=(0, 0)):
        self.dir = updater_dir
        self.path = os.path.join(updater_dir, FILE_NAME)
        self.history_path = os.path.join(updater_dir, HISTORY_NAME)
        self._now = now or time.time
        self.owner = owner

    # reading
    def default(self):
        return {"schema": SCHEMA, "serial": 0, "keys": [], "destination": DEFAULT_DESTINATION, "retention": {"keep": KEEP_DEFAULT},
                "changed_at": None, "changed_by": None}

    def read(self):
        """The file as a dict (the default when there is none yet). Raises BackupKeyError for a file that is not what root writes."""
        try:
            st = os.lstat(self.path)
        except FileNotFoundError:
            return self.default()
        if not stat.S_ISREG(st.st_mode):
            raise BackupKeyError("%s is not a regular file. Fix it by hand before changing backup keys." % self.path, "bad_file")
        try:
            with open(self.path, "rb") as fh:
                data = json.loads(fh.read(1 << 20).decode("utf-8"))
        except (OSError, ValueError):
            raise BackupKeyError("%s cannot be read as JSON. Keep a copy, then fix or remove it." % self.path, "bad_file")
        if not isinstance(data, dict) or data.get("schema") != SCHEMA or not isinstance(data.get("keys"), list) \
                or not isinstance(data.get("serial"), int) or not isinstance(data.get("retention"), dict):
            raise BackupKeyError("%s is not a backup key file this version understands." % self.path, "bad_file")
        keep = data["retention"].get("keep", KEEP_DEFAULT)
        if type(keep) is not int or not KEEP_MIN <= keep <= KEEP_MAX:
            raise BackupKeyError("%s holds a number of backups to keep that is not %d to %d. Fix it by hand or run `backup keep N` after repairing the file." % (self.path, KEEP_MIN, KEEP_MAX), "bad_file")
        return data

    # writing
    app_seen_serial = 0          # the highest serial the application last saw (from its backup-state.json); set by the command line

    def highest_serial(self):
        """The highest serial root ever wrote, from the history file, never lower than the file's own or what the application saw (M2): a file
        put back from an old copy can then never reuse a serial, and one acknowledgement clears a rollback of any size."""
        top = 0
        try:
            with open(self.history_path, "rb") as fh:
                for line in fh.read(8 << 20).decode("utf-8", "replace").splitlines():
                    try:
                        n = json.loads(line).get("new_serial")
                    except (ValueError, AttributeError):
                        continue
                    if isinstance(n, int) and not isinstance(n, bool) and n > top:
                        top = n
        except OSError:
            pass
        seen = self.app_seen_serial if isinstance(self.app_seen_serial, int) and not isinstance(self.app_seen_serial, bool) and 0 <= self.app_seen_serial < 1 << 31 else 0
        return max(top, seen)

    def _commit(self, old, new, change, actor, details=None):
        new["serial"] = max(old["serial"], self.highest_serial()) + 1
        if change == "key_added" and new["keys"]:
            new["keys"][-1]["add_serial"] = new["serial"]
        if change == "key_removed" and isinstance(new.get("stop_backups"), dict):
            new["stop_backups"]["serial"] = new["serial"]
        new["changed_at"] = _now_iso(self._now())
        new["changed_by"] = actor["actor"]
        line = {"at": new["changed_at"], "old_serial": old["serial"], "new_serial": new["serial"], "change": change}
        line.update(actor)
        line.update(details or {})
        hist = (json.dumps(line, sort_keys=True) + "\n").encode()
        fd = os.open(self.history_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)     # the history line goes first
        try:
            os.write(fd, hist)
            os.fsync(fd)
            if self.owner is not None:
                os.fchown(fd, *self.owner)
            os.fchmod(fd, 0o644)
        finally:
            os.close(fd)
        tmp = "%s.tmp.%d" % (self.path, os.getpid())
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        try:
            os.write(fd, (json.dumps(new, indent=1, sort_keys=True) + "\n").encode())
            os.fsync(fd)
            if self.owner is not None:
                os.fchown(fd, *self.owner)
            os.fchmod(fd, 0o644)
        finally:
            os.close(fd)
        os.replace(tmp, self.path)
        _fsync_dir(self.dir)
        return new

    def add_key(self, recipient, label, actor):
        raw = parse_recipient(recipient)
        check_label(label)
        cur = self.read()
        if len(cur["keys"]) >= MAX_KEYS:
            raise BackupKeyError(MSG_TOO_MANY, "too_many")
        fp = fingerprint(recipient)
        if any(k.get("fingerprint") == fp for k in cur["keys"]):
            raise BackupKeyError("This key is already in the list.", "duplicate")
        new = json.loads(json.dumps(cur))
        new["keys"].append({"recipient": recipient, "fingerprint": fp, "label": label, "added_at": _now_iso(self._now()), "added_by": actor["actor"],
                            "actor_uid": actor["actor_uid"], "loginuid": actor["loginuid"], "add_serial": cur["serial"] + 1})
        new.pop("stop_backups", None)
        out = self._commit(cur, new, "key_added", actor, {"fingerprint": fp, "label": label})
        del raw
        return out

    def remove_key(self, fp, actor, checked_state, stop_backups=False):
        """`checked_state`: the application's own record ({"checked": [fingerprints], "schedule_on": bool}) or None when missing or unreadable.
        It is used only in the stricter direction: no record means this may be the last checked key."""
        if not FINGERPRINT_RE.match(fp or ""):
            raise BackupKeyError("Give the full 64-character fingerprint that `backup-key list` shows.", "bad_fingerprint")
        cur = self.read()
        if not any(k.get("fingerprint") == fp for k in cur["keys"]):
            raise BackupKeyError("No backup key has that fingerprint.", "not_found")
        rest = [k["fingerprint"] for k in cur["keys"] if k["fingerprint"] != fp]
        last = True
        schedule_on = True
        if isinstance(checked_state, dict) and isinstance(checked_state.get("checked"), list):
            last = not any(f in rest for f in checked_state["checked"])
            schedule_on = bool(checked_state.get("schedule_on"))
        if last and schedule_on and not stop_backups:
            raise BackupKeyError("This is the last checked key. The server refuses to remove it while backups are scheduled. Add and check another key "
                                 "first, or add `--stop-backups` to turn backups off.", "last_checked_key")
        new = json.loads(json.dumps(cur))
        new["keys"] = [k for k in cur["keys"] if k["fingerprint"] != fp]
        details = {"fingerprint": fp}
        if stop_backups:
            new["stop_backups"] = {"serial": cur["serial"] + 1, "at": _now_iso(self._now()), "by": actor["actor"]}
            details["stopped_backups"] = True
        return self._commit(cur, new, "key_removed", actor, details)

    def acknowledge_serial(self, actor):
        """A new, higher serial with the same content: the operator's acknowledgement after the application saw the file go back."""
        cur = self.read()
        return self._commit(cur, json.loads(json.dumps(cur)), "serial_acknowledged", actor)

    def set_destination(self, path, actor, app_uid, data_dir=None):
        path = validate_destination(path, app_uid, data_dir)
        cur = self.read()
        if cur.get("destination") == path:
            raise BackupKeyError("The backup folder is already %s." % path, "unchanged")
        new = json.loads(json.dumps(cur))
        new["destination"] = path
        return self._commit(cur, new, "destination_changed", actor, {"path": path})

    def set_keep(self, n, actor, via="cli", requested_by=None):
        if not isinstance(n, int) or isinstance(n, bool) or not KEEP_MIN <= n <= KEEP_MAX:
            raise BackupKeyError("The number of backups to keep is from %d to %d." % (KEEP_MIN, KEEP_MAX), "range")
        cur = self.read()
        old = cur["retention"].get("keep", KEEP_DEFAULT)
        if n == old:
            raise BackupKeyError("Backups are already kept at %d." % old, "unchanged")
        new = json.loads(json.dumps(cur))
        new["retention"] = {"keep": n}
        details = {"from": old, "to": n, "via": via}
        if requested_by:
            details["requested_by"] = requested_by
        return self._commit(cur, new, "keep_changed", actor, details)

    def raise_keep_from_request(self, n, requested_by, actor):
        """The inbox request: applied only when higher than the current value and at most the maximum. Returns the new dict, or raises
        BackupKeyError (the caller audits `backup.keep_raise_refused`)."""
        cur = self.read()
        old = cur["retention"].get("keep", KEEP_DEFAULT)
        if not isinstance(n, int) or isinstance(n, bool) or not KEEP_MIN <= n <= KEEP_MAX:
            raise BackupKeyError("The requested number is outside %d to %d." % (KEEP_MIN, KEEP_MAX), "range")
        if n <= old:
            raise BackupKeyError("A request can only raise the number kept; it is %d now." % old, "not_higher")
        return self.set_keep(n, actor, via="web_request", requested_by=requested_by)


def validate_destination(path, app_uid, data_dir=None):
    """Absolute, normalised, an existing directory reached without a symlink at any step, owned by the application account, writable by it and
    by nobody else, and not under the data folder, /etc, /opt/opa-compliance-wizard, /proc, /sys, /dev, /boot or /run."""
    if not isinstance(path, str) or not path.startswith("/") or "\x00" in path or "\n" in path:
        raise BackupKeyError("The backup folder must be an absolute path.", "dest_relative")
    norm = os.path.normpath(path)
    if norm != path.rstrip("/") and not (path == "/" and norm == "/"):
        raise BackupKeyError("The backup folder path must be written without '..', '.' or doubled slashes: %s" % norm, "dest_not_normal")
    path = norm
    bad = list(FORBIDDEN_DESTINATIONS) + ([data_dir.rstrip("/")] if data_dir else [])
    for b in bad:
        if path == b or path.startswith(b + "/"):
            raise BackupKeyError("The backup folder cannot be under %s." % b, "dest_forbidden")
    cur = "/"
    for part in [p for p in path.split("/") if p]:
        cur = os.path.join(cur, part)
        try:
            st = os.lstat(cur)
        except OSError:
            raise BackupKeyError("%s does not exist. Make the folder first." % cur, "dest_missing")
        if stat.S_ISLNK(st.st_mode):
            raise BackupKeyError("%s is a symbolic link. Name the real folder." % cur, "dest_symlink")
        if not stat.S_ISDIR(st.st_mode):
            raise BackupKeyError("%s is not a folder." % cur, "dest_not_dir")
    st = os.lstat(path)
    if st.st_uid != app_uid:
        raise BackupKeyError("The backup folder must be owned by the application account (uid %d) and writable by it." % app_uid, "dest_owner")
    if st.st_mode & 0o022:
        raise BackupKeyError("The backup folder must not be writable by its group or by others.", "dest_writable")
    if not st.st_mode & 0o200:
        raise BackupKeyError("The application account cannot write to the backup folder.", "dest_not_writable")
    return path


def read_app_state(data_dir):
    """The application's check state for root, or None when missing or unreadable: <data>/backup-state.json (written by the application)."""
    try:
        fd = os.open(os.path.join(data_dir, "backup-state.json"), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):          # a FIFO or device there would hang or mislead root's command (R1 L4)
                return None
            data = json.loads(os.read(fd, 1 << 20).decode("utf-8"))
        finally:
            os.close(fd)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def describe_key(k):
    """The text `add` prints before it asks for the typed ADD: the start and end of the key and the full fingerprint."""
    r = k["recipient"]
    return ["Key:         %s ... %s" % (r[:24], r[-12:]),
            "Fingerprint: %s" % fingerprint_groups(k["fingerprint"])]
