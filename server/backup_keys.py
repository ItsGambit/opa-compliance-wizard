"""5.72.0: the application's reader of root's backup key file (ADR-004 section 5.4, Fable C10 and C12).

Root's file (`<updater>/backup-keys.json`) is the only source of backup keys, the backup folder and how many backups are kept. This module
reads it and never writes it. It decides whether the file can be trusted at all:

  * the file is a regular file (not a link), owned by uid 0, and not writable by anyone else;
  * every folder above it, up to `/`, is owned by uid 0, is not a link and is not writable by group or others (C12);
  * the serial never goes down, and the same serial never carries a different key set: either one is treated as tampering and backups
    pause until root writes a higher serial.

When the file is refused the caller makes no backup and prunes nothing. Every key that passes is also checked as a real post-quantum key
(`age_lite.validate_recipient`); one that fails is "not usable" and is never used. Standard library plus `server.age_lite`.
"""
import hashlib
import json
import os
import stat

from server import age_lite

FILE_NAME = "backup-keys.json"
HISTORY_NAME = "backup-keys-history.jsonl"
SCHEMA = 1
MAX_BYTES = 1 << 20
REASON_WORDS = {
    "missing": "is missing",
    "not_root_owned": "is not owned by root",
    "writable": "can be changed by accounts other than root",
    "ancestor_writable": "sits in a folder that accounts other than root can change",
    "ancestor_not_root": "sits in a folder that root does not own",
    "symlink": "is a link, not a real file",
    "not_regular": "is not a regular file",
    "bad_file": "cannot be read as a backup key file",
    "serial_rollback": "went back to an older version",
    "set_changed_same_serial": "changed without a new version number",
}


class FileRefused(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def refusal_words(reason):
    return REASON_WORDS.get(reason, "cannot be trusted")


def check_location(path, root_uid=0, from_dir="/"):
    """Raises FileRefused(reason) unless the file and every folder above it are root's alone. Nothing is followed: each step is `lstat`ed."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        raise FileRefused("missing")
    except OSError:
        raise FileRefused("bad_file")
    if stat.S_ISLNK(st.st_mode):
        raise FileRefused("symlink")
    if not stat.S_ISREG(st.st_mode):
        raise FileRefused("not_regular")
    if st.st_uid != root_uid:
        raise FileRefused("not_root_owned")
    if st.st_mode & 0o022:
        raise FileRefused("writable")
    parts = [p for p in os.path.abspath(path).split("/") if p][:-1]
    cur = "/"
    folders = ["/"]
    for p in parts:
        cur = os.path.join(cur, p)
        folders.append(cur)
    if from_dir != "/":                       # tests only: folders above `from_dir` are not the subject
        folders = [f for f in folders if f == from_dir or f.startswith(from_dir.rstrip("/") + "/")]
    for f in folders:
        try:
            fst = os.lstat(f)
        except OSError:
            raise FileRefused("bad_file")
        if stat.S_ISLNK(fst.st_mode):
            raise FileRefused("symlink")
        if fst.st_uid != root_uid:
            raise FileRefused("ancestor_not_root")
        if fst.st_mode & 0o022:
            raise FileRefused("ancestor_writable")


def key_set_hash(keys):
    """A hash of the recipients and their order-free identity: what 'the same key set' means for the serial rule."""
    body = json.dumps(sorted((k.get("fingerprint", ""), k.get("recipient", "")) for k in keys))
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def state_hash(keys, destination, keep, stop_backups):
    """R1 M3: what 'the same content' means at an unchanged serial: the key set, the folder, how many are kept and the stop marker."""
    body = json.dumps({"keys": sorted((k.get("fingerprint", ""), k.get("recipient", "")) for k in keys), "destination": destination, "keep": keep,
                       "stop_backups": stop_backups}, sort_keys=True)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def read_file(path, root_uid=0, from_dir="/"):
    """The parsed file after the location checks. Raises FileRefused."""
    check_location(path, root_uid, from_dir)
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        try:
            fst = os.fstat(fd)                       # the opened file, not the path: nothing can be swapped in between (L10; ACLs are not considered, see the hosting guide)
            if not stat.S_ISREG(fst.st_mode) or fst.st_uid != root_uid or fst.st_mode & 0o022:
                raise FileRefused("not_root_owned" if fst.st_uid != root_uid else "writable" if fst.st_mode & 0o022 else "not_regular")
            raw = os.read(fd, MAX_BYTES + 1)
            sig = [fst.st_ino, fst.st_ctime_ns, fst.st_mtime_ns, fst.st_mode & 0o7777]
        finally:
            os.close(fd)
        data = json.loads(raw.decode("utf-8")) if len(raw) <= MAX_BYTES else None
    except (OSError, ValueError):
        raise FileRefused("bad_file")
    if not isinstance(data, dict) or data.get("schema") != SCHEMA or not isinstance(data.get("keys"), list) \
            or type(data.get("serial")) is not int or not isinstance(data.get("retention"), dict):
        raise FileRefused("bad_file")
    for k in data["keys"]:
        if not isinstance(k, dict) or not isinstance(k.get("recipient"), str) or not isinstance(k.get("fingerprint"), str):
            raise FileRefused("bad_file")
    data["_sig"] = sig          # inode, change time, modify time, mode of the opened file: the updater's every write is a new file with a new serial
    return data


class View(object):
    """What the rest of the application sees. `ok` False: no backup, no pruning; `reason` says why. `change` is set once, on the read that
    first sees a higher serial (the caller audits and alerts, then calls `State.keys_seen`)."""

    def __init__(self):
        self.ok = False
        self.reason = None
        self.reason_text = None
        self.serial = None
        self.keys = []
        self.destination = None
        self.keep = None
        self.changed_at = None
        self.changed_by = None
        self.stop_backups = None
        self.change = None
        self.tampered = False

    def as_dict(self):
        return {k: getattr(self, k) for k in ("ok", "reason", "reason_text", "serial", "keys", "destination", "keep", "changed_at", "changed_by",
                                              "stop_backups", "tampered")}


def load(path, seen, root_uid=0, validate=True, from_dir="/"):
    """`seen` is the application's record ({serial, set_hash, keep, tamper}) or None for the first read. Returns (View, new_seen).
    `new_seen` is what the caller stores. A pause by tampering is remembered in `seen["tamper"]` until a higher serial arrives."""
    seen = dict(seen) if isinstance(seen, dict) else {}
    v = View()
    try:
        data = read_file(path, root_uid, from_dir)
    except FileRefused as exc:
        v.reason = exc.reason
        v.reason_text = "The backup key file %s." % refusal_words(exc.reason)
        seen.pop("sig", None)            # a read that saw the refusal raises the alert itself; the file put right afterwards is accepted again and its new signature adopted
        if exc.reason == "missing" and not isinstance(seen.get("serial"), int):
            seen.update({"serial": 0, "set_hash": None, "keep": None, "destination": None, "fingerprints": []})      # L1: the first key ever added alerts too
        return v, seen
    v.serial = data["serial"]
    v.destination = data.get("destination") if isinstance(data.get("destination"), str) else None
    keep = data["retention"].get("keep")
    v.keep = keep if type(keep) is int else None
    v.changed_at, v.changed_by = data.get("changed_at"), data.get("changed_by")
    v.stop_backups = data.get("stop_backups") if isinstance(data.get("stop_backups"), dict) else None
    keys = []
    pq_missing = False
    for k in data["keys"][:age_lite.MAX_KEYS + 1]:
        usable, why = (True, None)
        if validate and not pq_missing:
            try:
                usable, why = age_lite.validate_recipient(k["recipient"])
            except age_lite.PQUnavailable:
                # P4 C6: a server without ML-KEM still reads the file. The keys are not usable, the pause row (A25) says why and what to run; the
                # status route and the scheduler keep working instead of failing with a generic error.
                pq_missing = True
        if pq_missing:
            usable, why = False, "this server's cryptography library can't check post-quantum keys"
        keys.append({"recipient": k["recipient"], "fingerprint": k["fingerprint"], "label": str(k.get("label", ""))[:60],
                     "added_at": k.get("added_at"), "added_by": k.get("added_by"), "add_serial": k.get("add_serial"),
                     "usable": bool(usable), "unusable_reason": why,
                     "fingerprint_matches": age_lite.fingerprint(k["recipient"]) == k["fingerprint"] if (usable or pq_missing) else False})
    v.keys = keys
    comp = {k["fingerprint"]: (age_lite.fingerprint(k["recipient"]) if (k["usable"] or pq_missing) else None) for k in keys}
    set_hash = state_hash(keys, v.destination, v.keep, v.stop_backups)
    last = seen.get("serial")
    if isinstance(last, int):
        if data["serial"] == last and seen.get("hash_v") != 2 and seen.get("set_hash") == key_set_hash(keys):
            seen["set_hash"], seen["hash_v"] = set_hash, 2       # a record made before 5.72.0 R1 hashed the keys only: same file, adopt the new hash
        if data["serial"] < last:
            v.tampered, v.reason = True, "serial_rollback"
        elif data["serial"] == last and seen.get("set_hash") not in (None, set_hash):
            v.tampered, v.reason = True, "set_changed_same_serial"
        elif data["serial"] == last and isinstance(seen.get("sig"), list) and seen["sig"] != data["_sig"]:
            # P4b lab L1: the file was touched and put back between two reads (made writable for seconds, then not). The updater only ever writes a new
            # file with a higher version number, so the same version in a file whose inode or change time moved was changed outside the updater.
            v.tampered, v.reason = True, "set_changed_same_serial"
        elif isinstance(seen.get("tamper"), dict) and data["serial"] <= last:
            v.tampered, v.reason = True, seen["tamper"].get("reason") or "serial_rollback"     # clears only at a higher serial
    if v.tampered:
        v.reason_text = "The backup key file %s." % refusal_words(v.reason)
        new = dict(seen)
        new["tamper"] = {"reason": v.reason, "serial": data["serial"]}
        return v, new
    new = dict(seen)
    if isinstance(last, int) and data["serial"] == last and not isinstance(seen.get("sig"), list):
        new["sig"] = data["_sig"]            # a record from before this check: adopt what is there now
    if not isinstance(last, int) or data["serial"] > last:
        if isinstance(last, int):
            before = {k.get("fingerprint") for k in (seen.get("fingerprints") or [])}
            now = {k["fingerprint"] for k in keys}
            computed = {k["fingerprint"]: comp.get(k["fingerprint"]) for k in keys}                       # the fingerprint worked out from the key itself (F-L6)
            for old in (seen.get("fingerprints") or []):
                computed.setdefault(old.get("fingerprint"), old["computed"] if "computed" in old else old.get("fingerprint"))      # a record from before this field: the file's value is all there is
            v.change = {"computed": computed, "from_serial": last, "to_serial": data["serial"], "added": sorted(now - before), "removed": sorted(before - now),
                        "keep_from": seen.get("keep"), "keep_to": v.keep, "destination_from": seen.get("destination"),
                        "destination_to": v.destination, "by": v.changed_by, "at": v.changed_at}
        new.pop("tamper", None)
        new.update({"serial": data["serial"], "set_hash": set_hash, "hash_v": 2, "keep": v.keep, "destination": v.destination,
                    "fingerprints": [{"fingerprint": k["fingerprint"], "computed": comp.get(k["fingerprint"])} for k in keys], "sig": data["_sig"]})
    v.ok = True
    return v, new
