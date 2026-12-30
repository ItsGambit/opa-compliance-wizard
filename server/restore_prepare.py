"""5.72.0: `restore-prepare`, the first half of a restore from an encrypted backup (ADR-004 section 10).

It stages a backup into a fresh private folder on the data volume, checks it, and prints what is left to do. It never touches the live
archive, never installs a backup key, and never starts or stops a service.

Two ways in, both ending in the same checks:
  * `--from-tar - --sha256 HEX` (primary): the operator decrypted the file on their own computer and pipes the plain tar in over ssh. The
    private key never reaches this server. The server sees only the tar, so the sha256 it records is the operator's statement
    (`sha256_confirmed: "operator_stated"`): the one-liner in the docs checks the file against that value before it decrypts.
  * `FILE --identity-from-tty` (second choice): the encrypted file is read here, the identity is typed with echo off (or, for tests and
    automation, piped with `--identity-stdin`), held in memory only and never written. The server hashes the file itself and refuses a
    `--sha256` that does not match (`"server_checked"`). The key is exposed afterwards and the last line says so.

The tar is read as a stream with a strict allow-list: regular files only (no links, devices, FIFOs, sparse files), names from the backup
format only, no `..` or absolute names, no duplicates, size caps, `backup-check.json` first and `backup-manifest.json` last. Any failure
removes the staging folder and exits non-zero naming the step. Standard library plus server.age_lite (identity path only).
"""
import contextlib
import getpass
import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import sys
import tarfile
import time
from datetime import datetime, timezone

FORMAT = 1
STAGING_PREFIX = "restore-staging-"
DEFAULT_ENV_FILE = "/etc/opa-compliance-wizard.env"
from server import backup_format as bf
from server.backup_format import (CHECK_NAME, MANIFEST_NAME, DB_NAME, LOG_NAME, ENV_NAME, FIXED_NAMES, MAX_SMALL, MAX_MEMBERS,  # noqa: F401
                                  ENV_ALLOW, member_allowed, printable)

RESERVE = 256 << 20
SHA_RE = re.compile(r"[0-9a-f]{64}")                # always used with fullmatch (R2 L1: `$` accepted a trailing newline)
KEYRING_MAGIC = b"GnomeKeyring\n\r\x00\n"


class Refused(Exception):
    """A failed step: `step` names it, `message` says what to do."""

    def __init__(self, step, message):
        super().__init__(message)
        self.step, self.message = step, message


def _iso(t=None):
    return datetime.fromtimestamp(time.time() if t is None else t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def schema_max():
    """The newest migration this install knows (server/schema_migrations.json)."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "schema_migrations.json")
    with open(path, "rb") as fh:
        return max(int(k) for k in json.loads(fh.read(4 << 20).decode("utf-8"))["migrations"])


_cap = bf.member_cap


class _Chunks(object):
    """Presents an iterator of byte chunks as a stream (for tarfile's `r|gz` over a decrypting reader)."""

    def __init__(self, it):
        self.it, self.buf = iter(it), b""

    def read(self, n=-1):
        while n is None or n < 0 or len(self.buf) < n:
            try:
                self.buf += next(self.it)
            except StopIteration:
                break
        if n is None or n < 0:
            out, self.buf = self.buf, b""
        else:
            out, self.buf = self.buf[:n], self.buf[n:]
        return out


def _mkstaging(data_dir, now):
    import shlex
    existing = sorted(n for n in os.listdir(data_dir) if n.startswith(STAGING_PREFIX))
    if existing:
        if bf.STAGING_NAME_RE.fullmatch(existing[0]):
            raise Refused("staging", "A staging folder from an earlier run is still there: %s. Check it or remove it (sudo rm -rf %s), then run this again."
                          % (existing[0], shlex.quote(os.path.join(data_dir, existing[0]))))
        raise Refused("staging", "A folder whose name starts with %s is in the data folder and its name is not one this tool makes, so no command is suggested for it. "
                                 "Look at the data folder yourself, then run this again." % STAGING_PREFIX)
    path = os.path.join(data_dir, STAGING_PREFIX + datetime.fromtimestamp(now, timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    os.mkdir(path, 0o700)
    os.chmod(path, 0o700)
    return path


def _put(staging, name, stream, size):
    """Writes exactly `size` bytes of `stream` to staging/name (0600, O_EXCL); returns the sha256."""
    dest = os.path.join(staging, *name.split("/"))
    parent = os.path.dirname(dest)
    os.makedirs(parent, mode=0o700, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(parent, 0o700)
    if shutil.disk_usage(staging).free < size + RESERVE:
        raise Refused("space", "There is not enough free space on the data volume to stage %s (%d bytes)." % (name, size))
    h, left = hashlib.sha256(), size
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as out:
            while left:
                data = stream.read(min(left, 1 << 20))
                if not data:
                    raise Refused("tar", "The backup ended inside %s." % name)
                h.update(data)
                out.write(data)
                left -= len(data)
            out.flush()
            os.fsync(out.fileno())
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(dest)
        raise
    return h.hexdigest()


def extract(stream, staging):
    """Reads the tar stream under the allow-list. Returns {name: (bytes, sha256)}."""
    got, order = {}, []
    try:
        tar = tarfile.open(fileobj=stream, mode="r|gz")
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise Refused("tar", "The input is not a gzip-compressed tar (%s)." % type(exc).__name__)
    try:
        for ti in tar:
            name = ti.name
            if len(order) >= MAX_MEMBERS:
                raise Refused("tar", "The backup has too many files.")
            if not member_allowed(name):
                raise Refused("tar", "The backup holds a file that is not part of the backup format: %s." % printable(name, 80))
            if not ti.isreg() or ti.issparse() or ti.size < 0:
                raise Refused("tar", "%s is not an ordinary file (links, devices and special files are refused)." % printable(name, 80))
            if name in got:
                raise Refused("tar", "%s appears twice." % printable(name, 80))
            if ti.size > _cap(name):
                raise Refused("tar", "%s is larger than a backup member can be." % printable(name, 80))
            if not order and name != CHECK_NAME:
                raise Refused("tar", "The first file is not %s." % CHECK_NAME)
            if order and order[-1] == MANIFEST_NAME:
                raise Refused("tar", "Files follow %s: it must be last." % MANIFEST_NAME)
            got[name] = (ti.size, _put(staging, name, tar.extractfile(ti), ti.size))
            order.append(name)
    except Refused:
        raise
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise Refused("tar", "The backup could not be read (%s)." % type(exc).__name__)
    if not order or order[-1] != MANIFEST_NAME:
        raise Refused("tar", "The backup does not end with %s." % MANIFEST_NAME)
    return got


def _read_json(staging, name, limit=MAX_SMALL):
    with open(os.path.join(staging, *name.split("/")), "rb") as fh:
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise Refused("manifest", "%s is too large." % name)
    try:
        v = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise Refused("manifest", "%s is not valid JSON." % name)
    if not isinstance(v, dict):
        raise Refused("manifest", "%s is not an object." % name)
    return v


def check_manifest_fields(manifest):
    """R2 M5: everything from the manifest that is later printed to root's terminal or written to root's audit log has the shape it should, or
    the backup is refused. Nothing from a backup is shown without passing this."""
    ca, ver, sn = manifest.get("created_at"), manifest.get("ocw_version"), manifest.get("server_name", "")
    if not (isinstance(ca, str) and bf.TIME_RE.fullmatch(ca)):
        raise Refused("manifest", "The manifest's created_at is not a timestamp.")
    if not (isinstance(ver, str) and bf.VERSION_RE.fullmatch(ver)):
        raise Refused("manifest", "The manifest's ocw_version is not a version.")
    if sn is None:
        sn = ""
    if not (isinstance(sn, str) and bf.SERVER_NAME_RE.fullmatch(sn)):
        raise Refused("manifest", "The manifest's server_name is not a host name.")
    heads = manifest.get("chain_heads")
    if not isinstance(heads, dict) or len(heads) > 1000 or any(not (isinstance(k, str) and bf.ENV_ID_RE.fullmatch(k) and isinstance(v, str)
                                                                 and bf.HEAD_RE.fullmatch(v)) for k, v in heads.items()):
        raise Refused("manifest", "The manifest has no valid list of chain heads (an id and a 64-character hash for each environment).")


def check_members(got, manifest, check):
    """Every member's size and sha256 against the manifest, in both directions; the check file against the manifest."""
    if manifest.get("format") != FORMAT or check.get("format") != FORMAT:
        raise Refused("manifest", "This backup has a format this version of OCW does not know (format %s)." % printable(manifest.get("format"), 30))
    check_manifest_fields(manifest)               # R3 M1: the fields are pattern-checked BEFORE any message uses them
    sv = manifest.get("schema_version")
    if sv is None or type(sv) is not int:
        raise Refused("schema", "This backup's manifest does not record the archive's schema version (it was made by a build before 5.72.0 was finished), so OCW can't tell "
                                "whether this install is new enough to read it. Make a new backup with the final 5.72.0 and restore that.")
    if sv > schema_max():
        need = manifest.get("ocw_version") or "the release that made it"
        raise Refused("schema", "This backup's archive is at schema %d, newer than this install's %d. Restore into OCW %s or newer." % (sv, schema_max(), need))
    listed = manifest.get("members")
    if not isinstance(listed, list):
        raise Refused("manifest", "The manifest has no list of files.")
    want = {}
    for m in listed:
        if not isinstance(m, dict) or not isinstance(m.get("name"), str) or m["name"] in want:
            raise Refused("manifest", "The manifest's list of files is malformed.")
        want[m["name"]] = m
    have = {n: v for n, v in got.items() if n != MANIFEST_NAME}
    for n in sorted(set(want) | set(have)):
        if n not in have:
            raise Refused("members", "The manifest lists a file the backup does not hold.")      # R3 M1: no name from the manifest in a message
        if n not in want:
            raise Refused("members", "The backup holds a file the manifest does not list: %s." % printable(n, 60))      # a name the tar reader already accepted
        if have[n][0] != want[n].get("bytes") or have[n][1] != want[n].get("sha256"):
            raise Refused("members", "%s does not match the manifest (size or sha256)." % printable(n, 60))
    for key in ("recipient_fingerprints", "stanzas"):
        if check.get(key) != manifest.get(key):
            raise Refused("manifest", "backup-check.json and the manifest disagree about %s." % key)
    return len(want)


def check_database(staging, manifest):
    """integrity_check, the schema, and the chain heads against the manifest. Returns (schema, heads)."""
    path = os.path.join(staging, "archive", "audit_store.db")
    conn = sqlite3.connect("file:%s?immutable=1" % path.replace("?", "%3f").replace("#", "%23"), uri=True, timeout=30)
    try:
        conn.execute("PRAGMA trusted_schema=OFF")        # R2 L5: a file from outside does not get to run its own views or functions
        try:
            rows = [r[0] for r in conn.execute("PRAGMA integrity_check").fetchall()]
        except sqlite3.DatabaseError as exc:
            raise Refused("integrity", "The staged archive can't be read as a database (%s)." % printable(exc, 80))
        if rows != ["ok"]:
            raise Refused("integrity", "PRAGMA integrity_check on the staged archive did not say ok: %s" % printable("; ".join(str(r) for r in rows[:3]), 200))
        kinds = {r[0]: r[1] for r in conn.execute("SELECT name, type FROM sqlite_master WHERE name IN ('schema_migrations', 'chain_heads')")}
        if kinds.get("schema_migrations") != "table":
            raise Refused("schema", "The staged archive has no schema record.")
        if kinds.get("chain_heads") != "table":
            raise Refused("chain_heads", "The staged archive has no chain heads table (R2 L4: a backup without one is not accepted as matching).")
        try:
            schema = conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
        except sqlite3.Error:
            raise Refused("schema", "The staged archive has no schema record.")
        if not isinstance(schema, int):
            raise Refused("schema", "The staged archive has no schema version.")
        if schema > schema_max():
            raise Refused("schema", "The backup's archive is at schema %d, newer than this install's %d. Restore into the same release or a newer one."
                          % (schema, schema_max()))
        try:
            heads = {r[0]: r[1] for r in conn.execute("SELECT environment_id, head_hash FROM chain_heads")}
        except sqlite3.Error:
            raise Refused("chain_heads", "The staged archive's chain heads can't be read.")
    finally:
        conn.close()
    declared = manifest.get("chain_heads")
    if not isinstance(declared, dict) or heads != declared:
        raise Refused("chain_heads", "The chain heads in the staged archive differ from the manifest's.")
    return schema, heads


_ENV_LINE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)=(.*)", re.S)


def parse_env(text):
    """Lines split on a line feed only, the way systemd reads an environment file (R2 M3: `splitlines()` also splits on form feed and the
    Unicode separators, which would turn one line of this server's file into two)."""
    out = []
    for line in text.split("\n"):
        m = _ENV_LINE.fullmatch(line)
        out.append((m.group(1), m.group(2)) if m else (None, line))
    return out


def merge_env(current_text, backup_text):
    """This server's own settings with KEYRING_UNLOCK_PASSWORD and the allow-listed settings taken from the backup. Returns
    (text, taken, differ, refused): the names taken from the backup, those whose value differs from this server's, and those the backup
    holds with a value that is not valid for the name (not taken; this server's own value stays). Names only, never values. A backup never
    changes DEPLOYMENT_MODE or any name outside the list."""
    cur = parse_env(current_text)
    refused = []
    src = {}
    for k, v in parse_env(backup_text):
        if k in ENV_ALLOW:
            if bf.env_value_ok(k, v):
                src[k] = v
            else:
                refused.append(k)
    have = {k: v for k, v in cur if k}
    out, done, differ = [], set(), []
    for k, v in cur:
        if k in src:
            out.append("%s=%s" % (k, src[k]))
            done.add(k)
            if have[k] != src[k]:
                differ.append(k)
        else:
            out.append("%s=%s" % (k, v) if k else v)
    for k in ENV_ALLOW:
        if k in src and k not in done:
            out.append("%s=%s" % (k, src[k]))
            differ.append(k)
    return "\n".join(out).rstrip("\n") + "\n", sorted(src), sorted(set(differ)), sorted(set(refused))


def check_keyring(staging):
    """Counts the keyring files and those that start with the legacy keyring header. A different header is reported, not refused (a newer
    keyring daemon can write another format); opening the keyring with the password needs the daemon, which this does not run."""
    root = os.path.join(staging, "keyring")
    good = other = 0
    if os.path.isdir(root):
        for dp, _dn, fns in os.walk(root):
            for fn in fns:
                if fn.endswith(".keyring"):
                    with open(os.path.join(dp, fn), "rb") as fh:
                        if fh.read(len(KEYRING_MAGIC)) == KEYRING_MAGIC:
                            good += 1
                        else:
                            other += 1
    return good, other


_KEYRING_PROBE = (
    "import json, secretstorage\n"
    "out = {'locked': True, 'entries': 0}\n"
    "try:\n"
    "    bus = secretstorage.dbus_init()\n"
    "    col = secretstorage.get_default_collection(bus)\n"
    "    out['locked'] = bool(col.is_locked())\n"
    "    if not out['locked']:\n"
    "        out['entries'] = len(list(col.get_all_items()))\n"
    "except Exception as exc:\n"
    "    out['error'] = type(exc).__name__\n"
    "print('RESULT ' + json.dumps(out))\n")


def _kill_keyring_daemons(scratch):
    """Stops only the daemons started for this test: those whose environment names this scratch folder. The server's own daemon is never touched."""
    needle = ("XDG_RUNTIME_DIR=%s" % os.path.join(scratch, "rt")).encode()
    for pid in [p for p in os.listdir("/proc") if p.isdigit()]:
        try:
            with open("/proc/%s/environ" % pid, "rb") as fh:
                env = fh.read()
            with open("/proc/%s/cmdline" % pid, "rb") as fh:
                cmd = fh.read()
        except OSError:
            continue
        if needle in env.split(b"\0") and (b"gnome-keyring" in cmd or b"dbus-daemon" in cmd):
            with contextlib.suppress(OSError):
                os.kill(int(pid), 15)


def test_unlock_keyring(staging, password, timeout=60):
    """ADR 10.4: opens the staged keyring with the merged password in a private, throwaway session (its own message bus and runtime folder, a
    copy of the staged files, the application's own keyring daemon and its Secret Service client), read-only, and counts the stored entries
    (no names, no values). Returns {"tested": True, "entries": n}, {"tested": False, "why": text} when the tools are missing, or raises
    Refused when the password does not open it or the keyring is damaged. The staged files are not changed."""
    import subprocess
    import tempfile
    src = os.path.join(staging, "keyring")
    if not os.path.isdir(src) or not any(f.endswith(".keyring") for _d, _n, fs in os.walk(src) for f in fs):
        return {"tested": False, "why": "the backup holds no keyring file"}
    daemon, runner = shutil.which("gnome-keyring-daemon"), shutil.which("dbus-run-session")
    if not daemon or not runner:
        return {"tested": False, "why": "gnome-keyring-daemon or dbus-run-session is not installed on this machine"}
    if not password:
        raise Refused("keyring", "The merged settings have no KEYRING_UNLOCK_PASSWORD, so the staged keyring can't be opened.")
    scratch = tempfile.mkdtemp(prefix="ocw-kr-")              # short path: the keyring daemon's control socket has a length limit
    try:
        os.chmod(scratch, 0o700)
        os.makedirs(os.path.join(scratch, "rt"), mode=0o700)
        shutil.copytree(src, os.path.join(scratch, "xdg", "keyrings"), symlinks=False)
        for dp, dn, fns in os.walk(os.path.join(scratch, "xdg")):
            os.chmod(dp, 0o700)
            for fn in fns:
                os.chmod(os.path.join(dp, fn), 0o600)
        kdir = os.path.join(scratch, "xdg", "keyrings")
        digest = lambda: {f: hashlib.sha256(open(os.path.join(kdir, f), "rb").read()).hexdigest() for f in sorted(os.listdir(kdir)) if os.path.isfile(os.path.join(kdir, f))}
        before = digest()
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "HOME": scratch, "XDG_DATA_HOME": os.path.join(scratch, "xdg"),
               "XDG_RUNTIME_DIR": os.path.join(scratch, "rt"), "PYTHONDONTWRITEBYTECODE": "1"}
        # the password goes in exactly as start-headless.sh gives it to the daemon (printf '%s', no newline): a trailing newline became part of the password
        # and a current keyring daemon (48.0) then refused a good keyring (found by the real restore drill, G9-real)
        script = 'gnome-keyring-daemon --unlock --login --components=secrets >/dev/null 2>&1; exec "$1" -I -c "$2"'
        try:
            p = subprocess.run([runner, "--", "sh", "-c", script, "sh", sys.executable, _KEYRING_PROBE], input=password.encode("utf-8"),
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, cwd=scratch, timeout=timeout)
            out = p.stdout.decode("utf-8", "replace")
        except subprocess.TimeoutExpired:
            out = ""
        res = None
        for line in out.splitlines():
            if line.startswith("RESULT "):
                with contextlib.suppress(ValueError):
                    res = json.loads(line[7:])
        after = digest()
        if set(after) != set(before) or any(after.get(f) != h for f, h in before.items()):
            # a daemon that cannot read a keyring moves it aside and starts an empty one: that would "open" with no entries, so it is refused
            raise Refused("keyring", "The staged keyring is damaged: the keyring daemon could not read it as it is. Nothing was changed on this server.")
        if not isinstance(res, dict) or res.get("error"):
            raise Refused("keyring", "The staged keyring could not be opened for the test (it is damaged, or the keyring daemon could not read it). Nothing was changed on this server.")
        if res.get("locked"):
            raise Refused("keyring", "The staged keyring did not open with the password from the backup's settings (KEYRING_UNLOCK_PASSWORD). "
                                     "Nothing was changed on this server; the staging folder was removed.")
        return {"tested": True, "entries": int(res.get("entries") or 0)}
    finally:
        _kill_keyring_daemons(scratch)
        shutil.rmtree(scratch, ignore_errors=True)


def check_modes(staging):
    uid = os.geteuid()
    for dp, dn, fns in os.walk(staging):
        for d in dn:
            st = os.lstat(os.path.join(dp, d))
            if stat.S_ISLNK(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o700 or st.st_uid != uid:
                raise Refused("modes", "The staged folder %s is not 0700 and owned by this account." % d)
        for f in fns:
            st = os.lstat(os.path.join(dp, f))
            if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o600 or st.st_uid != uid:
                raise Refused("modes", "The staged file %s is not 0600 and owned by this account." % f)


def read_identity(mode):
    """The identity text, never from argv or the environment. 'tty': /dev/tty with echo off. 'stdin': one line from standard input."""
    if mode == "stdin":
        line = sys.stdin.readline(4096)
    else:
        try:
            fd = os.open("/dev/tty", os.O_RDWR | getattr(os, "O_NOCTTY", 0))
        except OSError:
            raise Refused("identity", "There is no terminal to type the key into. Use the primary path (decrypt on your own computer).")
        os.close(fd)
        # R5 G7(a): open("/dev/tty", "r+") raised io.UnsupportedOperation (an OSError) on a real terminal and was reported as "no terminal"; getpass opens it correctly
        line = getpass.getpass("Backup key (AGE-SECRET-KEY-PQ-1...): ")
    line = line.strip()
    if not line:
        raise Refused("identity", "No key was entered.")
    return line


def open_encrypted(path, sha256):
    """R2 M2: opens the encrypted file ONCE (no link followed, a regular file only), hashes that very descriptor, compares with the value the
    operator stated, and returns (file object positioned at the start, hex). The key is asked for only after this returns, and the same
    descriptor is what gets decrypted, so a file swapped in between can not be the one the key opens."""
    if not (isinstance(sha256, str) and SHA_RE.fullmatch(sha256)):
        raise Refused("arguments", "--sha256 is required with the key-on-this-server form: give the 64 lower-case hex characters of the encrypted file's sha256 "
                                   "(from the Backup made notice, or sha256sum on your own copy).")
    if not isinstance(path, str) or not path or "\x00" in path:
        raise Refused("file", "The backup file's name is not usable.")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    except OSError as exc:
        raise Refused("file", "The backup file %s can't be opened (%s). Put a copy in a folder the application account can read and give its full path."
                      % (printable(path, 100), exc.strerror or type(exc).__name__))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Refused("file", "%s is not an ordinary file (a link, folder or special file is refused)." % printable(path, 100))
        fh = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    try:
        h = hashlib.sha256()
        for blk in iter(lambda: fh.read(1 << 20), b""):
            h.update(blk)
        if h.hexdigest() != sha256:
            raise Refused("sha256", "The file's sha256 is %s, not %s. Nothing was decrypted and no key was asked for." % (h.hexdigest(), sha256))
        fh.seek(0)
        return fh, h.hexdigest()
    except BaseException:
        fh.close()
        raise


class _Signals(object):
    """R2 L2: a terminated or hung-up run (a dropped ssh session) removes its staging folder like any other failure."""

    def __enter__(self):
        import signal
        self.old = {}
        try:
            for sig in (signal.SIGTERM, signal.SIGHUP):
                self.old[sig] = signal.signal(sig, lambda n, f: (_ for _ in ()).throw(SystemExit(128 + n)))
        except ValueError:                 # not the main thread (tests): nothing to do
            self.old = {}
        return self

    def __exit__(self, *exc):
        import signal
        for sig, h in self.old.items():
            signal.signal(sig, h)
        return False


def prepare(*, data_dir, env_file, sha256=None, from_tar=None, enc_path=None, identity=None, enc=None, now=None):
    """Runs the whole staging. Returns the result dict. Raises Refused (the staging folder is already removed). The identity path takes `enc`
    (the descriptor and hash from open_encrypted, opened before the key was asked for) or opens `enc_path` itself."""
    now = time.time() if now is None else now
    if sha256 is not None and not SHA_RE.fullmatch(sha256):
        raise Refused("arguments", "--sha256 must be the 64 lower-case hex characters of the encrypted file's sha256.")
    if (from_tar is None) == (enc_path is None):
        raise Refused("arguments", "Give --from-tar - (the plain tar on standard input) or the encrypted file with --identity-from-tty.")
    if from_tar is not None and sha256 is None:
        raise Refused("arguments", "--sha256 is required with --from-tar: it is the value the one-liner checked the file against.")
    if enc_path is not None and enc is None:
        enc = open_encrypted(enc_path, sha256)
    data_dir = os.path.abspath(data_dir)
    if not os.path.isdir(data_dir):
        if enc:
            enc[0].close()
        raise Refused("arguments", "The data folder %s does not exist." % data_dir)
    try:
        with open(env_file, "r", encoding="utf-8") as fh:
            current_env = fh.read(1 << 20)
    except OSError as exc:
        if enc:
            enc[0].close()
        raise Refused("env", "This server's settings file %s can't be read (%s). Run this as the application account." % (env_file, type(exc).__name__))
    kind, confirmed, enc_sha, stanzas_seen = "from_tar", "operator_stated", sha256, None
    closer = None
    try:
        staging = _mkstaging(data_dir, now)
    except BaseException:
        if enc:
            enc[0].close()
        raise
    with _Signals():
        try:
            if from_tar is not None:
                stream = sys.stdin.buffer if from_tar == "-" else open(from_tar, "rb")
                closer = None if from_tar == "-" else stream
            else:
                from server import age_lite
                kind, confirmed = "identity", "server_checked"
                closer, enc_sha = enc
                stanzas_seen = age_lite.inspect(closer)["stanzas"]
                closer.seek(0)
                try:
                    age_lite.parse_identity(identity)
                except age_lite.AgeError:
                    raise Refused("identity", "That is not a valid backup key (it must be the whole AGE-SECRET-KEY-PQ-1... line). Check it was copied completely.")
                try:
                    reader = age_lite.Reader(closer, [identity], strict=True)
                except age_lite.AgeError as exc:
                    raise Refused("decrypt", "The key does not open this file (%s)." % type(exc).__name__)
                stream = _Chunks(reader.iter_chunks())
            try:
                got = extract(stream, staging)
            except Refused:
                raise
            except Exception as exc:        # a failing decrypt mid-stream, for instance
                if type(exc).__module__.endswith("age_lite"):
                    raise Refused("decrypt", "The backup did not decrypt cleanly (%s)." % type(exc).__name__)
                raise
            finally:
                if closer:
                    closer.close()
            manifest = _read_json(staging, MANIFEST_NAME)
            check = _read_json(staging, CHECK_NAME)
            n_members = check_members(got, manifest, check)
            if stanzas_seen is not None and stanzas_seen != manifest.get("stanzas"):
                raise Refused("manifest", "The file has %d key stanzas but the manifest says %r." % (stanzas_seen, printable(manifest.get("stanzas"), 20)))
            schema, heads = check_database(staging, manifest)
            keyrings, keyrings_other = check_keyring(staging)
            try:
                with open(os.path.join(staging, "settings", "restore.env"), "r", encoding="utf-8", errors="replace") as fh:
                    settings_text = fh.read(1 << 20)
            except OSError:
                raise Refused("members", "The backup holds no settings file, so a restore could not set this server's settings from it.")      # R3 L3: a refusal, not a traceback
            merged, taken, differ, env_refused = merge_env(current_env, settings_text)
            unlock = test_unlock_keyring(staging, dict((k, v) for k, v in parse_env(merged) if k).get("KEYRING_UNLOCK_PASSWORD"))
            fd = os.open(os.path.join(staging, "merged.env"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(merged)
                fh.flush()
                os.fsync(fh.fileno())
            result = {"name": printable(os.path.basename(enc_path), 100) if enc_path else None, "created_at": manifest["created_at"],
                      "source_server": manifest.get("server_name") or None, "ocw_version": manifest["ocw_version"], "sha256": enc_sha,
                      "sha256_confirmed": confirmed, "path": kind, "staging": staging, "members": n_members, "schema": schema, "chain_heads": heads,
                      "keyring_files": keyrings, "keyring_other": keyrings_other, "keyring_unlock": unlock, "env_taken": taken, "env_differs": differ,
                      "env_refused": env_refused, "prepared_at": _iso(now),
                      "backend_port": dict((k, v) for k, v in parse_env(merged) if k).get("OPA_BACKEND_PORT") or "8766"}
            rp = os.path.join(staging, "restore-prepared.json")
            fd = os.open(rp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(result, fh, sort_keys=True)
            check_modes(staging)
            return result
        except BaseException:
            shutil.rmtree(staging, ignore_errors=True)
            raise


# --- the printed steps (R2 H2) -----------------------------------------------------------------------------------------
_UNIT_RE = re.compile(r"(opa-compliance-wizard|opa-secrets-wizard|opa-auth-gate(?:-[a-z0-9][a-z0-9_.\-]{0,60})?)\.service")


def discover_services(run=None):
    """The units to stop and start, from `systemctl list-unit-files` (read-only, needs no bus). Returns (names, guessed). The application
    first, then the login gates."""
    import subprocess
    try:
        p = (run or subprocess.run)(["systemctl", "list-unit-files", "opa-*.service", "--no-legend", "--no-pager"], stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, timeout=15, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"})
        found = sorted({m.group(1) for line in p.stdout.decode("utf-8", "replace").splitlines() for m in [_UNIT_RE.fullmatch(line.split()[0] if line.split() else "")] if m})
    except (OSError, subprocess.SubprocessError):
        found = []
    if not found:
        return ["opa-compliance-wizard", "opa-auth-gate"], True
    apps = [n for n in found if n in ("opa-compliance-wizard", "opa-secrets-wizard")]
    return apps + [n for n in found if n not in apps], False


def step_commands(result, data_dir, user, group, env_file=DEFAULT_ENV_FILE, home=None, services=None, stamp=None):
    """The restore as a list of (title, [shell command, ...]). Each command is one line that runs as printed in the operator's shell: the
    work is a `sh -c '...'` with every path quoted and set as a variable first, so no glob is expanded by a shell that can't list the
    folder. Only the files the restore replaces are moved aside, each kept beside its place with `.before-restore-<time>`.

    R3 H1: root never acts inside a folder the application account owns (the data folder, the staging folder, the keyring folder, merged.env):
    the account could swap a name there for a link between the check and the paste, and a root `chown`, `cp` or `install` follows it. Those steps
    run as the account (`sudo -u <account>`), with plain `mv`, `cp` and `install -m` and no `-o`, `-g` or `--reference`. Root acts only where
    root owns the folder: the settings file's kept copy in /etc."""
    import shlex
    stamp = stamp or result["prepared_at"].replace("-", "").replace(":", "")
    home = home or os.path.expanduser("~")
    v = {"T": stamp, "D": data_dir, "S": result["staging"], "K": os.path.join(home, ".local", "share", "keyrings"), "E": env_file,
         "M": os.path.join(result["staging"], "merged.env")}
    def sh(body):
        used = [k for k in v if k == "T" or re.search(r"\$%s\b|\$\{%s\}" % (k, k), body)]      # only the paths a command uses: root's commands never even name the account's folders
        return "sh -c " + shlex.quote("set -e; %s; %s" % ("; ".join("%s=%s" % (k, shlex.quote(v[k])) for k in used), body))

    def as_app(body):
        return "sudo -u %s %s" % (shlex.quote(user), sh(body))

    def as_root(body):
        return "sudo " + sh(body)
    svc = services or ["opa-compliance-wizard", "opa-auth-gate"]
    port = result.get("backend_port")
    port = port if isinstance(port, str) and bf.env_value_ok("OPA_BACKEND_PORT", port) else "8766"      # R3 M2: only a valid port reaches the command
    aside = ('for f in "$D/audit_store.db" "$D/audit_store.db-wal" "$D/audit_store.db-shm"; do if [ -e "$f" ]; then mv "$f" "$f.before-restore-$T"; fi; done; '
             'for f in "$S"/data/*; do b=$(basename "$f"); if [ -e "$D/$b" ]; then mv "$D/$b" "$D/$b.before-restore-$T"; fi; done; '
             'for f in "$K"/*; do if [ -e "$f" ]; then mv "$f" "$f.before-restore-$T"; fi; done')
    copyin = ('install -m 0600 "$S/archive/audit_store.db" "$D/audit_store.db"; '
              'for f in "$S"/data/*; do install -m 0600 "$f" "$D/$(basename "$f")"; done; '
              'if [ -d "$S/keyring" ]; then cd "$S/keyring"; find . -type d -exec install -d -m 0700 "$K/{}" \\; ; '
              'find . -type f -exec install -m 0600 "{}" "$K/{}" \\; ; fi')
    keep_settings = 'cp -p "$E" "$E.before-restore-$T"'                 # root: /etc is root's folder, so $E cannot be swapped for a link
    # R5 (G7 d): the redirect `> "$E"` truncated the live file before `cat` failed (0 bytes). Read first, write second, still as the account (which owns
    # the live file; it cannot create or rename files in /etc, which is root's folder, so a temp file and a rename are not possible): the redirect is
    # only evaluated when the read has succeeded. The kept copy made by root before is the recovery for a failure while writing.
    put_settings = 'c=$(cat "$M") && printf \'%s\\n\' "$c" > "$E"'
    return [
        ("Stop the services", ["sudo systemctl stop " + " ".join(reversed(svc))]),
        ("Move the files this restore replaces aside (kept beside their place, with the time added to the name; run as %s, which owns them)" % user, [as_app(aside)]),
        ("Copy in the staged archive, data files and keyring (run as %s, so they are its own with modes 0600 for files and 0700 for folders)" % user, [as_app(copyin)]),
        ("Put the merged settings in place (the old settings file is kept beside it; the new text is read before the live file is written, so a failure to read leaves it whole)",
         [as_root(keep_settings), as_app(put_settings)]),
        ("If this server's address is not the one in the backup, set it now, before the start (replace THIS-SERVER-ADDRESS with this server's own address)",
         ["sudo sed -i 's|^DASHBOARD_ORIGIN=.*|DASHBOARD_ORIGIN=https://THIS-SERVER-ADDRESS|' " + shlex.quote(env_file)]),
        ("Start the services and check that the application answers (a large archive can take a minute to open, so this waits up to 3 minutes)",
         ["sudo systemctl start " + " ".join(svc),
          "sh -c %s" % shlex.quote('for i in $(seq 1 36); do if curl -fsS --max-time 4 http://127.0.0.1:%s/healthz; then echo; exit 0; fi; sleep 5; done; '
                                   'echo "No answer after 180 seconds. Look at: sudo journalctl -u %s -n 50" >&2; exit 1' % (port, svc[0]))]),
        ("Add each backup key again and check it (keys are not part of a backup). Replace KEYFILE with the file holding the key's public half and LABEL with "
         "its name, then open Settings > Backups and run the check for each key",
         ["sudo ocw-updater backup-key add --file KEYFILE --label LABEL", "sudo ocw-updater backup-key list"]),
        ("When the application works and each environment's integrity check passes, remove the staging folder and the files kept aside",
         ["sudo -u %s rm -rf -- %s" % (shlex.quote(user), shlex.quote(result["staging"])),
          as_app('rm -rf -- "$D"/*.before-restore-"$T" "$K"/*.before-restore-"$T"'),
          as_root('rm -f -- "$E.before-restore-$T"')]),
    ]


def steps(result, data_dir, user=None, group=None, services=None, home=None, env_file=DEFAULT_ENV_FILE):
    import grp
    import pwd
    pw = pwd.getpwuid(os.geteuid())
    user, home = user or pw.pw_name, home or pw.pw_dir
    group = group or grp.getgrgid(pw.pw_gid).gr_name
    if services is None:
        services, guessed = discover_services()
    else:
        guessed = False
    out = ["Next steps (this command changed nothing that is live). Run each command as printed, in this order:"]
    if guessed:
        out.append("  (The service names below are the usual ones. If this server has other opa-auth-gate-<name> units, add them to the stop and start lines.)")
    for n, (title, cmds) in enumerate(step_commands(result, data_dir, user, group, env_file, home, services), 1):
        out.append("  %d. %s:" % (n, title))
        out.extend("       " + c for c in cmds)
    return out


def report(result, out):
    pr = printable
    out("Staged %s: %d files, %s" % (pr(result["name"], 100) if result["name"] else "the piped backup", result["members"], pr(result["staging"], 200)))
    out("  made          %s by OCW %s on %s" % (pr(result["created_at"], 30), pr(result["ocw_version"], 40), pr(result["source_server"], 120) if result["source_server"] else "an unnamed server"))
    out("  sha256        %s (%s)" % (pr(result["sha256"], 64), "stated by you; the one-liner checked the file against it before decrypting"
                                      if result["sha256_confirmed"] == "operator_stated" else "calculated here"))
    out("  schema        %d (this install reads up to %d)" % (result["schema"], schema_max()))
    out("  chain heads   %d, matching the manifest" % len(result["chain_heads"]))
    for env_id in sorted(result["chain_heads"]):
        out("    %s  %s" % (pr(env_id, 64), pr(result["chain_heads"][env_id], 64)))
    out("  checks        every file's size and sha256 match the manifest; PRAGMA integrity_check says ok; modes are 0600 and 0700")
    ku = result.get("keyring_unlock") or {}
    if ku.get("tested"):
        out("  keyring       %d keyring file(s); opened read-only with the password from the backup's settings in a throwaway session: %d stored %s (no names or values read)"
            % (result["keyring_files"], ku["entries"], "entry" if ku["entries"] == 1 else "entries"))
    else:
        out("  keyring       %d keyring file(s) with the expected header%s; NOT opened (%s): check /healthz after you start the service"
            % (result["keyring_files"], (", %d with another header" % result["keyring_other"]) if result["keyring_other"] else "", pr(ku.get("why", "no test was run"), 160)))
    out("  settings      merged.env keeps this server's own proxy secret, internal secret, session keys and sign-in mode (DEPLOYMENT_MODE is never taken from a backup); "
        "taken from the backup: %s%s"
        % (", ".join(result["env_taken"]) or "nothing",
           ("; different from this server's: " + ", ".join(result["env_differs"])) if result["env_differs"] else ""))
    if result.get("env_refused"):
        out("  settings      NOT taken from the backup, because the value is not valid for its name (this server's own value stays): %s" % ", ".join(result["env_refused"]))
    out("  Okta and OPA tokens in the backup can have expired or been rotated. Days between the backup and now that are older than "
        "Okta's 90-day log window can't be fetched again.")


def main(argv=None, out=None):
    import argparse
    p = argparse.ArgumentParser(prog="restore-prepare")
    p.add_argument("file", nargs="?", help="the encrypted backup (identity path)")
    p.add_argument("--from-tar", dest="from_tar", help="the plain tar: - for standard input")
    p.add_argument("--sha256")
    p.add_argument("--identity-from-tty", action="store_true", dest="tty")
    p.add_argument("--identity-stdin", action="store_true", dest="stdin_id")
    p.add_argument("--data-dir", dest="data_dir")
    p.add_argument("--env-file", dest="env_file")
    a = p.parse_args(argv)
    out = out or (lambda s: print(s, flush=True))
    data_dir = a.data_dir or os.environ.get("OPA_DATA_DIR") or "."
    try:
        identity, enc = None, None
        if a.file or a.tty or a.stdin_id:
            if a.from_tar or not a.file or not (a.tty or a.stdin_id) or (a.tty and a.stdin_id):
                raise Refused("arguments", "Use either --from-tar - --sha256 HEX, or FILE with --identity-from-tty --sha256 HEX.")
            enc = open_encrypted(a.file, a.sha256)         # hash first (R2 M2): the key is asked for only after the file matches the value you gave
            try:
                identity = read_identity("stdin" if a.stdin_id else "tty")
            except BaseException:
                enc[0].close()
                raise
        res = prepare(data_dir=data_dir, env_file=a.env_file or os.environ.get("OCW_ENV_FILE") or DEFAULT_ENV_FILE, sha256=a.sha256,
                      from_tar=a.from_tar, enc_path=a.file, identity=identity, enc=enc)
    except Refused as exc:
        print("refused at %s: %s" % (printable(exc.step, 30), printable(exc.message, 600)), file=sys.stderr)      # R3 M1: one line, whatever the message holds
        print(("" if exc.step in ("staging", "arguments") else "The staging folder was removed. ") + "Nothing live was changed.", file=sys.stderr)
        return 2
    report(res, out)
    for line in steps(res, os.path.abspath(data_dir), env_file=a.env_file or os.environ.get("OCW_ENV_FILE") or DEFAULT_ENV_FILE):
        out(line)
    if res["path"] == "identity":
        out("Treat the backup key you typed as exposed: add a new key, check it, then remove this one (docs/hosting.md, An exposed key).")
    out("RESULT " + json.dumps({k: res[k] for k in ("name", "created_at", "source_server", "sha256", "sha256_confirmed", "path", "staging")},
                               sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
