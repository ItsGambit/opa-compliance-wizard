"""Storage encryption detection (standard library only).

The one place that decides whether the storage under OCW's data is encrypted. The application loads it the way it loads ocw_scrub
(server/storage_status.py); the root-owned updater imports it for `ocw-updater storage-check`. It runs fixed argument lists with no shell,
reads only what the operating system exposes, and never says "encrypted" without a layer it can name:

  * Linux: the mount of each path, then every block device under it (sysfs `slaves/`), looking for a dm-crypt layer (`dm/uuid` beginning
    `CRYPT-LUKS1-`, `CRYPT-LUKS2-`, `CRYPT-PLAIN-`, `CRYPT-BITLK-`, `CRYPT-TCRYPT-`), ZFS native encryption, or eCryptfs. Every leaf under
    a path must pass through one. A virtual machine, a container, network storage or an unknown layer is "cant_tell", never "not_encrypted".
  * macOS: `diskutil info -plist` of the volume the path is on (FileVault / APFS encryption).
  * Windows: the BitLocker shell property of the drive, as the signed-in account sees it (undocumented: only 1, 3 and 5 count as encrypted).

Result of a check (a plain dict, JSON-safe, no key material):
  {"overall": status, "method": text|None, "reason": text|None, "mixed": bool, "checked_at": iso, "source": "app"|"root",
   "platform": "linux"|"darwin"|"win32", "paths": [{"kind", "required", "mount", "fstype", "chain": [..], "status", "method", "reason"}]}
"""
import json
import os
import plistlib
import re
import subprocess
import sys
import time

STATUS_ENCRYPTED, STATUS_NOT, STATUS_CANT = "encrypted", "not_encrypted", "cant_tell"
STATUSES = (STATUS_ENCRYPTED, STATUS_NOT, STATUS_CANT)
RANK = {STATUS_ENCRYPTED: 0, STATUS_CANT: 1, STATUS_NOT: 2}      # the worst of several paths is the one shown
PER_COMMAND_S, TOTAL_S = 5.0, 15.0
MAX_OUTPUT = 256 * 1024
MAX_DEPTH, MAX_NODES = 16, 128

CRYPT_PREFIXES = (("CRYPT-LUKS2-", "LUKS2 (dm-crypt)"), ("CRYPT-LUKS1-", "LUKS1 (dm-crypt)"), ("CRYPT-PLAIN-", "dm-crypt (plain)"),
                  ("CRYPT-BITLK-", "BitLocker (dm-crypt)"), ("CRYPT-TCRYPT-", "TrueCrypt-compatible (dm-crypt)"))
NETWORK_FS = frozenset({"nfs", "nfs4", "cifs", "smb3", "smbfs", "fuse.sshfs", "9p", "virtiofs", "glusterfs", "ceph", "afs", "ncpfs", "lustre",
                        "davfs", "fuse.glusterfs", "fuse.s3fs", "afpfs", "webdav"})
MEMORY_FS = frozenset({"tmpfs", "ramfs", "devtmpfs"})
# Filesystems whose block device the walk can follow: one device, named by its major:minor in the mount table (btrfs: its member list in sysfs).
# Anything else (FUSE, bcachefs and other multi-device or user-space filesystems, an anonymous 0:N device number) is "cant_tell": a source
# string that names a device is not trusted for those (5.69.0 review H2).
WALKABLE_FS = frozenset({"ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "vfat", "exfat", "ntfs3", "jfs", "reiserfs", "minix", "msdos"})
VM_WORDS = ("vmware", "qemu", "kvm", "xen", "virtualbox", "innotek", "amazon ec2", "google compute", "digitalocean", "openstack",
            "parallels", "bochs", "virtual machine", "hyper-v", "bhyve")
WINDOWS_ON, WINDOWS_OFF = frozenset({1}), frozenset({0, 2})
WINDOWS_NOT_YET = {3: "BitLocker encryption on this drive is still in progress (Windows reports 3)", 5: "BitLocker protection on this drive is suspended (Windows reports 5)"}
_DM_NAME = re.compile(r"^[A-Za-z0-9_.+-]{1,128}$")
_DRIVE = re.compile(r"^([A-Za-z]):")
_CIPHER = re.compile(r"^[A-Za-z0-9_:.()-]{1,80}$")


class CheckTimeout(Exception):
    pass


def _iso(t=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() if t is None else t))


class Env:
    """What a check may touch. Tests replace `sys_root`, `run` and `platform`; production uses the defaults."""

    def __init__(self, sys_root="/", run=None, platform=None, root=None, clock=time.monotonic, drive_type=None, windows_run=None):
        self.sys_root = sys_root
        self.platform = platform or ("win32" if sys.platform.startswith("win") else "darwin" if sys.platform == "darwin" else "linux")
        self.root = (hasattr(os, "geteuid") and os.geteuid() == 0) if root is None else root
        self._run = run or _real_run
        self._clock = clock
        self._deadline = clock() + TOTAL_S
        self._drive_type = drive_type
        self._windows_run = windows_run

    def p(self, path):
        return path if self.sys_root == "/" else os.path.join(self.sys_root, path.lstrip("/"))

    def read(self, path, limit=MAX_OUTPUT):
        try:
            with open(self.p(path), "rb") as fh:
                return fh.read(limit).decode("utf-8", "replace")
        except OSError:
            return None

    def read_full(self, path, limit=8 * 1024 * 1024):
        """(text, truncated): the whole file up to `limit` bytes; truncated is True when the file was longer (or could not be read at all: None)."""
        try:
            with open(self.p(path), "rb") as fh:
                raw = fh.read(limit + 1)
        except OSError:
            return None, True
        return raw[:limit].decode("utf-8", "replace"), len(raw) > limit

    def exists(self, path):
        return os.path.exists(self.p(path))

    def listdir(self, path):
        try:
            return sorted(os.listdir(self.p(path)))
        except OSError:
            return []

    def run(self, argv):
        """(returncode, stdout) of a fixed argument list; raises CheckTimeout when the 15 s budget is gone; (None, '') when the tool is missing."""
        left = self._deadline - self._clock()
        if left <= 0:
            raise CheckTimeout("the check ran out of time")
        return self._run(argv, min(PER_COMMAND_S, left))


def _clean_env():
    if sys.platform.startswith("win"):
        return {"SystemRoot": os.environ.get("SystemRoot", "C:\\Windows"), "PATH": os.environ.get("SystemRoot", "C:\\Windows") + "\\System32"}
    return {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"}


def _real_run(argv, timeout):
    try:
        done = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, timeout=timeout, shell=False,
                              env=_clean_env())
    except FileNotFoundError:
        return None, ""
    except subprocess.TimeoutExpired:
        raise CheckTimeout("%s did not answer in time" % os.path.basename(argv[0]))
    except OSError:
        return None, ""
    return done.returncode, done.stdout[:MAX_OUTPUT].decode("utf-8", "replace")


def worst(statuses):
    """The worst of several statuses (not_encrypted > cant_tell > encrypted); an empty list is cant_tell."""
    statuses = list(statuses)
    return max(statuses, key=lambda s: RANK[s]) if statuses else STATUS_CANT


def _result(status, method=None, reason=None, chain=None, mount=None, fstype=None):
    return {"status": status, "method": method, "reason": reason, "chain": chain or [], "mount": mount, "fstype": fstype}


def _cant(reason, **kw):
    return _result(STATUS_CANT, reason=reason, **kw)


def _failed(reason, **kw):
    """A check that could not finish (timeout, tool error): flagged so the application can keep the last definite answer for a day."""
    r = _result(STATUS_CANT, reason=reason, **kw)
    r["failed"] = True
    return r


# ------------------------------------------------------------------------------------------------------------- Linux

def _unescape_mount(text):
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), text)


def parse_mountinfo(text):
    """[(mount_point, fstype, source, 'maj:min')] from /proc/self/mountinfo (octal escapes decoded; later lines win on a tie)."""
    out = []
    for line in (text or "").splitlines():
        left, sep, right = line.partition(" - ")
        parts, tail = left.split(" "), right.split(" ")
        if not sep or len(parts) < 5 or len(tail) < 2:
            continue
        out.append((_unescape_mount(parts[4]), tail[0], _unescape_mount(tail[1]), parts[2]))
    return out


def _mount_of(env, real):
    best = None
    text, truncated = env.read_full("/proc/self/mountinfo")
    if truncated:
        return "truncated"
    for mp, fstype, source, majmin in parse_mountinfo(text):
        if real == mp or mp == "/" or real.startswith(mp.rstrip("/") + "/"):
            if best is None or len(mp) >= len(best[0]):
                best = (mp, fstype, source, majmin)
    return best


def _existing_real(env, path):
    """The real path of `path` (links followed), or of its nearest existing parent."""
    p = os.path.abspath(path)
    if env.sys_root != "/":
        return p
    while p and not os.path.exists(p) and os.path.dirname(p) != p:
        p = os.path.dirname(p)
    return os.path.realpath(p)


def _block_dir(env, majmin=None, name=None):
    if name and env.exists("/sys/class/block/" + name):
        return "/sys/class/block/" + name
    if majmin and re.match(r"^\d+:\d+$", majmin) and env.exists("/sys/dev/block/" + majmin):
        return "/sys/dev/block/" + majmin
    return None


def _node_name(env, devdir):
    return os.path.basename(os.path.realpath(env.p(devdir)).rstrip("/")) or devdir


def _dm_name(env, devdir):
    name = (env.read(devdir + "/dm/name") or "").strip()
    return name if _DM_NAME.match(name) else None


NETWORK_BLOCK = ("nbd", "rbd", "drbd")


def _walk(env, devdir, chain, seen, depth=0, budget=None):
    """Leaves under a block device: [("enc", method, cipher|None) | ("bare",) | ("unknown", reason)], extending `chain` in place for the first branch.
    `budget` counts every node visited in the whole walk (a wide stack cannot make it run for long)."""
    budget = budget if budget is not None else [0]
    budget[0] += 1
    if depth > MAX_DEPTH or budget[0] > MAX_NODES:
        return [("unknown", "the storage stack is deeper or wider than OCW follows")]
    node = _node_name(env, devdir)
    if node in seen:
        return [("unknown", "the storage stack loops back on itself")]
    seen = seen | {node}
    if node.startswith(NETWORK_BLOCK) or "/session" in os.path.realpath(env.p(devdir)):
        chain.append(node)
        return [("unknown", "this is a network block device (%s); encryption on the storage server can't be seen from here" % node[:20])]
    uuid = (env.read(devdir + "/dm/uuid") or "").strip()
    if uuid.startswith("CRYPT-"):
        for prefix, method in CRYPT_PREFIXES:
            if uuid.startswith(prefix):
                chain.append("%s (crypt, %s)" % (node, method.split(" (")[0]))
                cipher = _crypt_cipher(env, devdir) if env.root else None
                if cipher is not None and "cipher_null" in cipher:       # "cipher_null-ecb" and the kernel API spelling "capi:ecb(cipher_null)-plain"
                    return [("unknown", "a dm-crypt layer is set up with no cipher (cipher_null)")]
                if env.root and cipher is None:                          # root asked and could not read it: no claim is made (5.69.0 review M1)
                    return [("unknown", "the cipher of a dm-crypt layer could not be read, so OCW can't confirm that it encrypts")]
                return [("enc", method, cipher)]
        chain.append("%s (crypt, unknown type)" % node)
        return [("unknown", "an encryption layer of a kind OCW does not know (%s)" % uuid.split("-", 2)[1][:20])]
    kind = "LVM" if uuid.startswith("LVM-") else "multipath" if uuid.startswith("mpath-") else "dm" if uuid else \
        "RAID" if env.exists(devdir + "/md") else "loop" if env.exists(devdir + "/loop") else None
    if kind:
        chain.append("%s (%s)" % (node, kind))
    else:
        chain.append(node)
    if kind == "loop":
        return [("unknown", "a loop device backed by a file; the file's own storage was not examined")]
    slaves = env.listdir(devdir + "/slaves")
    if not slaves and env.exists(devdir + "/partition"):
        # a partition: the layers are on the disk it belongs to (an md, loop, dm or network device has the encryption or the leaf below it)
        parent = os.path.basename(os.path.dirname(os.path.realpath(env.p(devdir))))
        if parent and parent != node and env.exists("/sys/class/block/" + parent):
            return _walk(env, "/sys/class/block/" + parent, chain, seen, depth + 1, budget)
    if not slaves:
        return [("bare",)]
    leaves = []
    for i, s_ in enumerate(slaves):
        sub = [] if i else None
        leaves += _walk(env, "/sys/class/block/" + s_ if env.exists("/sys/class/block/" + s_) else devdir + "/slaves/" + s_,
                        chain if sub is None else sub, seen, depth + 1, budget)
    return leaves


def _crypt_cipher(env, devdir):
    """The cipher of a dm-crypt layer (root only: `dmsetup table`, by major and minor number, never by a name). Every line of the table must be a
    `crypt` target with a cipher that looks like one; anything else (a table that is not crypt, an empty answer) is None. A null cipher anywhere is
    returned as it is, for the caller to refuse. No key bytes are kept."""
    majmin = (env.read(devdir + "/dev") or "").strip()
    if not re.match(r"^\d{1,5}:\d{1,7}$", majmin):
        return None
    major, minor = majmin.split(":")
    try:
        rc, out = env.run(["dmsetup", "table", "--major", major, "--minor", minor])
    except CheckTimeout:
        return None
    lines = [l for l in (out or "").splitlines() if l.strip()]
    if rc != 0 or not lines:
        return None
    ciphers = []
    for line in lines:
        m = re.match(r"^\s*\d+\s+\d+\s+crypt\s+(\S+)\s", line)
        if not m or not _CIPHER.match(m.group(1)):
            return None
        ciphers.append(m.group(1))
    null = [c for c in ciphers if "cipher_null" in c]
    return null[0] if null else ",".join(sorted(set(ciphers)))


def _combine(leaves):
    enc = [l for l in leaves if l[0] == "enc"]
    unknown = [l for l in leaves if l[0] == "unknown"]
    bare = [l for l in leaves if l[0] == "bare"]
    if leaves and not unknown and not bare:
        methods = sorted({l[1] for l in enc})
        return STATUS_ENCRYPTED, ", ".join(methods), None, sorted({l[2] for l in enc if l[2]})
    if bare:
        return None, None, None, []    # some leaf has no encryption layer: an unknown leaf elsewhere never hides that; the virtual machine rule decides
    if unknown:
        return STATUS_CANT, None, unknown[0][1], []
    return None, None, None, []


def virtualization(env):
    """("vm"|"container"|"none"|None, name): None when it could not be told."""
    try:
        rc, out = env.run(["systemd-detect-virt"])
    except CheckTimeout:
        rc, out = None, ""
    word = (out or "").strip().split("\n")[0][:40]
    if rc == 0 and word and word != "none":
        try:
            rc2, out2 = env.run(["systemd-detect-virt", "--container"])
        except CheckTimeout:
            rc2, out2 = None, ""
        return ("container", word) if rc2 == 0 and (out2 or "").strip() not in ("", "none") else ("vm", word)
    if rc == 1 and word == "none":
        return "none", None
    text = " ".join((env.read("/sys/class/dmi/id/" + n) or "") for n in ("sys_vendor", "product_name", "board_vendor", "bios_vendor")).lower().strip()
    if text:
        for w in VM_WORDS:
            if w in text:
                return "vm", w
        return "none", None
    return None, None


def _in_container(env):
    return env.exists("/.dockerenv") or env.exists("/run/.containerenv")


def _zfs(env, dataset, mount, fstype):
    try:
        rc, out = env.run(["zfs", "get", "-H", "-p", "-o", "property,value", "encryption,keystatus,encryptionroot", "--", dataset])
    except CheckTimeout as exc:
        return _failed("the check could not finish (%s)" % exc, mount=mount, fstype=fstype)
    if rc != 0 or not out.strip():
        return _failed("the ZFS tools did not answer" + ("" if env.root else " for this account"), mount=mount, fstype=fstype)
    props = {}
    for line in out.splitlines():
        k, _s, v = line.partition("\t")
        props[k.strip()] = v.strip()
    enc, key = props.get("encryption"), props.get("keystatus")
    chain = ["%s (ZFS)" % dataset]
    if enc and enc not in ("off", "-") and key == "available":
        return _result(STATUS_ENCRYPTED, "ZFS native (%s)" % enc, chain=chain, mount=mount, fstype=fstype)
    if enc and enc not in ("off", "-"):
        return _cant("ZFS encryption is on but its key is not loaded", chain=chain, mount=mount, fstype=fstype)
    if enc == "off":
        return _cant("ZFS native encryption is off; the devices under the pool were not examined", chain=chain, mount=mount, fstype=fstype)
    return _cant("the ZFS tools gave no encryption setting", chain=chain, mount=mount, fstype=fstype)


def _btrfs_members(env, name):
    for fsid in env.listdir("/sys/fs/btrfs"):
        members = env.listdir("/sys/fs/btrfs/%s/devices" % fsid)
        if name in members:
            return members
    return None


def check_linux_path(env, path):
    real = _existing_real(env, path)
    found = _mount_of(env, real)
    if found == "truncated":
        return _cant("the mount table is too large to read in full")
    if not found:
        return _cant("the mount holding this folder could not be found")
    mount, fstype, source, majmin = found
    base = dict(mount=mount, fstype=fstype)
    if fstype == "ecryptfs":
        return _result(STATUS_ENCRYPTED, "eCryptfs", chain=["ecryptfs"], **base)
    if fstype == "overlay" or _in_container(env):
        return _cant("this is container storage", **base)
    if fstype in NETWORK_FS or fstype.startswith("fuse"):
        return _cant("this is network or user-space storage (%s)" % fstype, **base)
    if fstype in MEMORY_FS:
        return _cant("this folder is in memory (%s)" % fstype, **base)
    if fstype == "zfs":
        return _zfs(env, source, mount, fstype)
    if fstype not in WALKABLE_FS or (":" in source and not source.startswith("/dev/")):
        return _cant("this filesystem (%s) is not one OCW can examine" % (fstype[:40] or "unknown"), **base)
    name = None
    if fstype == "btrfs" and source.startswith("/dev/") and re.match(r"^/dev/[A-Za-z0-9._/-]{1,80}$", source):
        name = os.path.basename(source)
        if env.sys_root == "/" and os.path.islink(source):
            name = os.path.basename(os.path.realpath(source))
    devdir = _block_dir(env, majmin if not majmin.startswith("0:") else None, name)
    if devdir is None:
        return _cant("the block device under this folder could not be found", **base)
    chain, leaves = [fstype], []
    if fstype == "btrfs" and name:
        members = _btrfs_members(env, name)
        if not members:
            return _cant("the member devices of this btrfs filesystem could not be listed", chain=chain, **base)
        budget = [0]
        for member in members:
            leaves += _walk(env, _block_dir(env, None, member) or devdir, chain, frozenset(), 0, budget)
    else:
        leaves = _walk(env, devdir, chain, frozenset())
    status, method, reason, ciphers = _combine(leaves)
    if status == STATUS_ENCRYPTED:
        r = _result(STATUS_ENCRYPTED, method, chain=chain, **base)
        if ciphers:
            r["cipher"] = ciphers
        return r
    if status == STATUS_CANT:
        return _cant(reason, chain=chain, **base)
    kind, name_ = virtualization(env)
    if kind == "vm":
        return _cant("this is a virtual machine; encryption by the host or cloud provider can't be seen from inside it", chain=chain, **base)
    if kind == "container":
        return _cant("this is container storage", chain=chain, **base)
    if kind is None:
        return _cant("OCW could not tell whether this is a virtual machine", chain=chain, **base)
    return _result(STATUS_NOT, None, "No encryption found in this system", chain=chain, **base)


# ------------------------------------------------------------------------------------------------------------- macOS

def check_macos_path(env, path):
    real = _existing_real(env, path)
    try:
        rc, out = env.run(["df", "-P", real])
    except CheckTimeout as exc:
        return _failed("the check could not finish (%s)" % exc)
    lines = (out or "").strip().splitlines()
    if rc != 0 or len(lines) < 2:
        return _cant("the volume holding this folder could not be found")
    fields = lines[-1].split(None, 5)
    mount = fields[5] if len(fields) >= 6 else None
    if not mount or not mount.startswith("/"):
        return _cant("the volume holding this folder could not be found")
    query = "/System/Volumes/Data" if mount == "/" and env.exists("/System/Volumes/Data") else mount
    try:
        rc, out = env.run(["diskutil", "info", "-plist", query])
    except CheckTimeout as exc:
        return _failed("the check could not finish (%s)" % exc, mount=mount)
    try:
        info = plistlib.loads((out or "").encode("utf-8", "replace")) if rc == 0 else None
    except Exception:  # noqa: BLE001  (a plist that does not parse is "could not examine")
        info = None
    if not isinstance(info, dict):
        return _cant("macOS gave no disk information for this volume", mount=mount)
    fs = str(info.get("FilesystemType") or info.get("FilesystemName") or "")
    if fs.lower() in ("smbfs", "nfs", "afpfs", "webdav", "autofs"):
        return _cant("this is network storage (%s)" % fs, mount=mount, fstype=fs)
    chain = [fs or "volume"]
    if info.get("FileVault") is True:
        return _result(STATUS_ENCRYPTED, "FileVault", chain=chain, mount=mount, fstype=fs)
    return _cant("macOS does not report FileVault for this volume, and OCW claims Encrypted only on that report", chain=chain, mount=mount, fstype=fs)


# ------------------------------------------------------------------------------------------------------------- Windows

def _drive_type(env, letter):
    if env._drive_type is not None:
        return env._drive_type(letter)
    try:
        import ctypes
        return int(ctypes.windll.kernel32.GetDriveTypeW(letter + ":\\"))      # 4 = remote
    except Exception:  # noqa: BLE001
        return None


def _powershell_path():
    """The full path of Windows PowerShell under the system folder, never a name looked up on PATH."""
    root = os.environ.get("SystemRoot") or "C:\\Windows"
    return root.rstrip("\\/") + "\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"


def check_windows_path(env, path):
    if str(path).startswith("\\\\") or str(path).startswith("//"):
        return _cant("this is a network path")
    if sys.platform.startswith("win"):
        try:
            path = os.path.realpath(str(path))          # a junction or a subst drive is followed to the drive that really holds the folder
        except OSError:
            pass
        if str(path).startswith("\\\\"):
            return _cant("this is a network path")
    m = _DRIVE.match(str(path))
    if not m:
        return _cant("the drive holding this folder could not be found")
    letter = m.group(1).upper()
    if _drive_type(env, letter) == 4:
        return _cant("this is a network drive", mount=letter + ":")
    script = ("(New-Object -ComObject Shell.Application).NameSpace('%s:').Self.ExtendedProperty('System.Volume.BitLockerProtection')" % letter)
    try:
        rc, out = env.run([_powershell_path(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script])
    except CheckTimeout as exc:
        return _failed("the check could not finish (%s)" % exc, mount=letter + ":")
    if rc is None:
        return _cant("PowerShell is not available to ask Windows", mount=letter + ":")
    text = (out or "").strip()
    if rc != 0 or not re.fullmatch(r"\d{1,3}", text):
        return _cant("Windows gave no BitLocker value for this drive", mount=letter + ":")
    value = int(text)
    chain = ["drive %s:" % letter]
    if value in WINDOWS_ON:
        return _result(STATUS_ENCRYPTED, "BitLocker (as Windows reports it to this account)", chain=chain, mount=letter + ":")
    if value in WINDOWS_NOT_YET:
        return _cant(WINDOWS_NOT_YET[value], chain=chain, mount=letter + ":")
    if value in WINDOWS_OFF:
        return _result(STATUS_NOT, None, "Windows reports BitLocker off for this drive", chain=chain, mount=letter + ":")
    return _cant("Windows gave a BitLocker value OCW does not recognise (%d)" % value, chain=chain, mount=letter + ":")


# ------------------------------------------------------------------------------------------------------------- the whole check

def check_path(env, path):
    try:
        if env.platform == "linux":
            return check_linux_path(env, path)
        if env.platform == "darwin":
            return check_macos_path(env, path)
        if env.platform == "win32":
            return check_windows_path(env, path)
    except CheckTimeout as exc:
        return _failed("the check could not finish (%s)" % exc)
    except Exception as exc:  # noqa: BLE001  (any surprise is "could not examine", never "encrypted")
        return _failed("the check could not finish (%s)" % type(exc).__name__)
    return _cant("this operating system is not one OCW can examine")


REQUIRED_KINDS = ("archive", "data", "settings")


def check(paths, env=None, source="app", now=None):
    """`paths`: {kind: path or None}; archive, data and settings are required, the rest shown. See the module docstring for the result."""
    env = env or Env()
    rows, cache = [], {}
    for kind, path in paths.items():
        if not path:
            continue
        key = os.path.dirname(os.path.abspath(path)) if kind == "settings" else os.path.abspath(path)
        r = cache.get(key) or cache.setdefault(key, check_path(env, path))
        rows.append({"kind": kind, "required": kind in REQUIRED_KINDS, **r})
    req = [r for r in rows if r["required"]]
    overall = worst(r["status"] for r in req)
    pick = next((r for r in req if r["status"] == overall), None)
    mixed = bool(req) and overall != STATUS_ENCRYPTED and any(r["status"] == STATUS_ENCRYPTED for r in req)
    not_enc = [r for r in req if r["status"] != STATUS_ENCRYPTED]
    failed = overall == STATUS_CANT and bool(not_enc) and all(r.get("failed") for r in not_enc)     # one failed path never masks another path's own answer
    return {"overall": overall, "failed": failed, "method": pick["method"] if pick else None, "reason": pick["reason"] if pick else None, "mixed": mixed,
            "checked_at": _iso(now), "source": source, "platform": env.platform, "paths": rows}


ROOT_MAX_AGE_S = 30 * 3600          # a root reading older than this is not used (the daily run refreshes it at 20 hours)
ROOT_FUTURE_SLACK_S = 300


def _age(checked_at, now):
    import calendar
    try:
        return now - calendar.timegm(time.strptime(checked_at, "%Y-%m-%dT%H:%M:%SZ"))
    except (ValueError, TypeError, OverflowError):
        return None


def _same_place(app, root):
    """The root reading describes the storage the application sees now: every required path the application names is in the root reading (root may
    name more) and each is on the same mount and filesystem (5.69.0 review F2 and M1). A root reading that covers less cannot speak for the rest."""
    theirs = {p.get("kind"): p for p in root.get("paths", []) if p.get("required")}
    mine = [p for p in app.get("paths", []) if p.get("required")]
    if not mine or not theirs:
        return False
    for ap in mine:
        rp = theirs.get(ap.get("kind"))
        if rp is None or (ap.get("mount"), ap.get("fstype")) != (rp.get("mount"), rp.get("fstype")):
            return False
    return True


def merge(app, root, root_max_age_s=ROOT_MAX_AGE_S, now=None):
    """Combine the application's reading with the root updater's. A fresh root reading that is not itself a failed check speaks for the system
    (root sees what this account cannot, such as a cipher_null mapping): where the two differ, root is "cant_tell" or the answer is "cant_tell".
    A root reading is used only when 0 <= age <= max (a future date is refused), and its Encrypted only when it describes the same mounts as
    the application's own reading. Returns a new result; `source` says what was used; `root_dropped` says why a root reading was not used."""
    now = time.time() if now is None else now
    dropped = None
    if root is not None:
        age = _age(root.get("checked_at", ""), now)
        if age is None or age < -ROOT_FUTURE_SLACK_S or age > root_max_age_s:
            root, dropped = None, "stale_or_future"
        elif root.get("failed"):
            root, dropped = None, "failed"
    if app is None and root is None:
        return None
    if root is None:
        return dict(app, source="app", root_dropped=dropped)
    if app is None:
        return dict(root, source="root")
    a, r = app["overall"], root["overall"]
    if not _same_place(app, root):                            # any root reading, whatever it says, must be about the same places
        return dict(app, source="app", root_dropped="other_place")
    if a == r:
        out = dict(root if a == STATUS_ENCRYPTED else app, source="app+root" if a != STATUS_CANT else "app")   # two "can't tell" confirm nothing
        for p in out.get("paths", []):
            for rp in root.get("paths", []):
                if rp.get("kind") == p.get("kind") and rp.get("cipher"):
                    p["cipher"] = rp["cipher"]
        return out
    if r == STATUS_CANT:
        return dict(root, source="root")                       # root could not confirm what the application thought it saw
    if a == STATUS_CANT:
        return dict(root, source="root")
    return dict(app, overall=STATUS_CANT, method=None, source="disagree", mixed=False,
                reason="the application's check and the root check gave different answers")


def main(argv=None):    # pragma: no cover  (a small manual tool: python ocw_storage.py PATH...)
    paths = {"data": a for a in (argv or sys.argv[1:])[:1]}
    print(json.dumps(check(paths), indent=2))
    return 0


if __name__ == "__main__":     # pragma: no cover
    sys.exit(main())
