"""5.69.0: storage encryption detection on fake system trees (no real disks, no real commands).

Every layout the spec lists, the never-a-guess rules, hostile mount names, timeouts and the merge of the app's and the root's readings."""
import os
import time
from pathlib import Path

import pytest

import updater_fakes  # noqa: F401  (puts server/updater/root on sys.path)
import ocw_storage as st


DMS = ("dmsetup", "table", "--major", "253", "--minor", "0")


class Fake:
    """A fake root: /proc/self/mountinfo, /sys/class/block/<name>/..., and a table of command answers."""

    def __init__(self, tmp_path):
        self.root = tmp_path / "fakeroot"
        self.root.mkdir()
        self.mounts = []
        self.answers = {}
        self.calls = []

    def write(self, rel, text=""):
        p = self.root / rel.lstrip("/")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def dev(self, name, majmin=None, uuid=None, dmname=None, slaves=(), md=False, loop=False):
        base = "sys/class/block/" + name
        (self.root / base).mkdir(parents=True, exist_ok=True)
        if uuid is not None:
            self.write(base + "/dm/uuid", uuid + "\n")
            self.write(base + "/dm/name", (dmname or name) + "\n")
        for s in slaves:
            self.write(base + "/slaves/" + s)
        if md:
            (self.root / base / "md").mkdir(exist_ok=True)
        if loop:
            (self.root / base / "loop").mkdir(exist_ok=True)
        if majmin:
            self.write(base + "/dev", majmin + "\n")
            d = self.root / "sys/dev/block"
            d.mkdir(parents=True, exist_ok=True)
            if not (d / majmin).is_symlink():
                os.symlink("../../class/block/" + name, d / majmin)

    def mount(self, mp, fstype, source, majmin="8:1"):
        def esc(t):
            return t.replace("\\", "\\134").replace(" ", "\\040").replace("\n", "\\012").replace("\t", "\\011")
        self.mounts.append("%d 1 %s / %s rw - %s %s rw" % (len(self.mounts) + 30, majmin, esc(mp), fstype, esc(source)))
        self.write("proc/self/mountinfo", "\n".join(self.mounts) + "\n")

    def virt(self, kind):
        if kind == "none":
            self.answers[("systemd-detect-virt",)] = (1, "none\n")
        else:
            self.answers[("systemd-detect-virt",)] = (0, kind + "\n")
            self.answers[("systemd-detect-virt", "--container")] = (1, "none\n")

    def env(self, root=False, platform="linux"):
        def run(argv, timeout):
            self.calls.append(list(argv))
            return self.answers.get(tuple(argv), (None, ""))
        return st.Env(sys_root=str(self.root), run=run, platform=platform, root=root)


@pytest.fixture
def fk(tmp_path):
    f = Fake(tmp_path)
    f.virt("none")
    return f


def one(fk, path="/var/lib/ocw", **kw):
    return st.check_path(fk.env(**kw), path)


def test_luks2_under_ext4_is_encrypted(fk):
    fk.dev("sda3", "8:3")
    fk.dev("dm-0", "253:0", uuid="CRYPT-LUKS2-abcd-luks", slaves=["sda3"])
    fk.mount("/", "ext4", "/dev/mapper/root", "253:0")
    r = one(fk)
    assert r["status"] == "encrypted" and r["method"] == "LUKS2 (dm-crypt)"
    assert r["chain"][0] == "ext4" and "crypt" in r["chain"][1]


def test_lvm_on_luks_and_luks_on_lvm(fk):
    fk.dev("sda3", "8:3")
    fk.dev("dm-0", uuid="CRYPT-LUKS2-x", slaves=["sda3"])
    fk.dev("dm-1", "253:1", uuid="LVM-xyz", slaves=["dm-0"])
    fk.mount("/", "ext4", "/dev/mapper/vg-root", "253:1")
    assert one(fk)["status"] == "encrypted"
    fk2 = fk
    fk2.dev("sdb", "8:16")
    fk2.dev("dm-2", uuid="LVM-lv", slaves=["sdb"])
    fk2.dev("dm-3", "253:3", uuid="CRYPT-LUKS1-y", slaves=["dm-2"])
    fk2.mount("/data", "xfs", "/dev/mapper/c", "253:3")
    r = one(fk2, "/data/x")
    assert r["status"] == "encrypted" and r["method"] == "LUKS1 (dm-crypt)"


def test_plain_lvm_on_bare_metal_is_not_encrypted_and_in_a_vm_cant_tell(fk):
    fk.dev("sda2", "8:2")
    fk.dev("dm-0", "253:0", uuid="LVM-a", slaves=["sda2"])
    fk.mount("/", "ext4", "/dev/mapper/vg-root", "253:0")
    r = one(fk)
    assert r["status"] == "not_encrypted" and r["reason"] == "No encryption found in this system"
    fk.virt("microsoft")
    r = one(fk)
    assert r["status"] == "cant_tell" and "virtual machine" in r["reason"]


def test_vm_with_luks_inside_is_still_encrypted(fk):
    fk.virt("kvm")
    fk.dev("vda2", "8:2")
    fk.dev("dm-0", "253:0", uuid="CRYPT-LUKS2-x", slaves=["vda2"])
    fk.mount("/", "ext4", "/dev/mapper/r", "253:0")
    assert one(fk)["status"] == "encrypted"


def test_raid_with_one_unencrypted_member_is_not_encrypted(fk):
    fk.dev("sda", "8:0")
    fk.dev("sdb")
    fk.dev("dm-0", uuid="CRYPT-LUKS2-a", slaves=["sda"])
    fk.dev("md0", "9:0", md=True, slaves=["dm-0", "sdb"])
    fk.mount("/", "ext4", "/dev/md0", "9:0")
    r = one(fk)
    assert r["status"] == "not_encrypted"
    # both members encrypted: encrypted
    fk.dev("dm-1", uuid="CRYPT-LUKS2-b", slaves=["sdb"])
    fk.dev("md1", "9:1", md=True, slaves=["dm-0", "dm-1"])
    fk.mount("/m1", "ext4", "/dev/md1", "9:1")
    assert one(fk, "/m1/x")["status"] == "encrypted"


def test_unknown_crypt_type_and_loop_are_cant_tell(fk):
    fk.dev("sda", "8:0")
    fk.dev("dm-0", "253:0", uuid="CRYPT-FUTURE-1", slaves=["sda"])
    fk.mount("/", "ext4", "/dev/mapper/x", "253:0")
    r = one(fk)
    assert r["status"] == "cant_tell" and "does not know" in r["reason"]
    fk.dev("loop0", "7:0", loop=True)
    fk.mount("/mnt/img", "ext4", "/dev/loop0", "7:0")
    assert one(fk, "/mnt/img/a")["status"] == "cant_tell"


def test_cipher_null_at_root_is_never_encrypted(fk):
    fk.dev("sda", "8:0")
    fk.dev("dm-0", "253:0", uuid="CRYPT-LUKS2-a", dmname="cryptroot", slaves=["sda"])
    fk.mount("/", "ext4", "/dev/mapper/cryptroot", "253:0")
    fk.answers[DMS] = (0, "0 1000 crypt cipher_null-ecb - 0 8:0 0\n")
    assert one(fk, root=True)["status"] == "cant_tell"
    fk.answers[DMS] = (0, "0 1000 crypt aes-xts-plain64 00ff00ff 0 8:0 4096\n")
    r = one(fk, root=True)
    assert r["status"] == "encrypted" and r["cipher"] == ["aes-xts-plain64"]
    assert "00ff" not in str(r)         # no key bytes are kept
    # non-root: cipher is never read
    fk.calls.clear()
    assert one(fk)["status"] == "encrypted" and not any(c[0] == "dmsetup" for c in fk.calls)


@pytest.mark.parametrize("fstype,expected", [("nfs4", "cant_tell"), ("cifs", "cant_tell"), ("fuse.sshfs", "cant_tell"), ("overlay", "cant_tell"),
                                              ("tmpfs", "cant_tell"), ("ecryptfs", "encrypted")])
def test_special_filesystems(fk, fstype, expected):
    fk.mount("/", fstype, "x:/y" if "nfs" in fstype else "none", "0:50")
    assert one(fk)["status"] == expected


def test_container_marker_is_cant_tell(fk):
    fk.write("/.dockerenv")
    fk.dev("sda", "8:0")
    fk.mount("/", "ext4", "/dev/sda", "8:0")
    assert "container" in one(fk)["reason"]


def test_virt_missing_falls_back_to_dmi_and_unknown_is_cant_tell(fk):
    del fk.answers[("systemd-detect-virt",)]
    fk.dev("sda", "8:0")
    fk.mount("/", "ext4", "/dev/sda", "8:0")
    r = one(fk)
    assert r["status"] == "cant_tell" and "could not tell whether" in r["reason"]
    fk.write("/sys/class/dmi/id/sys_vendor", "Microsoft Corporation\n")
    fk.write("/sys/class/dmi/id/product_name", "Virtual Machine\n")
    assert "virtual machine" in one(fk)["reason"]
    fk.write("/sys/class/dmi/id/sys_vendor", "Dell Inc.\n")
    fk.write("/sys/class/dmi/id/product_name", "PowerEdge\n")
    assert one(fk)["status"] == "not_encrypted"


def test_hostile_mount_names_are_data_only(fk):
    fk.dev("sda", "8:0")
    fk.mount("/data/a b;rm -rf $(x)\nz", "ext4", "/dev/sda", "8:0")
    r = one(fk, "/data/a b;rm -rf $(x)\nz/f")
    assert r["status"] == "not_encrypted"
    assert all(c[0] == "systemd-detect-virt" for c in fk.calls)    # nothing from the path reached a command


def test_zfs(fk):
    fk.mount("/tank", "zfs", "tank/ocw", "0:70")
    on = "encryption\taes-256-gcm\nkeystatus\tavailable\nencryptionroot\ttank/ocw\n"
    fk.answers[("zfs", "get", "-H", "-p", "-o", "property,value", "encryption,keystatus,encryptionroot", "--", "tank/ocw")] = (0, on)
    r = one(fk, "/tank/x")
    assert r["status"] == "encrypted" and "aes-256-gcm" in r["method"]
    fk.answers[next(iter(fk.answers))] = (0, "encryption\toff\nkeystatus\t-\nencryptionroot\t-\n")
    fk.answers[("zfs", "get", "-H", "-p", "-o", "property,value", "encryption,keystatus,encryptionroot", "--", "tank/ocw")] = (0, "encryption\toff\nkeystatus\t-\nencryptionroot\t-\n")
    assert one(fk, "/tank/x")["status"] == "cant_tell"
    fk.answers[("zfs", "get", "-H", "-p", "-o", "property,value", "encryption,keystatus,encryptionroot", "--", "tank/ocw")] = (1, "")
    assert one(fk, "/tank/x")["status"] == "cant_tell"


def test_btrfs_multi_device_needs_every_member_encrypted(fk):
    fk.dev("dm-0", uuid="CRYPT-LUKS2-a", slaves=["sda"])
    fk.dev("sda")
    fk.dev("sdb")
    fk.write("/sys/fs/btrfs/f1/devices/dm-0")
    fk.write("/sys/fs/btrfs/f1/devices/sdb")
    fk.mount("/", "btrfs", "/dev/dm-0", "0:40")
    fk.dev("dm-0")        # reachable by name
    assert one(fk)["status"] == "not_encrypted"
    fk.dev("dm-1", uuid="CRYPT-LUKS2-b", slaves=["sdb"])
    os.remove(fk.root / "sys/fs/btrfs/f1/devices/sdb")
    fk.write("/sys/fs/btrfs/f1/devices/dm-1")
    assert one(fk)["status"] == "encrypted"


def test_missing_mount_and_timeout_are_cant_tell(fk, tmp_path):
    r = one(fk)
    assert r["status"] == "cant_tell"
    fk.dev("sda", "8:0")
    fk.mount("/", "ext4", "/dev/sda", "8:0")

    def slow(argv, timeout):
        raise st.CheckTimeout("systemd-detect-virt did not answer in time")
    env = st.Env(sys_root=str(fk.root), run=slow, platform="linux", root=False)
    r = st.check_path(env, "/x")
    assert r["status"] == "cant_tell"


def test_total_budget(fk):
    t = [0.0]
    env = st.Env(sys_root=str(fk.root), run=lambda a, to: (0, ""), platform="linux", clock=lambda: t[0])
    t[0] = 100.0
    with pytest.raises(st.CheckTimeout):
        env.run(["x"])


# ---- macOS and Windows -------------------------------------------------------------------------------------------

def plist(**kw):
    import plistlib
    return plistlib.dumps(kw).decode()


def mac(answers):
    def run(argv, timeout):
        return answers.get(tuple(argv), (None, ""))
    return st.Env(run=run, platform="darwin", root=False)


DF = "Filesystem 512-blocks Used Available Capacity Mounted on\n/dev/disk3s1 1000 1 1 1% /System/Volumes/Data\n"


def test_macos_filevault_and_unencrypted_and_apfs_volume(tmp_path):
    p = str(tmp_path)
    # review M6: only FileVault true is Encrypted; the other readings are Can't tell (the FileVault-off case is not verified on a real Mac)
    for info, want in [(dict(FileVault=True, Encryption=True, EncryptionThisVolumeProper=True), "encrypted"), (dict(FileVault=True, Encryption=False), "encrypted"),
                       (dict(FileVault=False, Encryption=False), "cant_tell"), (dict(FileVault=False, Encryption=True), "cant_tell"),
                       (dict(EncryptionThisVolumeProper=True, Encryption=False), "cant_tell"), (dict(Foo=1), "cant_tell")]:
        env = mac({("df", "-P", os.path.realpath(p)): (0, DF), ("diskutil", "info", "-plist", "/System/Volumes/Data"): (0, plist(**info))})
        assert st.check_path(env, p)["status"] == want, info
    env = mac({("df", "-P", os.path.realpath(p)): (0, DF), ("diskutil", "info", "-plist", "/System/Volumes/Data"): (1, "")})
    assert st.check_path(env, p)["status"] == "cant_tell"
    env = mac({("df", "-P", os.path.realpath(p)): (0, DF), ("diskutil", "info", "-plist", "/System/Volumes/Data"): (0, "not a plist")})
    assert st.check_path(env, p)["status"] == "cant_tell"
    env = mac({("df", "-P", os.path.realpath(p)): (0, DF), ("diskutil", "info", "-plist", "/System/Volumes/Data"): (0, plist(FileVault=False, Encryption=False, FilesystemType="smbfs"))})
    assert st.check_path(env, p)["status"] == "cant_tell"


def win(value, rc=0, drive=3):
    def run(argv, timeout):
        assert argv[0].endswith("System32\\WindowsPowerShell\\v1.0\\powershell.exe") and "'C:'" in argv[-1]
        return rc, value
    return st.Env(run=run, platform="win32", root=False, drive_type=lambda letter: drive)


@pytest.mark.parametrize("value,want", [("1\r\n", "encrypted"), ("3", "cant_tell"), ("5", "cant_tell"), ("0", "not_encrypted"), ("2", "not_encrypted"),
                                         ("", "cant_tell"), ("garbage", "cant_tell"), ("7", "cant_tell"), ("99999", "cant_tell")])
def test_windows_bitlocker_values(value, want):
    assert st.check_path(win(value), "C:\\ocw\\data")["status"] == want


def test_windows_network_and_missing_powershell_and_hostile_paths():
    assert st.check_path(win("1", drive=4), "C:\\x")["status"] == "cant_tell"
    assert st.check_path(win("1"), "\\\\server\\share\\x")["status"] == "cant_tell"
    assert st.check_path(win("", rc=None), "C:\\x")["status"] == "cant_tell"
    assert st.check_path(win("1"), "no-drive")["status"] == "cant_tell"
    r = st.check_path(win("1"), "C:\\x' ; calc ; '")       # only the validated drive letter reaches the command (win() asserts the script)
    assert r["status"] == "encrypted"


# ---- whole check, worst-of, mixed, merge ----------------------------------------------------------------------------

def test_overall_is_the_worst_required_path_and_shown_paths_do_not_count(fk):
    fk.dev("sda", "8:0")
    fk.dev("dm-0", "253:0", uuid="CRYPT-LUKS2-a", slaves=["sda"])
    fk.mount("/", "ext4", "/dev/sda", "8:0")
    fk.mount("/var/lib/ocw", "ext4", "/dev/mapper/c", "253:0")
    res = st.check({"archive": "/var/lib/ocw/a.db", "data": "/var/lib/ocw", "settings": "/etc/ocw.env", "logs": "/var/log/x"}, fk.env())
    assert res["overall"] == "not_encrypted" and res["mixed"] is True
    byk = {p["kind"]: p for p in res["paths"]}
    assert byk["archive"]["status"] == "encrypted" and byk["settings"]["status"] == "not_encrypted"
    res2 = st.check({"archive": "/var/lib/ocw/a.db", "data": "/var/lib/ocw", "logs": "/var/log/x"}, fk.env())
    assert res2["overall"] == "encrypted" and res2["mixed"] is False
    assert st.check({}, fk.env())["overall"] == "cant_tell"



def test_merge_rules():
    def r(status, **kw):
        return {"overall": status, "checked_at": st._iso(), "paths": [{"kind": "data", "required": True, "mount": "/", "fstype": "ext4", "cipher": kw.get("cipher")}], "method": None, "reason": None, "mixed": False}
    assert st.merge(None, None) is None
    assert st.merge(r("encrypted"), None)["source"] == "app"
    assert st.merge(None, r("encrypted"))["source"] == "root"
    assert st.merge(r("cant_tell"), r("encrypted"))["overall"] == "encrypted"
    assert st.merge(r("encrypted"), r("cant_tell"))["overall"] == "cant_tell"            # review H1: root could not confirm what the application saw
    assert st.merge(r("encrypted"), r("encrypted"))["source"] == "app+root"
    c = st.merge(r("encrypted"), r("not_encrypted"))
    assert c["overall"] == "cant_tell" and "different answers" in c["reason"]
    old = r("not_encrypted")
    old["checked_at"] = st._iso(time.time() - 40 * 3600)
    assert st.merge(r("encrypted"), old)["source"] == "app"      # a stale root reading is ignored


# ---- the 5.69.0 security review (phase A): each reproduced scenario ----------------------------------------------------------------

def test_h2_a_fuse_filesystem_that_names_a_crypt_device_is_never_walked(fk):
    """A FUSE mount whose "source" is a path under /dev: the name must not be looked up in sysfs."""
    fk.dev("sda", "8:0")
    fk.dev("dm-0", "253:0", uuid="CRYPT-LUKS2-a", slaves=["sda"])
    fk.write("/sys/class/block/cryptvol/dev", "253:0\n")
    for fstype in ("fuse.evil", "fuseblk", "fuse"):
        fk.mounts.clear()
        fk.mount("/", fstype, "/dev/mapper/cryptvol", "0:50")
        assert one(fk)["status"] == "cant_tell", fstype
    fk.mounts.clear()
    fk.mount("/", "ext4", "host:/dev/mapper/cryptvol", "0:50")                            # a source with a colon, an anonymous device number
    assert one(fk)["status"] == "cant_tell"


def test_h2_a_multi_device_filesystem_with_one_encrypted_member_is_not_encrypted_or_walked(fk):
    fk.dev("dm-0", "253:0", uuid="CRYPT-LUKS2-a", slaves=["sda"])
    fk.dev("sda")
    fk.dev("sdb", "8:16")
    fk.mount("/", "bcachefs", "/dev/dm-0:/dev/sdb", "0:60")
    r = one(fk)
    assert r["status"] == "cant_tell" and "not one OCW can examine" in r["reason"]
    fk.mounts.clear()
    fk.mount("/", "weirdfs", "/dev/dm-0", "253:0")
    assert one(fk)["status"] == "cant_tell"                                               # an unknown filesystem type is never walked


def test_m1_the_kernel_spelling_of_the_null_cipher_and_a_missing_dmsetup_are_never_encrypted(fk):
    fk.dev("sda", "8:0")
    fk.dev("dm-0", "253:0", uuid="CRYPT-LUKS2-a", dmname="cryptroot", slaves=["sda"])
    fk.mount("/", "ext4", "/dev/mapper/cryptroot", "253:0")
    fk.answers[DMS] = (0, "0 1000 crypt capi:ecb(cipher_null)-plain null 0 8:0 0\n")
    assert one(fk, root=True)["status"] == "cant_tell"
    del fk.answers[DMS]                                                                     # dmsetup missing as root: nothing is confirmed
    r = one(fk, root=True)
    assert r["status"] == "cant_tell" and "could not be read" in r["reason"]
    fk.answers[DMS] = (1, "")
    assert one(fk, root=True)["status"] == "cant_tell"
    assert one(fk)["status"] == "encrypted"                                                 # the application account never asks for the cipher


def test_m1_dmsetup_is_asked_by_device_number_not_by_a_name(fk):
    fk.dev("sda", "8:0")
    fk.dev("dm-0", "253:0", uuid="CRYPT-LUKS2-a", dmname="--evil name", slaves=["sda"])
    fk.mount("/", "ext4", "/dev/mapper/x", "253:0")
    fk.answers[DMS] = (0, "0 1000 crypt aes-xts-plain64 00 0 8:0 0\n")
    assert one(fk, root=True)["status"] == "encrypted"
    assert all("--evil name" not in c for c in fk.calls)


def test_m4_one_failed_path_never_masks_another_paths_own_answer(fk):
    fk.dev("sda", "8:0")
    fk.mount("/", "ext4", "/dev/sda", "8:0")
    fk.mount("/data", "nfs4", "x", "0:70")

    def run(argv, timeout):
        return fk.answers.get(tuple(argv), (None, ""))
    env = st.Env(sys_root=str(fk.root), run=run, platform="linux", root=False)
    original = st.check_path

    def check_path(e, path):
        if path.startswith("/boom"):
            return st._failed("the check could not finish (timeout)")
        return original(e, path)
    try:
        st.check_path = check_path
        res = st.check({"archive": "/boom/x", "data": "/data/x", "settings": "/x"}, env)
    finally:
        st.check_path = original
    assert res["overall"] == "not_encrypted" and res["failed"] is False                 # the bare-metal path is its own answer
    res = st.check({"archive": "/data/x", "data": "/data/y"}, env)
    assert res["overall"] == "cant_tell" and res["failed"] is False                     # not a failure: network storage


def test_h1_and_m2_root_readings_in_every_awkward_shape():
    def reading(status, at=None, mount="/", failed=False, fstype="ext4"):
        return {"overall": status, "failed": failed, "checked_at": at or st._iso(), "method": None, "reason": None, "mixed": False,
                "paths": [{"kind": "data", "required": True, "mount": mount, "fstype": fstype, "status": status}]}
    now = time.time()
    # a fresh root Can't tell overrides an application Encrypted (the cipher_null case)
    assert st.merge(reading("encrypted"), reading("cant_tell"), now=now)["overall"] == "cant_tell"
    # a root reading from the future is refused, and so is one 35 hours old (an old Encrypted must not outvote a fresh Can't tell)
    future = st.merge(reading("cant_tell"), reading("encrypted", at=st._iso(now + 2 * 3600)), now=now)
    assert future["overall"] == "cant_tell" and future["root_dropped"] == "stale_or_future"
    old = st.merge(reading("cant_tell"), reading("encrypted", at=st._iso(now - 35 * 3600)), now=now)
    assert old["overall"] == "cant_tell" and old["root_dropped"] == "stale_or_future"
    # an hour old is fine, and a garbled date is dropped
    assert st.merge(reading("cant_tell"), reading("encrypted", at=st._iso(now - 3600)), now=now)["overall"] == "encrypted"
    assert st.merge(reading("cant_tell"), reading("encrypted", at="not a date"), now=now)["root_dropped"] == "stale_or_future"
    # root's Encrypted describes another mount than the application sees now: dropped
    moved = st.merge(reading("not_encrypted", mount="/new"), reading("encrypted", mount="/old"), now=now)
    assert moved["overall"] == "not_encrypted" and moved["root_dropped"] == "other_place"
    # a failed root check is ignored and says so
    assert st.merge(reading("encrypted"), reading("cant_tell", failed=True), now=now)["overall"] == "encrypted"
    # two definite answers that differ: Can't tell
    assert st.merge(reading("encrypted"), reading("not_encrypted"), now=now)["overall"] == "cant_tell"


def test_m5_only_bitlocker_value_1_is_encrypted_and_the_path_to_powershell_is_full():
    seen = []

    def run(argv, timeout):
        seen.append(argv)
        return 0, "3"
    env = st.Env(run=run, platform="win32", root=False, drive_type=lambda letter: 3)
    r = st.check_path(env, "C:\\data")
    assert r["status"] == "cant_tell" and "still in progress" in r["reason"]
    assert seen[0][0].lower().endswith("system32\\windowspowershell\\v1.0\\powershell.exe") and seen[0][0][1:3] == ":\\"
    env2 = st.Env(run=lambda a, t: (0, "5"), platform="win32", root=False, drive_type=lambda letter: 3)
    assert "suspended" in st.check_path(env2, "C:\\data")["reason"]


# ---- the 5.69.0 final reviews ------------------------------------------------------------------------------------------------------------

def test_f2_a_root_reading_that_covers_fewer_paths_cannot_speak_for_the_rest():
    def row(kind, status="encrypted", mount="/"):
        return {"kind": kind, "required": True, "mount": mount, "fstype": "ext4", "status": status}
    app = {"overall": "cant_tell", "checked_at": st._iso(), "method": None, "reason": None, "mixed": False, "paths": [row("archive", "cant_tell"), row("data", "cant_tell"), row("settings", "cant_tell")]}
    root_data_only = {"overall": "encrypted", "failed": False, "checked_at": st._iso(), "method": "LUKS2 (dm-crypt)", "reason": None, "mixed": False, "paths": [row("data")]}
    out = st.merge(app, root_data_only)
    assert out["overall"] == "cant_tell" and out["root_dropped"] == "other_place"
    root_all = dict(root_data_only, paths=[row("archive"), row("data"), row("settings"), row("logs")])
    assert st.merge(app, root_all)["overall"] == "encrypted"                       # root may name more than the application
    # a not-encrypted or can't-tell root reading is held to the same rule (review M1)
    root_other = dict(root_all, overall="not_encrypted", paths=[row("archive", "not_encrypted", "/elsewhere"), row("data", "not_encrypted", "/elsewhere"), row("settings", "not_encrypted", "/elsewhere")])
    assert st.merge(dict(app, overall="encrypted"), root_other)["root_dropped"] == "other_place"


def test_l_c_every_line_of_the_dmsetup_table_must_be_a_crypt_target(fk):
    fk.dev("sda", "8:0")
    fk.dev("dm-0", "253:0", uuid="CRYPT-LUKS2-a", dmname="cryptroot", slaves=["sda"])
    fk.mount("/", "ext4", "/dev/mapper/cryptroot", "253:0")
    fk.answers[DMS] = (0, "0 1000 crypt aes-xts-plain64 00 0 8:0 0\n1000 500 linear 8:0 0\n")
    assert one(fk, root=True)["status"] == "cant_tell"
    fk.answers[DMS] = (0, "0 1000 crypt aes-xts-plain64 00 0 8:0 0\n1000 500 crypt cipher_null-ecb - 0 8:0 0\n")
    assert one(fk, root=True)["status"] == "cant_tell"
    fk.answers[DMS] = (0, "")
    assert one(fk, root=True)["status"] == "cant_tell"


def test_l_d_a_btrfs_filesystem_whose_members_cannot_be_listed_is_cant_tell(fk):
    fk.dev("sda", "8:0")
    fk.mount("/", "btrfs", "/dev/sda", "0:40")
    r = one(fk)
    assert r["status"] == "cant_tell" and "could not be listed" in r["reason"]


def test_l_e_an_unreadable_leaf_never_hides_a_leaf_with_no_encryption(fk):
    fk.dev("sda")
    fk.dev("sdb")
    fk.dev("loop1", loop=True)
    fk.dev("md0", "9:0", md=True, slaves=["sda", "loop1"])
    fk.mount("/", "ext4", "/dev/md0", "9:0")
    assert one(fk)["status"] == "not_encrypted"


def test_m4_a_mount_table_that_is_too_long_is_cant_tell(fk):
    fk.dev("sda", "8:0")
    fk.mount("/", "ext4", "/dev/sda", "8:0")
    with open(fk.root / "proc/self/mountinfo", "a") as fh:
        fh.write(("x" * 100 + "\n") * (90 * 1024))
    r = one(fk)
    assert r["status"] == "cant_tell" and "too large" in r["reason"]


def test_m5_partitions_continue_from_their_parent_and_network_block_devices_are_cant_tell(fk):
    # a partition of an md array: the layers are on the array
    fk.dev("sda", "8:0")
    fk.dev("dm-0", uuid="CRYPT-LUKS2-a", slaves=["sda"])
    fk.dev("md0", md=True, slaves=["dm-0"])
    (fk.root / "sys/devices/virtual/block/md0").mkdir(parents=True, exist_ok=True)
    (fk.root / "sys/devices/virtual/block/md0/md0p1").mkdir()
    (fk.root / "sys/devices/virtual/block/md0/md0p1/partition").write_text("1\n")
    os.symlink("../../devices/virtual/block/md0/md0p1", fk.root / "sys/class/block/md0p1")
    (fk.root / "sys/dev/block").mkdir(parents=True, exist_ok=True)
    os.symlink("../../class/block/md0p1", fk.root / "sys/dev/block/259:1")
    fk.mount("/", "ext4", "/dev/md0p1", "259:1")
    r = one(fk)
    assert r["status"] == "encrypted" and any("md0" in c for c in r["chain"])          # the walk went from the partition to the array and found the crypt layer
    # network block devices
    for name in ("nbd0", "rbd1", "drbd2"):
        fk.mounts.clear()
        fk.dev(name, "43:0")
        fk.mount("/", "ext4", "/dev/" + name, "43:0")
        r = one(fk)
        assert r["status"] == "cant_tell" and "network block device" in r["reason"], name


def test_a_by_path_device_name_with_colons_is_still_walked(fk):
    fk.dev("sda", "8:0")
    fk.mount("/", "ext4", "/dev/disk/by-path/pci-0000:00:1f.2-ata-1-part1", "8:0")
    assert one(fk)["status"] == "not_encrypted"


def test_the_reason_texts_hold_no_guess_wording():
    import ast, re
    bad = re.compile(r"\b(may be|might|probably|possibly|may have)\b", re.I)
    for rel in ("server/updater/root/ocw_storage.py", "server/storage_status.py", "server/platform_support.py", "change_history_names.py"):
        tree = ast.parse((Path(__file__).resolve().parent.parent / rel).read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and not (len(node.value) > 200 and "\n" in node.value):
                assert not bad.search(node.value), (rel, node.value[:80])
