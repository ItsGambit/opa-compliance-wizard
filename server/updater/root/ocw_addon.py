"""Root-owned: install, carry over and remove add-ons on a server (5.62.0). Standard library only.

THIS FILE RUNS AS ROOT. It sits beside ocw_activate.py in <opt>/updater (root:root) and imports only its siblings
(ocw_trust, ocw_crypto, ocw_bootstrap_verify) and the standard library. Nothing from a release tree, the virtualenv or the data
directory is ever executed or trusted.

An add-on is a separate signed package (ocw-addon-<name>-<version>.tar.gz and .minisig) made by the same release run as the release
it belongs to, with the same version. What root does with one, in this order and nothing else:

  1. copies the two files into a private work folder (the source is opened without following links and must be a plain file; every
     later step reads THIS copy, so the original cannot change under it);
  2. verifies the signature, the trusted comment (`... addon=<name> core=<version>`), the key against root's own trust list and
     the version against the installed release, BEFORE the package is opened for anything but its manifest;
  3. checks every file the signed manifest lists against the add-on's allow-list (its Python package, its built interface files);
  4. unpacks into a new folder with the releases' safe extractor (regular files only, every file hashed against the manifest, nothing
     missing, nothing extra, no path outside the folder, no links);
  5. keeps the verified package and signature next to the files (`.signed/`), so the application can check them again at every start;
  6. puts the folder in place with one rename: <opt>/addons/<name>/<version>, root-owned, not writable by the application.

The folder is named for the version, so a new release never runs an add-on made for another version: the upgrade path installs the
matching one first (carry_over) and an upgrade that cannot is refused before anything is switched.

tests/test_addon_packaging_5620.py runs this module and the application's own verifier (server/updater/addon_verify.py) over the
same packages and pins the two allow-lists to each other.
"""

import errno
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import tarfile

import ocw_bootstrap_verify as bv
import ocw_crypto
import ocw_trust

MAX_ADDON_BYTES = 32 * 1024 * 1024
MAX_SIG_BYTES = 16 * 1024
MAX_FILES = 300
MAX_FILE_BYTES = 8 * 1024 * 1024
MANIFEST_NAME = "manifest.json"
SIGNED_DIR = ".signed"
DOWNLOAD_BASE = "https://github.com/ItsGambit/opa-compliance-wizard/releases/download"
DOWNLOAD_HOSTS = ("github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com")
_VERSION = re.compile(r"^\d+\.\d+\.\d+$")
_SHA = re.compile(r"^[0-9a-f]{64}$")
_NAME = re.compile(r"^[a-z][a-z-]{0,30}$")

# What each add-on may contain. A name that is not here cannot be installed, whoever signed it.
ADDONS = {
    "folder-builder": {
        "package": "ocw_addon_folder_builder",
        "allowed": re.compile(r"^(?:ocw_addon_folder_builder/(?:__init__|[A-Za-z][A-Za-z0-9_]{0,40})\.py"
                              r"|ui/assets/[A-Za-z0-9][A-Za-z0-9_.-]{0,120}\.(?:js|css|map))$"),
    },
}


class AddonError(Exception):
    """`code` is a stable reason (the audit entry carries it)."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def package_file_name(name, version):
    return f"ocw-addon-{name}-{version}.tar.gz"


def path_allowed(name, rel):
    spec = ADDONS.get(name)
    return bool(spec) and rel != MANIFEST_NAME and bool(spec["allowed"].fullmatch(rel)) and bv._safe_relpath(rel) == rel


# -- verification (root's own trust list) ----------------------------------------------------------------------------------------


def _parse_comment(comment):
    fields = {}
    for token in comment.split(" "):
        if "=" not in token:
            raise ocw_trust.TrustError("signature_invalid", "trusted comment is not key=value pairs")
        k, v = token.split("=", 1)
        if not k or not v or k in fields:
            raise ocw_trust.TrustError("signature_invalid", "trusted comment has an empty or repeated field")
        fields[k] = v
    required = {"file", "version", "sha256", "addon", "core"}
    if set(fields) - required - {"timestamp"} or not required <= set(fields):
        raise ocw_trust.TrustError("signature_invalid", "the add-on's trusted comment must be file, version, sha256, addon, core [timestamp]")
    return fields


def verify_addon(tar_path, sig_path, trust, name, expect_core):
    """Everything root checks about a signed add-on package. Returns {name, version, sha256, key_id, manifest} or raises
    ocw_trust.TrustError (code = the audit reason)."""
    if name not in ADDONS:
        raise ocw_trust.TrustError("unknown_addon", f"'{name}' is not an add-on this version knows")
    try:
        with open(sig_path, "r", encoding="utf-8") as fh:
            sig = ocw_trust.parse_signature(fh.read(20000))
    except (OSError, UnicodeDecodeError) as exc:
        raise ocw_trust.TrustError("signature_invalid", f"cannot read the signature file: {getattr(exc, 'strerror', None) or exc}")
    try:
        prehash, sha256, _size = ocw_trust.hash_file(tar_path, MAX_ADDON_BYTES)
    except OSError as exc:
        raise ocw_trust.TrustError("bad_artifact", f"cannot read the add-on file: {exc.strerror or exc}")
    fields = _parse_comment(sig["comment"])
    version = fields["version"]
    ocw_trust.version_tuple(version)
    raw_key = ocw_trust.pick_release_key(trust, sig["key_id"], fields.get("timestamp"), version, sha256)
    if not ocw_crypto.ed25519_verify(raw_key, prehash, sig["sig"]):
        raise ocw_trust.TrustError("signature_invalid", "the signature does not match the file")
    if not ocw_crypto.ed25519_verify(raw_key, sig["sig"] + sig["comment"].encode("utf-8"), sig["global_sig"]):
        raise ocw_trust.TrustError("signature_invalid", "the trusted comment was altered")
    base = os.path.basename(tar_path)
    if fields["addon"] != name or fields["file"] != base or fields["file"] != package_file_name(name, version):
        raise ocw_trust.TrustError("name_mismatch", f"the signature is for {fields['file']}, not for {base}")
    if fields["sha256"] != sha256:
        raise ocw_trust.TrustError("hash_mismatch", "the file's sha256 differs from the signed one")
    if not (version == fields["core"] == expect_core):
        raise ocw_trust.TrustError("version_mismatch", f"this add-on is for version {fields['core']}; the installed release is "
                                   f"{expect_core}. An add-on is installed only next to the exact version it was made with.")
    try:
        with tarfile.open(tar_path, "r:gz") as tar:
            raw = ocw_trust._member(tar, MANIFEST_NAME, 2 * 1024 * 1024)
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise ocw_trust.TrustError("bad_release", f"the add-on file cannot be read as a .tar.gz ({exc})")
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise ocw_trust.TrustError("bad_release", "manifest.json is not valid JSON")
    if not isinstance(manifest, dict) or manifest.get("schema") != 1 or not isinstance(manifest.get("files"), dict):
        raise ocw_trust.TrustError("bad_release", "manifest.json has an unsupported layout")
    if manifest.get("addon") != name or manifest.get("version") != version or manifest.get("core_version") != expect_core:
        raise ocw_trust.TrustError("version_mismatch", "the add-on's manifest names a different add-on or version than its signature")
    files = manifest["files"]
    if not files or len(files) > MAX_FILES:
        raise ocw_trust.TrustError("bad_release", "the add-on's manifest lists no files, or too many")
    for rel, digest in files.items():
        if not isinstance(rel, str) or not isinstance(digest, str) or not _SHA.match(digest):
            raise ocw_trust.TrustError("bad_release", "the add-on's manifest lists a file with an invalid hash")
        if not path_allowed(name, rel):
            raise ocw_trust.TrustError("file_not_allowed", f"the add-on contains a file add-ons of this kind may not contain ({rel[:80]})")
    if not any(rel.endswith("/__init__.py") for rel in files):
        raise ocw_trust.TrustError("bad_release", "the add-on has no package")
    return {"name": name, "version": version, "sha256": sha256, "key_id": sig["key_id"], "manifest": manifest}


def _prepass(tar_path, name):
    """Every member checked against the allow-list before anything is written."""
    try:
        with tarfile.open(tar_path, "r:gz") as tar:
            count = 0
            for member in tar:
                count += 1
                if count > MAX_FILES + 5:
                    raise ocw_trust.TrustError("bad_release", "the add-on has too many files")
                if member.isdir():
                    continue
                rel = bv._safe_relpath(member.name)
                if rel is None or not member.isreg():
                    raise ocw_trust.TrustError("bad_release", "the add-on contains a link, a special file or an unsafe path")
                if rel != MANIFEST_NAME and not path_allowed(name, rel):
                    raise ocw_trust.TrustError("file_not_allowed", f"the add-on contains a file that is not allowed ({rel[:80]})")
                if member.size > MAX_FILE_BYTES:
                    raise ocw_trust.TrustError("bad_release", "a file in the add-on is unreasonably large")
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise ocw_trust.TrustError("bad_release", f"the add-on file cannot be read ({exc})")


# -- the folders ----------------------------------------------------------------------------------------------------------------


def addons_dir(opt):
    return os.path.join(opt, "addons")


def _require_dir(path, create=True):
    """`path` exists as a real directory (never a link) owned by root, not writable by anyone else. Created 0755 when missing."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        if not create:
            return False
        os.mkdir(path, 0o755)
        os.chmod(path, 0o755)
        return True
    if not stat.S_ISDIR(st.st_mode):
        raise AddonError("environment_unexpected", f"{path} is not a plain directory")
    if os.geteuid() == 0 and (st.st_uid != 0 or st.st_mode & 0o022):
        raise AddonError("environment_unexpected", f"{path} is not owned by root or is writable by others; refusing to use it")
    return True


def installed_versions(opt, name):
    base = os.path.join(addons_dir(opt), name)
    try:
        return sorted(d for d in os.listdir(base) if _VERSION.match(d) and stat.S_ISDIR(os.lstat(os.path.join(base, d)).st_mode))
    except OSError:
        return []


def installed_names(opt):
    root = addons_dir(opt)
    try:
        return sorted(n for n in os.listdir(root) if n in ADDONS and installed_versions(opt, n))
    except OSError:
        return []


def _copy_regular(src, dst, max_bytes):
    try:
        bv.copy_in(src, dst, max_bytes)
    except bv.FetchError as exc:
        raise AddonError("bad_artifact", str(exc))


def _write_signed_copy(src, dst):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    with open(src, "rb") as fin, os.fdopen(os.open(dst, flags, 0o644), "wb") as fout:
        os.fchmod(fout.fileno(), 0o644)
        shutil.copyfileobj(fin, fout, 1 << 20)
        fout.flush()
        os.fsync(fout.fileno())


def _fsync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def install_from_files(opt, trust, name, tar_src, sig_src, expect_core, expect_sha256=None, work_root=None):
    """Verify and install one add-on package for `expect_core`. `tar_src` and `sig_src` may be anywhere: private copies are made
    first and everything is checked on those. `expect_sha256` (the one a signed core manifest lists) must match when given.
    Returns the verify result. Raises AddonError (and ocw_trust.TrustError is converted to AddonError with its code)."""
    if not _NAME.match(name or "") or name not in ADDONS:
        raise AddonError("unknown_addon", f"'{name}' is not an add-on this version knows")
    if not _VERSION.match(expect_core or ""):
        raise AddonError("bad_artifact", "the installed version is unknown")
    root = addons_dir(opt)
    _require_dir(root)
    base = os.path.join(root, name)
    _require_dir(base)
    work = os.path.join(base, f".work-{os.getpid()}")
    if os.path.lexists(work):
        shutil.rmtree(work)
    os.mkdir(work, 0o700)
    try:
        tar = os.path.join(work, package_file_name(name, expect_core))
        sig = tar + ".minisig"
        _copy_regular(tar_src, tar, MAX_ADDON_BYTES)
        _copy_regular(sig_src, sig, MAX_SIG_BYTES)
        try:
            info = verify_addon(tar, sig, trust, name, expect_core)
        except ocw_trust.TrustError as exc:
            raise AddonError(exc.code, str(exc))
        if expect_sha256 is not None and info["sha256"] != expect_sha256:
            raise AddonError("hash_mismatch", "the add-on file is not the one the signed release lists")
        try:
            _prepass(tar, name)
        except ocw_trust.TrustError as exc:
            raise AddonError(exc.code, str(exc))
        tree = os.path.join(work, "tree")
        try:
            bv.safe_extract(tar, tree, info["manifest"])
        except bv.ExtractError as exc:
            raise AddonError(exc.code, str(exc))
        signed = os.path.join(tree, SIGNED_DIR)
        os.mkdir(signed, 0o755)
        _write_signed_copy(tar, os.path.join(signed, os.path.basename(tar)))
        _write_signed_copy(sig, os.path.join(signed, os.path.basename(sig)))
        for dirpath, dirnames, filenames in os.walk(tree):
            os.chmod(dirpath, 0o755)
            if os.geteuid() == 0:
                os.chown(dirpath, 0, 0)
            for f in filenames:
                p = os.path.join(dirpath, f)
                os.chmod(p, 0o644)
                if os.geteuid() == 0:
                    os.chown(p, 0, 0)
        final = os.path.join(base, expect_core)
        aside = None
        if os.path.lexists(final):
            if os.path.islink(final):
                os.unlink(final)
            else:
                aside = os.path.join(work, "previous")
                os.rename(final, aside)
        try:
            os.rename(tree, final)
        except OSError:
            if aside is not None:
                os.rename(aside, final)
            raise
        _fsync_dir(base)
        return info
    finally:
        shutil.rmtree(work, ignore_errors=True)


def download(name, version, out_dir, base_url=None, hosts=None):
    """Fetch ocw-addon-<name>-<version>.tar.gz and its signature into `out_dir`. Returns (tar, sig). Raises AddonError."""
    base_url = (base_url or DOWNLOAD_BASE).rstrip("/")
    hosts = hosts or DOWNLOAD_HOSTS
    tar = os.path.join(out_dir, package_file_name(name, version))
    sig = tar + ".minisig"
    for url, out, cap in ((f"{base_url}/v{version}/{os.path.basename(tar)}", tar, MAX_ADDON_BYTES),
                          (f"{base_url}/v{version}/{os.path.basename(sig)}", sig, MAX_SIG_BYTES)):
        try:
            bv.fetch(url, out, hosts, cap)
        except bv.FetchError as exc:
            raise AddonError("addon_unavailable", f"could not download {os.path.basename(out)}: {exc}")
    return tar, sig


def carry_over(opt, trust, new_core, listed, artifacts_dir):
    """Called by the upgrade after the new release is verified and before anything is switched: every add-on that is installed
    for any version gets its package for `new_core` installed too. `listed` is the signed manifest's `addons` ({name: {file,
    sha256}}). Raises AddonError (the upgrade stops, nothing switched). Returns the names carried."""
    carried = []
    for name in installed_names(opt):
        entry = (listed or {}).get(name)
        if not isinstance(entry, dict) or entry.get("file") != package_file_name(name, new_core) or not _SHA.match(str(entry.get("sha256"))):
            raise AddonError("addon_unavailable", f"{new_core} has no package for the {name} add-on that is installed here")
        if new_core in installed_versions(opt, name):
            carried.append(name)
            continue
        tar = os.path.join(artifacts_dir, entry["file"])
        sig = tar + ".minisig"
        if not (os.path.exists(tar) and os.path.exists(sig)):
            raise AddonError("addon_unavailable", f"the {name} add-on package for {new_core} was not fetched, so it cannot be carried over")
        install_from_files(opt, trust, name, tar, sig, new_core, expect_sha256=entry["sha256"])
        carried.append(name)
    return carried


def remove_all(opt, name):
    """Delete every installed version of one add-on (links inside are removed as links, never followed). Returns the versions."""
    if name not in ADDONS:
        raise AddonError("unknown_addon", f"'{name}' is not an add-on this version knows")
    base = os.path.join(addons_dir(opt), name)
    if not os.path.lexists(base):
        return []
    if os.path.islink(base) or not os.path.isdir(base):
        raise AddonError("environment_unexpected", f"{base} is not a plain directory")
    versions = installed_versions(opt, name)
    shutil.rmtree(base)
    return versions


def mark_disabled(data_dir, name, uid=None, gid=None):
    """After an uninstall: turn the add-on off in the setting the application reads (<data>/addons_state.json), so a restart does not
    try to load it and Settings says it is not installed.

    The data folder belongs to the application's account, which can rename, delete and link things in it at any moment while this runs as
    root. So root never acts on a NAME there: the folder is opened once (no link, must be a directory), every later step is relative to that
    open folder (dir_fd), the settings file is read through an open descriptor that must be a plain file, the new copy is created with
    O_EXCL|O_NOFOLLOW under a fresh random name and given its owner with fchown on the open descriptor, and it replaces the old one with one
    rename inside that same folder. A link planted anywhere in that sequence is therefore never followed. (Dropping to the application's
    account for this write was the alternative; it needs a fork and gives no more than this does, because every step is already tied to
    descriptors root opened itself.)

    Returns one word: "ok" (written, or nothing to change), "refused_link" (the folder or the settings file is a link or not a plain file,
    nothing was written), "invalid_json" (the settings file is not what it should be, nothing was written) or "error" (anything else)."""
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    tmp_name = None
    dfd = None
    try:
        try:
            dfd = os.open(data_dir, os.O_RDONLY | os.O_DIRECTORY | nofollow)
        except OSError as exc:
            return "refused_link" if exc.errno in (errno.ELOOP, errno.ENOTDIR) else "error"
        if not stat.S_ISDIR(os.fstat(dfd).st_mode):
            return "refused_link"
        fd = None
        try:
            fd = os.open("addons_state.json", os.O_RDONLY | nofollow | getattr(os, "O_NONBLOCK", 0), dir_fd=dfd)
        except FileNotFoundError:
            return "ok"                                    # no setting file: nothing is on
        except OSError as exc:
            return "refused_link" if exc.errno in (errno.ELOOP, errno.ENXIO, errno.EMLINK) else "error"
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                return "refused_link"                       # (a second hard link: it may be a root file the application linked in)
            if uid is not None and st.st_uid != uid:
                return "refused_link"                       # (not the application's own file: never copy its contents into a new one)
            raw = os.read(fd, (1 << 20) + 1)
        finally:
            os.close(fd)
        if len(raw) > 1 << 20:
            return "invalid_json"
        try:
            state = json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError):               # (includes bad UTF-8 and nesting too deep)
            return "invalid_json"
        if not isinstance(state, dict) or not isinstance(state.get("enabled", {}), dict):
            return "invalid_json"
        enabled = dict(state.get("enabled") or {})
        if name not in enabled:
            return "ok"
        enabled.pop(name)
        state["enabled"] = enabled
        tmp_name = f".addons_state.json.tmp-{os.getpid()}-{secrets.token_hex(8)}"
        wfd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o600, dir_fd=dfd)
        try:
            made = os.fstat(wfd)
            os.write(wfd, json.dumps(state).encode("utf-8"))
            if uid is not None and os.geteuid() == 0:
                os.fchown(wfd, uid, gid if gid is not None else -1)
            os.fchmod(wfd, 0o640)
            os.fsync(wfd)
            now = os.stat(tmp_name, dir_fd=dfd, follow_symlinks=False)
            if (now.st_dev, now.st_ino) != (made.st_dev, made.st_ino):
                return "error"                                      # the name was swapped while we worked: do not put it in place
        finally:
            os.close(wfd)
        os.replace(tmp_name, "addons_state.json", src_dir_fd=dfd, dst_dir_fd=dfd)
        tmp_name = None
        return "ok"
    except (OSError, ValueError, RecursionError):
        return "error"
    finally:
        if tmp_name is not None and dfd is not None:
            try:
                os.unlink(tmp_name, dir_fd=dfd)
            except OSError:
                pass
        if dfd is not None:
            os.close(dfd)


def prune_old_versions(opt, keep_versions):
    """After an upgrade: add-on folders for versions that are no longer installed as a release are removed."""
    removed = []
    for name in installed_names(opt):
        for v in installed_versions(opt, name):
            if v not in keep_versions:
                shutil.rmtree(os.path.join(addons_dir(opt), name, v), ignore_errors=True)
                removed.append((name, v))
    return removed


def selftest():
    assert path_allowed("folder-builder", "ocw_addon_folder_builder/__init__.py")
    assert not path_allowed("folder-builder", "ocw_addon_folder_builder/../x.py")
    assert not path_allowed("folder-builder", "manifest.json")
    assert not path_allowed("nothing", "a.py")
    return True


def digest_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
