"""Verify an add-on package: ocw-addon-<name>-<version>.tar.gz + .minisig (5.62.0).

An add-on is a separate signed download made by the same release run, signed by the same release key and checked by the same
rules as a release, with these differences:

  * the signed trusted comment names the add-on and the core version it belongs to:
        file=ocw-addon-<name>-<version>.tar.gz version=<version> sha256=<hex> addon=<name> core=<version> [timestamp=<UTC>]
    A release's comment has no `addon` field, so a release signature is refused here and an add-on signature is refused by the
    release verifier (which allows only file, version, sha256 and timestamp);
  * the version must equal the core version it is installed next to (`expect_core`), never older, never newer;
  * only names on ADDONS are accepted, and only files that match that add-on's allow-list may be in the package:
    its Python package folder, its built user-interface files and the manifest. Anything else refuses the package.

Everything is checked BEFORE a single file is unpacked. The unpacking itself is the one safe extractor the releases use
(regular files only, every file hashed against the signed manifest, nothing missing, nothing extra, no path out of the folder).
The root-owned updater (server/updater/root/ocw_addon.py) repeats these checks with its own copy of the code and its own trust
list; tests/test_addon_packaging_5620.py pins the two copies to the same rules.
"""

import hashlib
import json
import os
import re
import tarfile
from collections import namedtuple
from pathlib import Path

from . import keys as keylib
from . import minisign
from .root import ocw_bootstrap_verify as _bootstrap

MAX_ADDON_BYTES = 32 * 1024 * 1024
MANIFEST_NAME = "manifest.json"
SIGNED_DIR = ".signed"                       # where an installed add-on keeps the exact files it was verified from
MAX_FILES = 300
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_UNPACKED_BYTES = 40 * 1024 * 1024
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")

# The add-ons this version of the tool knows. A name that is not here is refused everywhere (install, load, serve).
ADDONS = {
    "folder-builder": {
        "package": "ocw_addon_folder_builder",
        "title": "Folder Builder",
        # What the package may contain, nothing else: the Python package (flat, plain module names), the built interface files.
        "allowed": re.compile(r"^(?:ocw_addon_folder_builder/(?:__init__|[A-Za-z][A-Za-z0-9_]{0,40})\.py"
                              r"|ui/assets/[A-Za-z0-9][A-Za-z0-9_.-]{0,120}\.(?:js|css|map))$"),
    },
}

Addon = namedtuple("Addon", "name version sha256 key_id timestamp manifest")


class AddonVerifyError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def package_file_name(name, version):
    return f"ocw-addon-{name}-{version}.tar.gz"


def _wrap(exc):
    return AddonVerifyError(getattr(exc, "code", "failed"), str(exc))


def path_allowed(name, rel):
    spec = ADDONS.get(name)
    return bool(spec) and rel != MANIFEST_NAME and bool(spec["allowed"].fullmatch(rel)) and _bootstrap._safe_relpath(rel) == rel


def check_manifest(manifest, name, version, core):
    """The manifest is signed with the package; this checks its shape and the allow-list. Raises AddonVerifyError."""
    if not isinstance(manifest, dict) or manifest.get("schema") != 1 or not isinstance(manifest.get("files"), dict):
        raise AddonVerifyError("bad_manifest", "the add-on's manifest has an unsupported layout")
    if manifest.get("addon") != name or manifest.get("version") != version or manifest.get("core_version") != core:
        raise AddonVerifyError("version_mismatch", "the add-on's manifest names a different add-on or version than its signature")
    files = manifest["files"]
    if not files or len(files) > MAX_FILES:
        raise AddonVerifyError("bad_manifest", "the add-on's manifest lists no files, or too many")
    for rel, digest in files.items():
        if not isinstance(rel, str) or not isinstance(digest, str) or not _SHA_RE.match(digest):
            raise AddonVerifyError("bad_manifest", "the add-on's manifest lists a file with an invalid hash")
        if not path_allowed(name, rel):
            raise AddonVerifyError("file_not_allowed", f"the add-on contains a file that add-ons of this kind may not contain ({rel[:80]})")
    if not any(rel.endswith("/__init__.py") for rel in files):
        raise AddonVerifyError("bad_manifest", "the add-on has no package")


def verify_addon(tar_path, sig_path, key_list, name, expect_core):
    """Returns an Addon or raises AddonVerifyError. Does not unpack."""
    if name not in ADDONS:
        raise AddonVerifyError("unknown_addon", f"'{name}' is not an add-on this version knows")
    try:
        sig_text = Path(sig_path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise AddonVerifyError("unreadable", f"cannot read the signature file {sig_path}: {getattr(exc, 'strerror', None) or exc}")
    try:
        prehash, sha256, _size = minisign.hash_file(tar_path, MAX_ADDON_BYTES)
    except OSError as exc:
        raise AddonVerifyError("unreadable", f"cannot read {tar_path}: {exc.strerror or exc}")
    except minisign.SignatureError as exc:
        raise _wrap(exc)
    try:
        sig = minisign.parse_signature(sig_text)
        fields = minisign.parse_trusted_comment(sig.trusted_comment, required=("file", "version", "sha256", "addon", "core"),
                                                optional=("timestamp",))
        version = fields["version"]
        keylib.parse_version(version)
        pub = keylib.pick_signer(key_list, sig.key_id, "release", fields.get("timestamp"), version, sha256)
        minisign.verify(prehash, sig, pub)
    except (minisign.SignatureError, keylib.KeyListError) as exc:
        raise _wrap(exc)
    base = os.path.basename(str(tar_path))
    if fields["addon"] != name or fields["file"] != base or fields["file"] != package_file_name(name, version):
        raise AddonVerifyError("name_mismatch", f"the signature is for '{fields['file']}', not for '{base}'. Do not rename files.")
    if fields["sha256"] != sha256:
        raise AddonVerifyError("hash_mismatch", "the file's sha256 differs from the signed one: the download is damaged or altered.")
    if not (version == fields["core"] == expect_core):
        raise AddonVerifyError("version_mismatch", f"this add-on is for version {fields['core']}; the tool is {expect_core}. "
                               "An add-on is installed only next to the exact version it was made with.")
    if "timestamp" in fields:
        try:
            keylib.parse_timestamp(fields["timestamp"])
        except keylib.KeyListError as exc:
            raise _wrap(exc)
    try:
        with tarfile.open(tar_path, "r:gz") as tar:
            try:
                member = tar.getmember(MANIFEST_NAME)
            except KeyError:
                raise AddonVerifyError("missing_member", "the add-on does not contain manifest.json")
            if not member.isreg() or member.size > 2 * 1024 * 1024:
                raise AddonVerifyError("bad_member", "manifest.json in the add-on is not a regular file of a sane size")
            manifest_raw = tar.extractfile(member).read(2 * 1024 * 1024 + 1)
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise AddonVerifyError("bad_archive", f"the add-on file cannot be read as a .tar.gz ({exc}).")
    try:
        manifest = json.loads(manifest_raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise AddonVerifyError("bad_manifest", "manifest.json in the add-on is not valid JSON")
    check_manifest(manifest, name, version, expect_core)
    return Addon(name, version, sha256, sig.key_id, fields.get("timestamp"), manifest)


def extract_addon(tar_path, dest, manifest, name):
    """Unpack into the new, empty `dest` with the releases' extractor. The allow-list is applied to every member first, so a
    file that is not allowed is refused before anything is written."""
    try:
        with tarfile.open(tar_path, "r:gz") as tar:
            count = 0
            for member in tar:
                count += 1
                if count > MAX_FILES + 5:
                    raise AddonVerifyError("bad_archive", "the add-on has too many files")
                if member.isdir():
                    continue
                rel = _bootstrap._safe_relpath(member.name)
                if rel is None or not member.isreg():
                    raise AddonVerifyError("unsafe_member", "the add-on contains a link, a special file or an unsafe path")
                if rel != MANIFEST_NAME and not path_allowed(name, rel):
                    raise AddonVerifyError("file_not_allowed", f"the add-on contains a file that is not allowed ({rel[:80]})")
                if member.size > MAX_FILE_BYTES:
                    raise AddonVerifyError("bad_archive", "a file in the add-on is unreasonably large")
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise AddonVerifyError("bad_archive", f"the add-on file cannot be read ({exc})")
    try:
        return _bootstrap.safe_extract(tar_path, dest, manifest)
    except _bootstrap.ExtractError as exc:
        raise AddonVerifyError(exc.code, str(exc))


def check_installed_tree(directory, manifest, name):
    """Every file on disk under `directory` (except the signed copies in .signed/) is a regular file listed in the manifest with
    the listed sha256, and every listed file is there. Raises AddonVerifyError. Reads each file once."""
    root = Path(directory)
    expected = dict(manifest["files"])
    seen = set()
    for base, dirs, files in os.walk(root, followlinks=False):
        rel_base = os.path.relpath(base, root)
        if rel_base == ".":
            dirs[:] = [d for d in dirs if d != SIGNED_DIR]
        for d in list(dirs):
            if os.path.islink(os.path.join(base, d)):
                raise AddonVerifyError("unsafe_member", "the installed add-on contains a link")
            if d == "__pycache__":   # compiled files would be run in place of the signed sources; the loader never writes any (addons.load)
                raise AddonVerifyError("file_mismatch", "the installed add-on contains compiled files the signed manifest does not list")
        for f in files:
            full = os.path.join(base, f)
            rel = f if rel_base == "." else f"{rel_base}/{f}".replace(os.sep, "/")
            if rel == MANIFEST_NAME:
                continue
            if os.path.islink(full) or not os.path.isfile(full):
                raise AddonVerifyError("unsafe_member", f"the installed add-on contains something that is not a plain file ({rel[:80]})")
            if rel not in expected:
                raise AddonVerifyError("file_mismatch", f"the installed add-on has a file the signed manifest does not list ({rel[:80]})")
            digest = hashlib.sha256()
            with open(full, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    digest.update(chunk)
            if digest.hexdigest() != expected[rel]:
                raise AddonVerifyError("file_mismatch", f"{rel[:80]} was changed after it was installed")
            seen.add(rel)
    missing = sorted(set(expected) - seen)
    if missing:
        raise AddonVerifyError("file_mismatch", f"the installed add-on is missing {len(missing)} file(s) (first: {missing[0][:80]})")
