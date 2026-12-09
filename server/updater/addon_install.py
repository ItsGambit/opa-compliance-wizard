"""Install, remove and list add-on packages on a computer (5.62.0). Used by `python launch.py addon ...`.

The same checks as the root-owned updater makes on a server (server/updater/root/ocw_addon.py has its own copy for root), applied to
a person's own computer, where the add-on folder belongs to the same user as the app:

  1. the signature and the trusted comment are verified against the keys pinned in this install, BEFORE anything is unpacked;
  2. the package is unpacked into a new, private folder beside the final one with the releases' safe extractor (regular files
     only, every file hashed against the signed manifest, an allow-list on what an add-on may contain);
  3. the exact signed package and signature are kept inside the folder (`.signed/`) so the start-up check can verify them again;
  4. the folder is put in place with one rename. An older copy of the same version is moved aside first and removed after.

Nothing here follows a link and nothing is installed from a URL. The caller (launch.py) asks the person to type the add-on's name.
"""

import os
import re
import shutil
import tempfile
from pathlib import Path

from . import addon_verify as av
from . import keys as keylib

_NAME = re.compile(r"^[a-z][a-z-]{0,30}$")


class InstallError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def _private_copy(src, dst):
    """Copy a regular file (not a link) into `dst`, owner-only."""
    if os.path.islink(src) or not os.path.isfile(src):
        raise InstallError("unsafe_member", f"{os.path.basename(src)} is not a regular file")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    with open(src, "rb") as fin, os.fdopen(os.open(dst, flags, 0o644), "wb") as fout:
        shutil.copyfileobj(fin, fout, 1 << 20)


def install(tar_path, sig_path, name, core_version, addons_root, key_list):
    """Verify and install. Returns the verified Addon (name, version, sha256, key_id, ...). Raises InstallError or the verifier's
    AddonVerifyError / KeyListError (every one of them says what to do)."""
    if not _NAME.match(name or "") or name not in av.ADDONS:
        raise InstallError("unknown_addon", f"'{name}' is not an add-on this version knows")
    tar_path, sig_path = os.fspath(tar_path), os.fspath(sig_path)
    if tar_path.endswith(".minisig") or os.path.basename(tar_path) != av.package_file_name(name, core_version):
        raise InstallError("name_mismatch", f"the package must be named {av.package_file_name(name, core_version)}")
    info = av.verify_addon(tar_path, sig_path, key_list, name, core_version)
    base = Path(addons_root) / name
    base.mkdir(parents=True, exist_ok=True, mode=0o755)
    final = base / core_version
    if final.is_symlink():
        raise InstallError("unsafe_member", "the add-on's folder is a link")
    work = Path(tempfile.mkdtemp(prefix=".install-", dir=base))
    try:
        os.chmod(work, 0o755)
        staged = work / "tree"
        av.extract_addon(tar_path, staged, info.manifest, name)
        signed = staged / av.SIGNED_DIR
        signed.mkdir(mode=0o755)
        _private_copy(tar_path, signed / av.package_file_name(name, core_version))
        _private_copy(sig_path, signed / (av.package_file_name(name, core_version) + ".minisig"))
        aside = None
        if final.exists():
            aside = work / "previous"
            os.rename(final, aside)
        try:
            os.rename(staged, final)
        except OSError:
            if aside is not None:
                os.rename(aside, final)
            raise
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return info


def remove(name, addons_root):
    """Delete every installed version of the add-on. Returns the versions removed."""
    if name not in av.ADDONS:
        raise InstallError("unknown_addon", f"'{name}' is not an add-on this version knows")
    base = Path(addons_root) / name
    removed = []
    if base.is_dir() and not base.is_symlink():
        for d in sorted(os.listdir(base)):
            if re.match(r"^\d+\.\d+\.\d+$", d) and (base / d).is_dir() and not (base / d).is_symlink():
                shutil.rmtree(base / d)
                removed.append(d)
        try:
            base.rmdir()
        except OSError:
            pass
    return removed


def default_key_list():
    return keylib.effective_key_list()
