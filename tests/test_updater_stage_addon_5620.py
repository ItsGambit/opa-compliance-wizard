"""5.62.0: the unprivileged staging step also fetches (or adopts from the handoff) the package of every add-on installed on this server,
verifies it with the same trust list, and requires the signed release to list it by file name and sha256."""
import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest

from release_helpers import TestKey, key_list, make_release_tar, sign_release
from server.updater import addon_verify as av
from server.updater import stage as stagemod
from test_root_addon_5620 import _sources, _tool


# these build a real add-on package, so they need its sources (which are not in the main download)
pytestmark = pytest.mark.skipif(
    not (Path(__file__).resolve().parent.parent / "addon-folder-builder").is_dir() and not (Path(__file__).resolve().parent.parent / ".git").exists(),
    reason="the add-on's sources are not in this download (in a git checkout they must be there, and a missing folder fails the tests instead of skipping them)")

NAME = "folder-builder"
VERSION = "9.9.99"


@pytest.fixture
def env(tmp_path, monkeypatch):
    primary, standby = TestKey(), __import__("release_helpers").TestStandby()
    kl = key_list([primary, standby])
    opt = tmp_path / "opt"
    (opt / "updater").mkdir(parents=True)
    from updater_fakes import ocw_trust
    (opt / "updater" / "trust.json").write_text(json.dumps({"schema": 1, "serial": 0, "keys": ocw_trust.parse_key_list(json.dumps(kl).encode()), "revoked": []}))
    art, dist = tmp_path / "artifacts", tmp_path / "dist"
    art.mkdir()
    dist.mkdir()
    monkeypatch.setenv("OCW_OPT_DIR", str(opt))
    monkeypatch.setenv("OCW_ARTIFACTS_DIR", str(art))
    monkeypatch.setenv("OCW_HANDOFF_DIR", str(opt / "handoff"))
    for k in ("OCW_TEST_MODE", "OCW_UPDATER_FAULT", "OPA_RELEASE_BASE_URL", "OPA_REVOCATION_URL", "OPA_REVOCATION_URL_BASE", "OCW_ADDONS_DIR"):
        monkeypatch.delenv(k, raising=False)

    def fake_run(argv, **kw):
        if "venv" in argv:
            (Path(argv[-1]) / "bin").mkdir(parents=True)
            (Path(argv[-1]) / "bin" / "pip").write_text("")
            return subprocess.CompletedProcess(argv, 0, "", "")
        return subprocess.CompletedProcess(argv, 0, "x==1\n" if "freeze" in argv else "", "")
    monkeypatch.setattr(stagemod.subprocess, "run", fake_run)

    class E:
        pass
    e = E()
    e.__dict__.update(opt=opt, art=art, dist=dist, primary=primary, kl=kl, tmp=tmp_path)

    def addon_package(version=VERSION, key=None, extra=None):
        tool = _tool()
        sources = _sources()
        for k, v in (extra or {}).items():
            sources[f"addon-folder-builder/{k}"] = (0o644, v)
        dist_files = {"ui/assets/addon-folder-builder-FolderBuilderPage-abc.js": (0o644, b"export default 1\n")}
        tar, _ = tool.build_addon(version, NAME, sources, dist_files, None, "c" * 40, "2026-01-15T10:00:00Z", 1_768_000_000, dist)
        data = tar.read_bytes()
        Path(str(tar) + ".minisig").write_text((key or primary).sign_bytes(
            data, f"file={tar.name} version={version} sha256={hashlib.sha256(data).hexdigest()} addon={NAME} core={version} timestamp=2026-01-15T10:00:00Z"))
        return tar

    def release(listing=True, tar=None):
        manifest_over = {"addons": {NAME: {"file": tar.name, "sha256": hashlib.sha256(tar.read_bytes()).hexdigest(), "files": 1}}} if (listing and tar) else {}
        rel = make_release_tar(dist / f"ocw-{VERSION}.tar.gz", VERSION, kl, extra_files={"requirements.lock": b"# lock\n"}, manifest_over=manifest_over)
        sign_release(rel, primary, VERSION)

    def put(*paths):
        for p in paths:
            (art / p.name).write_bytes(p.read_bytes())
            (art / (p.name + ".minisig")).write_bytes(Path(str(p) + ".minisig").read_bytes()) if Path(str(p) + ".minisig").exists() else None
        for n in (f"ocw-{VERSION}.tar.gz", f"ocw-{VERSION}.tar.gz.minisig"):
            (art / n).write_bytes((dist / n).read_bytes())

    def install_addon_folder(version="9.9.98"):
        (opt / "addons" / NAME / version).mkdir(parents=True)

    e.addon_package, e.release, e.put, e.install_addon_folder = addon_package, release, put, install_addon_folder
    return e


def test_no_add_on_installed_means_nothing_extra_is_fetched(env):
    env.release()
    env.put()
    stagemod.stage(VERSION)
    assert (env.opt / "staging" / VERSION / ".staged").exists()
    assert not [p for p in env.art.iterdir() if "addon" in p.name]


def test_an_installed_add_on_is_verified_and_the_release_must_list_it(env):
    env.install_addon_folder()
    pkg = env.addon_package()
    env.release(tar=pkg)
    env.put(pkg)
    stagemod.stage(VERSION)
    assert (env.opt / "staging" / VERSION / ".staged").exists()


def test_a_release_that_does_not_list_the_installed_add_on_stops_staging(env):
    env.install_addon_folder()
    pkg = env.addon_package()
    env.release(listing=False)
    env.put(pkg)
    with pytest.raises(stagemod.StageError) as e:
        stagemod.stage(VERSION)
    assert e.value.code == "addon_unavailable" and "addon uninstall" in str(e.value)
    assert not (env.opt / "staging" / VERSION).exists()


def test_a_package_signed_by_an_unknown_key_is_quarantined(env):
    env.install_addon_folder()
    pkg = env.addon_package(key=TestKey())
    env.release(tar=pkg)
    env.put(pkg)
    with pytest.raises(stagemod.StageError) as e:
        stagemod.stage(VERSION)
    assert e.value.code == "key_unknown"
    assert (env.art / (pkg.name + ".rejected")).exists()


def test_a_package_that_is_not_the_one_the_release_lists_is_refused(env):
    env.install_addon_folder()
    listed = env.addon_package()
    env.release(tar=listed)
    other = env.addon_package(extra={"ocw_addon_folder_builder/more.py": b"z = 1\n"})
    env.put(other)
    with pytest.raises(stagemod.StageError) as e:
        stagemod.stage(VERSION)
    assert e.value.code == "hash_mismatch"


def test_the_package_in_the_handoff_folder_is_adopted_for_an_air_gapped_upgrade(env):
    env.install_addon_folder()
    pkg = env.addon_package()
    env.release(tar=pkg)
    env.put()                                                       # the release only
    hand = env.opt / "handoff"
    hand.mkdir()
    for n in (pkg.name, pkg.name + ".minisig"):
        (hand / n).write_bytes((env.dist / n).read_bytes())
    stagemod.stage(VERSION)
    assert (env.art / pkg.name).exists() and (env.opt / "staging" / VERSION / ".staged").exists()


def test_the_unit_may_read_the_add_on_folder():
    unit = (Path(__file__).resolve().parent.parent / "server" / "ocw-stage@.service").read_text()
    assert "ProtectSystem=strict" in unit and "ReadWritePaths=__OPT_DIR__/staging" in unit     # read-only everywhere else, so <opt>/addons is readable, never writable
