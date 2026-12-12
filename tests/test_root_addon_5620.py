"""5.62.0: the root-owned updater's side of add-ons (server/updater/root/ocw_addon.py and its `ocw-updater addon` command), run against the
fake machine of updater_fakes: a signed package is verified with ROOT's trust list before it is opened, unpacked under the allow-list,
put in place with one rename, carried to the next version by an upgrade, and left in place for a rollback. Everything that can be wrong
with a package is refused, with a reason, before anything is switched."""
import hashlib
import importlib.util
import io
import json
import os
import tarfile
from pathlib import Path

import pytest

import updater_fakes as uf
import ocw_addon
import ocw_cli
import ocw_trust
from release_helpers import TestKey, TestStandby, key_list, make_release_tar, sign_release
from server.updater import addon_verify as av

REPO = Path(__file__).resolve().parent.parent

# these build a real add-on package, so they need its sources (which are not in the main download)
pytestmark = pytest.mark.skipif(
    not (Path(__file__).resolve().parent.parent / "addon-folder-builder").is_dir() and not (Path(__file__).resolve().parent.parent / ".git").exists(),
    reason="the add-on's sources are not in this download (in a git checkout they must be there, and a missing folder fails the tests instead of skipping them)")

NAME = "folder-builder"


@pytest.fixture
def m(tmp_path):
    return uf.Machine(tmp_path)


def _tool():
    spec = importlib.util.spec_from_file_location("release_tool_root_addon", REPO / "tools" / "release.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sources():
    base = REPO / "addon-folder-builder"
    return {p.relative_to(REPO).as_posix(): (0o644, p.read_bytes()) for p in sorted(base.rglob("*.py")) if "__pycache__" not in p.parts}


def make_addon(m, version, key=None, extra=None, drop=None, comment=None, core=None, name=NAME, out=None):
    """A signed add-on package in m.releases_dir (or `out`), signed by the machine's own release key unless another is given."""
    tool = _tool()
    out = Path(out or m.releases_dir)
    out.mkdir(parents=True, exist_ok=True)
    sources = _sources()
    for k, v in (extra or {}).items():
        sources[f"addon-folder-builder/{k}"] = (0o644, v)
    for k in (drop or ()):
        sources.pop(f"addon-folder-builder/{k}")
    dist = {"ui/assets/addon-folder-builder-FolderBuilderPage-abc123.js": (0o644, b"export default 1\n")}
    tar, manifest = tool.build_addon(version, name, sources, dist, None, "c" * 40, "2026-01-15T10:00:00Z", 1_768_000_000, out)
    data = tar.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    text = comment or f"file={tar.name} version={version} sha256={sha} addon={name} core={core or version} timestamp=2026-01-15T10:00:00Z"
    sig = Path(str(tar) + ".minisig")
    sig.write_text((key or m.primary).sign_bytes(data, text))
    return tar, sig, manifest


def trust(m):
    return ocw_trust.load_trust(str(m.opt / "updater" / "trust.json"))


def install(m, tar, sig, core="5.46.0", **kw):
    return ocw_addon.install_from_files(str(m.opt), trust(m), NAME, str(tar), str(sig), core, **kw)


def folder(m, version="5.46.0"):
    return m.opt / "addons" / NAME / version


# ---------------------------------------------------------------------------------------------------------------------
def test_a_genuine_package_is_installed_root_readable_and_complete(m):
    tar, sig, manifest = make_addon(m, "5.46.0")
    info = install(m, tar, sig)
    assert info["version"] == "5.46.0" and info["key_id"] == m.primary.key_id
    root = folder(m)
    assert sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file() and ".signed" not in p.parts) == \
        sorted(list(manifest["files"]) + ["manifest.json"])
    assert (root / ".signed" / tar.name).read_bytes() == tar.read_bytes() and (root / ".signed" / (tar.name + ".minisig")).exists()
    for p in root.rglob("*"):
        mode = p.stat().st_mode & 0o777
        assert mode == (0o755 if p.is_dir() else 0o644), (p, oct(mode))
    assert not [p for p in (m.opt / "addons" / NAME).iterdir() if p.name.startswith(".")]      # no work folder left
    # the application's own start-up check accepts exactly what root wrote
    from server.updater import keys as keylib
    kl = keylib.effective_from(keylib.load_key_list(_write_keys(m)))
    sig_info = av.verify_addon(str(root / ".signed" / tar.name), str(root / ".signed" / (tar.name + ".minisig")), kl, NAME, "5.46.0")
    av.check_installed_tree(root, sig_info.manifest, NAME)


def _write_keys(m):
    p = m.root / "keys.json"
    p.write_text(json.dumps(key_list([m.primary, m.standby])))
    return p


@pytest.mark.parametrize("what, code", [
    ("unknown_key", "key_unknown"),
    ("standby_key", "wrong_role"),
    ("tampered_file", "signature_invalid"),
    ("wrong_core", "version_mismatch"),
    ("comment_without_addon", "signature_invalid"),
    ("other_name", "name_mismatch"),
])
def test_a_package_that_is_not_genuine_is_refused_and_nothing_is_written(m, what, code):
    tar, sig, _ = make_addon(m, "5.46.0")
    if what == "unknown_key":
        tar, sig, _ = make_addon(m, "5.46.0", key=TestKey())
    elif what == "standby_key":
        class _S:           # a standby (ES256) key can never sign a package, whatever it claims
            key_id = m.standby.key_id
            def sign_bytes(self, data, comment, alg=b"ED"):
                return m.primary.sign_bytes(data, comment, alg).replace(m.primary.key_id, m.standby.key_id)
        tar, sig, _ = make_addon(m, "5.46.0")
        raw = sig.read_text().split("\n")
        import base64
        blob = bytearray(base64.b64decode(raw[1]))
        blob[2:10] = bytes.fromhex(m.standby.key_id)[::-1]
        raw[1] = base64.b64encode(bytes(blob)).decode()
        sig.write_text("\n".join(raw))
    elif what == "tampered_file":
        data = bytearray(tar.read_bytes())
        data[-20] ^= 0xFF
        tar.write_bytes(bytes(data))
    elif what == "wrong_core":
        tar, sig, _ = make_addon(m, "5.46.0", core="5.47.0")
    elif what == "comment_without_addon":
        tar, sig, _ = make_addon(m, "5.46.0")
        data = tar.read_bytes()
        sig.write_text(m.primary.sign_bytes(data, f"file={tar.name} version=5.46.0 sha256={hashlib.sha256(data).hexdigest()}"))
    elif what == "other_name":
        tar, sig, _ = make_addon(m, "5.46.0", comment="X")
        data = tar.read_bytes()
        sig.write_text(m.primary.sign_bytes(data, f"file={tar.name} version=5.46.0 sha256={hashlib.sha256(data).hexdigest()} addon=other core=5.46.0"))
    with pytest.raises(ocw_addon.AddonError) as e:
        install(m, tar, sig)
    assert e.value.code == code or (what == "tampered_file" and e.value.code in ("signature_invalid", "hash_mismatch", "bad_release")), (what, e.value.code)
    assert not folder(m).exists()
    assert not [p for p in (m.opt / "addons" / NAME).iterdir() if p.name.startswith(".")] if (m.opt / "addons" / NAME).exists() else True


def test_a_revoked_key_is_refused_unless_the_revocation_pins_the_exact_file(m):
    tar, sig, _ = make_addon(m, "5.46.0")
    t = trust(m)
    for k in t["keys"]:
        if k["key_id"] == m.primary.key_id:
            k["status"] = "revoked"
    t["revoked"] = [{"key_id": m.primary.key_id, "revoked_at": "2026-02-01T00:00:00Z", "last_good_version": "5.45.0"}]
    with pytest.raises(ocw_addon.AddonError) as e:
        ocw_addon.install_from_files(str(m.opt), t, NAME, str(tar), str(sig), "5.46.0")
    assert e.value.code == "revoked_key" and not folder(m).exists()


def test_a_release_signature_is_not_an_add_on_and_an_add_on_is_not_a_release(m):
    # a core release, signed by the same key, offered as the add-on
    rel = make_release_tar(m.releases_dir / "ocw-5.46.0.tar.gz", "5.46.0", m.key_list)
    sign_release(rel, m.primary, "5.46.0")
    with pytest.raises(ocw_addon.AddonError):
        install(m, rel, str(rel) + ".minisig")
    # the add-on offered as a release: root's release verifier refuses its trusted comment
    tar, sig, _ = make_addon(m, "5.47.0")
    with pytest.raises(ocw_trust.TrustError) as e:
        ocw_trust.verify_release(str(tar), str(sig), trust(m), "5.46.0")
    assert e.value.code == "signature_invalid"
    # and the application's verifier agrees on both
    from server.updater import keys as keylib
    from server.updater import verify as verifylib
    kl = keylib.effective_from(keylib.load_key_list(_write_keys(m)))
    with pytest.raises(verifylib.VerifyError):
        verifylib.verify_release(str(tar), str(sig), kl, "5.46.0")
    with pytest.raises(av.AddonVerifyError):
        av.verify_addon(str(rel), str(rel) + ".minisig", kl, NAME, "5.46.0")


def _raw_package(m, members, version="5.46.0", links=()):
    """A tarball with chosen members, signed correctly by the real key (so only the contents can be at fault)."""
    files = {n: d for n, d in members.items()}
    manifest = {"schema": 1, "addon": NAME, "version": version, "core_version": version, "commit": "c" * 40, "built_at": "2026-01-15T10:00:00Z",
                "files": {n: hashlib.sha256(d).hexdigest() for n, d in sorted(files.items()) if n != "manifest.json"}}
    manifest.update(files.pop("__manifest_over__", {}) if False else {})
    path = m.releases_dir / f"ocw-addon-{NAME}-{version}.tar.gz"
    with tarfile.open(path, "w:gz") as tar:
        for name, data in {**files, "manifest.json": json.dumps(manifest).encode()}.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        for name, kind, target in links:
            info = tarfile.TarInfo(name)
            info.type, info.linkname = kind, target
            tar.addfile(info)
    data = path.read_bytes()
    sig = Path(str(path) + ".minisig")
    sig.write_text(m.primary.sign_bytes(data, f"file={path.name} version={version} sha256={hashlib.sha256(data).hexdigest()} addon={NAME} core={version}"))
    return path, sig


OK_FILES = {"ocw_addon_folder_builder/__init__.py": b"x = 1\n"}


@pytest.mark.parametrize("extra", [
    {"evil.py": b"x"},                                          # not under the package
    {"ocw_addon_folder_builder/sub/deep.py": b"x"},             # a nested folder
    {"ocw_addon_folder_builder/data.json": b"{}"},              # not a .py
    {"ocw_addon_folder_builder/__pycache__/a.pyc": b"x"},
    {"ui/assets/x.html": b"<html>"},
    {"ui/other/x.js": b"x"},
    {"ocw_addon_folder_builder/.hidden.py": b"x"},
    {".signed/x": b"x"},
], ids=lambda e: next(iter(e)))
def test_only_what_the_allow_list_names_may_be_in_a_package(m, extra):
    path, sig = _raw_package(m, {**OK_FILES, **extra})
    with pytest.raises(ocw_addon.AddonError) as e:
        install(m, path, sig)
    assert e.value.code == "file_not_allowed", e.value.code
    assert not folder(m).exists()
    # the application's verifier applies the same list
    from server.updater import keys as keylib
    kl = keylib.effective_from(keylib.load_key_list(_write_keys(m)))
    with pytest.raises(av.AddonVerifyError) as e2:
        av.verify_addon(str(path), str(sig), kl, NAME, "5.46.0")
    assert e2.value.code == "file_not_allowed"


@pytest.mark.parametrize("kind", [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE, tarfile.FIFOTYPE], ids=["symlink", "hardlink", "device", "fifo"])
def test_a_link_or_special_file_in_a_package_is_refused(m, kind):
    path, sig = _raw_package(m, OK_FILES, links=[("ocw_addon_folder_builder/link.py", kind, "/etc/passwd")])
    with pytest.raises(ocw_addon.AddonError):
        install(m, path, sig)
    assert not folder(m).exists()


def test_a_file_that_differs_from_the_signed_manifest_or_is_missing_is_refused(m):
    path, sig = _raw_package(m, OK_FILES)
    # rewrite the manifest to list a file the package lacks
    data = {}
    with tarfile.open(path) as t:
        for member in t:
            data[member.name] = t.extractfile(member).read()
    manifest = json.loads(data["manifest.json"])
    manifest["files"]["ocw_addon_folder_builder/routes.py"] = "0" * 64
    data["manifest.json"] = json.dumps(manifest).encode()
    with tarfile.open(path, "w:gz") as t:
        for n, d in data.items():
            info = tarfile.TarInfo(n)
            info.size = len(d)
            t.addfile(info, io.BytesIO(d))
    sig.write_text(m.primary.sign_bytes(path.read_bytes(), f"file={path.name} version=5.46.0 sha256={hashlib.sha256(path.read_bytes()).hexdigest()} addon={NAME} core=5.46.0"))
    with pytest.raises(ocw_addon.AddonError) as e:
        install(m, path, sig)
    assert e.value.code == "file_mismatch" and not folder(m).exists()


def test_the_source_must_be_a_plain_file_not_a_link(m, tmp_path):
    tar, sig, _ = make_addon(m, "5.46.0")
    link = tmp_path / "link.tar.gz"
    link.symlink_to(tar)
    with pytest.raises(ocw_addon.AddonError):
        install(m, link, sig)
    sig_link = tmp_path / "sig-link"
    sig_link.symlink_to(sig)
    with pytest.raises(ocw_addon.AddonError):
        install(m, tar, sig_link)
    assert not folder(m).exists()


def test_the_add_ons_folder_may_not_be_a_link_and_a_failed_install_leaves_the_old_one_alone(m, tmp_path):
    tar, sig, _ = make_addon(m, "5.46.0")
    install(m, tar, sig)
    before = sorted(p.name for p in folder(m).rglob("*"))
    bad, bad_sig, _ = make_addon(m, "5.46.0", extra={"ocw_addon_folder_builder/extra.py": b"x = 2\n"}, key=TestKey(), out=tmp_path / "bad")
    with pytest.raises(ocw_addon.AddonError):
        install(m, bad, bad_sig)
    assert sorted(p.name for p in folder(m).rglob("*")) == before          # the working copy is untouched
    # reinstalling the genuine package replaces it in one step
    install(m, tar, sig)
    assert sorted(p.name for p in folder(m).rglob("*")) == before
    # a link where the folder belongs is never followed
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (m.opt / "addons" / NAME).rename(m.opt / "addons" / "moved")
    (m.opt / "addons" / NAME).symlink_to(elsewhere)
    with pytest.raises(ocw_addon.AddonError):
        install(m, tar, sig)
    assert list(elsewhere.iterdir()) == []


def test_the_add_ons_root_may_not_be_a_link(m, tmp_path):
    target = tmp_path / "t"
    target.mkdir()
    (m.opt / "addons").symlink_to(target)
    tar, sig, _ = make_addon(m, "5.46.0")
    with pytest.raises(ocw_addon.AddonError):
        install(m, tar, sig)
    assert list(target.iterdir()) == []


def test_an_unknown_add_on_name_is_refused(m):
    tar, sig, _ = make_addon(m, "5.46.0")
    with pytest.raises(ocw_addon.AddonError) as e:
        ocw_addon.install_from_files(str(m.opt), trust(m), "something-else", str(tar), str(sig), "5.46.0")
    assert e.value.code == "unknown_addon"
    with pytest.raises(ocw_addon.AddonError):
        ocw_addon.remove_all(str(m.opt), "../etc")


def test_the_two_allow_lists_and_file_names_are_the_same_in_root_and_the_application():
    for name, spec in av.ADDONS.items():
        assert ocw_addon.ADDONS[name]["allowed"].pattern == spec["allowed"].pattern
        assert ocw_addon.ADDONS[name]["package"] == spec["package"]
    assert ocw_addon.package_file_name(NAME, "1.2.3") == av.package_file_name(NAME, "1.2.3")
    assert (ocw_addon.MAX_FILES, ocw_addon.MAX_FILE_BYTES, ocw_addon.SIGNED_DIR) == (av.MAX_FILES, av.MAX_FILE_BYTES, av.SIGNED_DIR)
    for rel in ("ocw_addon_folder_builder/__init__.py", "ocw_addon_folder_builder/routes.py", "ui/assets/addon-folder-builder-x-1.js",
                "manifest.json", "ocw_addon_folder_builder/../x.py", "ocw_addon_folder_builder/a b.py", "x.py", "ui/assets/a.exe"):
        assert ocw_addon.path_allowed(NAME, rel) == av.path_allowed(NAME, rel), rel


# ---------------------------------------------------------------------------------------------------------------------
# the command line
# ---------------------------------------------------------------------------------------------------------------------
@pytest.fixture(autouse=True)
def _app_account_is_the_test_runner(monkeypatch):
    """The application's account in the fakes is a system one; the settings files here belong to whoever runs the tests."""
    import ocw_activate
    monkeypatch.setattr(ocw_activate.Cfg, "ids", lambda self: (os.getuid(), os.getgid()))


def cli(m, *argv):
    return ocw_cli.main(list(argv), m.cfg(), m.host)


def test_install_status_and_uninstall_from_the_command_line_are_audited(m, capsys, monkeypatch):
    assert cli(m, "addon", "status") == 0 and "not installed" in capsys.readouterr().out
    tar, sig, _ = make_addon(m, "5.46.0")
    assert cli(m, "addon", "install", NAME, "--from-file", str(tar)) == 0
    out = capsys.readouterr().out
    assert "installed folder-builder 5.46.0" in out and m.primary.key_id in out and "Settings > Add-ons" in out
    assert cli(m, "addon", "status") == 0
    assert "installed for 5.46.0" in capsys.readouterr().out
    assert cli(m, "addon", "status", "--json") == 0
    assert json.loads(capsys.readouterr().out)["addons"][0]["for_installed_release"] is True
    ev = [e for e in m.audit_actions() if e["action"] == "addon.installed"][0]
    assert ev["actor_email"].startswith("cli:") and ev["details"]["signed_by"] == m.primary.key_id and ev["details"]["version"] == "5.46.0"
    monkeypatch.setattr("builtins.input", lambda prompt="": "nope")
    assert cli(m, "addon", "uninstall", NAME) == 2                         # the wrong name typed: nothing is removed
    assert folder(m).exists()
    assert cli(m, "addon", "uninstall", NAME, "--confirm-text", NAME) == 0
    assert not (m.opt / "addons" / NAME).exists()
    assert [e for e in m.audit_actions() if e["action"] == "addon.uninstalled"][0]["details"]["versions"] == ["5.46.0"]


def test_a_refused_install_is_audited_with_its_reason_and_exits_2(m, capsys):
    tar, sig, _ = make_addon(m, "5.46.0", key=TestKey())
    assert cli(m, "addon", "install", NAME, "--from-file", str(tar)) == 2
    assert "refused" in capsys.readouterr().err
    ev = [e for e in m.audit_actions() if e["action"] == "addon.refused"][0]["details"]
    assert ev["reason_code"] == "key_unknown" and ev["name"] == NAME and ev["when"] == "install"
    assert cli(m, "addon", "install", "nothing", "--from-file", str(tar)) == 2
    assert not folder(m).exists()


def test_a_package_for_another_version_than_the_installed_one_is_refused(m, capsys):
    tar, sig, _ = make_addon(m, "5.47.0")
    assert cli(m, "addon", "install", NAME, "--from-file", str(tar)) == 2
    assert [e for e in m.audit_actions() if e["action"] == "addon.refused"][0]["details"]["reason_code"] in ("name_mismatch", "version_mismatch")


# ---------------------------------------------------------------------------------------------------------------------
# an upgrade carries the add-on along; a rollback needs nothing; a package that cannot be had stops the upgrade first
# ---------------------------------------------------------------------------------------------------------------------
def release_listing(tar, sig, name=NAME):
    return {"addons": {name: {"file": tar.name, "sha256": hashlib.sha256(tar.read_bytes()).hexdigest(), "files": 3}}}


def put_addon_artifacts(m, tar, sig):
    art = m.data / "upgrade" / "artifacts"
    art.mkdir(parents=True, exist_ok=True)
    for p in (tar, sig):
        (art / p.name).write_bytes(p.read_bytes())


def prepare(m, version, with_listing=True, package_version=None, **kw):
    a_tar, a_sig, _ = make_addon(m, package_version or version)
    over = release_listing(a_tar, a_sig) if with_listing else {}
    m.build_release(version, manifest_over=over, **kw)
    m.host.schema_on_start[version] = 10
    return a_tar, a_sig


def apply(m, version, capsys=None):
    tar = m.releases_dir / f"ocw-{version}.tar.gz"
    assert cli(m, "stage", str(tar)) == 0
    return cli(m, "apply", version, "--confirm-text", version)


def test_an_upgrade_installs_the_next_versions_add_on_before_it_switches_and_keeps_the_old_one(m, capsys):
    old_tar, old_sig, _ = make_addon(m, "5.46.0")
    install(m, old_tar, old_sig)
    a_tar, a_sig = prepare(m, "5.47.0")
    put_addon_artifacts(m, a_tar, a_sig)
    assert apply(m, "5.47.0") == 0, capsys.readouterr().out
    assert folder(m, "5.47.0").is_dir() and (folder(m, "5.47.0") / ".signed" / a_tar.name).exists()
    state = m.read_state()
    assert state["result"] == "completed"
    # the older folder is still there (a rollback to 5.46.0 finds it, and it is pruned only with its release)
    assert folder(m, "5.46.0").is_dir()


def test_a_rollback_leaves_the_previous_versions_add_on_in_place(m, capsys):
    old_tar, old_sig, _ = make_addon(m, "5.46.0")
    install(m, old_tar, old_sig)
    a_tar, a_sig = prepare(m, "5.47.0")
    put_addon_artifacts(m, a_tar, a_sig)
    m.host.unhealthy_versions.add("5.47.0")
    assert apply(m, "5.47.0") == 3
    assert os.readlink(m.opt / "current") == "releases/5.46.0"
    assert folder(m, "5.46.0").is_dir() and (folder(m, "5.46.0") / "ocw_addon_folder_builder" / "__init__.py").exists()


def test_an_upgrade_without_the_package_for_an_installed_add_on_is_refused_and_nothing_changes(m, capsys):
    old_tar, old_sig, _ = make_addon(m, "5.46.0")
    install(m, old_tar, old_sig)
    prepare(m, "5.47.0")                       # the release lists the package, but it was never fetched
    rc = apply(m, "5.47.0")
    out = capsys.readouterr()
    assert rc == 2 and "addon_unavailable" in (out.out + out.err) + json.dumps(m.read_state()), (out.out, out.err)
    assert os.readlink(m.opt / "current") == "releases/5.46.0" and not folder(m, "5.47.0").exists()
    state = m.read_state()
    assert state["reason_code"] == "addon_unavailable" and "addon uninstall" in state["next_step"]


def test_a_release_that_does_not_list_the_add_on_is_refused_too(m, capsys):
    old_tar, old_sig, _ = make_addon(m, "5.46.0")
    install(m, old_tar, old_sig)
    a_tar, a_sig = prepare(m, "5.47.0", with_listing=False)
    put_addon_artifacts(m, a_tar, a_sig)
    assert apply(m, "5.47.0") == 2
    assert m.read_state()["reason_code"] == "addon_unavailable" and not folder(m, "5.47.0").exists()


def test_a_package_the_signed_release_does_not_list_by_hash_is_refused(m, capsys):
    old_tar, old_sig, _ = make_addon(m, "5.46.0")
    install(m, old_tar, old_sig)
    a_tar, a_sig = prepare(m, "5.47.0")
    other_tar, other_sig, _ = make_addon(m, "5.47.0", extra={"ocw_addon_folder_builder/more.py": b"y = 1\n"}, out=m.root / "other")
    put_addon_artifacts(m, other_tar, other_sig)          # genuine, signed, right version, but not the one the release lists
    assert apply(m, "5.47.0") == 2
    assert m.read_state()["reason_code"] == "hash_mismatch" and not folder(m, "5.47.0").exists()


def test_an_install_without_an_add_on_upgrades_as_before(m, capsys):
    m.build_release("5.47.0")
    m.host.schema_on_start["5.47.0"] = 10
    assert apply(m, "5.47.0") == 0
    assert not (m.opt / "addons").exists()


def test_old_add_on_folders_go_with_their_release(m):
    for v in ("5.40.0", "5.46.0"):
        tar, sig, _ = make_addon(m, v)
        ocw_addon.install_from_files(str(m.opt), trust(m), NAME, str(tar), str(sig), v)
    removed = ocw_addon.prune_old_versions(str(m.opt), {"5.46.0"})
    assert removed == [(NAME, "5.40.0")] and folder(m, "5.46.0").is_dir() and not folder(m, "5.40.0").exists()


def test_the_wrapper_and_installer_know_the_command():
    import ocw_cli
    assert "ocw-updater addon" in ocw_cli.USAGE and 'cli "$@"' in (REPO / "server" / "ocw-updater.sh").read_text()   # 5.65.0: the command forwards everything
    assert 'OCW_INSTALL_SH_REQUIRED_SINCE="5.67.0"' in (REPO / "server" / "install.sh").read_text()


def test_the_next_step_the_updater_names_for_a_missing_package_is_a_real_command(m):
    from ocw_activate import REASON_TEXT
    assert "sudo ocw-updater addon uninstall" in REASON_TEXT["addon_unavailable"][1]
    assert ocw_cli.build_parser().parse_args(["addon", "uninstall", NAME]).addon_cmd == "uninstall"


def _turned_off(m):
    return [e for e in m.audit_actions() if e["action"] == "addon.uninstalled"][-1]["details"]["turned_off"]


def test_uninstall_turns_the_setting_off_for_the_application_and_says_the_service_notices(m, capsys):
    tar, sig, _ = make_addon(m, "5.46.0")
    install(m, tar, sig)
    (m.data / "addons_state.json").write_text(json.dumps({"enabled": {NAME: True}, "history": []}))
    assert cli(m, "addon", "uninstall", NAME, "--confirm-text", NAME) == 0
    assert "notices the folder is gone on its next request" in capsys.readouterr().out
    assert json.loads((m.data / "addons_state.json").read_text())["enabled"] == {}
    assert _turned_off(m) == "ok"


def test_mark_disabled_with_no_file_or_nothing_on_changes_nothing(m):
    assert ocw_addon.mark_disabled(str(m.data), NAME) == "ok"
    (m.data / "addons_state.json").write_text(json.dumps({"enabled": {}}))
    assert ocw_addon.mark_disabled(str(m.data), NAME) == "ok"
    assert not [p for p in m.data.iterdir() if "tmp" in p.name]


def test_a_link_in_the_settings_files_place_is_refused_and_not_followed(m, tmp_path):
    target = tmp_path / "victim"
    target.write_text(json.dumps({"enabled": {NAME: True}}))
    (m.data / "addons_state.json").symlink_to(target)
    assert ocw_addon.mark_disabled(str(m.data), NAME) == "refused_link"
    assert json.loads(target.read_text()) == {"enabled": {NAME: True}}


def test_a_settings_file_that_is_not_a_plain_file_is_refused(m):
    (m.data / "addons_state.json").mkdir()
    assert ocw_addon.mark_disabled(str(m.data), NAME) == "refused_link"
    os.rmdir(m.data / "addons_state.json")
    os.mkfifo(m.data / "addons_state.json")
    assert ocw_addon.mark_disabled(str(m.data), NAME) == "refused_link"          # (a pipe never blocks the command)


def test_a_data_folder_that_is_itself_a_link_is_refused(m, tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    (real / "addons_state.json").write_text(json.dumps({"enabled": {NAME: True}}))
    link = tmp_path / "datalink"
    link.symlink_to(real)
    assert ocw_addon.mark_disabled(str(link), NAME) == "refused_link"
    assert json.loads((real / "addons_state.json").read_text())["enabled"] == {NAME: True}


@pytest.mark.parametrize("body", [b"not json", b"[1,2]", b'{"enabled": 5}', b'{"enabled": [1]}', b"\xff\xfe", b"[" * 100000, b'{"enabled": ' + b"[" * 100000])
def test_hostile_settings_are_invalid_json_and_never_raise(m, body):
    (m.data / "addons_state.json").write_bytes(body)
    assert ocw_addon.mark_disabled(str(m.data), NAME) == "invalid_json"
    assert (m.data / "addons_state.json").read_bytes() == body


def test_uninstall_still_removes_the_files_and_always_audits_when_the_settings_are_hostile(m, capsys):
    tar, sig, _ = make_addon(m, "5.46.0")
    install(m, tar, sig)
    (m.data / "addons_state.json").write_bytes(b'{"enabled": ' + b"[" * 100000)
    assert cli(m, "addon", "uninstall", NAME, "--confirm-text", NAME) == 0
    assert not ocw_addon.installed_versions(m.opt, NAME)
    assert _turned_off(m) == "invalid_json"


def test_uninstall_audits_even_when_the_turn_off_blows_up(m, monkeypatch):
    tar, sig, _ = make_addon(m, "5.46.0")
    install(m, tar, sig)
    monkeypatch.setattr(ocw_addon, "mark_disabled", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    assert cli(m, "addon", "uninstall", NAME, "--confirm-text", NAME) == 0
    assert not ocw_addon.installed_versions(m.opt, NAME)
    assert _turned_off(m) == "error"


def test_swapping_the_temp_file_for_a_link_cannot_make_root_change_anything_else(m, tmp_path, monkeypatch):
    """The application's account plants a link where the temp file will be, as late as it can (just before the owner is set). Root must
    neither follow it nor change the owner or mode of what it points at."""
    victim = tmp_path / "root-owned-file"
    victim.write_text("x")
    victim.chmod(0o600)
    before = os.stat(victim)
    (m.data / "addons_state.json").write_text(json.dumps({"enabled": {NAME: True}}))
    real_fchown, calls = os.fchown, []

    def swap_then_chown(fd, u, g):
        calls.append(fd)
        for p in m.data.iterdir():                                  # the swap: delete the temp file, put a link under its name
            if p.name.startswith(".addons_state.json.tmp-"):
                p.unlink()
                p.symlink_to(victim)
        return real_fchown(fd, u, g)
    monkeypatch.setattr(os, "fchown", swap_then_chown)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    me = os.getuid()
    result = ocw_addon.mark_disabled(str(m.data), NAME, me, os.getgid())
    after = os.stat(victim)
    assert calls and (after.st_uid, after.st_mode, victim.read_text()) == (before.st_uid, before.st_mode, "x")
    assert result == "error"                                       # the swap is noticed: nothing is put in place, nothing else is touched
    assert not any(p.is_symlink() for p in m.data.iterdir() if p.name == "addons_state.json")
    assert json.loads((m.data / "addons_state.json").read_text())["enabled"] == {NAME: True}


def test_a_temp_name_taken_by_a_link_is_never_followed(m, tmp_path, monkeypatch):
    victim = tmp_path / "victim2"
    victim.write_text("keep")
    (m.data / "addons_state.json").write_text(json.dumps({"enabled": {NAME: True}}))
    monkeypatch.setattr(ocw_addon.secrets, "token_hex", lambda n: "00")
    (m.data / f".addons_state.json.tmp-{os.getpid()}-00").symlink_to(victim)
    assert ocw_addon.mark_disabled(str(m.data), NAME) == "error"   # O_EXCL: the name is taken, nothing is written through it
    assert victim.read_text() == "keep"


def test_a_hard_link_to_someone_elses_file_is_refused(m, tmp_path):
    """A file with a second hard link (the application account linked a root file in as its settings file) is refused, and so is a file
    owned by anyone but the application; nothing is written and the file is untouched."""
    secret = tmp_path / "root-data.json"
    secret.write_text(json.dumps({"enabled": {NAME: True}, "secret": "x"}))
    os.link(secret, m.data / "addons_state.json")
    assert ocw_addon.mark_disabled(str(m.data), NAME, os.getuid(), os.getgid()) == "refused_link"
    assert json.loads(secret.read_text())["secret"] == "x" and not [p for p in m.data.iterdir() if "tmp" in p.name]
    (m.data / "addons_state.json").unlink()
    secret.unlink()
    (m.data / "addons_state.json").write_text(json.dumps({"enabled": {NAME: True}}))
    assert ocw_addon.mark_disabled(str(m.data), NAME, os.getuid() + 1, os.getgid()) == "refused_link"        # wrong owner
    assert json.loads((m.data / "addons_state.json").read_text())["enabled"] == {NAME: True}
    assert ocw_addon.mark_disabled(str(m.data), NAME, os.getuid(), os.getgid()) == "ok"                      # the right owner works
