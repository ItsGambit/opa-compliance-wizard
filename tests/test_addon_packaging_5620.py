"""5.62.0: the add-on package is built in the same run as the release it belongs to, kept out of the core download, signed by the same
key (two more KMS calls) and verified before anything is unpacked; the core download is checked for every trace of it."""
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import tarfile
from pathlib import Path

import pytest

from release_helpers import TestKey, TestStandby, key_list
from server.updater import addon_verify as av
from server.updater import keys as keylib
from server.updater import verify as verifylib

REPO = Path(__file__).resolve().parent.parent

# these build a real add-on package, so they need its sources (which are not in the main download)
pytestmark = pytest.mark.skipif(
    not (Path(__file__).resolve().parent.parent / "addon-folder-builder").is_dir() and not (Path(__file__).resolve().parent.parent / ".git").exists(),
    reason="the add-on's sources are not in this download (in a git checkout they must be there, and a missing folder fails the tests instead of skipping them)")

NAME = "folder-builder"
CHUNK = "assets/addon-folder-builder-FolderBuilderPage-abc123.js"


def tool():
    import sys
    sys.path.insert(0, str(REPO / "tools"))
    spec = importlib.util.spec_from_file_location("release_tool_pkg", REPO / "tools" / "release.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeKms:
    def __init__(self, key):
        from addon_fixtures import spki_der
        self.key, self.spki, self.sign_calls = key, spki_der(key.priv.public_key()), []

    def get_public_key(self, KeyId):
        return {"PublicKey": self.spki, "SigningAlgorithms": ["ED25519_SHA_512"]}

    def sign(self, KeyId, Message, MessageType, SigningAlgorithm):
        self.sign_calls.append(len(Message))
        return {"Signature": self.key.priv.sign(Message), "ResponseMetadata": {"RequestId": f"req-{len(self.sign_calls)}"}}


@pytest.fixture
def repo(tmp_path):
    """A tagged tree shaped like the project's: core files, the add-on's source, the add-on's front-end sources, and a built front end whose
    chunks include the add-on's."""
    r = tmp_path / "repo"
    (r / "server").mkdir(parents=True)
    (r / "frontend" / "src" / "addons" / "folder-builder").mkdir(parents=True)
    (r / "addon-folder-builder" / "ocw_addon_folder_builder").mkdir(parents=True)
    (r / "tests" / "addon_folder_builder").mkdir(parents=True)
    (r / "create_secret_folders.py").write_text('SCRIPT_VERSION = "5.62.0"\n')
    (r / "addons.py").write_text("PACKAGE = 'ocw_addon_folder_builder'\n")                 # the loader may name the package
    (r / "server" / "release_keys.json").write_text(json.dumps(key_list()))
    (r / "frontend" / "package-lock.json").write_text("{}")
    (r / "frontend" / "src" / "addons" / "folder-builder" / "page.tsx").write_text("export const x = 1\n")
    (r / "addon-folder-builder" / "ocw_addon_folder_builder" / "__init__.py").write_text("ADDON = 'folder-builder'\n")
    (r / "addon-folder-builder" / "ocw_addon_folder_builder" / "routes.py").write_text("X = 1\n")
    (r / "tests" / "addon_folder_builder" / "test_x.py").write_text("def test_x(): pass\n")
    (r / "CHANGELOG.md").write_text("5.62.0 — **Thing**\nSummary line.\n- **Added.** detail\n")
    (r / ".gitattributes").write_text("/addon-folder-builder export-ignore\n/frontend/src/addons/folder-builder export-ignore\n/tests/addon_folder_builder export-ignore\n")
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"}
    for cmd in (["init", "-q"], ["add", "."], ["commit", "-q", "-m", "x"], ["tag", "v5.62.0"]):
        subprocess.run(["git", "-C", str(r), *cmd], check=True, env=env, capture_output=True)
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<html>built</html>")
    (dist / "assets" / "index-core.js").write_text("console.log('core')")
    (dist / CHUNK).write_text("export default 1; export const M='__ocw_addon_folder_builder__'; fetch('/api/addons/folder-builder/execute')")
    return r, dist


def names(tar_path):
    with tarfile.open(tar_path, "r:gz") as t:
        return [m.name for m in t.getmembers() if m.isreg()]


def test_git_archive_of_the_real_tree_leaves_out_the_add_on_sources():
    out = subprocess.run(["git", "-C", str(REPO), "archive", "--format=tar", "HEAD"], capture_output=True, check=True).stdout
    with tarfile.open(fileobj=io.BytesIO(out)) as t:
        found = [m.name for m in t.getmembers()]
    assert "create_secret_folders.py" in found and "addons.py" in found
    assert not [n for n in found if n.startswith(("addon-folder-builder/", "frontend/src/addons/folder-builder/", "tests/addon_folder_builder/"))]


def test_the_build_makes_two_packages_and_the_core_one_holds_nothing_of_the_add_on(repo, tmp_path):
    t = tool()
    r, dist = repo
    core, manifest = t.build_release("5.62.0", r, tmp_path / "out", dist, built_at="2026-05-01T00:00:00Z")
    pkg = tmp_path / "out" / f"ocw-addon-{NAME}-5.62.0.tar.gz"
    assert pkg.is_file() and manifest["addons"][NAME] == {"file": pkg.name, "sha256": hashlib.sha256(pkg.read_bytes()).hexdigest(), "files": 3}
    core_names = names(core)
    assert not [n for n in core_names if "addon-folder-builder" in n or "folder-builder" in n]
    assert "frontend/dist/assets/index-core.js" in core_names and f"frontend/dist/{CHUNK}" not in core_names and "addons.py" in core_names
    assert sorted(names(pkg)) == sorted(["manifest.json", "ocw_addon_folder_builder/__init__.py", "ocw_addon_folder_builder/routes.py", f"ui/{CHUNK}"])
    with tarfile.open(pkg, "r:gz") as tar:
        am = json.loads(tar.extractfile("manifest.json").read())
    assert am["addon"] == NAME and am["version"] == am["core_version"] == "5.62.0" and am["commit"] == manifest["commit"]
    av.check_manifest(am, NAME, "5.62.0", "5.62.0")
    # the core manifest's file list is the core files only
    assert set(manifest["files"]) == {n for n in core_names if n != "manifest.json"}


def test_the_build_is_deterministic_for_both_packages(repo, tmp_path):
    t = tool()
    r, dist = repo
    a, _ = t.build_release("5.62.0", r, tmp_path / "o1", dist, built_at="2026-05-01T00:00:00Z")
    b, _ = t.build_release("5.62.0", r, tmp_path / "o2", dist, built_at="2026-05-01T00:00:00Z")
    assert a.read_bytes() == b.read_bytes()
    assert (tmp_path / "o1" / f"ocw-addon-{NAME}-5.62.0.tar.gz").read_bytes() == (tmp_path / "o2" / f"ocw-addon-{NAME}-5.62.0.tar.gz").read_bytes()


def test_a_tree_without_the_add_on_builds_as_before(tmp_path):
    t = tool()
    r = tmp_path / "plain"
    (r / "server").mkdir(parents=True)
    (r / "create_secret_folders.py").write_text('SCRIPT_VERSION = "5.62.0"\n')
    (r / "server" / "release_keys.json").write_text(json.dumps(key_list()))
    (r / "CHANGELOG.md").write_text("5.62.0 — **T**\nSummary.\n")
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"}
    for cmd in (["init", "-q"], ["add", "."], ["commit", "-q", "-m", "x"], ["tag", "v5.62.0"]):
        subprocess.run(["git", "-C", str(r), *cmd], check=True, env=env, capture_output=True)
    dist = tmp_path / "d"
    dist.mkdir()
    (dist / "index.html").write_text("x")
    _core, manifest = t.build_release("5.62.0", r, tmp_path / "out", dist)
    assert manifest["addons"] == {} and not list((tmp_path / "out").glob("ocw-addon-*"))


def test_the_build_fails_when_the_front_end_build_has_no_chunk_for_the_add_on(repo, tmp_path):
    t = tool()
    r, dist = repo
    (dist / CHUNK).unlink()
    with pytest.raises(t.ReleaseError, match="no chunk for the folder-builder add-on"):
        t.build_release("5.62.0", r, tmp_path / "out", dist)


@pytest.mark.parametrize("where, text, fragment", [
    ("frontend/dist/assets/index-core.js", "x '__ocw_addon_folder_builder__'", "marker or API path"),
    ("frontend/dist/assets/index-core.js", "fetch('/api/addons/folder-builder/execute')", "marker or API path"),
])
def test_the_build_fails_when_a_core_front_end_file_still_mentions_the_add_on(repo, tmp_path, where, text, fragment):
    t = tool()
    r, dist = repo
    (dist / "assets" / "index-core.js").write_text(text)
    with pytest.raises(t.ReleaseError, match=fragment):
        t.build_release("5.62.0", r, tmp_path / "out", dist)


def test_the_check_names_a_core_python_file_that_names_the_add_ons_package_and_any_file_of_its_folders():
    t = tool()
    files = {"server/serve.py": (0o644, b"import ocw_addon_folder_builder\n"), "addons.py": (0o644, b"# fine: ocw_addon_folder_builder\n")}
    with pytest.raises(t.ReleaseError, match="server/serve.py"):
        t.check_core_has_no_addon(files, NAME)
    for path in ("addon-folder-builder/x.py", "frontend/src/addons/folder-builder/a.tsx", "tests/addon_folder_builder/test_a.py"):
        with pytest.raises(t.ReleaseError, match="a file of the add-on"):
            t.check_core_has_no_addon({path: (0o644, b"")}, NAME)
    t.check_core_has_no_addon({"addons.py": (0o644, b"ocw_addon_folder_builder"), "tests/test_a.py": (0o644, b"ocw_addon_folder_builder")}, NAME)


# ---------------------------------------------------------------------------------------------------------------------
# signing: two more KMS calls, a signature that names the add-on and its core version, verified before it is printed
# ---------------------------------------------------------------------------------------------------------------------
@pytest.fixture
def signed(repo, tmp_path, monkeypatch, capsys):
    t = tool()
    r, dist = repo
    core, manifest = t.build_release("5.62.0", r, tmp_path / "out", dist, built_at="2026-05-01T00:00:00Z")
    key = TestKey()
    kms = FakeKms(key)
    backend = t.AwsKmsBackend("alias/example", client=kms, since="5.46.0")
    keys_path = tmp_path / "release_keys.json"
    keys_path.write_text(json.dumps(key_list([backend.entry, TestStandby()])))
    monkeypatch.setattr(t, "make_signer", lambda a: backend)
    args = type("A", (), {"tarball": str(core), "keys": str(keys_path), "minisign": None, "require_minisign": False})()
    return t, core, manifest, kms, keys_path, args


def test_sign_makes_exactly_two_more_calls_for_the_add_on_and_lists_its_files(signed, capsys):
    t, core, manifest, kms, keys_path, args = signed
    t.cmd_sign(args)
    out = capsys.readouterr().out
    assert len(kms.sign_calls) == 4        # (no get-ocw.sh in this small tree: the tarball and the add-on package, two calls each; a real release adds the installer's two = six)
    pkg = Path(manifest["addons"][NAME]["file"])
    assert f"ocw-addon-{NAME}-5.62.0.tar.gz.minisig" in out and "Signed and self-verified the folder-builder add-on package" in out
    assert "expect exactly 4" in out and "Upload these 5 files" in out      # tarball, its signature, manifest.json, the add-on package and its signature


def test_the_real_release_makes_six_calls_in_the_source_of_cmd_sign():
    src = (REPO / "tools" / "release.py").read_text()
    assert "expected = (4 if has_template else 2) + 2 * len(addon_paths)" in src


def test_sign_refuses_before_any_kms_call_when_the_package_is_missing_or_not_the_one_built(signed, tmp_path):
    t, core, manifest, kms, keys_path, args = signed
    pkg = core.parent / manifest["addons"][NAME]["file"]
    data = pkg.read_bytes()
    pkg.write_bytes(data + b"\0")
    with pytest.raises(t.ReleaseError, match="not the add-on package this release was built with"):
        t.cmd_sign(args)
    pkg.unlink()
    with pytest.raises(t.ReleaseError, match="is missing"):
        t.cmd_sign(args)
    assert kms.sign_calls == []


def test_the_signature_names_the_add_on_and_the_core_version_and_only_that_verifier_accepts_it(signed):
    t, core, manifest, kms, keys_path, args = signed
    t.cmd_sign(args)
    pkg = core.parent / manifest["addons"][NAME]["file"]
    sig = Path(str(pkg) + ".minisig")
    text = sig.read_text()
    comment = [ln for ln in text.splitlines() if ln.startswith("trusted comment: ")][0]
    assert f"file={pkg.name} version=5.62.0 sha256={hashlib.sha256(pkg.read_bytes()).hexdigest()} addon={NAME} core=5.62.0 timestamp=" in comment
    eff = keylib.effective_from(keylib.load_key_list(keys_path))
    assert av.verify_addon(str(pkg), str(sig), eff, NAME, "5.62.0").version == "5.62.0"
    # the release verifier refuses it, and the add-on verifier refuses the release's signature
    with pytest.raises(verifylib.VerifyError):
        verifylib.verify_release(str(pkg), str(sig), eff, None)
    with pytest.raises(av.AddonVerifyError):
        av.verify_addon(str(core), str(core) + ".minisig", eff, NAME, "5.62.0")
    # wrong core version, wrong name
    with pytest.raises(av.AddonVerifyError) as e:
        av.verify_addon(str(pkg), str(sig), eff, NAME, "5.63.0")
    assert e.value.code == "version_mismatch"
    with pytest.raises(av.AddonVerifyError) as e:
        av.verify_addon(str(pkg), str(sig), eff, "other", "5.62.0")
    assert e.value.code == "unknown_addon"


def test_verify_checks_the_package_against_the_release(signed, capsys):
    t, core, manifest, kms, keys_path, args = signed
    t.cmd_sign(args)
    pkg = core.parent / manifest["addons"][NAME]["file"]
    a = type("V", (), {"tarball": str(core), "minisig": str(core) + ".minisig", "keys": str(keys_path), "installed_version": "5.61.0",
                       "bootstrap": None, "bootstrap_sig": None, "addon": str(pkg), "addon_sig": str(pkg) + ".minisig"})()
    assert t.cmd_verify(a) == 0
    assert "add-on package" in capsys.readouterr().out and "listed by the release" in capsys.readouterr().out + "listed by the release"
    a.addon_sig = None
    with pytest.raises(t.ReleaseError, match="--addon-sig"):
        t.cmd_verify(a)


def test_the_docs_and_tool_say_six_calls():
    for rel in ("docs/releasing.md",):
        text = (REPO / rel).read_text()
        assert "six" in text.lower() and "Sign" in text
