"""CR2 review (CRA-1): a test run wrote backup-app-state.json and backup-state.json into the repository root, they were committed and
shipped in the release. Two guards: (1) a scratch test-run of the tests that touch backup state leaves the checkout exactly as it was;
(2) release.py build refuses a tag whose tree holds runtime state files."""

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent


def _load_release():
    spec = importlib.util.spec_from_file_location("tool_release_state_guard", REPO / "tools" / "release.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _checkout_state():
    out = subprocess.run(["git", "-C", str(REPO), "status", "--porcelain", "--ignored", "--untracked-files=all"],
                         capture_output=True, text=True, check=True).stdout.splitlines()
    return sorted(ln for ln in out if "__pycache__" not in ln and ".pytest_cache" not in ln)


def _scratch_run_leaves_the_checkout_unchanged(*pytest_args):
    for leftover in ("audit_log.jsonl", ".audit_log.jsonl.lock"):        # ignored files an earlier leaky run left: without this the check sees no change when they already exist
        try:
            os.remove(REPO / leftover)
        except FileNotFoundError:
            pass
    before = _checkout_state()
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    env.pop("OPA_DATA_DIR", None)          # the case that wrote into the checkout: no data folder set
    proc = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-n", "0", *pytest_args],
                          cwd=REPO, env=env, capture_output=True, text=True, timeout=600)
    assert proc.returncode == 0, proc.stdout[-1500:]
    after = _checkout_state()
    assert after == before, f"the test run changed the checkout: {sorted(set(after) ^ set(before))}"


def test_a_scratch_run_of_the_backup_state_tests_leaves_the_checkout_unchanged():
    _scratch_run_leaves_the_checkout_unchanged("tests/test_http_authz_matrix.py", "-k", "backups", "tests/test_backup_routes_5720.py")


def test_a_scratch_run_of_a_rebuild_route_test_leaves_no_audit_log_in_the_checkout():
    """A rebuild route starts a background derive that writes its audit line; it must finish while the fixtures that redirect the audit log still hold
    (found by the random-order mirror: the guard above failed when it ran before the leaking test)."""
    _scratch_run_leaves_the_checkout_unchanged("tests/test_change_history_routes_p1.py::test_the_feature_never_builds_an_okta_or_opa_client")


@pytest.mark.parametrize("name", ["backup-app-state.json", "backup-state.json", "addons_state.json", "audit_log.jsonl", "banner_config.json",
                                  "access_control.json", "environments.json", "audit_store.db", "audit_store.db-wal", "some-new-state.json"])
def test_release_build_refuses_a_tree_with_runtime_state_at_the_root(name):
    tool = _load_release()
    files = {"create_secret_folders.py": (0o644, b"x"), name: (0o644, b"{}")}
    with pytest.raises(tool.ReleaseError) as exc:
        tool.check_no_runtime_state(files)
    assert name in str(exc.value)


def test_release_build_accepts_the_real_tree_names_and_folders_that_hold_state_named_files():
    tool = _load_release()
    tool.check_no_runtime_state({"create_secret_folders.py": (0o644, b"x"), "opa_access_state.py": (0o644, b"x"),
                                 "tests/fixtures/backup-state.json": (0o644, b"{}"), "server/backup.py": (0o644, b"x")})


def test_build_release_calls_the_guard_before_anything_is_built(monkeypatch, tmp_path):
    tool = _load_release()
    monkeypatch.setattr(tool, "_git", lambda *a, **k: "0" * 40)
    monkeypatch.setattr(tool, "_collect_tag_files", lambda repo, tag: {"backup-state.json": (0o644, b"{}")})
    with pytest.raises(tool.ReleaseError, match="backup-state.json"):
        tool.build_release("5.72.0", tmp_path, str(tmp_path / "out"), None, "5.0.0", 60)
