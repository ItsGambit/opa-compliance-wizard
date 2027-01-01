"""Shared pytest fixtures for this repo's flat-script test suite.

No test anywhere in this suite may touch the REAL environments.json,
audit_store.db, or OS keychain -- those hold live credentials
(base_domain/team_name/key_id for a developer's own real environments)
and real tenant data. Every fixture below exists specifically to redirect this
project's module-level, hardcoded file paths and OS-keyring calls to
disposable per-test substitutes.
"""
import os
import sys
import threading
from pathlib import Path

import pytest

pytest_plugins = ["addon_pytest"]   # 5.62.0: fixtures for the Folder Builder add-on's tests (tests/addon_pytest.py)

sys.path.insert(0, str(Path(__file__).resolve().parent))
# 5.62.0: the Folder Builder add-on's source (it is not part of core; the unit tests of its pieces import it from here, the tests of the
# loader install a signed build of it instead -- see tests/addon_fixtures.py).
sys.path.insert(0, str(Path(__file__).resolve().parent / "addon-folder-builder"))
sys.path.insert(0, str(Path(__file__).resolve().parent / "tests"))   # (for the addon_pytest plugin below)

# TEST-07 (external review, 2026-10-05): the suite must not depend on the
# developer's own environment. A repo-root .env (documented for CLI use via
# .env.example) used to be re-read by create_secret_folders._load_dotenv on
# import, so DEPLOYMENT_MODE=hosted there turned unrelated tests red (or
# aborted collection). Both the .env file and the ambient shell variables
# the server reads at import time are neutralised BEFORE the engine is
# imported; subprocess tests inherit the opt-out via os.environ.
os.environ["OPA_WIZARD_SKIP_DOTENV"] = "1"
for _ambient in ("DEPLOYMENT_MODE", "NGINX_PROXY_SECRET", "EXTRA_ALLOWED_ORIGINS",
                 "INTERNAL_API_SHARED_SECRET", "OPA_AUDIT_DB_PATH"):
    os.environ.pop(_ambient, None)

import create_secret_folders as engine  # noqa: E402


@pytest.fixture
def tmp_environments_file(tmp_path, monkeypatch):
    """Redirects environments.json to a disposable temp file so no test
    can ever read or write the real one (which holds live real
    environments' credentials metadata)."""
    path = tmp_path / "environments.json"
    monkeypatch.setattr(engine, "_environments_file_path", lambda: str(path))
    return path


@pytest.fixture
def fake_keyring(monkeypatch):
    """Replaces keyring_set/keyring_get/keyring_delete with an in-memory
    dict -- no test may write to the real OS keychain (Windows Credential
    Manager on this machine), which keyring_set would otherwise do for
    real on every upsert_environment call."""
    store = {}

    def _set(storage_name, field, value):
        store[(storage_name, field)] = value

    def _get(storage_name, field):
        return store.get((storage_name, field))

    def _delete(storage_name, field):
        store.pop((storage_name, field), None)

    monkeypatch.setattr(engine, "keyring_set", _set)
    monkeypatch.setattr(engine, "keyring_get", _get)
    monkeypatch.setattr(engine, "keyring_delete", _delete)
    return store


@pytest.fixture
def tmp_audit_log(tmp_path, monkeypatch):
    """Redirects audit_log.jsonl (create_secret_folders.log_audit_event's
    append-only file) to a disposable temp path -- never let a test
    append to the real one."""
    path = tmp_path / "audit_log.jsonl"
    monkeypatch.setattr(engine, "_audit_log_path", lambda: str(path))
    return path


@pytest.fixture
def tmp_audit_store(tmp_path, monkeypatch):
    """Redirects audit_store.db to a disposable temp file. audit_store's
    _get_connection() has no path-override parameter -- it always calls
    _audit_db_path() directly -- so the path FUNCTION itself must be
    monkeypatched, not a constant.

    Also redirects environments.json to a disposable temp file -- a REAL
    incident, 2026-10-01: a test called audit_store.init_db() (which also
    calls migrate_legacy_environments_json(), reading AND DELETING
    environments.json) with only this fixture applied, not
    tmp_environments_file -- the migration ran against this machine's
    REAL environments.json and deleted it (recovered; see
    tests/test_sync_watermark.py's docstring for the full account). Any
    test using tmp_audit_store now gets this redirect automatically too,
    so forgetting tmp_environments_file can no longer touch the real
    file -- redirecting unconditionally is harmless for tests that never
    call init_db() at all."""
    import audit_store

    path = tmp_path / "audit_store.db"
    monkeypatch.setattr(audit_store, "_audit_db_path", lambda: str(path))
    # Each test gets a fresh thread-local connection cache, since the real
    # one is keyed by threading.local() and would otherwise carry a stale
    # connection (to a PRIOR test's temp db) into this test if the same
    # worker thread ran both. LNCH-07: set through monkeypatch so the
    # original cache comes back at teardown, and this test's connection is
    # closed -- a later test that forgets the fixture then reaches the real
    # path function (and its own guard) instead of silently reusing this
    # test's temp database.
    local = threading.local()
    monkeypatch.setattr(audit_store, "_thread_local", local)

    env_path = tmp_path / "environments.json"
    monkeypatch.setattr(engine, "_environments_file_path", lambda: str(env_path))
    banner_path = tmp_path / "banner_config.json"
    monkeypatch.setattr(engine, "_banner_config_path", lambda: str(banner_path))

    yield path
    conn = getattr(local, "conn", None)
    if conn is not None:
        conn.close()
        local.conn = None


@pytest.fixture(autouse=True)
def root_like_umask():
    """Every test runs with umask 022, the umask of root, which is what the root-owned updater and installer run
    under in production and in CI. The updater's tree check refuses group-writable files, so under a developer's
    own umask 002 (the Debian default for a user) it would refuse trees the tests build. umask is per process, and
    each xdist worker is its own process, so this does not leak between workers; it is put back after each test."""
    old = os.umask(0o022)
    try:
        yield
    finally:
        os.umask(old)


@pytest.fixture(autouse=True)
def never_open_the_real_audit_store(request, monkeypatch):
    """LNCH-07: a test that reaches audit_store without tmp_audit_store
    fails loudly instead of opening the developer's real audit_store.db (or
    a previous test's cached temp one). tmp_audit_store overrides this; a
    test of the path function itself opts out with
    @pytest.mark.real_audit_db_path (it never opens the database)."""
    import audit_store

    if request.node.get_closest_marker("real_audit_db_path"):
        return

    def _refuse():
        raise RuntimeError("this test opened audit_store.db without the tmp_audit_store fixture")

    monkeypatch.setattr(audit_store, "_audit_db_path", _refuse)
    monkeypatch.setattr(audit_store, "_thread_local", threading.local())


@pytest.fixture(autouse=True)
def never_write_state_into_the_checkout(tmp_path_factory, monkeypatch):
    """CR2 review (CRA-1): with no OPA_DATA_DIR the engine keeps its data files next to the code, so a test that reached the backup state
    wrote backup-app-state.json and backup-state.json into the repository root, and they were committed. Every test now gets its own data
    folder unless it sets one (tests/test_no_runtime_state_in_checkout_5720.py runs a scratch test-run to hold this)."""
    if not os.environ.get("OPA_DATA_DIR"):
        folder = str(tmp_path_factory.mktemp("data"))
        real = engine._data_dir
        monkeypatch.setattr(engine, "_data_dir", lambda: real() if os.environ.get("OPA_DATA_DIR") else folder)     # a test that sets the env gets it; the env stays unset: serve._csv_dir() still means PROJECT_ROOT here


@pytest.fixture(autouse=True)
def never_write_the_real_audit_log(tmp_path, monkeypatch):
    """Every test writes audit_log.jsonl to its own temp dir unless it asks
    for tmp_audit_log (which points at the same place). Found by the 5.40.3
    review: tests that used tmp_audit_store without tmp_audit_log appended
    `evidence_chain.sealed` entries (and others) to the developer's REAL
    repo-root audit_log.jsonl on every run."""
    path = tmp_path / "audit_log.jsonl"
    monkeypatch.setattr(engine, "_audit_log_path", lambda: str(path))
    return path


@pytest.fixture(autouse=True)
def no_log_scrub_state_between_tests():
    """The structured log's scrub keeps process-wide sets that only ever grow in production: tenant values (an environment's team or host
    names the engine saw) and secret values (read from or written to the keyring). A test that registers one (a team name like "older")
    would then change what a later test's log line looks like, in whatever order the suite runs: a path root's marker was cut by a tenant
    word in another test's name (found by the random-order job, seed 894112512; leaked by test_review_batch4_engine). Each test starts empty."""
    from server import ocwlog
    with ocwlog._TENANT_LOCK:
        ocwlog._TENANT_VALUES.clear()
    with engine._KNOWN_SECRET_LOCK:
        engine.KNOWN_SECRET_VALUES.clear()
    yield


@pytest.fixture(autouse=True)
def reset_serve_module_state(monkeypatch):
    """server/serve.py keeps several module-level mutable dicts
    (_sessions, _access_jobs, _sync_jobs) with zero built-in per-test
    isolation -- a test that imports server.serve and populates one of
    these would otherwise leak state into every later test in the same
    process. Only resets state IF server.serve has already been imported
    by an earlier fixture/test; importing it fresh here just to reset it
    would pull in its module-level env-var reads (NGINX_PROXY_SECRET,
    DEPLOYMENT_MODE, etc.) for tests that have nothing to do with it."""
    mod = sys.modules.get("server.serve")
    if mod is not None:
        with mod._sessions_lock:
            mod._sessions.clear()
        with mod._access_jobs_lock:
            mod._access_jobs.clear()
        with mod._sync_jobs_lock:
            mod._sync_jobs.clear()
        with mod._refresh_jobs_lock:
            mod._refresh_jobs.clear()
    yield
    mod = sys.modules.get("server.serve")
    if mod is not None:
        with mod._sessions_lock:
            mod._sessions.clear()
        with mod._access_jobs_lock:
            mod._access_jobs.clear()
        with mod._sync_jobs_lock:
            mod._sync_jobs.clear()
        with mod._refresh_jobs_lock:
            mod._refresh_jobs.clear()  # a refresh thread left behind by a test notices this and stops


@pytest.fixture(autouse=True)
def isolate_alerts(tmp_path):
    """5.59.0: the alert manager keeps its settings and state in the data directory and its two secrets in the credential
    store. Every test gets a manager on its own temp folder with an in-memory secret store and no sender, so no test can write
    alerts.json next to the code, reach the OS keychain or send anything."""
    from server import obs_alerts

    secrets = {}
    obs_alerts.install(obs_alerts.AlertManager(
        str(tmp_path / "alerts-data"), secret_get=secrets.get, secret_set=secrets.__setitem__,
        secret_delete=lambda name: secrets.pop(name, None), post_fn=lambda url, body: None, mail_fn=lambda *a: None))
    yield
    obs_alerts.install(None)


@pytest.fixture(autouse=True)
def reset_server_health_memory():
    """5.58.2/5.59.0: the in-memory error list and the growth detector are process-wide; a test that made the server fail on purpose
    (an archive that will not open, a full disk) must not leave a critical banner for the next test."""
    from server import error_tracker, obs_vendor, resource_monitor
    error_tracker.reset()
    resource_monitor.reset()
    obs_vendor.TRACKER.reset()
    yield
    error_tracker.reset()
    resource_monitor.reset()
    obs_vendor.TRACKER.reset()


@pytest.fixture(autouse=True)
def hermetic_disk_reading(monkeypatch):
    """5.59.0: the System health disk item reads the volume the test's data folder is on. A developer's laptop can have 5% free
    (APFS shares one container), which would turn every "all items ok" test critical. Every test sees a roomy volume unless it
    patches gauges.disk_reading itself (the disk tests do)."""
    from server import obs_gauges
    monkeypatch.setattr(obs_gauges, "disk_reading", lambda path: (500 * 1024 ** 3, 1000 * 1024 ** 3, 5_000_000, 10_000_000))


@pytest.fixture(autouse=True)
def isolate_update_check(tmp_path, monkeypatch):
    """5.46.0: the update check's state file, key-list overrides and switches
    live in the test's own temp dir -- no test may read or write the
    developer's real update_check.json / release_keys.local.json, make a
    network request, or inherit OPA_UPDATE_CHECK from the shell."""
    monkeypatch.setenv("OPA_UPDATE_STATE_PATH", str(tmp_path / "update_check.json"))
    monkeypatch.setenv("OPA_RELEASE_KEYS_LOCAL", str(tmp_path / "release_keys.local.json"))
    # 5.48.0: the in-app upgrade flow's own files and the updater's directory layout
    monkeypatch.setenv("OPA_UPGRADE_SCHEDULE_PATH", str(tmp_path / "upgrade_schedule.json"))
    monkeypatch.setenv("OPA_UPGRADE_PREVIEW_PATH", str(tmp_path / "upgrade_preview.json"))
    monkeypatch.setenv("OPA_UPGRADE_DIR", str(tmp_path / "upgrade-absent"))
    from server.updater import upgrade as _upgrade
    _upgrade._quiesce_until[0] = None
    for name in ("OPA_UPDATE_CHECK", "OPA_RELEASE_API_URL", "OPA_REVOCATION_URL_BASE", "OPA_RELEASE_BASE_URL", "OCW_OPT_DIR",
                 "OPA_UPDATE_CHANNEL", "OPA_RELEASE_LIST_URL"):
        monkeypatch.delenv(name, raising=False)


# Test files whose result depends on elapsed time (sleeps, deadlines, clocks, worker races). They carry the `timing` marker, which the
# nightly `flaky` recipe (tools/bt-recipes/flaky.toml) runs ten times in a row. A single test can also take @pytest.mark.timing itself.
TIMING_MODULES = frozenset({
    "test_refresh_job_5510", "test_access_map_5620_review", "test_evidence_package_routes_5530", "test_review_fixes_5590",
    "test_review_batch4_engine", "test_leak_guards_5582", "test_ocwlog_5590", "test_db_handles_5582", "test_updater_inbox_hardening",
    "test_two_owner_collision", "test_round3_5590", "test_okta_routes_5500", "test_sync_watermark",
    "test_hardening_5520", "test_archive_lock_guard", "test_review_batch2_engine", "test_obs_health_5590", "test_integration_5590",
})


def pytest_collection_modifyitems(config, items):
    """@pytest.mark.timing is added to the tests of TIMING_MODULES. @pytest.mark.needs_root: skipped with a reason when the run is not root."""
    for item in items:
        if os.path.splitext(os.path.basename(str(item.fspath)))[0] in TIMING_MODULES:
            item.add_marker(pytest.mark.timing)
        if item.get_closest_marker("perf") and not item.get_closest_marker("timeout"):
            item.add_marker(pytest.mark.timeout(0))                  # a perf test is slow on purpose: no ceiling
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return
    skip = pytest.mark.skip(reason="needs real root (a real chown to another account, say)")
    for item in items:
        if item.get_closest_marker("needs_root"):
            item.add_marker(skip)


@pytest.fixture(autouse=True)
def _fresh_storage_state(tmp_path):
    """5.69.0: the storage status is one object per process. Every test gets its own, in its own folder (never the code folder), that
    audits through the engine like the real one and never probes a real disk; tests of the status itself make their own."""
    from server import storage_status
    folder = tmp_path / "_storage_state"
    folder.mkdir()

    def audit(action, details, email=None, sub=None):
        engine.log_audit_event(email, sub, action, details)

    def quiet_env():
        return storage_status._load_detector().Env(sys_root=str(folder), run=lambda a, t: (None, ""), platform="linux", root=False)

    state = storage_status.StorageState(str(folder), lambda: {"data": str(folder)}, audit_fn=audit, env_factory=quiet_env, root_uid=None)
    storage_status.install(state)
    yield state
    state.stop()
    storage_status.install(None)


@pytest.fixture(autouse=True)
def _settle_history_derives(never_write_the_real_audit_log, never_write_state_into_the_checkout):
    """A Change history derive started in the background by one test (a refresh job, a rebuild route) must be finished before the next test starts: it would
    otherwise run against the NEXT test's archive (the path is patched per test, the environment id is the same constant) and add a marker version halfway
    through that test's own snapshots (tracker: test_change_history_wiring_p1, 2 == 1 on CI). Same cure as settle_background in test_refresh_job_5510.
    It asks for the two fixtures that redirect the audit log and the data folder so that they are torn down AFTER this wait: autouse fixtures are set up in name
    order, so without them this one was torn down last and a derive finishing in its wait wrote its audit line into the checkout (random-order mirror, 5.72.0)."""
    yield
    import sys
    import time
    serve = sys.modules.get("server.serve")
    if serve is None:
        return
    end = time.monotonic() + 15
    while getattr(serve, "_history_derives", None) and time.monotonic() < end:
        time.sleep(0.02)
    left = getattr(serve, "_history_derives", None)
    if left:
        stuck = sorted(str(x) for x in left)
        left.clear()                       # do not make every later test in this worker wait 15 s again
        pytest.fail("a Change history derive was still running 15 s after the test ended (environment ids: %s)" % ", ".join(stuck), pytrace=False)
