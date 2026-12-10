"""5.61.0 review fixes: one big app cannot sink the capture, one kind failing leaves the others, the step has its own time and
runs last, an unchanged read is not stored again, the capture can be turned off, every read of the page is audited, and the
report no longer sends what the page does not show. Every identity here is made up."""
import itertools
import json
from datetime import datetime, timedelta, timezone

import pytest

import audit_store
import create_secret_folders as engine
import okta_apps_policies as cap
import okta_links as ln
from test_okta_apps_policies_5610 import A_CRM, ENV, FakeOkta, P_APP, STAFF, U_ALEX, USERS, _err, _rule, ACCESS_ACTIONS  # noqa: F401
from test_refresh_job_5510 import rig  # noqa: F401  (the refresh rig fixture)
import test_refresh_job_5510 as rjt


def _many_direct(n, login_len=50):
    out = []
    for i in range(n):
        login = (f"user{i:05d}-" + "x" * login_len)[:login_len] + "@example.com"
        out.append({"id": f"00uBULK{i:012d}", "scope": "USER", "status": "ACTIVE", "syncState": "DISABLED",
                    "_embedded": {"user": {"id": f"00uBULK{i:012d}", "status": "ACTIVE",
                                           "profile": {"login": login, "email": login, "firstName": "First" + "a" * 12, "lastName": "Last" + "b" * 12}}}})
    return out


# -- H-2: one large app --------------------------------------------------------------------------------------------------
def test_an_app_with_a_thousand_direct_users_with_long_logins_fits_the_stores_item_limit(tmp_audit_store):
    audit_store.run_migrations()
    fake = FakeOkta()
    fake.app_users[A_CRM] = _many_direct(1000)
    result = cap.capture_apps(fake)
    item = dict(result["items"])[f"app_assignments:{A_CRM}"]
    size = len(audit_store._canonical_json(item).encode("utf-8"))
    assert size < audit_store.SNAPSHOT_MAX_ITEM_BYTES
    assert item["direct_users_count"] == 1000 and item["direct_users_without_names"] == 900
    # The first 100 keep their names, the rest keep id and status only.
    named = [u for u in item["direct_users"] if u.get("login")]
    assert len(named) == cap.DIRECT_USERS_WITH_DETAIL
    snaps = cap.capture_and_store(ENV, fake)
    assert all(s["status"] == "ok" for s in snaps.values()), {k: (v["status"], v.get("meta")) for k, v in snaps.items()}
    row = next(a for a in ln.build_report(ENV)["apps"] if a["id"] == A_CRM)
    assert row["direct_users_count"] == 1000 and row["direct_users_without_names"] == 900 and "direct_users" not in row


def test_even_an_absurd_assignment_is_trimmed_and_marked_not_dropped_from_the_capture(tmp_audit_store, monkeypatch):
    audit_store.run_migrations()
    monkeypatch.setattr(cap, "DIRECT_USERS_WITH_DETAIL", 1000)  # every user keeps full detail: far over the size limit
    fake = FakeOkta()
    fake.app_users[A_CRM] = _many_direct(1000, login_len=120)
    item = dict(cap.capture_apps(fake)["items"])[f"app_assignments:{A_CRM}"]
    assert len(audit_store._canonical_json(item).encode("utf-8")) < audit_store.SNAPSHOT_MAX_ITEM_BYTES and item["truncated"] is True
    assert all(s["status"] == "ok" for s in cap.capture_and_store(ENV, fake).values())


# -- H-2: one kind failing leaves the others ------------------------------------------------------------------------------
def test_a_failure_while_reading_apps_is_recorded_for_apps_and_the_other_kinds_still_run(tmp_audit_store):
    audit_store.run_migrations()
    snaps = cap.capture_and_store(ENV, FakeOkta(fail={"apps": RuntimeError("boom with secret-token-value")}))
    assert snaps[cap.KIND_APPS]["status"] == "error" and snaps[cap.KIND_APPS]["meta"]["error_code"] == "capture_failed"
    assert "secret-token-value" not in json.dumps(snaps[cap.KIND_APPS])
    assert snaps[cap.KIND_POLICIES]["status"] == "ok" and snaps[cap.KIND_DEVICES]["status"] == "ok" and snaps[cap.KIND_DIRECTORY]["status"] == "ok"


def test_an_item_the_store_refuses_is_recorded_as_a_failed_kind_not_an_exception(tmp_audit_store, monkeypatch):
    audit_store.run_migrations()
    real = cap.capture_devices

    def huge(client, budget=None):
        out = real(client, budget)
        out["items"].append(("device:huge", {"kind": "device", "id": "huge", "pad": "x" * (audit_store.SNAPSHOT_MAX_ITEM_BYTES + 10)}))
        return out
    monkeypatch.setattr(cap, "capture_devices", huge)
    snaps = cap.capture_and_store(ENV, FakeOkta())
    assert snaps[cap.KIND_DEVICES]["status"] == "error" and snaps[cap.KIND_DEVICES]["meta"]["error_code"] == "store_failed"
    assert snaps[cap.KIND_POLICIES]["status"] == "ok" and snaps[cap.KIND_APPS]["status"] == "ok" and snaps[cap.KIND_DIRECTORY]["status"] == "ok"


# -- H-3: its own time, and no reading of group-scoped pages just to count them -------------------------------------------
class _Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


class SlowApps(FakeOkta):
    """Reading the apps' users 'takes' 10 minutes of the (fake) clock per call."""

    def __init__(self, clock, **kw):
        super().__init__(**kw)
        self.clock = clock
        self.user_calls = []

    def list_all(self, path, list_key=None, max_items=100000, stop_at_cap=False):
        if "/users" in path and "/apps/" in path:
            self.user_calls.append((max_items, stop_at_cap))
            self.clock.now += 600
        return super().list_all(path, list_key, max_items, stop_at_cap)


def test_a_step_that_runs_out_of_its_own_time_stops_cleanly_and_keeps_what_it_stored(tmp_audit_store):
    audit_store.run_migrations()
    clock = _Clock()
    fake = SlowApps(clock)
    snaps = cap.capture_and_store(ENV, fake, budget_secs=15 * 60, clock=clock)
    assert snaps[cap.KIND_POLICIES]["status"] == "ok"                                   # stored before the time ran out
    assert snaps[cap.KIND_APPS]["status"] == "error" and snaps[cap.KIND_APPS]["meta"]["error_code"] == "timed_out"
    assert cap.KIND_DIRECTORY not in snaps and cap.KIND_DEVICES not in snaps           # not attempted
    assert audit_store.latest_config_snapshot(ENV, cap.KIND_POLICIES, with_items=False)["status"] == "ok"
    state, message, _extra = cap.refresh_result(snaps)
    assert state == "timed_out" and "other Okta captures" in message


def test_app_users_are_read_up_to_a_cap_with_stop_at_cap_never_to_the_end(tmp_audit_store):
    audit_store.run_migrations()
    fake = SlowApps(_Clock())
    cap.capture_apps(fake)
    assert fake.user_calls and all(call == (cap.MAX_APP_USERS_READ, True) for call in fake.user_calls)
    assert cap.MAX_APP_USERS_READ <= 1200


def test_the_api_calls_of_each_kind_are_counted_in_its_snapshot(tmp_audit_store):
    audit_store.run_migrations()

    class Counting(FakeOkta):
        def request(self, method, path, body=None, return_headers=False):
            return super().request(method, path, body, return_headers)
    snaps = cap.capture_and_store(ENV, Counting())
    assert snaps[cap.KIND_DIRECTORY]["meta"]["api_calls"] >= 1   # one GET per group (the fake's list_all is not a page loop)
    assert "api_calls" in snaps[cap.KIND_POLICIES]["meta"]


# -- H-3: each part's own time on the page -------------------------------------------------------------------------------
def test_the_page_says_so_when_the_parts_were_captured_far_apart_and_not_when_they_were_close(tmp_audit_store):
    audit_store.run_migrations()
    cap.capture_and_store(ENV, FakeOkta(), captured_at="2026-12-01T10:00:00.000Z")
    assert not any("different times" in n for n in ln.build_report(ENV)["notes"])
    fake = FakeOkta()
    fake.devices = fake.devices[:1]                     # only the devices changed, a day later
    cap.capture_and_store(ENV, fake, captured_at="2026-12-02T10:00:00.000Z")
    notes = ln.build_report(ENV)["notes"]
    spread = next(n for n in notes if "different times" in n)
    assert "devices 2026-12-02 10:00 UTC" in spread and "policies 2026-12-01 10:00 UTC" in spread and "not changed" in spread or "has not changed" in spread
    snaps = ln.build_report(ENV)["snapshots"]
    assert snaps[cap.KIND_DEVICES]["captured_at"].startswith("2026-12-02") and snaps[cap.KIND_POLICIES]["captured_at"].startswith("2026-12-01")


# -- H-4: daily, and only what changed -----------------------------------------------------------------------------------
def test_an_unchanged_read_is_not_stored_again_and_a_changed_part_is(tmp_audit_store):
    audit_store.run_migrations()
    first = cap.capture_and_store(ENV, FakeOkta(), captured_at="2026-12-01T10:00:00.000Z")
    again = cap.capture_and_store(ENV, FakeOkta(), captured_at="2026-12-02T10:00:00.000Z")
    assert all(s.get("unchanged") for s in again.values()) and {k: s["snapshot_id"] for k, s in again.items()} == {k: s["snapshot_id"] for k, s in first.items()}
    for kind in cap.KINDS:
        assert len(audit_store.list_config_snapshots(ENV, kind=kind)) == 1
    changed = FakeOkta()
    changed.devices = changed.devices[:1]
    third = cap.capture_and_store(ENV, changed, captured_at="2026-12-03T10:00:00.000Z")
    assert not third[cap.KIND_DEVICES].get("unchanged") and third[cap.KIND_POLICIES].get("unchanged")
    assert len(audit_store.list_config_snapshots(ENV, kind=cap.KIND_DEVICES)) == 2 and len(audit_store.list_config_snapshots(ENV, kind=cap.KIND_POLICIES)) == 1


def test_a_failed_attempt_between_two_good_reads_does_not_hide_the_second(tmp_audit_store):
    audit_store.run_migrations()
    cap.capture_and_store(ENV, FakeOkta(), captured_at="2026-12-01T10:00:00.000Z")
    cap.capture_and_store(ENV, FakeOkta(fail={"apps": RuntimeError("x")}), captured_at="2026-12-02T10:00:00.000Z")
    third = cap.capture_and_store(ENV, FakeOkta(), captured_at="2026-12-03T10:00:00.000Z")
    assert not third[cap.KIND_APPS].get("unchanged") and third[cap.KIND_APPS]["status"] == "ok"   # the newest attempt was a failure: store the good read again
    assert third[cap.KIND_POLICIES].get("unchanged") is True


def test_the_refresh_wording_says_what_was_stored_and_what_was_unchanged(tmp_audit_store):
    audit_store.run_migrations()
    cap.capture_and_store(ENV, FakeOkta())
    state, message, _ = cap.refresh_result(cap.capture_and_store(ENV, FakeOkta()))
    assert state == "ok" and "4 of 4 parts unchanged" in message


def test_the_scheduled_capture_is_daily_and_a_read_that_stored_nothing_still_counts(tmp_audit_store):
    audit_store.run_migrations()
    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    assert cap.capture_if_due(ENV, FakeOkta(), now=t0) is not None
    assert cap.capture_if_due(ENV, FakeOkta(), now=t0 + timedelta(hours=6)) is None
    assert cap.capture_if_due(ENV, FakeOkta(), now=t0 + timedelta(hours=24)) is not None       # unchanged: nothing stored...
    assert cap.capture_if_due(ENV, FakeOkta(), now=t0 + timedelta(hours=30)) is None           # ...but it was READ, so not again at once
    assert cap.AUTO_CAPTURE_MIN_INTERVAL_HOURS >= 23


# -- the setting -----------------------------------------------------------------------------------------------------------
def test_the_capture_setting_defaults_on_validates_and_is_kept_beside_the_archive_not_in_it(tmp_audit_store):
    audit_store.run_migrations()
    assert engine.SYNC_SCHEDULE_DEFAULTS["okta_apps_policies_capture"] is True and engine.get_apps_policies_capture(ENV) is True
    assert engine.validate_sync_schedule_config({"okta_apps_policies_capture": False}) == {"okta_apps_policies_capture": False}
    with pytest.raises(ValueError):
        engine.validate_sync_schedule_config({"okta_apps_policies_capture": "no"})
    engine.set_apps_policies_capture(ENV, False)
    assert engine.get_apps_policies_capture(ENV) is False and engine.get_apps_policies_capture("another") is True
    engine.set_apps_policies_capture(ENV, True)
    assert engine.get_apps_policies_capture(ENV) is True
    columns = {r[1] for r in audit_store._get_connection().execute("PRAGMA table_info(sync_schedules)")}
    assert "okta_apps_policies_capture" not in columns        # no database change in 5.61.0


def test_a_saved_schedule_carries_the_setting(tmp_audit_store, tmp_environments_file, fake_keyring):
    audit_store.run_migrations()
    _, env = engine.upsert_environment("dev", {"base_domain": "a.example.com", "team_name": "t", "key_id": "k", "key_secret": "s",
                                               "okta_url": "https://example.okta.com", "okta_api_token": "t"})
    assert engine.get_sync_schedule_by_id(env)["okta_apps_policies_capture"] is True
    saved = engine.set_sync_schedule_by_id(env, {"okta_apps_policies_capture": False, "enabled": True})
    assert saved["okta_apps_policies_capture"] is False and engine.get_sync_schedule_by_id(env)["okta_apps_policies_capture"] is False
    assert engine.get_sync_schedule_by_id(env)["enabled"] is True


# -- the refresh: last, and off -------------------------------------------------------------------------------------------
def test_the_apps_step_runs_after_the_existing_okta_captures(rig):  # noqa: F811
    job = rig.run()
    sub = {k: v["state"] for k, v in job.status_view()["parts"]["okta"]["sub"].items()}
    assert sub["apps_policies"] == "ok"
    inv = audit_store.list_config_snapshots(rig.env, kind="inventory_counts", limit=1)[0]["snapshot_id"]
    pol = audit_store.list_config_snapshots(rig.env, kind=cap.KIND_POLICIES, limit=1)[0]["snapshot_id"]
    admins = audit_store.list_config_snapshots(rig.env, kind="okta_admins", limit=1)[0]["snapshot_id"]
    assert pol > inv and pol > admins


def test_turned_off_the_refresh_reads_nothing_and_says_so_and_stored_snapshots_stay(rig):  # noqa: F811
    rig.run()
    before = audit_store.list_config_snapshots(rig.env, kind=cap.KIND_POLICIES)
    engine.set_apps_policies_capture(rig.env, False)
    job = rig.run()
    sub = job.status_view()["parts"]["okta"]["sub"]["apps_policies"]
    assert sub["state"] == "skipped" and "turned off" in sub["message"]
    assert audit_store.list_config_snapshots(rig.env, kind=cap.KIND_POLICIES) == before
    assert ln.build_report(rig.env)["state"] == "ok"      # the stored snapshots can still be viewed


def test_a_timed_out_apps_step_leaves_the_earlier_okta_captures_ok(rig, monkeypatch):  # noqa: F811
    real = cap.capture_and_store

    def timed_out(env_id, client, **kw):
        return real(env_id, client, **{**kw, "budget_secs": -1})   # no time at all: the first call is over budget
    monkeypatch.setattr(cap, "capture_and_store", timed_out)
    view = rig.run().status_view()["parts"]["okta"]
    assert view["sub"]["apps_policies"]["state"] == "timed_out"
    assert all(view["sub"][k]["state"] == "ok" for k in ("admins", "principal_status", "inventory", "mfa_aggregates", "ad_accounts"))
    assert view["state"] == "ok"


# -- M-1: every read is audited --------------------------------------------------------------------------------------------
def test_the_links_search_and_policy_routes_are_audited_without_the_search_text():
    import re
    src = open("server/serve.py", encoding="utf-8").read()
    for event in ("okta_apps_policies.report_read", "okta_apps_policies.links_read", "okta_apps_policies.search", "okta_apps_policies.policy_read"):
        assert f'"{event}"' in src, event
    block = src[src.index('"okta_apps_policies.search"'):][:400]
    assert '"q"' not in block and "query" not in block   # the text typed is never logged


# -- M-2: one cached model per environment, built once ---------------------------------------------------------------------
def test_one_model_is_cached_per_environment_and_two_first_requests_build_one(tmp_audit_store, monkeypatch):
    import threading
    audit_store.run_migrations()
    cap.capture_and_store(ENV, FakeOkta(), captured_at="2026-12-01T10:00:00.000Z")
    ln._MODEL_CACHE.clear()
    built, real = [], ln.Model

    class Counted(real):
        def __init__(self, *a, **k):
            built.append(1)
            super().__init__(*a, **k)
    monkeypatch.setattr(ln, "Model", Counted)
    barrier, out = threading.Barrier(4), []

    def go():
        barrier.wait()
        out.append(ln.get_model(ENV))
    threads = [threading.Thread(target=go) for _ in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(built) == 1 and len({id(m) for m in out}) == 1
    ln.get_model(ENV, as_of="2026-12-01")      # an earlier date: same snapshots here, so the same model
    assert len(built) == 1 and len(ln._MODEL_CACHE) == 1
    cap.capture_and_store(ENV, _changed(), captured_at="2026-12-02T10:00:00.000Z")
    ln.get_model(ENV, as_of="2026-12-01")      # the older snapshots now: one entry per environment, replaced
    assert len(built) == 2 and len(ln._MODEL_CACHE) == 1
    assert "items" not in next(iter(s for s in ln.get_model(ENV, as_of="2026-12-01").snaps.values() if s))   # raw item lists are not kept


def _changed():
    fake = FakeOkta()
    fake.devices = fake.devices[:1]
    return fake


# -- M-3: the report sends what the page shows ------------------------------------------------------------------------------
def test_the_report_has_no_user_list_caps_the_devices_and_their_users(tmp_audit_store, monkeypatch):
    audit_store.run_migrations()
    fake = FakeOkta()
    template = fake.devices[0]
    fake.devices = [{**json.loads(json.dumps(template)), "id": f"guoBULK{i:012d}"} for i in range(30)]
    fake.devices[0]["_embedded"]["users"] = [{"managementStatus": "MANAGED", "user": USERS[u]} for u in USERS]
    cap.capture_and_store(ENV, fake)
    monkeypatch.setattr(ln, "DEVICE_ROWS_LIMIT", 10)
    ln._MODEL_CACHE.clear()
    report = ln.build_report(ENV)
    assert "users" not in report and report["summary"]["users"]["known"] >= 3
    assert len(report["devices"]) == 10 and report["devices_truncated"] is True and report["summary"]["devices"]["total"] == 30
    many = next(d for d in report["devices"] if d["users_total"] == 3)
    assert len(many["users"]) == min(3, ln.DEVICE_USERS_SHOWN)


# -- M-4: a strong single factor is not "one factor from anywhere" ----------------------------------------------------------
def _policy_with_rule(rule):
    fake = FakeOkta()
    fake.rules[P_APP] = [rule]
    cap.capture_and_store(ENV, fake)
    ln._MODEL_CACHE.clear()
    return [o for o in ln.build_report(ENV)["observations"] if o["code"] == "rule_one_factor_anywhere" and o["id"] == P_APP]


def test_one_factor_from_anywhere_fires_for_a_plain_rule(tmp_audit_store):
    audit_store.run_migrations()
    plain = _rule("rulX1", "Plain", 1, {"network": {"connection": "ANYWHERE"}}, ACCESS_ACTIONS("1FA"))
    assert len(_policy_with_rule(plain)) == 1


def test_it_does_not_fire_when_the_rule_requires_a_phishing_resistant_factor(tmp_audit_store):
    audit_store.run_migrations()
    actions = ACCESS_ACTIONS("1FA")
    actions["appSignOn"]["verificationMethod"]["constraints"] = [{"possession": {"phishingResistant": "REQUIRED", "userPresence": "OPTIONAL"}}]
    assert _policy_with_rule(_rule("rulX2", "Passwordless", 1, {"network": {"connection": "ANYWHERE"}}, actions)) == []


def test_it_does_not_fire_when_the_rule_needs_a_managed_or_registered_device(tmp_audit_store):
    audit_store.run_migrations()
    for device in ({"registered": True}, {"managed": True, "registered": True}):
        rule = _rule("rulX3", "Managed only", 1, {"network": {"connection": "ANYWHERE"}, "device": device}, ACCESS_ACTIONS("1FA"))
        assert _policy_with_rule(rule) == [], device


# -- L-1, L-3, L-5 ------------------------------------------------------------------------------------------------------------
def test_an_app_with_more_assigned_groups_than_the_cap_is_partial_not_unreadable(tmp_audit_store, monkeypatch):
    audit_store.run_migrations()

    class Wide(FakeOkta):
        def list_all(self, path, list_key=None, max_items=100000, stop_at_cap=False):
            if "/apps/" in path and path.split("?")[0].endswith("/groups"):
                assert stop_at_cap is True
            return super().list_all(path, list_key, max_items, stop_at_cap)
    assert dict(cap.capture_apps(Wide())["items"])[f"app_assignments:{A_CRM}"]["state"] == "read"


def test_the_words_are_plain_not_okta_codes(stored_report):
    report, links = stored_report
    app = next(a for a in report["apps"] if a["id"] == A_CRM)
    assert app["sign_on_label"] == "SAML 2.0"
    assert any(g["type_label"] == "Okta group" for a in report["apps"] for g in a["groups"])
    text = json.dumps(links)
    assert "people condition: " not in text and "Names this user" in text
    notes = " ".join(report["notes"])
    assert "DEVICE_SIGNAL_COLLECTION" not in notes and "Not offered by this org: device signal collection" in notes


@pytest.fixture
def stored_report(tmp_audit_store):
    audit_store.run_migrations()
    cap.capture_and_store(ENV, FakeOkta())
    ln._MODEL_CACHE.clear()
    return ln.build_report(ENV), ln.links_for(ENV, "user", U_ALEX)


def test_a_group_member_past_the_user_record_limit_can_still_be_followed(tmp_audit_store, monkeypatch):
    audit_store.run_migrations()
    monkeypatch.setattr(cap, "MAX_DIRECTORY_USERS", 1)    # only one user record is kept; the rest are known by id only
    cap.capture_and_store(ENV, FakeOkta())
    ln._MODEL_CACHE.clear()
    model = ln.get_model(ENV)
    ids_without_record = [u for ids in model.members.values() for u in ids if u not in model.users]
    assert ids_without_record
    links = ln.links_for(ENV, "user", ids_without_record[0])
    assert links is not None and any(sec["key"] == "groups" and sec["total"] >= 1 for sec in links["sections"])


# -- N-2: the off setting is carried by every upgrade and deploy path -----------------------------------------------------------
def test_the_setting_file_is_in_every_carry_over_list_and_in_gitignore():
    name = engine.APPS_POLICIES_SETTING_FILE
    from server.updater import localswap
    assert name in localswap.DATA_FILES
    root = __import__("pathlib").Path(__file__).resolve().parent.parent
    install = (root / "server" / "install.sh").read_text(encoding="utf-8")
    assert f"DATA_FILES=" in install and name in [l for l in install.splitlines() if l.startswith("DATA_FILES=")][0]   # the migrate move
    assert f"--exclude=./{name}" in install                                                                           # the release copy
    assert f"--exclude '{name}'" in (root / "server" / "deploy.sh").read_text(encoding="utf-8")                      # rsync --delete
    assert name in (root / ".gitignore").read_text(encoding="utf-8").splitlines()


def test_a_missing_file_is_on_and_an_unreadable_one_is_off(tmp_audit_store):
    audit_store.run_migrations()
    path = engine._apps_policies_setting_path()
    assert engine.get_apps_policies_capture(ENV) is True            # no file: the default
    open(path, "w").write("{not json")
    assert engine.get_apps_policies_capture(ENV) is False           # there but unreadable: stays off, never quietly on
    engine.set_apps_policies_capture(ENV, True)                     # a save repairs it
    assert engine.get_apps_policies_capture(ENV) is True


def test_two_environments_saved_together_both_keep_their_value(tmp_audit_store):
    import threading
    audit_store.run_migrations()
    envs = [f"env-{i}" for i in range(12)]
    threads = [threading.Thread(target=engine.set_apps_policies_capture, args=(e, False)) for e in envs]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert all(engine.get_apps_policies_capture(e) is False for e in envs)


# -- N-1: a part whose latest read failed is never shown as current -------------------------------------------------------------
def test_a_failed_devices_read_says_so_and_names_the_last_good_read(tmp_audit_store):
    audit_store.run_migrations()
    cap.capture_and_store(ENV, FakeOkta(), captured_at="2026-12-01T10:00:00.000Z")
    cap.capture_and_store(ENV, FakeOkta(fail={"devices": RuntimeError("x")}), captured_at="2026-12-02T10:00:00.000Z")
    ln._MODEL_CACHE.clear()
    notes = ln.build_report(ENV)["notes"]
    note = next(n for n in notes if "latest read of the devices" in n)
    assert "2026-12-02 10:00 UTC" in note and "failed" in note and "last good read, from 2026-12-01 10:00 UTC" in note and "out of date" in note
    assert not any("latest read of the policies" in n or "latest read of the apps" in n for n in notes)
    ln._MODEL_CACHE.clear()
    assert not any("latest read of the devices" in n for n in ln.build_report(ENV, as_of="2026-12-01")["notes"])   # an earlier date is not about the latest attempt


def test_a_timed_out_read_names_every_part_that_was_not_read_and_never_says_usually_unchanged(tmp_audit_store):
    audit_store.run_migrations()
    cap.capture_and_store(ENV, FakeOkta(), captured_at="2026-12-01T10:00:00.000Z")
    changed = SlowApps(_Clock())
    changed.policies["OKTA_SIGN_ON"] = changed.policies["OKTA_SIGN_ON"][:0]         # the policies changed, then the apps read runs out of time
    clock = changed.clock
    cap.capture_and_store(ENV, changed, captured_at="2026-12-02T10:00:00.000Z", budget_secs=15 * 60, clock=clock)
    ln._MODEL_CACHE.clear()
    report = ln.build_report(ENV)
    joined = " ".join(report["notes"])
    assert "latest read of the applications on 2026-12-02 10:00 UTC ran out of time" in joined
    assert "usually" not in joined and "not been read since" in joined          # the spread wording admits "or not read since"
    assert report["snapshots"][cap.KIND_APPS]["captured_at"].startswith("2026-12-01")   # what is shown is the old good read, said above


def test_an_unchanged_read_is_proved_by_an_audit_event_and_the_time_of_the_read(rig, tmp_audit_log):  # noqa: F811
    rig.run()
    engine.set_apps_policies_capture(rig.env, True)
    rig.run()                                                               # nothing changed in the stand-in Okta
    rows = rig.audit(tmp_audit_log)
    verified = [r for r in rows if r["action"] == "okta_snapshot.verified_unchanged"]
    assert {r["details"]["kind"] for r in verified} >= {cap.KIND_POLICIES}
    assert all(r["details"].get("sha256") and r["details"].get("snapshot_id") for r in verified)
    assert engine.get_apps_policies_last_read(rig.env)


def test_the_daily_cadence_survives_a_restart_because_the_last_read_is_on_disk(tmp_audit_store):
    audit_store.run_migrations()
    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    assert cap.capture_if_due(ENV, FakeOkta(), now=t0) is not None
    assert cap.capture_if_due(ENV, FakeOkta(), now=t0 + timedelta(hours=25)) is not None     # unchanged: nothing stored, but READ
    assert audit_store.list_config_snapshots(ENV, kind=cap.KIND_POLICIES, limit=5).__len__() == 1
    # a restart forgets everything in memory; the file still says when Okta was read
    assert cap.capture_if_due(ENV, FakeOkta(), now=t0 + timedelta(hours=30)) is None
    assert engine.get_apps_policies_capture(ENV) is True                       # the read time did not disturb the setting
    engine.set_apps_policies_capture(ENV, False)
    assert engine.get_apps_policies_last_read(ENV)                              # and saving the setting did not drop it


# -- N-3: the devices read honours the time like the rest -------------------------------------------------------------------
def test_the_devices_read_stops_when_the_time_is_used_even_inside_a_long_list(tmp_audit_store):
    audit_store.run_migrations()
    clock = _Clock()

    class PagedDevices(FakeOkta):
        """list_all makes ten 'page' requests through self.request, each taking 10 minutes of the fake clock."""
        def list_all(self, path, list_key=None, max_items=100000, stop_at_cap=False):
            if path.startswith("/api/v1/devices"):
                for _ in range(10):
                    self.request("GET", path)
                    clock.now += 600
                return []
            return super().list_all(path, list_key, max_items, stop_at_cap)

        def request(self, method, path, body=None, return_headers=False):
            if path.startswith("/api/v1/devices"):
                return []
            return super().request(method, path, body, return_headers)
    snaps = cap.capture_and_store(ENV, PagedDevices(), budget_secs=25 * 60, clock=clock)
    assert snaps[cap.KIND_DEVICES]["status"] == "error" and snaps[cap.KIND_DEVICES]["meta"]["error_code"] == "timed_out"
    assert snaps[cap.KIND_POLICIES]["status"] == "ok" and snaps[cap.KIND_DIRECTORY]["status"] == "ok"
    assert cap.MARGIN_SECS >= 180


# -- N-4: the silent caps now say so -------------------------------------------------------------------------------------------
def test_more_apps_groups_or_named_users_than_the_caps_are_said_on_the_page(tmp_audit_store, monkeypatch):
    audit_store.run_migrations()
    monkeypatch.setattr(cap, "MAX_APPS", 2)
    monkeypatch.setattr(cap, "MAX_GROUPS", 1)   # one unlisted named group is fetched, the rest are counted
    monkeypatch.setattr(cap, "MAX_REFERENCED_USERS", 0)
    fake = FakeOkta()
    from test_okta_apps_policies_5610 import A_WIKI
    fake.app_groups[A_WIKI] += [{"id": "00gGONEMORE0000000001", "priority": 2}, {"id": "00gGONEMORE0000000002", "priority": 3}]   # named, deleted, not in the list
    fake.rules[next(iter(fake.rules))][0]["conditions"] = {"people": {"users": {"include": ["00uNAMED00000000001", "00uNAMED00000000002"]}}}
    cap.capture_and_store(ENV, fake)
    ln._MODEL_CACHE.clear()
    joined = " ".join(ln.build_report(ENV)["notes"])
    assert "more than 2 apps" in joined and "more referenced groups were not read" in joined and "more users named by policies were not read" in joined


# -- N-6, N-11 -------------------------------------------------------------------------------------------------------------
def test_looking_at_an_earlier_date_does_not_make_the_latest_view_rebuild(tmp_audit_store, monkeypatch):
    audit_store.run_migrations()
    cap.capture_and_store(ENV, FakeOkta(), captured_at="2026-12-01T10:00:00.000Z")
    cap.capture_and_store(ENV, _changed(), captured_at="2026-12-03T10:00:00.000Z")
    ln._MODEL_CACHE.clear()
    built, real = [], ln.Model

    class Counted(real):
        def __init__(self, *a, **k):
            built.append(1)
            super().__init__(*a, **k)
    monkeypatch.setattr(ln, "Model", Counted)
    ln.get_model(ENV)
    ln.get_model(ENV, as_of="2026-12-02")
    for _ in range(3):
        ln.get_model(ENV)
        ln.get_model(ENV, as_of="2026-12-02")
    assert len(built) == 2


def test_the_call_counter_puts_back_a_request_a_test_double_had_of_its_own(tmp_audit_store):
    class Own:
        pass
    own = Own()
    own.request = lambda *a, **k: "mine"
    original = own.request
    with cap._CallCounter(own) as counter:
        assert own.request("GET", "/x") == "mine" and counter.calls == 1
    assert own.request is original


# -- fix-check 2: N-12 parts never reached are not shown as read; N-13 to N-15 the side file ----------------------------------
def _read_info():
    return engine.get_apps_policies_last_read(ENV), engine.get_apps_policies_last_read_kinds(ENV)


def test_after_a_timeout_the_parts_that_were_not_reached_say_they_were_not_read(tmp_audit_store):
    audit_store.run_migrations()
    now = datetime.now(timezone.utc)
    cap.capture_and_store(ENV, FakeOkta(), captured_at=cap.oa._iso(now - timedelta(days=1)), read_at=now - timedelta(days=1))
    changed = SlowApps(_Clock())
    changed.policies["OKTA_SIGN_ON"] = []
    cap.capture_and_store(ENV, changed, captured_at=cap.oa._iso(now), budget_secs=15 * 60, clock=changed.clock, read_at=now)
    last, kinds = _read_info()
    assert set(kinds) == {cap.KIND_POLICIES, cap.KIND_DIRECTORY, cap.KIND_DEVICES, cap.KIND_APPS} | set(cap.GROUP_KINDS)     # all of them were read on day 1 ...
    assert kinds[cap.KIND_POLICIES] > kinds[cap.KIND_DIRECTORY]                                       # ... only policies were read on day 2
    ln._MODEL_CACHE.clear()
    notes = ln.build_report(ENV, last_read=last, last_read_kinds=kinds)["notes"]
    joined = " ".join(notes)
    assert "latest read of the applications" in joined and "ran out of time" in joined
    assert "groups and users were not read in the latest attempt" in joined and "devices were not read in the latest attempt" in joined
    assert "The policies were not read" not in joined                                                  # the one that was read gets no such note
    assert "applications were not read in the latest attempt" not in joined                           # its own note already says it, once
    ln._MODEL_CACHE.clear()
    assert not any("not read in the latest attempt" in n for n in ln.build_report(ENV, as_of=(now - timedelta(days=1)).strftime("%Y-%m-%d"), last_read=last, last_read_kinds=kinds)["notes"])


def test_unchanged_parts_count_as_read_so_a_quiet_org_gets_no_such_note(tmp_audit_store):
    audit_store.run_migrations()
    now = datetime.now(timezone.utc)
    cap.capture_and_store(ENV, FakeOkta(), read_at=now - timedelta(days=2))
    cap.capture_and_store(ENV, FakeOkta(), read_at=now)                       # nothing changed, nothing stored, everything read
    last, kinds = _read_info()
    assert all(kinds[k] > cap.oa._iso(now - timedelta(days=1)) for k in cap.KINDS)
    ln._MODEL_CACHE.clear()
    assert not any("not read in the latest attempt" in n for n in ln.build_report(ENV, last_read=last, last_read_kinds=kinds)["notes"])


def test_a_future_or_malformed_last_read_time_is_ignored_so_scheduled_captures_continue(tmp_audit_store):
    audit_store.run_migrations()
    import json as _json
    path = engine._apps_policies_setting_path()
    for bad in ("9999-01-01T00:00:00.000Z", "not a time", "", 5):
        open(path, "w").write(_json.dumps({"_last_read": {ENV: bad}}))
        assert engine.get_apps_policies_last_read(ENV) is None, bad
    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    assert cap.capture_if_due(ENV, FakeOkta(), now=t0) is not None
    open(path, "w").write(_json.dumps({"_last_read": {ENV: "9999-01-01T00:00:00.000Z"}}))
    assert cap.capture_if_due(ENV, FakeOkta(), now=t0 + timedelta(hours=30)) is not None      # not stopped by the bad value


def test_a_valid_json_file_that_is_not_an_object_is_unreadable_and_keeps_the_capture_off(tmp_audit_store):
    audit_store.run_migrations()
    path = engine._apps_policies_setting_path()
    for text in ("[]", "null", "5", '"x"'):
        open(path, "w").write(text)
        assert engine.get_apps_policies_capture(ENV) is False, text
    engine.set_apps_policies_capture(ENV, True)
    assert engine.get_apps_policies_capture(ENV) is True


def test_an_unreadable_setting_file_is_warned_about_once_not_on_every_call(tmp_audit_store, monkeypatch):
    audit_store.run_migrations()
    warnings = []
    monkeypatch.setattr(engine, "log_event", lambda *a, **k: warnings.append(a))
    engine._apps_policies_warned.clear()
    open(engine._apps_policies_setting_path(), "w").write("{broken")
    for _ in range(5):
        assert engine.get_apps_policies_capture(ENV) is False
    assert len(warnings) == 1
    open(engine._apps_policies_setting_path(), "w").write("{still broken")      # the file changed: reported again
    engine.get_apps_policies_capture(ENV)
    assert len(warnings) == 2


# -- 5.61.0 all groups: every group is listed, members are read for a bounded number, named first ---------------------------------
from test_okta_apps_policies_5610 import CONTRACTORS, EVERYONE, GONE, LONELY, P_OAMP  # noqa: E402


class CountingGroups(FakeOkta):
    def __init__(self, **kw):
        super().__init__(**kw)
        self.member_reads, self.group_gets, self.list_calls = [], [], 0

    def list_all(self, path, list_key=None, max_items=100000, stop_at_cap=False):
        base = path.split("?")[0]
        if base == "/api/v1/groups":
            self.list_calls += 1
        parts = base.strip("/").split("/")
        if len(parts) == 5 and parts[2] == "groups" and parts[4] == "users":
            self.member_reads.append(parts[3])
        return super().list_all(path, list_key, max_items, stop_at_cap)

    def request(self, method, path, body=None, return_headers=False):
        parts = path.strip("/").split("/")
        if len(parts) == 4 and parts[2] == "groups":
            self.group_gets.append(parts[3])
        return super().request(method, path, body, return_headers)


def _directory(fake, budget=None):
    pol = cap.capture_policies(fake)
    apps = cap.capture_apps(fake)
    return cap.capture_directory(fake, [o for k, o in pol["items"] if k.startswith("policy:")], [o for k, o in apps["items"] if k.startswith("app_assignments:")], budget)


def test_a_group_nothing_names_still_appears_and_the_list_is_one_call_not_one_per_group(tmp_audit_store):
    fake = CountingGroups()
    result = _directory(fake)
    items = dict(result["items"])
    assert items[f"group:{LONELY}"]["named"] is False and items[f"group:{LONELY}"]["name"] == "Unreferenced group"
    assert items[f"group:{STAFF}"]["named"] is True
    assert fake.list_calls == 1 and fake.group_gets == [GONE]        # only the deleted, named one is fetched alone
    assert result["meta"]["groups_listed"] == len(fake.groups) and result["meta"]["groups_total"] == len(fake.groups) + 1 and result["meta"]["missing_groups"] == 1


def test_the_members_of_everyone_are_never_read(tmp_audit_store):
    fake = CountingGroups()
    items = dict(_directory(fake)["items"])
    assert EVERYONE not in fake.member_reads and items[f"group:{EVERYONE}"]["members_state"] == "everyone"
    assert sorted(fake.member_reads) == sorted(g for g, v in fake.groups.items() if v["type"] != "BUILT_IN")   # every other listed group


def test_past_the_member_read_limit_a_group_is_listed_as_not_read_never_as_empty_and_named_ones_come_first(tmp_audit_store, monkeypatch):
    monkeypatch.setattr(cap, "MAX_OTHER_GROUP_MEMBER_READS", 0)
    fake = CountingGroups()
    result = _directory(fake)
    items = dict(result["items"])
    assert sorted(fake.member_reads) == sorted([STAFF, CONTRACTORS])        # the named groups (their own limit is 1,000); the unnamed one is not read
    lonely = items[f"group:{LONELY}"]
    unnamed = [g for g, o in ((k.split(":", 1)[1], v) for k, v in items.items() if k.startswith("group:")) if o.get("named") is False and o.get("type") != "BUILT_IN"]
    assert LONELY in unnamed and lonely["members_state"] == "not_read" and lonely["members"] == [] and result["meta"]["groups_members_not_read"] == len(unnamed)
    audit_store.run_migrations()
    cap.capture_and_store(ENV, FakeOkta())         # the page, with the same limit still in force
    ln._MODEL_CACHE.clear()
    report = ln.build_report(ENV)
    assert any(f"Members were not read for {len(unnamed)} groups" in n and "up to 1000 groups an app or policy names and then 0 more" in n for n in report["notes"])
    row = next(g for g in report["groups"] if g["id"] == LONELY)
    assert row["named"] is False and row["members_state"] == "not_read" and row["members_read"] == 0
    assert report["summary"]["groups"]["referenced"] == len(FakeOkta().groups) + 1 and 0 < report["summary"]["groups"]["named"] < report["summary"]["groups"]["referenced"]


def test_an_unread_group_gives_unknown_never_a_false_no(tmp_audit_store, monkeypatch):
    audit_store.run_migrations()
    monkeypatch.setattr(cap, "MAX_OTHER_GROUP_MEMBER_READS", 0)
    cap.capture_and_store(ENV, FakeOkta())
    ln._MODEL_CACHE.clear()
    model = ln.get_model(ENV)
    assert model.people_match({"people": {"groups": {"include": [LONELY]}}}, U_ALEX) == "unknown"


def test_a_deleted_named_group_still_shows_as_missing_when_the_list_works(tmp_audit_store):
    audit_store.run_migrations()
    cap.capture_and_store(ENV, FakeOkta())
    ln._MODEL_CACHE.clear()
    report = ln.build_report(ENV)
    gone = next(g for g in report["groups"] if g["id"] == GONE)
    assert gone["missing"] is True and report["summary"]["groups"]["deleted"] == 1


def test_when_the_time_runs_out_in_the_member_reads_the_rest_are_marked_not_read_and_the_directory_is_kept(tmp_audit_store):
    audit_store.run_migrations()
    clock = _Clock()

    class SlowMembers(CountingGroups):
        def list_all(self, path, list_key=None, max_items=100000, stop_at_cap=False):
            out = super().list_all(path, list_key, max_items, stop_at_cap)
            if "/users" in path and "/groups/" in path:
                clock.now += 600          # each member read takes 10 minutes of the fake clock
            return out
    fake = SlowMembers()
    budget = cap.Budget(15 * 60, clock)
    result = _directory(fake, budget)
    items = dict(result["items"])
    states = {gid: items[f"group:{gid}"]["members_state"] for gid in (STAFF, CONTRACTORS, LONELY, EVERYONE)}
    assert states[EVERYONE] == "everyone" and list(states.values()).count("not_read") >= 1 and list(states.values()).count("read") >= 1
    assert result["meta"]["members_time_expired"] is True and result["meta"]["groups_members_not_read"] >= 1
    assert result["status"] == "ok" and f"group:{GONE}" in items                               # the directory is stored, not lost
    assert all(items[f"group:{g}"]["members"] == [] for g in (STAFF, CONTRACTORS, LONELY) if states[g] == "not_read")


def test_a_token_that_cannot_list_groups_falls_back_to_the_named_ones(tmp_audit_store):
    fake = CountingGroups(fail={"group_list": _err(403, "E0000006")})
    result = _directory(fake)
    items = dict(result["items"])
    assert LONELY not in {k.split(":", 1)[1] for k in items} and f"group:{STAFF}" in items and any(u["part"] == "group_list" for u in result["meta"]["unreadable"])


# -- the handoff's other notes: already handled ---------------------------------------------------------------------------------
def test_the_account_management_policy_is_never_asked_for_mappings_and_a_400_there_would_be_not_applicable(tmp_audit_store):
    asked = []

    class Strict(FakeOkta):
        def list_all(self, path, list_key=None, max_items=100000, stop_at_cap=False):
            if "/mappings" in path:
                asked.append(path)
                if P_OAMP in path:
                    raise _err(400, "E0000001", "not supported in the Okta account management policy")
            return super().list_all(path, list_key, max_items, stop_at_cap)
    result = cap.capture_policies(Strict())
    policy = dict(result["items"])[f"policy:{P_OAMP}"]
    assert policy["mappings_state"] == "not_supported_by_okta" and policy["app_ids"] is None
    assert not any(P_OAMP in p for p in asked) and result["meta"]["unreadable"] == []


def test_a_400_for_a_policy_type_the_org_does_not_offer_is_noted_not_an_error(tmp_audit_store):
    result = cap.capture_policies(FakeOkta())
    assert "DEVICE_SIGNAL_COLLECTION" in result["meta"]["unavailable_types"] and result["meta"]["unreadable"] == []


def test_okta_first_party_policy_with_no_app_is_not_a_policy_no_app_uses(tmp_audit_store):
    audit_store.run_migrations()
    fake = FakeOkta()
    dashboard = {"id": "rstDASHBOARD00000001", "name": "Okta Dashboard", "status": "ACTIVE", "priority": 9, "system": True, "conditions": None,
                 "type": "ACCESS_POLICY", "_embedded": {"resourceType": "APP"}}
    fake.policies["ACCESS_POLICY"].append(dashboard)
    fake.rules[dashboard["id"]] = []
    fake.mappings[dashboard["id"]] = []
    cap.capture_and_store(ENV, fake)
    ln._MODEL_CACHE.clear()
    unused = [o["label"] for o in ln.build_report(ENV)["observations"] if o["code"] == "policy_unused"]
    assert "Okta Dashboard" not in unused and "Nobody uses this" in unused          # a real unused policy is still a candidate


# -- review of the all-groups change ---------------------------------------------------------------------------------------------
def test_the_named_groups_keep_their_own_member_limit_and_the_unnamed_ones_have_theirs(tmp_audit_store, monkeypatch):
    assert cap.MAX_NAMED_GROUP_MEMBER_READS == 1000 and cap.MAX_OTHER_GROUP_MEMBER_READS == 500   # no fewer named groups than before
    monkeypatch.setattr(cap, "MAX_NAMED_GROUP_MEMBER_READS", 1)
    fake = CountingGroups()
    items = dict(_directory(fake)["items"])
    states = {g: items[f"group:{g}"]["members_state"] for g in (STAFF, CONTRACTORS, LONELY)}
    assert states[CONTRACTORS] == "read" and states[STAFF] == "not_read"      # one named group read, the next named one past its limit
    assert states[LONELY] == "read"                                            # the unnamed group has its own allowance, not used up by the named ones


def test_links_for_a_group_whose_members_were_not_read_says_so_for_members_and_devices(tmp_audit_store, monkeypatch):
    audit_store.run_migrations()
    monkeypatch.setattr(cap, "MAX_OTHER_GROUP_MEMBER_READS", 0)
    cap.capture_and_store(ENV, FakeOkta())
    ln._MODEL_CACHE.clear()
    links = ln.links_for(ENV, "group", LONELY)
    sections = {s["key"]: s for s in links["sections"]}
    assert sections["members"]["total"] == 0 and "not read in this capture" in sections["members"]["note"]
    assert "not read in this capture" in sections["devices"]["note"]
    read = {s["key"]: s for s in ln.links_for(ENV, "group", STAFF)["sections"]}
    assert not read["members"].get("note") and not read["devices"].get("note")


def test_both_reasons_are_given_when_the_limit_and_the_time_both_applied(tmp_audit_store, monkeypatch):
    audit_store.run_migrations()
    monkeypatch.setattr(cap, "MAX_NAMED_GROUP_MEMBER_READS", 1)   # the second named group is past its limit; the time then runs out on the unnamed one
    clock = _Clock()

    class SlowMembers(CountingGroups):
        def list_all(self, path, list_key=None, max_items=100000, stop_at_cap=False):
            out = super().list_all(path, list_key, max_items, stop_at_cap)
            if "/users" in path and "/groups/" in path:
                clock.now += 600
            return out
    result = _directory(SlowMembers(), cap.Budget(5 * 60, clock))
    meta = result["meta"]
    assert meta["groups_not_read_by_limit"] >= 1 and meta["groups_not_read_by_time"] >= 1
    cap.capture_and_store(ENV, SlowMembers(), budget_secs=5 * 60, clock=clock)
    ln._MODEL_CACHE.clear()
    note = next(n for n in ln.build_report(ENV)["notes"] if "Members were not read for" in n)
    assert "and then" in note and "ran out of time" in note


def test_the_report_says_when_the_token_could_not_list_groups(tmp_audit_store):
    audit_store.run_migrations()
    cap.capture_and_store(ENV, FakeOkta(fail={"group_list": _err(403, "E0000006")}))
    ln._MODEL_CACHE.clear()
    report = ln.build_report(ENV)
    assert report["groups_listing_failed"] is True and any("could not list the org's groups" in n for n in report["notes"])
    ln._MODEL_CACHE.clear()
    audit_store.run_migrations()
