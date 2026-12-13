"""G1 (5.68.0): the naming model at scale, against the budgets of the release.

A fictional team of 10,000 servers (random-looking ids) in 20 resource groups, 30 label rules across the groups (half of them share a match set
with another), one Active Directory rule with about 500 accounts scoped to a label, and 5,000 people. The scan is built through build_access_model, stored
the way the scan stores it, served the way the route serves it, sealed, and read by the Access map.

Skipped unless OPA_PERF=1 (the small variant below always runs). Budgets, from the spec:
  raw canonical model bytes <= 48 MiB (the stored-scan cap is 96 MiB); gzip payload of the model route <= 12 MiB;
  no map_partial in the sealed snapshot, every item <= 256 KiB, no truncated policy item;
  the sealed bytes per scan are recorded, and again after one server that matches 10 rules is added (set reuse keeps the growth to the changed sets);
  the Access map index builds from the scale snapshots within its memory cap and in at most twice the previous release's time on the same data.

    OPA_PERF=1 python -m pytest -q -s tests/test_scale_r1_5680.py
    OPA_PERF_SERVERS=2000 ...     a smaller team (the budgets are asserted at 10,000 only)"""
import gzip
import importlib.util
import json
import os
import sys
import time
from pathlib import Path

import pytest

import access_map as am
import audit_store
import create_secret_folders as engine
import opa_access_state as oas
from naming_fixtures import Ids, ad_account, ad_selector, label_rule, server

ENV = "77777777-7777-7777-7777-777777777777"
MIB = 1024 * 1024
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "previous_release"
GROUPS = 20


class ScaleClient:
    def __init__(self, servers=10000, people=5000, accounts=500, rules=30):
        from test_review_batch4_engine import ModelClient
        self.base = ModelClient()
        self.ids = ids = Ids(5680)
        self.people = [{"id": ids(), "name": f"person-{i:05d}"} for i in range(people)]
        self.rules = rules
        self.servers_by_project = {f"p{g}": [] for g in range(GROUPS)}
        for i in range(servers):
            g = i % GROUPS
            labels = {"env": ("prod", "dev", "stage")[i % 3], "tier": f"t{i % 10}", "region": f"r{i % 5}", "system.os_type": "linux" if i % 4 else "windows"}
            self.servers_by_project[f"p{g}"].append(server(ids, f"srv-{i:05d}", labels, rg=f"rg{g}", project=f"p{g}"))
        self.extra = {}
        self.accounts = [ad_account(ids, f"svc-{i:04d}", owner=self.people[i % people]["id"], rg="rg0") for i in range(accounts)]

    def __getattr__(self, name):
        return getattr(self.base, name)

    def list_resource_groups(self):
        return [{"id": f"rg{g}", "name": f"Group {g}"} for g in range(GROUPS)]

    def list_projects(self, rg):
        return [{"id": "p" + rg[2:], "name": "Project " + rg[2:]}]

    def list_users(self):
        return [{**p, "user_type": "human", "status": "ACTIVE", "details": {"email": p["name"] + "@example.test"}} for p in self.people]

    def list_groups(self):
        return [{"id": "g1", "name": "Everyone", "roles": []}]

    def list_user_groups(self, name):
        return [{"id": "g1", "name": "Everyone"}]

    def list_project_servers(self, rg, proj):
        return [dict(s) for s in self.servers_by_project[proj]] + [dict(s) for s in self.extra.get(proj, [])]

    def list_all_servers(self):
        return [{"id": s["id"], "labels": s["labels"], "state": s["state"]} for p in self.servers_by_project for s in self.servers_by_project[p] + self.extra.get(p, [])]

    def list_project_active_directory_accounts(self, rg, proj):
        return [dict(a) for a in self.accounts] if proj == "p0" else []

    def list_security_policies(self):
        distinct = [label_rule(env="prod"), label_rule(env="dev"), label_rule(tier="t1"), label_rule(tier="t2"), label_rule(region="r1"),
                    label_rule(region="r2"), label_rule(**{"system.os_type": "windows"}), label_rule(env="stage"), label_rule(tier="t3"), label_rule(region="r3"),
                    label_rule(tier="t4"), label_rule(tier="t5"), label_rule(region="r4"), label_rule(tier="t6"), label_rule(tier="t7")]
        out = []
        for i in range(self.rules):
            sel = distinct[i % len(distinct)]                         # the second half repeats the first: those rules share a set
            out.append({"id": f"pol-{i}", "name": f"Policy {i}", "active": True, "resource_group": {"id": f"rg{i % GROUPS}"},
                        "principals": {"user_groups": [{"id": "g1", "name": "Everyone"}]}, "rules": [
                            {"name": f"rule {i}", "resource_type": "server_based_resource", "privileges": [{"privilege_type": "ssh", "flags": ["user"]}], "conditions": [],
                             "resource_selector": {"selectors": [{"selector_type": "server_label", "selector": sel}]}}]})
        scope = [{"selector_type": "server_label", "selector": {"labels": {"system.os_type": "windows"}}}]
        out.append({"id": "pol-ad", "name": "Accounts", "active": True, "resource_group": {"id": "rg0"}, "principals": {"user_groups": [{"id": "g1", "name": "Everyone"}]}, "rules": [
            {"name": "accounts", "resource_type": "active_directory_based_resource", "privileges": [{"privilege_type": "rdp", "flags": ["user"]}], "conditions": [],
             "resource_selector": {"selectors": [{"selector_type": "active_directory", "selector": ad_selector(condition=("STARTS_WITH", "svc"), servers=scope)}]}}]})
        return out


def _scan(client):
    t = time.perf_counter()
    model = client.build = engine.build_access_model(client)
    return model, time.perf_counter() - t


def _measure(client, assert_budgets):
    model, scan_seconds = _scan(client)
    stored, _hits = engine.redact_model_for_storage_report(model)
    raw = len(engine.canonical_model_json(stored).encode("utf-8"))
    view = {"model": stored, "built_at": "2026-12-12T08:00:00.000Z", "source": "scan", "modified_at": None}
    import server.serve as serve
    payload = json.dumps(serve._access_model_payload(view, ENV), separators=(",", ":")).encode("utf-8")
    gz = len(gzip.compress(payload, 6))
    items, meta = oas.build_items(stored)
    sizes = [len(audit_store._canonical_json(o).encode("utf-8")) for _k, o in items]
    policy_items = [o for k, o in items if k.startswith("policy:")]
    sealed = sum(sizes)
    out = {"servers": len(stored["servers"]), "sets": len(stored["server_sets"]), "scan_seconds": round(scan_seconds, 1), "raw_model_MiB": round(raw / MIB, 2),
           "gzip_payload_MiB": round(gz / MIB, 2), "sealed_items": len(items), "sealed_MiB": round(sealed / MIB, 2), "largest_item_KiB": round(max(sizes) / 1024, 1),
           "map_partial": meta.get("map_partial"), "truncated_policies": sum(1 for p in policy_items if p.get("truncated"))}
    if assert_budgets:
        assert raw <= 48 * MIB and gz <= 12 * MIB, out
        assert not meta.get("map_partial") and max(sizes) <= audit_store.SNAPSHOT_MAX_ITEM_BYTES and not out["truncated_policies"], out
        assert len(items) < audit_store.SNAPSHOT_MAX_ITEMS
    return stored, items, meta, out


def _seal(items, meta, captured_at):
    meta = dict(meta, map_format=oas.MAP_FORMAT)
    return audit_store.record_config_snapshot(ENV, oas.KIND, items, status="ok", source_endpoint=oas.SOURCE_ENDPOINT, meta=meta, captured_at=captured_at)


@pytest.fixture
def db(tmp_audit_store):
    audit_store.run_migrations()
    am.clear_cache()
    yield
    am.clear_cache()


def _previous_index(snapshot, tmp_path):
    saved = sys.modules.get("opa_access_state")
    try:
        spec = importlib.util.spec_from_file_location("oas_prev_scale", FIXTURES / "opa_access_state.py")
        prev_oas = importlib.util.module_from_spec(spec)
        sys.modules["oas_prev_scale"] = prev_oas
        spec.loader.exec_module(prev_oas)
        sys.modules["opa_access_state"] = prev_oas
        spec = importlib.util.spec_from_file_location("access_map_prev_scale", FIXTURES / "access_map.py")
        prev_map = importlib.util.module_from_spec(spec)
        sys.modules["access_map_prev_scale"] = prev_map
        spec.loader.exec_module(prev_map)
    finally:
        if saved is not None:
            sys.modules["opa_access_state"] = saved
    start = time.perf_counter()
    prev_map.MapIndex(ENV, None, {prev_oas.KIND: snapshot, "okta_group_push": None, "okta_group_rules": None}, {})
    return time.perf_counter() - start


def test_the_naming_model_keeps_its_shape_on_a_small_team(db):
    """The same team at 1,200 servers: the shape (shared sets, no partial seal, no truncation) is asserted on every run."""
    client = ScaleClient(servers=1200, people=200, accounts=60)
    stored, items, meta, out = _measure(client, assert_budgets=True)
    assert out["sets"] < 30 + 1 and out["sets"] >= 15 and stored["server_completeness"]["missing"] == 0
    assert sum(1 for k, _o in items if k.startswith("server_set:")) >= out["sets"]


@pytest.mark.perf
@pytest.mark.skipif(os.environ.get("OPA_PERF") != "1", reason="performance test: set OPA_PERF=1 to run")
def test_g1_scale_budgets(db, tmp_path):
    n = int(os.environ.get("OPA_PERF_SERVERS", "10000"))
    client = ScaleClient(servers=n)
    stored, items, meta, out = _measure(client, assert_budgets=(n >= 10000))
    first = _seal(items, meta, "2026-12-11T00:00:00Z")
    sealed_one = sum(len(audit_store._canonical_json(o).encode("utf-8")) for _k, o in items)
    # one more server that matches 10 rules (env=prod and tier=t1 and region=r1 ... the rules on prod, t1, r1 and linux/windows)
    extra = server(client.ids, "srv-extra", {"env": "prod", "tier": "t1", "region": "r1", "system.os_type": "windows"}, rg="rg3", project="p3")
    client.extra["p3"] = [extra]
    model2 = engine.build_access_model(client)
    stored2, _h = engine.redact_model_for_storage_report(model2)
    items2, meta2 = oas.build_items(stored2)
    sealed_two = sum(len(audit_store._canonical_json(o).encode("utf-8")) for _k, o in items2)
    changed = {k for k, o in items2 if dict(items).get(k) != o and k.startswith("server_set:")}
    out.update({"sealed_bytes_after_one_server": sealed_two - sealed_one, "changed_server_sets": len({k.split(":")[1] for k in changed})})
    second = _seal(items2, meta2, "2026-12-12T00:00:00Z")
    start = time.perf_counter()
    am.clear_cache()
    index = am.get_index(ENV)
    current_seconds = time.perf_counter() - start
    full = audit_store.get_config_snapshot(ENV, second["snapshot_id"])
    previous_seconds = _previous_index(full, tmp_path)
    out.update({"map_index_build_seconds": round(index.build_seconds, 2), "map_get_index_seconds": round(current_seconds, 2),
                "map_previous_release_build_seconds": round(previous_seconds, 2), "map_bytes_estimate_MiB": round(index.bytes_estimate / MIB, 1),
                "map_cache_cap_MiB": am.DEFAULT_CACHE_MB, "map_policy_resources": sum(len(v) for v in index.p_res.values())})
    print("\nG1 " + json.dumps(out, sort_keys=True))
    assert index.bytes_estimate <= am.DEFAULT_CACHE_MB * MIB
    assert index.build_seconds <= max(2 * previous_seconds, 2.0), out
    assert out["changed_server_sets"] <= 12 and first["snapshot_id"] != second["snapshot_id"]
