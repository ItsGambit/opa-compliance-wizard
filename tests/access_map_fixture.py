"""A small fictional organisation for the Access map tests: people, OPA groups, policies, a relationship with two assignments, resources,
and (optionally) an Okta group push, with one person in the Okta group but not the OPA group and one OPA member in no Okta group."""
import audit_store
import okta_apps_policies as cap
import opa_access_state as oas

ENV = "88888888-8888-8888-8888-888888888888"

PEOPLE = {  # opa id -> (login, name, groups)
    "ou-alex": ("alex@example.com", "Alex Example", ["g-eng", "g-ops"]),
    "ou-sam": ("sam@example.com", "Sam Sample", ["g-eng"]),
    "ou-lee": ("lee@example.com", "Lee Direct", ["g-eng"]),     # an OPA member of Engineering-Admins in no pushed Okta group
    "ou-kim": ("kim@example.com", "Kim Contractor", ["g-fin"]),
    "ou-zed": ("zed@example.com", "Zed Nogroup", []),
}


def _res(rid, name, kind="individual_server", project="data-platform"):
    return {"kind": "resolved", "id": rid, "name": name, "resource_kind": kind, "project_id": "pr1", "project_name": project}


def model(extra_people=0):
    users = [{"id": uid, "name": login, "status": "ACTIVE", "user_type": "human", "details": {"email": login}, "groups": [{"id": g} for g in gs]}
             for uid, (login, _n, gs) in PEOPLE.items()]
    for i in range(extra_people):   # filler members of Engineering-Admins, to page through
        users.append({"id": f"ou-x{i:03d}", "name": f"x{i:03d}@example.com", "status": "ACTIVE", "user_type": "human", "details": {"email": f"x{i:03d}@example.com"}, "groups": [{"id": "g-eng"}]})
    priv = lambda t, f: [{"privilege_type": t, "flags": f}]  # noqa: E731
    servers = [_res("s1", "prod-db-01"), _res("s2", "prod-app-01"), _res("s3", "=cmd|' /C calc'!A0")]  # the last name is a CSV formula
    return {
        "users": users,
        "groups": [{"id": "g-eng", "name": "Engineering-Admins", "roles": ["end_user"]}, {"id": "g-ops", "name": "Ops", "roles": []}, {"id": "g-fin", "name": "Finance", "roles": []}],
        "policies": [
            {"id": "p-ssh", "name": "SSH access", "active": True, "principals": {"user_groups": [{"id": "g-eng"}]}, "relationship_ids": [],
             "rules": [{"name": "SSH admin", "resource_type": "server_based_resource", "privileges": priv("ssh", ["admin"]), "conditions": [], "resolutions": [servers[0], servers[1]]},
                       {"name": "sudo", "resource_type": "server_based_resource", "privileges": priv("ssh", ["sudo"]), "conditions": [], "resolutions": [servers[1], servers[2]]}]},
            {"id": "p-ops", "name": "Ops approval", "active": True, "principals": {"user_groups": [{"id": "g-ops"}]}, "relationship_ids": [],
             "rules": [{"name": "SSH user", "resource_type": "server_based_resource", "privileges": priv("ssh", ["user"]),
                        "conditions": [{"condition_type": "access_request", "condition_value": {"request_type_name": "Ops request"}}], "resolutions": [servers[0]]}]},
            {"id": "p-rel", "name": "Safe owners", "active": True, "relationship_ids": ["rel1"],
             "principals": {"user_groups": [{"id": "g-fin"}, {"id": "g-ops"}]},
             "rules": [{"name": "Owners", "resource_type": "secret_based_resource", "privileges": priv("secret", ["list"]), "conditions": [],
                        "resolutions": [_res("f9", "Finance vault", "relationship_assignment:secret_folder"), _res("f10", "Ops vault", "relationship_assignment:secret_folder")]}]},
        ],
        "resource_groups": [], "projects": [{"id": "pr1", "name": "data-platform"}],
        "relationships": [{"id": "rel1", "name": "Safe_Owners"}],
        "assignments": [
            {"id": "as-fin", "name": "Finance owners", "relationship_assignments": [{"relationship": {"id": "rel1", "name": "Safe_Owners"}, "principal": {"id": "g-fin"}}],
             "resolved_resources": [_res("f9", "Finance vault", "relationship_assignment:secret_folder")]},
            {"id": "as-ops", "name": "Ops owners", "relationship_assignments": [{"relationship": {"id": "rel1", "name": "Safe_Owners"}, "principal": {"id": "g-ops"}}],
             "resolved_resources": [_res("f10", "Ops vault", "relationship_assignment:secret_folder")]},
        ],
        "warnings": [],
    }


def seal(env=ENV, scan=None, captured_at=None):
    items, meta = oas.build_items(scan or model())
    return audit_store.record_config_snapshot(env, oas.KIND, items, status="ok", source_endpoint=oas.SOURCE_ENDPOINT, meta=meta, captured_at=captured_at)


def seal_okta(env=ENV, captured_at=None, push_status="ACTIVE", ops_status="ERROR", truncated=False):
    """An Okta push: Engineering (Okta) -> Engineering-Admins (OPA) and Operations (Okta) -> Ops (OPA, push error). The target is an APP_GROUP named like the OPA group."""
    people = [["00uALEX", "alex@example.com"], ["00uSAM", "sam@example.com"], ["00uPAT", "pat@example.com"]]   # Pat is not an OPA member
    items = [
        ("mapping:m1", {"kind": "mapping", "id": "m1", "source_group_id": "og-eng", "target_group_id": "ag-eng", "status": push_status, "last_push": "2026-12-01T00:00:00.000Z", "error_summary": None}),
        ("mapping:m2", {"kind": "mapping", "id": "m2", "source_group_id": "og-ops", "target_group_id": "ag-ops", "status": ops_status, "last_push": None, "error_summary": "Group name already exists"}),
        ("group:og-eng", {"kind": "group", "id": "og-eng", "role": "source", "name": "Engineering", "type": "OKTA_GROUP", "members_state": "read", "members_read": 3, "truncated": truncated,
                          "inactive": {"00uSAM": "SUSPENDED"}, "inactive_total": 1}),
        ("group:og-ops", {"kind": "group", "id": "og-ops", "role": "source", "name": "Operations", "type": "OKTA_GROUP", "members_state": "read", "members_read": 1, "truncated": False, "inactive": {}, "inactive_total": 0}),
        ("group:ag-eng", {"kind": "group", "id": "ag-eng", "role": "target", "name": "Engineering-Admins", "type": "APP_GROUP", "members_state": "not_read", "members_read": 0, "truncated": False}),
        ("group:ag-ops", {"kind": "group", "id": "ag-ops", "role": "target", "name": "Ops", "type": "APP_GROUP", "members_state": "not_read", "members_read": 0, "truncated": False}),
        ("members:og-eng:0000", {"kind": "members", "group_id": "og-eng", "people": people}),
        ("members:og-ops:0000", {"kind": "members", "group_id": "og-ops", "people": [["00uALEX", "alex@example.com"]]}),
    ]
    push = audit_store.record_config_snapshot(env, cap.KIND_GROUP_PUSH, items, status="ok", source_endpoint=cap.GROUP_ENDPOINTS[cap.KIND_GROUP_PUSH], meta={}, captured_at=captured_at)
    rules = audit_store.record_config_snapshot(env, cap.KIND_GROUP_RULES, [("rule:r1", {"kind": "group_rule", "id": "r1", "name": "Engineers by department", "status": "ACTIVE",
                                                                                           "assigns_to_group_ids": ["og-eng"], "expression": "user.department==\"Engineering\""})],
                                               status="ok", source_endpoint=cap.GROUP_ENDPOINTS[cap.KIND_GROUP_RULES], meta={}, captured_at=captured_at)
    return push, rules


def hier_model():
    """`model()` with two resource groups (5.62.2): Platform holds the project data-platform (the servers), Finance holds ledger (the two vaults)."""
    m = model()
    m["resource_groups"] = [{"id": "rg1", "name": "Platform Resource Group"}, {"id": "rg2", "name": "Finance Resource Group"}]
    m["projects"] = [{"id": "pr1", "name": "data-platform", "resource_group_id": "rg1"}, {"id": "pr2", "name": "ledger", "resource_group_id": "rg2"}]

    def tag(r):
        if r.get("id") in ("f9", "f10"):
            r.update(project_id="pr2", project_name="ledger", resource_group_id="rg2")
        else:
            r.update(resource_group_id="rg1")
    for p in m["policies"]:
        for rule in p["rules"]:
            for r in rule["resolutions"]:
                tag(r)
    for a in m["assignments"]:
        for r in a["resolved_resources"]:
            tag(r)
    return m
