"""5.61.0 Okta apps, policies, groups and devices, and the links between them -- against a fake shaped like the live
responses (confirmed on a lab tenant 2026-12-09; ids and names here are made up)."""
import json

import pytest

import audit_store
import create_secret_folders as engine
import okta_apps_policies as cap
import okta_links as ln

ENV = "66666666-6666-6666-6666-666666666666"
EVERYONE = "00gEVERYONE0000001"
STAFF = "00gSTAFF000000000001"
CONTRACTORS = "00gCONTRACTORS00001"
GONE = "00gDELETED00000000001"
LONELY = "00gLONELY0000000000001"
U_ALEX, U_SAM, U_KIM = "00uALEX0000000000001", "00uSAM00000000000001", "00uKIM00000000000001"
P_GLOBAL, P_APP, P_APP_UNUSED, P_OAMP, P_MFA = "00pGLOBAL00000000001", "rstAPPPOLICY000000001", "rstUNUSED00000000001", "rstOAMP0000000000001", "00pMFA000000000000001"
A_CRM, A_WIKI, A_BARE = "0oaCRM0000000000001", "0oaWIKI000000000001", "0oaBARE000000000001"
A_OPA = "0oaOPA0000000000001"   # the Okta Privileged Access app (5.62.0: the group push is read from it)
G_ENG, G_OPS, G_ENG_APP, G_OPS_APP, G_RULE = "00gENG000000000000001", "00gOPS000000000000001", "00gAPPENG0000000001", "00gAPPOPS0000000001", "00gRULEGRP00000000001"
RULE_1 = "0prRULE0000000000001"
D_MAC, D_PHONE = "guoMAC0000000000001", "guoPHONE00000000001"
ASSURANCE = "dae000000000000000001"


def _err(status, code="E0000001", summary="x"):
    return engine.OktaApiError(status, "https://example.okta.com/api/v1/x", json.dumps({"errorCode": code, "errorSummary": summary}))


def _user(uid, login, first, last, status="ACTIVE"):
    return {"id": uid, "status": status, "profile": {"login": login, "email": login, "firstName": first, "lastName": last, "mobilePhone": "555-0100"},
            "credentials": {"password": {}, "provider": {"type": "OKTA"}}}


USERS = {U_ALEX: _user(U_ALEX, "alex@example.com", "Alex", "Example"), U_SAM: _user(U_SAM, "sam@example.com", "Sam", "Sample"),
         U_KIM: _user(U_KIM, "kim@example.com", "Kim", "Kontractor")}


def _rule(rid, name, priority, conditions=None, actions=None, status="ACTIVE", rtype="ACCESS_POLICY"):
    return {"id": rid, "name": name, "priority": priority, "status": status, "system": False, "type": rtype, "created": "2026-01-01T00:00:00.000Z",
            "lastUpdated": "2026-01-02T00:00:00.000Z", "conditions": conditions, "actions": actions, "_links": {"self": {"href": "x"}}}


ACCESS_ACTIONS = lambda mode: {"appSignOn": {"access": "ALLOW", "verificationMethod": {"factorMode": mode, "type": "ASSURANCE", "reauthenticateIn": "PT12H"}}}  # noqa: E731


class FakeOkta:
    """Answers the paths the capture reads, in the shapes the live API returned."""

    def __init__(self, fail=None, big_group=False, device_embed=True):
        self.fail = fail or {}
        self.big_group = big_group
        self.device_embed = device_embed
        self.calls = []
        self.policies = {
            "OKTA_SIGN_ON": [{"id": P_GLOBAL, "name": "Global default", "status": "ACTIVE", "priority": 1, "system": True, "description": "d",
                              "conditions": {"people": {"groups": {"include": [EVERYONE]}}}, "type": "OKTA_SIGN_ON", "_links": {}}],
            "ACCESS_POLICY": [
                {"id": P_APP, "name": "CRM sign-in", "status": "ACTIVE", "priority": 1, "system": False, "conditions": None, "type": "ACCESS_POLICY", "_embedded": {"resourceType": "APP"}},
                {"id": P_APP_UNUSED, "name": "Nobody uses this", "status": "ACTIVE", "priority": 2, "system": False, "conditions": None, "type": "ACCESS_POLICY", "_embedded": {"resourceType": "APP"}},
                {"id": P_OAMP, "name": "Okta Account Management Policy", "status": "ACTIVE", "priority": 3, "system": False, "conditions": None, "type": "ACCESS_POLICY",
                 "_embedded": {"resourceType": "END_USER_ACCOUNT_MANAGEMENT"}}],
            "MFA_ENROLL": [{"id": P_MFA, "name": "MFA default", "status": "ACTIVE", "priority": 1, "system": True, "conditions": {"people": {"groups": {"include": [STAFF]}}},
                            "settings": {"type": "AUTHENTICATORS", "authenticators": [{"key": "okta_verify", "enroll": {"self": "REQUIRED"}}]}, "type": "MFA_ENROLL"}],
        }
        self.rules = {
            P_GLOBAL: [_rule("0prG1", "Default Rule", 99, {"people": {"users": {"exclude": []}}, "network": {"connection": "ANYWHERE"}},
                             {"signon": {"access": "ALLOW", "requireFactor": False, "session": {"maxSessionIdleMinutes": 120, "maxSessionLifetimeMinutes": 0, "usePersistentCookie": False}}}, rtype="SIGN_ON")],
            P_APP: [_rule("rulA1", "Managed devices only", 1, {"people": {"groups": {"include": [STAFF], "exclude": [CONTRACTORS]}}, "network": {"connection": "ANYWHERE"},
                                                                "device": {"registered": True, "managed": True, "assurance": {"include": [ASSURANCE]}}}, ACCESS_ACTIONS("2FA")),
                    _rule("rulA2", "Catch-all", 99, {"people": {"users": {"exclude": [U_KIM]}}, "network": {"connection": "ANYWHERE"}}, ACCESS_ACTIONS("1FA"))],
            P_APP_UNUSED: [_rule("rulU1", "Catch-all", 99, None, ACCESS_ACTIONS("2FA"))],
            P_OAMP: [_rule("rulO1", "Password reset", 1, {"people": {"users": {"exclude": []}, "groups": {"exclude": [CONTRACTORS]}}, "network": {"connection": "ANYWHERE"}}, ACCESS_ACTIONS("1FA")),
                     _rule("rulO2", "Inactive rule", 2, None, ACCESS_ACTIONS("1FA"), status="INACTIVE")],
            P_MFA: [_rule("rulM1", "Default Rule", 99, {"people": {"users": {"exclude": []}}}, {"enroll": {"self": "CHALLENGE"}}, rtype="MFA_ENROLL")],
        }
        self.mappings = {P_APP: [{"id": "rsm1", "_links": {"application": {"href": f"https://example.okta.com/api/v1/apps/{A_CRM}"}, "policy": {"href": "x"}}}], P_APP_UNUSED: []}
        self.apps = [
            {"id": A_CRM, "name": "salesforce", "label": "CRM", "status": "ACTIVE", "signOnMode": "SAML_2_0", "created": "2026-01-01T00:00:00.000Z", "lastUpdated": "2026-01-01T00:00:00.000Z",
             "features": ["PUSH_NEW_USERS"], "accessibility": {"selfService": False}, "universalLogout": {"status": "UNSUPPORTED"},
             "credentials": {"oauthClient": {"client_secret": "SHOULD-NEVER-BE-STORED"}}, "settings": {"app": {"secret": "SHOULD-NEVER-BE-STORED"}},
             "_links": {"accessPolicy": {"href": f"https://example.okta.com/api/v1/policies/{P_APP}"}}},
            {"id": A_WIKI, "name": "bookmark", "label": "Wiki", "status": "ACTIVE", "signOnMode": "BOOKMARK", "created": "x", "lastUpdated": "y", "features": [],
             "_links": {"accessPolicy": {"href": f"https://example.okta.com/api/v1/policies/{P_APP}"}}},
            {"id": A_BARE, "name": "bookmark", "label": "Orphan app", "status": "ACTIVE", "signOnMode": "BOOKMARK", "created": "x", "lastUpdated": "y", "features": [], "_links": {}},
            {"id": A_OPA, "name": "okta_privileged_access_sso", "label": "Okta Privileged Access", "status": "ACTIVE", "signOnMode": "SAML_2_0", "created": "x", "lastUpdated": "y",
             "features": ["GROUP_PUSH", "SCIM_PROVISIONING"], "_links": {}},
        ]
        # 5.62.0: group rules and the OPA app's group push, in the shapes a live org returned (2026-12-09; fictional ids and names). The push target is
        # an Okta APP_GROUP whose profile holds only the name, NOT an OPA group id.
        self.group_rules = [{"id": RULE_1, "name": "Engineers by department", "status": "ACTIVE", "type": "group_rule", "lastUpdated": "2026-01-02T00:00:00.000Z",
                             "conditions": {"expression": {"type": "urn:okta:expression:1.0", "value": "user.department==\"Engineering\""}, "people": {"groups": {"exclude": []}}},
                             "actions": {"assignUserToGroups": {"groupIds": [G_ENG]}}}]
        self.push_mappings = {A_OPA: [
            {"id": "gpm1", "sourceGroupId": G_ENG, "targetGroupId": G_ENG_APP, "status": "ACTIVE", "created": "c", "lastUpdated": "l", "lastPush": "2026-12-01T00:00:00.000Z"},
            {"id": "gpm2", "sourceGroupId": G_OPS, "targetGroupId": G_OPS_APP, "status": "ERROR", "errorSummary": "Group name already exists", "created": "c", "lastUpdated": "l", "lastPush": None}]}
        self.opa_members = {G_ENG: [USERS[U_ALEX], USERS[U_SAM]], G_OPS: [USERS[U_KIM]]}
        self.app_groups = {A_CRM: [{"id": STAFF, "priority": 0, "profile": {}, "_links": {}}], A_WIKI: [{"id": EVERYONE, "priority": 0}, {"id": GONE, "priority": 1}], A_BARE: []}
        self.app_users = {
            A_CRM: [{"id": U_ALEX, "scope": "GROUP", "status": "ACTIVE", "credentials": {"userName": "alex-secret-name"}, "profile": {"salary": "SHOULD-NEVER-BE-STORED"}},
                    {"id": U_KIM, "scope": "USER", "status": "ACTIVE", "syncState": "DISABLED", "credentials": {"userName": "kim-app-name"}, "profile": {"salary": "no"},
                     "_embedded": {"user": USERS[U_KIM]}}],
            A_WIKI: [], A_BARE: [],
        }
        self.groups = {
            STAFF: {"id": STAFF, "type": "OKTA_GROUP", "created": "c", "lastMembershipUpdated": "m", "profile": {"name": "Staff", "description": "Employees"}},
            EVERYONE: {"id": EVERYONE, "type": "BUILT_IN", "profile": {"name": "Everyone", "description": "All users"}},
            CONTRACTORS: {"id": CONTRACTORS, "type": "OKTA_GROUP", "profile": {"name": "Contractors", "description": ""}},
            LONELY: {"id": LONELY, "type": "OKTA_GROUP", "profile": {"name": "Unreferenced group", "description": ""}},   # named by nothing
            G_ENG: {"id": G_ENG, "type": "OKTA_GROUP", "profile": {"name": "Engineering", "description": ""}},
            G_OPS: {"id": G_OPS, "type": "OKTA_GROUP", "profile": {"name": "Operations", "description": ""}},
            G_ENG_APP: {"id": G_ENG_APP, "type": "APP_GROUP", "source": {"id": A_OPA}, "profile": {"name": "Engineering-OPA"}},
            G_OPS_APP: {"id": G_OPS_APP, "type": "APP_GROUP", "source": {"id": A_OPA}, "profile": {"name": "Operations-OPA"}},
        }
        self.members = {STAFF: [USERS[U_ALEX], USERS[U_SAM]], CONTRACTORS: [USERS[U_KIM]]}
        self.devices = [
            {"id": D_MAC, "status": "ACTIVE", "created": "c", "lastUpdated": "l", "profile": {"displayName": "alex-mac", "platform": "MACOS", "manufacturer": "APPLE", "model": "Mac", "osVersion": "26.1",
                                                                                          "serialNumber": "SERIAL-SHOULD-NOT-BE-STORED", "udid": "UDID-SHOULD-NOT-BE-STORED", "registered": True,
                                                                                          "secureHardwarePresent": True, "diskEncryptionType": "ALL_INTERNAL_VOLUMES"},
             "_embedded": {"users": [{"created": "c", "managementStatus": "MANAGED", "screenLockType": "BIOMETRIC", "user": USERS[U_ALEX]}]}},
            {"id": D_PHONE, "status": "ACTIVE", "created": "c", "lastUpdated": "l", "profile": {"displayName": "kim-phone", "platform": "IOS", "registered": True},
             "_embedded": {"users": [{"created": "c", "managementStatus": "NOT_MANAGED", "user": USERS[U_KIM]}]}},
        ]
        self.assurances = [{"id": ASSURANCE, "name": "Mac baseline", "platform": "MACOS", "osVersion": {"minimum": "14.0"}, "_links": {}, "createdBy": "x"}]

    def _fail(self, name):
        self.calls.append(name)
        exc = self.fail.get(name)
        if exc is not None:
            raise exc() if callable(exc) else exc

    def list_all(self, path, list_key=None, max_items=100000, stop_at_cap=False):
        base = path.split("?", 1)[0]
        parts = base.strip("/").split("/")
        if base == "/api/v1/policies":
            ptype = path.split("type=")[1]
            self._fail("policies:" + ptype)
            if ptype in ("DEVICE_SIGNAL_COLLECTION", "SESSION_VIOLATION_DETECTION"):
                raise _err(400, "E0000001", "type not supported")
            return list(self.policies.get(ptype, []))
        if len(parts) == 5 and parts[2] == "policies" and parts[4] == "rules":
            self._fail("rules")
            return list(self.rules.get(parts[3], []))
        if len(parts) == 5 and parts[2] == "policies" and parts[4] == "mappings":
            self._fail("mappings")
            return list(self.mappings.get(parts[3], []))
        if base == "/api/v1/device-assurances":
            self._fail("assurances")
            return list(self.assurances)
        if base == "/api/v1/apps":
            self._fail("apps")
            return list(self.apps)
        if len(parts) == 5 and parts[2] == "apps" and parts[4] == "groups":
            self._fail("app_groups")
            return list(self.app_groups.get(parts[3], []))
        if len(parts) == 5 and parts[2] == "apps" and parts[4] == "users":
            self._fail("app_users")
            return list(self.app_users.get(parts[3], []))
        if base == "/api/v1/devices":
            self._fail("devices")
            devices = json.loads(json.dumps(self.devices))
            if not self.device_embed:
                for d in devices:
                    d.pop("_embedded", None)
            return devices
        if base == "/api/v1/groups":
            self._fail("group_list")
            return [{**g, "_links": {}} for g in self.groups.values()]
        if base == "/api/v1/groups/rules":
            self._fail("group_rules")
            return list(self.group_rules)
        if len(parts) == 6 and parts[2] == "apps" and parts[4] == "group-push" and parts[5] == "mappings":
            self._fail("push_mappings")
            return list(self.push_mappings.get(parts[3], []))
        if len(parts) == 5 and parts[2] == "groups" and parts[4] == "users":
            self._fail("group_members")
            if parts[3] in self.opa_members:
                return list(self.opa_members[parts[3]])
            if self.big_group and parts[3] == STAFF:
                return [USERS[U_ALEX]] * max_items
            return list(self.members.get(parts[3], []))
        raise AssertionError("unexpected path " + path)

    def request(self, method, path, body=None, return_headers=False):
        parts = path.strip("/").split("/")
        if parts[2] == "groups":
            self._fail("group")
            if parts[3] not in self.groups:
                raise _err(404, "E0000007", "Not found")
            return self.groups[parts[3]]
        raise AssertionError("unexpected request " + path)

    def get_user(self, uid):
        self._fail("get_user")
        if uid not in USERS:
            raise _err(404, "E0000007", "Not found")
        return USERS[uid]

    def get_device_users(self, device_id):
        self._fail("device_users")
        return [{"managementStatus": "MANAGED", "user": USERS[U_ALEX]}]


@pytest.fixture
def stored(tmp_audit_store):
    """A full capture of the fake, stored."""
    audit_store.run_migrations()
    snaps = cap.capture_and_store(ENV, FakeOkta())
    return snaps


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def test_category_names_the_account_management_policy_by_what_okta_says_it_is_not_by_its_name():
    assert cap.category_of("OKTA_SIGN_ON") == "global_session"
    assert cap.category_of("ACCESS_POLICY", "APP") == "app_sign_in"
    assert cap.category_of("ACCESS_POLICY", "END_USER_ACCOUNT_MANAGEMENT") == "account_management"
    assert cap.category_of("ACCESS_POLICY", None) == "app_sign_in"
    assert cap.category_of("MFA_ENROLL") == "mfa_enrollment"
    assert cap.category_of("ENTITY_RISK") == "other"


def test_ids_are_read_from_links_and_anything_odd_is_dropped():
    assert cap._id_from_href("https://x.okta.com/api/v1/apps/0oaABCDEF123456?x=1") == "0oaABCDEF123456"
    assert cap._id_from_href("https://x.okta.com/api/v1/") is None  # "v1" is too short to be an Okta id
    assert cap._id_from_href(None) is None
    assert cap._id_from_href("https://x.okta.com/a b") is None


# ---------------------------------------------------------------------------
# capture
# ---------------------------------------------------------------------------
def test_capture_policies_reads_every_type_rules_mappings_and_assurances(tmp_audit_store):
    result = cap.capture_policies(FakeOkta())
    assert result["status"] == "ok"
    items = dict(result["items"])
    assert f"policy:{P_GLOBAL}" in items and f"policy:{P_OAMP}" in items and f"device_assurance:{ASSURANCE}" in items
    app_policy = items[f"policy:{P_APP}"]
    assert app_policy["category"] == "app_sign_in" and app_policy["app_ids"] == [A_CRM] and app_policy["mappings_state"] == "read"
    assert [r["priority"] for r in app_policy["rules"]] == [1, 99]
    oamp = items[f"policy:{P_OAMP}"]
    assert oamp["category"] == "account_management" and oamp["mappings_state"] == "not_supported_by_okta" and oamp["app_ids"] is None
    assert all("_links" not in r for r in oamp["rules"])
    assert items[f"policy:{P_MFA}"]["settings"]["authenticators"][0]["key"] == "okta_verify"
    assert "createdBy" not in items[f"device_assurance:{ASSURANCE}"]
    assert result["meta"]["unavailable_types"] == ["DEVICE_SIGNAL_COLLECTION"] and result["meta"]["rules_total"] == 7


def test_a_policy_type_the_org_does_not_offer_is_noted_not_an_error(tmp_audit_store):
    meta = cap.capture_policies(FakeOkta())["meta"]
    assert "DEVICE_SIGNAL_COLLECTION" in meta["unavailable_types"] and meta["unreadable"] == []


def test_a_token_that_cannot_read_policies_is_recorded_as_refused_with_nothing_read(tmp_audit_store):
    fake = FakeOkta(fail={"policies:OKTA_SIGN_ON": lambda: _err(403, "E0000006", "no permission")})
    result = cap.capture_policies(fake)
    assert result["status"] == "refused" and result["items"] == []
    audit_store.run_migrations()
    snap = audit_store.record_config_snapshot(ENV, cap.KIND_POLICIES, result["items"], status=result["status"], source_endpoint=result["source_endpoint"], meta=result["meta"])
    assert snap["status"] == "refused" and snap["item_count"] == 0


def test_one_unreadable_rule_list_is_reported_and_the_rest_is_kept(tmp_audit_store):
    calls = {"n": 0}

    def fail_once():
        calls["n"] += 1
        return _err(500, "E0000009", "boom") if calls["n"] == 1 else None
    fake = FakeOkta()
    original = fake.list_all

    def flaky(path, *a, **k):
        if path.endswith("/rules") and calls["n"] == 0:
            calls["n"] += 1
            raise _err(500, "E0000009", "boom")
        return original(path, *a, **k)
    fake.list_all = flaky
    result = cap.capture_policies(fake)
    assert result["status"] == "ok" and len(result["meta"]["unreadable"]) == 1 and result["meta"]["unreadable"][0]["part"] == "policy_rules"
    unread = [o for k, o in result["items"] if k.startswith("policy:") and o["rules"] is None]
    assert len(unread) == 1


def test_capture_apps_keeps_configuration_only_and_never_a_secret_or_an_app_profile(tmp_audit_store):
    result = cap.capture_apps(FakeOkta())
    text = json.dumps(result["items"])
    for forbidden in ("SHOULD-NEVER-BE-STORED", "alex-secret-name", "kim-app-name", "client_secret", "mobilePhone", "555-0100", "credentials"):
        assert forbidden not in text
    items = dict(result["items"])
    crm = items[f"app:{A_CRM}"]
    assert crm["access_policy_id"] == P_APP and crm["sign_on_mode"] == "SAML_2_0" and items[f"app:{A_BARE}"]["access_policy_id"] is None
    assign = items[f"app_assignments:{A_CRM}"]
    assert [u["id"] for u in assign["direct_users"]] == [U_KIM] and assign["group_users_count"] == 1 and assign["groups"] == [{"id": STAFF, "priority": 0}]
    assert assign["direct_users"][0]["login"] == "kim@example.com" and assign["direct_users"][0]["sync_state"] == "DISABLED"


def test_app_assignments_longer_than_the_read_limit_are_flagged_not_silently_cut(tmp_audit_store, monkeypatch):
    monkeypatch.setattr(cap, "MAX_APP_USERS_READ", 2)
    fake = FakeOkta()
    fake.app_users[A_CRM] = [{"id": f"00uMANY{i:010d}", "scope": "GROUP", "status": "ACTIVE"} for i in range(5)]
    result = cap.capture_apps(fake)
    assert dict(result["items"])[f"app_assignments:{A_CRM}"]["truncated"] is True and result["meta"]["truncated_assignments"] == 1


def test_capture_devices_drops_hardware_identifiers_and_keeps_the_users(tmp_audit_store):
    result = cap.capture_devices(FakeOkta())
    text = json.dumps(result["items"])
    assert "SERIAL-SHOULD-NOT-BE-STORED" not in text and "UDID-SHOULD-NOT-BE-STORED" not in text and "mobilePhone" not in text
    mac = dict(result["items"])[f"device:{D_MAC}"]
    assert mac["platform"] == "MACOS" and mac["users"][0]["management_status"] == "MANAGED" and mac["users"][0]["login"] == "alex@example.com"


def test_a_device_listing_that_ignores_expand_falls_back_to_the_per_device_call(tmp_audit_store):
    result = cap.capture_devices(FakeOkta(device_embed=False))
    mac = dict(result["items"])[f"device:{D_MAC}"]
    assert mac["users"][0]["management_status"] == "MANAGED"


def test_directory_reads_only_the_groups_and_users_that_are_named(tmp_audit_store):
    fake = FakeOkta()
    pol = cap.capture_policies(fake)
    apps = cap.capture_apps(fake)
    result = cap.capture_directory(fake, [o for k, o in pol["items"] if k.startswith("policy:")], [o for k, o in apps["items"] if k.startswith("app_assignments:")])
    items = dict(result["items"])
    assert set(k for k in items if k.startswith("group:")) == {f"group:{g}" for g in (STAFF, EVERYONE, CONTRACTORS, GONE, LONELY, G_ENG, G_OPS, G_ENG_APP, G_OPS_APP)}  # every group, named or not
    assert items[f"group:{LONELY}"]["named"] is False and items[f"group:{STAFF}"]["named"] is True
    assert items[f"group:{EVERYONE}"]["members_state"] == "everyone" and items[f"group:{EVERYONE}"]["members"] == []
    assert items[f"group:{GONE}"]["missing"] is True and result["meta"]["missing_groups"] == 1
    assert items[f"group:{STAFF}"]["members"] == sorted([U_ALEX, U_SAM])
    assert items[f"user:{U_KIM}"]["login"] == "kim@example.com" and "mobilePhone" not in json.dumps(items)
    assert not any("members" in o and o.get("name") == "Everyone" and o["members"] for o in items.values() if o["kind"] == "group")


def test_a_group_longer_than_the_member_limit_is_flagged_partial(tmp_audit_store, monkeypatch):
    monkeypatch.setattr(cap, "MAX_GROUP_MEMBERS", 3)
    fake = FakeOkta(big_group=True)
    result = cap.capture_directory(fake, [], [{"groups": [{"id": STAFF}]}])
    assert dict(result["items"])[f"group:{STAFF}"]["truncated"] is True and result["meta"]["truncated_groups"] == 1


def test_a_deleted_user_named_by_a_rule_is_kept_as_missing(tmp_audit_store):
    fake = FakeOkta()
    result = cap.capture_directory(fake, [{"conditions": None, "rules": [{"conditions": {"people": {"users": {"include": ["00uGONE000000000001"]}}}}]}], [])
    assert dict(result["items"])["user:00uGONE000000000001"] == {"kind": "user", "id": "00uGONE000000000001", "missing": True}


def test_capture_and_store_records_four_sealed_snapshots(stored):
    assert set(stored) == set(cap.KINDS) | set(cap.GROUP_KINDS) and all(s["status"] == "ok" for s in stored.values())
    for kind, snap in stored.items():
        assert audit_store.verify_config_snapshot(ENV, snap["snapshot_id"])["valid"] is True, kind


def test_when_the_policies_and_apps_are_both_refused_there_is_no_directory_snapshot(tmp_audit_store):
    audit_store.run_migrations()
    refuse = lambda: _err(403, "E0000006")  # noqa: E731
    fake = FakeOkta(fail={"policies:OKTA_SIGN_ON": refuse, "apps": refuse})
    snaps = cap.capture_and_store(ENV, fake)
    assert snaps[cap.KIND_POLICIES]["status"] == "refused" and snaps[cap.KIND_APPS]["status"] == "refused" and cap.KIND_DIRECTORY not in snaps


def test_the_automatic_capture_waits_a_day_after_a_good_one_and_a_day_after_a_refusal(tmp_audit_store):
    from datetime import datetime, timedelta, timezone
    audit_store.run_migrations()
    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    assert cap.capture_if_due(ENV, FakeOkta(), now=t0) is not None
    assert cap.capture_if_due(ENV, FakeOkta(), now=t0 + timedelta(hours=7)) is None
    assert cap.capture_if_due(ENV, FakeOkta(), now=t0 + timedelta(hours=22)) is None
    assert cap.capture_if_due(ENV, FakeOkta(), now=t0 + timedelta(hours=24)) is not None
    refuse = lambda: _err(403, "E0000006")  # noqa: E731
    t1 = t0 + timedelta(days=2)
    assert cap.capture_if_due(ENV, FakeOkta(fail={"policies:OKTA_SIGN_ON": refuse}), now=t1) is not None
    assert cap.capture_if_due(ENV, FakeOkta(), now=t1 + timedelta(hours=7)) is None
    assert cap.capture_if_due(ENV, FakeOkta(), now=t1 + timedelta(hours=25)) is not None


# ---------------------------------------------------------------------------
# the report
# ---------------------------------------------------------------------------
def test_report_states_before_and_after_a_capture(tmp_audit_store):
    audit_store.run_migrations()
    assert ln.build_report(ENV)["state"] == "never_captured"
    refuse = lambda: _err(403, "E0000006")  # noqa: E731
    cap.capture_and_store(ENV, FakeOkta(fail={"policies:OKTA_SIGN_ON": refuse, "apps": refuse}))
    report = ln.build_report(ENV)
    assert report["state"] == "refused" and "cannot read policies" in report["message"]
    cap.capture_and_store(ENV, FakeOkta(), captured_at="2026-12-05T10:00:00.000Z")
    ok = ln.build_report(ENV)
    assert ok["state"] == "ok" and ok["summary"]["policies"]["total"] == 5
    assert ln.build_report(ENV, as_of="2026-12-06")["state"] == "ok"
    assert ln.build_report(ENV, as_of="2020-01-01")["state"] in ("no_snapshot_for_date", "refused", "error")


def test_report_groups_policies_into_the_four_kinds_the_owner_asked_for(stored):
    r = ln.build_report(ENV)
    by = r["summary"]["policies"]["by_category"]
    assert by["global_session"]["policies"] == 1 and by["app_sign_in"]["policies"] == 2 and by["account_management"]["policies"] == 1 and by["mfa_enrollment"]["policies"] == 1
    assert [p["category"] for p in r["policies"]] == ["global_session", "app_sign_in", "app_sign_in", "account_management", "mfa_enrollment"]
    oamp = next(p for p in r["policies"] if p["category"] == "account_management")
    assert oamp["mappings_state"] == "not_supported_by_okta" and oamp["apps"] == [] and oamp["active_rule_count"] == 1


def test_an_app_is_linked_to_its_policy_by_the_apps_own_link_and_by_the_mapping(stored):
    r = ln.build_report(ENV)
    apps = {a["id"]: a for a in r["apps"]}
    assert apps[A_CRM]["policy"]["id"] == P_APP and apps[A_WIKI]["policy"]["id"] == P_APP and apps[A_BARE]["policy"] is None
    policy = next(p for p in r["policies"] if p["id"] == P_APP)
    assert {a["id"] for a in policy["apps"]} == {A_CRM, A_WIKI}
    assert apps[A_CRM]["groups"][0]["name"] == "Staff" and apps[A_CRM]["direct_users_count"] == 1 and "direct_users" not in apps[A_CRM]
    assert sorted(g["name"] for g in apps[A_WIKI]["groups"]) == ["00gDELETED00000000001 (deleted)", "Everyone"]


def test_device_rules_count_the_devices_that_meet_registered_and_managed(stored):
    r = ln.build_report(ENV)
    policy = next(p for p in r["policies"] if p["id"] == P_APP)
    rule = policy["device_rules"][0]
    assert rule["rule"] == "Managed devices only" and rule["registered"] is True and rule["managed"] is True
    assert rule["assurance"] == [{"id": ASSURANCE, "name": "Mac baseline", "platform": "MACOS"}]
    assert rule["matching_devices"] == 1  # the Mac is managed, registered and on the assurance policy's platform; the phone is not managed
    summary = r["summary"]["devices"]
    assert summary["total"] == 2 and summary["managed"] == 1 and summary["by_platform"] == {"IOS": 1, "MACOS": 1}


def test_observations_are_candidates_with_a_reason(stored):
    codes = {(o["code"], o["label"]) for o in ln.build_report(ENV)["observations"]}
    assert ("app_no_sign_in_policy", "Orphan app") in codes
    assert ("app_unassigned", "Orphan app") in codes
    assert ("app_direct_assignments", "CRM") in codes
    assert ("rule_one_factor_anywhere", "CRM sign-in") in codes
    assert ("policy_unused", "Nobody uses this") in codes
    assert ("group_deleted", GONE) in codes


def test_inactive_rules_do_not_raise_the_one_factor_observation(stored):
    labels = [o["label"] for o in ln.build_report(ENV)["observations"] if o["code"] == "rule_one_factor_anywhere"]
    assert labels.count("Okta Account Management Policy") == 1  # the active 1FA rule only, not the inactive one


def test_the_report_carries_no_secret_or_hardware_identifier(stored):
    text = json.dumps(ln.build_report(ENV))
    for forbidden in ("SHOULD-NEVER-BE-STORED", "SERIAL-SHOULD-NOT", "UDID-SHOULD-NOT", "alex-secret-name", "555-0100"):
        assert forbidden not in text


# ---------------------------------------------------------------------------
# people conditions and links
# ---------------------------------------------------------------------------
def _model():
    return ln.Model(ENV)


def test_people_match_include_exclude_and_unknown(stored):
    m = _model()
    include_staff = {"people": {"groups": {"include": [STAFF]}}}
    assert m.people_match(include_staff, U_ALEX) == "yes"
    assert m.people_match(include_staff, U_KIM) == "no"
    exclude_contractors = {"people": {"groups": {"include": [STAFF], "exclude": [CONTRACTORS]}}}
    assert m.people_match(exclude_contractors, U_ALEX) == "yes"
    assert m.people_match({"people": {"groups": {"exclude": [CONTRACTORS]}}}, U_KIM) == "no"   # no include list = everyone, minus the excluded
    assert m.people_match({"people": {"users": {"exclude": [U_KIM]}}}, U_KIM) == "no"
    assert m.people_match(None, U_SAM) == "yes"
    assert m.people_match({"people": {"groups": {"include": [EVERYONE]}}}, U_SAM) == "yes"  # Everyone: every user, its member list is not read
    assert m.people_match({"people": {"groups": {"include": [GONE]}}}, U_SAM) == "unknown"  # a deleted group: membership cannot be known


def test_a_partial_group_makes_a_no_into_unknown_never_a_false_no(stored, monkeypatch):
    m = _model()
    m.groups[STAFF]["truncated"] = True
    assert m.people_match({"people": {"groups": {"include": [STAFF]}}}, U_KIM) == "unknown"
    assert m.people_match({"people": {"groups": {"include": [STAFF]}}}, U_ALEX) == "yes"  # a member found is a member


def test_user_links_follow_groups_to_apps_to_policies_to_rules_and_devices(stored):
    out = ln.links_for(ENV, "user", U_ALEX)
    sec = {s["key"]: s for s in out["sections"]}
    assert "Staff" in [i["label"] for i in sec["groups"]["items"]]
    apps = {i["label"]: i["via"] for i in sec["apps"]["items"]}
    assert apps["CRM"] == "via group Staff"
    assert "via group Everyone" in apps["Wiki"] and "(deleted) (membership not fully read)" in apps["Wiki"]  # the stale group is shown, never silently dropped
    assert {i["label"] for i in sec["app_policies"]["items"]} == {"CRM sign-in"}
    assert [i["label"] for i in sec["devices"]["items"]] == ["alex-mac"] and sec["devices"]["items"][0]["via"] == "MANAGED"
    assert {i["label"] for i in sec["policies"]["items"]} == {"Global default", "MFA default"}
    assert any("Password reset" in i["label"] for i in sec["account_management"]["items"])
    rules = [i["label"] for i in sec["app_rules"]["items"]]
    assert "CRM sign-in - Managed devices only" in rules and "CRM sign-in - Catch-all" in rules


def test_a_contractor_is_excluded_by_the_rules_that_name_the_contractor_group(stored):
    out = ln.links_for(ENV, "user", U_KIM)
    sec = {s["key"]: s for s in out["sections"]}
    assert "Managed devices only" not in " ".join(i["label"] for i in sec["app_rules"]["items"])
    assert not any("Password reset" in i["label"] for i in sec["account_management"]["items"])
    assert {i["label"]: i["via"] for i in sec["apps"]["items"]}["CRM"] == "assigned directly"


def test_group_app_policy_and_device_links(stored):
    g = {s["key"]: s for s in ln.links_for(ENV, "group", STAFF)["sections"]}
    assert g["members"]["total"] == 2 and [i["label"] for i in g["apps"]["items"]] == ["CRM"] and {i["label"] for i in g["policies"]["items"]} >= {"CRM sign-in", "MFA default"}
    assert [i["label"] for i in g["devices"]["items"]] == ["alex-mac"]
    a = {s["key"]: s for s in ln.links_for(ENV, "app", A_CRM)["sections"]}
    assert a["policy"]["items"][0]["label"] == "CRM sign-in" and [i["label"] for i in a["users"]["items"]] == ["Kim Kontractor"]
    p = {s["key"]: s for s in ln.links_for(ENV, "policy", P_APP)["sections"]}
    assert {i["label"] for i in p["apps"]["items"]} == {"CRM", "Wiki"} and {i["label"] for i in p["groups"]["items"]} == {"Staff", "Contractors"}
    assert [i["label"] for i in p["devices"]["items"]] == ["alex-mac"]
    d = {s["key"]: s for s in ln.links_for(ENV, "device", D_PHONE)["sections"]}
    assert [i["label"] for i in d["users"]["items"]] == ["Kim Kontractor"] and d["rules"]["total"] == 0
    d2 = {s["key"]: s for s in ln.links_for(ENV, "device", D_MAC)["sections"]}
    assert d2["rules"]["total"] == 1


def test_the_account_management_policy_says_why_it_has_no_apps(stored):
    p = {s["key"]: s for s in ln.links_for(ENV, "policy", P_OAMP)["sections"]}
    assert p["apps"]["total"] == 0 and "does not list mappings" in p["apps"]["note"]


def test_unknown_ids_and_bad_entities(stored):
    assert ln.links_for(ENV, "user", "00uNOSUCH") is None
    with pytest.raises(ValueError):
        ln.links_for(ENV, "robot", "x")
    assert ln.policy_detail(ENV, "nope") is None


def test_search_finds_by_name_login_or_id_and_needs_two_characters(stored):
    assert [i["label"] for i in ln.search(ENV, "user", "kim@")] == ["Kim Kontractor"]
    assert ln.search(ENV, "user", "k") == []
    assert [i["label"] for i in ln.search(ENV, "app", "crm")] == ["CRM"]
    assert [i["label"] for i in ln.search(ENV, "policy", "account")] == ["Okta Account Management Policy"]
    assert [i["label"] for i in ln.search(ENV, "device", "phone")] == ["kim-phone"]
    assert [i["label"] for i in ln.search(ENV, "group", "contract")] == ["Contractors"]


def test_policy_detail_carries_the_rules_with_who_and_what(stored):
    detail = ln.policy_detail(ENV, P_APP)
    rule = detail["rules"][0]
    assert rule["who"]["include_groups"] == ["Staff"] and rule["who"]["exclude_groups"] == ["Contractors"]
    assert rule["summary"]["factor"] == "2FA" and rule["summary"]["access"] == "ALLOW" and rule["summary"]["reauthenticate_in"] == "PT12H"
    sign_on = ln.policy_detail(ENV, P_GLOBAL)["rules"][0]["summary"]
    assert sign_on["factor"] == "No MFA required" and sign_on["session"]["idle_minutes"] == 120


def test_the_model_is_reused_until_a_newer_snapshot_lands(stored):
    first = ln.get_model(ENV)
    assert ln.get_model(ENV) is first
    cap.capture_and_store(ENV, FakeOkta(), captured_at="2099-01-01T00:00:00.000Z")
    assert ln.get_model(ENV) is first            # nothing changed, so nothing was stored and the model is still right
    changed = FakeOkta()
    changed.devices = changed.devices[:1]
    cap.capture_and_store(ENV, changed, captured_at="2099-01-02T00:00:00.000Z")
    assert ln.get_model(ENV) is not first


def test_a_users_status_is_never_the_status_of_an_app_assignment(tmp_audit_store):
    audit_store.run_migrations()
    fake = FakeOkta()
    only = "00uONLYASSIGNED0001"
    fake.app_users[A_WIKI] = [{"id": only, "scope": "USER", "status": "PROVISIONED", "_embedded": {"user": _user(only, "only@example.com", "Only", "Assigned", status="STAGED")}}]
    cap.capture_and_store(ENV, fake)
    m = ln.get_model(ENV)
    assert m.users[only]["login"] == "only@example.com" and m.users[only]["status"] is None  # named from the assignment, status unknown
    assert m.users[U_KIM]["status"] == "ACTIVE"  # a user in the directory carries Okta's own status
