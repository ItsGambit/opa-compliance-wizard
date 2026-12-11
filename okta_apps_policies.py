"""Okta apps, policies, groups and devices, and how they link (5.61.0).

READ-ONLY against Okta. A capture reads Okta once and stores FOUR chained configuration snapshots (sealed into the same
evidence chain as the Okta Admins report, see audit_store.record_config_snapshot); the report and every link shown on screen
are computed from the stored snapshots, never from a live call, so "as of the audit date" is the same code path as "now".

Snapshot kinds
  okta_policies    every policy of the types in POLICY_TYPES with its rules and the apps it is mapped to, plus the device
                   assurance policies the rules refer to.
  okta_apps        every application (configuration only: no credentials, no settings), which sign-in policy it uses,
                   the groups assigned to it and the users assigned to it directly.
  okta_directory   the groups and users the apps and policies POINT AT: group names and members, user names. Only what is
                   referenced is read, so it is bounded by the configuration, not by the size of the org.
  okta_devices     Okta's device inventory and the users each device is associated with.

Which Okta policy is which (confirmed live, 2026-12-09, and in Okta's OpenAPI spec):
  Global session policy        type OKTA_SIGN_ON
  App sign-in policy           type ACCESS_POLICY, `_embedded.resourceType` = APP
  Account management policy    type ACCESS_POLICY, `_embedded.resourceType` = END_USER_ACCOUNT_MANAGEMENT. It is not a
                               separate type, and Okta refuses `GET /policies/{id}/mappings` for it (HTTP 400,
                               "This operation isn't supported in the Okta account management policy"): it applies to
                               every user's own account actions, not to an app.
  MFA (authenticator enrollment) policy   type MFA_ENROLL

Privacy rules, enforced at capture: an application keeps a fixed list of configuration fields (never `credentials` or
`settings`); an app assignment keeps the user id, how it was assigned and its status (never the user's app profile or the
app user name); a user keeps id, status, login, email and first/last name only; a device keeps no serial number, UDID, IMEI
or MEID. Tokens never appear in a snapshot, a log line or a message here.

What the links are and are not: they are the configuration as Okta states it (who is assigned to what, which policy a rule
names, which group a condition includes or excludes). They are NOT a simulation of Okta's policy evaluation: network
zones, device state, risk and time are not evaluated, and a rule match here means only that the rule's people condition
names the user or one of the user's groups."""
import re
import time
import urllib.parse
from datetime import datetime, timezone

import audit_store
import okta_admins as oa

KIND_POLICIES = "okta_policies"
KIND_APPS = "okta_apps"
KIND_DIRECTORY = "okta_directory"
KIND_DEVICES = "okta_devices"
KINDS = (KIND_POLICIES, KIND_APPS, KIND_DIRECTORY, KIND_DEVICES)
# 5.62.0 (tracker #159): Okta group rules and the OPA app's group push, read last with their own time. They are kept out of KINDS so the
# 5.61.0 report, its links model and its "N of 4 parts" wording are unchanged; the Access map reads them.
KIND_GROUP_RULES = "okta_group_rules"
KIND_GROUP_PUSH = "okta_group_push"
GROUP_KINDS = (KIND_GROUP_RULES, KIND_GROUP_PUSH)
CAPTURE_KIND = "okta_apps_policies"  # the one capture/refresh step that records all of them

# (Okta policy type, plain-English label). The four the report is built around come first.
POLICY_TYPES = (
    ("OKTA_SIGN_ON", "Global session policy"),
    ("ACCESS_POLICY", "App sign-in policy"),
    ("MFA_ENROLL", "Authenticator enrollment (MFA) policy"),
    ("PASSWORD", "Password policy"),
    ("PROFILE_ENROLLMENT", "Profile enrollment policy"),
    ("ENTITY_RISK", "Entity risk policy"),
    ("IDP_DISCOVERY", "IdP discovery policy"),
    ("POST_AUTH_SESSION", "Session violation enforcement policy"),
    ("CLIENT_UPDATE", "Client update policy"),
    ("DEVICE_SIGNAL_COLLECTION", "Device signal collection policy"),
)
CATEGORY_LABELS = {
    "global_session": "Global session policy",
    "app_sign_in": "App sign-in policy",
    "account_management": "Okta account management policy",
    "mfa_enrollment": "MFA (authenticator enrollment) policy",
    "password": "Password policy",
    "profile_enrollment": "Profile enrollment policy",
    "other": "Other policy",
}
CATEGORY_ORDER = ("global_session", "app_sign_in", "account_management", "mfa_enrollment", "password", "profile_enrollment", "other")
ACCOUNT_MANAGEMENT_RESOURCE_TYPE = "END_USER_ACCOUNT_MANAGEMENT"

MISSING_POLICIES_MESSAGE = (
    "Your Okta token cannot read policies; this report needs a token whose admin can view policies and applications "
    "(for example Read-only Administrator, or a custom admin role with that permission). An OIDC app needs the scopes okta.policies.read "
    "and okta.apps.read; reading group push mappings also needs the app to hold the Super Administrator role (while the app is granted read scopes only, it still cannot change anything)."
)

CAPTURE_OFF_MESSAGE = ("The Okta apps, policies and groups capture is turned off for this environment (Sync settings > Okta apps, policies and groups capture). "
                       "The snapshots already stored are kept and can still be viewed.")

MAX_POLICIES = 2000
MAX_RULES_PER_POLICY = 500
MAX_APPS = 5000
MAX_APP_USERS_READ = 1200      # assignments read per app (6 pages); direct (USER-scope) ones are kept. Okta cannot filter this list by scope,
                               # so reading it all just to count group-sourced ones is not done: past this, direct ones may be missed (marked)
MAX_DIRECT_USERS_KEPT = 1000   # direct assignments kept per app (the rest are counted)
DIRECT_USERS_WITH_DETAIL = 100  # of those, this many keep login, e-mail and names; the rest keep id and status only (names are in the directory
                                # snapshot when the user is in a referenced group). Keeps one app's item far below the store's size limit.
MAX_GROUPS = 1000              # groups an app is assigned to (read per app), and named groups missing from the list that are fetched one by one
MAX_GROUPS_LISTED = 5000       # groups listed per capture (every group in the org)
MAX_NAMED_GROUP_MEMBER_READS = 1000   # groups an app or policy names whose members are read per capture (as before the all-groups change)
MAX_OTHER_GROUP_MEMBER_READS = 500    # then up to this many more of the groups nothing names, by name
MAX_GROUP_MEMBERS = 5000       # members read per group (BUILT_IN groups such as Everyone are never read)
MAX_REFERENCED_USERS = 1000    # users named by a policy condition that are looked up one by one
MAX_DIRECTORY_USERS = 25000    # users kept in one directory snapshot
MAX_DEVICES = 20000
MAX_GROUP_RULES = 2000
MAX_PUSH_MAPPINGS = 5000       # mappings of the OPA app read (Okta pages up to 1,000)
MAX_PUSH_SOURCE_MEMBERS = 25000   # members read per push-source group (the map follows people past the 5,000 of other groups); partial above it
PUSH_MEMBER_CHUNK = 2000       # [id, login] pairs per stored member item (an item is limited to 256 KiB)
MAX_PUSH_INACTIVE = 2000       # members who are suspended or deprovisioned that are named (the rest are counted)
GROUP_BUDGET_SECS = 10 * 60    # the group part's own time, run after the four parts above; never taken from theirs
OPA_APP_NAME_PREFIX = "okta_privileged_access"
ITEM_SOFT_LIMIT = 200 * 1024   # an item is trimmed below the store's 256 KiB hard limit
DESCRIPTION_CHARS = 500

AUTO_CAPTURE_MIN_INTERVAL_HOURS = 23   # a daily capture (5.61.0 review): a run at the same time each day is never "too soon"
AUTO_CAPTURE_RETRY_AFTER_FAILURE_HOURS = 24
CAPTURE_BUDGET_SECS = 20 * 60          # this step's own time, never taken from the Okta part's shared 30 minutes (see capture_and_store)
MARGIN_SECS = 180                      # the step always stops this long before the Okta part's shared deadline
MIN_BUDGET_SECS = 60                   # ... and does not start unless it has at least this much time of its own

_ID_RE = re.compile(r"^[A-Za-z0-9_-]{6,64}$")


def _now():
    return datetime.now(timezone.utc)


class BudgetExceeded(Exception):
    """This step used its own time. It stops at the next call; what is already read is not stored for the kind it was in."""


class Budget:
    def __init__(self, seconds, clock=time.monotonic):
        self._clock, self._end = clock, clock() + seconds

    def check(self):
        if self._clock() > self._end:
            raise BudgetExceeded("the apps and policies step used its time")


def _checkpoint(budget):
    """The cancel flag (a Stop, the Okta part's shared deadline) and this step's own budget, between two Okta calls."""
    from create_secret_folders import checkpoint
    checkpoint()
    if budget is not None:
        budget.check()


def _text(value, limit=None):
    if not isinstance(value, str):
        return None
    return value[:limit] if limit else value


def _id_from_href(href):
    """The Okta id at the end of a `_links` href (…/policies/rst123), or None."""
    if not isinstance(href, str):
        return None
    tail = href.split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1]
    return tail if _ID_RE.match(tail) else None


def _link_id(raw, name):
    links = raw.get("_links") if isinstance(raw, dict) else None
    link = links.get(name) if isinstance(links, dict) else None
    return _id_from_href(link.get("href")) if isinstance(link, dict) else None


def category_of(policy_type, resource_type=None):
    if policy_type == "OKTA_SIGN_ON":
        return "global_session"
    if policy_type == "ACCESS_POLICY":
        return "account_management" if resource_type == ACCOUNT_MANAGEMENT_RESOURCE_TYPE else "app_sign_in"
    return {"MFA_ENROLL": "mfa_enrollment", "PASSWORD": "password", "PROFILE_ENROLLMENT": "profile_enrollment"}.get(policy_type, "other")


def _fit(obj, list_key):
    """Keeps an item under the store's size limit by dropping trailing members of `list_key`, and says so."""
    import json
    while len(json.dumps(obj, ensure_ascii=False).encode("utf-8")) > ITEM_SOFT_LIMIT and obj.get(list_key):
        obj[list_key] = obj[list_key][: max(len(obj[list_key]) // 2, 0)]
        obj["truncated"] = True
    return obj


# ---------------------------------------------------------------------------
# Capture: policies
# ---------------------------------------------------------------------------
def _clean_rule(raw):
    if not isinstance(raw, dict) or not isinstance(raw.get("id"), str):
        return None
    return {
        "id": raw["id"], "name": _text(raw.get("name")), "status": _text(raw.get("status")), "priority": raw.get("priority") if isinstance(raw.get("priority"), int) else None,
        "system": bool(raw.get("system")), "type": _text(raw.get("type")), "created": _text(raw.get("created")), "lastUpdated": _text(raw.get("lastUpdated")),
        "conditions": raw.get("conditions") if isinstance(raw.get("conditions"), dict) else None,
        "actions": raw.get("actions") if isinstance(raw.get("actions"), dict) else None,
    }


def _clean_assurance(raw):
    if not isinstance(raw, dict) or not isinstance(raw.get("id"), str):
        return None
    obj = {k: v for k, v in raw.items() if k != "_links" and k != "createdBy" and k != "lastUpdatedBy"}
    obj["kind"] = "device_assurance"
    return obj


def capture_policies(okta_client, budget=None):
    """{"status","items","meta","source_endpoint"} for audit_store.record_config_snapshot. status ok / refused / error as in
    okta_admins.capture_okta_admins: refused when Okta refuses the first policy list (the token cannot read policies)."""
    from create_secret_folders import OktaApiError
    meta = {"unreadable": [], "unavailable_types": [], "policies_total": 0, "rules_total": 0}
    source = "/api/v1/policies"
    items, policies = [], []
    for index, (ptype, _label) in enumerate(POLICY_TYPES):
        _checkpoint(budget)
        try:
            listed = okta_client.list_all(f"/api/v1/policies?type={ptype}", max_items=MAX_POLICIES)
        except OktaApiError as exc:
            state = oa._classify(exc)
            if index == 0 and state in ("refused", "error"):
                meta.update({"error_code": oa.error_code(exc), "endpoint": source, "http_status": str(exc.status)[:12]})
                return {"status": "refused" if state == "refused" else "error", "items": [], "meta": meta, "source_endpoint": source}
            if str(getattr(exc, "status", "")) == "400":
                meta["unavailable_types"].append(ptype)  # this org does not have the policy type (confirmed live: DEVICE_SIGNAL_COLLECTION)
            else:
                meta["unreadable"].append({**oa._part_error("policy_list", exc), "policy_type": ptype})
            continue
        for raw in listed:
            if isinstance(raw.get("id"), str):
                policies.append((ptype, raw))
    for ptype, raw in policies:
        _checkpoint(budget)  # between policies, so a Stop (or a deadline) is noticed within a call or two
        pid = raw["id"]
        resource_type = _text((raw.get("_embedded") or {}).get("resourceType")) if isinstance(raw.get("_embedded"), dict) else None
        category = category_of(ptype, resource_type)
        obj = {
            "kind": "policy", "id": pid, "type": ptype, "category": category, "resource_type": resource_type, "name": _text(raw.get("name")),
            "description": _text(raw.get("description"), DESCRIPTION_CHARS), "status": _text(raw.get("status")),
            "priority": raw.get("priority") if isinstance(raw.get("priority"), int) else None, "system": bool(raw.get("system")),
            "created": _text(raw.get("created")), "lastUpdated": _text(raw.get("lastUpdated")),
            "conditions": raw.get("conditions") if isinstance(raw.get("conditions"), dict) else None,
            "settings": raw.get("settings") if isinstance(raw.get("settings"), dict) else None,
            "rules": [], "app_ids": None, "mappings_state": "not_applicable",
        }
        try:
            rules = okta_client.list_all(f"/api/v1/policies/{urllib.parse.quote(pid, safe='')}/rules", max_items=MAX_RULES_PER_POLICY * 4)
            obj["rules"] = sorted((r for r in map(_clean_rule, rules) if r), key=lambda r: (r["priority"] is None, r["priority"] or 0, r["id"]))[:MAX_RULES_PER_POLICY]
        except OktaApiError as exc:
            obj["rules"] = None
            meta["unreadable"].append({**oa._part_error("policy_rules", exc), "id": pid})
        if ptype == "ACCESS_POLICY" and category != "account_management":
            try:
                mapped = okta_client.list_all(f"/api/v1/policies/{urllib.parse.quote(pid, safe='')}/mappings", max_items=MAX_APPS)
                obj["app_ids"] = sorted({i for i in (_link_id(m, "application") for m in mapped) if i})
                obj["mappings_state"] = "read"
            except OktaApiError as exc:
                obj["mappings_state"] = "unreadable"
                meta["unreadable"].append({**oa._part_error("policy_mappings", exc), "id": pid})
        elif category == "account_management":
            obj["mappings_state"] = "not_supported_by_okta"  # confirmed live: HTTP 400, it applies to every user's own account actions
        meta["rules_total"] += len(obj["rules"] or [])
        items.append((f"policy:{pid}", _fit(obj, "rules")))
    meta["policies_total"] = len(policies)
    try:
        for raw in okta_client.list_all("/api/v1/device-assurances", max_items=1000):
            cleaned = _clean_assurance(raw)
            if cleaned:
                items.append((f"device_assurance:{cleaned['id']}", cleaned))
    except OktaApiError as exc:
        if oa._classify(exc) != "feature_off" and str(getattr(exc, "status", "")) != "400":
            meta["unreadable"].append(oa._part_error("device_assurances", exc))
        else:
            meta["unavailable_types"].append("DEVICE_ASSURANCE")
    meta["unreadable"] = meta["unreadable"][:200]
    return {"status": "ok", "items": items, "meta": meta, "source_endpoint": source}


# ---------------------------------------------------------------------------
# Capture: apps and their assignments
# ---------------------------------------------------------------------------
def _clean_app(raw):
    if not isinstance(raw, dict) or not isinstance(raw.get("id"), str):
        return None
    access = raw.get("accessibility") if isinstance(raw.get("accessibility"), dict) else {}
    universal = raw.get("universalLogout") if isinstance(raw.get("universalLogout"), dict) else {}
    return {
        "kind": "app", "id": raw["id"], "name": _text(raw.get("name")), "label": _text(raw.get("label")), "status": _text(raw.get("status")),
        "sign_on_mode": _text(raw.get("signOnMode")), "created": _text(raw.get("created")), "lastUpdated": _text(raw.get("lastUpdated")),
        "features": sorted(f for f in (raw.get("features") or []) if isinstance(f, str))[:50],
        "self_service": bool(access.get("selfService")) if "selfService" in access else None,
        "universal_logout": _text(universal.get("status")),
        "access_policy_id": _link_id(raw, "accessPolicy"),
    }


def _clean_embedded_user(raw):
    emb = raw.get("_embedded") if isinstance(raw, dict) else None
    user = emb.get("user") if isinstance(emb, dict) else None
    return oa._clean_user(user) if isinstance(user, dict) else {}


def capture_apps(okta_client, budget=None):
    from create_secret_folders import OktaApiError
    meta = {"unreadable": [], "apps_total": 0, "apps_read": 0, "truncated_assignments": 0}
    source = "/api/v1/apps"
    try:
        apps = okta_client.list_all("/api/v1/apps?limit=200", max_items=MAX_APPS, stop_at_cap=True)
        meta["apps_truncated"] = len(apps) >= MAX_APPS
    except OktaApiError as exc:
        state = oa._classify(exc)
        meta.update({"error_code": oa.error_code(exc), "endpoint": source, "http_status": str(exc.status)[:12]})
        return {"status": "refused" if state == "refused" else "error", "items": [], "meta": meta, "source_endpoint": source}
    items = []
    for raw in apps:
        app = _clean_app(raw)
        if app is None:
            continue
        _checkpoint(budget)
        aid = app["id"]
        quoted = urllib.parse.quote(aid, safe="")
        groups, assign_state, groups_truncated = [], "read", False
        try:
            groups = sorted(({"id": g["id"], "priority": g.get("priority") if isinstance(g.get("priority"), int) else None}
                             for g in okta_client.list_all(f"/api/v1/apps/{quoted}/groups?limit=200", max_items=MAX_GROUPS, stop_at_cap=True) if isinstance(g.get("id"), str)),
                            key=lambda g: g["id"])
            groups_truncated = len(groups) >= MAX_GROUPS
        except OktaApiError as exc:
            assign_state = "unreadable"
            meta["unreadable"].append({**oa._part_error("app_groups", exc), "id": aid})
        direct, via_group, truncated, direct_seen = [], 0, False, 0
        try:
            users = okta_client.list_all(f"/api/v1/apps/{quoted}/users?limit=200&expand=user", max_items=MAX_APP_USERS_READ, stop_at_cap=True)
            truncated = len(users) >= MAX_APP_USERS_READ
            for au in users:
                if au.get("scope") == "USER":
                    direct_seen += 1
                    if len(direct) < MAX_DIRECT_USERS_KEPT and isinstance(au.get("id"), str):
                        detail = _clean_embedded_user(au) if len(direct) < DIRECT_USERS_WITH_DETAIL else {}
                        direct.append({**{k: v for k, v in detail.items() if k != "id"}, "id": au["id"], "status": _text(au.get("status")),
                                       "sync_state": _text(au.get("syncState"))})
                    else:
                        truncated = True
                else:
                    via_group += 1
        except OktaApiError as exc:
            assign_state = "unreadable"
            meta["unreadable"].append({**oa._part_error("app_users", exc), "id": aid})
        if truncated or groups_truncated:
            meta["truncated_assignments"] += 1
        direct.sort(key=lambda u: u["id"])
        assignment = {
            "kind": "app_assignments", "app_id": aid, "state": assign_state, "groups": groups, "direct_users": direct,
            "direct_users_count": len(direct), "direct_users_without_names": max(len(direct) - DIRECT_USERS_WITH_DETAIL, 0),
            "group_users_count": via_group, "truncated": truncated or groups_truncated}
        items.append((f"app:{aid}", app))
        items.append((f"app_assignments:{aid}", _fit(assignment, "direct_users")))
        meta["apps_read"] += 1
    meta["apps_total"] = meta["apps_read"]
    meta["unreadable"] = meta["unreadable"][:200]
    return {"status": "ok", "items": items, "meta": meta, "source_endpoint": source}


# ---------------------------------------------------------------------------
# Capture: devices
# ---------------------------------------------------------------------------
def _clean_device(raw, associations):
    profile = raw.get("profile") if isinstance(raw.get("profile"), dict) else {}
    users = []
    for assoc in associations or []:
        if not isinstance(assoc, dict) or not isinstance(assoc.get("user"), dict):
            continue
        cleaned = oa._clean_user(assoc["user"])
        if cleaned.get("id"):
            users.append({**cleaned, "management_status": _text(assoc.get("managementStatus")), "screen_lock_type": _text(assoc.get("screenLockType"))})
    users.sort(key=lambda u: u["id"])
    return {
        "kind": "device", "id": raw["id"], "status": _text(raw.get("status")), "created": _text(raw.get("created")), "lastUpdated": _text(raw.get("lastUpdated")),
        "display_name": _text(profile.get("displayName")), "platform": _text(profile.get("platform")), "manufacturer": _text(profile.get("manufacturer")),
        "model": _text(profile.get("model")), "os_version": _text(profile.get("osVersion")),
        "registered": profile.get("registered") if isinstance(profile.get("registered"), bool) else None,
        "secure_hardware_present": profile.get("secureHardwarePresent") if isinstance(profile.get("secureHardwarePresent"), bool) else None,
        "disk_encryption": _text(profile.get("diskEncryptionType")),
        "users": users,
    }


def capture_devices(okta_client, budget=None):
    from create_secret_folders import OktaApiError
    meta = {"unreadable": [], "devices_total": 0, "truncated": False}
    source = "/api/v1/devices"
    try:
        devices = okta_client.list_all("/api/v1/devices?limit=200&expand=user", max_items=MAX_DEVICES, stop_at_cap=True)
    except OktaApiError as exc:
        state = oa._classify(exc)
        meta.update({"error_code": oa.error_code(exc), "endpoint": source, "http_status": str(exc.status)[:12]})
        return {"status": "refused" if state == "refused" else "error", "items": [], "meta": meta, "source_endpoint": source}
    meta["truncated"] = len(devices) >= MAX_DEVICES
    items = []
    for raw in devices:
        if not isinstance(raw.get("id"), str):
            continue
        embedded = raw.get("_embedded") if isinstance(raw.get("_embedded"), dict) else None
        if embedded is not None and isinstance(embedded.get("users"), list):
            associations = embedded["users"]
        else:  # `expand=user` was not honoured for this device: ask for it one device at a time
            _checkpoint(budget)
            try:
                associations = okta_client.get_device_users(raw["id"]) or []
            except OktaApiError as exc:
                associations = []
                meta["unreadable"].append({**oa._part_error("device_users", exc), "id": raw["id"]})
        items.append((f"device:{raw['id']}", _clean_device(raw, associations)))
    meta["devices_total"] = len(items)
    meta["unreadable"] = meta["unreadable"][:200]
    return {"status": "ok", "items": items, "meta": meta, "source_endpoint": source}


# ---------------------------------------------------------------------------
# Capture: the groups and users the apps and policies point at
# ---------------------------------------------------------------------------
def _people(conditions):
    """(group_include, group_exclude, user_include, user_exclude) id lists from a policy or rule `conditions` object."""
    people = conditions.get("people") if isinstance(conditions, dict) and isinstance(conditions.get("people"), dict) else {}
    out = []
    for section in ("groups", "users"):
        part = people.get(section) if isinstance(people.get(section), dict) else {}
        for side in ("include", "exclude"):
            ids = part.get(side)
            out.append([i for i in (ids if isinstance(ids, list) else []) if isinstance(i, str)])
    return tuple(out)


def referenced_ids(policy_objects, app_assignment_objects):
    """(group ids, user ids) that the policies' conditions and the apps' assignments name."""
    groups, users = set(), set()
    for p in policy_objects:
        for cond in [p.get("conditions")] + [r.get("conditions") for r in (p.get("rules") or [])]:
            gi, ge, ui, ue = _people(cond)
            groups.update(gi + ge)
            users.update(ui + ue)
    for a in app_assignment_objects:
        groups.update(g["id"] for g in a.get("groups") or [] if isinstance(g, dict) and isinstance(g.get("id"), str))
    return groups, users


def capture_directory(okta_client, policy_objects, app_assignment_objects, budget=None):
    from create_secret_folders import OktaApiError
    meta = {"unreadable": [], "groups_total": 0, "groups_read": 0, "users_total": 0, "truncated_groups": 0, "missing_groups": 0, "missing_users": 0}
    source = "/api/v1/groups"
    group_ids, user_ids = referenced_ids(policy_objects, app_assignment_objects)
    items, users = [], {}
    # EVERY group in the org is listed (name, type and description come from the list, no call per group), so the Groups tab is complete.
    # A group an app or policy names that is not in the list is fetched one by one, so a deleted one shows as "no longer exists".
    raws = {}
    try:
        for g in okta_client.list_all("/api/v1/groups?limit=200", max_items=MAX_GROUPS_LISTED, stop_at_cap=True):
            if isinstance(g.get("id"), str):
                raws[g["id"]] = g
        meta["groups_listed"] = len(raws)
        meta["groups_list_capped"] = len(raws) >= MAX_GROUPS_LISTED
    except OktaApiError as exc:   # not permitted to list: fall back to the named groups only, one by one
        meta["unreadable"].append(oa._part_error("group_list", exc))
    unlisted = sorted(group_ids - set(raws))
    meta["groups_not_read"] = max(len(unlisted) - MAX_GROUPS, 0)
    for gid in unlisted[:MAX_GROUPS]:
        _checkpoint(budget)
        try:
            raw = okta_client.request("GET", f"/api/v1/groups/{urllib.parse.quote(gid, safe='')}")
            if isinstance(raw, dict):
                raws[gid] = raw
        except OktaApiError as exc:
            if oa.is_not_found(exc):
                items.append((f"group:{gid}", {"kind": "group", "id": gid, "missing": True}))
                meta["missing_groups"] += 1
            else:
                meta["unreadable"].append({**oa._part_error("group", exc), "id": gid})
    meta["groups_total"] = len(raws) + meta["missing_groups"]
    # Members: the groups an app or policy names first (up to 1,000), then the others by name (up to 500 more). Everyone is never read.
    named_first = sorted(g for g in raws if g in group_ids)
    others = sorted((g for g in raws if g not in group_ids), key=lambda g: (((raws[g].get("profile") or {}).get("name") or "").lower(), g))
    named_reads, other_reads, out_of_time = 0, 0, False
    for gid in named_first + others:
        raw = raws[gid]
        quoted = urllib.parse.quote(gid, safe="")
        profile = raw.get("profile") if isinstance(raw.get("profile"), dict) else {}
        obj = {"kind": "group", "id": gid, "name": _text(profile.get("name")), "description": _text(profile.get("description"), DESCRIPTION_CHARS),
               "type": _text(raw.get("type")), "created": _text(raw.get("created")), "last_membership_updated": _text(raw.get("lastMembershipUpdated")),
               "named": gid in group_ids, "members": [], "members_read": 0, "members_state": "read", "truncated": False}
        if raw.get("type") == "BUILT_IN":
            obj["members_state"] = "everyone"  # Okta's Everyone group: every user; its member list is never read
        elif out_of_time or (named_reads >= MAX_NAMED_GROUP_MEMBER_READS if obj["named"] else other_reads >= MAX_OTHER_GROUP_MEMBER_READS):
            obj["members_state"] = "not_read"  # past the per-capture limit (or the step's time): listed, never shown as empty
            meta["groups_members_not_read"] = meta.get("groups_members_not_read", 0) + 1
            meta["groups_not_read_by_time" if out_of_time else "groups_not_read_by_limit"] = meta.get("groups_not_read_by_time" if out_of_time else "groups_not_read_by_limit", 0) + 1
        else:
            try:
                _checkpoint(budget)
            except BudgetExceeded:             # the step's own time is used: this and every later group keep their place but not their members
                out_of_time = True
                meta["members_time_expired"] = True
                obj["members_state"] = "not_read"
                meta["groups_members_not_read"] = meta.get("groups_members_not_read", 0) + 1
                meta["groups_not_read_by_time"] = meta.get("groups_not_read_by_time", 0) + 1
            else:
                if obj["named"]:
                    named_reads += 1
                else:
                    other_reads += 1
                try:
                    members = okta_client.list_all(f"/api/v1/groups/{quoted}/users?limit=200", max_items=MAX_GROUP_MEMBERS, stop_at_cap=True)
                    obj["truncated"] = len(members) >= MAX_GROUP_MEMBERS
                    ids = []
                    for m in members:
                        cleaned = oa._clean_user(m)
                        if cleaned.get("id"):
                            ids.append(cleaned["id"])
                            if len(users) < MAX_DIRECTORY_USERS:
                                users[cleaned["id"]] = cleaned
                    obj["members"] = sorted(set(ids))
                    obj["members_read"] = len(obj["members"])
                except BudgetExceeded:         # raised from inside the paging: this group is partial in the sense of unread
                    out_of_time = True
                    meta["members_time_expired"] = True
                    obj["members_state"] = "not_read"
                    meta["groups_members_not_read"] = meta.get("groups_members_not_read", 0) + 1
                    meta["groups_not_read_by_time"] = meta.get("groups_not_read_by_time", 0) + 1
                except OktaApiError as exc:
                    obj["members_state"] = "unreadable"
                    meta["unreadable"].append({**oa._part_error("group_members", exc), "id": gid})
        if obj["truncated"]:
            meta["truncated_groups"] += 1
        items.append((f"group:{gid}", _fit(obj, "members")))
        meta["groups_read"] += 1
    meta["users_not_read"] = max(len(user_ids - set(users)) - MAX_REFERENCED_USERS, 0)
    for uid in sorted(user_ids - set(users))[:MAX_REFERENCED_USERS]:
        try:
            _checkpoint(budget)
        except BudgetExceeded:   # out of time: keep what the directory has; the named users not looked up are counted
            meta["members_time_expired"] = True
            meta["users_not_read"] = len(user_ids - set(users))
            break
        try:
            cleaned = oa._clean_user(okta_client.get_user(uid))
            if cleaned.get("id"):
                users[cleaned["id"]] = cleaned
        except OktaApiError as exc:
            if oa.is_not_found(exc):
                users[uid] = {"id": uid, "missing": True}
                meta["missing_users"] += 1
            else:
                meta["unreadable"].append({**oa._part_error("user", exc), "id": uid})
    for uid, cleaned in sorted(users.items()):
        items.append((f"user:{uid}", {"kind": "user", **cleaned}))
    meta["users_total"] = len(users)
    meta["unreadable"] = meta["unreadable"][:200]
    return {"status": "ok", "items": items, "meta": meta, "source_endpoint": source}



# ---------------------------------------------------------------------------
# Capture: group rules and group push (5.62.0, tracker #159)
# ---------------------------------------------------------------------------
def probe_group_push(okta_client):
    """5.64.0, the connection test: one-item read of the OPA app's group push mappings (statuses only, nothing is returned). Raises what Okta
    raises: a 403 for a role that cannot read group push, an `n/a` error when there is no OPA app with group push."""
    app = okta_client.find_privileged_access_app()
    okta_client.list_all(f"/api/v1/apps/{urllib.parse.quote(app['id'], safe='')}/group-push/mappings?limit=1", max_items=1, stop_at_cap=True)


GROUP_ENDPOINTS = {KIND_GROUP_RULES: "/api/v1/groups/rules", KIND_GROUP_PUSH: "/api/v1/apps/{appId}/group-push/mappings"}
PUSH_STATUSES = ("ACTIVE", "INACTIVE", "ERROR")


def _group_ids_of_rule(raw):
    actions = raw.get("actions") if isinstance(raw.get("actions"), dict) else {}
    assign = actions.get("assignUserToGroups") if isinstance(actions.get("assignUserToGroups"), dict) else {}
    return sorted({g for g in (assign.get("groupIds") if isinstance(assign.get("groupIds"), list) else []) if isinstance(g, str)})


def capture_group_rules(okta_client, budget=None):
    """Group rules: id, name, status, the groups each assigns people to, and the expression text. READ-ONLY (GET /api/v1/groups/rules).
    A token that cannot read them is recorded as `refused`; the map then says so and draws no rule caption."""
    from create_secret_folders import OktaApiError
    meta = {"unreadable": [], "rules_total": 0, "truncated": False}
    source = GROUP_ENDPOINTS[KIND_GROUP_RULES]
    _checkpoint(budget)
    try:
        raws = okta_client.list_all("/api/v1/groups/rules?limit=200", max_items=MAX_GROUP_RULES, stop_at_cap=True)
    except OktaApiError as exc:
        state = oa._classify(exc)
        meta.update({"error_code": oa.error_code(exc), "endpoint": source, "http_status": str(exc.status)[:12]})
        return {"status": "refused" if state == "refused" else "error", "items": [], "meta": meta, "source_endpoint": source}
    items = []
    for raw in raws:
        if not isinstance(raw, dict) or not isinstance(raw.get("id"), str):
            continue
        cond = raw.get("conditions") if isinstance(raw.get("conditions"), dict) else {}
        expression = cond.get("expression") if isinstance(cond.get("expression"), dict) else {}
        items.append((f"rule:{raw['id']}", {"kind": "group_rule", "id": raw["id"], "name": _text(raw.get("name")), "status": _text(raw.get("status")),
                                            "assigns_to_group_ids": _group_ids_of_rule(raw), "expression": _text(expression.get("value"), 1000),
                                            "last_updated": _text(raw.get("lastUpdated"))}))
    meta["rules_total"] = len(items)
    meta["truncated"] = len(raws) >= MAX_GROUP_RULES
    return {"status": "ok", "items": sorted(items), "meta": meta, "source_endpoint": source}


def opa_app_ids(app_objects):
    """Ids of the Okta app(s) that are Okta Privileged Access, from app items (kind "app")."""
    return sorted(a["id"] for a in app_objects if isinstance(a, dict) and a.get("kind") == "app" and isinstance(a.get("name"), str)
                  and a["name"].startswith(OPA_APP_NAME_PREFIX))


def _clean_mapping(raw):
    if not isinstance(raw, dict) or not isinstance(raw.get("id"), str):
        return None
    status = raw.get("status")
    return {"id": raw["id"], "source_group_id": _text(raw.get("sourceGroupId")), "target_group_id": _text(raw.get("targetGroupId")),
            "status": status if status in PUSH_STATUSES else (_text(status, 32) or None), "last_push": _text(raw.get("lastPush")),
            "last_updated": _text(raw.get("lastUpdated")), "error_summary": _text(raw.get("errorSummary"), 300)}


def capture_group_push(okta_client, app_ids, budget=None):
    """The push mappings of the OPA app(s), the names of the Okta groups on both ends, and the members of each push SOURCE group
    (id and login, up to MAX_PUSH_SOURCE_MEMBERS, then partial). READ-ONLY. `targetGroupId` is an Okta APP_GROUP, not an OPA group (checked in a
    live org); the map joins it to the OPA group by exact name and labels the link "matched by name".

    Items: mapping:<id>, group:<id> (a source or target group: name, type, how its members were read), members:<id>:<n> (member [id, login] pairs in
    chunks). A 403 on the mappings call (a token whose role cannot read group push) is `refused`, never an error that fails the capture."""
    from create_secret_folders import OktaApiError
    meta = {"unreadable": [], "apps": len(app_ids), "mappings_total": 0, "source_groups": 0, "truncated_groups": 0, "partial_groups": []}
    source = GROUP_ENDPOINTS[KIND_GROUP_PUSH]
    if not app_ids:
        meta.update({"error_code": "no_opa_app", "endpoint": source})
        return {"status": "error", "items": [], "meta": meta, "source_endpoint": source}
    mappings = []
    for app_id in app_ids:
        _checkpoint(budget)
        try:
            raws = okta_client.list_all(f"/api/v1/apps/{urllib.parse.quote(app_id, safe='')}/group-push/mappings?limit=1000", max_items=MAX_PUSH_MAPPINGS, stop_at_cap=True)
        except OktaApiError as exc:
            state = oa._classify(exc)
            if state in ("refused", "feature_off") or str(getattr(exc, "status", "")) in ("403", "401"):
                meta.update({"error_code": oa.error_code(exc), "endpoint": source, "http_status": str(exc.status)[:12], "app_id_count": len(app_ids)})
                return {"status": "refused", "items": [], "meta": meta, "source_endpoint": source}
            meta["unreadable"].append({**oa._part_error("push_mappings", exc), "id": app_id})
            continue
        mappings.extend(m for m in map(_clean_mapping, raws) if m)
    if not mappings and meta["unreadable"]:
        meta.update({"error_code": meta["unreadable"][0].get("error_code") or "read_failed", "endpoint": source})
        return {"status": "error", "items": [], "meta": meta, "source_endpoint": source}
    meta["mappings_total"] = len(mappings)
    items = [(f"mapping:{m['id']}", {"kind": "mapping", **m}) for m in mappings]
    sources = sorted({m["source_group_id"] for m in mappings if m["source_group_id"]})
    targets = sorted({m["target_group_id"] for m in mappings if m["target_group_id"]} - set(sources))
    meta["source_groups"] = len(sources)
    for gid in sources + targets:
        _checkpoint(budget)
        quoted = urllib.parse.quote(gid, safe="")
        is_source = gid in sources
        try:
            raw = okta_client.request("GET", f"/api/v1/groups/{quoted}")
        except OktaApiError as exc:
            if oa.is_not_found(exc):
                items.append((f"group:{gid}", {"kind": "group", "id": gid, "missing": True, "role": "source" if is_source else "target"}))
            else:
                meta["unreadable"].append({**oa._part_error("push_group", exc), "id": gid})
            continue
        if not isinstance(raw, dict):
            continue
        profile = raw.get("profile") if isinstance(raw.get("profile"), dict) else {}
        obj = {"kind": "group", "id": gid, "role": "source" if is_source else "target", "name": _text(profile.get("name")), "type": _text(raw.get("type")),
               "members_state": "not_read", "members_read": 0, "truncated": False, "inactive": {}, "inactive_total": 0}
        if is_source:
            if raw.get("type") == "BUILT_IN":
                obj["members_state"] = "everyone"   # the Everyone group: never read
            else:
                try:
                    members = okta_client.list_all(f"/api/v1/groups/{quoted}/users?limit=200", max_items=MAX_PUSH_SOURCE_MEMBERS, stop_at_cap=True)
                    people, inactive = {}, {}
                    for m in members:
                        if isinstance(m, dict) and isinstance(m.get("id"), str):
                            profile_m = m.get("profile") if isinstance(m.get("profile"), dict) else {}
                            login = _text(profile_m.get("login"), 200)
                            people[m["id"]] = login.lower() if login else None   # the login matches the OPA user (by login, then e-mail)
                            if m.get("status") in oa.INACTIVE_OKTA_STATES:
                                inactive[m["id"]] = m["status"]
                    pairs = sorted(people.items())
                    obj.update({"members_state": "read", "members_read": len(pairs), "truncated": len(members) >= MAX_PUSH_SOURCE_MEMBERS,
                                "inactive_total": len(inactive), "inactive": dict(sorted(inactive.items())[:MAX_PUSH_INACTIVE])})
                    for n in range(0, len(pairs), PUSH_MEMBER_CHUNK):
                        items.append((f"members:{gid}:{n // PUSH_MEMBER_CHUNK:04d}", {"kind": "members", "group_id": gid,
                                                                                         "people": [[i, l] for i, l in pairs[n:n + PUSH_MEMBER_CHUNK]]}))
                    if obj["truncated"]:
                        meta["truncated_groups"] += 1
                        meta["partial_groups"].append({"id": gid, "read": len(pairs)})
                except OktaApiError as exc:
                    obj["members_state"] = "unreadable"
                    meta["unreadable"].append({**oa._part_error("push_group_members", exc), "id": gid})
        items.append((f"group:{gid}", obj))
    meta["unreadable"] = meta["unreadable"][:200]
    meta["partial_groups"] = meta["partial_groups"][:200]
    return {"status": "ok", "items": sorted(items, key=lambda kv: kv[0]), "meta": meta, "source_endpoint": source}

# ---------------------------------------------------------------------------
# Capture + store
# ---------------------------------------------------------------------------
SOURCE_ENDPOINTS = {KIND_POLICIES: "/api/v1/policies", KIND_APPS: "/api/v1/apps", KIND_DEVICES: "/api/v1/devices", KIND_DIRECTORY: "/api/v1/groups",
                    KIND_GROUP_RULES: GROUP_ENDPOINTS[KIND_GROUP_RULES], KIND_GROUP_PUSH: GROUP_ENDPOINTS[KIND_GROUP_PUSH]}


def _store(environment_id, kind, result, captured_at):
    return audit_store.record_config_snapshot(environment_id, kind, result["items"], status=result["status"], source_endpoint=result["source_endpoint"],
                                              meta=result["meta"], captured_at=captured_at)


def items_sha(items):
    """The sha256 audit_store.record_config_snapshot would give these items (never stored here): two reads of an unchanged
    configuration have the same one, so an unchanged read is not stored again."""
    return audit_store._snapshot_sha((k, audit_store._content_sha256(audit_store._canonical_json(obj))) for k, obj in items)


def _failed(kind, code, endpoint=None):
    """What is recorded for a kind that could not be captured at all: an `error` snapshot with no items, and why."""
    return {"status": "error", "items": [], "meta": {"error_code": code, "endpoint": endpoint or SOURCE_ENDPOINTS[kind]}, "source_endpoint": SOURCE_ENDPOINTS[kind]}


class _CallCounter:
    """Counts the HTTP calls a capture makes by wrapping `request` on the client for the length of the capture (list_all calls it once per
    page). A client without `request` (a test double) is not counted."""

    def __init__(self, client, budget=None):
        self.client, self.calls, self.budget = client, 0, budget
        self._orig = getattr(client, "request", None)
        self._was_instance_attr = "request" in getattr(client, "__dict__", {})

    def __enter__(self):
        if callable(self._orig):
            def counting(*a, **kw):
                _checkpoint(self.budget)   # between every page of every list: a Stop or the step's time ends it within one call
                self.calls += 1
                return self._orig(*a, **kw)
            self.client.request = counting
        return self

    def __exit__(self, *exc):
        if callable(self._orig):
            if self._was_instance_attr:
                self.client.request = self._orig   # a test double that had its own: put it back
            else:
                try:
                    del self.client.request        # back to the class's own method
                except AttributeError:
                    pass


def capture_and_store(environment_id, okta_client, captured_at=None, on_snapshot=None, budget_secs=CAPTURE_BUDGET_SECS, clock=time.monotonic, read_at=None,
                      group_budget_secs=GROUP_BUDGET_SECS, hard_deadline=None):
    """Reads Okta and records up to four snapshots (policies, apps, the directory of what they point at, devices), then (5.62.0) the group
    rules and the OPA app's group push: those two have their own time (`group_budget_secs`, cut short by `hard_deadline`, a `clock`
    reading, when the caller's part ends sooner) and run last, so a slow group read never costs the four above their time.
    Returns {kind: snapshot}. A refused or failed read is recorded as a snapshot of that status, never as an empty list.

    * One kind failing never stops the others: an exception while reading or storing a kind records an `error` snapshot for that kind
      (with a reason code) and the rest still run. The directory is built from what was just read, so it is not attempted when neither
      policies nor apps could be read.
    * A kind whose items are identical to the newest stored snapshot of that kind (same sha256) is not stored again; its entry is that
      stored snapshot with `unchanged: True`.
    * The step has its own time (`budget_secs`). When it runs out, the kind being read is recorded as `error` / `timed_out` and the
      remaining kinds are not attempted; what was stored before is kept. A Stop (the cancel flag) still ends the step at once."""
    out = {}
    budget = Budget(budget_secs, clock)
    timed_out = [False]

    def record(kind, result, calls):
        result["meta"] = {**(result.get("meta") or {}), "api_calls": calls}
        try:
            latest = audit_store.list_config_snapshots(environment_id, kind=kind, limit=1)
            if result["status"] == "ok" and latest and latest[0]["status"] == "ok" and latest[0]["sha256"] == items_sha(result["items"]):
                snap = {**latest[0], "unchanged": True}
            else:
                snap = _store(environment_id, kind, result, captured_at)
        except Exception as exc:  # e.g. an item over the store's size limit: recorded, never allowed to stop the other kinds
            from create_secret_folders import log_error
            log_error("scan", "op.warning", "An Okta apps and policies snapshot could not be stored.", exc, level="WARN")
            snap = _store(environment_id, kind, _failed(kind, "store_failed"), captured_at)
        out[kind] = snap
        if on_snapshot:
            on_snapshot(snap)
        return snap

    def run(kind, fn, budget=budget, group_part=False):
        """Runs one kind's read and stores it. Returns its result (None when it failed or the step ran out of time)."""
        if timed_out[0] and not group_part:
            return None
        with _CallCounter(okta_client, budget) as counter:
            try:
                _checkpoint(budget)   # a kind does not start once the time is used
                result = fn()
            except BudgetExceeded:
                if not group_part:
                    timed_out[0] = True
                result = _failed(kind, "timed_out")
            except Exception as exc:
                from create_secret_folders import log_error
                log_error("scan", "op.warning", "An Okta apps and policies read failed.", exc, level="WARN")
                result = _failed(kind, "capture_failed")
        record(kind, result, counter.calls)
        return result if result["status"] == "ok" else None

    pol = run(KIND_POLICIES, lambda: capture_policies(okta_client, budget))
    apps = run(KIND_APPS, lambda: capture_apps(okta_client, budget))
    # "refused"/"error" results still describe what was read for the decision below
    if pol is not None or apps is not None:
        policy_objects = [o for k, o in (pol or {"items": []})["items"] if k.startswith("policy:")]
        assignment_objects = [o for k, o in (apps or {"items": []})["items"] if k.startswith("app_assignments:")]
        run(KIND_DIRECTORY, lambda: capture_directory(okta_client, policy_objects, assignment_objects, budget))
    run(KIND_DEVICES, lambda: capture_devices(okta_client, budget))
    # The group part: its own time, last. It needs the OPA app's id, from the apps just read or else the newest stored apps snapshot.
    group_secs = group_budget_secs if hard_deadline is None else min(group_budget_secs, hard_deadline - clock() - MARGIN_SECS)
    if group_secs >= MIN_BUDGET_SECS:
        gbudget = Budget(group_secs, clock)
        app_objects = [o for k, o in (apps or {"items": []})["items"] if k.startswith("app:")]
        if not app_objects:
            stored = audit_store.latest_config_snapshot(environment_id, KIND_APPS)
            app_objects = [i["object"] for i in (stored["items"] if stored and stored["status"] == "ok" else []) if isinstance(i.get("object"), dict)]
        opa_ids = opa_app_ids(app_objects)
        run(KIND_GROUP_RULES, lambda: capture_group_rules(okta_client, gbudget), gbudget, True)
        run(KIND_GROUP_PUSH, lambda: capture_group_push(okta_client, opa_ids, gbudget), gbudget, True)
    _record_read(environment_id, read_at or _now(), [k for k, v in out.items() if v["status"] == "ok"])   # a part never reached, or that failed, is not marked read
    return out


def _wait_hours(last_status):
    return AUTO_CAPTURE_MIN_INTERVAL_HOURS if last_status == "ok" else AUTO_CAPTURE_RETRY_AFTER_FAILURE_HOURS


def _record_read(environment_id, when, kinds=()):
    """Remembers that Okta was READ now, changed or not (an unchanged read stores no snapshot to date it by). Kept beside the archive, so the
    daily cadence survives a restart. Never raises: this is bookkeeping."""
    try:
        from create_secret_folders import set_apps_policies_last_read
        set_apps_policies_last_read(environment_id, oa._iso(when), kinds)
    except Exception:
        pass


def capture_if_due(environment_id, okta_client, now=None, on_snapshot=None, budget_secs=CAPTURE_BUDGET_SECS, hard_deadline=None):
    """The automatic capture after a sync: skipped when Okta was read for this environment in the last 23 hours (24 after a refused or
    failed read): by the newest stored policies snapshot, or by the last read that stored nothing because nothing had changed (kept
    in a small file beside the archive). A manual capture (capture_and_store) is never held back. Returns {kind: snapshot} or None."""
    from datetime import timedelta
    from create_secret_folders import get_apps_policies_last_read
    stamped = oa._iso(now) if now is not None else None
    now = now or _now()
    last = audit_store.list_config_snapshots(environment_id, kind=KIND_POLICIES, limit=1)
    if last:
        wait = timedelta(hours=_wait_hours(last[0]["status"]))
        taken = audit_store._canonical_published(last[0]["captured_at"])
        read_at = get_apps_policies_last_read(environment_id)
        if read_at is not None and last[0]["status"] == "ok":
            taken = max(taken or "", read_at)
        if taken and taken > oa._iso(now - wait):
            return None
    return capture_and_store(environment_id, okta_client, captured_at=stamped, on_snapshot=on_snapshot, budget_secs=budget_secs, read_at=now, hard_deadline=hard_deadline)


GROUP_PART_LABELS = {KIND_GROUP_RULES: "group rules", KIND_GROUP_PUSH: "group push"}


def group_part_notes(snaps):
    """One sentence per group part that did not store a good read, for the refresh result. A refused read (the token's role cannot read
    it) is a plain statement, not a failure of the capture."""
    notes = []
    for kind in GROUP_KINDS:
        snap = snaps.get(kind)
        if snap is None or snap["status"] == "ok":
            continue
        label = GROUP_PART_LABELS[kind]
        code = (snap.get("meta") or {}).get("error_code")
        if snap["status"] == "refused":
            notes.append(f"The {label} could not be read with this token's role (Okta refused it); the Access map shows no {label} data.")
        elif code == "timed_out":
            notes.append(f"The {label} used their time and were read at the next refresh.")
        elif code == "no_opa_app":
            notes.append("No Okta Privileged Access app was found among the Okta apps, so the group push was not read.")
        else:
            notes.append(f"Okta did not answer for the {label}; the failure was recorded.")
    return notes


def refresh_result(snaps):
    """(state, message, extra) the refresh job shows for a finished capture_and_store/capture_if_due."""
    notes = group_part_notes(snaps)
    group_snaps = {k: v for k, v in snaps.items() if k in GROUP_KINDS}
    snaps = {k: v for k, v in snaps.items() if k not in GROUP_KINDS}
    pol = snaps.get(KIND_POLICIES)
    extra = {"snapshot_id": pol["snapshot_id"]} if pol else {}
    tail = (" " + " ".join(notes)) if notes else ""
    if pol and pol["status"] == "refused":
        return "refused", MISSING_POLICIES_MESSAGE, extra
    timed_out = [k for k, v in snaps.items() if (v.get("meta") or {}).get("error_code") == "timed_out"]
    if timed_out:
        kept = [k for k, v in snaps.items() if v["status"] == "ok"]
        return "timed_out", ("Reading Okta's apps and policies took longer than the time this step is given, so it stopped. "
                             + (f"{len(kept)} of 4 parts were stored before that; " if kept else "") + "the rest is read at the next refresh. "
                             "The other Okta captures in this refresh were not affected." + tail), extra
    failed = [k for k, v in snaps.items() if v["status"] != "ok"]
    if failed:
        return "error", "Okta did not answer for part of the apps and policies; the failure was recorded." + tail, extra
    changed = [k for k, v in snaps.items() if not v.get("unchanged")]
    unchanged = len(snaps) - len(changed)
    counts = {k: v["item_count"] for k, v in snaps.items()}
    text = (f"{counts.get(KIND_POLICIES, 0)} policy item(s), {counts.get(KIND_APPS, 0)} app item(s) and {counts.get(KIND_DEVICES, 0)} device(s) read; "
            + (f"{unchanged} of {len(snaps)} parts unchanged since the last capture, not stored again." if unchanged else "all parts stored."))
    if group_snaps:
        rules = group_snaps.get(KIND_GROUP_RULES)
        push = group_snaps.get(KIND_GROUP_PUSH)
        bits = []
        if rules and rules["status"] == "ok":
            bits.append(f"{rules['item_count']} group rule(s)")
        if push and push["status"] == "ok":
            bits.append(f"{(push.get('meta') or {}).get('mappings_total', 0)} push mapping(s)")
        if bits:
            text += " " + " and ".join(bits) + " read."
    return "ok", text + tail, {**extra, "items": sum(counts.values())}
