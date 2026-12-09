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
import urllib.parse
from datetime import datetime, timezone

import audit_store
import okta_admins as oa

KIND_POLICIES = "okta_policies"
KIND_APPS = "okta_apps"
KIND_DIRECTORY = "okta_directory"
KIND_DEVICES = "okta_devices"
KINDS = (KIND_POLICIES, KIND_APPS, KIND_DIRECTORY, KIND_DEVICES)
CAPTURE_KIND = "okta_apps_policies"  # the one capture/refresh step that records all four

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
    "(for example Read-only Administrator, or a custom admin role with that permission)."
)

MAX_POLICIES = 2000
MAX_RULES_PER_POLICY = 500
MAX_APPS = 5000
MAX_APP_USERS_READ = 5000      # assignments read per app; direct (USER-scope) ones are kept, group-scope ones are counted
MAX_DIRECT_USERS_KEPT = 1000   # direct assignments kept per app (the rest are counted)
MAX_GROUPS = 1000              # referenced groups read per capture
MAX_GROUP_MEMBERS = 5000       # members read per group (BUILT_IN groups such as Everyone are never read)
MAX_REFERENCED_USERS = 1000    # users named by a policy condition that are looked up one by one
MAX_DIRECTORY_USERS = 25000    # users kept in one directory snapshot
MAX_DEVICES = 20000
ITEM_SOFT_LIMIT = 200 * 1024   # an item is trimmed below the store's 256 KiB hard limit
DESCRIPTION_CHARS = 500

AUTO_CAPTURE_MIN_INTERVAL_HOURS = 6
AUTO_CAPTURE_RETRY_AFTER_FAILURE_HOURS = 24

_ID_RE = re.compile(r"^[A-Za-z0-9_-]{6,64}$")


def _now():
    return datetime.now(timezone.utc)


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


def capture_policies(okta_client):
    """{"status","items","meta","source_endpoint"} for audit_store.record_config_snapshot. status ok / refused / error as in
    okta_admins.capture_okta_admins: refused when Okta refuses the first policy list (the token cannot read policies)."""
    from create_secret_folders import OktaApiError, checkpoint
    meta = {"unreadable": [], "unavailable_types": [], "policies_total": 0, "rules_total": 0}
    source = "/api/v1/policies"
    items, policies = [], []
    for index, (ptype, _label) in enumerate(POLICY_TYPES):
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
        checkpoint()  # between policies, so a Stop (or a deadline) is noticed within a call or two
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


def capture_apps(okta_client):
    from create_secret_folders import OktaApiError, checkpoint
    meta = {"unreadable": [], "apps_total": 0, "apps_read": 0, "truncated_assignments": 0}
    source = "/api/v1/apps"
    try:
        apps = okta_client.list_all("/api/v1/apps?limit=200", max_items=MAX_APPS)
    except OktaApiError as exc:
        state = oa._classify(exc)
        meta.update({"error_code": oa.error_code(exc), "endpoint": source, "http_status": str(exc.status)[:12]})
        return {"status": "refused" if state == "refused" else "error", "items": [], "meta": meta, "source_endpoint": source}
    items = []
    for raw in apps:
        app = _clean_app(raw)
        if app is None:
            continue
        checkpoint()
        aid = app["id"]
        quoted = urllib.parse.quote(aid, safe="")
        groups, assign_state = [], "read"
        try:
            groups = sorted(({"id": g["id"], "priority": g.get("priority") if isinstance(g.get("priority"), int) else None}
                             for g in okta_client.list_all(f"/api/v1/apps/{quoted}/groups?limit=200", max_items=MAX_GROUPS) if isinstance(g.get("id"), str)),
                            key=lambda g: g["id"])
        except OktaApiError as exc:
            assign_state = "unreadable"
            meta["unreadable"].append({**oa._part_error("app_groups", exc), "id": aid})
        direct, via_group, truncated = [], 0, False
        try:
            users = okta_client.list_all(f"/api/v1/apps/{quoted}/users?limit=200&expand=user", max_items=MAX_APP_USERS_READ, stop_at_cap=True)
            truncated = len(users) >= MAX_APP_USERS_READ
            for au in users:
                if au.get("scope") == "USER":
                    if len(direct) < MAX_DIRECT_USERS_KEPT and isinstance(au.get("id"), str):
                        direct.append({**{k: v for k, v in _clean_embedded_user(au).items() if k != "id"}, "id": au["id"], "status": _text(au.get("status")),
                                       "sync_state": _text(au.get("syncState"))})
                    else:
                        truncated = True
                else:
                    via_group += 1
        except OktaApiError as exc:
            assign_state = "unreadable"
            meta["unreadable"].append({**oa._part_error("app_users", exc), "id": aid})
        if truncated:
            meta["truncated_assignments"] += 1
        direct.sort(key=lambda u: u["id"])
        items.append((f"app:{aid}", app))
        items.append((f"app_assignments:{aid}", {
            "kind": "app_assignments", "app_id": aid, "state": assign_state, "groups": groups, "direct_users": direct,
            "direct_users_count": len(direct), "group_users_count": via_group, "truncated": truncated}))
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


def capture_devices(okta_client):
    from create_secret_folders import OktaApiError, checkpoint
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
            checkpoint()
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


def capture_directory(okta_client, policy_objects, app_assignment_objects):
    from create_secret_folders import OktaApiError, checkpoint
    meta = {"unreadable": [], "groups_total": 0, "groups_read": 0, "users_total": 0, "truncated_groups": 0, "missing_groups": 0, "missing_users": 0}
    source = "/api/v1/groups"
    group_ids, user_ids = referenced_ids(policy_objects, app_assignment_objects)
    meta["groups_total"] = len(group_ids)
    items, users = [], {}
    for gid in sorted(group_ids)[:MAX_GROUPS]:
        checkpoint()
        quoted = urllib.parse.quote(gid, safe="")
        try:
            raw = okta_client.request("GET", f"/api/v1/groups/{quoted}")
        except OktaApiError as exc:
            if oa.is_not_found(exc):
                items.append((f"group:{gid}", {"kind": "group", "id": gid, "missing": True}))
                meta["missing_groups"] += 1
            else:
                meta["unreadable"].append({**oa._part_error("group", exc), "id": gid})
            continue
        if not isinstance(raw, dict):
            continue
        profile = raw.get("profile") if isinstance(raw.get("profile"), dict) else {}
        obj = {"kind": "group", "id": gid, "name": _text(profile.get("name")), "description": _text(profile.get("description"), DESCRIPTION_CHARS),
               "type": _text(raw.get("type")), "created": _text(raw.get("created")), "last_membership_updated": _text(raw.get("lastMembershipUpdated")),
               "members": [], "members_read": 0, "members_state": "read", "truncated": False}
        if raw.get("type") == "BUILT_IN":
            obj["members_state"] = "everyone"  # Okta's Everyone group: every user; its member list is never read
        else:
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
            except OktaApiError as exc:
                obj["members_state"] = "unreadable"
                meta["unreadable"].append({**oa._part_error("group_members", exc), "id": gid})
        if obj["truncated"]:
            meta["truncated_groups"] += 1
        items.append((f"group:{gid}", _fit(obj, "members")))
        meta["groups_read"] += 1
    for uid in sorted(user_ids - set(users))[:MAX_REFERENCED_USERS]:
        checkpoint()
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
# Capture + store
# ---------------------------------------------------------------------------
def _store(environment_id, kind, result, captured_at):
    return audit_store.record_config_snapshot(environment_id, kind, result["items"], status=result["status"], source_endpoint=result["source_endpoint"],
                                              meta=result["meta"], captured_at=captured_at)


def capture_and_store(environment_id, okta_client, captured_at=None, on_snapshot=None):
    """Reads Okta and records the four snapshots (policies, apps, devices, then the directory of what they point at).
    Returns {kind: snapshot}. A refused or failed read is recorded as a snapshot of that status, never as an empty list.
    The directory is built from what was just read; when neither policies nor apps could be read it is not attempted."""
    out = {}

    def record(kind, result):
        snap = _store(environment_id, kind, result, captured_at)
        out[kind] = snap
        if on_snapshot:
            on_snapshot(snap)
        return snap

    pol = capture_policies(okta_client)
    record(KIND_POLICIES, pol)
    apps = capture_apps(okta_client)
    record(KIND_APPS, apps)
    record(KIND_DEVICES, capture_devices(okta_client))
    if pol["status"] == "ok" or apps["status"] == "ok":
        policy_objects = [o for k, o in pol["items"] if k.startswith("policy:")]
        assignment_objects = [o for k, o in apps["items"] if k.startswith("app_assignments:")]
        record(KIND_DIRECTORY, capture_directory(okta_client, policy_objects, assignment_objects))
    return out


def capture_if_due(environment_id, okta_client, now=None, on_snapshot=None):
    """The automatic capture after a sync: skipped when a policies capture was recorded in the last 6 hours (24 after a refused or
    failed one). A manual capture (capture_and_store) is never held back. Returns {kind: snapshot} or None."""
    from datetime import timedelta
    stamped = oa._iso(now) if now is not None else None
    now = now or _now()
    last = audit_store.list_config_snapshots(environment_id, kind=KIND_POLICIES, limit=1)
    if last:
        taken = audit_store._canonical_published(last[0]["captured_at"])
        wait = timedelta(hours=AUTO_CAPTURE_MIN_INTERVAL_HOURS if last[0]["status"] == "ok" else AUTO_CAPTURE_RETRY_AFTER_FAILURE_HOURS)
        if taken and taken > oa._iso(now - wait):
            return None
    return capture_and_store(environment_id, okta_client, captured_at=stamped, on_snapshot=on_snapshot)
