"""The Okta apps and policies report and the links between apps, policies, groups, users and devices (5.61.0).

Everything here reads the four stored snapshots written by okta_apps_policies (never Okta) and is therefore the same for
"now" and for any earlier date that has a snapshot. See okta_apps_policies for what is captured and what the links mean:
they are the configuration as Okta states it, not a simulation of Okta's policy evaluation."""
import threading

import okta_apps_policies as cap
import okta_admins as oa
import audit_store

REPORT_VERSION = 1
SEARCH_LIMIT = 25
SECTION_ITEM_LIMIT = 200
DEVICE_ROWS_LIMIT = 500      # the Devices tab shows 500 rows; the rest are found through Links > search
DEVICE_USERS_SHOWN = 3       # users named per device row (the Links view lists them all)

ENTITIES = ("user", "group", "app", "policy", "device")

SIGN_ON_LABELS = {"SAML_2_0": "SAML 2.0", "SAML_1_1": "SAML 1.1", "OPENID_CONNECT": "OpenID Connect", "BOOKMARK": "Bookmark", "BROWSER_PLUGIN": "Browser plugin",
                  "BASIC_AUTH": "Basic authentication", "SECURE_PASSWORD_STORE": "Password manager", "AUTO_LOGIN": "Auto login", "WS_FEDERATION": "WS-Federation",
                  "API_SERVICE": "API service", "CUSTOM": "Custom"}
GROUP_TYPE_LABELS = {"OKTA_GROUP": "Okta group", "APP_GROUP": "Group from an app", "BUILT_IN": "Built in"}


def sign_on_label(mode):
    return SIGN_ON_LABELS.get(mode) or (mode.replace("_", " ").capitalize() if isinstance(mode, str) else None)


def group_type_label(kind):
    return GROUP_TYPE_LABELS.get(kind) or (kind.replace("_", " ").capitalize() if isinstance(kind, str) else None)


def _names_you(match):
    """What a people-condition match means, in words: 'yes' names the user; 'unknown' may (a group's members were not all read)."""
    return "Names this user" if match == "yes" else "May name this user (group membership not fully read)"


def _where_text(where):
    return "the policy itself" if where == "policy" else where.replace("rule: ", "rule ", 1)

NOT_CAPTURED = "never_captured"
NOT_READ_NOTE = ("The members of this group were not read in this capture (members are read for up to 1,000 groups an app or policy names and then 500 more, "
                 "or the step ran out of time), so this list is empty only because nothing was read.")


_MODEL_CACHE = {}          # environment id -> {"latest": (key, model), "earlier": (key, model)}: at most two models per environment
_MODEL_CACHE_MAX_ENVIRONMENTS = 3
_model_lock = threading.Lock()
_build_locks = {}          # environment id -> Lock: two requests that miss together build one model, not two


def _snapshot_ids(environment_id, as_of):
    """(key, ids): the ids of the newest snapshot of each kind as of the date, and of the newest attempt (which changes the report's state). A
    snapshot is immutable, so ids plus checksums are a complete key, and the model is built from exactly these ids."""
    parts, ids, attempts = [], {}, {}
    for kind in cap.KINDS:
        snap = audit_store.latest_config_snapshot(environment_id, kind, as_of=as_of, with_items=False)
        attempt = audit_store.list_config_snapshots(environment_id, kind=kind, limit=1)
        ids[kind] = snap["snapshot_id"] if snap else None
        attempts[kind] = attempt[0] if attempt else None
        parts.append(((snap["snapshot_id"], snap["sha256"]) if snap else None, (attempt[0]["snapshot_id"], attempt[0]["sha256"]) if attempt else None))
    return (audit_store._audit_db_path(), environment_id, tuple(parts)), ids, attempts


def get_model(environment_id, as_of=None):
    """The Model for an environment as of a date, reused while the same snapshots are the newest. Per environment there are two slots: the
    latest, and ONE earlier-date model, so a person looking at an earlier date does not make everyone else rebuild. Built under a
    per-environment lock from the snapshot ids in the key (so a capture landing meanwhile cannot put a newer model under an older key)."""
    key, ids, attempts = _snapshot_ids(environment_id, as_of)

    def lookup():
        entry = _MODEL_CACHE.get(environment_id) or {}
        for slot in ("latest", "earlier"):
            hit = entry.get(slot)
            if hit is not None and hit[0] == key:
                return hit[1]
        return None

    with _model_lock:
        hit = lookup()
        if hit is not None:
            return hit
        lock = _build_locks.setdefault(environment_id, threading.Lock())
    with lock:
        with _model_lock:
            hit = lookup()
            if hit is not None:
                return hit
        model = Model(environment_id, as_of=as_of, snapshot_ids=ids, attempts=attempts)
        with _model_lock:
            entry = _MODEL_CACHE.pop(environment_id, None) or {}
            entry["earlier" if as_of else "latest"] = (key, model)
            _MODEL_CACHE[environment_id] = entry
            while len(_MODEL_CACHE) > _MODEL_CACHE_MAX_ENVIRONMENTS:
                _MODEL_CACHE.pop(next(iter(_MODEL_CACHE)))   # the lock stays in _build_locks (one small object per environment)
    return model


def _display(user):
    name = " ".join(p for p in (user.get("first_name"), user.get("last_name")) if p)
    return name or user.get("login") or user.get("email") or user.get("id")


def _item(entity, ident, label, sub=None, via=None, **extra):
    out = {"entity": entity, "id": ident, "label": label or ident}
    if sub:
        out["sub"] = sub
    if via:
        out["via"] = via
    out.update(extra)
    return out


class Model:
    """The four snapshots of one environment as of a date, indexed for linking."""

    def __init__(self, environment_id, as_of=None, snapshot_ids=None, attempts=None):
        self.environment_id = environment_id
        self.as_of = as_of
        self.snaps, self.attempts = {}, {}
        for kind in cap.KINDS:
            if snapshot_ids is not None:
                sid = snapshot_ids.get(kind)
                self.snaps[kind] = audit_store.get_config_snapshot(environment_id, sid) if sid else None
                self.attempts[kind] = (attempts or {}).get(kind)
            else:
                found = audit_store.list_config_snapshots(environment_id, kind=kind, limit=1)
                self.attempts[kind] = found[0] if found else None
                self.snaps[kind] = audit_store.latest_config_snapshot(environment_id, kind, as_of=as_of)
        self.policies, self.assurances, self.apps, self.assignments = {}, {}, {}, {}
        self.groups, self.users, self.devices = {}, {}, {}
        self._load()
        for snap in self.snaps.values():   # the objects are indexed now; the raw item lists are not kept (memory)
            if snap:
                snap.pop("items", None)
        self._index()

    # -- loading -------------------------------------------------------------------------------------------
    def _objects(self, kind):
        snap = self.snaps.get(kind)
        return [i["object"] for i in (snap["items"] if snap else []) if isinstance(i.get("object"), dict)]

    def _load(self):
        for o in self._objects(cap.KIND_POLICIES):
            if o.get("kind") == "policy":
                self.policies[o["id"]] = o
            elif o.get("kind") == "device_assurance":
                self.assurances[o["id"]] = o
        for o in self._objects(cap.KIND_APPS):
            if o.get("kind") == "app":
                self.apps[o["id"]] = o
            elif o.get("kind") == "app_assignments":
                self.assignments[o["app_id"]] = o
        for o in self._objects(cap.KIND_DIRECTORY):
            if o.get("kind") == "group":
                self.groups[o["id"]] = o
            elif o.get("kind") == "user":
                self.users[o["id"]] = o
        for o in self._objects(cap.KIND_DEVICES):
            if o.get("kind") == "device":
                self.devices[o["id"]] = o
        # Users seen only as an app's direct assignment or as a device's user still get a name.
        for a in self.assignments.values():
            for u in a.get("direct_users") or []:
                self.users.setdefault(u["id"], {"kind": "user", **{k: u.get(k) for k in ("id", "login", "email", "first_name", "last_name")}, "status": None})
        for d in self.devices.values():
            for u in d.get("users") or []:
                self.users.setdefault(u["id"], {k: u.get(k) for k in ("id", "status", "login", "email", "first_name", "last_name")})

    def _index(self):
        intern = {}.setdefault   # one str object per user id, shared by every member set and index (a user is in many groups)
        self.members = {gid: {intern(u, u) for u in (g.get("members") or [])} for gid, g in self.groups.items()}
        self.everyone = {gid for gid, g in self.groups.items() if g.get("members_state") == "everyone"}
        self.user_groups = {}
        for gid, ids in self.members.items():
            for uid in ids:
                self.user_groups.setdefault(uid, set()).add(gid)
        self.app_groups = {}   # group id -> [app ids]
        for aid, a in self.assignments.items():
            for g in a.get("groups") or []:
                self.app_groups.setdefault(g["id"], []).append(aid)
        self.policy_apps = {}  # policy id -> set(app ids), from the mappings and from each app's own sign-in policy link
        for pid, p in self.policies.items():
            self.policy_apps.setdefault(pid, set()).update(p.get("app_ids") or [])
        for aid, app in self.apps.items():
            if app.get("access_policy_id"):
                self.policy_apps.setdefault(app["access_policy_id"], set()).add(aid)
        self.app_policy = {}
        for pid, aids in self.policy_apps.items():
            for aid in aids:
                self.app_policy[aid] = pid
        self._refs_cache = {}
        self._meeting_cache = {}
        self.group_policy_refs = {}   # group id -> [(policy id, role, where)]
        self.referenced_users = set()
        for pid, p in self.policies.items():
            groups, users = self.refs(p)
            for r in groups:
                self.group_policy_refs.setdefault(r["id"], []).append((pid, r["role"], r["where"]))
            self.referenced_users.update(r["id"] for r in users)
        self.user_devices = {}
        for did, d in self.devices.items():
            for u in d.get("users") or []:
                self.user_devices.setdefault(u["id"], []).append(did)

    def refs(self, policy):
        """(group refs, user refs) a policy or one of its rules names; computed once per policy."""
        cached = self._refs_cache.get(policy["id"])
        if cached is None:
            cached = self._refs_cache[policy["id"]] = _refs(self, policy)
        return cached

    # -- names ---------------------------------------------------------------------------------------------
    def group_name(self, gid):
        g = self.groups.get(gid)
        if g is None:
            return gid
        return g.get("name") or (f"{gid} (deleted)" if g.get("missing") else gid)

    def user_name(self, uid):
        u = self.users.get(uid)
        if not u or u.get("missing"):
            return f"{uid} (not found)" if u else uid
        return _display(u)

    def user_login(self, uid):
        u = self.users.get(uid) or {}
        return u.get("login") or u.get("email")

    # -- membership ----------------------------------------------------------------------------------------
    def in_group(self, uid, gid):
        """True / False / None (None = not known: the group's members were not read in full)."""
        g = self.groups.get(gid)
        if g is None:
            return None
        if gid in self.everyone:
            return True
        if uid in self.members.get(gid, ()):
            return True
        if g.get("members_state") in ("unreadable", "not_read") or g.get("truncated") or g.get("missing"):
            return None
        return False

    def groups_of(self, uid):
        return set(self.user_groups.get(uid, ())) | self.everyone

    def people_match(self, conditions, uid):
        """Does a policy's or rule's `people` condition name this user? 'yes' / 'no' / 'unknown'. An empty include list means
        everyone. Only the people condition is looked at (not network, device, risk or time)."""
        gi, ge, ui, ue = cap._people(conditions)

        def member_of(ids):
            seen_unknown = False
            for gid in ids:
                state = self.in_group(uid, gid)
                if state:
                    return True
                seen_unknown = seen_unknown or state is None
            return None if seen_unknown else False

        excluded = uid in ue or member_of(ge)
        if excluded is True:
            return "no"
        if not gi and not ui:
            return "unknown" if excluded is None else "yes"
        included = uid in ui or member_of(gi)
        if included is True:
            return "unknown" if excluded is None else "yes"
        return "unknown" if included is None else "no"

    # -- device conditions ---------------------------------------------------------------------------------
    def device_managed(self, d):
        return any(u.get("management_status") == "MANAGED" for u in d.get("users") or [])

    def device_conditions(self, rule):
        cond = (rule.get("conditions") or {}).get("device")
        if not isinstance(cond, dict):
            return None
        ids = ((cond.get("assurance") or {}).get("include") if isinstance(cond.get("assurance"), dict) else None) or []
        return {"registered": cond.get("registered") if isinstance(cond.get("registered"), bool) else None,
                "managed": cond.get("managed") if isinstance(cond.get("managed"), bool) else None,
                "assurance": [{"id": i, "name": (self.assurances.get(i) or {}).get("name"), "platform": (self.assurances.get(i) or {}).get("platform")} for i in ids if isinstance(i, str)]}

    def devices_meeting(self, cond):
        """Devices that match a rule's registered / managed condition, and how many of the rule's assurance policies' platforms the
        device is on. Assurance is NOT evaluated (OS version, encryption...): a platform match only."""
        key = (cond["registered"], cond["managed"], tuple(sorted(a["id"] for a in cond["assurance"])))
        cached = self._meeting_cache.get(key)
        if cached is not None:   # the same condition (the same rule shape) is asked many times per request: once per model
            return cached
        out = self._meeting_cache[key] = []
        platforms = {a.get("platform") for a in cond["assurance"] if a.get("platform")}
        for d in self.devices.values():
            if cond["registered"] is True and d.get("registered") is not True:
                continue
            if cond["managed"] is True and not self.device_managed(d):
                continue
            if cond["assurance"] and platforms and d.get("platform") not in platforms:
                continue
            out.append(d)
        return out


# ---------------------------------------------------------------------------
# Row builders
# ---------------------------------------------------------------------------
def _network_text(conditions):
    net = (conditions or {}).get("network") if isinstance((conditions or {}).get("network"), dict) else {}
    conn = net.get("connection")
    if not conn:
        return None
    zones = (net.get("include") or []) + (net.get("exclude") or [])
    return conn if not zones else f"{conn} ({len(net.get('include') or [])} zone(s) in, {len(net.get('exclude') or [])} out)"


def rule_summary(policy_type, rule):
    """The few facts a reader wants first. The full conditions and actions travel with the rule as `conditions` / `actions`."""
    actions = rule.get("actions") if isinstance(rule.get("actions"), dict) else {}
    out = {"access": None, "factor": None, "reauthenticate_in": None, "session": None}
    sign_on = actions.get("appSignOn") if isinstance(actions.get("appSignOn"), dict) else None
    if sign_on is not None:
        out["access"] = sign_on.get("access")
        vm = sign_on.get("verificationMethod") if isinstance(sign_on.get("verificationMethod"), dict) else {}
        out["factor"] = vm.get("factorMode") or vm.get("type")
        out["reauthenticate_in"] = vm.get("reauthenticateIn")
    global_sign_on = actions.get("signon") if isinstance(actions.get("signon"), dict) else None
    if global_sign_on is not None:
        out["access"] = global_sign_on.get("access")
        out["factor"] = "MFA required" if global_sign_on.get("requireFactor") else "No MFA required"
        session = global_sign_on.get("session") if isinstance(global_sign_on.get("session"), dict) else {}
        out["session"] = {"idle_minutes": session.get("maxSessionIdleMinutes"), "lifetime_minutes": session.get("maxSessionLifetimeMinutes"),
                          "persistent_cookie": session.get("usePersistentCookie")}
    enroll = actions.get("enroll") if isinstance(actions.get("enroll"), dict) else None
    if enroll is not None:
        out["access"] = enroll.get("self")
        out["factor"] = "Enrollment"
    return out


def _one_factor_is_constrained(model, rule):
    """A rule that allows ONE factor can still be strong: it may require a phishing-resistant (or device-bound) possession factor, or be
    limited to registered or managed devices. Those are not flagged as "one factor from anywhere"."""
    actions = rule.get("actions") if isinstance(rule.get("actions"), dict) else {}
    sign_on = actions.get("appSignOn") if isinstance(actions.get("appSignOn"), dict) else {}
    vm = sign_on.get("verificationMethod") if isinstance(sign_on.get("verificationMethod"), dict) else {}
    for constraint in vm.get("constraints") or []:
        possession = constraint.get("possession") if isinstance(constraint, dict) else None
        if isinstance(possession, dict) and any(str(possession.get(k)).upper() == "REQUIRED" for k in ("phishingResistant", "deviceBound", "hardwareProtection")):
            return True
    cond = model.device_conditions(rule)
    return bool(cond and (cond["registered"] is True or cond["managed"] is True or cond["assurance"]))


def _refs(model, policy):
    """(groups, users) a policy or one of its rules names: [{id, name, role, where}]."""
    groups, users, seen = [], [], set()

    def add(conditions, where):
        gi, ge, ui, ue = cap._people(conditions)
        for role, ids, bucket, naming in (("include", gi, groups, model.group_name), ("exclude", ge, groups, model.group_name),
                                          ("include", ui, users, model.user_name), ("exclude", ue, users, model.user_name)):
            for ident in ids:
                key = (id(bucket), ident, role, where)
                if key not in seen:
                    seen.add(key)
                    bucket.append({"id": ident, "name": naming(ident), "role": role, "where": where})

    add(policy.get("conditions"), "policy")
    for rule in policy.get("rules") or []:
        add(rule.get("conditions"), f"rule: {rule.get('name') or rule.get('id')}")
    return groups, users


def policy_row(model, policy, detail=True):
    rules = policy.get("rules") or []
    groups, users = model.refs(policy)
    apps = sorted(({"id": aid, "label": (model.apps.get(aid) or {}).get("label") or aid, "status": (model.apps.get(aid) or {}).get("status")}
                   for aid in model.policy_apps.get(policy["id"], ())), key=lambda a: (a["label"] or "").lower())
    row = {
        "id": policy["id"], "type": policy.get("type"), "category": policy.get("category"), "category_label": cap.CATEGORY_LABELS.get(policy.get("category"), "Policy"),
        "name": policy.get("name"), "status": policy.get("status"), "priority": policy.get("priority"), "system": bool(policy.get("system")),
        "description": policy.get("description"), "created": policy.get("created"), "last_updated": policy.get("lastUpdated"),
        "rule_count": len(rules), "active_rule_count": sum(1 for r in rules if r.get("status") == "ACTIVE"), "rules_state": "unreadable" if policy.get("rules") is None else "read",
        "mappings_state": policy.get("mappings_state"), "apps": apps, "groups": groups, "users": users,
        "device_rules": [], "truncated": bool(policy.get("truncated")),
    }
    for rule in rules:
        cond = model.device_conditions(rule)
        if cond and (cond["registered"] is not None or cond["managed"] is not None or cond["assurance"]):
            row["device_rules"].append({"rule_id": rule["id"], "rule": rule.get("name"), "status": rule.get("status"), **cond,
                                        "matching_devices": len(model.devices_meeting(cond)) if model.snaps.get(cap.KIND_DEVICES) else None})
    if detail:
        row["settings"] = policy.get("settings")
        row["conditions"] = policy.get("conditions")
        row["rules"] = [{
            "id": r["id"], "name": r.get("name"), "status": r.get("status"), "priority": r.get("priority"), "system": r.get("system"),
            "network": _network_text(r.get("conditions")), "summary": rule_summary(policy.get("type"), r),
            "who": _rule_who(model, r), "conditions": r.get("conditions"), "actions": r.get("actions"),
        } for r in rules]
    return row


def _rule_who(model, rule):
    gi, ge, ui, ue = cap._people(rule.get("conditions"))
    return {"include_groups": [model.group_name(i) for i in gi], "exclude_groups": [model.group_name(i) for i in ge],
            "include_users": [model.user_name(i) for i in ui], "exclude_users": [model.user_name(i) for i in ue]}


def app_row(model, app):
    a = model.assignments.get(app["id"]) or {}
    pid = model.app_policy.get(app["id"])
    pol = model.policies.get(pid) if pid else None
    groups = [{"id": g["id"], "name": model.group_name(g["id"]), "type": (model.groups.get(g["id"]) or {}).get("type"), "type_label": group_type_label((model.groups.get(g["id"]) or {}).get("type")),
               "members": (model.groups.get(g["id"]) or {}).get("members_read"), "members_state": (model.groups.get(g["id"]) or {}).get("members_state")}
              for g in a.get("groups") or []]
    return {
        "id": app["id"], "name": app.get("name"), "label": app.get("label"), "status": app.get("status"), "sign_on_mode": app.get("sign_on_mode"), "sign_on_label": sign_on_label(app.get("sign_on_mode")),
        "created": app.get("created"), "last_updated": app.get("lastUpdated"), "self_service": app.get("self_service"),
        "policy": {"id": pid, "name": pol.get("name"), "category": pol.get("category"), "status": pol.get("status")} if pol else None,
        "policy_id_unreadable": bool(pid and not pol),
        "assignment_state": a.get("state") or "unknown", "groups": groups,
        "direct_users_count": a.get("direct_users_count", 0), "direct_users_without_names": a.get("direct_users_without_names", 0), "group_users_count": a.get("group_users_count", 0), "assignments_truncated": bool(a.get("truncated")),
    }


def group_row(model, group):
    gid = group["id"]
    apps = [{"id": aid, "label": (model.apps.get(aid) or {}).get("label") or aid} for aid in sorted(set(model.app_groups.get(gid, ())))]
    policies = []
    by_policy = {}
    for pid, role, _where in model.group_policy_refs.get(gid, ()):
        by_policy.setdefault(pid, set()).add(role)
    for pid, roles in by_policy.items():
        p = model.policies[pid]
        policies.append({"id": pid, "name": p.get("name"), "category": p.get("category"), "roles": sorted(roles)})
    policies.sort(key=lambda p: (p["name"] or "").lower())
    return {"id": gid, "name": model.group_name(gid), "missing": bool(group.get("missing")), "type": group.get("type"), "type_label": group_type_label(group.get("type")), "description": group.get("description"),
            "members_read": group.get("members_read"), "members_state": group.get("members_state"), "named": group.get("named", True), "truncated": bool(group.get("truncated")),
            "apps": apps, "policies": policies}


def device_row(model, device):
    return {"id": device["id"], "display_name": device.get("display_name") or device["id"], "platform": device.get("platform"), "model": device.get("model"),
            "os_version": device.get("os_version"), "status": device.get("status"), "registered": device.get("registered"), "managed": model.device_managed(device),
            "disk_encryption": device.get("disk_encryption"), "secure_hardware_present": device.get("secure_hardware_present"),
            "users_total": len(device.get("users") or []),
            "users": [{"id": u["id"], "name": model.user_name(u["id"]), "login": model.user_login(u["id"]), "management_status": u.get("management_status")}
                      for u in (device.get("users") or [])[:DEVICE_USERS_SHOWN]]}


# ---------------------------------------------------------------------------
# Observations ("candidates for review, not findings")
# ---------------------------------------------------------------------------
def observations(model):
    out = []

    def add(code, severity, title, detail, entity, ident, label):
        out.append({"code": code, "severity": severity, "title": title, "detail": detail, "entity": entity, "id": ident, "label": label})

    for aid, app in sorted(model.apps.items(), key=lambda kv: (kv[1].get("label") or "").lower()):
        label = app.get("label") or aid
        a = model.assignments.get(aid) or {}
        if app.get("status") == "ACTIVE" and aid not in model.app_policy:
            add("app_no_sign_in_policy", "high", "Active app without a sign-in policy", "No app sign-in policy is linked to this app in the stored data.", "app", aid, label)
        if app.get("status") == "ACTIVE" and a.get("state") == "read" and not a.get("groups") and not a.get("direct_users_count") and not a.get("group_users_count"):
            add("app_unassigned", "info", "Active app nobody is assigned to", "No group and no user is assigned.", "app", aid, label)
        if a.get("direct_users_count"):
            add("app_direct_assignments", "info", "Users assigned directly, not through a group",
                f"{a['direct_users_count']} user(s) are assigned straight to the app, so group membership changes do not remove them.", "app", aid, label)
    for pid, p in sorted(model.policies.items(), key=lambda kv: (kv[1].get("name") or "").lower()):
        label = p.get("name") or pid
        for rule in p.get("rules") or []:
            if rule.get("status") != "ACTIVE":
                continue
            s = rule_summary(p.get("type"), rule)
            conditions = rule.get("conditions") or {}
            anywhere = ((conditions.get("network") or {}).get("connection") in (None, "ANYWHERE"))
            if p.get("type") == "ACCESS_POLICY" and s["access"] == "ALLOW" and s["factor"] == "1FA" and anywhere and not _one_factor_is_constrained(model, rule):
                add("rule_one_factor_anywhere", "high", "Rule allows one factor from any network",
                    f"Rule \"{rule.get('name')}\" allows access with a single factor on any network, with no phishing-resistant requirement and no device condition.", "policy", pid, label)
            _gi, ge, _ui, ue = cap._people(conditions)
            if ge or ue:
                add("rule_has_exceptions", "info", "Rule excludes people", f"Rule \"{rule.get('name')}\" excludes {len(ge)} group(s) and {len(ue)} user(s).", "policy", pid, label)
    for pid, p in sorted(model.policies.items(), key=lambda kv: (kv[1].get("name") or "").lower()):
        if (p.get("category") == "app_sign_in" and p.get("status") == "ACTIVE" and not p.get("system") and p.get("mappings_state") == "read"
                and not model.policy_apps.get(pid)):
            add("policy_unused", "info", "App sign-in policy no listed app uses", "The policy is active but no app in the stored list is mapped to it. Okta's own first-party apps (such as the Dashboard) are not always in the app list, so check before removing it.", "policy", pid, p.get("name") or pid)
    for gid, g in model.groups.items():
        if g.get("missing"):
            add("group_deleted", "high", "A policy or app names a group that no longer exists", "Okta no longer has this group; the reference is stale.", "group", gid, gid)
    for uid, u in model.users.items():
        if u.get("missing") and uid in model.referenced_users:
            add("user_deleted", "high", "A policy rule names a user that no longer exists", "Okta no longer has this user; the reference is stale.", "user", uid, uid)
    order = {"high": 0, "info": 1}
    out.sort(key=lambda o: (order.get(o["severity"], 9), o["code"], (o["label"] or "").lower()))
    return out


# ---------------------------------------------------------------------------
# The report
# ---------------------------------------------------------------------------
def _read_in_latest(last_read, kind_read):
    """True when a part was covered by the latest read: it has a read time within ten minutes of the environment's last read."""
    if not kind_read:
        return False
    try:
        from datetime import datetime
        fmt = lambda t: datetime.strptime(t[:19], "%Y-%m-%dT%H:%M:%S")   # noqa: E731
        return abs((fmt(last_read) - fmt(kind_read)).total_seconds()) <= SPREAD_MINUTES * 60
    except ValueError:
        return True


def _when(iso):
    return f"{iso[:10]} {iso[11:16]} UTC" if isinstance(iso, str) and len(iso) >= 16 else str(iso)


def _snapshot_info(model):
    out = {}
    for kind in cap.KINDS:
        s = model.snaps.get(kind)
        a = model.attempts.get(kind)
        out[kind] = ({"snapshot_id": s["snapshot_id"], "captured_at": s["captured_at"], "status": s["status"], "item_count": s["item_count"],
                      "unreadable": len((s.get("meta") or {}).get("unreadable") or [])} if s else None)
        out[kind + "_last_attempt"] = ({"snapshot_id": a["snapshot_id"], "captured_at": a["captured_at"], "status": a["status"],
                                        "error_code": (a.get("meta") or {}).get("error_code")} if a else None)
    return out


SPREAD_MINUTES = 10
_SPREAD_LABELS = {cap.KIND_POLICIES: "policies", cap.KIND_APPS: "apps", cap.KIND_DIRECTORY: "groups and users", cap.KIND_DEVICES: "devices"}


def _capture_spread(model):
    """A plain sentence when the stored parts were captured more than SPREAD_MINUTES apart, else None. A part is stored again only when
    it changed, so an older time usually means "unchanged since"; either way the links across parts mix times, and the page says so."""
    from datetime import datetime
    times = {}
    for kind, snap in model.snaps.items():
        if snap and snap.get("captured_at"):
            try:
                times[kind] = datetime.strptime(snap["captured_at"][:19], "%Y-%m-%dT%H:%M:%S")
            except ValueError:
                pass
    if len(times) < 2 or (max(times.values()) - min(times.values())).total_seconds() <= SPREAD_MINUTES * 60:
        return None
    parts = ", ".join(f"{_SPREAD_LABELS[k]} {times[k].strftime('%Y-%m-%d %H:%M')} UTC" for k in cap.KINDS if k in times)
    return ("The parts of this page were captured at different times: " + parts + ". A part is stored again only when it changes, so an older time "
            "means either that it has not changed since, or that it has not been read since: the last read time and the note on any part whose latest read "
            "failed say which. The links between parts mix these times.")


def build_report(environment_id, as_of=None, now=None, last_read=None, last_read_kinds=None):
    """state: never_captured | refused | error | no_snapshot_for_date | ok (ok also covers a partial read: see `notes`)."""
    model = get_model(environment_id, as_of)
    now = now or oa._now()
    base = {"version": REPORT_VERSION, "as_of": as_of, "generated_at": oa._iso(now), "snapshots": _snapshot_info(model), "summary": {}, "policies": [], "apps": [],
            "groups": [], "devices": [], "observations": [], "notes": [], "category_labels": cap.CATEGORY_LABELS, "category_order": list(cap.CATEGORY_ORDER)}
    primary = [model.snaps.get(cap.KIND_POLICIES), model.snaps.get(cap.KIND_APPS)]
    if not any(primary):
        attempts = [a for a in (model.attempts.get(cap.KIND_POLICIES), model.attempts.get(cap.KIND_APPS)) if a]
        if not attempts:
            return {**base, "state": NOT_CAPTURED, "message": "Okta apps and policies have not been captured for this environment yet."}
        if as_of and any(a["status"] == "ok" for a in attempts):
            return {**base, "state": "no_snapshot_for_date", "message": "There is no snapshot taken on or before that date."}
        if any(a["status"] == "refused" for a in attempts):
            return {**base, "state": "refused", "message": cap.MISSING_POLICIES_MESSAGE}
        return {**base, "state": "error", "message": "The last capture failed before the policies and apps could be read. Check the Okta token and try again."}

    notes = base["notes"]
    for kind, label in ((cap.KIND_POLICIES, "policies"), (cap.KIND_APPS, "applications"), (cap.KIND_DEVICES, "devices"), (cap.KIND_DIRECTORY, "groups and users")):
        if not model.snaps.get(kind):
            attempt = model.attempts.get(kind)
            why = "was refused by Okta" if attempt and attempt["status"] == "refused" else "could not be read" if attempt else "has not been captured"
            notes.append(f"The {label} snapshot {why}; the links that depend on it are not shown.")
        else:
            meta = model.snaps[kind].get("meta") or {}
            attempt = model.attempts.get(kind)
            if attempt and attempt["status"] != "ok" and attempt["snapshot_id"] > model.snaps[kind]["snapshot_id"] and not as_of:
                code = (attempt.get("meta") or {}).get("error_code")
                what = {"timed_out": "ran out of time", "store_failed": "could not be stored", "capture_failed": "failed"}.get(code) or (
                    "was refused by Okta" if attempt["status"] == "refused" else "failed")
                notes.append(f"The latest read of the {label} on {_when(attempt['captured_at'])} {what}. The {label} shown are the last good read, from "
                             f"{_when(model.snaps[kind]['captured_at'])}, and may be out of date.")
            elif not as_of and last_read and last_read_kinds and not _read_in_latest(last_read, last_read_kinds.get(kind)):
                notes.append(f"The {label} were not read in the latest attempt on {_when(last_read)} (it ran out of time or stopped early). The {label} shown are "
                             f"from {_when(model.snaps[kind]['captured_at'])}, and may be out of date.")
            if meta.get("unreadable"):
                notes.append(f"{len(meta['unreadable'])} part(s) of the {label} could not be read (the token may lack a permission); what was read is shown.")
            if meta.get("truncated") or meta.get("truncated_groups") or meta.get("truncated_assignments"):
                notes.append(f"Some {label} lists were longer than the capture limit and are partial.")
            if meta.get("apps_truncated"):
                notes.append(f"The org has more than {cap.MAX_APPS} apps; only the first {cap.MAX_APPS} were read, so more are not shown.")
            if meta.get("groups_list_capped"):
                notes.append(f"The org has more than {cap.MAX_GROUPS_LISTED} groups; only the first {cap.MAX_GROUPS_LISTED} are listed, so more are not shown.")
            if meta.get("groups_members_not_read"):
                reasons = []
                if meta.get("groups_not_read_by_limit"):
                    reasons.append(f"members are read for up to {cap.MAX_NAMED_GROUP_MEMBER_READS} groups an app or policy names and then {cap.MAX_OTHER_GROUP_MEMBER_READS} more per capture")
                if meta.get("groups_not_read_by_time") or meta.get("members_time_expired"):
                    reasons.append("the step ran out of time")
                notes.append(f"Members were not read for {meta['groups_members_not_read']} groups ({' and '.join(reasons) or 'see the capture limits'}); they are listed, and a person's groups here cover only the groups whose members were read.")
            if meta.get("groups_not_read"):
                notes.append(f"{meta['groups_not_read']} more referenced groups were not read (the limit is {cap.MAX_GROUPS} per capture), so more are not shown.")
            if meta.get("users_not_read"):
                notes.append(f"{meta['users_not_read']} more users named by policies were not read (the limit is {cap.MAX_REFERENCED_USERS}), so more are not shown.")
    base["groups_listing_failed"] = any(isinstance(u, dict) and u.get("part") == "group_list" for u in ((model.snaps.get(cap.KIND_DIRECTORY) or {}).get("meta") or {}).get("unreadable") or [])
    if base["groups_listing_failed"]:
        notes.append("The token could not list the org's groups, so only the groups an app or policy names are shown.")
    spread = _capture_spread(model)
    if spread:
        notes.append(spread)
    unavailable = (model.snaps.get(cap.KIND_POLICIES) or {}).get("meta", {}).get("unavailable_types") or []
    if unavailable:
        labels = dict(cap.POLICY_TYPES)
        names = sorted((labels.get(t) or t.replace("_", " ").capitalize()).replace(" policy", "").lower() for t in unavailable)
        notes.append("Not offered by this org: " + ", ".join(names) + ". This is normal, not an error.")

    policy_rows = sorted((policy_row(model, p, detail=False) for p in model.policies.values()),
                         key=lambda r: (cap.CATEGORY_ORDER.index(r["category"]) if r["category"] in cap.CATEGORY_ORDER else 99, r["priority"] if r["priority"] is not None else 9999, (r["name"] or "").lower()))
    app_rows = sorted((app_row(model, a) for a in model.apps.values()), key=lambda r: ((r["label"] or "").lower(), r["id"]))
    group_rows = sorted((group_row(model, g) for g in model.groups.values()), key=lambda r: ((r["name"] or "").lower(), r["id"]))
    device_rows = sorted((device_row(model, d) for d in model.devices.values()), key=lambda r: ((r["display_name"] or "").lower(), r["id"]))
    by_category = {}
    for r in policy_rows:
        c = by_category.setdefault(r["category"], {"policies": 0, "active": 0, "rules": 0})
        c["policies"] += 1
        c["active"] += 1 if r["status"] == "ACTIVE" else 0
        c["rules"] += r["rule_count"]
    obs = observations(model)
    base.update({
        "state": "ok",
        "summary": {
            "apps": {"total": len(app_rows), "active": sum(1 for a in app_rows if a["status"] == "ACTIVE"), "without_policy": sum(1 for a in app_rows if a["status"] == "ACTIVE" and not a["policy"]),
                     "with_direct_users": sum(1 for a in app_rows if a["direct_users_count"])},
            "policies": {"total": len(policy_rows), "by_category": by_category, "rules": sum(r["rule_count"] for r in policy_rows)},
            "groups": {"referenced": len(group_rows), "named": sum(1 for g in group_rows if g["named"]), "deleted": sum(1 for g in group_rows if g["missing"])},
            "devices": {"total": len(device_rows), "managed": sum(1 for d in device_rows if d["managed"]), "registered": sum(1 for d in device_rows if d["registered"]),
                        "by_platform": _count(d["platform"] or "UNKNOWN" for d in device_rows)},
            "users": {"known": sum(1 for u in model.users.values() if not u.get("missing"))},
            "observations": {"total": len(obs), "high": sum(1 for o in obs if o["severity"] == "high")},
        },
        "policies": policy_rows, "apps": app_rows, "groups": group_rows, "devices": device_rows[:DEVICE_ROWS_LIMIT], "devices_truncated": len(device_rows) > DEVICE_ROWS_LIMIT,
        "observations": obs,
    })
    return base


def _count(values):
    out = {}
    for v in values:
        out[v] = out.get(v, 0) + 1
    return dict(sorted(out.items()))


# ---------------------------------------------------------------------------
# Links for one entity
# ---------------------------------------------------------------------------
def _section(key, title, items, note=None):
    out = {"key": key, "title": title, "total": len(items), "items": items[:SECTION_ITEM_LIMIT]}
    if note:
        out["note"] = note
    return out


def _policy_item(model, policy, via=None, sub=None):
    return _item("policy", policy["id"], policy.get("name"), sub=sub or cap.CATEGORY_LABELS.get(policy.get("category")), via=via, status=policy.get("status"))


def _app_item(model, app, via=None, sub=None):
    return _item("app", app["id"], app.get("label") or app.get("name"), sub=sub or sign_on_label(app.get("sign_on_mode")), via=via, status=app.get("status"))


def _user_item(model, uid, via=None):
    return _item("user", uid, model.user_name(uid), sub=model.user_login(uid), via=via)


def _device_item(device, via=None):
    return _item("device", device["id"], device.get("display_name") or device["id"], sub=" ".join(p for p in (device.get("platform"), device.get("os_version")) if p), via=via)


def _group_item(model, gid, via=None):
    g = model.groups.get(gid) or {}
    return _item("group", gid, model.group_name(gid), sub=group_type_label(g.get("type")), via=via)


def _apps_for_user(model, uid):
    """{app id: ["assigned directly" | "via group <name>"]} for a user."""
    out = {}
    for aid, a in model.assignments.items():
        reasons = []
        if any(u["id"] == uid for u in a.get("direct_users") or []):
            reasons.append("assigned directly")
        for g in a.get("groups") or []:
            state = model.in_group(uid, g["id"])
            if state:
                reasons.append(f"via group {model.group_name(g['id'])}")
            elif state is None:
                reasons.append(f"via group {model.group_name(g['id'])} (membership not fully read)")
        if reasons:
            out[aid] = reasons
    return out


def _policy_targets_user(model, policy, uid):
    """'yes' / 'no' / 'unknown' for a policy whose people condition lives on the policy itself (global session, MFA, password,
    profile enrollment): it applies to the groups it includes."""
    return model.people_match(policy.get("conditions"), uid)


def links_for(environment_id, entity, ident, as_of=None, model=None):
    """{"entity", "id", "item", "sections"} for one entity, or None when the id is unknown in the stored data."""
    if entity not in ENTITIES:
        raise ValueError("entity must be one of " + ", ".join(ENTITIES))
    model = model or get_model(environment_id, as_of)
    fn = {"user": _links_user, "group": _links_group, "app": _links_app, "policy": _links_policy, "device": _links_device}[entity]
    return fn(model, ident)


def _links_user(model, uid):
    user = model.users.get(uid)
    if user is None and uid in model.user_groups:
        user = {"id": uid, "status": None}   # a member of a group whose user record was past the capture limit: known by id, still linkable
    if user is None:
        return None
    sections = []
    gids = sorted(model.groups_of(uid) - model.everyone, key=lambda g: model.group_name(g).lower())
    sections.append(_section("groups", "Groups the user is in (among the groups whose members were read)", [_group_item(model, g) for g in gids] +
                             [_group_item(model, g, via="everyone") for g in sorted(model.everyone)]))
    apps = _apps_for_user(model, uid)
    sections.append(_section("apps", "Apps the user is assigned", [_app_item(model, model.apps[a], via="; ".join(r)) for a, r in sorted(apps.items(), key=lambda kv: (model.apps.get(kv[0]) or {}).get("label") or "") if a in model.apps]))
    pol_items, rule_items = [], []
    for aid in sorted(apps):
        pid = model.app_policy.get(aid)
        p = model.policies.get(pid) if pid else None
        if not p:
            continue
        pol_items.append(_policy_item(model, p, via=f"sign-in policy of {(model.apps.get(aid) or {}).get('label') or aid}"))
        for rule in p.get("rules") or []:
            m = model.people_match(rule.get("conditions"), uid)
            if m != "no":
                s = rule_summary(p.get("type"), rule)
                rule_items.append(_item("policy", p["id"], f"{p.get('name')} - {rule.get('name')}", sub=f"{s['access'] or ''} {s['factor'] or ''}".strip(),
                                        via=f"{_names_you(m)}; app {(model.apps.get(aid) or {}).get('label') or aid}"))
    seen, uniq = set(), []
    for it in pol_items:
        if it["id"] not in seen:
            seen.add(it["id"])
            uniq.append(it)
    sections.append(_section("app_policies", "Sign-in policies of those apps", uniq))
    sections.append(_section("app_rules", "Sign-in rules whose people condition names the user", rule_items,
                             "Only the people condition is checked. Network, device and risk conditions are not evaluated."))
    targeted = []
    for pid, p in model.policies.items():
        if p.get("category") in ("global_session", "mfa_enrollment", "password", "profile_enrollment"):
            m = _policy_targets_user(model, p, uid)
            if m != "no":
                targeted.append(_policy_item(model, p, via=_names_you(m)))
    sections.append(_section("policies", "Global, MFA, password and profile policies that name the user's groups", sorted(targeted, key=lambda i: i["label"].lower())))
    am = [p for p in model.policies.values() if p.get("category") == "account_management"]
    am_items = []
    for p in am:
        for rule in p.get("rules") or []:
            m = model.people_match(rule.get("conditions"), uid)
            if m != "no":
                s = rule_summary(p.get("type"), rule)
                am_items.append(_item("policy", p["id"], f"{p.get('name')} - {rule.get('name')}", sub=f"{s['access'] or ''} {s['factor'] or ''}".strip(), via=_names_you(m)))
    sections.append(_section("account_management", "Account management policy rules that name the user", am_items))
    devs = [model.devices[d] for d in model.user_devices.get(uid, ()) if d in model.devices]
    sections.append(_section("devices", "Devices associated with the user", [_device_item(d, via=next((u.get("management_status") for u in d.get("users") or [] if u["id"] == uid), None)) for d in devs]))
    return {"entity": "user", "id": uid, "item": _user_item(model, uid) | {"status": user.get("status")}, "sections": sections}


def _links_group(model, gid):
    group = model.groups.get(gid)
    if group is None:
        return None
    members = sorted(model.members.get(gid, ()), key=lambda u: model.user_name(u).lower())
    note = {"everyone": "Okta's Everyone group: every user is a member. The list is not read.", "unreadable": "The members could not be read.",
            "not_read": NOT_READ_NOTE}.get(group.get("members_state"))
    if group.get("truncated"):
        note = "The group has more members than the capture limit; this list is partial."
    sections = [_section("members", "Members", [_user_item(model, u) for u in members], note)]
    sections.append(_section("apps", "Apps the group is assigned to", [_app_item(model, model.apps[a]) for a in sorted(set(model.app_groups.get(gid, ()))) if a in model.apps]))
    pol = []
    for pid, role, where in model.group_policy_refs.get(gid, ()):
        pol.append(_policy_item(model, model.policies[pid], via=f"{role}d in {_where_text(where)}"))
    sections.append(_section("policies", "Policies and rules that name the group", sorted(pol, key=lambda i: i["label"].lower())))
    dev_ids = sorted({d for u in members for d in model.user_devices.get(u, ())})
    sections.append(_section("devices", "Devices of the group's members", [_device_item(model.devices[d]) for d in dev_ids if d in model.devices],
                             NOT_READ_NOTE if group.get("members_state") == "not_read" else None))
    return {"entity": "group", "id": gid, "item": _group_item(model, gid), "sections": sections}


def _links_app(model, aid):
    app = model.apps.get(aid)
    if app is None:
        return None
    a = model.assignments.get(aid) or {}
    sections = []
    pid = model.app_policy.get(aid)
    p = model.policies.get(pid) if pid else None
    sections.append(_section("policy", "Sign-in policy", [_policy_item(model, p)] if p else [], None if p else "No app sign-in policy is linked to this app in the stored data."))
    sections.append(_section("groups", "Groups assigned", [_group_item(model, g["id"]) for g in a.get("groups") or []]))
    sections.append(_section("users", "Users assigned directly", [_user_item(model, u["id"]) for u in a.get("direct_users") or []],
                             "Users assigned through a group are the members of the groups above." + (" The list of direct assignments is partial." if a.get("truncated") else "")))
    member_ids = set()
    for g in a.get("groups") or []:
        member_ids |= model.members.get(g["id"], set())
    member_ids |= {u["id"] for u in a.get("direct_users") or []}
    dev_ids = sorted({d for u in member_ids for d in model.user_devices.get(u, ())})
    sections.append(_section("devices", "Devices of the assigned users (as far as membership was read)", [_device_item(model.devices[d]) for d in dev_ids if d in model.devices]))
    return {"entity": "app", "id": aid, "item": _app_item(model, app), "sections": sections}


def _links_policy(model, pid):
    policy = model.policies.get(pid)
    if policy is None:
        return None
    groups, users = model.refs(policy)
    sections = []
    note = {"not_supported_by_okta": "Okta does not list mappings for the account management policy: it applies to every user's own account actions, not to an app.",
            "unreadable": "The apps mapped to this policy could not be read."}.get(policy.get("mappings_state"))
    sections.append(_section("apps", "Apps that use this policy", [_app_item(model, model.apps[a]) if a in model.apps else _item("app", a, a) for a in sorted(model.policy_apps.get(pid, ()))], note))
    sections.append(_section("groups", "Groups it names", [_group_item(model, g["id"], via=f"{g['role']}d in {_where_text(g['where'])}") for g in groups]))
    sections.append(_section("users", "Users it names", [_user_item(model, u["id"], via=f"{u['role']}d in {_where_text(u['where'])}") for u in users]))
    dev_items = []
    for rule in policy.get("rules") or []:
        cond = model.device_conditions(rule)
        if not cond or not (cond["registered"] is not None or cond["managed"] is not None or cond["assurance"]):
            continue
        what = ", ".join(x for x in (("registered" if cond["registered"] else None), ("managed" if cond["managed"] else None),
                                       ("assurance: " + ", ".join(a["name"] or a["id"] for a in cond["assurance"]) if cond["assurance"] else None)) if x)
        for d in model.devices_meeting(cond)[:SECTION_ITEM_LIMIT]:
            dev_items.append(_device_item(d, via=f"rule {rule.get('name')}: {what}"))
    sections.append(_section("devices", "Devices that satisfy a rule's device condition", dev_items,
                             "Registered and managed are checked against Okta's device inventory. For assurance policies only the platform is matched; OS version, encryption and the other checks are not evaluated."))
    return {"entity": "policy", "id": pid, "item": _policy_item(model, policy), "sections": sections}


def _links_device(model, did):
    device = model.devices.get(did)
    if device is None:
        return None
    users = [u["id"] for u in device.get("users") or []]
    sections = [_section("users", "Users associated with the device", [_user_item(model, u["id"], via=u.get("management_status")) for u in device.get("users") or []])]
    gids = sorted({g for u in users for g in model.user_groups.get(u, ())}, key=lambda g: model.group_name(g).lower())
    sections.append(_section("groups", "Groups of those users", [_group_item(model, g) for g in gids]))
    apps = {}
    for u in users:
        for aid, reasons in _apps_for_user(model, u).items():
            apps.setdefault(aid, []).append(f"{model.user_name(u)}: {'; '.join(reasons)}")
    sections.append(_section("apps", "Apps those users are assigned", [_app_item(model, model.apps[a], via=" | ".join(r)) for a, r in sorted(apps.items()) if a in model.apps]))
    rules = []
    for pid, p in model.policies.items():
        for rule in p.get("rules") or []:
            cond = model.device_conditions(rule)
            if cond and any(d["id"] == did for d in model.devices_meeting(cond)) and (cond["registered"] is not None or cond["managed"] is not None or cond["assurance"]):
                rules.append(_item("policy", pid, f"{p.get('name')} - {rule.get('name')}", sub=cap.CATEGORY_LABELS.get(p.get("category")), via="the rule has a device condition this device satisfies"))
    sections.append(_section("rules", "Rules with a device condition this device satisfies", rules,
                             "Registered and managed are checked; for assurance policies only the platform is matched."))
    return {"entity": "device", "id": did, "item": _device_item(device), "sections": sections}


def search(environment_id, entity, query, as_of=None, model=None):
    """Up to SEARCH_LIMIT entities of one kind whose name, login or id contains `query` (case-insensitive)."""
    if entity not in ENTITIES:
        raise ValueError("entity must be one of " + ", ".join(ENTITIES))
    model = model or get_model(environment_id, as_of)
    q = (query or "").strip().lower()
    if len(q) < 2:
        return []
    out = []
    if entity == "user":
        for uid, u in model.users.items():
            hay = " ".join(str(x) for x in (uid, u.get("login"), u.get("email"), u.get("first_name"), u.get("last_name")) if x).lower()
            if q in hay and not u.get("missing"):
                out.append(_user_item(model, uid))
    elif entity == "group":
        for gid, g in model.groups.items():
            if q in f"{gid} {model.group_name(gid)}".lower():
                out.append(_group_item(model, gid))
    elif entity == "app":
        for a in model.apps.values():
            if q in f"{a['id']} {a.get('label')} {a.get('name')}".lower():
                out.append(_app_item(model, a))
    elif entity == "policy":
        for p in model.policies.values():
            if q in f"{p['id']} {p.get('name')}".lower():
                out.append(_policy_item(model, p))
    else:
        for d in model.devices.values():
            if q in f"{d['id']} {d.get('display_name')} {d.get('model')}".lower():
                out.append(_device_item(d))
    out.sort(key=lambda i: i["label"].lower())
    return out[:SEARCH_LIMIT]


def policy_detail(environment_id, policy_id, as_of=None, model=None):
    model = model or get_model(environment_id, as_of)
    p = model.policies.get(policy_id)
    return policy_row(model, p, detail=True) if p else None
