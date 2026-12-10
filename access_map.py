"""The Access map (5.62.0, tracker #158): who can reach what in OPA, drawn as a tree, from the sealed snapshots.

Everything here reads the archive (the sealed `opa_access_state`, `opa_principal_status` and, with the Okta capture on, `okta_group_push`
and `okta_group_rules` snapshots); no Okta or OPA call is made when a map is drawn. The map shows how access is CONFIGURED in those
snapshots. It does not test whether a sign-in or a connection would succeed.

Chain, left to right from a person ("What it can reach"):  person > Okta group > OPA group > policy > resource
and from a resource ("Who can reach it") the other way round.

  * Access comes from OPA group membership in the OPA scan, and only from it. An Okta group and a push explain how a person got there;
    they never grant anything on the map. A person in the pushed Okta group but not in the OPA group gets no path ("In Okta only").
  * A group named through an assignment brings only that assignment's resources, never everything the policy reaches.
  * An Okta group's push target is an Okta APP_GROUP, not an OPA group (checked in a live org); the OPA group is found by exact name and
    the link says "matched by name". People are matched by login, then e-mail, and the link says so.
  * Nothing is loaded whole by the browser: `expand` returns one node's children a page at a time, sorted by name.

The index is built once per set of snapshot ids, under a lock, and kept least-recently-used under one memory cap for all environments."""
import itertools
import os
import threading
import time
from collections import OrderedDict

import audit_store
import okta_apps_policies as cap
import opa_access_state as oas

KIND_PRINCIPALS = "opa_principal_status"
INDEX_VERSION = 1

FIRST_PAGE = 10
NEXT_PAGE = 25
PAGE_MAX = 100
SEARCH_LIMIT = 25
FIND_PATH_LIMIT = 50
PATH_ROWS_MAX = 500
DEFAULT_CACHE_MB = 512

DIRECTIONS = ("out", "in")
NODE_KINDS = ("user", "okta_group", "group", "policy", "resource")
ROOT_KINDS = {"out": ("user", "okta_group", "group", "policy"), "in": ("okta_group", "group", "policy", "resource")}

RESOURCE_KIND_LABELS = {
    "individual_server": "Server", "server_label": "Servers by label", "individual_server_account": "Server account", "secret_folder": "Secret folder",
    "secret": "Secret", "project": "Project", "resource_group": "Resource group", "individual_saas_account": "SaaS account",
    "individual_okta_account": "Okta account", "individual_database_account": "Database account", "individual_active_directory_account": "Active Directory account",
    "relationship_assignment:secret_folder": "Secret folder", "relationship_assignment:secret": "Secret", "relationship_assignment:server": "Server",
    "relationship_assignment:project": "Project",
}
INACTIVE_OKTA_STATES = ("DEPROVISIONED", "SUSPENDED")


class BadRequest(ValueError):
    """A request the route answers with HTTP 400."""


def resource_kind_label(kind):
    if not isinstance(kind, str) or not kind:
        return "Resource"
    return RESOURCE_KIND_LABELS.get(kind) or kind.split(":")[-1].replace("_", " ").capitalize()


def _cache_limit_bytes():
    try:
        return max(int(float(os.environ.get("OCW_ACCESS_MAP_CACHE_MB", DEFAULT_CACHE_MB)) * 1024 * 1024), 1024 * 1024)
    except ValueError:
        return DEFAULT_CACHE_MB * 1024 * 1024


def _norm(text):
    return text.casefold() if isinstance(text, str) else ""


def _sort_key(name, ident):
    return (_norm(name), ident)


def parse_node(text):
    """('kind', 'id') from "kind:id", or raises BadRequest."""
    if not isinstance(text, str) or ":" not in text or len(text) > 300:
        raise BadRequest("a node is written kind:id")
    kind, ident = text.split(":", 1)
    if kind not in NODE_KINDS or not ident:
        raise BadRequest("kind must be one of " + ", ".join(NODE_KINDS))
    return kind, ident


# ---------------------------------------------------------------------------
# The index
# ---------------------------------------------------------------------------
class MapIndex:
    """Adjacency of one environment's snapshots as of a date. Built once; read only afterwards (so safe to share between requests)."""

    def __init__(self, environment_id, as_of, snaps, attempts):
        started = time.monotonic()
        self.environment_id, self.as_of = environment_id, as_of
        self.snap_info = {k: ({"snapshot_id": s["snapshot_id"], "captured_at": s["captured_at"], "status": s["status"], "sha256": s.get("sha256")} if s else None)
                          for k, s in snaps.items()}
        self.attempt_info = {k: ({"snapshot_id": a["snapshot_id"], "captured_at": a["captured_at"], "status": a["status"],
                                  "error_code": (a.get("meta") or {}).get("error_code")} if a else None) for k, a in attempts.items()}
        self.has_opa = snaps.get(oas.KIND) is not None
        self._load_opa(snaps.get(oas.KIND))
        self._load_okta(snaps.get(cap.KIND_GROUP_PUSH), snaps.get(cap.KIND_GROUP_RULES))
        self._link_everything()
        self._lazy = OrderedDict()      # small caches of derived lists (a group's members in one Okta group, an assignment-scoped resource list)
        self._lazy_lock = threading.Lock()
        self.build_seconds = round(time.monotonic() - started, 3)
        self.bytes_estimate = self._estimate()

    # -- loading ------------------------------------------------------------------------------------
    def _load_opa(self, snap):
        self.users, self.groups, self.policies = {}, {}, {}
        self.res, self.rel_names, self.assignments = {}, {}, {}
        self.sealed_names = False
        same = {}        # one str object per id and per repeated name: a person's group ids are repeated in every group's members, an e-mail is often the name
        for item in (snap["items"] if snap else []):
            key, o = item["key"], item.get("object")
            if not isinstance(o, dict):
                continue
            if key.startswith("user:") and isinstance(o.get("id"), str):
                name, email = o.get("name"), o.get("email")
                self.users[o["id"]] = (name, name if email == name else email, same.setdefault(o.get("status"), o.get("status")),
                                       tuple(same.setdefault(g, g) for g in (o.get("group_ids") or []) if isinstance(g, str)), bool(o.get("groups_error")), o.get("user_type"))
            elif key.startswith("group:") and isinstance(o.get("id"), str):
                self.groups[o["id"]] = (o.get("name"), tuple(o.get("roles") or ()), o.get("member_count"))
            elif key.startswith("policy:") and isinstance(o.get("id"), str):
                self.policies[o["id"]] = o
            elif key.startswith("resources:") and o.get("kind") == "resource_chunk":
                self.sealed_names = True
                for e in o.get("entries") or []:
                    if isinstance(e, dict) and isinstance(e.get("id"), str):
                        self.res[e["id"]] = (e.get("name"), e.get("kind"), e.get("project_id"), e.get("project_name"))
            elif key.startswith("relationship:"):
                self.rel_names[o.get("id")] = o.get("name")
            elif key.startswith("assignment:") and isinstance(o.get("id"), str):
                self.assignments[o["id"]] = o

    def _load_okta(self, push, rules):
        self.okta_groups, self.og_people, self.mappings, self.rules = {}, {}, [], {}
        for item in (push["items"] if push else []):
            key, o = item["key"], item.get("object")
            if not isinstance(o, dict):
                continue
            if o.get("kind") == "mapping":
                self.mappings.append(o)
            elif o.get("kind") == "group" and isinstance(o.get("id"), str):
                self.okta_groups[o["id"]] = o
            elif o.get("kind") == "members" and isinstance(o.get("group_id"), str):
                self.og_people.setdefault(o["group_id"], []).extend(p for p in (o.get("people") or []) if isinstance(p, list) and len(p) == 2)
        for item in (rules["items"] if rules else []):
            o = item.get("object")
            if isinstance(o, dict) and o.get("kind") == "group_rule":
                self.rules[o["id"]] = o
        self.has_push = bool(push) and bool(self.mappings)

    # -- linking ------------------------------------------------------------------------------------
    def name(self, kind, ident):
        if kind == "user":
            return (self.users.get(ident) or (None,))[0]
        if kind == "group":
            return (self.groups.get(ident) or (None,))[0]
        if kind == "policy":
            return (self.policies.get(ident) or {}).get("name")
        if kind == "resource":
            return (self.res.get(ident) or (None,))[0]
        if kind == "okta_group":
            return (self.okta_groups.get(ident) or {}).get("name")
        return None

    def _link_everything(self):
        # people and groups
        order = sorted(self.users, key=lambda u: _sort_key(self.users[u][0], u))
        self.user_order = order
        self.g_members = {g: [] for g in self.groups}
        for uid in order:
            for gid in self.users[uid][3]:
                self.g_members.setdefault(gid, []).append(uid)
        self.group_order = sorted(self.groups, key=lambda g: _sort_key(self.groups[g][0], g))
        # login -> OPA user (the login an Okta-provisioned OPA user carries is its name; the e-mail is tried second)
        self.login_user = {}
        for uid in order:
            name, email = self.users[uid][0], self.users[uid][1]
            for text in ((name,) if email == name else (name, email)):
                if isinstance(text, str) and text and _norm(text) not in self.login_user:
                    self.login_user[_norm(text)] = uid
        self.group_by_name = {}
        for gid in self.group_order:
            self.group_by_name.setdefault(self.groups[gid][0], []).append(gid)
        # policy <-> group (named or by assignment) and policy <-> resource
        self.assign_by_policy = {}
        for aid, a in self.assignments.items():
            for grant in a.get("grants") or []:
                self.assign_by_policy.setdefault(grant.get("relationship_id"), []).append((grant.get("principal_group_id"), aid))
        self.policy_order = sorted(self.policies, key=lambda p: _sort_key(self.policies[p].get("name"), p))
        self.p_grp, self.g_pol, self.p_res, self.r_pol, self.p_rule_ids = {}, {}, {}, {}, {}
        self.assign_res_sorted, self.assign_res_set = {}, {}
        for aid, a in self.assignments.items():
            ids = [r for r in a.get("resource_ids") or [] if isinstance(r, str)]
            ids.sort(key=lambda r: _sort_key(self.name("resource", r), r))
            self.assign_res_sorted[aid] = ids
            self.assign_res_set[aid] = frozenset(ids)
        for pid in self.policy_order:
            p = self.policies[pid]
            by_group = {}
            for rel in p.get("relationship_ids") or []:
                for gid, aid in self.assign_by_policy.get(rel, []):
                    by_group.setdefault(gid, []).append(aid)
            principal = list(p.get("principal_group_ids") or [])
            edges = []
            for gid in sorted(set(principal) | set(by_group), key=lambda g: _sort_key(self.name("group", g), g)):
                aids = tuple(sorted(set(by_group.get(gid, []))))
                edges.append((gid, "assignment" if aids else "named", aids))
            self.p_grp[pid] = edges
            for gid, mode, aids in edges:
                self.g_pol.setdefault(gid, []).append((pid, mode, aids))
            ids, rule_sets = set(), []
            for rule in p.get("rules") or []:
                rs = frozenset(r for r in rule.get("resolved_resource_ids") or [] if isinstance(r, str))
                rule_sets.append(rs)
                ids |= rs
            self.p_rule_ids[pid] = rule_sets
            ordered = sorted(ids, key=lambda r: _sort_key(self.name("resource", r), r))
            self.p_res[pid] = ordered
            for rid in ordered:
                self.r_pol.setdefault(rid, []).append(pid)
        # Okta side
        self.g_sources, self.og_targets, self.og_users, self.og_unmatched = {}, {}, {}, {}
        self.rules_by_group = {}
        for rid, rule in self.rules.items():
            if rule.get("status") == "ACTIVE":
                for gid in rule.get("assigns_to_group_ids") or []:
                    self.rules_by_group.setdefault(gid, []).append(rid)
        self.unmatched_targets = 0
        for m in sorted(self.mappings, key=lambda m: m.get("id") or ""):
            src, tgt = m.get("source_group_id"), m.get("target_group_id")
            if not src:
                continue
            target_name = (self.okta_groups.get(tgt) or {}).get("name")
            opa_ids = list(self.group_by_name.get(target_name, [])) if target_name else []
            if not opa_ids:
                self.unmatched_targets += 1
            for gid in opa_ids:
                self.og_targets.setdefault(src, []).append((gid, m))
                self.g_sources.setdefault(gid, []).append(src)
        for gid, srcs in self.g_sources.items():
            self.g_sources[gid] = sorted(set(srcs), key=lambda s: _sort_key(self.name("okta_group", s), s))
        self.og_unmatched_logins = {}
        for og, people in self.og_people.items():
            matched, unmatched = set(), 0
            for okta_id, login in people:
                uid = self.login_user.get(_norm(login)) if isinstance(login, str) else None
                if uid:
                    matched.add(uid)
                else:
                    unmatched += 1
            self.og_users[og], self.og_unmatched[og] = frozenset(matched), unmatched
        self.user_okta = {}     # OPA user -> Okta source groups (pushed ones only)
        for og in self.og_targets:
            for uid in self.og_users.get(og, ()):
                self.user_okta.setdefault(uid, []).append(og)
        for uid, ogs in self.user_okta.items():
            self.user_okta[uid] = sorted(set(ogs), key=lambda s: _sort_key(self.name("okta_group", s), s))
        self.okta_status = {}   # Okta user id -> status, for the members who are suspended or deprovisioned
        self.login_status = {}
        for og, g in self.okta_groups.items():
            inactive = g.get("inactive") or {}
            if inactive:
                for okta_id, login in self.og_people.get(og, []):
                    if okta_id in inactive and isinstance(login, str):
                        self.login_status[_norm(login)] = inactive[okta_id]

    def _estimate(self):
        # Calibrated on the lab archive (100,000 users, 60,000 resources, a 25,000-member Okta group): the resident size of the index is about
        # this, measured in a fresh process (docs/features.md has the numbers). A cap that is too small evicts early; one too large is not enforced.
        n = (len(self.users) * 1500 + len(self.groups) * 600 + len(self.policies) * 1200 + len(self.res) * 700
             + sum(len(v) for v in self.g_members.values()) * 16 + sum(len(v) for v in self.p_res.values()) * 40
             + sum(len(p) for p in self.og_people.values()) * 420 + len(self.login_user) * 160)
        return int(n)

    # -- shared lookups -----------------------------------------------------------------------------
    def user_groups_sorted(self, uid):
        gids = self.users.get(uid, (None, None, None, ()))[3]
        return sorted(gids, key=lambda g: _sort_key(self.name("group", g), g))

    def resources_for(self, pid, mode, aids):
        """The resources a group reaches through a policy: all the policy's, or only those of the assignment(s) that name the group."""
        if mode != "assignment":
            return self.p_res.get(pid, [])
        usable = [a for a in aids if a in self.assign_res_sorted and not self.assignments[a].get("truncated")]
        if not usable:
            return self.p_res.get(pid, [])      # an older snapshot, or an assignment too large to seal: the policy's own list, marked in the node
        if len(usable) == 1:
            return self.assign_res_sorted[usable[0]]
        key = ("ares", tuple(usable))
        with self._lazy_lock:
            hit = self._lazy.get(key)
        if hit is None:
            hit = sorted(set().union(*[self.assign_res_set[a] for a in usable]), key=lambda r: _sort_key(self.name("resource", r), r))
            self._remember(key, hit)
        return hit

    def assignment_scoped(self, mode, aids):
        return mode == "assignment" and any(a in self.assign_res_sorted and not self.assignments[a].get("truncated") for a in aids)

    def covers(self, pid, gid, resource_id):
        """True when group `gid` reaches resource `resource_id` through policy `pid`."""
        for g, mode, aids in self.p_grp.get(pid, ()):
            if g == gid:
                if mode == "assignment" and self.assignment_scoped(mode, aids):
                    return any(resource_id in self.assign_res_set.get(a, ()) for a in aids)
                return True
        return False

    def edge(self, pid, gid):
        for g, mode, aids in self.p_grp.get(pid, ()):
            if g == gid:
                return mode, aids
        return None

    def group_members_in_okta(self, og, gid):
        """The OPA members of `gid` who are in Okta group `og`, in name order."""
        key = ("ogm", og, gid)
        with self._lazy_lock:
            hit = self._lazy.get(key)
        if hit is None:
            inside = self.og_users.get(og, frozenset())
            hit = [u for u in self.g_members.get(gid, []) if u in inside]
            self._remember(key, hit)
        return hit

    def direct_members(self, gid):
        """The OPA members of `gid` who are in none of the Okta groups pushed to it (only meaningful when a push was read)."""
        sources = self.g_sources.get(gid, [])
        if not sources:
            return self.g_members.get(gid, [])
        key = ("direct", gid)
        with self._lazy_lock:
            hit = self._lazy.get(key)
        if hit is None:
            covered = set()
            for og in sources:
                covered |= self.og_users.get(og, frozenset())
            hit = [u for u in self.g_members.get(gid, []) if u not in covered]
            self._remember(key, hit)
        return hit

    def in_okta_only(self, gid):
        """(people in a pushed Okta group but not in the OPA group, how many of those have no OPA user at all)."""
        sources = self.g_sources.get(gid, [])
        if not sources:
            return 0
        key = ("ioo", gid)
        with self._lazy_lock:
            hit = self._lazy.get(key)
        if hit is None:
            members = set(self.g_members.get(gid, []))
            matched = set()
            for og in sources:
                matched |= self.og_users.get(og, frozenset())
            hit = len(matched - members) + sum(self.og_unmatched.get(og, 0) for og in sources)   # an upper bound across groups that share people
            self._remember(key, hit)
        return hit

    def _remember(self, key, value):
        with self._lazy_lock:
            self._lazy[key] = value
            while len(self._lazy) > 64:
                self._lazy.popitem(last=False)

    def person_okta_state(self, uid):
        name, email = self.users.get(uid, (None, None))[:2]
        for text in (name, email):
            if isinstance(text, str) and _norm(text) in self.login_status:
                return self.login_status[_norm(text)]
        return None


# ---------------------------------------------------------------------------
# The cache: two slots per environment (latest, one earlier date) under one memory cap for all environments
# ---------------------------------------------------------------------------
_CACHE = OrderedDict()      # (environment, slot) -> (key, index)
_cache_lock = threading.Lock()
_build_locks = {}
STATS = {"builds": 0, "evictions": 0}
SNAPSHOT_KINDS = (oas.KIND, KIND_PRINCIPALS, cap.KIND_GROUP_PUSH, cap.KIND_GROUP_RULES)


def _snapshot_ids(environment_id, as_of):
    parts, ids, attempts = [], {}, {}
    for kind in SNAPSHOT_KINDS:
        snap = audit_store.latest_config_snapshot(environment_id, kind, as_of=as_of, with_items=False)
        attempt = audit_store.list_config_snapshots(environment_id, kind=kind, limit=1)
        ids[kind] = snap["snapshot_id"] if snap else None
        attempts[kind] = attempt[0] if attempt else None
        parts.append(((snap["snapshot_id"], snap["sha256"]) if snap else None, (attempt[0]["snapshot_id"], attempt[0]["sha256"]) if attempt else None))
    return (audit_store._audit_db_path(), environment_id, INDEX_VERSION, tuple(parts)), ids, attempts


def clear_cache():
    with _cache_lock:
        _CACHE.clear()


def cache_state():
    with _cache_lock:
        return {"entries": len(_CACHE), "bytes": sum(v[1].bytes_estimate for v in _CACHE.values()), "limit": _cache_limit_bytes(), **STATS}


def get_index(environment_id, as_of=None):
    key, ids, attempts = _snapshot_ids(environment_id, as_of)
    slot = (environment_id, "earlier" if as_of else "latest")

    def lookup():
        for s in ((environment_id, "latest"), (environment_id, "earlier")):
            hit = _CACHE.get(s)
            if hit is not None and hit[0] == key:
                _CACHE.move_to_end(s)
                return hit[1]
        return None

    with _cache_lock:
        hit = lookup()
        if hit is not None:
            return hit
        lock = _build_locks.setdefault(environment_id, threading.Lock())
    with lock:
        with _cache_lock:
            hit = lookup()
            if hit is not None:
                return hit
        snaps = {k: (audit_store.get_config_snapshot(environment_id, i) if i else None) for k, i in ids.items()}
        index = MapIndex(environment_id, as_of, snaps, attempts)
        for snap in snaps.values():
            if snap:
                snap.pop("items", None)
        with _cache_lock:
            STATS["builds"] += 1
            _CACHE[slot] = (key, index)
            _CACHE.move_to_end(slot)
            limit = _cache_limit_bytes()
            while len(_CACHE) > 1 and sum(v[1].bytes_estimate for v in _CACHE.values()) > limit:
                _CACHE.popitem(last=False)       # least recently used, across every environment
                STATS["evictions"] += 1
    return index


# ---------------------------------------------------------------------------
# Nodes and links
# ---------------------------------------------------------------------------
def _link(kind, caption, reason, review=False, **extra):
    return {"kind": kind, "caption": caption, "reason": reason, "review": review, **extra}


def describe_condition(c):
    v = c.get("value") or {}
    t = c.get("type")
    if t == "mfa":
        freq = v.get("re_auth_frequency_in_seconds")
        return "MFA required (" + (f"every {freq}s" if isinstance(freq, (int, float)) and freq > 0 else "once per session") + (f", {v['acr_values']}" if v.get("acr_values") else "") + ")"
    if t == "gateway":
        parts = [x for x, k in (("traffic forwarding", "traffic_forwarding"), ("session recording", "session_recording")) if v.get(k)]
        return "Gateway: " + (", ".join(parts) if parts else "required")
    if t == "access_request":
        return f'Access request "{v.get("request_type_name") or "request"}"' + (f", expires after {v['expires_after_seconds']}s" if isinstance(v.get("expires_after_seconds"), (int, float)) else "")
    return str(t) if t else "Condition"


def _privilege_text(rule):
    out = []
    for p in rule.get("privileges") or []:
        text = p.get("type") or "privilege"
        flags = p.get("flags") or []
        out.append(text + (": " + ", ".join(flags) if flags else ""))
    return "; ".join(out) or ", ".join(rule.get("privilege_flags") or []) or "access"


def grant_caption(index, pid, rid, gid=None):
    """The words on a policy > resource link: the privilege of the rule(s) that resolve to the resource."""
    p = index.policies.get(pid) or {}
    rules = p.get("rules") or []
    sets = index.p_rule_ids.get(pid) or []
    texts = []
    for i, rule in enumerate(rules):
        if i < len(sets) and rid in sets[i]:
            t = _privilege_text(rule)
            if t not in texts:
                texts.append(t)
    return "; ".join(texts[:3]) if texts else "access"


def _policy_sub(index, pid):
    p = index.policies.get(pid) or {}
    approval = any(c.get("type") == "access_request" for r in p.get("rules") or [] for c in r.get("conditions") or [])
    if not p.get("active"):
        return "Policy, inactive"
    return "Policy, needs approval" if approval else "Policy"


def _group_member_count(index, gid):
    count = (index.groups.get(gid) or (None, None, None))[2]
    return count if isinstance(count, int) else len(index.g_members.get(gid, []))


def make_node(index, kind, ident, link=None, ctx=None, direction="out", **extra):
    """One node as the browser draws it. `child_count` is the number of children in this direction (None when unknown)."""
    node = {"key": f"{kind}:{ident}", "kind": kind, "id": ident, "side": "okta" if kind in ("okta_group",) else "opa" if kind != "user" else "person",
            "label": index.name(kind, ident) or ident, "sub": "", "link": link}
    if kind == "user":
        u = index.users.get(ident)
        node["sub"] = "Person" + (f", {u[2].lower()}" if u and isinstance(u[2], str) and u[2].upper() not in ("ACTIVE",) else "")
        state = index.person_okta_state(ident)
        if state:
            node["okta_status"] = state
            node["flags"] = ["okta_inactive"]
    elif kind == "group":
        n_m = _group_member_count(index, ident)
        node["sub"] = f"OPA group, {n_m:,} member{'' if n_m == 1 else 's'}"
    elif kind == "okta_group":
        g = index.okta_groups.get(ident) or {}
        n = g.get("members_read") if isinstance(g.get("members_read"), int) else 0
        node["sub"] = f"Okta group, {n:,} member{'' if n == 1 else 's'}" + (" (partly read)" if g.get("truncated") else "")
        if g.get("truncated"):
            node["partial"] = f"members partly read: {n:,}"
    elif kind == "policy":
        node["sub"] = _policy_sub(index, ident)
    elif kind == "resource":
        r = index.res.get(ident)
        node["sub"] = resource_kind_label(r[1] if r else None) + (f", {r[3]}" if r and r[3] else "")
        node["resource_kind"] = r[1] if r else None
    node["child_count"] = child_count(index, kind, ident, direction, ctx)
    node.update(extra)
    if node.get("end"):
        node["child_count"] = 0      # "in Okta only": the link ends at the OPA group; nothing below it is drawn
    return node


# ---------------------------------------------------------------------------
# Children
# ---------------------------------------------------------------------------
def _when(iso):
    return (iso[:16].replace("T", " ") + " UTC") if isinstance(iso, str) and len(iso) >= 16 else iso


def _push_link(index, m, person_in_group=True):
    status = m.get("status")
    if status == "ERROR":
        return _link("push_error", "push error", "The push of this Okta group to the OPA group reported an error" + (f": {m['error_summary']}" if m.get("error_summary") else "")
                     + (f". Last push {_when(m['last_push'])}." if m.get("last_push") else ". It has no recorded push time.") + " The OPA group was found by name.", review=True, matched_by_name=True)
    word = "inactive" if status == "INACTIVE" else "active"
    return _link("pushed", f"pushed, {word} (by name)", f"This Okta group is pushed to the OPA group of the same name; the push is {word}" + (f", last push {_when(m['last_push'])}" if m.get("last_push") else "")
                 + ". The OPA group was found by name.", matched_by_name=True)


def _children(index, kind, ident, direction, ctx=None):
    """[(kind, id, link, extra)] for a node's children in this direction, in the order they are drawn."""
    out = []
    if direction == "out":
        if kind == "user":
            gids = index.user_groups_sorted(ident)
            if index.has_push:
                ogs = index.user_okta.get(ident, [])
                reached = set()
                for og in ogs:
                    reached.update(g for g, _m in index.og_targets.get(og, []))
                for og in ogs:
                    rules = index.rules_by_group.get(og, [])
                    if rules:
                        names = ", ".join(index.rules[r].get("name") or r for r in rules[:3])
                        link = _link("member_rule", "member, rule group", f"Rule {names} assigns people to this Okta group. This person is a member.",
                                     rules=[index.rules[r].get("name") or r for r in rules])
                    else:
                        link = _link("member", "member", "This person is a member of this Okta group.")
                    out.append(("okta_group", og, link, {}))
                for gid in gids:
                    if gid not in reached:
                        out.append(("group", gid, _link("opa_only", "in OPA only", "This person is a member of the OPA group, and no Okta group pushed to it contains them." if index.g_sources.get(gid)
                                                           else "This person is a member of the OPA group. No Okta group is pushed to it.", review=True, matched_by="login"), {}))
            else:
                for gid in gids:
                    out.append(("group", gid, _link("member", "OPA member", "The OPA scan lists this person as a member of the OPA group."), {}))
        elif kind == "okta_group":
            for gid, m in sorted(index.og_targets.get(ident, []), key=lambda t: _sort_key(index.name("group", t[0]), t[0])):
                link = _push_link(index, m)
                extra = {}
                if ctx and ctx[0] == "user" and ctx[1] not in set(index.g_members.get(gid, [])):
                    link = _link("in_okta_only", "Not in the OPA group", "This person is in the Okta group, but the OPA scan does not list them in the OPA group it is pushed to, so there is no path through this group.", review=True, matched_by_name=True)
                    extra = {"end": True}
                out.append(("group", gid, link, extra))
        elif kind == "group":
            for pid, mode, aids in index.g_pol.get(ident, []):
                if mode == "assignment":
                    names = ", ".join(f"{index.rel_names.get(index.assignments[a].get('grants', [{}])[0].get('relationship_id'), 'relationship')} -> {index.assignments[a].get('name') or a}"
                                      for a in aids[:2] if a in index.assignments) or "an assignment"
                    link = _link("assignment", "by assignment", f"The policy uses a relationship; assignment {names} names this group.", assignments=list(aids))
                else:
                    link = _link("named", "named in policy", "The policy names this OPA group as a principal.")
                out.append(("policy", pid, link, {}))
        elif kind == "policy":
            gid = ctx[1] if ctx and ctx[0] == "group" else None
            edge = index.edge(ident, gid) if gid else None
            rids = index.resources_for(ident, edge[0], edge[1]) if edge else index.p_res.get(ident, [])
            for rid in rids:
                out.append(("resource", rid, None, {"_grant": True}))
    else:
        if kind == "resource":
            for pid in index.r_pol.get(ident, []):
                out.append(("policy", pid, _link("grant", "", ""), {"_grant_of": ident}))
        elif kind == "policy":
            rid = ctx[1] if ctx and ctx[0] == "resource" else None
            for gid, mode, aids in index.p_grp.get(ident, []):
                if rid and not index.covers(ident, gid, rid):
                    continue
                link = (_link("assignment", "by assignment", "The policy uses a relationship; an assignment names this group.", assignments=list(aids)) if mode == "assignment"
                        else _link("named", "named in policy", "The policy names this OPA group as a principal."))
                out.append(("group", gid, link, {}))
        elif kind == "group":
            if index.has_push and index.g_sources.get(ident):
                for og in index.g_sources[ident]:
                    m = next((mm for g, mm in index.og_targets.get(og, []) if g == ident), {})
                    link = _push_link(index, m)
                    link["rules"] = [index.rules[r].get("name") or r for r in index.rules_by_group.get(og, [])]   # a rule assigns to the Okta group: said of the group, never of a person
                    out.append(("okta_group", og, link, {}))
                for uid in index.direct_members(ident):
                    out.append(("user", uid, _link("opa_only", "in OPA only", "The OPA scan lists this person in the OPA group; no Okta group pushed to it contains them.", review=True, matched_by="login"), {}))
            else:
                for uid in index.g_members.get(ident, []):
                    out.append(("user", uid, _link("opa_member", "OPA member", "The OPA scan lists this person as a member of the OPA group."), {}))
        elif kind == "okta_group":
            gid = ctx[1] if ctx and ctx[0] == "group" else None
            if gid:
                for uid in index.group_members_in_okta(ident, gid):
                    out.append(("user", uid, _link("opa_member", "OPA member", "In this Okta group, and the OPA scan lists them in the OPA group (matched by login).", matched_by="login"), {}))
    return out


def child_count(index, kind, ident, direction, ctx=None):
    if direction == "out":
        if kind == "user":
            if index.has_push:
                ogs = index.user_okta.get(ident, [])
                reached = set()
                for og in ogs:
                    reached.update(g for g, _m in index.og_targets.get(og, []))
                return len(ogs) + sum(1 for g in index.users.get(ident, (0, 0, 0, ()))[3] if g not in reached)
            return len(index.users.get(ident, (0, 0, 0, ()))[3])
        if kind == "okta_group":
            return len(index.og_targets.get(ident, []))
        if kind == "group":
            return len(index.g_pol.get(ident, []))
        if kind == "policy":
            gid = ctx[1] if ctx and ctx[0] == "group" else None
            edge = index.edge(ident, gid) if gid else None
            return len(index.resources_for(ident, edge[0], edge[1]) if edge else index.p_res.get(ident, []))
        return 0
    if kind == "resource":
        return len(index.r_pol.get(ident, []))
    if kind == "policy":
        rid = ctx[1] if ctx and ctx[0] == "resource" else None
        return sum(1 for g, _m, _a in index.p_grp.get(ident, []) if not rid or index.covers(ident, g, rid))
    if kind == "group":
        if index.has_push and index.g_sources.get(ident):
            return len(index.g_sources[ident]) + len(index.direct_members(ident))
        return len(index.g_members.get(ident, []))
    if kind == "okta_group":
        gid = ctx[1] if ctx and ctx[0] == "group" else None
        return len(index.group_members_in_okta(ident, gid)) if gid else 0
    return 0


def child_ctx(direction, parent_kind, parent_id, child_kind):
    """The node a child hangs from, when its own children depend on it: a policy's resources on the group above it (a group named through an
    assignment brings only that assignment's resources), a person's Okta group on the person ("in Okta only"); the other way round, a policy's
    groups on the resource and an Okta group's people on the OPA group."""
    if direction == "out" and ((child_kind == "policy" and parent_kind == "group") or (child_kind == "okta_group" and parent_kind == "user")):
        return (parent_kind, parent_id)
    if direction == "in" and ((child_kind == "policy" and parent_kind == "resource") or (child_kind == "okta_group" and parent_kind == "group")):
        return (parent_kind, parent_id)
    return None


def _finish_child(index, c, direction, parent):
    kind, ident, link, extra = c
    extra = dict(extra)
    grant_for = extra.pop("_grant", False)
    grant_of = extra.pop("_grant_of", None)
    if grant_for:    # policy > resource: the privilege is on the link
        text = grant_caption(index, parent[1], ident)
        link = _link("grant", text, "The policy grants this on the resource: " + text + ".")
    if grant_of:     # resource < policy (reading the other way)
        text = grant_caption(index, ident, grant_of)
        link = _link("grant", text, "The policy grants this on the resource: " + text + ".")
    cx = child_ctx(direction, parent[0], parent[1], kind)
    node = make_node(index, kind, ident, link=link, ctx=cx, direction=direction, **extra)
    node["ctx"] = f"{cx[0]}:{cx[1]}" if cx else None
    return node


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def _snapshots_block(index):
    return {"snapshots": index.snap_info, "attempts": index.attempt_info, "as_of": index.as_of, "okta": okta_state(index), "index": {
        "built_seconds": index.build_seconds, "bytes_estimate": index.bytes_estimate}}


def okta_state(index):
    """What the page may say about the Okta half: whether push and rules were read, and why not."""
    def part(kind):
        snap, attempt = index.snap_info.get(kind), index.attempt_info.get(kind)
        if snap is None and attempt is None:
            return {"state": "never_captured"}
        if attempt is not None and attempt["status"] != "ok" and (snap is None or (attempt["captured_at"], attempt["snapshot_id"]) > (snap["captured_at"], snap["snapshot_id"])):
            return {"state": "refused" if attempt["status"] == "refused" else "failed", "error_code": attempt.get("error_code"), "attempt_at": attempt["captured_at"],
                    "has_earlier": snap is not None}
        return {"state": "ok" if snap else "never_captured"}
    return {"push": part(cap.KIND_GROUP_PUSH), "rules": part(cap.KIND_GROUP_RULES), "has_push": index.has_push, "mappings": len(index.mappings),
            "unmatched_targets": index.unmatched_targets, "partial_groups": sorted(g["id"] for g in index.okta_groups.values() if g.get("truncated"))}


def node_facts(index, kind, ident):
    """The details panel's facts for one node: ids, counts on both sides, statuses, what each fact was read from."""
    f = {"id": ident, "kind": kind}
    if kind == "user":
        u = index.users.get(ident)
        f.update({"email": u[1] if u else None, "status": u[2] if u else None, "groups_unreadable": bool(u and u[4]), "okta_status": index.person_okta_state(ident),
                  "okta_groups": len(index.user_okta.get(ident, [])), "opa_groups": len(u[3]) if u else 0, "from": [oas.KIND]})
    elif kind == "group":
        f.update({"opa_members": _group_member_count(index, ident), "roles": list((index.groups.get(ident) or (0, ()))[1]), "policies": len(index.g_pol.get(ident, [])),
                  "okta_sources": [{"id": og, "name": index.name("okta_group", og)} for og in index.g_sources.get(ident, [])], "in_okta_only": index.in_okta_only(ident),
                  "from": [oas.KIND, cap.KIND_GROUP_PUSH]})
        okta_members = sum(index.og_users.get(og, frozenset()).__len__() + index.og_unmatched.get(og, 0) for og in index.g_sources.get(ident, []))
        f["okta_members"] = okta_members if index.g_sources.get(ident) else None
    elif kind == "okta_group":
        g = index.okta_groups.get(ident) or {}
        rules = [{"id": r, "name": index.rules[r].get("name"), "expression": index.rules[r].get("expression")} for r in index.rules_by_group.get(ident, [])]
        f.update({"members_read": g.get("members_read"), "members_state": g.get("members_state"), "truncated": bool(g.get("truncated")), "type": g.get("type"),
                  "pushes_to": [{"id": gid, "name": index.name("group", gid), "status": m.get("status"), "last_push": m.get("last_push"), "error_summary": m.get("error_summary")}
                                for gid, m in index.og_targets.get(ident, [])][:20], "rules": rules, "inactive_total": g.get("inactive_total") or 0,
                  "from": [cap.KIND_GROUP_PUSH, cap.KIND_GROUP_RULES]})
    elif kind == "policy":
        p = index.policies.get(ident) or {}
        f.update({"active": bool(p.get("active")), "truncated": bool(p.get("truncated")), "relationships": [{"id": r, "name": index.rel_names.get(r)} for r in p.get("relationship_ids") or []],
                  "rules": [{"name": r.get("name"), "privileges": _privilege_text(r), "conditions": [describe_condition(c) for c in r.get("conditions") or []],
                             "resources": len(index.p_rule_ids[ident][i]) if i < len(index.p_rule_ids.get(ident, [])) else None} for i, r in enumerate(p.get("rules") or [])][:25],
                  "groups": len(index.p_grp.get(ident, [])), "resources": len(index.p_res.get(ident, [])), "from": [oas.KIND]})
    elif kind == "resource":
        r = index.res.get(ident)
        f.update({"resource_kind": r[1] if r else None, "kind_label": resource_kind_label(r[1] if r else None), "project": r[3] if r else None, "policies": len(index.r_pol.get(ident, [])),
                  "name_sealed": r is not None, "from": [oas.KIND]})
    return f


def _has_node(index, kind, ident):
    return {"user": index.users, "group": index.groups, "policy": index.policies, "resource": index.res, "okta_group": index.okta_groups}[kind].get(ident) is not None or \
        (kind == "resource" and (ident in index.r_pol or any(ident in s for s in index.assign_res_set.values())))


def expand(environment_id, node, direction, as_of=None, after=0, limit=None, ctx=None, via=None):
    """One node's children in one direction, a page at a time. Returns the node (with its facts) and `children`, `total`, `next`."""
    if direction not in DIRECTIONS:
        raise BadRequest("dir must be out or in")
    kind, ident = parse_node(node)
    cx = parse_node(ctx) if ctx else None
    index = get_index(environment_id, as_of)
    if not index.has_opa:
        return {"state": "no_snapshot", "node": None, "children": [], "total": 0, "next": None, **_snapshots_block(index)}
    if not _has_node(index, kind, ident):
        return None
    try:
        after = max(int(after or 0), 0)
    except (TypeError, ValueError):
        raise BadRequest("after must be a number")
    size = FIRST_PAGE if limit is None and after == 0 else NEXT_PAGE if limit is None else limit
    size = max(0, min(int(size), PAGE_MAX))
    kids = _children(index, kind, ident, direction, cx)
    parent = (kind, ident)
    nodes = [_finish_child(index, c, direction, parent) for c in kids[after:after + size]]
    if via:
        # "Also via N more paths": a leaf (a resource, or a person the other way) that the root also reaches another way says so, whether or not
        # the other branch is open. Counted from the index, so it costs a lookup per leaf of the page.
        root = parse_node(via)
        leaf = _leaf_kind(direction)
        for n in nodes:
            if n["kind"] == leaf:
                _chains, total_paths = _find_chains(index, root, direction, (n["kind"], n["id"]), 0)
                if total_paths > 1:
                    n["also_via"] = total_paths - 1
    nxt = after + size if after + size < len(kids) else None
    root = make_node(index, kind, ident, ctx=cx, direction=direction)
    root["facts"] = node_facts(index, kind, ident)
    out = {"state": "ok", "node": root, "children": nodes, "total": len(kids), "next": nxt, **_snapshots_block(index)}
    if kind == "group" and direction == "in" and index.has_push:
        out["in_okta_only"] = index.in_okta_only(ident)
    return out


def search(environment_id, kind, query, as_of=None, within=None):
    """Up to 25 nodes of one kind whose name contains the text (prefix matches first); `within` limits it to one node's children."""
    if kind not in NODE_KINDS:
        raise BadRequest("kind must be one of " + ", ".join(NODE_KINDS))
    q = _norm((query or "").strip())
    if len(q) < 2:
        raise BadRequest("type at least 2 characters")
    index = get_index(environment_id, as_of)
    if not index.has_opa:
        return {"results": [], "state": "no_snapshot", **_snapshots_block(index)}
    if within:
        wk, wi = parse_node(within)
        pool = [(c[0], c[1]) for c in _children(index, wk, wi, "in" if wk in ("group", "okta_group", "policy") and kind == "user" else "out",
                                                  ("group", wi) if wk == "okta_group" else None)]
        pool = [p for p in pool if p[0] == kind]
    else:
        table = {"user": index.user_order, "group": index.group_order, "policy": index.policy_order,
                 "okta_group": sorted(index.og_targets, key=lambda s: _sort_key(index.name("okta_group", s), s)),
                 "resource": sorted(set(index.res) & set(index.r_pol) if index.res else set(index.r_pol), key=lambda r: _sort_key(index.name("resource", r), r))}[kind]
        pool = [(kind, i) for i in table]
    starts, contains = [], []
    for k, i in pool:
        name = index.name(k, i) or i
        n = _norm(name)
        extra = _norm(index.users[i][1]) if k == "user" and i in index.users else ""
        if n.startswith(q) or extra.startswith(q):
            starts.append((k, i))
        elif q in n or q in extra or q in _norm(i):
            contains.append((k, i))
        if len(starts) >= SEARCH_LIMIT:
            break
    hits = (starts + contains)[:SEARCH_LIMIT]
    return {"results": [make_node(index, k, i, direction="out") for k, i in hits], "state": "ok", **_snapshots_block(index)}


# ---- paths (the List view and the CSV) -------------------------------------------------------------
def _leaf_kind(direction):
    return "resource" if direction == "out" else "user"


def _chain_node(index, kind, ident, link):
    return {"key": f"{kind}:{ident}", "kind": kind, "id": ident, "label": index.name(kind, ident) or ident, "sub": make_node(index, kind, ident, direction="out")["sub"],
            "link": link}


def _iter_rows(index, root, direction, detail, chain=None, ctx=None):
    """Rows of the list: each is a chain from the root plus a summary of the leaves below it (or, with `detail`, one row per leaf)."""
    kind, ident = root
    chain = chain or [_chain_node(index, kind, ident, None)]
    kids = _children(index, kind, ident, direction, ctx)
    leaf = _leaf_kind(direction)
    if kids and kids[0][0] == leaf:
        if detail:
            for c in kids:
                n = _finish_child(index, c, direction, (kind, ident))
                yield {"chain": chain + [_chain_node(index, c[0], c[1], n["link"])], "leaf": None, "paths": 1, "review": any(x["link"] and x["link"].get("review") for x in chain[1:]) or bool(n["link"] and n["link"].get("review"))}
        else:
            by_kind = {}
            review = 0
            for c in kids:
                label = resource_kind_label((index.res.get(c[1]) or (0, None))[1]) if leaf == "resource" else "Person"
                by_kind[label] = by_kind.get(label, 0) + 1
                if c[2] and c[2].get("review"):
                    review += 1
            sample = [index.name(leaf, c[1]) or c[1] for c in kids[:3]]
            yield {"chain": chain, "leaf": {"kind": leaf, "count": len(kids), "by_kind": by_kind, "sample": sample, "review": review}, "paths": len(kids),
                   "review": review > 0 or any(x["link"] and x["link"].get("review") for x in chain[1:])}
        return
    if not kids:
        yield {"chain": chain, "leaf": None, "paths": 0 if kind != leaf else 1,
               "review": any(x["link"] and x["link"].get("review") for x in chain[1:]), "end": chain[-1]["link"]["kind"] if chain[-1]["link"] else None}
        return
    for c in kids:
        n = _finish_child(index, c, direction, (kind, ident))
        yield from _iter_rows(index, (c[0], c[1]), direction, detail, chain + [_chain_node(index, c[0], c[1], n["link"])], child_ctx(direction, kind, ident, c[0]))


def paths(environment_id, root, direction, as_of=None, after=0, limit=50, detail=False, review_only=False, review_first=False):
    """Rows of the List view, a page at a time (`detail` gives one row per resource or person, which the CSV pages through)."""
    if direction not in DIRECTIONS:
        raise BadRequest("dir must be out or in")
    kind, ident = parse_node(root)
    if kind not in ROOT_KINDS[direction]:
        raise BadRequest(f"a {kind} cannot be the start of a {'What it can reach' if direction == 'out' else 'Who can reach it'} map")
    index = get_index(environment_id, as_of)
    if not index.has_opa:
        return {"state": "no_snapshot", "rows": [], "next": None, **_snapshots_block(index)}
    if not _has_node(index, kind, ident):
        return None
    try:
        after = max(int(after or 0), 0)
    except (TypeError, ValueError):
        raise BadRequest("after must be a number")
    limit = max(1, min(int(limit), PATH_ROWS_MAX if detail else 100))
    gen = _iter_rows(index, (kind, ident), direction, detail)
    if review_only:
        gen = (r for r in gen if r["review"])
    elif review_first:      # rows to review come first, so a reader (and a phone) never has to page to them
        gen = itertools.chain((r for r in _iter_rows(index, (kind, ident), direction, detail) if r["review"]), (r for r in _iter_rows(index, (kind, ident), direction, detail) if not r["review"]))
    window = list(itertools.islice(gen, after, after + limit + 1))
    rows = window[:limit]
    out = {"state": "ok", "root": make_node(index, kind, ident, direction=direction), "dir": direction, "rows": rows, "next": after + limit if len(window) > limit else None,
           **_snapshots_block(index)}
    if after == 0:
        out["totals"] = path_totals(index, kind, ident, direction)
    return out


def path_totals(index, kind, ident, direction):
    """True counts for the heading and the export: paths, rows, to-review rows and each kind counted once."""
    key = ("totals", kind, ident, direction)
    with index._lazy_lock:
        hit = index._lazy.get(key)
    if hit is not None:
        return hit
    rows = paths_count = review_rows = 0
    kinds = {"user": set(), "okta_group": set(), "group": set(), "policy": set(), "resource": set()}
    leaf = _leaf_kind(direction)
    leaf_ids = set()
    for r in _iter_rows(index, (kind, ident), direction, False):
        rows += 1
        paths_count += r["paths"]
        review_rows += 1 if r["review"] else 0
        for n in r["chain"]:
            kinds[n["kind"]].add(n["id"])
    # distinct leaves, counted once: walk the penultimate nodes again (cheap lists, no row objects)
    stack = [((kind, ident), None)]
    seen = set()
    while stack:
        (k, i), cx = stack.pop()
        if (k, i, cx) in seen:
            continue
        seen.add((k, i, cx))
        for c in _children(index, k, i, direction, cx):
            if c[0] == leaf:
                leaf_ids.add(c[1])
            else:
                kinds[c[0]].add(c[1])
                stack.append(((c[0], c[1]), child_ctx(direction, k, i, c[0])))
    kinds[leaf] |= leaf_ids
    root_only = {kind: {ident}}
    kinds[kind] |= root_only[kind]
    result = {"rows": rows, "paths": paths_count, "review_rows": review_rows, "distinct": {k: len(v) for k, v in kinds.items()}}
    with index._lazy_lock:
        index._lazy[key] = result
        while len(index._lazy) > 64:
            index._lazy.popitem(last=False)
    return result


# ---- find (every path from the root to one item) ---------------------------------------------------------
def _find_chains(index, root, direction, target, limit):
    """All chains from root to target (a (kind, id)), at most `limit` drawn, with the true total. Depth-first with pruning by the kinds above the
    target, so the cost follows the answer, not the size of the tree."""
    tk, ti = target
    want = _ancestor_sets(index, target, direction)
    chains, total = [], 0

    def keep(kind, ident):
        return kind not in want or ident in want[kind]

    def walk(node, chain, ctx):
        nonlocal total
        kind, ident = node
        if (kind, ident) == target and len(chain) > 1:
            total += 1
            if len(chain) and len(chains) < limit:
                chains.append(chain)
            return
        # last hop: test membership instead of listing thousands of children
        if tk == _leaf_kind(direction) and _is_last_hop(kind, direction):
            sourced = direction == "in" and kind == "group" and index.has_push and bool(index.g_sources.get(ident))
            if sourced:
                # a person is a direct child only when no pushed Okta group of this OPA group contains them; the others hang under the Okta group
                if ti in set(index.direct_members(ident)):
                    total += 1
                    if len(chains) < limit:
                        c = ("user", ti, _link("opa_only", "in OPA only", "The OPA scan lists this person in the OPA group; no Okta group pushed to it contains them.", review=True, matched_by="login"), {})
                        chains.append(chain + [_finish_child(index, c, direction, (kind, ident))])
            elif _contains(index, kind, ident, direction, ctx, target):
                for c in _children_for_target(index, kind, ident, direction, ctx, target):
                    total += 1
                    if len(chains) < limit:
                        chains.append(chain + [_finish_child(index, c, direction, (kind, ident))])
            if not sourced:
                return
        for c in _children(index, kind, ident, direction, ctx):
            if c[0] == _leaf_kind(direction):
                continue      # leaves are tested by membership above, never walked one by one
            if not keep(c[0], c[1]):
                continue
            n = _finish_child(index, c, direction, (kind, ident))
            walk((c[0], c[1]), chain + [n], child_ctx(direction, kind, ident, c[0]))

    walk(root, [make_node(index, root[0], root[1], direction=direction)], None)
    return chains, total


def _is_last_hop(kind, direction):
    return (direction == "out" and kind == "policy") or (direction == "in" and kind in ("group", "okta_group"))


def _contains(index, kind, ident, direction, ctx, target):
    tk, ti = target
    if direction == "out" and kind == "policy" and tk == "resource":
        gid = ctx[1] if ctx and ctx[0] == "group" else None
        return index.covers(ident, gid, ti) if gid else ti in set(index.p_res.get(ident, []))
    if direction == "in" and tk == "user":
        if kind == "group":
            return ti in set(index.g_members.get(ident, []))
        if kind == "okta_group":
            gid = ctx[1] if ctx and ctx[0] == "group" else None
            return gid is not None and ti in index.og_users.get(ident, frozenset()) and ti in set(index.g_members.get(gid, []))
    return False


def _children_for_target(index, kind, ident, direction, ctx, target):
    tk, ti = target
    for c in _children(index, kind, ident, direction, ctx) if tk != "resource" else [("resource", ti, None, {"_grant": True})]:
        if c[0] == tk and c[1] == ti:
            yield c
    return


def _ancestor_sets(index, target, direction):
    """kind -> ids that can lie on a path to the target, or no entry (unconstrained)."""
    tk, ti = target
    want = {}
    if direction == "out":
        if tk == "resource":
            pols = set(index.r_pol.get(ti, []))
            want["policy"] = pols
            groups = {g for p in pols for g, _m, _a in index.p_grp.get(p, []) if index.covers(p, g, ti)}
            want["group"] = groups
            want["okta_group"] = {og for g in groups for og in index.g_sources.get(g, [])}
        elif tk == "policy":
            groups = {g for g, _m, _a in index.p_grp.get(ti, [])}
            want["group"] = groups
            want["okta_group"] = {og for g in groups for og in index.g_sources.get(g, [])}
        elif tk == "group":
            want["okta_group"] = set(index.g_sources.get(ti, []))
    else:
        if tk == "user":
            groups = set(index.users.get(ti, (0, 0, 0, ()))[3])
            want["group"] = groups
            want["policy"] = {p for g in groups for p, _m, _a in index.g_pol.get(g, [])}
            want["okta_group"] = {og for og in index.user_okta.get(ti, [])}
        elif tk == "group":
            want["policy"] = {p for p, _m, _a in index.g_pol.get(ti, [])}
        elif tk == "okta_group":
            groups = {g for g, _m in index.og_targets.get(ti, [])}
            want["group"] = groups
            want["policy"] = {p for g in groups for p, _m2, _a in index.g_pol.get(g, [])}
    return want


def find(environment_id, root, direction, as_of=None, q=None, target=None):
    """"Find in this map": matches under the root (with `q`), or every path from the root to one item (with `target`)."""
    if direction not in DIRECTIONS:
        raise BadRequest("dir must be out or in")
    rk, ri = parse_node(root)
    if rk not in ROOT_KINDS[direction]:
        raise BadRequest("that item cannot start a map in this direction")
    index = get_index(environment_id, as_of)
    if not index.has_opa:
        return {"state": "no_snapshot", **_snapshots_block(index)}
    if not _has_node(index, rk, ri):
        return None
    if target:
        tk, ti = parse_node(target)
        chains, total = _find_chains(index, (rk, ri), direction, (tk, ti), FIND_PATH_LIMIT)
        policies = []
        for chain in chains:
            for n in chain:
                if n["kind"] == "policy" and n["label"] not in [p["label"] for p in policies]:
                    policies.append(n)
        grants = []
        for chain in chains:
            if tk == "resource" and chain[-1]["link"] and chain[-1]["link"].get("caption"):
                if chain[-1]["link"]["caption"] not in grants:
                    grants.append(chain[-1]["link"]["caption"])
        return {"state": "ok", "root": make_node(index, rk, ri, direction=direction), "target": make_node(index, tk, ti, direction=direction), "paths": chains,
                "total_paths": total, "shown_paths": len(chains), "policy_count": len(policies), "grants": grants[:10], **_snapshots_block(index)}
    text = _norm((q or "").strip())
    if len(text) < 2:
        raise BadRequest("type at least 2 characters")
    found, seen = [], set()
    kinds_below = _kinds_below(index, rk, ri, direction)
    for kind, ids in kinds_below:
        for i in ids:
            if (kind, i) in seen:
                continue
            name = index.name(kind, i) or i
            if text in _norm(name) or (kind == "user" and text in _norm((index.users.get(i) or (0, ""))[1])):
                seen.add((kind, i))
                found.append((kind, i))
                if len(found) >= SEARCH_LIMIT:
                    break
        if len(found) >= SEARCH_LIMIT:
            break
    return {"state": "ok", "results": [make_node(index, k, i, direction=direction) for k, i in found], **_snapshots_block(index)}


def _kinds_below(index, kind, ident, direction):
    """[(kind, ids)] reachable under the root, nearest column first (what Find in this map searches)."""
    cols = {"user": set(), "okta_group": set(), "group": set(), "policy": set(), "resource": set()}
    leaf = _leaf_kind(direction)
    stack = [((kind, ident), None)]
    seen = set()
    while stack:
        (k, i), cx = stack.pop()
        if (k, i, cx) in seen:
            continue
        seen.add((k, i, cx))
        for c in _children(index, k, i, direction, cx):
            cols[c[0]].add(c[1])
            if c[0] != leaf:
                stack.append(((c[0], c[1]), child_ctx(direction, k, i, c[0])))
    order = ["okta_group", "group", "policy", "resource", "user"] if direction == "out" else ["policy", "group", "okta_group", "user", "resource"]
    return [(k, sorted(cols[k], key=lambda x: _sort_key(index.name(k, x), x))) for k in order if cols[k]]
