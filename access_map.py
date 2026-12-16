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
import functools
import itertools
import re
import os
import shutil
import threading
import time
from datetime import datetime, timedelta, timezone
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
LAZY_MAX_BYTES = 24 * 1024 * 1024     # derived lists an index keeps for later pages (a group's members in one Okta group, an assignment's resources)
CURSOR_MAX = 6
CURSOR_TTL = 120.0
BUILD_CONCURRENCY = 1                  # one index is built at a time, for every environment, so builds never add up under the cap

DIRECTIONS = ("out", "in")
NODE_KINDS = ("user", "okta_group", "group", "policy", "resource")
ROOT_KINDS = {"out": ("user", "okta_group", "group", "policy", "resource"), "in": ("okta_group", "group", "policy", "resource")}
SEARCH_KINDS = NODE_KINDS + ("resource_group", "project")     # 5.62.2: a search for a resource group or a project starts from the containers only

RESOURCE_KIND_LABELS = {
    "individual_server": "Server", "server_label": "Servers by label", "individual_server_account": "Server account", "secret_folder": "Secret folder",
    "secret": "Secret", "project": "Project", "resource_group": "Resource group", "individual_saas_account": "SaaS account",
    "individual_okta_account": "Okta account", "individual_database_account": "Database account", "individual_active_directory_account": "Active Directory account",
    "relationship_assignment:secret_folder": "Secret folder", "relationship_assignment:secret": "Secret", "relationship_assignment:server": "Server",
    "relationship_assignment:project": "Project",
}
INACTIVE_OKTA_STATES = ("DEPROVISIONED", "SUSPENDED")


def _lazy_size(value):
    return len(value) * 64 + 200 if isinstance(value, (list, tuple, set, frozenset)) else 120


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


_WORD_BREAKS = re.compile(r"[\s_\-./:]+")


def _words(folded):
    """A folded name with its separators (space, underscore, dash, dot, slash) made one space, so words match across them."""
    return _WORD_BREAKS.sub(" ", folded).strip()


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
        self._lazy_bytes = 0
        self.build_seconds = round(time.monotonic() - started, 3)
        self.bytes_estimate = self._estimate()

    # -- loading ------------------------------------------------------------------------------------
    def _load_opa(self, snap):
        self.users, self.groups, self.policies = {}, {}, {}
        self.res, self.rel_names, self.assignments = {}, {}, {}
        self.sealed_names = False
        self.sealed_format = oas.map_format_of(snap)
        self.scan_res, self.scan_at = {}, None
        self.map_partial = []
        self.server_sets, self.owner_of = {}, {}      # 5.68.0: set id -> sealed server ids; individual account id -> owner (None: nobody)
        self.naming_rules_version = 0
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
                        self.res[e["id"]] = (e.get("name"), e.get("kind"), e.get("project_id"), e.get("project_name"), e.get("resource_group_id"))
                        if e.get("account_type") == "INDIVIDUAL":
                            self.owner_of[e["id"]] = e.get("owner_user_id") if isinstance(e.get("owner_user_id"), str) else None
            elif key.startswith("server_set:") and o.get("kind") == "server_set_chunk" and isinstance(o.get("set_id"), str):
                self.server_sets.setdefault(o["set_id"], []).extend(i for i in o.get("ids") or [] if isinstance(i, str))
            elif o.get("kind") == "relationship_chunk":
                for e in o.get("entries") or []:
                    if isinstance(e, dict):
                        self.rel_names[e.get("id")] = e.get("name")
            elif o.get("kind") == "assignment_chunk":
                for e in o.get("entries") or []:
                    if isinstance(e, dict) and isinstance(e.get("id"), str):
                        self.assignments[e["id"]] = e
            elif key == "summary:counts":
                self.map_partial = list(o.get("map_partial") or [])
                self.naming_rules_version = o.get("naming_rules_version") if isinstance(o.get("naming_rules_version"), int) else 0
        self.set_fz = {sid: frozenset(ids) for sid, ids in self.server_sets.items()}
        if snap and self.sealed_format < oas.MAP_FORMAT and self.as_of is None:
            self._load_scan_names()      # only the latest map: a past date is never completed from a later scan (its items, names and hierarchy are its own)

    def _load_scan_names(self):
        """5.62.2: a snapshot sealed by 5.61.0 to 5.62.1 lacks the names (5.61.0) or the resource group of each project and resource (5.62.0, 5.62.1). Until
        the next scan seals a new one, they are read from the latest stored scan and labelled so: the scan may be newer than the snapshot."""
        try:
            cached = audit_store.load_opa_model_cache(self.environment_id)
        except Exception:
            cached = None
        if not cached:
            return
        # Only items the sealed snapshot already knows (a policy's resolved resources, an assignment's, a sealed entry) and the projects and resource groups
        # they sit in: an item created after the seal is not added to it.
        known = set(self.res)
        for p in self.policies.values():
            for rule in p.get("rules") or []:
                known.update(r for r in rule.get("resolved_resource_ids") or [] if isinstance(r, str))
        for a in self.assignments.values():
            known.update(r for r in a.get("resource_ids") or [] if isinstance(r, str))
        entries = {e["id"]: e for e in oas._resource_entries(cached["model"])}
        keep = {i for i in known if i in entries}
        for i in list(keep):
            for ref in (entries[i].get("project_id"), entries[i].get("resource_group_id")):
                if ref in entries:
                    keep.add(ref)
        for i in list(keep):
            ref = entries[i].get("resource_group_id") or ""
            if entries[i].get("kind") == "project" and ref in entries:
                keep.add(ref)
        for i in keep:
            e = entries[i]
            self.scan_res[i] = (e.get("name"), e.get("kind"), e.get("project_id"), e.get("project_name"), e.get("resource_group_id"))
        self.scan_at = cached.get("built_at")

    def rinfo(self, ident):
        """(name, kind, project_id, project_name, resource_group_id, name_source, hierarchy_source) of a resource: the sealed entry (completed from the
        latest scan where it lacks a name or a resource group, only on the latest map), else the scan's, else None. Each source is "sealed" or "scan"."""
        sealed, scan = self.res.get(ident), self.scan_res.get(ident)
        if sealed is not None:
            if scan is not None and (sealed[0] is None or sealed[4] is None or sealed[2] is None):
                merged = tuple(a if a is not None else b for a, b in zip(sealed, scan))
                return merged + ("scan" if (sealed[0] is None and scan[0] is not None) else "sealed", "scan" if (sealed[4] is None and scan[4] is not None) or (sealed[2] is None and scan[2] is not None) else "sealed")
            return sealed + ("sealed", "sealed")
        return scan + ("scan", "scan") if scan is not None else None

    def _link_containers(self):
        """Resource groups and projects as containers: c_children (what is drawn under one), c_all (everything inside, for "who can reach it")."""
        self.rg_of, self.c_children, self.c_all, self.c_kind, self.c_parent = {}, {}, {}, {}, {}
        ids = set(self.res) | set(self.scan_res)
        entries = {i: self.rinfo(i) for i in ids}
        for i, r in entries.items():
            if r[1] in ("resource_group", "project"):
                self.c_kind[i] = r[1]
        for i, r in entries.items():
            if r[1] == "resource_group":
                continue
            rg = r[4] or ((entries.get(r[2]) or (None,) * 5)[4] if r[2] else None)
            if rg:
                self.rg_of[i] = rg
            if r[1] == "project":
                parent = rg if rg in self.c_kind else None
            else:
                parent = r[2] if r[2] in self.c_kind and r[2] != i else (rg if rg in self.c_kind else None)
            if parent:
                self.c_children.setdefault(parent, []).append(i)
                self.c_parent[i] = parent
        for cid in list(self.c_kind):
            inside, stack = set(), list(self.c_children.get(cid, ()))
            while stack:
                x = stack.pop()
                if x not in inside:
                    inside.add(x)
                    stack.extend(self.c_children.get(x, ()))
            self.c_all[cid] = frozenset(inside)
        for cid, kids in self.c_children.items():
            kids.sort(key=lambda r: _sort_key(self.name("resource", r), r))
        # False when no sealed or scanned entry says which resource group a project or resource sits in (a snapshot from before 5.62.2, no scan to complete it)
        self.has_hierarchy = any(r[4] for r in entries.values() if r[1] in ("project", "resource_group") or r[2])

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
            return (self.rinfo(ident) or (None,))[0]
        if kind == "okta_group":
            return (self.okta_groups.get(ident) or {}).get("name")
        return None

    def _link_everything(self):
        # people and groups
        order = sorted(self.users, key=lambda u: _sort_key(self.users[u][0], u))
        self.user_order = order
        self.g_members = {g: [] for g in self.groups}
        for n, uid in enumerate(order):
            if n % 4000 == 0:
                time.sleep(0)       # the background build yields, so requests stay responsive
            for gid in self.users[uid][3]:
                self.g_members.setdefault(gid, []).append(uid)
        self.group_order = sorted(self.groups, key=lambda g: _sort_key(self.groups[g][0], g))
        # login -> OPA user (the login an Okta-provisioned OPA user carries is its name; the e-mail is tried second)
        self.login_user = {}
        for n, uid in enumerate(order):
            if n % 4000 == 0:
                time.sleep(0)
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
        self.p_ordinary, self.p_rel = {}, {}
        self.p_inactive_would = {}
        self.p_label_gap = {}       # policy id -> it has a server rule that lists no servers (a label rule across resource groups, in a snapshot from before 5.68.0)
        self.assign_res_sorted, self.assign_res_set = {}, {}
        for aid, a in self.assignments.items():
            ids = [r for r in a.get("resource_ids") or [] if isinstance(r, str)]
            ids.sort(key=lambda r: _sort_key(self.name("resource", r), r))
            self.assign_res_sorted[aid] = ids
            self.assign_res_set[aid] = frozenset(ids)
        for n, pid in enumerate(self.policy_order):
            if n % 50 == 0:
                time.sleep(0)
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
            if not p.get("active"):
                edges = [(gid, "named", ()) for gid, _mode, _aids in edges]      # an inactive policy grants nothing, through a relationship or by name
            self.p_grp[pid] = edges
            for gid, mode, aids in edges:
                self.g_pol.setdefault(gid, []).append((pid, mode, aids))
            ids, rule_sets, ordinary, relational = set(), [], set(), set()
            for rule in p.get("rules") or []:
                rs = frozenset(r for r in rule.get("resolved_resource_ids") or [] if isinstance(r, str))
                for sid in rule.get("server_set_ids") or []:      # 5.68.0: a label rule's servers are in sealed sets, shared between rules
                    rs = rs | self.set_fz.get(sid, frozenset()) if rs else self.set_fz.get(sid, frozenset())
                rule_sets.append(rs)
                if rule.get("resource_type") == "server_based_resource" and not rs:
                    self.p_label_gap[pid] = True
                ids |= rs
                # A rule whose resolutions come from a relationship's assignments follows the group's assignments; any other rule grants to every principal.
                (relational if any(isinstance(k, str) and k.startswith("relationship_assignment:") for k in rule.get("resource_kinds") or []) else ordinary).update(rs)
            self.p_rule_ids[pid] = rule_sets
            ordered = sorted(ids, key=lambda r: _sort_key(self.name("resource", r), r))
            if not p.get("active"):
                # An inactive policy grants nothing in OPA (5.62.2): it stays drawn under its groups, marked, and reaches no resource, so it adds nothing
                # to any "can reach" count, list, export or "who can reach it". What it would reach if switched on is kept for its details only.
                self.p_inactive_would[pid] = len(ordered)
                ordered, rule_sets, ordinary, relational = [], [frozenset() for _ in rule_sets], set(), set()
                self.p_rule_ids[pid] = rule_sets
            self.p_res[pid] = ordered
            self.p_ordinary[pid] = frozenset(ordinary - relational) if relational else frozenset(ordinary)
            self.p_rel[pid] = frozenset(relational)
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
        self.unmatched_sources = {}       # a pushed Okta group whose push target matches no OPA group by name: its Okta group id -> the target's name
        for m in sorted(self.mappings, key=lambda m: m.get("id") or ""):
            src, tgt = m.get("source_group_id"), m.get("target_group_id")
            if not src:
                continue
            target_name = (self.okta_groups.get(tgt) or {}).get("name")
            opa_ids = list(self.group_by_name.get(target_name, [])) if target_name else []
            if not opa_ids:
                self.unmatched_targets += 1
                self.unmatched_sources[src] = target_name or tgt
            for gid in opa_ids:
                self.og_targets.setdefault(src, []).append((gid, m))
                self.g_sources.setdefault(gid, []).append(src)
        for gid, srcs in self.g_sources.items():
            self.g_sources[gid] = sorted(set(srcs), key=lambda s: _sort_key(self.name("okta_group", s), s))
        self.og_unmatched_logins = {}
        for og, people in self.og_people.items():
            time.sleep(0)
            matched, unmatched = set(), 0
            for okta_id, login in people:
                uid = self.login_user.get(_norm(login)) if isinstance(login, str) else None
                if uid:
                    matched.add(uid)
                else:
                    unmatched += 1
            self.og_users[og], self.og_unmatched[og] = frozenset(matched), unmatched
        # A source group whose members were not all read (Everyone, more than the cap, a failed read) cannot say who is NOT in it: the OPA groups it feeds
        # then draw their members as "not known", never as "in OPA only".
        self.g_partial = set()
        for og, g in self.okta_groups.items():
            if g.get("role") == "source" and (g.get("truncated") or g.get("members_state") in ("everyone", "unreadable", "not_read")):
                for gid, _m in self.og_targets.get(og, []):
                    self.g_partial.add(gid)
        self.user_okta = {}     # OPA user -> Okta source groups (pushed ones only)
        for og in self.og_targets:
            for uid in self.og_users.get(og, ()):
                self.user_okta.setdefault(uid, []).append(og)
        for uid, ogs in self.user_okta.items():
            self.user_okta[uid] = sorted(set(ogs), key=lambda s: _sort_key(self.name("okta_group", s), s))
        self._link_containers()
        known = set(self.res) | set(self.scan_res)
        # Every sealed or scanned item that is not a container, reached by a policy or not (one that no policy reaches is found and says so).
        self.res_search = sorted({i for i in known if i not in self.c_kind} | set(self.r_pol), key=lambda r: _sort_key(self.name("resource", r), r))
        self.container_search = {k: sorted((i for i, ck in self.c_kind.items() if ck == k), key=lambda r: _sort_key(self.name("resource", r), r)) for k in ("resource_group", "project")}
        self.og_search = sorted(set(self.og_targets) | {s for s in self.unmatched_sources if s in self.okta_groups}, key=lambda s: _sort_key(self.name("okta_group", s), s))
        self.okta_status = {}   # Okta user id -> status, for the members who are suspended or deprovisioned
        self.login_status = {}
        for og, g in self.okta_groups.items():
            inactive = g.get("inactive") or {}
            if inactive:
                for okta_id, login in self.og_people.get(og, []):
                    if okta_id in inactive and isinstance(login, str):
                        self.login_status[_norm(login)] = inactive[okta_id]

    def individual_ok(self, pid, rid, gid=None, person=None):
        """5.68.0: an individual Active Directory account is reachable only by its owner (none: by nobody), and only through a policy whose group holds
        that owner. True for every other resource. `person` is the map's starting person; otherwise the group (or the policy's groups) must hold the owner."""
        if not self.owner_of or rid not in self.owner_of:
            return True
        owner = self.owner_of[rid]
        if owner is None:
            return False
        if person is not None:
            return owner == person
        groups = (gid,) if gid else tuple(g for g, _m, _a in self.p_grp.get(pid, ()))
        mine = self.users.get(owner)
        return bool(mine) and any(g in mine[3] for g in groups)

    def owner_holds(self, owner, gid):
        mine = self.users.get(owner)
        return bool(mine) and gid in mine[3]

    def _estimate(self):
        # Calibrated on the lab archive (100,000 users, 60,000 resources, a 25,000-member Okta group): the resident size of the index is about
        # this, measured in a fresh process (docs/features.md has the numbers). A cap that is too small evicts early; one too large is not enforced.
        n = (len(self.users) * 1500 + len(self.groups) * 600 + len(self.policies) * 1200 + (len(self.res) + len(self.scan_res)) * 700
             + sum(len(v) for v in self.g_members.values()) * 16 + sum(len(v) for v in self.p_res.values()) * 40
             + sum(len(p) for p in self.og_people.values()) * 420 + len(self.login_user) * 160
             + sum(len(v) for v in self.server_sets.values()) * 90)
        return int(n)

    # -- shared lookups -----------------------------------------------------------------------------
    def user_groups_sorted(self, uid):
        gids = self.users.get(uid, (None, None, None, ()))[3]
        return sorted(gids, key=lambda g: _sort_key(self.name("group", g), g))

    def resources_for(self, pid, mode, aids):
        """The resources a group reaches through a policy: the grants of the ordinary rules (to every principal) plus, for a group that holds one or
        more assignments, the resources of those assignments (never everything the policy's relationship rules reach)."""
        if mode == "assignment" and not self.assignment_scoped(mode, aids):
            return self.p_res.get(pid, [])      # an older snapshot, or an assignment too large to seal: the policy's whole list (the node says so)
        if mode != "assignment":
            return self._named_resources(pid, mode)
        usable = [a for a in aids if a in self.assign_res_sorted and not self.assignments[a].get("truncated")]
        key = ("ares", pid, tuple(usable))
        with self._lazy_lock:
            hit = self._lazy.get(key)
        if hit is None:
            ids = set(self.p_ordinary.get(pid, ()))
            for a in usable:
                ids |= self.assign_res_set[a]
            hit = sorted(ids, key=lambda r: _sort_key(self.name("resource", r), r))
            self._remember(key, hit)
        return hit

    def _rel_known(self, pid):
        """True when this policy's relationship resources can be told apart from its ordinary ones and assignments were sealed for it."""
        return bool(self.p_rel.get(pid)) and bool(self.policies.get(pid, {}).get("relationship_ids")) and any(
            a in self.assign_res_sorted for rel in self.policies[pid]["relationship_ids"] for _g, a in self.assign_by_policy.get(rel, []))

    def _named_resources(self, pid, mode):
        """A group named as a principal (not by an assignment): the ordinary rules' resources; the whole list when nothing can be told apart."""
        if not self._rel_known(pid):
            return self.p_res.get(pid, [])
        key = ("ord", pid)
        with self._lazy_lock:
            hit = self._lazy.get(key)
        if hit is None:
            hit = sorted(self.p_ordinary.get(pid, ()), key=lambda r: _sort_key(self.name("resource", r), r))
            self._remember(key, hit)
        return hit

    def assignment_scoped(self, mode, aids):
        return mode == "assignment" and any(a in self.assign_res_sorted and not self.assignments[a].get("truncated") for a in aids)

    def policies_for(self, rid):
        """The policies that reach a resource; for a resource group or a project, those that reach it or anything inside it."""
        inside = self.c_all.get(rid)
        if not inside:
            return self.r_pol.get(rid, [])
        key = ("cpol", rid)
        with self._lazy_lock:
            hit = self._lazy.get(key)
        if hit is None:
            found = set(self.r_pol.get(rid, ()))
            for m in inside:
                found.update(self.r_pol.get(m, ()))
            hit = sorted(found, key=lambda p: _sort_key(self.policies[p].get("name"), p))
            self._remember(key, hit)
        return hit

    def covers(self, pid, gid, resource_id):
        """True when group `gid` reaches resource `resource_id` through policy `pid`. For a resource group or a project: when it reaches it or anything inside."""
        inside = self.c_all.get(resource_id)
        if inside:
            key = ("ccov", pid, gid, resource_id)       # a container is asked once per policy and group, not once per person (a 20,000 server resource group)
            with self._lazy_lock:
                hit = self._lazy.get(key)
            if hit is None:
                hit = self.covers_one(pid, gid, resource_id) or any(self.covers_one(pid, gid, m) for m in self.p_res.get(pid, ()) if m in inside)
                self._remember(key, hit)
            return hit
        return self.covers_one(pid, gid, resource_id)

    def covers_one(self, pid, gid, resource_id):
        if not self.policy_active(pid):
            return False
        for g, mode, aids in self.p_grp.get(pid, ()):
            if g == gid:
                if mode == "assignment" and self.assignment_scoped(mode, aids):
                    return resource_id in self.p_ordinary.get(pid, ()) or any(resource_id in self.assign_res_set.get(a, ()) for a in aids)
                if mode != "assignment" and self._rel_known(pid):
                    return resource_id in self.p_ordinary.get(pid, ())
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

    def reached_by(self, uid, gid):
        """The Okta source groups pushed to `gid` that contain `uid` (O(sources), never a member list)."""
        return [og for og in self.g_sources.get(gid, ()) if uid in self.og_users.get(og, ())]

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

    def is_direct_member(self, uid, gid):
        """O(1)-ish: `uid` is an OPA member of `gid` and no Okta group pushed to it contains them."""
        return gid in self.users.get(uid, (0, 0, 0, ()))[3] and not any(uid in self.og_users.get(og, ()) for og in self.g_sources.get(gid, ()))

    def in_okta_only(self, gid):
        """People in a pushed Okta group who are not members of the OPA group (plus Okta members with no OPA user). Only fully read source groups
        count: from a partly read one (more than the cap, Everyone, a failed read) nothing can be said, so the number is a lower bound or zero."""
        sources = [og for og in self.g_sources.get(gid, []) if not self._source_partial(og)]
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

    def _source_partial(self, og):
        g = self.okta_groups.get(og) or {}
        return bool(g.get("truncated")) or g.get("members_state") in ("everyone", "unreadable", "not_read")

    def _remember(self, key, value):
        with self._lazy_lock:
            old = self._lazy.pop(key, None)
            if old is not None:
                self._lazy_bytes -= _lazy_size(old)
            self._lazy[key] = value
            self._lazy_bytes += _lazy_size(value)
            while self._lazy and (len(self._lazy) > 64 or self._lazy_bytes > LAZY_MAX_BYTES):
                _k, v = self._lazy.popitem(last=False)
                self._lazy_bytes -= _lazy_size(v)

    def current_bytes(self):
        """The index and what it has cached since: this is what the memory cap counts."""
        return self.bytes_estimate + max(self._lazy_bytes, 0)

    def policy_active(self, pid):
        return bool((self.policies.get(pid) or {}).get("active"))

    def person_opa_inactive(self, uid):
        status = (self.users.get(uid) or (None, None, None))[2]
        return isinstance(status, str) and bool(status) and status.upper() != "ACTIVE"

    def person_not_counted(self, uid):
        """A person disabled in OPA, or suspended or deprovisioned in Okta, is shown and flagged to review but never counted as able to reach anything."""
        return self.person_opa_inactive(uid) or bool(self.person_okta_state(uid))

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
_build_slots = threading.BoundedSemaphore(BUILD_CONCURRENCY)
STATS = {"builds": 0, "evictions": 0}
SNAPSHOT_KINDS = (oas.KIND, KIND_PRINCIPALS, cap.KIND_GROUP_PUSH, cap.KIND_GROUP_RULES)


def _snapshot_ids(environment_id, as_of):
    parts, ids, attempts = [], {}, {}
    for kind in SNAPSHOT_KINDS:
        snap = audit_store.latest_config_snapshot(environment_id, kind, as_of=as_of, with_items=False)
        attempt = audit_store.list_config_snapshots(environment_id, kind=kind, limit=1)
        ids[kind] = snap["snapshot_id"] if snap else None
        attempts[kind] = attempt[0] if attempt else None
        if kind == oas.KIND and snap and as_of is None and oas.map_format_of(snap) < oas.MAP_FORMAT:
            # 5.62.2: a snapshot sealed before this version's map data is completed from the latest stored scan, so the index depends on that scan too
            info = audit_store.opa_model_cache_info(environment_id)
            parts.append(("scan", (info["built_at"], info.get("modified_at")) if info else None))
        parts.append(((snap["snapshot_id"], snap["sha256"]) if snap else None, (attempt[0]["snapshot_id"], attempt[0]["sha256"]) if attempt else None))
    return (audit_store._audit_db_path(), environment_id, INDEX_VERSION, tuple(parts)), ids, attempts


def clear_cache():
    with _cache_lock:
        _CACHE.clear()
    drop_cursors()


def cache_state():
    with _cache_lock:
        return {"entries": len(_CACHE), "bytes": sum(v[1].current_bytes() for v in _CACHE.values()), "limit": _cache_limit_bytes(), **STATS}


_background = False
_BUILDS = {}          # slot -> {"started": iso, "key": key, "error": str | None, "failed_at": monotonic | None}
_builds_lock = threading.Lock()
BUILD_RETRY_AFTER = 30.0


_STALE = {}           # slot -> {"served_key", "newer_at"}: the index served for this slot is older than the newest snapshots


def set_background(on):
    """On (the server turns it on): a map that is not built yet is built by one background job and the request answers "building" at once.
    Off (tests, the CLI): the request builds it and waits."""
    global _background
    _background = bool(on)
    if _background:
        # 5.62.0 dev builds saved the map on disk; that was removed (a build takes seconds, and a file the evidence chain does not cover is not worth it)
        try:
            shutil.rmtree(os.path.join(os.path.dirname(audit_store._audit_db_path()), "access-map-cache"), ignore_errors=True)
        except Exception:
            pass


class Building(Exception):
    """The map for these snapshots is not built yet; a background job is building it (`info` says since when, or why it failed)."""

    def __init__(self, info):
        super().__init__("the access map is being built")
        self.info = info


_AS_OF_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}")
MAX_QUEUED_BUILDS = 4     # background builds started and not finished, per environment: a person paging through dates cannot queue more


_REQUEST = threading.local()      # per request thread: the date asked for was in the future (read by _snapshots_block)


def _norm_as_of(as_of):
    """The date of an "as of" (any date or date-time text names the end of that day), so every spelling of one day shares one map. None for the newest."""
    if not as_of:
        return None
    day = _norm_as_of_day(as_of)
    future = day > datetime.now(timezone.utc).strftime("%Y-%m-%d")
    if future:
        _REQUEST.future = True
    return None if future else day      # a date after today is the newest map, and the answer says so (never labelled as that date)


def _norm_as_of_day(as_of):
    text = str(as_of).strip()
    m = _AS_OF_DATE.match(text)
    if not m:
        raise BadRequest("as_of must be a date (YYYY-MM-DD)")
    if len(text) > 10:          # a date-time with a zone names a moment: its UTC date (the archive's days are UTC)
        try:
            when = datetime.fromisoformat(text.replace("Z", "+00:00").replace(" ", "T", 1))
        except ValueError:
            return m.group(0)
        if when.tzinfo is not None:
            return when.astimezone(timezone.utc).strftime("%Y-%m-%d")
    return m.group(0)


EARLIER_SLOTS = 2        # per environment: the dates most recently asked for (each is a map of its own)


def _slot(environment_id, as_of):
    """One slot for the newest snapshots and one per date asked for. A single shared "earlier" slot served one date's map for another (5.62.1)."""
    return (environment_id, f"asof:{as_of}" if as_of else "latest")


def purge_cache(environment_id):
    """Drops an environment's built maps from memory (its archive is being purged or the environment deleted)."""
    with _cache_lock:
        for slot in [s for s in _CACHE if s[0] == environment_id]:
            drop_cursors(_CACHE.pop(slot)[1])
        for slot in [s for s in _STALE if s[0] == environment_id]:
            _STALE.pop(slot, None)


def _install(slot, key, index):
    with _cache_lock:
        STATS["builds"] += 1
        _CACHE[slot] = (key, index)
        _CACHE.move_to_end(slot)
        earlier = [s for s in _CACHE if s[0] == slot[0] and s[1] != "latest"]
        for old_slot in earlier[:-EARLIER_SLOTS]:          # oldest used first: a person paging through dates keeps the last two
            drop_cursors(_CACHE.pop(old_slot)[1])
            _STALE.pop(old_slot, None)
            if (_BUILDS.get(old_slot) or {}).get("error"):
                _BUILDS.pop(old_slot, None)
            STATS["evictions"] += 1
        limit = _cache_limit_bytes()
        while len(_CACHE) > 1 and sum(v[1].current_bytes() for v in _CACHE.values()) > limit:
            _k, old = _CACHE.popitem(last=False)       # least recently used, across every environment
            drop_cursors(old[1])
            _STALE.pop(_k, None)
            STATS["evictions"] += 1


def _build(environment_id, as_of, key, ids, attempts):
    """Builds the index (one build at a time for the whole process: a build holds the raw snapshot AND the index) and keeps a copy on disk."""
    with _build_slots:
        snaps = {k: (audit_store.get_config_snapshot(environment_id, i) if i else None) for k, i in ids.items()}
        index = MapIndex(environment_id, as_of, snaps, attempts)
        for snap in snaps.values():
            if snap:
                snap.pop("items", None)
        del snaps
    index.key = key
    return index


def build_info(environment_id, as_of=None):
    """What the page says while a map is being built (or failed to build): since when, and why not."""
    as_of = _norm_as_of(as_of)
    with _builds_lock:
        b = _BUILDS.get(_slot(environment_id, as_of))
        return dict(b) if b else None


def _start_background_build(slot, environment_id, as_of, key, ids, attempts):
    with _builds_lock:
        cur = _BUILDS.get(slot)
        if cur is not None and cur.get("thread") is not None and cur["thread"].is_alive():
            return
        if cur is not None and cur.get("error") and cur.get("key") == key and time.monotonic() - cur["failed_at"] < BUILD_RETRY_AFTER:
            return          # it failed a moment ago for these snapshots: do not retry on every request
        for other_slot, b in list(_BUILDS.items()):          # a finished or failed build that nobody asked for again is forgotten
            if other_slot != slot and (b.get("thread") is None or not b["thread"].is_alive()) and b.get("error") and time.monotonic() - (b.get("failed_at") or 0) > BUILD_RETRY_AFTER:
                _BUILDS.pop(other_slot, None)
        if sum(1 for s2, b in _BUILDS.items() if s2[0] == slot[0] and b.get("thread") is not None and b["thread"].is_alive()) >= MAX_QUEUED_BUILDS:
            return          # enough builds are already waiting for the one build slot; the request answers "building" and asks again
        info = {"started": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "key": key, "error": None, "failed_at": None}
        _BUILDS[slot] = info

    def job():
        try:
            index = _build(environment_id, as_of, key, ids, attempts)
            _install(slot, key, index)
            with _builds_lock:
                if _BUILDS.get(slot) is info:
                    _BUILDS.pop(slot)
        except Exception as exc:  # noqa: BLE001 - recorded for the page, never raised into the request that started it
            with _builds_lock:
                info["error"], info["failed_at"] = f"{type(exc).__name__}", time.monotonic()
                info["failed_iso"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            try:
                from create_secret_folders import log_error
                log_error("scan", "op.warning", "The access map could not be built.", exc, level="WARN")
            except Exception:
                pass
        finally:
            audit_store.close_thread_connection()      # a background thread never leaves its archive connection to the garbage collector (5.58.2 rule)

    t = threading.Thread(target=job, name="access-map-build", daemon=True)
    info["thread"] = t
    t.start()


def prebuild(environment_id, as_of=None):
    """Starts the background build for the newest snapshots when nothing is built or saved for them yet (called when a snapshot set lands).
    Never blocks and never raises."""
    try:
        as_of = _norm_as_of(as_of)
        key, ids, attempts = _snapshot_ids(environment_id, as_of)
        slot = _slot(environment_id, as_of)
        with _cache_lock:
            hit = _CACHE.get(slot)
            if hit is not None and hit[0] == key:
                return
        if not ids.get(oas.KIND):
            return
        _start_background_build(slot, environment_id, as_of, key, ids, attempts)
    except Exception:
        return


def get_index(environment_id, as_of=None):
    _REQUEST.future = False          # each request starts clean; a date after today sets it again
    as_of = _norm_as_of(as_of)
    key, ids, attempts = _snapshot_ids(environment_id, as_of)
    slot = _slot(environment_id, as_of)

    def lookup():
        hit = _CACHE.get(slot)
        if hit is not None and hit[0] == key:
            _CACHE.move_to_end(slot)
            _STALE.pop(slot, None)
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
        with _cache_lock:
            old = _CACHE.get(slot)
        if _background:
            _start_background_build(slot, environment_id, as_of, key, ids, attempts)
            with _cache_lock:
                hit = lookup()          # a build that was quick enough has finished and installed the index already: answer with it, not "building"
            if hit is not None:
                return hit
            if old is not None:
                # The map from the older snapshots keeps being served, and says so: a newer set exists and is being built (or could not be built).
                newest = audit_store.latest_config_snapshot(environment_id, oas.KIND, as_of=as_of, with_items=False)
                with _cache_lock:
                    _STALE[slot] = {"served_key": old[0], "newer_at": newest["captured_at"] if newest else None}
                return old[1]
            info = build_info(environment_id, as_of)
            if info is None:
                # No entry: the build finished (and installed its index) between the lookup above and now, or none was started (the queue is full, or it
                # failed a moment ago and is not retried yet). Look once more; otherwise say "building" with the same keys a real entry carries.
                with _cache_lock:
                    hit = lookup()
                if hit is not None:
                    return hit
                info = {"started": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "key": key, "error": None, "failed_at": None}
            raise Building(info)
        if old is not None:             # waiting for the build: the stale index is freed first, not held beside the new one
            with _cache_lock:
                if _CACHE.get(slot) is old:
                    drop_cursors(_CACHE.pop(slot)[1])
                    STATS["evictions"] += 1
        index = _build(environment_id, as_of, key, ids, attempts)
        _install(slot, key, index)
    return index


# ---------------------------------------------------------------------------
# Nodes and links
# ---------------------------------------------------------------------------
def _link(kind, caption, reason, review=False, **extra):
    return {"kind": kind, "caption": caption, "reason": reason, "review": review, **extra}


def _span(seconds):
    """3600 -> "1 hour", 7200 -> "2 hours", 90 -> "90 seconds" (words, not the API's seconds)."""
    n = int(seconds)
    for unit, size in (("day", 86400), ("hour", 3600), ("minute", 60)):
        if n >= size and n % size == 0:
            k = n // size
            return f"{k} {unit}{'' if k == 1 else 's'}"
    return f"{n} second{'' if n == 1 else 's'}"


def describe_condition(c):
    v = c.get("value") or {}
    t = c.get("type")
    if t == "mfa":
        freq = v.get("re_auth_frequency_in_seconds")
        return "MFA required (" + (f"every {_span(freq)}" if isinstance(freq, (int, float)) and freq > 0 else "once per session") + (f", {v['acr_values']}" if v.get("acr_values") else "") + ")"
    if t == "gateway":
        parts = [x for x, k in (("traffic forwarding", "traffic_forwarding"), ("session recording", "session_recording")) if v.get(k)]
        return "Gateway: " + (", ".join(parts) if parts else "required")
    if t == "access_request":
        return f'Access request "{v.get("request_type_name") or "request"}"' + (f", expires after {_span(v['expires_after_seconds'])}" if isinstance(v.get("expires_after_seconds"), (int, float)) else "")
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
    inside = index.c_all.get(rid)
    for i, rule in enumerate(rules):
        if i < len(sets) and (rid in sets[i] or (inside and not inside.isdisjoint(sets[i]))):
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


def _root_inactive_in(index, kind, ident, direction):
    """R2 (5.64.0): "Who can reach it" from a policy that is inactive in OPA. The policy grants nothing, so nobody is counted; the chain is still drawn to review."""
    return kind == "policy" and direction == "in" and not (index.policies.get(ident) or {}).get("active")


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
        if index.person_not_counted(ident):
            node["not_counted"] = ("disabled in OPA" if index.person_opa_inactive(ident) else f"{str(state).lower()} in Okta")
    elif kind == "group":
        n_m = _group_member_count(index, ident)
        node["sub"] = f"OPA group, {n_m:,} member{'' if n_m == 1 else 's'}"
    elif kind == "okta_group":
        g = index.okta_groups.get(ident) or {}
        n = g.get("members_read") if isinstance(g.get("members_read"), int) else 0
        node["sub"] = f"Okta group, {n:,} member{'' if n == 1 else 's'}" + (" (partly read)" if g.get("truncated") else "")
        if g.get("truncated"):
            node["partial"] = f"members partly read: {n:,}"
        if ident in index.unmatched_sources and not index.og_targets.get(ident):
            node["unmatched_push"] = index.unmatched_sources[ident]      # pushed to OPA, but no OPA group has this name (the match is by exact name)
            node["flags"] = list(node.get("flags") or []) + ["unmatched_push"]
    elif kind == "policy":
        node["sub"] = _policy_sub(index, ident)
        if index.naming_rules_version < 2 and index.p_label_gap.get(ident):
            node["not_listed_before_naming"] = True      # a server rule with no servers listed on a date counted before the label rules were named (5.68.0)
    elif kind == "resource":
        r = index.rinfo(ident)
        node["sub"] = resource_kind_label(r[1] if r else None) + (f", {r[3]}" if r and r[3] else "")
        node["resource_kind"] = r[1] if r else None
        if r:
            rg = index.rg_of.get(ident)
            node["project"] = r[3] if r[1] != "project" else None
            node["resource_group"] = (index.name("resource", rg) or None) if rg else None
            if r[5] == "scan" and r[0]:
                node["name_from"] = "latest_scan"      # the sealed snapshot has no name for it; this one is the latest scan's
            if r[6] == "scan" and index.rg_of.get(ident):
                node["hierarchy_from"] = "latest_scan"      # the resource group it sits in comes from the latest scan, not the sealed snapshot
            if ident in index.c_kind:
                node["container"] = index.c_kind[ident]
            elif not index.r_pol.get(ident):
                node["no_path"] = True      # sealed, but no active policy reaches it: found by search, drawn with "No configured path"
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


def _unknown_link():
    return _link("opa_unknown", "not known (members not read)", "The OPA scan lists this person in the OPA group. The Okta group pushed to it was not read in full, so whether they are in it is not known; the map does not flag it.")


def flag_person(index, uid, link):
    """A person who is disabled in OPA or suspended or deprovisioned in Okta is a review item wherever they are listed (5.62.2): the link keeps what it
    said and adds why. Used by every place a person's link is read (the drawing, the List, the counts, Find, the CSV)."""
    if link is not None and link.get("kind") in ("okta_inactive", "opa_disabled"):
        return link
    opa = index.person_opa_inactive(uid)
    okta = index.person_okta_state(uid)
    if not opa and not okta:
        return link
    base = link or _link("member", "", "")
    if opa:
        status = str((index.users.get(uid) or (0, 0, ""))[2]).lower()
        return {**base, "kind": "opa_disabled", "caption": f"OPA: {status}, not counted", "review": True,
                "reason": f"The OPA scan lists this person as {status}, so they are shown to review and not counted as able to reach anything. " + (base.get("reason") or "")}
    return {**base, "kind": "okta_inactive", "caption": f"Okta: {str(okta).lower()}, not counted", "review": True,
            "reason": f"Okta lists this person as {str(okta).lower()}, so they are shown to review and not counted as able to reach anything. " + (base.get("reason") or "")}


_WALK = threading.local()


def _with_root(getter):
    """Runs an entry point with the map's starting node known to _children (thread-local), so an individual account is drawn only for its owner."""
    def deco(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            try:
                root = getter(*args, **kwargs)
            except Exception:
                root = None
            previous = getattr(_WALK, "root", None)
            _WALK.root = root
            try:
                return fn(*args, **kwargs)
            finally:
                _WALK.root = previous
        return wrapper
    return deco


def _walk_root():
    return getattr(_WALK, "root", None)


def _owned_target(index):
    """(owner id or None, True) when a "who can reach it" map starts from one individual account; else (None, False)."""
    root = _walk_root()
    if root and root[0] == "resource" and root[1] in index.owner_of:
        return index.owner_of[root[1]], True
    return None, False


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
                        if gid in index.g_partial:
                            out.append(("group", gid, _unknown_link(), {}))
                            continue
                        out.append(("group", gid, _link("opa_only", "in OPA only", "This person is a member of the OPA group, and no Okta group pushed to it contains them." if index.g_sources.get(gid)
                                                           else "This person is a member of the OPA group. No Okta group is pushed to it.", review=True, matched_by="login"), {}))
            else:
                for gid in gids:
                    out.append(("group", gid, _link("member", "OPA member", "The OPA scan lists this person as a member of the OPA group."), {}))
        elif kind == "okta_group":
            for gid, m in sorted(index.og_targets.get(ident, []), key=lambda t: _sort_key(index.name("group", t[0]), t[0])):
                link = _push_link(index, m)
                extra = {}
                if ctx and ctx[0] == "user" and gid not in index.users.get(ctx[1], (0, 0, 0, ()))[3]:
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
                if not index.policy_active(pid):
                    link = _link("policy_inactive", "inactive: grants nothing", "The policy is inactive in OPA, so it grants nothing. " + link["reason"], review=True)
                out.append(("policy", pid, link, {}))
        elif kind == "policy":
            gid = ctx[1] if ctx and ctx[0] == "group" else None
            edge = index.edge(ident, gid) if gid else None
            rids = index.resources_for(ident, edge[0], edge[1]) if edge else index.p_res.get(ident, [])
            if index.owner_of:
                root = _walk_root()
                person = root[1] if root and root[0] == "user" else None
                rids = [r for r in rids if index.individual_ok(ident, r, gid=gid, person=person)]
            for rid in rids:
                out.append(("resource", rid, None, {"_grant": True}))
        elif kind == "resource":
            for rid in index.c_children.get(ident, ()):      # 5.62.2: a resource group draws its projects, a project what sits in it
                out.append(("resource", rid, _link("contains", "contains", "This resource group or project holds this item (from the OPA scan)."), {}))
    else:
        if kind == "resource":
            for pid in index.policies_for(ident):
                out.append(("policy", pid, _link("grant", "", ""), {"_grant_of": ident}))
        elif kind == "policy":
            rid = ctx[1] if ctx and ctx[0] == "resource" else None
            owner, owned = _owned_target(index) if index.owner_of else (None, False)
            for gid, mode, aids in index.p_grp.get(ident, []):
                if rid and not index.covers(ident, gid, rid):
                    continue
                if owned and not (owner and index.owner_holds(owner, gid)):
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
                partial = ident in index.g_partial
                for uid in index.direct_members(ident):
                    out.append(("user", uid, _unknown_link() if partial else _link("opa_only", "in OPA only", "The OPA scan lists this person in the OPA group; no Okta group pushed to it contains them.", review=True, matched_by="login"), {}))
            else:
                for uid in index.g_members.get(ident, []):
                    out.append(("user", uid, _link("opa_member", "OPA member", "The OPA scan lists this person as a member of the OPA group."), {}))
        elif kind == "okta_group":
            gid = ctx[1] if ctx and ctx[0] == "group" else None
            if gid:
                for uid in index.group_members_in_okta(ident, gid):
                    out.append(("user", uid, _link("opa_member", "OPA member", "In this Okta group, and the OPA scan lists them in the OPA group (matched by login).", matched_by="login"), {}))
            else:       # the Okta group is the start: the people it holds who match an OPA user (by login, then e-mail)
                for uid in sorted(index.og_users.get(ident, ()), key=lambda u: _sort_key(index.users[u][0], u)):
                    out.append(("user", uid, _link("member", "member", "This person is a member of the Okta group (matched to an OPA user by login).", matched_by="login"), {}))
        if kind in ("group", "okta_group") and index.owner_of:
            owner, owned = _owned_target(index)
            if owned:
                out = [c for c in out if c[0] != "user" or c[1] == owner]
    return out


def _walk_children(index, kind, ident, direction, ctx, end=False):
    """The ONE place every walk (the List, the CSV, the totals, Find, "Also via") asks for a node's children. A node reached through an "in Okta only"
    link (`end`) has none: the person is not in that OPA group, so nothing below it is a path. Do not call _children from a walk."""
    return [] if end else _children(index, kind, ident, direction, ctx)


def child_count(index, kind, ident, direction, ctx=None):
    if index.owner_of and ((direction == "out" and kind == "policy") or (direction == "in" and kind in ("policy", "group", "okta_group"))):
        return len(_children(index, kind, ident, direction, ctx))      # an individual account changes who is counted: ask the one list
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
        if kind == "resource":
            return len(index.c_children.get(ident, ()))
        return 0
    if kind == "resource":
        return len(index.policies_for(ident))
    if kind == "policy":
        rid = ctx[1] if ctx and ctx[0] == "resource" else None
        return sum(1 for g, _m, _a in index.p_grp.get(ident, []) if not rid or index.covers(ident, g, rid))
    if kind == "group":
        if index.has_push and index.g_sources.get(ident):
            return len(index.g_sources[ident]) + len(index.direct_members(ident))
        return len(index.g_members.get(ident, []))
    if kind == "okta_group":
        gid = ctx[1] if ctx and ctx[0] == "group" else None
        return len(index.group_members_in_okta(ident, gid)) if gid else len(index.og_users.get(ident, ()))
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
    if kind == "user":
        link = flag_person(index, ident, link)
    cx = child_ctx(direction, parent[0], parent[1], kind)
    node = make_node(index, kind, ident, link=link, ctx=cx, direction=direction, **extra)
    node["ctx"] = f"{cx[0]}:{cx[1]}" if cx else None
    return node


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def _stale_note(index):
    """Set when the map being served is older than the newest snapshots: "building" (a newer one is being built) or "failed" (it could not be
    built; it is retried). Never absent while the served map is not the newest: the page drops "Current" and says so."""
    with _cache_lock:
        st = _STALE.get(_slot(index.environment_id, index.as_of))
    if not st or st.get("served_key") != getattr(index, "key", None):
        return None
    info = build_info(index.environment_id, index.as_of) or {}
    failed = bool(info.get("error"))
    return {"reason": "failed" if failed else "building", "error": info.get("error"), "since": info.get("failed_iso") if failed else info.get("started"),
            "newer_snapshot_at": st.get("newer_at")}


def _snapshots_block(index):
    building = build_info(index.environment_id, index.as_of)
    note = {"started_at": building["started"]} if building and not building.get("error") and building.get("key") != getattr(index, "key", None) else None
    return {"building": note, "stale": _stale_note(index), "snapshots": index.snap_info, "attempts": index.attempt_info, "as_of": index.as_of, "okta": okta_state(index), "index": {
        "built_seconds": index.build_seconds, "bytes_estimate": index.bytes_estimate}, "sealed_partial": index.map_partial, "map_data": _map_data(index),
            **({"as_of_future": True} if getattr(_REQUEST, "future", False) else {})}


def _map_data(index):
    """What the page may say about the sealed map data (#164, #166): whether the names and the resource groups come from a sealed snapshot, or from the
    latest scan because the sealed one was taken by an older version, and when the next sealed snapshot is due."""
    sealed = index.snap_info.get(oas.KIND)
    old = bool(sealed) and index.sealed_format < oas.MAP_FORMAT
    next_at = None
    if index.as_of:
        # A past date: nothing is completed from the scan and nothing is due for it.
        return {"format": index.sealed_format, "current_format": oas.MAP_FORMAT, "older_snapshot": old, "names_sealed": index.sealed_names, "names_from_scan": False,
                "scan_at": None, "hierarchy_known": index.has_hierarchy, "seal_on_next_scan": False, "next_seal_at": None, "naming_rules_version": index.naming_rules_version,
                "before_naming_rules": index.naming_rules_version < 2, "naming_rules_since": oas.naming_rules_since(index.environment_id)}
    if sealed and isinstance(sealed.get("captured_at"), str):
        try:
            when = audit_store._canonical_published(sealed["captured_at"])
            next_at = (datetime.fromisoformat(when.replace("Z", "+00:00")) + timedelta(hours=oas.GATE_HOURS)).strftime("%Y-%m-%dT%H:%M:%SZ") if when else None
        except ValueError:
            next_at = None
    return {"format": index.sealed_format, "current_format": oas.MAP_FORMAT, "older_snapshot": old, "names_sealed": index.sealed_names,
            "names_from_scan": old and bool(index.scan_res), "scan_at": index.scan_at, "hierarchy_known": index.has_hierarchy,
            "seal_on_next_scan": old, "next_seal_at": next_at, "naming_rules_version": index.naming_rules_version,
            "before_naming_rules": bool(sealed) and index.naming_rules_version < 2, "naming_rules_since": oas.naming_rules_since(index.environment_id)}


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
            "unmatched_targets": index.unmatched_targets, "unmatched_group_count": len(index.unmatched_sources),
            "unmatched_groups": [{"id": og, "name": index.name("okta_group", og), "target": t} for og, t in sorted(index.unmatched_sources.items(), key=lambda kv: _sort_key(index.name("okta_group", kv[0]), kv[0]))[:20]],
            "partial_groups": sorted(g["id"] for g in index.okta_groups.values() if g.get("truncated"))}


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
                  "groups": len(index.p_grp.get(ident, [])), "resources": len(index.p_res.get(ident, [])), "from": [oas.KIND],
                  "scope_partial": any(mode == "assignment" and not index.assignment_scoped(mode, aids) for _g, mode, aids in index.p_grp.get(ident, []))})
    elif kind == "resource":
        r = index.rinfo(ident)
        rg = index.rg_of.get(ident)
        f.update({"resource_kind": r[1] if r else None, "kind_label": resource_kind_label(r[1] if r else None), "project": r[3] if r else None, "policies": len(index.policies_for(ident)),
                  "resource_group": index.name("resource", rg) if rg else None,
                  "name_sealed": index.res.get(ident) is not None and index.res[ident][0] is not None,
                  "name_from": "latest_scan" if r and r[5] == "scan" and r[0] else None, "hierarchy_from": "latest_scan" if r and r[6] == "scan" and rg else None, "contains": len(index.c_children.get(ident, ())) if ident in index.c_kind else None,
                  "from": [oas.KIND]})
    return f


def _has_node(index, kind, ident):
    return {"user": index.users, "group": index.groups, "policy": index.policies, "resource": index.res, "okta_group": index.okta_groups}[kind].get(ident) is not None or \
        (kind == "resource" and (index.rinfo(ident) is not None or ident in index.r_pol or any(ident in s for s in index.assign_res_set.values())))


@_with_root(lambda environment_id, node, direction, as_of=None, after=0, limit=None, ctx=None, via=None: parse_node(via or node))
def expand(environment_id, node, direction, as_of=None, after=0, limit=None, ctx=None, via=None):
    """One node's children in one direction, a page at a time. Returns the node (with its facts) and `children`, `total`, `next`."""
    if direction not in DIRECTIONS:
        raise BadRequest("dir must be out or in")
    kind, ident = parse_node(node)
    cx = parse_node(ctx) if ctx else None
    if (not via or parse_node(via) == (kind, ident)) and kind not in ROOT_KINDS[direction]:
        raise BadRequest(f"a {kind} cannot be the start of a {'What it can reach' if direction == 'out' else 'Who can reach it'} map")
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
        # "Also via N more paths": a leaf (a resource, or a person the other way) that the root also reaches another way says so, whether or not the
        # other branch is open. Counted from the index with O(1) lookups per leaf (never a member list), so a page of 100 people stays cheap.
        root = parse_node(via)
        leaf = _leaf_kind(direction)
        for n in nodes:
            if n["kind"] == leaf:
                total_paths = _leaf_path_count(index, root, direction, n["id"])
                if total_paths > 1:
                    n["also_via"] = total_paths - 1
    nxt = after + size if after + size < len(kids) else None
    root = make_node(index, kind, ident, ctx=cx, direction=direction)
    if _root_inactive_in(index, kind, ident, direction):
        root["not_counted"] = "inactive in OPA"
    root["facts"] = node_facts(index, kind, ident)
    out = {"state": "ok", "node": root, "children": nodes, "total": len(kids), "next": nxt, **_snapshots_block(index)}
    if kind == "group" and direction == "in" and index.has_push:
        out["in_okta_only"] = index.in_okta_only(ident)
    return out


def _within_pool(index, kind, within, ctx):
    """The ids of one kind inside one node: a group's people (all of its OPA members, however Okta feeds them), an Okta group's people in the OPA group
    it hangs from, a policy's resources for the group above it."""
    wk, wi = parse_node(within)
    cx = parse_node(ctx) if ctx else None
    if kind == "user":
        if wk == "group":
            return list(index.g_members.get(wi, []))
        if wk == "okta_group":
            return list(index.group_members_in_okta(wi, cx[1])) if cx and cx[0] == "group" else []
        if wk == "policy":
            return []
    if kind == "resource" and wk == "policy":
        edge = index.edge(wi, cx[1]) if cx and cx[0] == "group" else None
        return list(index.resources_for(wi, edge[0], edge[1]) if edge else index.p_res.get(wi, []))
    return [c[1] for c in _children(index, wk, wi, "in" if wk in ("group", "okta_group") else "out", cx) if c[0] == kind]


def search(environment_id, kind, query, as_of=None, within=None, ctx=None):
    """Up to 25 nodes of one kind whose name contains the text (prefix matches first); `within` limits it to one node's people or resources, `ctx` is
    the node that one hangs from (an Okta group hangs from the OPA group above it)."""
    if kind not in SEARCH_KINDS:
        raise BadRequest("kind must be one of " + ", ".join(SEARCH_KINDS))
    container = kind if kind in ("resource_group", "project") else None
    if container:
        kind = "resource"
    q = _norm((query or "").strip())
    if len(q) < 2:
        raise BadRequest("type at least 2 characters")
    qw = _words(q)
    index = get_index(environment_id, as_of)
    if not index.has_opa:
        return {"results": [], "state": "no_snapshot", **_snapshots_block(index)}
    if within:
        pool = [(kind, i) for i in _within_pool(index, kind, within, ctx)]
    else:
        table = {"user": index.user_order, "group": index.group_order, "policy": index.policy_order, "okta_group": index.og_search, "resource": index.container_search[container] if container else index.res_search}[kind]
        pool = [(kind, i) for i in table]
    starts, contains = [], []
    for k, i in pool:
        name = index.name(k, i) or i
        n = _norm(name)
        nw = _words(n)
        extra = _norm(index.users[i][1]) if k == "user" and i in index.users else ""
        if n.startswith(q) or extra.startswith(q) or nw.startswith(qw):
            starts.append((k, i))
        elif q in n or q in extra or q in _norm(i) or all(t in nw for t in qw.split()):
            contains.append((k, i))     # every typed word is in the name: "aws service" finds OPA_AWS_ServiceAccount_Full
        if len(starts) > SEARCH_LIMIT:
            break
    found = starts + contains
    hits = found[:SEARCH_LIMIT]
    return {"results": [make_node(index, k, i, direction="out") for k, i in hits], "state": "ok", "more": len(found) > SEARCH_LIMIT, **_snapshots_block(index)}


def _okta_multiplicity_out(index, uid, gid):
    """How many drawn ways a person reaches an OPA group: one per pushed Okta group they are in that targets it, else the direct link."""
    if not index.has_push:
        return 1
    n = sum(1 for og in index.user_okta.get(uid, ()) for tg, _m in index.og_targets.get(og, ()) if tg == gid)
    return n or 1


def _okta_multiplicity_in(index, uid, gid):
    if not (index.has_push and index.g_sources.get(gid)):
        return 1
    return len(index.reached_by(uid, gid)) or 1


def _leaf_path_count(index, root, direction, leaf_id):
    """The number of drawn paths from `root` to one leaf, from the index. Agrees with _find_chains (a test compares them) but costs a few lookups."""
    rk, ri = root
    if direction == "out" and index.owner_of and leaf_id in index.owner_of:
        owner = index.owner_of[leaf_id]
        if owner is None or (rk == "user" and owner != ri) or (rk == "group" and not index.owner_holds(owner, ri)):
            return 0
        if rk == "okta_group" and not any(index.owner_holds(owner, tg) for tg, _m in index.og_targets.get(ri, ())):
            return 0
    if direction == "in" and index.owner_of and rk == "resource" and ri in index.owner_of and index.owner_of[ri] != leaf_id:
        return 0
    if direction == "out":
        pols = index.r_pol.get(leaf_id, ())
        if rk == "policy":
            return 1 if (leaf_id in index.p_ordinary.get(ri, ()) or leaf_id in index.p_rel.get(ri, ())) else 0
        if rk == "group":
            return sum(1 for p in pols if index.covers(p, ri, leaf_id))
        if rk == "okta_group":
            return sum(1 for p in pols for tg, _m in index.og_targets.get(ri, ()) if index.covers(p, tg, leaf_id))
        if rk == "user":
            if index.person_not_counted(ri):
                return 0
            member_of = set(index.users.get(ri, (0, 0, 0, ()))[3])
            total = 0
            for p in pols:
                for g, _mode, _aids in index.p_grp.get(p, ()):
                    if g in member_of and index.covers(p, g, leaf_id):
                        total += _okta_multiplicity_out(index, ri, g)
            return total
        return 0
    if index.person_not_counted(leaf_id):
        return 0
    if rk == "okta_group" and leaf_id in index.og_users.get(ri, ()):
        return 1
    member_of = set(index.users.get(leaf_id, (0, 0, 0, ()))[3])
    if not member_of:
        return 0
    if rk == "resource":
        return sum(_okta_multiplicity_in(index, leaf_id, g) for p in index.policies_for(ri) for g, _m, _a in index.p_grp.get(p, ()) if g in member_of and index.covers(p, g, ri))
    if rk == "policy":
        return sum(_okta_multiplicity_in(index, leaf_id, g) for g, _m, _a in index.p_grp.get(ri, ()) if g in member_of)
    if rk == "group":
        return _okta_multiplicity_in(index, leaf_id, ri) if ri in member_of else 0
    return 0


# ---- paths (the List view and the CSV) -------------------------------------------------------------
def _leaf_kind(direction):
    return "resource" if direction == "out" else "user"


def _node_sub(index, kind, ident):
    """The caption under a node's name, without computing its child count (a row of the List needs only this)."""
    if kind == "user":
        u = index.users.get(ident)
        return "Person" + (f", {u[2].lower()}" if u and isinstance(u[2], str) and u[2].upper() not in ("ACTIVE",) else "")
    if kind == "group":
        n_m = _group_member_count(index, ident)
        return f"OPA group, {n_m:,} member{'' if n_m == 1 else 's'}"
    if kind == "okta_group":
        g = index.okta_groups.get(ident) or {}
        n = g.get("members_read") if isinstance(g.get("members_read"), int) else 0
        return f"Okta group, {n:,} member{'' if n == 1 else 's'}" + (" (partly read)" if g.get("truncated") else "")
    if kind == "policy":
        return _policy_sub(index, ident)
    r = index.rinfo(ident)
    return resource_kind_label(r[1] if r else None) + (f", {r[3]}" if r and r[3] else "")


def _chain_node(index, kind, ident, link):
    node = {"key": f"{kind}:{ident}", "kind": kind, "id": ident, "label": index.name(kind, ident) or ident, "sub": _node_sub(index, kind, ident), "link": link}
    if kind == "policy" and index.naming_rules_version < 2 and index.p_label_gap.get(ident):
        node["not_listed_before_naming"] = True
    if kind == "resource":
        r = index.rinfo(ident)
        if r and r[5] == "scan" and r[0]:
            node["name_from"] = "latest_scan"
        if r and r[6] == "scan" and index.rg_of.get(ident):
            node["hierarchy_from"] = "latest_scan"
    return node


def _leaf_link(index, c, parent):
    """The link into a leaf (a resource or a person) without building the whole node."""
    link = c[2]
    extra = c[3]
    if extra.get("_grant"):
        text = grant_caption(index, parent[1], c[1])
        return _link("grant", text, "The policy grants this on the resource: " + text + ".")
    if extra.get("_grant_of"):
        text = grant_caption(index, c[1], extra["_grant_of"])
        return _link("grant", text, "The policy grants this on the resource: " + text + ".")
    return flag_person(index, c[1], link) if c[0] == "user" else link


def _review_chain(chain):
    return any(x["link"] and x["link"].get("review") for x in chain[1:])


def _is_leaf(index, c, direction):
    """A leaf of the walk: a resource (what it can reach) that is not a resource group or project, or a person (who can reach it)."""
    leaf = _leaf_kind(direction)
    return c[0] == leaf and not (direction == "out" and c[0] == "resource" and c[1] in index.c_kind)


def _counted(index, c):
    """False for a person who is disabled in OPA or suspended in Okta: listed to review, but not one of the people who can reach it."""
    return not (c[0] == "user" and index.person_not_counted(c[1]))


def _iter_rows(index, root, direction, detail, chain=None, ctx=None, end=False):
    """Rows of the list: each is a chain from the root plus a summary of the leaves below it (or, with `detail`, one row per leaf). A node reached
    through an "in Okta only" link is a row of its own and nothing below it is walked (see _walk_children)."""
    kind, ident = root
    chain = chain or [_chain_node(index, kind, ident, None)]
    all_kids = _walk_children(index, kind, ident, direction, ctx, end)
    leaf = _leaf_kind(direction)
    kids = [c for c in all_kids if _is_leaf(index, c, direction)]          # a node can have leaves AND other children (an OPA group: pushed Okta groups and direct members; a resource group: items and projects)
    others = [c for c in all_kids if not _is_leaf(index, c, direction)]
    if kids:
        base_review = _review_chain(chain)
        if detail:
            for c in kids:
                link = _leaf_link(index, c, (kind, ident))
                yield {"chain": chain + [_chain_node(index, c[0], c[1], link)], "leaf": None, "paths": 1 if _counted(index, c) else 0, "review": base_review or bool(link and link.get("review"))}
        else:
            by_kind = {}
            review = 0
            for c in kids:
                label = resource_kind_label((index.rinfo(c[1]) or (0, None))[1]) if leaf == "resource" else "Person"
                by_kind[label] = by_kind.get(label, 0) + 1
                link = _leaf_link(index, c, (kind, ident))
                if link and link.get("review"):
                    review += 1
            sample = [index.name(leaf, c[1]) or c[1] for c in kids[:3]]
            not_counted = sum(1 for c in kids if not _counted(index, c))
            yield {"chain": chain, "leaf": {"kind": leaf, "count": len(kids), "by_kind": by_kind, "sample": sample, "review": review, "not_counted": not_counted}, "paths": len(kids) - not_counted,
                   "review": review > 0 or base_review}
        if not others:
            return
    if not all_kids:
        yield {"chain": chain, "leaf": None, "paths": 0 if kind != leaf else 1, "review": _review_chain(chain), "end": chain[-1]["link"]["kind"] if chain[-1]["link"] else None}
        return
    kids = others
    for c in kids:
        yield from _iter_rows(index, (c[0], c[1]), direction, detail, chain + [_chain_node(index, c[0], c[1], _leaf_link(index, c, (kind, ident)))],
                              child_ctx(direction, kind, ident, c[0]), bool(c[3].get("end")))


@_with_root(lambda environment_id, root, direction, *a, **kw: parse_node(root))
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
    if direction == "out" and kind == "resource" and ident not in index.c_kind:
        raise BadRequest("only a resource group or a project can start a What it can reach map from a resource")
    try:
        after = max(int(after or 0), 0)
    except (TypeError, ValueError):
        raise BadRequest("after must be a number")
    limit = max(1, min(int(limit), PATH_ROWS_MAX if detail else 100))
    def make():
        if review_only:
            return (r for r in _iter_rows(index, (kind, ident), direction, detail) if r["review"])
        if review_first:      # rows to review come first, so a reader (and a phone) never has to page to them
            return itertools.chain((r for r in _iter_rows(index, (kind, ident), direction, detail) if r["review"]), (r for r in _iter_rows(index, (kind, ident), direction, detail) if not r["review"]))
        return _iter_rows(index, (kind, ident), direction, detail)

    cursor_key = (id(index), kind, ident, direction, bool(detail), bool(review_only), bool(review_first))
    rows, more = _page_rows(cursor_key, index, after, limit, make)
    if kind == "user" and direction == "out" and index.person_not_counted(ident):
        rows = [{**r, "paths": 0, "not_counted_paths": r["paths"], "review": True} for r in rows]
    if _root_inactive_in(index, kind, ident, direction):
        rows = [{**r, "paths": 0, "not_counted_paths": r["paths"], "review": True} for r in rows]
    root_node = make_node(index, kind, ident, direction=direction)
    if _root_inactive_in(index, kind, ident, direction):
        root_node["not_counted"] = "inactive in OPA"
    out = {"state": "ok", "root": root_node, "dir": direction, "rows": rows, "next": after + limit if more else None,
           **_snapshots_block(index)}
    if after == 0:
        out["totals"] = path_totals(index, kind, ident, direction)
    return out


# A List or CSV that pages through a long path list would re-walk the tree for every page (quadratic). The walk of the last page of a request is kept
# for a short time, keyed by the index, the start and the options, so the next page resumes it; any other position restarts the walk.
_CURSORS = OrderedDict()
_cursor_lock = threading.Lock()


class _Cursor:
    def __init__(self, gen, pos, index):
        self.gen, self.pos, self.buf, self.index, self.at = gen, pos, [], index, time.monotonic()


def _page_rows(key, index, after, limit, make):
    """(rows, has_more) for rows [after, after + limit) of a walk, resuming the kept walk when `after` is where it stopped."""
    now = time.monotonic()
    with _cursor_lock:
        for k in [k for k, c in _CURSORS.items() if now - c.at > CURSOR_TTL]:
            _CURSORS.pop(k)
        cur = _CURSORS.pop(key, None)          # taken out, so no other request shares it
    if cur is None or cur.pos != after:
        gen = make()
        for _ in itertools.islice(gen, after):  # a restart skips the rows before `after`
            pass
        cur = _Cursor(gen, after, index)
    rows = [cur.buf.pop()] if cur.buf else []
    rows.extend(itertools.islice(cur.gen, limit - len(rows)))
    try:
        cur.buf.append(next(cur.gen))           # one row of look-ahead says whether there is a next page
    except StopIteration:
        return rows, False
    cur.pos, cur.at = after + len(rows), time.monotonic()
    with _cursor_lock:
        _CURSORS[key] = cur
        while len(_CURSORS) > CURSOR_MAX:
            _CURSORS.popitem(last=False)
    return rows, True


def drop_cursors(index=None):
    with _cursor_lock:
        for k in [k for k, c in _CURSORS.items() if index is None or c.index is index]:
            _CURSORS.pop(k)


@_with_root(lambda index, kind, ident, direction: (kind, ident))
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
    leaf_ids, skipped = set(), set()
    on_path = {"okta_group": set(), "group": set(), "policy": set()}
    for r in _iter_rows(index, (kind, ident), direction, False):
        rows += 1
        paths_count += r["paths"]
        review_rows += 1 if r["review"] else 0
        for n in r["chain"]:
            kinds[n["kind"]].add(n["id"])
            if r["paths"] > 0 and n["kind"] in on_path:
                on_path[n["kind"]].add(n["id"])
    # distinct leaves, counted once: walk the penultimate nodes again (cheap lists, no row objects); the same shared walk, so an "in Okta only" group
    # is counted itself and nothing below it is
    stack = [((kind, ident), None, False)]
    seen = set()
    while stack:
        (k, i), cx, end = stack.pop()
        if (k, i, cx) in seen:
            continue
        seen.add((k, i, cx))
        for c in _walk_children(index, k, i, direction, cx, end):
            if _is_leaf(index, c, direction):
                (leaf_ids if _counted(index, c) else skipped).add(c[1])
            else:
                kinds[c[0]].add(c[1])
                stack.append(((c[0], c[1]), child_ctx(direction, k, i, c[0]), bool(c[3].get("end"))))
    kinds[leaf] |= leaf_ids
    kinds[kind] |= {ident}
    # An inactive policy grants nothing. It stays in `distinct` (what the List and the CSV count, unchanged) and is also reported here, so the answer
    # sentence, the "Not counted" line and the export header all use one number from the server, for every row, not only the ones a page has loaded.
    inactive_policies = sum(1 for p in kinds["policy"] if not (index.policies.get(p) or {}).get("active"))
    if (kind == "user" and direction == "out" and index.person_not_counted(ident)) or _root_inactive_in(index, kind, ident, direction):
        # A map started from a person who is disabled in OPA or suspended in Okta: drawn to review, never counted as access.
        result = {"rows": rows, "paths": 0, "review_rows": max(review_rows, 1), "distinct": {k: (1 if k == kind else 0) for k in kinds},
                  "not_counted": {"people": 0, "self": True, "paths": paths_count, "inactive_policies": inactive_policies}, "on_path": {k: 0 for k in on_path}}
        index._remember(key, result)
        return result
    result = {"rows": rows, "paths": paths_count, "review_rows": review_rows, "distinct": {k: len(v) for k, v in kinds.items()}, "not_counted": {"people": len(skipped) if direction == "in" else 0, "inactive_policies": inactive_policies},
              # Groups and policies that carry at least one counted path (one that reaches a counted person or resource): what the answer sentence and the export header
              # count. `distinct` still counts every one that appears (the List and the CSV), including a group "not in the OPA group" or one whose only policy is inactive.
              "on_path": {k: len(v) for k, v in on_path.items()}}
    if direction == "out" and kind == "resource" and ident in index.c_kind:
        inside = index.c_all.get(ident, frozenset())
        result["contained"] = {"items": sum(1 for x in inside if x not in index.c_kind), "projects": sum(1 for x in inside if index.c_kind.get(x) == "project")}
    index._remember(key, result)
    return result


# ---- find (every path from the root to one item) ---------------------------------------------------------
def _find_chains(index, root, direction, target, limit, counted_only=True):
    """All chains from root to target (a (kind, id)), at most `limit` drawn, with the true total. Depth-first with pruning by the kinds above the
    target, so the cost follows the answer, not the size of the tree. Children come only from _walk_children, so nothing below an "in Okta only"
    group is a path; leaves (people, resources) are tested by membership in O(1), never by building a member list."""
    tk, ti = target
    if counted_only and ((tk == "user" and index.person_not_counted(ti)) or (root[0] == "user" and index.person_not_counted(root[1])) or _root_inactive_in(index, root[0], root[1], direction)):
        return [], 0          # shown to review, never counted as able to reach anything
    want = _ancestor_sets(index, target, direction)
    leaf = _leaf_kind(direction)
    chains, total = [], 0

    def keep(kind, ident):
        return kind not in want or ident in want[kind]

    def add(chain, c, kind, ident):
        nonlocal total
        total += 1
        if len(chains) < limit:
            chains.append(chain + [_finish_child(index, c, direction, (kind, ident))])

    def walk(node, chain, ctx, end):
        nonlocal total
        kind, ident = node
        if (kind, ident) == target and len(chain) > 1:
            total += 1
            if len(chains) < limit:
                chains.append(chain)
            return
        if end:
            return
        if tk == leaf and _is_last_hop(kind, direction):
            sourced = direction == "in" and kind == "group" and index.has_push and bool(index.g_sources.get(ident))
            if sourced:
                # a person is a direct child only when no pushed Okta group of this OPA group contains them; the others hang under the Okta group
                if index.is_direct_member(ti, ident):
                    add(chain, ("user", ti, _unknown_link() if ident in index.g_partial else _link("opa_only", "in OPA only", "The OPA scan lists this person in the OPA group; no Okta group pushed to it contains them.", review=True, matched_by="login"), {}), kind, ident)
            elif _contains(index, kind, ident, direction, ctx, target):
                if tk == "resource":
                    add(chain, ("resource", ti, None, {"_grant": True}), kind, ident)
                else:
                    link = (_link("opa_member", "OPA member", "In this Okta group, and the OPA scan lists them in the OPA group (matched by login).", matched_by="login") if kind == "okta_group"
                            else _link("opa_member", "OPA member", "The OPA scan lists this person as a member of the OPA group."))
                    add(chain, ("user", ti, link, {}), kind, ident)
            if not sourced:
                return
        for c in _walk_children(index, kind, ident, direction, ctx, False):
            if c[0] == leaf:
                continue      # leaves are tested by membership above, never walked one by one
            if not keep(c[0], c[1]):
                continue
            walk((c[0], c[1]), chain + [_finish_child(index, c, direction, (kind, ident))], child_ctx(direction, kind, ident, c[0]), bool(c[3].get("end")))

    walk(root, [make_node(index, root[0], root[1], direction=direction)], None, False)
    return chains, total


def _containment_chain(index, root, target):
    """[nodes] from a resource group or project down to an item inside it (empty when it is not inside), by the sealed or scanned hierarchy."""
    up, cur, guard = [], target[1], 0
    while cur != root[1] and cur in index.c_parent and guard < 10:
        up.append(cur)
        cur = index.c_parent[cur]
        guard += 1
    if cur != root[1]:
        return [None]
    chain = [make_node(index, "resource", root[1], direction="out")]
    parent = root[1]
    for rid in reversed(up):
        chain.append(_finish_child(index, ("resource", rid, _link("contains", "contains", "This resource group or project holds this item (from the OPA scan)."), {}), "out", ("resource", parent)))
        parent = rid
    return chain


def _is_last_hop(kind, direction):
    return (direction == "out" and kind == "policy") or (direction == "in" and kind in ("group", "okta_group"))


def _contains(index, kind, ident, direction, ctx, target):
    """Is the leaf `target` a child of this node? O(1): a lookup in the person's own groups or in a frozenset, never a member list."""
    tk, ti = target
    if direction == "out" and kind == "policy" and tk == "resource":
        gid = ctx[1] if ctx and ctx[0] == "group" else None
        if index.owner_of:
            root = _walk_root()
            if not index.individual_ok(ident, ti, gid=gid, person=root[1] if root and root[0] == "user" else None):
                return False
        return index.covers(ident, gid, ti) if gid else (ti in index.p_ordinary.get(ident, ()) or ti in index.p_rel.get(ident, ()))
    if direction == "in" and tk == "user":
        owner, owned = _owned_target(index) if index.owner_of else (None, False)
        if owned and owner != ti:
            return False
        member_of = index.users.get(ti, (0, 0, 0, ()))[3]
        if kind == "group":
            return ident in member_of
        if kind == "okta_group":
            gid = ctx[1] if ctx and ctx[0] == "group" else None
            if gid is None:
                return ti in index.og_users.get(ident, frozenset())
            return ti in index.og_users.get(ident, frozenset()) and gid in member_of
    return False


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


@_with_root(lambda environment_id, root, direction, *a, **kw: parse_node(root))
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
    if direction == "out" and rk == "resource" and ri not in index.c_kind:
        raise BadRequest("only a resource group or a project can start a What it can reach map from a resource")
    if target:
        tk, ti = parse_node(target)
        if direction == "out" and rk == "resource":
            chains, total = _containment_chain(index, (rk, ri), (tk, ti)), 1
            chains = [chains] if chains[0] else []
            total = len(chains)
        else:
            chains, total = _find_chains(index, (rk, ri), direction, (tk, ti), FIND_PATH_LIMIT, counted_only=False)
        who = ti if tk == "user" and index.person_not_counted(ti) else ri if rk == "user" and index.person_not_counted(ri) else None
        inactive_root = _root_inactive_in(index, rk, ri, direction)
        uncounted = who is not None or inactive_root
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
                "total_paths": 0 if uncounted else total, "shown_paths": len(chains), "policy_count": len(policies), "grants": grants[:10],
                **({"not_counted": ("inactive in OPA" if inactive_root else "disabled in OPA" if index.person_opa_inactive(who) else f"{str(index.person_okta_state(who)).lower()} in Okta"), "uncounted_paths": total} if uncounted else {}),
                **_snapshots_block(index)}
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
    """[(kind, ids)] reachable under the root, nearest column first (what Find in this map searches). Nothing below an "in Okta only" group is reachable."""
    cols = {"user": set(), "okta_group": set(), "group": set(), "policy": set(), "resource": set()}
    leaf = _leaf_kind(direction)
    if direction == "out" and kind == "resource":      # a resource group or project: everything inside it (the hierarchy is not a policy path)
        return [("resource", sorted(index.c_all.get(ident, ()), key=lambda x: _sort_key(index.name("resource", x), x)))]
    stack = [((kind, ident), None, False)]
    seen = set()
    while stack:
        (k, i), cx, end = stack.pop()
        if (k, i, cx) in seen:
            continue
        seen.add((k, i, cx))
        for c in _walk_children(index, k, i, direction, cx, end):
            cols[c[0]].add(c[1])
            if not _is_leaf(index, c, direction):
                stack.append(((c[0], c[1]), child_ctx(direction, k, i, c[0]), bool(c[3].get("end"))))
    order = ["okta_group", "group", "policy", "resource", "user"] if direction == "out" else ["policy", "group", "okta_group", "user", "resource"]
    return [(k, sorted(cols[k], key=lambda x: _sort_key(index.name(k, x), x))) for k in order if cols[k]]
