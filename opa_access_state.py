"""The daily sealed OPA access state (5.51.0): who could reach what on a date, as a chained snapshot.

One snapshot a day (20 hours apart at the most) per environment, built from the OPA scan the refresh just read: no extra OPA or Okta
call. Items are small and keyed, so snapshots compare and export like every other kind:

    user:<id>     id, name, user_type, status, email, group_ids, groups_error, effective
    group:<id>    id, name, roles, member_count
    policy:<id>   id, name, active, principal_group_ids, rules (per rule: the privileges it grants, the projects and resource ids it
                  resolves to; ids only, never a resource name), relationship_ids
    summary:counts   the same series as inventory_counts.opa_counts, plus the sections the key could not read

    resources:<n>   (5.62.0) chunks of {id, kind, name, project_id, project_name} for every resolved resource, project and resource group,
                    so the Access map can be labelled from sealed, dated data. Older snapshots have none; the map then shows ids.
    relationships:<n>, assignments:<n>   (5.62.0) chunks: relationships' names; each assignment's name, which group it names for which
                    relationship, and the ids of the resources it grants. Rule names, privilege types and condition summaries are on the policy.

The names and e-mails are in the items on purpose (evidence of who held access), and since 5.62.0 so are the names of resources,
projects, rules, relationships and assignments (the Access map); secret values, keys and tokens are not. Readers that do not know
a key ignore it, so a rollback to 5.61.0 only loses the map. A scan that could not read a section says so in `summary:counts` and in the snapshot's meta, so a gap is never a zero. A failed
scan writes nothing (its failure is audited as access_scan.failed). Never pruned; purged with the environment's archive."""
from datetime import datetime, timedelta, timezone

import access_rows
import audit_store
import selector_naming

KIND = "opa_access_state"
GATE_HOURS = 20
# 5.62.2: bump when a version starts to seal more map data. A snapshot sealed before it (no `map_format` in its meta) is sealed again by the
# next successful scan whatever the 20 hour gate says, once (the new one carries the number), so the map fills in the same day.
# 1 = 5.62.0 and 5.62.1 (names, no resource group on projects and resources); 2 = 5.62.2 (resource_group_id on every entry);
# 3 = 5.68.0 (label rules keep their servers once per distinct set, as `server_set:` items; an individual account carries its owner).
MAP_FORMAT = 3
SOURCE_ENDPOINT = "opa scan (stored)"


def _lst(value):
    return value if isinstance(value, list) else []


def _dicts(value):
    return [x for x in _lst(value) if isinstance(x, dict)]


def _ids(refs):
    return sorted({r.get("id") for r in _lst(refs) if isinstance(r, dict) and isinstance(r.get("id"), str)})


def _rule_item(rule, model):
    resolved = list(access_rows.rule_rows(rule, model, expand_sets=False))
    set_refs = sorted({r["set_id"] for r in access_rows.rule_set_refs(rule) if isinstance(r.get("set_id"), str)})
    set_counts = {sid: len(access_rows.set_ids(model, sid)) for sid in set_refs}
    resource_ids = sorted({r["id"] for r in resolved if isinstance(r.get("id"), str)})
    servers = access_rows.server_index(model)
    set_servers = [servers[i] for sid in set_refs for i in access_rows.set_ids(model, sid) if i in servers]
    flags = sorted({f for p in _dicts(rule.get("privileges")) for f in _lst(p.get("flags")) if isinstance(f, str)})
    privileges = [{"type": p.get("privilege_type") if isinstance(p.get("privilege_type"), str) else None,
                   "flags": sorted(f for f in _lst(p.get("flags")) if isinstance(f, str))} for p in _dicts(rule.get("privileges"))][:20]
    conditions = []
    for c in _dicts(rule.get("conditions"))[:10]:   # approval, MFA, gateway and request rules, kept as the few fields the map words
        value = c.get("condition_value") if isinstance(c.get("condition_value"), dict) else {}
        conditions.append({"type": c.get("condition_type") if isinstance(c.get("condition_type"), str) else None,
                           "value": {k: value[k] for k in CONDITION_VALUE_KEYS if isinstance(value.get(k), (str, int, float, bool))}})
    counts = access_rows.rule_counts(rule, model)
    kinds = {r["resource_kind"] for r in resolved if isinstance(r.get("resource_kind"), str)} | ({"individual_server"} if set_servers else set())
    projects = {r["project_id"] for r in resolved if isinstance(r.get("project_id"), str)} | {s["project_id"] for s in set_servers if isinstance(s.get("project_id"), str)}
    return {
        "name": rule.get("name") if isinstance(rule.get("name"), str) else None,
        "privileges": privileges,
        "conditions": conditions,
        "resource_type": rule.get("resource_type") if isinstance(rule.get("resource_type"), str) else None,
        "resource_kinds": sorted(kinds),
        "privilege_flags": flags,
        "resolved_project_ids": sorted(projects),
        "resolved_resource_ids": resource_ids,
        "server_set_ids": set_refs,
        "server_set_counts": set_counts,
        "not_named_count": counts["not_named"],
        "standing_count": counts["standing"],
        "empty": bool(isinstance(rule.get("empty"), dict)),
    }


def _policy_item(policy, model):
    principals = policy.get("principals") if isinstance(policy.get("principals"), dict) else {}
    item = {
        "id": policy.get("id"), "name": policy.get("name"), "active": bool(policy.get("active")),
        "principal_group_ids": _ids(principals.get("user_groups")),
        "rules": [_rule_item(r, model) for r in _dicts(policy.get("rules"))],
        "relationship_ids": sorted(x for x in _lst(policy.get("relationship_ids")) if isinstance(x, str)),
    }
    if len(audit_store._canonical_json(item).encode("utf-8")) > audit_store.SNAPSHOT_MAX_ITEM_BYTES:
        # A rule that resolves to tens of thousands of resources: keep the counts, drop the id lists, and say so.
        for rule in item["rules"]:
            rule["resolved_resource_count"] = len(rule["resolved_resource_ids"])
            rule["resolved_resource_ids"] = []
        item["truncated"] = True
    return item


CONDITION_VALUE_KEYS = ("re_auth_frequency_in_seconds", "acr_values", "traffic_forwarding", "session_recording", "request_type_name", "expires_after_seconds")
RESOURCE_CHUNK_ENTRIES = 1000
RESOURCE_CHUNK_BYTES = 180 * 1024


def _resource_entries(model):
    """One entry per resolved resource, project and resource group of the scan: id, kind, name, project. Sorted by id so an unchanged
    scan gives the same chunks."""
    seen = {}

    def put(rid, kind, name, project_id=None, project_name=None, resource_group_id=None, account_type=None, owner=None):
        if isinstance(rid, str) and rid and rid not in seen:
            seen[rid] = {"id": rid, "kind": kind if isinstance(kind, str) else None, "name": name if isinstance(name, str) else None,
                         "project_id": project_id if isinstance(project_id, str) else None,
                         "project_name": project_name if isinstance(project_name, str) else None,
                         "resource_group_id": resource_group_id if isinstance(resource_group_id, str) else None}
            if account_type in ("INDIVIDUAL", "SHARED"):       # 5.68.0: an individual account is reachable only by its owner (none: by nobody)
                seen[rid].update({"account_type": account_type, "owner_user_id": owner if isinstance(owner, str) else None})

    for rg in _dicts(model.get("resource_groups")):
        put(rg.get("id"), "resource_group", rg.get("name"))
    for pr in _dicts(model.get("projects")):
        put(pr.get("id"), "project", pr.get("name"), resource_group_id=pr.get("resource_group_id"))
    resolved = [r for pol in _dicts(model.get("policies")) for rule in _dicts(pol.get("rules")) for r in access_rows.rule_rows(rule, model, expand_sets=False)]
    resolved += [r for a in _dicts(model.get("assignments")) for r in access_rows.assignment_rows(a)]
    for r in resolved:
        label = r.get("name") or r.get("account_name") or r.get("server_name")
        put(r.get("id"), r.get("resource_kind"), label, r.get("project_id"), r.get("project_name"), r.get("resource_group_id"),
            account_type=r.get("account_type"), owner=r.get("owner"))
    for sv in _dicts(model.get("servers")):      # 5.62.2: a server no policy reaches is sealed too, so the map can find it and say "no configured path"
        put(sv.get("id"), "individual_server", sv.get("hostname"), sv.get("project_id"), sv.get("project_name"), sv.get("resource_group_id"))
    return [seen[k] for k in sorted(seen)]


def _resource_chunks(entries):
    chunks, current, size = [], [], 0
    for e in entries:
        n = len(audit_store._canonical_json(e).encode("utf-8")) + 2
        if current and (len(current) >= RESOURCE_CHUNK_ENTRIES or size + n > RESOURCE_CHUNK_BYTES):
            chunks.append(current)
            current, size = [], 0
        current.append(e)
        size += n
    if current:
        chunks.append(current)
    return [(f"resources:{i:05d}", {"kind": "resource_chunk", "entries": c}) for i, c in enumerate(chunks)]


def _server_set_chunks(model):
    """Each distinct server set of the scan, once, as evidence items `server_set:<set_id>:<n>` (chunked under the item size limit). A label rule's
    item holds only the set ids, so a set shared by many rules is sealed once and a rule never outgrows an item."""
    sets = model.get("server_sets") if isinstance(model.get("server_sets"), dict) else {}
    items = []
    for sid in sorted(sets):
        ids = sorted(i for i in sets[sid] if isinstance(i, str))
        chunk, size, n = [], 0, 0
        for i in ids:
            w = len(i.encode("utf-8")) + 4
            if chunk and size + w > RESOURCE_CHUNK_BYTES:
                items.append((f"server_set:{sid}:{n:03d}", {"kind": "server_set_chunk", "set_id": sid, "n": n, "ids": chunk}))
                chunk, size, n = [], 0, n + 1
            chunk.append(i)
            size += w
        items.append((f"server_set:{sid}:{n:03d}", {"kind": "server_set_chunk", "set_id": sid, "n": n, "ids": chunk}))
    return items


ASSIGNMENT_CHUNK_ENTRIES = 150
ASSIGNMENT_GRANTS_MAX = 200


def _assignment_entries(model):
    """(relationship entries, assignment entries). A grants list cut at ASSIGNMENT_GRANTS_MAX says so (`grants_truncated`), and an assignment whose
    resource ids are too large says so (`truncated`): the map then marks the policy's scope as not fully known, never as complete."""
    rels = [{"id": r["id"], "name": r.get("name") if isinstance(r.get("name"), str) else None} for r in _dicts(model.get("relationships")) if isinstance(r.get("id"), str)]
    out = []
    for a in _dicts(model.get("assignments")):
        if not isinstance(a.get("id"), str):
            continue
        grants = []
        for ra in _dicts(a.get("relationship_assignments")):
            rel = ra.get("relationship") if isinstance(ra.get("relationship"), dict) else {}
            principal = ra.get("principal") if isinstance(ra.get("principal"), dict) else {}
            if isinstance(rel.get("id"), str) and isinstance(principal.get("id"), str):
                grants.append({"relationship_id": rel["id"], "relationship_name": rel.get("name") if isinstance(rel.get("name"), str) else None,
                               "principal_group_id": principal["id"]})
        refs = sorted({r["id"] for r in access_rows.assignment_rows(a) if isinstance(r.get("id"), str)})
        entry = {"id": a["id"], "name": a.get("name") if isinstance(a.get("name"), str) else None, "grants": grants[:ASSIGNMENT_GRANTS_MAX], "resource_ids": refs}
        if len(grants) > ASSIGNMENT_GRANTS_MAX:
            entry["grants_truncated"] = True
        if len(audit_store._canonical_json(entry).encode("utf-8")) > audit_store.SNAPSHOT_MAX_ITEM_BYTES // 2:
            entry["resource_count"], entry["resource_ids"], entry["truncated"] = len(refs), [], True
        out.append(entry)
    return rels, out


def _assignment_chunks(model):
    """Relationships and assignments in chunks (a tenant with many assignments must not add one snapshot item each: the snapshot's item limit is shared
    with every user)."""
    rels, assigns = _assignment_entries(model)
    chunks, current, size = [], [], 0
    for e in assigns:
        n = len(audit_store._canonical_json(e).encode("utf-8")) + 2
        if current and (len(current) >= ASSIGNMENT_CHUNK_ENTRIES or size + n > RESOURCE_CHUNK_BYTES):
            chunks.append(current)
            current, size = [], 0
        current.append(e)
        size += n
    if current:
        chunks.append(current)
    items = [(f"assignments:{i:05d}", {"kind": "assignment_chunk", "entries": c}) for i, c in enumerate(chunks)]
    if rels:
        items.insert(0, ("relationships:00000", {"kind": "relationship_chunk", "entries": rels}))
    return items


def build_items(model):
    """([(key, object)], meta) for the model. Raises ValueError when there is nothing to record (no users, groups or policies read)."""
    if not isinstance(model, dict):
        raise ValueError("no OPA scan to record")
    import inventory_counts
    import okta_admins
    users, groups, policies = _dicts(model.get("users")), _dicts(model.get("groups")), _dicts(model.get("policies"))
    effective = okta_admins.effective_access(model)
    effective_users = effective[0] if effective else {}
    members = {}
    for u in users:
        for gid in _ids(u.get("groups")):
            members[gid] = members.get(gid, 0) + 1
    groups_known = not any(u.get("groups_error") for u in users)
    items = []
    for u in users:
        if not isinstance(u.get("id"), str):
            continue
        details = u.get("details") if isinstance(u.get("details"), dict) else {}
        items.append((f"user:{u['id']}", {
            "id": u["id"], "name": u.get("name"), "user_type": u.get("user_type"), "status": u.get("status"),
            "email": details.get("email") if isinstance(details.get("email"), str) else None,
            "group_ids": _ids(u.get("groups")), "groups_error": bool(u.get("groups_error")), "effective": u["id"] in effective_users,
        }))
    for g in groups:
        if isinstance(g.get("id"), str):
            items.append((f"group:{g['id']}", {
                "id": g["id"], "name": g.get("name"), "roles": sorted(r for r in _lst(g.get("roles")) if isinstance(r, str)),
                "member_count": members.get(g["id"], 0) if groups_known else None,
            }))
    truncated = 0
    for p in policies:
        if isinstance(p.get("id"), str):
            item = _policy_item(p, model)
            truncated += 1 if item.get("truncated") else 0
            items.append((f"policy:{p['id']}", item))
    # The map's extra items (names of resources, relationships, assignments) never push the snapshot over its item limit: the 5.61.0 items (people,
    # groups, policies, counts) are the evidence and come first. If the extras do not fit, the later ones are left out and the summary says so.
    extras = _server_set_chunks(model) + _assignment_chunks(model) + _resource_chunks(_resource_entries(model))      # the server sets first: never the part dropped
    room = max(audit_store.SNAPSHOT_MAX_ITEMS - len(items) - 1, 0)
    map_partial = []
    if len(extras) > room:
        dropped = extras[room:]
        extras = extras[:room]
        map_partial = sorted({k.split(":")[0] for k, _o in dropped})
    items.extend(extras)
    unreadable = [w.get("section") for w in _dicts(model.get("warnings")) if isinstance(w.get("section"), str) and w.get("status") not in ("redacted", "not_in_scan")]
    summary = {"counts": inventory_counts.opa_counts(model), "unreadable_sections": sorted(unreadable),
               "naming_rules_version": selector_naming.NAMING_RULES_VERSION, "map_format": MAP_FORMAT}
    if map_partial:
        summary["map_partial"] = map_partial     # parts of the Access map's extra items that did not fit in the snapshot (resources, assignments)
    items.append(("summary:counts", summary))
    if not (users or groups or policies):
        raise ValueError("the OPA scan holds no users, groups or policies to record")
    meta = {"unreadable_sections": sorted(unreadable), "truncated_policies": truncated, "users": len(users), "groups": len(groups), "policies": len(policies)}
    if map_partial:
        meta["map_partial"] = map_partial
    return items, meta


_SINCE = {}        # (database, environment id) -> (timestamp or None, when it was looked up)
_SINCE_NONE_TTL = 60.0      # "none yet" is asked again after this many seconds; a date, once found, never changes


def naming_rules_since(environment_id):
    """The timestamp (ISO, UTC) of the first sealed access snapshot counted by the 5.68.0 naming rules (the snapshot's meta says naming_rules_version 2 or
    more, also on a partial seal that carries no map format), or None when there is none yet. Figures dated before it were counted by the earlier rules.
    Read from the snapshots' own meta (no item is opened; the newest 1,000 are looked at). A found value is kept; None is kept for a minute."""
    import time
    key = (str(audit_store._audit_db_path()), environment_id)
    cached = _SINCE.get(key)
    if cached is not None and (cached[0] is not None or time.monotonic() - cached[1] < _SINCE_NONE_TTL):
        return cached[0]
    dates = [s["captured_at"] for s in audit_store.list_config_snapshots(environment_id, kind=KIND, limit=1000)
             if s.get("status") == "ok" and isinstance(s.get("captured_at"), str) and isinstance(s.get("meta"), dict)
             and isinstance(s["meta"].get("naming_rules_version"), int) and s["meta"]["naming_rules_version"] >= 2]
    first = min(dates) if dates else None
    _SINCE[key] = (first, time.monotonic())
    return first


def map_format_of(snapshot):
    """The map format a sealed snapshot carries (0 when it predates the number)."""
    meta = snapshot.get("meta") if isinstance(snapshot, dict) else None
    value = meta.get("map_format") if isinstance(meta, dict) else None
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


MAP_SECTIONS = ("servers in project", "assignments", "assignment ", "relationships")      # the labels of the scan's warnings for what the map seals beyond the 5.61.0 items


def map_complete(model):
    """False when a section the map's extra data comes from could not be read (the servers of a project, the resource groups): such a scan is sealed
    without the map format, so the next complete scan seals again."""
    for w in _dicts((model or {}).get("warnings")):
        section = w.get("section")
        if isinstance(section, str) and w.get("status") not in ("redacted", "not_in_scan") and section.lower().startswith(MAP_SECTIONS):
            return False
    return True


def due_reason(environment_id, now=None, complete=True):
    """Why a snapshot should be sealed now: "first" (none yet), "gate" (the last is 20 hours old or more), "map_format" (the last is within the
    gate but was sealed before this version's map data; sealed again once) or None (not due)."""
    now = now or datetime.now(timezone.utc)
    last = audit_store.list_config_snapshots(environment_id, kind=KIND, limit=1)
    if not last:
        return "first"
    parsed = audit_store._canonical_published(last[0]["captured_at"])
    if not parsed:
        return "gate"
    if now - datetime.fromisoformat(parsed.replace("Z", "+00:00")) >= timedelta(hours=GATE_HOURS):
        return "gate"
    if last[0].get("status") == "ok" and map_format_of(last[0]) < MAP_FORMAT:
        if (last[0].get("meta") or {}).get("map_partial") and not complete:
            return None        # sealed from a partial scan and this one is partial too: sealing again would add nothing
        return "map_format"
    return None


def due(environment_id, now=None):
    """True when an access state should be sealed now (one evidence point a day is the design, plus one more after an upgrade that adds map data)."""
    return due_reason(environment_id, now) is not None


def capture_if_due(environment_id, model, built_at=None, now=None):
    """Seals today's access state from `model` unless one was sealed in the last 20 hours. Returns the snapshot dict, or None when not due.
    Raises on a model with nothing to record or a snapshot the store refuses (the caller reports it; the scan itself stays good)."""
    complete = map_complete(model)
    reason = due_reason(environment_id, now, complete)
    if reason is None:
        return None
    items, meta = build_items(model)
    meta["scan_built_at"] = built_at
    meta["naming_rules_version"] = selector_naming.NAMING_RULES_VERSION      # also on a partial seal, which carries no map format
    if complete:
        meta["map_format"] = MAP_FORMAT
    else:
        meta["map_partial"] = True      # a scan that could not read the map's sections: not stamped, so the next complete scan seals again
    if reason == "map_format":
        meta["sealed_because"] = "map_format"      # outside the 20 hour gate: the latest snapshot lacked this version's map data
    return audit_store.record_config_snapshot(environment_id, KIND, items, status="ok", source_endpoint=SOURCE_ENDPOINT, meta=meta)
