"""The one place that reads what a policy rule resolved to (5.68.0).

A rule's `resolutions` hold five kinds of row (selector_naming.py): resolved, server_set, not_named, standing_name, and a rule may carry
`empty`. A server_set is a reference into `model.server_sets` (each distinct set stored once and shared between rules), so a reader that
looks at `resolutions` directly would miss every server a label rule reaches. Every reader goes through `rule_rows` / `rule_counts` here
(Python) or `utils/ruleResources.ts` (the browser). tests/test_access_rows_guard_5680.py fails on a direct read anywhere else."""

_CACHE = None          # (key, servers list, {id: server}): replaced as one tuple, so a reader on another thread never sees half of it


def _server_index(model):
    """{server id: server} for the model's servers. One entry is cached (keyed by the list itself and its length, the list kept alive so its id cannot be
    reused); a thread that finds another model's entry builds its own and never mutates a shared one."""
    global _CACHE
    servers = model.get("servers") if isinstance(model, dict) else None
    key = (id(servers), len(servers) if isinstance(servers, list) else 0)
    cached = _CACHE
    if cached is not None and cached[0] == key and cached[1] is servers:
        return cached[2]
    by_id = {s["id"]: s for s in servers or [] if isinstance(s, dict) and isinstance(s.get("id"), str)}
    _CACHE = (key, servers, by_id)
    return by_id


def server_index(model):
    """{server id: server} of the scan's servers (one cached index for the model last asked about)."""
    return _server_index(model)


def rule_set_refs(rule):
    """The server_set references of a rule (not expanded)."""
    return [r for r in (rule.get("resolutions") if isinstance(rule, dict) and isinstance(rule.get("resolutions"), list) else [])
            if isinstance(r, dict) and r.get("kind") == "server_set"]


def set_ids(model, set_id):
    sets = model.get("server_sets") if isinstance(model, dict) and isinstance(model.get("server_sets"), dict) else {}
    ids = sets.get(set_id)
    return ids if isinstance(ids, list) else []


def server_row(server, ref):
    """The resolved row of one server reached by a server_set reference."""
    return {
        "kind": "resolved", "id": server["id"], "name": server.get("hostname") or server["id"], "resource_kind": "individual_server",
        "project_id": server.get("project_id"), "project_name": server.get("project_name"), "resource_group_id": server.get("resource_group_id"),
        "via_selector": ref.get("via_selector"), "sub_label": None,
        "server_os": server.get("os") if isinstance(server.get("os"), str) else None,
        "server_os_type": server.get("os_type") if isinstance(server.get("os_type"), str) else None,
        "label_scope": ref.get("label_scope"), "matched_by": ref.get("matched_by"), "labels_matched": ref.get("labels_matched"),
    }


def rule_rows(rule, model, kinds=("resolved",), expand_sets=True):
    """Yields the rows of a rule, with every server_set expanded to one resolved row per server (`expand_sets=False` leaves the sets out, for a
    reader that handles them through `set_ids`). `kinds` filters the yielded rows by kind (default: the resolved resources only; pass
    ("resolved", "not_named", "standing_name") for the rows that are not a named resource)."""
    by_id = None
    for r in (rule.get("resolutions") if isinstance(rule, dict) and isinstance(rule.get("resolutions"), list) else []):
        if not isinstance(r, dict):
            continue
        kind = r.get("kind")
        if kind == "server_set":
            if "resolved" not in kinds or not expand_sets:
                continue
            if by_id is None:
                by_id = _server_index(model)
            for sid in set_ids(model, r.get("set_id")):
                s = by_id.get(sid)
                if s is not None:
                    yield server_row(s, r)
        elif kind in kinds:
            yield r


def rule_counts(rule, model):
    """{"named": resolved resources (a server set counts by its length, it is not expanded), "not_named": rows, "standing": rows}."""
    named = not_named = standing = 0
    for r in (rule.get("resolutions") if isinstance(rule, dict) and isinstance(rule.get("resolutions"), list) else []):
        if not isinstance(r, dict):
            continue
        kind = r.get("kind")
        if kind == "resolved":
            named += 1
        elif kind == "server_set":
            named += len(set_ids(model, r.get("set_id")))
        elif kind == "not_named":
            not_named += 1
        elif kind == "standing_name":
            standing += 1
    return {"named": named, "not_named": not_named, "standing": standing}


def assignment_rows(assignment):
    """The resolved resources of a relationship assignment (they never hold a server set; read through here for uniformity)."""
    return [r for r in (assignment.get("resolved_resources") if isinstance(assignment, dict) and isinstance(assignment.get("resolved_resources"), list) else [])
            if isinstance(r, dict) and r.get("kind") == "resolved"]


def rule_owner_entries(rule, model):
    """{resource id: (owner id or None, owner_is_principal)} for the individual Active Directory accounts a rule names."""
    out = {}
    for r in rule_rows(rule, model):
        if r.get("account_type") == "INDIVIDUAL" and isinstance(r.get("id"), str):
            out.setdefault(r["id"], (r.get("owner"), r.get("owner_is_principal")))
    return out


def rule_summary(rule, model):
    """What a person-level count needs from one rule without expanding a server set: {"common": named resources everybody who holds the rule reaches
    (a server set counts by its length), "owned": {person id: individual accounts that person owns}, "direct_ids": ids of the named resources that
    are not in a server set}. An individual account no person owns is in neither (nobody reaches it, F7)."""
    common, owned, direct = 0, {}, set()
    for r in (rule.get("resolutions") if isinstance(rule, dict) and isinstance(rule.get("resolutions"), list) else []):
        if not isinstance(r, dict):
            continue
        if r.get("kind") == "server_set":
            common += len(set_ids(model, r.get("set_id")))
        elif r.get("kind") == "resolved":
            if isinstance(r.get("id"), str):
                direct.add(r["id"])
            if r.get("account_type") == "INDIVIDUAL":
                if isinstance(r.get("owner"), str):
                    owned[r["owner"]] = owned.get(r["owner"], 0) + 1
            else:
                common += 1
    return {"common": common, "owned": owned, "direct_ids": direct}
