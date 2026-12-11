"""Change history: what is tracked in an object, the noise rules, and the diff between two sealed copies (5.65.0).

Pure functions over already-parsed sealed items: no database, no network. The engine (change_history.py) uses `project` to decide
whether a read is a change and `diff_sections` + `summarise` to write the value-free summary; the read routes use `diff_sections` to
show values, always from sealed items they have just re-hashed. A change to what is tracked or to a noise rule raises DERIVER_VERSION
in change_history.py.

Tracked state of an object is a set of named SECTIONS. A section that was not fully read in an item (rules that could not be read, a
truncated list, mappings that were unreadable) is UNKNOWN: it is never compared and never reported as removed.
"""
import audit_store

CAPTURE_FORMAT = 1
MAX_DIFF_NODES = 200
MAX_VALUE_CHARS = 2048

# Okta policy fields that identify what a policy is and does. lastUpdated and created are noise (Okta moves them on edits that
# change nothing tracked); `system`, `id`, `kind`, `resource_type` never change.
POLICY_CORE = ("name", "description", "status", "type", "category", "conditions", "settings")   # priority is the section "order": see below
RULE_FIELDS = ("name", "status", "type", "conditions", "actions")
APP_CORE = ("name", "label", "status", "sign_on_mode", "features", "self_service", "universal_logout", "access_policy_id")
ASSURANCE_BOOKKEEPING = {"_links", "createdBy", "lastUpdatedBy", "createdDate", "lastUpdate", "lastUpdated", "created", "kind", "id"}

SECTION_LABELS = {
    "name": "Name", "description": "Description", "status": "Status", "priority": "Priority", "type": "Type", "category": "Category",
    "conditions": "Conditions", "settings": "Settings", "label": "Label", "sign_on_mode": "Sign-on mode", "features": "Features",
    "self_service": "Self service", "universal_logout": "Universal logout", "access_policy_id": "Sign-in policy",
}
SECTION_NAMES = {"rules": "Rules", "app_ids": "Apps", "groups": "Groups", "direct_users": "Direct users", "core": "Settings"}


def sha_of(value):
    return audit_store._content_sha256(audit_store._canonical_json(value))


def _clip(value):
    """A value for display: long text and big structures are cut, and say so. Returns (value, clipped)."""
    text = audit_store._canonical_json(value)
    if len(text) <= MAX_VALUE_CHARS:
        return value, False
    return text[:MAX_VALUE_CHARS], True


# ---------------------------------------------------------------------------
# Projection: the tracked sections of one sealed item
# ---------------------------------------------------------------------------
def project(object_type, part, obj):
    """({section: JSON-able value}, [unknown sections], display name) for one sealed item. Anything not listed here is not tracked."""
    if not isinstance(obj, dict):
        return {}, [], None
    sections, unknown = {}, []
    name = None
    if object_type == "okta_policy":
        sections["core"] = {k: obj.get(k) for k in POLICY_CORE}
        # The policy's own priority number is recorded but never makes a version by itself: inserting or removing another policy of its type renumbers
        # the rest. Only a change in the RELATIVE order of the policies of a type counts (change_history._moved_policies, like rank for rules).
        sections["order"] = obj.get("priority") if isinstance(obj.get("priority"), int) else None
        name = obj.get("name") if isinstance(obj.get("name"), str) else None
        rules = obj.get("rules")
        if not isinstance(rules, list) or obj.get("truncated"):
            unknown.append("rules")       # unreadable, or trimmed to fit the store: not a removal of the rules
        else:
            # rank = position in the stored order (sorted by priority at capture): a gap in the numbers is not a change
            sections["rules"] = [{"id": r.get("id"), **{k: r.get(k) for k in RULE_FIELDS}} for r in rules if isinstance(r, dict)]
        state = obj.get("mappings_state")
        if state == "unreadable":
            unknown.append("app_ids")
        elif state == "read" and isinstance(obj.get("app_ids"), list):
            sections["app_ids"] = sorted(i for i in obj["app_ids"] if isinstance(i, str))
        else:
            sections["app_ids"] = None
    elif object_type == "okta_device_assurance":
        sections["core"] = {k: v for k, v in obj.items() if k not in ASSURANCE_BOOKKEEPING}
        name = obj.get("name") if isinstance(obj.get("name"), str) else None
    elif object_type == "okta_app" and part == "main":
        sections["core"] = {k: obj.get(k) for k in APP_CORE}
        name = obj.get("label") if isinstance(obj.get("label"), str) and obj.get("label") else (obj.get("name") if isinstance(obj.get("name"), str) else None)
    elif object_type == "okta_app" and part == "assignments":
        if obj.get("state") == "unreadable" or obj.get("truncated"):
            unknown += ["groups", "direct_users"]   # one flag covers both lists, so both are unknown (documented limit)
        else:
            sections["groups"] = sorted(([g.get("id"), g.get("priority")] for g in obj.get("groups") or [] if isinstance(g, dict)), key=lambda p: (str(p[0]), str(p[1])))
            sections["direct_users"] = sorted(([u.get("id"), u.get("status")] for u in obj.get("direct_users") or [] if isinstance(u, dict)), key=lambda p: (str(p[0]), str(p[1])))
    return sections, unknown, name


def scope_of(object_type, obj):
    """The completeness scope of an object: its Okta policy type (a policy), DEVICE_ASSURANCE, or APP. A read that was not complete for a scope never
    removes an object of that scope and never makes a newly listed one an "added" change."""
    if object_type == "okta_policy":
        return obj.get("type") if isinstance(obj, dict) and isinstance(obj.get("type"), str) else None
    return "DEVICE_ASSURANCE" if object_type == "okta_device_assurance" else "APP"


def tracked_state(sections, unknown, snapshot_id, previous=None, scope=None):
    """The compact record kept per item: {"s": {section: hash}, "u": [unknown], "f": {section: last snapshot that read it in full}}.
    A section that is unknown now keeps the hash of the last full read (carried), so a later full read compares against that."""
    prev_s = (previous or {}).get("s") or {}
    prev_f = (previous or {}).get("f") or {}
    s, f = {}, {}
    for name, value in sections.items():
        s[name] = sha_of(value)
        f[name] = snapshot_id
    for name in unknown:
        if name in prev_s:
            s[name] = prev_s[name]
            f[name] = prev_f.get(name)
    return {"s": s, "u": sorted(unknown), "f": f, "t": scope}


def compare_state(previous, current):
    """(changed sections, newly unknown sections) between the stored record and the new one. A section with no earlier hash is
    "now recorded", not a change."""
    prev_s = (previous or {}).get("s") or {}
    prev_u = set((previous or {}).get("u") or [])
    changed = sorted(n for n, h in (current.get("s") or {}).items() if n != "order" and n not in current.get("u", []) and n in prev_s and prev_s[n] != h)
    newly_unknown = sorted(n for n in current.get("u") or [] if n not in prev_u and n in prev_s)
    return changed, newly_unknown


# ---------------------------------------------------------------------------
# Diff of two projections (values; read-time only)
# ---------------------------------------------------------------------------
class _Budget:
    def __init__(self):
        self.nodes = 0
        self.truncated = False

    def take(self):
        self.nodes += 1
        if self.nodes > MAX_DIFF_NODES:
            self.truncated = True
            return False
        return True


def _walk(path, a, b, out, budget):
    if a == b:
        return
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b), key=str):
            _walk(f"{path}.{k}" if path else str(k), a.get(k), b.get(k), out, budget)
        return
    if not budget.take():
        return
    before, c1 = _clip(a)
    after, c2 = _clip(b)
    op = "added" if a is None else "removed" if b is None else "changed"
    out.append({"path": path, "op": op, "before": before, "after": after, "clipped": c1 or c2})


def _diff_core(a, b, budget):
    out = []
    for k in sorted(set(a or {}) | set(b or {}), key=str):
        x, y = (a or {}).get(k), (b or {}).get(k)
        if x != y:
            fields = []
            _walk("", x, y, fields, budget)
            out.append({"section": "core", "field": k, "fields": [f for f in fields if f["path"]] if isinstance(x, dict) and isinstance(y, dict) else [],
                        "op": "changed", "before": _clip(x)[0], "after": _clip(y)[0]})
    return out


def longest_increasing(seq):
    """Indexes (into seq) of one longest strictly increasing subsequence."""
    best, prev = [], []
    for i, x in enumerate(seq):
        length, parent = 1, -1
        for j in range(i):
            if seq[j] < x and best[j] + 1 > length:
                length, parent = best[j] + 1, j
        best.append(length)
        prev.append(parent)
    if not seq:
        return set()
    i = max(range(len(seq)), key=lambda k: best[k])
    out = set()
    while i != -1:
        out.add(i)
        i = prev[i]
    return out


def _diff_rules(a, b, budget):
    out = []
    ia = {r["id"]: i for i, r in enumerate(a) if isinstance(r, dict)}
    ib = {r["id"]: i for i, r in enumerate(b) if isinstance(r, dict)}
    for i, r in enumerate(b):
        if r["id"] not in ia:
            out.append({"section": "rules", "op": "added", "id": r["id"], "name": r.get("name"), "position": i + 1, "after": _clip(r)[0]})
    for i, r in enumerate(a):
        if r["id"] not in ib:
            out.append({"section": "rules", "op": "removed", "id": r["id"], "name": r.get("name"), "position": i + 1, "before": _clip(r)[0]})
    for rid in [r["id"] for r in b if r["id"] in ia]:
        x, y = a[ia[rid]], b[ib[rid]]
        if x != y:
            fields = []
            for k in RULE_FIELDS:
                if x.get(k) != y.get(k):
                    sub = []
                    _walk(k, x.get(k), y.get(k), sub, budget)
                    fields.extend(sub)
            out.append({"section": "rules", "op": "changed", "id": rid, "name": y.get("name"), "fields": fields})
    survivors_a = [r["id"] for r in a if r["id"] in ib]
    survivors_b = [r["id"] for r in b if r["id"] in ia]
    if survivors_a != survivors_b:     # relative order changed: shifts caused by an insert or a removal are not moves
        pos = [survivors_a.index(rid) for rid in survivors_b]
        stay = longest_increasing(pos)            # the rules that kept their relative order; the others are the ones that moved
        for n, rid in enumerate(survivors_b):
            if n not in stay:
                out.append({"section": "rules", "op": "moved", "id": rid, "name": b[ib[rid]].get("name"), "before": ia[rid] + 1, "after": ib[rid] + 1})
    return out


def _diff_pairs(section, a, b):
    """Sets of [id, attribute] pairs: id added, removed, or its attribute changed."""
    da = {p[0]: p[1] for p in a or [] if isinstance(p, list) and p}
    db = {p[0]: p[1] for p in b or [] if isinstance(p, list) and p}
    out = []
    for i in sorted(set(db) - set(da), key=str):
        out.append({"section": section, "op": "added", "id": i, "after": db[i]})
    for i in sorted(set(da) - set(db), key=str):
        out.append({"section": section, "op": "removed", "id": i, "before": da[i]})
    for i in sorted(set(da) & set(db), key=str):
        if da[i] != db[i]:
            out.append({"section": section, "op": "changed", "id": i, "before": da[i], "after": db[i]})
    return out


def _diff_ids(section, a, b):
    sa, sb = set(a or []), set(b or [])
    return ([{"section": section, "op": "added", "id": i} for i in sorted(sb - sa)]
            + [{"section": section, "op": "removed", "id": i} for i in sorted(sa - sb)])


def diff_sections(object_type, part, before, after, sections=None, before_sections=None):
    """Diff two sealed items of one object part. Returns {"ops": [...], "unknown": [...], "truncated": bool}. `sections` limits the
    compare to these sections (the ones the version recorded); `before_sections` gives the BEFORE value of a section whose last full
    read is a different item (a carried section). A section unknown on either side is listed in "unknown" and never compared."""
    sa, ua, _ = project(object_type, part, before)
    sb, ub, _ = project(object_type, part, after)
    if before_sections:
        for k, v in before_sections.items():
            if k in sb:
                sa[k] = v
                ua = [u for u in ua if u != k]
    budget = _Budget()
    ops, unknown = [], sorted(set(ua) | set(ub))
    for name in sorted(set(sa) & set(sb)):
        if sections is not None and name not in sections:
            continue
        a, b = sa[name], sb[name]
        if a == b:
            continue
        if name == "order":
            if sections is not None:      # only when the engine saw a real reorder; otherwise the number alone is noise
                ops.append({"section": "core", "field": "priority", "fields": [], "op": "changed", "before": a, "after": b})
        elif name == "core":
            ops += _diff_core(a, b, budget)
        elif name == "rules":
            ops += _diff_rules(a or [], b or [], budget)
        elif name in ("groups", "direct_users"):
            ops += _diff_pairs(name, a, b)
        elif name == "app_ids":
            ops += _diff_ids(name, a, b)
    return {"ops": ops, "unknown": unknown, "truncated": budget.truncated}


# ---------------------------------------------------------------------------
# Summary: field names and counts only (this is what the store keeps; it never holds a value)
# ---------------------------------------------------------------------------
def summarise(ops, unknown=(), net=(), extra=None):
    out = {}
    fields = sorted({o["field"] for o in ops if o["section"] == "core" and o.get("field")})
    if fields:
        out["fields"] = fields
    for o in ops:
        if o["section"] == "core":
            continue
        bucket = out.setdefault(o["section"], {})
        bucket[o["op"]] = bucket.get(o["op"], 0) + 1
    if unknown:
        out["unknown"] = sorted(unknown)
    if net:
        out["net"] = sorted(net)
    if extra:
        out.update(extra)
    return out


def summary_text(summary):
    """One line for the feed from a stored summary alone (no values): "Status changed", "Rules: 1 added, 1 changed", "Groups: +2 / -0"."""
    if not isinstance(summary, dict):
        return ""
    bits = []
    if summary.get("added"):
        bits.append("Returned in Okta" if summary.get("returned") else "New since the first read")
    if summary.get("removed"):
        bits.append("No longer in Okta's list")
    fields = summary.get("fields") or []
    if fields:
        labels = [SECTION_LABELS.get(f, f.replace("_", " ").capitalize()) for f in fields]
        bits.append((labels[0] if len(labels) == 1 else ", ".join(labels[:3]) + (f" and {len(labels) - 3} more" if len(labels) > 3 else "")) + " changed")
    for key in ("rules", "app_ids", "groups", "direct_users"):
        c = summary.get(key)
        if not isinstance(c, dict):
            continue
        if key in ("groups", "direct_users", "app_ids"):
            bits.append(f"{SECTION_NAMES[key]}: +{c.get('added', 0)} / -{c.get('removed', 0)}" + (f", {c['changed']} changed" if c.get("changed") else ""))
        else:
            parts = [f"{c[op]} {op}" for op in ("added", "changed", "removed", "moved") if c.get(op)]
            bits.append("Rules: " + ", ".join(parts))
    if summary.get("net"):
        bits.append("net change since the last full read of " + ", ".join(SECTION_NAMES.get(n, n).lower() for n in summary["net"]))
    if summary.get("unknown"):
        bits.append(", ".join(SECTION_NAMES.get(n, n) for n in summary["unknown"]) + " not fully read")
    return "; ".join(bits)
