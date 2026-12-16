"""5.69.0: names for the Okta user and group ids that Change history shows (read only, stored data only).

A policy rule's people condition, a group or a direct user of an app names people by Okta id ("00uABC..."). This turns an id into the name
and login OCW already holds, from three stored sources and nothing else (no call to Okta, ever):

  A. the newest `okta_directory` snapshot captured at or before the version (every group; the users the policies and apps name;
     `missing: true` for one Okta no longer has), else the newest snapshot of all, flagged so the screen says "as of <date>";
  B. the direct-user detail of the sealed app assignments the diff has just read (the first 100 direct users of an app);
  C. the newest `okta_admins` snapshot (an administrator's name and login).

An id that none of them holds stays an id and is marked "not in OCW's stored data": a name is never guessed. Only the display name and the
login are returned, never the e-mail address (it is usually the login). Everything is looked up inside one environment. At most 200 ids are
looked up per diff; the rest are counted.

Standard library only.
"""
import json
import re

import audit_store

MAX_IDS = 200
ID_RE = re.compile(r"^00[ug][A-Za-z0-9]{15,30}$")
_EMBEDDED = re.compile(r"(?<![A-Za-z0-9])00[ug][A-Za-z0-9]{17}(?![A-Za-z0-9])")
KIND_DIRECTORY, KIND_ADMINS = "okta_directory", "okta_admins"
NOT_STORED = "Name not in OCW's stored data"
MISSING_USER = "user no longer exists in Okta"
MISSING_GROUP = "group no longer exists in Okta"


def _text(value, limit=200):
    return value[:limit] if isinstance(value, str) and value.strip() else None


def collect_ids(*values, ordered=False):
    """The Okta user and group ids found anywhere in the JSON-like values (strings only): sorted, or in the order they first appear when `ordered`."""
    found = {}
    stack = list(reversed(values))
    while stack:
        v = stack.pop()
        if isinstance(v, str):
            if len(v) <= 40:
                if ID_RE.match(v):
                    found.setdefault(v, None)
            else:               # a long value that was cut for display is JSON text: the ids inside it
                for i in _EMBEDDED.findall(v):
                    found.setdefault(i, None)
        elif isinstance(v, dict):
            stack.extend(reversed(list(v.values())))
        elif isinstance(v, (list, tuple)):
            stack.extend(reversed(list(v)))
    return list(found) if ordered else sorted(found)


def _full_name(first, last):
    return " ".join(p for p in (_text(first, 100), _text(last, 100)) if p) or None


def _person(obj, source, captured_at):
    """The display facts of a stored user object: name, login, Okta's status, and whether Okta no longer has them (`missing`)."""
    if obj.get("missing"):
        return {"kind": "user", "missing": True, "name": None, "login": None, "okta_status": None, "source": source, "as_of": captured_at}
    name = _full_name(obj.get("first_name"), obj.get("last_name"))
    login = _text(obj.get("login"))
    if not (name or login):
        return None
    status = _text(obj.get("status"), 40)
    return {"kind": "user", "missing": False, "name": name, "login": login, "okta_status": status.upper() if status else None,
            "source": source, "as_of": captured_at, "details_as_of": captured_at}


def _group(obj, captured_at):
    if obj.get("missing"):
        return {"kind": "group", "missing": True, "name": None, "login": None, "okta_status": None, "source": "directory", "as_of": captured_at}
    name = _text(obj.get("name"))
    return {"kind": "group", "missing": False, "name": name, "login": None, "okta_status": None, "source": "directory", "as_of": captured_at,
            "details_as_of": captured_at} if name else None


def _snapshot_at(conn, environment_id, kind, as_of):
    sql = "SELECT snapshot_id, captured_at FROM config_snapshots WHERE environment_id = ? AND kind = ? AND status = 'ok'"
    params = [environment_id, kind]
    if as_of:
        sql += " AND captured_at <= ?"
        params.append(as_of)
    row = conn.execute(sql + " ORDER BY captured_at DESC, snapshot_id DESC LIMIT 1", params).fetchone()
    return (row["snapshot_id"], row["captured_at"]) if row else None


def _items(conn, environment_id, snapshot_id, keys):
    out = {}
    keys = list(keys)
    for i in range(0, len(keys), 100):
        chunk = keys[i:i + 100]
        for r in conn.execute(f"SELECT item_key, json FROM config_snapshot_items WHERE snapshot_id = ? AND environment_id = ? AND item_key IN ({','.join('?' for _ in chunk)})",
                              (snapshot_id, environment_id, *chunk)):
            try:
                obj = json.loads(r["json"])
            except ValueError:
                continue
            if isinstance(obj, dict):
                out[r["item_key"]] = obj
    return out


def detail_from_sealed(items):
    """{id: person} from sealed items the diff has already read: the direct users of an app assignment carry login and names (first 100)."""
    out = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        for u in item.get("direct_users") or []:
            if isinstance(u, dict) and isinstance(u.get("id"), str) and ID_RE.match(u["id"]):
                p = _person(u, "assignments", None)
                if p:
                    out[u["id"]] = p
    return out


def resolve(environment_id, ids, as_of=None, sealed_items=()):
    """({id: {kind, name, login, missing, source, as_of, later_than_version}}, {"total": n, "looked_up": m}) for the ids that can be named.
    `as_of` is the version's own time (an ISO text); `sealed_items` are sealed items already read."""
    ids = [i for i in ids if isinstance(i, str) and ID_RE.match(i)]
    total = len(ids)
    ids = ids[:MAX_IDS]
    conn = audit_store._get_connection()
    found = {}
    user_keys = [f"user:{i}" for i in ids if i.startswith("00u")]
    group_keys = [f"group:{i}" for i in ids if i.startswith("00g")]
    keys = user_keys + group_keys
    for label, snap in (("own", _snapshot_at(conn, environment_id, KIND_DIRECTORY, as_of) if as_of else None),
                        ("newest", _snapshot_at(conn, environment_id, KIND_DIRECTORY, None))):
        if not snap or not (set(keys) - {f"user:{i}" if i.startswith("00u") else f"group:{i}" for i in found}):
            continue
        sid, captured = snap
        later = bool(as_of) and label == "newest" and captured > as_of
        rows = _items(conn, environment_id, sid, [k for k in keys if k.split(":", 1)[1] not in found])
        for key, obj in rows.items():
            i = key.split(":", 1)[1]
            p = _group(obj, captured) if key.startswith("group:") else _person(obj, "directory", captured)
            if p:
                found[i] = dict(p, later_than_version=later)
    _recover_deleted(conn, environment_id, found)
    left = [i for i in ids if i.startswith("00u") and (i not in found or found[i]["missing"] and not found[i].get("name") and not found[i].get("login"))]
    if left:
        from_sealed = detail_from_sealed(sealed_items)
        for i in list(left):
            if i in from_sealed:
                found[i] = _keep_gone(found.get(i), dict(from_sealed[i], later_than_version=False))
        left = [i for i in left if i not in found or found[i]["missing"] and not found[i].get("name") and not found[i].get("login")]
    if left:
        snap = _snapshot_at(conn, environment_id, KIND_ADMINS, None)
        if snap:
            rows = _items(conn, environment_id, snap[0], [f"user:{i}" for i in left])
            for key, obj in rows.items():
                p = _person(obj, "admins", snap[1])
                if p and not p["missing"]:
                    i = key.split(":", 1)[1]
                    found[i] = _keep_gone(found.get(i), dict(p, later_than_version=bool(as_of) and snap[1] > as_of))
    for i in list(found):
        p = found[i]
        if p["missing"] and not (p.get("name") or p.get("login")):
            del found[i]                    # Okta no longer has it and no stored snapshot ever held its details: the id alone, never a guess
        else:
            p["notation"] = notation_of(p)
    return found, {"total": total, "looked_up": len(ids)}


HISTORY_SNAPSHOTS = 60


def _keep_gone(previous, named):
    """A user the newest directory snapshot says Okta no longer has, named from another source: still gone, with the date that snapshot shows
    and the date of the details (a deleted user must never look active)."""
    if previous and previous.get("missing"):
        named = dict(named, missing=True, missing_since=previous.get("missing_since") or previous.get("as_of"))
        named["details_as_of"] = named.get("details_as_of") or named.get("as_of")
    return named


def _recover_deleted(conn, environment_id, found):
    """An id the newest snapshot says is gone (`missing`): look through the OLDER directory snapshots of this environment for one that
    held its details, and for the first snapshot in which it was missing. Only dates the snapshots show; a deletion date is never worked out between snapshots."""
    gone = {i: p for i, p in found.items() if p["missing"] and p.get("source") == "directory"}
    if not gone:
        return
    key = lambda i: ("group:" if i.startswith("00g") else "user:") + i      # noqa: E731
    newest = max(p["as_of"] for p in gone.values())
    snaps = conn.execute("SELECT snapshot_id, captured_at FROM config_snapshots WHERE environment_id = ? AND kind = ? AND status = 'ok' AND captured_at <= ? "
                         "ORDER BY captured_at DESC, snapshot_id DESC LIMIT ?", (environment_id, KIND_DIRECTORY, newest, HISTORY_SNAPSHOTS)).fetchall()
    since = {i: p["as_of"] for i, p in gone.items()}              # the oldest snapshot seen so far in which it is missing
    todo = set(gone)
    for snap in snaps:
        if not todo:
            break
        rows = _items(conn, environment_id, snap["snapshot_id"], [key(i) for i in todo])
        for i in sorted(todo):
            if snap["captured_at"] >= gone[i]["as_of"]:
                continue                                          # the snapshot that said "missing", or a newer one
            obj = rows.get(key(i))
            if obj is None:
                continue
            p = _group(obj, snap["captured_at"]) if i.startswith("00g") else _person(obj, "directory", snap["captured_at"])
            if p is None:
                continue
            if p["missing"]:
                since[i] = snap["captured_at"]
                continue
            found[i] = dict(p, missing=True, missing_since=since[i], later_than_version=gone[i].get("later_than_version", False))
            todo.discard(i)


def _day(iso):
    from server import platform_support
    try:
        return platform_support.long_date(__import__("datetime").date.fromisoformat(str(iso)[:10]))
    except (ValueError, TypeError):
        return str(iso or "")[:10]


def notation_of(p):
    """The neutral note beside a person or group Okta has deactivated or no longer has; None for an ordinary one."""
    if p.get("missing") and p.get("missing_since"):
        if p.get("details_as_of"):
            return "Not in Okta on %s (last seen %s). Details from %s." % (_day(p["missing_since"]), _day(p["details_as_of"]), _day(p["details_as_of"]))
        return "Not in Okta on %s." % _day(p["missing_since"])
    if p.get("okta_status") == "DEPROVISIONED":
        return "Deactivated in Okta (as of %s)" % _day(p.get("details_as_of") or p.get("as_of"))
    return None


def label_of(p):
    """The words for one resolved person or group (no id, no e-mail): "Display Name (login)", "login", "Group Name"."""
    if p["kind"] == "group":
        return p["name"]
    if p["name"] and p["login"] and p["name"].lower() != p["login"].lower():
        return "%s (%s)" % (p["name"], p["login"])
    return p["name"] or p["login"]
