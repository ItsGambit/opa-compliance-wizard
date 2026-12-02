"""Active Directory account changes seen by OPA (5.55.0).

Okta's System Log records nothing when an Active Directory account that OPA manages is disabled, moved out of every
assignment rule's scope, deleted or re-created: OPA just drops the account object and, when the account comes back,
creates a NEW object (new id, history reset, manual user match lost). The only record is the list itself, so this module
reads `GET /v1/teams/{team}/all_active_directory_accounts` on every refresh, stores it as a chained snapshot (the same
sealed store the Okta admin and inventory snapshots use) and derives the changes by comparing two consecutive snapshots.

What is and is not claimed (the report says the same):
  * A change is reported as "seen between snapshot A and snapshot B". The exact time is not known and the cause (disabled,
    out of scope, deleted) is not known: OPA does not say, and the domain controller is not read. Only what the OPA list
    shows is stated.
  * An account that changed and changed back between two snapshots is not seen. Detection is as frequent as the refresh.
  * A snapshot is only compared to the previous snapshot that READ the list successfully. A refused or failed read is
    stored (so "could not read" is evidence) but never compared as if the list had been empty.

Privacy: a snapshot item keeps the identifying and state fields below. It never keeps a password, a verification secret
or any credential; the OPA list does not return those, and only the allow-listed fields are copied anyway."""
import audit_store

KIND = "ad_accounts"
SOURCE_ENDPOINT = "/v1/teams/{team}/all_active_directory_accounts"

# Copied from the OPA list item. Anything else is dropped (an allow-list, so a new field can never leak a secret in).
_FIELDS = (
    "id", "account_name", "account_type", "match_status", "distinguished_name", "upn", "sid", "sam_account_name",
    "display_name", "email", "account_status_detail", "brought_under_management_at", "last_rotation_at",
)
_REFS = ("resource_group", "project", "domain", "matched_user")

# Fields whose change on the SAME object id is worth a row. (last_rotation_at is deliberately absent: it changes on every
# rotation and would bury everything else.)
_CHANGE_FIELDS = ("match_status", "matched_user", "distinguished_name", "account_status_detail", "project", "resource_group", "account_type", "sid")

CHANGE_LABELS = {
    "removed": "Removed from OPA",
    "recreated": "Re-created as a new object",
    "added": "New in OPA",
    "match_lost": "Manual user match lost",
    "rotation_failing": "Rotation failing",
    "changed": "Changed",
}
SEVERITY = {"removed": "high", "recreated": "high", "match_lost": "high", "rotation_failing": "high", "changed": "info", "added": "info"}

MAX_ITEMS = 50000


def _ref(value):
    """A {id, name, type} reference reduced to those three keys; None stays None."""
    if not isinstance(value, dict):
        return None
    return {k: value.get(k) for k in ("id", "name", "type") if value.get(k) is not None} or None


def clean_account(raw):
    """The allow-listed, stable view of one OPA AD account. Raises ValueError for an item with no id."""
    if not isinstance(raw, dict) or not isinstance(raw.get("id"), str) or not raw["id"]:
        raise ValueError("an Active Directory account in the OPA list has no id")
    out = {k: raw.get(k) for k in _FIELDS}
    for k in _REFS:
        out[k] = _ref(raw.get(k))
    return out


def capture_ad_accounts(opa_client):
    """Reads the OPA list once. Returns {"items": [(key, object)], "status": "ok"|"refused"|"error", "source_endpoint", "meta"}.
    Never raises for an HTTP failure: a refusal or an outage is a result that is stored, not an internal error."""
    import create_secret_folders as engine
    endpoint = SOURCE_ENDPOINT.format(team=opa_client.team_name)
    try:
        raw = opa_client.list_all_active_directory_accounts()
    except engine.OpaApiError as exc:
        refused = exc.status in (401, 403)
        return {"items": [], "status": "refused" if refused else "error", "source_endpoint": endpoint,
                "meta": {"error_code": exc.status, "reason": "refused" if refused else "unavailable"}}
    items, skipped = [], 0
    seen = set()
    for entry in raw[:MAX_ITEMS]:
        try:
            acct = clean_account(entry)
        except ValueError:
            skipped += 1
            continue
        if acct["id"] in seen:
            skipped += 1
            continue
        seen.add(acct["id"])
        items.append((f"ad_account:{acct['id']}", acct))
    meta = {"accounts": len(items)}
    if skipped:
        meta["skipped"] = skipped
    if len(raw) > MAX_ITEMS:
        meta["truncated"] = len(raw) - MAX_ITEMS
    return {"items": items, "status": "ok", "source_endpoint": endpoint, "meta": meta}


def capture_and_store(environment_id, opa_client, captured_at=None):
    result = capture_ad_accounts(opa_client)
    return audit_store.record_config_snapshot(
        environment_id, KIND, result["items"], status=result["status"], source_endpoint=result["source_endpoint"],
        meta=result["meta"], captured_at=captured_at)


def _ident(acct):
    """The lower-cased names an account is known by outside OPA: its UPN and its sAMAccountName. A re-created account has
    the same ones and a different OPA id (and, for a delete/re-create, a different SID)."""
    out = set()
    for key in ("upn", "sam_account_name"):
        value = acct.get(key)
        if isinstance(value, str) and value.strip():
            out.add(value.strip().lower())
    return out


def _label(acct):
    return acct.get("upn") or acct.get("account_name") or acct.get("sam_account_name") or acct.get("id")


def _brief(acct):
    return {k: acct.get(k) for k in ("id", "upn", "sam_account_name", "sid", "distinguished_name", "match_status",
                                      "account_status_detail", "brought_under_management_at")} | {
        "matched_user": acct.get("matched_user"), "project": acct.get("project"), "domain": acct.get("domain")}


def compare(older_items, newer_items):
    """The changes between two lists of account objects ({id: object}). Returns a list of change dicts, most serious first.

    removed    an object in the older list is absent from the newer, and no account of the same UPN / sAMAccountName is new.
    recreated  an object vanished and an account with the same UPN or sAMAccountName is new under a different OPA id. Whether
               the SID changed is stated (a delete and re-create changes it; a disable then re-enable does not).
    added      an object is new and no vanished account has its name.
    match_lost the same object's manual match to an OPA user was removed or changed.
    changed    the same object's DN, project, resource group, status or SID changed.
    rotation_failing  an account whose rotation status is ROTATION_FAILED (reported once, when it first appears or first
               turns that way, not on every comparison)."""
    older = {k: v for k, v in older_items.items()}
    newer = {k: v for k, v in newer_items.items()}
    gone = {k: older[k] for k in older.keys() - newer.keys()}
    new = {k: newer[k] for k in newer.keys() - older.keys()}
    changes = []

    new_by_name = {}
    for k, acct in new.items():
        for name in _ident(acct):
            new_by_name.setdefault(name, []).append(k)
    paired_new = set()
    for k, old in sorted(gone.items(), key=lambda kv: str(_label(kv[1]))):
        matches = []
        for name in _ident(old):
            for cand in new_by_name.get(name, []):
                if cand not in paired_new and cand not in matches:
                    matches.append(cand)
        if matches:
            cand = matches[0]
            paired_new.add(cand)
            fresh = new[cand]
            old_user, new_user = old.get("matched_user"), fresh.get("matched_user")
            changes.append({
                "type": "recreated", "account": _label(fresh), "old": _brief(old), "new": _brief(fresh),
                "sid_changed": bool(old.get("sid") and fresh.get("sid") and old["sid"] != fresh["sid"]),
                "match_lost": bool(old_user and not new_user),
                "detail": "The account left OPA's list and an account with the same name came back under a new OPA id. The old "
                          "object, its rotation history and its manual match are not carried over.",
            })
        else:
            changes.append({"type": "removed", "account": _label(old), "old": _brief(old), "new": None,
                            "detail": "The account is no longer in OPA's list. OPA does not say why; typical causes are the account "
                                      "being disabled or deleted in Active Directory, or leaving the OU scope of every assignment rule."})
    for k, acct in sorted(new.items(), key=lambda kv: str(_label(kv[1]))):
        if k in paired_new:
            continue
        changes.append({"type": "added", "account": _label(acct), "old": None, "new": _brief(acct),
                        "detail": "A new account object appeared in OPA's list."})

    for k in sorted(older.keys() & newer.keys()):
        before, after = older[k], newer[k]
        fields = [f for f in _CHANGE_FIELDS if before.get(f) != after.get(f)]
        if not fields:
            continue
        if "matched_user" in fields or "match_status" in fields:
            lost = bool(before.get("matched_user")) and not after.get("matched_user")
            if lost or (before.get("match_status") != after.get("match_status")):
                changes.append({"type": "match_lost" if lost else "changed", "account": _label(after), "old": _brief(before), "new": _brief(after),
                                "fields": fields, "detail": "The manual match between this account and an OPA user changed."})
                fields = [f for f in fields if f not in ("matched_user", "match_status")]
        if fields:
            changes.append({"type": "changed", "account": _label(after), "old": _brief(before), "new": _brief(after), "fields": fields,
                            "detail": "The account object kept its OPA id and changed: " + ", ".join(fields) + "."})
        if before.get("account_status_detail") != "ROTATION_FAILED" and after.get("account_status_detail") == "ROTATION_FAILED":
            changes.append({"type": "rotation_failing", "account": _label(after), "old": _brief(before), "new": _brief(after),
                            "detail": "OPA reports the account's password rotation as failed."})
    for item in list(changes):
        if item["type"] in ("recreated", "added") and (item.get("new") or {}).get("account_status_detail") == "ROTATION_FAILED":
            changes.append({"type": "rotation_failing", "account": item["account"], "old": item.get("old"), "new": item["new"],
                            "detail": "OPA reports the (new) account's password rotation as failed."})
    order = {"recreated": 0, "removed": 1, "match_lost": 2, "rotation_failing": 3, "changed": 4, "added": 5}
    changes.sort(key=lambda c: (order.get(c["type"], 9), str(c["account"])))
    for c in changes:
        c["label"] = CHANGE_LABELS[c["type"]]
        c["severity"] = SEVERITY[c["type"]]
    return changes


def _readable(snap):
    return snap is not None and snap["status"] == "ok"


def _objects(snap):
    return {i["key"]: i["object"] for i in snap["items"]}


def build_report(environment_id, as_of=None, limit_pairs=200):
    """The AD account changes report, computed from stored snapshots only (never a live call): every consecutive pair of
    READABLE snapshots up to `as_of`, newest pair first, each with the changes seen in it.

    state: never_captured | ok.   "coverage" says how many snapshots, the span, and the longest gap between two readable
    ones, so a reader can see how long a change could have gone unseen."""
    snaps = [s for s in audit_store.list_config_snapshots(environment_id, kind=KIND, limit=1000)]
    if as_of:
        cutoff = audit_store.normalize_window(None, as_of)[1]
        snaps = [s for s in snaps if s["captured_at"] <= cutoff]
    snaps.sort(key=lambda s: (s["captured_at"], s["snapshot_id"]))
    if not snaps:
        return {"state": "never_captured", "message": "No snapshot of the Active Directory accounts has been recorded yet. Select Refresh to record the first one; changes are shown from the second snapshot on.",
                "snapshots": 0, "pairs": [], "changes": [], "coverage": None, "latest": None, "summary": _summary([])}
    readable = [s for s in snaps if _readable(s)]
    unreadable = [s for s in snaps if not _readable(s)]
    pairs, all_changes = [], []
    gaps = []
    missing = {}  # lower-cased UPN / sAMAccountName -> the removal that made it go missing (carried across snapshot pairs)
    for older, newer in zip(readable, readable[1:]):
        full_old = audit_store.get_config_snapshot(environment_id, older["snapshot_id"])
        full_new = audit_store.get_config_snapshot(environment_id, newer["snapshot_id"])
        found = compare(_objects(full_old), _objects(full_new))
        window = {"from": older["captured_at"], "to": newer["captured_at"], "older_snapshot": older["snapshot_id"], "newer_snapshot": newer["snapshot_id"]}
        gaps.append((older["captured_at"], newer["captured_at"]))
        for c in found:
            c["seen_between"] = window
            if c["type"] == "removed":
                entry = {"old": c["old"], "window": window, "item": c, "found": found}
                for name in _ident(c["old"]):
                    missing.setdefault(name, []).append(entry)  # several objects can share one name: keep every removal
            elif c["type"] == "added":
                # With a refresh between the removal and the return, the two halves land in different pairs. An account that
                # appears under a name that went missing earlier IS the re-creation: link them, and say when each half was seen.
                # The most recent removal under that name is the one this return answers.
                hit = next((missing[n][-1] for n in sorted(_ident(c["new"])) if missing.get(n)), None)
                if hit:
                    old_user, new_user = hit["old"].get("matched_user"), c["new"].get("matched_user")
                    c.update({
                        "type": "recreated", "old": hit["old"], "removal_seen_between": hit["window"],
                        "sid_changed": bool(hit["old"].get("sid") and c["new"].get("sid") and hit["old"]["sid"] != c["new"]["sid"]),
                        "match_lost": bool(old_user and not new_user), "label": CHANGE_LABELS["recreated"], "severity": SEVERITY["recreated"],
                        "detail": "The account left OPA's list earlier and an account with the same name has now come back under a new OPA id. "
                                  "The old object, its rotation history and its manual match are not carried over."})
                    # One account, one row: the earlier "removed" row is folded into this re-creation (it is still reported, as
                    # removal_seen_between), so the account is shown and counted once. A removal from this same pair cannot be
                    # taken out of the list being walked; compare() already merges that case.
                    if hit["found"] is not found:
                        for lst in (hit["found"], all_changes):
                            for i, item in enumerate(lst):
                                if item is hit["item"]:
                                    del lst[i]
                                    break
                    for name in list(missing):
                        missing[name] = [m for m in missing[name] if m is not hit]
                        if not missing[name]:
                            del missing[name]
        for c in found:
            if c["type"] == "recreated" and "removal_seen_between" not in c:
                c["removal_seen_between"] = window  # removed and back inside one pair: both halves were seen in this window
        pairs.append({**window, "changes": found})
        all_changes.extend(found)
    pairs.reverse()
    all_changes.sort(key=lambda c: c["seen_between"]["to"], reverse=True)
    latest = readable[-1] if readable else None
    return {
        "state": "ok",
        "message": None if len(readable) >= 2 else "Only one readable snapshot exists so far; changes are shown from the second snapshot on.",
        "snapshots": len(snaps), "readable": len(readable), "unreadable": [{"snapshot_id": s["snapshot_id"], "captured_at": s["captured_at"], "status": s["status"],
                                                                         "error_code": (s.get("meta") or {}).get("error_code")} for s in unreadable[-20:]],
        "pairs": pairs[:limit_pairs], "changes": all_changes[: limit_pairs * 20],
        "coverage": {"first": snaps[0]["captured_at"], "last": snaps[-1]["captured_at"], "longest_gap_hours": _longest_gap_hours(gaps)},
        "latest": {"snapshot_id": latest["snapshot_id"], "captured_at": latest["captured_at"], "accounts": latest["item_count"]} if latest else None,
        "summary": _summary(all_changes),
        "still_missing": sorted({m["old"]["upn"] or m["old"]["sam_account_name"] or m["old"]["id"] for ms in missing.values() for m in ms}),
    }


def _longest_gap_hours(gaps):
    from datetime import datetime
    best = 0.0
    for a, b in gaps:
        try:
            delta = datetime.fromisoformat(b.replace("Z", "+00:00")) - datetime.fromisoformat(a.replace("Z", "+00:00"))
        except ValueError:
            continue
        best = max(best, delta.total_seconds() / 3600)
    return round(best, 1) if gaps else None


def _summary(changes):
    out = {k: 0 for k in CHANGE_LABELS}
    for c in changes:
        out[c["type"]] += 1
    out["total"] = len(changes)
    return out


# -- the automatic capture ---------------------------------------------------------------------------------------------
from datetime import datetime, timedelta, timezone  # noqa: E402

MIN_INTERVAL = timedelta(minutes=50)  # an hourly refresh is not held back; a rapid second press is


def capture_if_due(environment_id, opa_client, now=None):
    """The scheduled capture: skipped when a snapshot was recorded in the last MIN_INTERVAL (a busy Refresh button cannot add a
    snapshot, a manifest and an audit row every few seconds). A manual refresh is never held back (use capture_and_store).
    Returns the snapshot or None."""
    now = now or datetime.now(timezone.utc)
    last = audit_store.list_config_snapshots(environment_id, kind=KIND, limit=1)
    if last:
        taken = audit_store._canonical_published(last[0]["captured_at"])
        if taken and taken > audit_store._iso_ms(now - MIN_INTERVAL):
            return None
    return capture_and_store(environment_id, opa_client, captured_at=audit_store._iso_ms(now))
