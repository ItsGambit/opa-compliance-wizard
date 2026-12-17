"""5.71.0: Change history inside an evidence package (spec section 7.3).

Four files under change-history/ (never under controls/, so the checking program's report-file checks do not see them):
README.txt, changes.csv, events.csv and summary.json. They are an INDEX built from the sealed configuration snapshots kept on the server; the
snapshots are not in the package. Every text and field comes from change_history_read (the screen's own functions and constants), never a copy:
`read_state_text` for the read-state sentences (variant "file"), `_attribute` for the events, positions and counts, `csv_row` and `CSV_COLUMNS`
for the first ten columns, and the export notes for the margin text.

Selection: every Change history version (not marker rows) of the environment whose `seen_at` falls on a day of the package period, for every object
kind Change history covers, no cap, ordered by `seen_at`, then object id. Counts are recomputed from the events that are in the package's own
snapshot, so a sync that commits during a build cannot make the files name an event the package does not hold."""
import json
import tempfile

import audit_store
import change_history as ch
import change_history_read as rd
import evidence_core as core

BATCH = 200
EXTRA_COLUMNS = ("Version id", "Snapshot id", "Snapshot sha256", "System Log read state", "Read until (UTC)", "Events in window", "Events in margin",
                 "Events counted under another change")
CHANGES_COLUMNS = tuple(rd.CSV_COLUMNS) + EXTRA_COLUMNS
EVENTS_COLUMNS = ("Version id", "event_uuid", "Event type", "Published (UTC)", "Actor", "Position", "Belongs to version")
SELECTION_SENTENCE = ("Changes seen in period: every Change history version whose \"seen by\" time falls on a day of the package period, for every kind of object "
                      "Change history covers. There is no cap in a package. Rows are ordered by the time they were seen, then by object id.")
CAP_RULE = "none in a package"
FOUR = "These files are an index built from sealed configuration snapshots kept on the server."   # the first words of limit 1 (also in the catalogue)


# The screen's wording of limits 1, 2 and 5 (spec 7.3.3 gives the package wording, which the catalogue holds; limit 4 already has a screen wording in the
# catalogue). The groupings view and its exports are not a file or a package, so they use these, chosen by `screen_limits`.
SCREEN_LIMITS = {
    0: ("Change history is an index built from sealed configuration snapshots kept on the server. An evidence package does not include the snapshots, "
        "and its checking program does not check the changes against them."),
    1: ("A change is dated 'seen between A and B'. B is the time of the sealed snapshot that first showed the new state. A is the last earlier read that showed "
        "the old state; where the window basis is 'read', A comes from OCW's own log of reads, which is not sealed. The index does not show the moment of the change."),
    4: "The index does not say who made a change. It lists System Log events that name the object.",
}


def screen_limits(limits):
    """The catalogue's Change history limits with limits 1, 2 and 5 in their screen wording (the other three read the same on screen and in a package)."""
    return [SCREEN_LIMITS.get(i, x) for i, x in enumerate(limits)]


# The two notes above are the screen export's own words, which name the fields of that JSON export. In these files the same facts have other names.
FIELD_MAP = ("In these files: events_total is the column 'Events in window', events_margin_total is 'Events in margin', system_log_coverage is "
             "'System Log read state', and events_nearby are the rows of events.csv whose Position is margin_before or margin_after.")


def _limits():
    """The six limits (the catalogue's text), with the package variant of limit 4 filled in by the caller."""
    ev = [e for e in audit_store.load_control_catalogue()["framework_evidence"] if e["source"] == "change_history"][0]
    return list(ev["limits"][:6])


def _select(environment_id, period):
    """Pages of version rows (dicts like change_history_read._row_dict) seen in the period, in seen_at, object id, version id order."""
    conn = audit_store._get_connection()
    last = None
    while True:
        sql = ("SELECT v.*, o.name FROM history_versions v LEFT JOIN history_objects o ON o.environment_id = v.environment_id AND o.object_type = v.object_type "
               "AND o.object_id = v.object_id WHERE v.environment_id = ? AND v.is_marker = 0 AND v.seen_at >= ? AND v.seen_at < ?")
        args = [environment_id, period.start_ts, period.end_ts]
        if last:
            sql += " AND (v.seen_at, v.object_id, v.version_id) > (?, ?, ?)"
            args += list(last)
        rows = conn.execute(sql + " ORDER BY v.seen_at, v.object_id, v.version_id LIMIT ?", (*args, BATCH)).fetchall()
        if not rows:
            return
        page = []
        for r in rows:
            d = rd._row_dict(r)
            d["_snapshot_id"] = r["snapshot_id"]
            page.append(d)
        yield page
        last = (rows[-1]["seen_at"], rows[-1]["object_id"], rows[-1]["version_id"])
        if len(rows) < BATCH:
            return


def _event_in_snapshot(snap, uuid):
    return snap._conn.execute("SELECT 1 FROM events WHERE environment_id = ? AND uuid = ? LIMIT 1", (snap.environment_id, uuid)).fetchone() is not None


def _recount(row, period, snap, cache):
    """Drops the events that fall inside the period but are not in the snapshot (a sync committed after it opened) and recounts the row's three
    counts from what is left. The row's own `events` list holds every attributed event (no per-row cap in a package)."""
    kept = []
    for e in row["events"]:
        if period.start_ts <= e["published"] < period.end_ts:
            ok = cache.get(e["uuid"])
            if ok is None:
                ok = cache[e["uuid"]] = _event_in_snapshot(snap, e["uuid"])
            if not ok:
                continue
        kept.append(e)
    row["events"] = kept
    row["events_total"] = sum(1 for e in kept if e["position"] == "in_window" and "belongs_to" not in e)
    row["events_margin_total"] = sum(1 for e in kept if e["position"] != "in_window" and "belongs_to" not in e)
    row["events_elsewhere_total"] = sum(1 for e in kept if "belongs_to" in e)


def _state_counts(environment_id):
    conn = audit_store._get_connection()
    pruned = {r["object_type"]: (r["p"] or 0, r["k"] or 0) for r in conn.execute(
        "SELECT object_type, SUM(versions_pruned) AS p, SUM(versions_pruned > 0) AS k FROM history_objects WHERE environment_id = ? GROUP BY object_type", (environment_id,))}
    return pruned


class Files:
    """The four files' content, ready to be written. changes_fp and events_fp are binary file objects positioned at 0 (the caller closes them)."""

    def __init__(self):
        self.changes_fp = tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024)
        self.events_fp = tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024)
        self.summary = {}
        self.readme = ""
        self.changes = 0
        self.events = 0

    def close(self):
        for fp in (self.changes_fp, self.events_fp):
            try:
                fp.close()
            except Exception:
                pass


def collect(environment_id, period, snap, built_at):
    """Reads the selection and returns Files. `snap` is the package's evidence_core Snapshot (its events are the ones the files can name)."""
    files = Files()
    try:
        cw, ew = core.CsvWriter(files.changes_fp, CHANGES_COLUMNS), core.CsvWriter(files.events_fp, EVENTS_COLUMNS)
        by_kind, by_change, by_state, capped_any = {}, {}, {}, False
        # A package never leaves events out. `uncapped` reads every event of each window, in pages; if a cap were ever reached anyway the build stops with a
        # named error (CapReached from the failsafe, or the check below) and no file is written.
        snapshots = {}
        event_cache = {}
        for page in _select(environment_id, period):
            capped_any = rd._attribute(environment_id, page, per_row=None, variant="file", uncapped=True) or capped_any
            if capped_any:
                raise rd.CapReached("Change history reached a cap while it was read for this package; the package was not built.")
            for r in page:
                _recount(r, period, snap, event_cache)
                cov = r.get("coverage") or {"state": "unknown", "read_until": None}
                state = cov["state"]
                evidence = rd._snapshot_evidence(environment_id, r["_snapshot_id"], snapshots) or {}
                cw.write_row(rd.csv_row(r) + [r["version_id"], evidence.get("snapshot_id", ""), evidence.get("snapshot_sha256", ""), state, cov.get("read_until") or "",
                                              r["events_total"], r["events_margin_total"], r["events_elsewhere_total"]])
                files.changes += 1
                by_kind[r["object_label"]] = by_kind.get(r["object_label"], 0) + 1
                by_change[r["change"]] = by_change.get(r["change"], 0) + 1
                by_state[state] = by_state.get(state, 0) + 1
                for e in sorted(r["events"], key=lambda x: (x["published"], x["uuid"])):
                    ew.write_row([r["version_id"], e["uuid"], e["event_type"], e["published"], e.get("actor_login") or e.get("actor") or "", e["position"],
                                  (e.get("belongs_to") or {}).get("version_id", "")])
                    files.events += 1
        cw.flush()
        ew.flush()
        files.changes_fp.seek(0)
        files.events_fp.seek(0)
        settings = ch.get_settings(environment_id)
        pruned = _state_counts(environment_id)
        p_total = sum(v[0] for v in pruned.values())
        k_total = sum(v[1] for v in pruned.values())
        files.summary = {
            "changes": files.changes, "attributed_events": files.events, "by_kind": by_kind, "by_change": by_change, "by_system_log_read_state": by_state,
            "versions_kept_setting": settings["versions_kept"], "versions_pruned": {ch.OBJECT_TYPES.get(k, k): v[0] for k, v in sorted(pruned.items())},
            "objects_with_pruned_versions": k_total, "object_kinds_covered": sorted(ch.OBJECT_TYPES.values()), "curated_since": settings.get("curated_since"),
            "cap_rule": CAP_RULE, "events_capped_in_a_read": False, "built_at": built_at,
            "period": period.as_dict(), "selection": SELECTION_SENTENCE,
        }
        files.readme = readme_text(files.summary, p_total, k_total, settings["versions_kept"], period)
        return files
    except BaseException:
        files.close()
        raise


def readme_text(summary, pruned_total, pruned_objects, versions_kept, period):
    limits = _limits()
    limits[3] = (f"OCW keeps {versions_kept} states per object. {pruned_total:,} older changes of {pruned_objects:,} objects had been removed from the index "
                 "when this package was built and are not listed.")
    lines = [
        "CHANGE HISTORY IN THIS PACKAGE", "=" * 30, "",
        "Change history is OCW's record of what Okta policies, device assurance policies and apps looked like before and after a change OCW saw between two "
        "of its reads. It is kept as an index over sealed configuration snapshots.", "",
        SELECTION_SENTENCE, f"Period: {period.start.isoformat()} to {period.end.isoformat()} (UTC, both days included).",
        f"Changes in this package: {summary['changes']:,}. Events named: {summary['attributed_events']:,}.", "", "LIMITS", ""]
    lines += [f"{i}. {x}" for i, x in enumerate(limits, 1)]
    lines += ["", "HOW EVENTS ARE ATTACHED", "",
              "Every System Log event of the supported types that names a change's object inside the change's window, or up to 5 minutes outside it, is listed in "
              "events.csv. None is left out: this package has no cap, and a build that reached a limit would have stopped instead of leaving events out.", "",
              rd.EXPORT_EVENTS_NOTE.strip(), "", rd.EXPORT_COVERAGE_NOTE.strip(), "",
              FIELD_MAP, "",
              "An event in a margin that falls outside this package's period is named in events.csv but is not in events.ndjson.", "",
              "READ STATES", "", rd.read_state_text("not_read", "<time>", "<time>", "file"), rd.read_state_text("partial", "<time>", "<time>", "file"), "",
              "FILES", "",
              "changes.csv: one row per change. The first ten columns are the ones of the Change history export in the application; the others are the version id, the sealed "
              "snapshot's id and SHA-256, the System Log read state (read, partial, not_read or unknown), the time the log had been read up to, and the counts of events in the window, "
              "in the margin and counted under another change.",
              "events.csv: one row per attributed event: the version id, the event's event_uuid, its type, the time Okta published it, the actor's login, its position "
              "(in_window, margin_before or margin_after) and, when it is counted under another change, that change's version id.",
              "summary.json: counts, the versions-kept setting, the versions removed from the index, the object kinds covered and the cap rule.", ""]
    return "\n".join(lines)


def summary_bytes(files):
    return json.dumps(files.summary, indent=1, sort_keys=True).encode("utf-8")


def count_changes(environment_id, period):
    """Changes seen in period: how many Change history versions (not markers) of the environment have a `seen_at` on a day of the period."""
    row = audit_store._get_connection().execute(
        "SELECT COUNT(*) FROM history_versions WHERE environment_id = ? AND is_marker = 0 AND seen_at >= ? AND seen_at < ?",
        (environment_id, period.start_ts, period.end_ts)).fetchone()
    return row[0]
