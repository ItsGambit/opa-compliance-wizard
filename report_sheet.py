"""5.71.0: the "How this report was produced" sheet.

One builder produces the sheet from an evidence_core snapshot, so the screen, the zip next to a report CSV, the Markdown export and the evidence
package cannot disagree. `framework=None` gives the framework-neutral sheet (the screen and the zip): it lists the mappings of all three
frameworks and carries the SOX scoping sentence next to the SOX identifiers. A framework id gives the package's sheet for that grouping.

The sheet states how a listing was selected and what the archive read. It does not state that the listing is complete (spec section 6, item 10).
Nothing here reads Okta or OPA; every number comes from the one snapshot it is handed.
"""
import json
from urllib.parse import quote
from datetime import datetime, timezone

import audit_store
import control_catalogue
import evidence_core as core

SOURCE_SENTENCE = "The Okta System Log of this environment's Okta org. OPA events reach it as pam.* event types."
STATEMENT = ("OCW states how this listing was selected and what the archive read. It does not state that the listing is complete. "
             "OCW is itself a system; your auditor decides whether to test it.")
CHAIN_SENTENCE = ("The chain is unkeyed. Checked against a chain head recorded elsewhere, it shows whether sealed records changed, not who changed them; "
                  "someone able to rewrite the whole archive can recompute it.")
NINETY_DAYS = "Okta returns only the last 90 days; for an older period this count cannot be repeated at the source."
NO_FILTER = "No other filter: every outcome, every actor, every target."
SCOPE_WORDS = {"curated": "Archive keeps: curated events", "everything": "Archive keeps: every event"}
SCOPE_DESCRIPTION = {
    "curated": "The event types OCW's reports and Change history use, sealed and never pruned. Other Okta events, such as sign-on to individual apps and account lockouts, are not kept.",
    "everything": "Every Okta System Log event is kept. Events outside the curated set are not sealed and can be pruned by retention.",
}
DISCLOSURE = ("Selection details",)


def scope_badge(scope):
    """{"kind", "text", "description"} for 'curated' or 'everything' (the ingestion-scope badge, spec 7.2)."""
    key = "everything" if scope in ("everything", "all") else "curated"
    return {"kind": key, "text": SCOPE_WORDS[key], "description": SCOPE_DESCRIPTION[key]}


def period_sentence(period):
    return f"Published between {period.start.isoformat()} 00:00:00.000 and {period.end.isoformat()} 23:59:59.999 UTC, both days included."


def utc_text(iso):
    """An archive timestamp as the screens show it: "2026-12-16 02:00:00 UTC"."""
    return iso.replace("T", " ")[:19] + " UTC"


def coverage_statement(covered, n_days, gap, before, after, data_as_of):
    """The coverage statement every place shows (review R2, design N1): the days read, then the days that are not in it, so the parts add up. Gap days is
    always stated; the days before the archive began and after the newest data only when there are some. One function, so the screens, the exports,
    the zip and the package say the same."""
    parts = [f"Days the archive read: {covered:,} of {n_days:,} days.", f"Gap days: {gap:,}."]
    if before:
        parts.append(f"Before the archive began: {before:,}.")
    if after:
        parts.append(f"After the newest data: {after:,}.")
    parts.append(f"Data as of {utc_text(data_as_of) if data_as_of else 'no successful sync recorded'}.")
    return " ".join(parts)


def count_text(n, what="rows"):
    return f"{n:,} {what}" if n != 1 else f"1 {what[:-1] if what.endswith('s') else what}"


def kept_since_lines(event_type, n, since, period_start_ts):
    """The per-type lines of spec 6.3: a count with its 'kept since' date, and the warning when the period begins before that date."""
    date = since[:10] if since else None
    lines = [f"{event_type}: {n:,} row{'' if n == 1 else 's'}. Kept since {date or 'the archive began'}."]
    if since and period_start_ts < since:
        lines.append(f"This period begins before this archive kept {event_type}. A zero or low count before {date} does not show that no such event happened.")
    return lines


def independent_count(types, period):
    """The System Log API query and the Admin Console search that repeat this count at the source."""
    flt = " or ".join(f'eventType eq "{t}"' for t in types)
    return {
        "api": (f"GET /api/v1/logs?since={period.start.isoformat()}T00:00:00.000Z&until={period.end.isoformat()}T23:59:59.999Z"
                f"&filter={quote(flt, safe='')}&sortOrder=ASCENDING&limit=1000"),
        "console": (f"Okta Admin Console, Reports, System Log: set the range to {period.start.isoformat()} 00:00 through {period.end.isoformat()} 23:59:59 UTC "
                    "and search for the same event types, one at a time or together."),
        "note": ("Results come in pages: follow the `next` link in the response's Link header until none is left, then count the events and compare the count with the total "
                 "above. Okta decides how a range is cut at the exact millisecond, so an event published at the very start or end of the range can fall on either "
                 "side. " + NINETY_DAYS),
    }


def _truncation(kind, shown, total, none_text=""):
    if kind == "no_file":
        return none_text
    if kind == "screen":
        if shown == total:
            return f"The table on screen shows all {total:,} rows."
        return f"The table on screen shows the newest {shown:,} of {total:,} rows. The CSV export holds all {total:,}."
    if shown == total:
        return f"This file holds all {total:,} rows."
    return f"This file holds the newest {shown:,} of {total:,} rows."


def _mappings(catalogue, report_key, framework):
    entry = catalogue["reports"][report_key]
    out = []
    for fid in ([framework] if framework else list(control_catalogue.FRAMEWORK_IDS)):
        fw = catalogue["frameworks"][fid]
        mapped = [m for m in entry["controls"] if m["framework"] == fid]
        nm = [n for n in entry.get("not_mapped", []) if n["framework"] == fid]
        out.append({
            "framework": fid, "short": fw["short"], "name": fw["name"],
            "mappings": [{"id": m["id"], "cite": control_catalogue.cite(catalogue, fid, m["id"]), "relation": control_catalogue.relation_word(m["confidence"]),
                          "rationale": m["rationale"], "limits": list(m["limits"])} for m in mapped],
            "not_mapped": nm[0]["reason"] if nm else None,
            "note": list(fw["note"]),
        })
    return out


def build_sheet(snap, report_key, *, framework=None, app_version="", environment_label="", generated_at="", order="oldest first",
                rows_in_file=None, files=None, catalogue=None, kind="file"):
    """The sheet for one report and the snapshot's period, as a plain dict (ready for json.dumps and for render_text / render_markdown).
    `rows_in_file`: how many data rows the listing this sheet sits in holds (None: the file holds every row the period has).
    `files`: [{"name", "bytes", "sha256"}] of the CSV file(s) the sheet describes.
    `kind`: "file" (a CSV in a zip or package) or "screen" (the table on screen, which is capped; the exports are not)."""
    catalogue = catalogue or audit_store.load_control_catalogue()
    meta = audit_store.COMPLIANCE_REPORTS[report_key]
    entry = catalogue["reports"][report_key]
    types = snap.report_event_types(report_key)
    bd = snap.report_breakdown(report_key)
    cov = snap.coverage()
    kept = snap.kept_since()
    seal = snap.seal_split(types)
    total = bd["total"]
    shown = 0 if kind == "no_file" else (total if rows_in_file is None else rows_in_file)
    days = cov["days"]
    n_days = len(days)
    counts = cov["counts"]
    scope = snap.scope()
    zero_types = [t for t in types if not bd["by_type"].get(t)]
    sheet = {
        "title": "How this report was produced",
        "identity": {"report": meta["label"], "report_key": report_key, "ocw_version": app_version, "catalogue_version": catalogue["version"],
                     "environment": environment_label, "source": SOURCE_SENTENCE, "generated_at": generated_at},
        "selection": {"event_types": list(types), "period": snap.period.as_dict(), "period_sentence": period_sentence(snap.period), "no_other_filter": NO_FILTER,
                      "order": f"Rows are sorted {order}, ties by event id."},
        "counts": {"total": total, "rows_in_file": shown, "by_type": dict(bd["by_type"]),
                   "by_outcome": dict(sorted(bd["by_outcome"].items())), "first_event": bd["first"], "last_event": bd["last"],
                   "by_source": {"read_through_the_api": bd["by_source"]["api"], "imported_from_a_system_log_csv": bd["by_source"]["csv_import"]},
                   "kept_since": {t: kept.get(t) for t in types},
                   "kept_since_lines": [line for t in types for line in kept_since_lines(t, bd["by_type"].get(t, 0), kept.get(t), snap.period.start_ts)],
                   "zero_event_types": zero_types},
        "truncation": _truncation(kind, shown, total, none_text=(
            f"This package holds no report file for this report: it has no proposed {catalogue['frameworks'][framework]['item_word']} under "
            f"{catalogue['frameworks'][framework]['name']}. Its events are in events.ndjson." if kind == "no_file" else "")),
        "has_file": kind != "no_file",
        "coverage": {"days_in_period": n_days, "days_the_archive_read": cov["covered_days"], "gap_days": counts[core.DAY_NOT_COVERED],
                     "zero_event_days": counts[core.DAY_COVERED_ZERO], "pruned_days": counts[core.DAY_PRUNED],
                     "before_the_archive_began_days": counts[core.DAY_BEFORE_ARCHIVE], "after_data_as_of_days": counts[core.DAY_AFTER_DATA_AS_OF],
                     "archive_start": cov["archive_start_date"], "data_as_of": cov["data_as_of"],
                     "scope": scope_badge(scope), "sentence": f"Days the archive read: {cov['covered_days']:,} of {n_days:,} days.",
                     "text": coverage_statement(cov["covered_days"], n_days, counts[core.DAY_NOT_COVERED], counts[core.DAY_BEFORE_ARCHIVE],
                                               counts[core.DAY_AFTER_DATA_AS_OF], cov["data_as_of"])},
        "integrity": {"chain_head": snap.chain_head["head_hash"] if snap.chain_head else None, "rows": seal["rows"],
                      "sealed_when_read": seal["sealed_when_read"], "sealed_later": seal["sealed_later"], "not_sealed": seal["not_sealed"],
                      "sentence": CHAIN_SENTENCE},
        "exclusions": {"known_limits": list(entry["known_limits"]), "mappings": _mappings(catalogue, report_key, framework)},
        "columns": dict(core.COLUMN_DERIVATIONS),
        "independent_count": independent_count(types, snap.period),
        "statement": STATEMENT,
        "disclaimer": {"label": catalogue["texts"]["label"], "text": catalogue["texts"]["disclaimer"]},
        "methodology": entry["methodology"],
        "files": list(files or []),
    }
    if framework is None:
        # the neutral sheet carries the SOX scoping sentence wherever SOX identifiers appear (the first paragraph of the SOX note)
        sheet["sox_scoping"] = catalogue["frameworks"]["sox_itgc"]["note"][0]
    else:
        sheet["framework"] = framework
    return sheet


# ---------------------------------------------------------------------------
# Renderings
# ---------------------------------------------------------------------------
def _fmt_outcomes(by_outcome):
    return [f"  {(k or '(no outcome recorded)')}: {v:,}" for k, v in by_outcome.items()] or ["  none"]


def render_text(sheet):
    """The sheet as plain text (the zip's how-this-report-was-produced.txt and the package's methodology/<key>.txt)."""
    i, sel, c, cov, integ, ex = sheet["identity"], sheet["selection"], sheet["counts"], sheet["coverage"], sheet["integrity"], sheet["exclusions"]
    out = [f"{sheet['title']}: {i['report']}", "=" * 60, "", sheet["disclaimer"]["label"].upper(), sheet["disclaimer"]["text"], ""]
    out += ["1. Identity", f"  Report: {i['report']} ({i['report_key']})", f"  OCW version: {i['ocw_version']}", f"  Catalogue version: {i['catalogue_version']}",
            f"  Environment: {i['environment']}", f"  Source: {i['source']}", f"  Generated at (UTC): {i['generated_at']}", ""]
    out += ["2. Exact selection", "  Event types:"] + [f"    {t}" for t in sel["event_types"]] + [f"  {sel['period_sentence']}", f"  {sel['no_other_filter']}", f"  {sel['order']}", ""]
    out += ["3. Counts", f"  Total rows for the period: {c['total']:,}",
            (f"  Rows in this file: {c['rows_in_file']:,}" if sheet.get("has_file", True) else "  Rows in a report file of this package: none (this package holds no file for this report)"),
            "  Rows per event type:"]
    out += [f"    {t}: {n:,}" for t, n in c["by_type"].items()] + ["  Rows per outcome:"] + _fmt_outcomes(c["by_outcome"])
    out += [f"  First event: {c['first_event'] or 'none'}", f"  Last event: {c['last_event'] or 'none'}",
            f"  Rows read through the API: {c['by_source']['read_through_the_api']:,}", f"  Rows imported from a System Log CSV: {c['by_source']['imported_from_a_system_log_csv']:,}",
            "  Kept since:"] + [f"    {line}" for line in c["kept_since_lines"]] + ["", "4. Truncation", f"  {sheet['truncation']}", ""]
    out += ["5. Coverage", f"  {cov['text']}", f"  Zero-event days: {cov['zero_event_days']:,}", f"  Pruned days: {cov['pruned_days']:,}",
            f"  Archive start: {cov['archive_start'] or 'unknown'}",
            f"  {cov['scope']['text']}. {cov['scope']['description']}", ""]
    out += ["6. Integrity", f"  Chain head: {integ['chain_head'] or 'none'}", f"  Rows of this report: {integ['rows']:,}", f"  Sealed when read: {integ['sealed_when_read']:,}",
            f"  Sealed later (a recovery seal, for example at an upgrade): {integ['sealed_later']:,}", f"  Not sealed: {integ['not_sealed']:,}", f"  {integ['sentence']}", ""]
    out += ["7. Known exclusions"] + [f"  - {x}" for x in ex["known_limits"]]
    scoping = sheet.get("sox_scoping")
    for g in ex["mappings"]:
        out.append(f"  {g['short']} ({sheet['disclaimer']['label']}):")
        if g["mappings"]:
            for m in g["mappings"]:
                out.append(f"    {m['cite']} ({m['relation']}): {m['rationale']}" + "".join(f" Limit: {x}" for x in m["limits"]))
        else:
            out.append(f"    Not mapped. {g['not_mapped']}")
        if scoping:
            if g["framework"] == "sox_itgc":
                out.append(f"    {scoping}")
        else:
            out += [f"    {x}" for x in g["note"]]
    out += ["", "8. Column derivations"] + [f"  {k}: {v}" for k, v in sheet["columns"].items()] + [""]
    ic = sheet["independent_count"]
    out += ["9. Independent count", f"  System Log API: {ic['api']}", f"  {ic['console']}", f"  {ic['note']}", "", "10. Statement", f"  {sheet['statement']}", ""]
    if sheet["files"]:
        out += ["11. The file"] + [f"  {f['name']}: {f['bytes']:,} bytes, SHA-256 {f['sha256']}" for f in sheet["files"]] + [""]
    return "\n".join(out)


def render_markdown(sheet):
    """The sheet as a Markdown section (appended to the browser's Markdown export of a report)."""
    text = render_text(sheet)
    lines = text.split("\n")
    out = [f"## {sheet['title']}", ""]
    for ln in lines[3:]:
        if ln and ln[0].isdigit() and ". " in ln[:4]:
            out += ["", f"### {ln}"]
        elif ln.strip():
            out.append(ln.strip() if not ln.startswith("    ") else "  " + ln.strip())
    return "\n".join(out) + "\n"


def sheet_json_bytes(sheet):
    return json.dumps(sheet, indent=1, sort_keys=True, ensure_ascii=False).encode("utf-8")


def utc_now_text(now=None):
    return (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
