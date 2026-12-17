"""5.71.0: the framework groupings (spec section 8.1): the reports of one framework grouped under its items, with the rows each holds for a period.

One builder, from one evidence_core snapshot, serves the Framework groupings screen, its Markdown and CSV exports and the evidence package
(`framework-groupings.csv`, the cover sheet's second table and the groupings preview), so they cannot disagree. It never adds rows across items,
never scores, never reads Okta or OPA. A grouping is a proposal by this project, not reviewed by an auditor."""
import audit_store
import change_history_package
import control_catalogue
import evidence_core as core
import report_sheet

CSV_COLUMNS = ("framework", "item_id", "label", "area", "source", "report", "rows_in_period", "relation", "mapping_status", "reason")


def archive_numbers(snap):
    """The archive as a whole for the period: events stored, sealed when read, sealed later, not sealed (every event of the period counts once)."""
    seal = snap.seal_split()
    stored = snap.events_in_period()
    sealed = seal["sealed_when_read"] + seal["sealed_later"]
    return {"events": stored, "sealed_when_read": seal["sealed_when_read"], "sealed_later": seal["sealed_later"], "not_sealed": max(0, stored - sealed)}


def archive_text(a):
    return (f"Events stored in the period: {a['events']:,}. Sealed when read: {a['sealed_when_read']:,}. Sealed later: {a['sealed_later']:,}. "
            f"Not sealed: {a['not_sealed']:,}.")


def coverage_line(cov):
    """The coverage the disclaimer and the zero-rows text point at: the sheet's own statement from the same snapshot (report_sheet.coverage_statement)."""
    n = len(cov["days"])
    counts = cov["counts"]
    gap = counts[core.DAY_NOT_COVERED]
    return {"sentence": f"Days the archive read: {cov['covered_days']:,} of {n:,} days.", "gap_days": gap, "data_as_of": cov["data_as_of"],
            "before_the_archive_began_days": counts[core.DAY_BEFORE_ARCHIVE], "after_data_as_of_days": counts[core.DAY_AFTER_DATA_AS_OF],
            "text": report_sheet.coverage_statement(cov["covered_days"], n, gap, counts[core.DAY_BEFORE_ARCHIVE], counts[core.DAY_AFTER_DATA_AS_OF], cov["data_as_of"])}


def build(snap, framework, *, changes_seen=0, catalogue=None):
    """The groupings of `framework` for the snapshot's period, as a plain dict ready for json.dumps. `changes_seen` is Change history's count of
    changes seen in the period (change_history_package.count_changes)."""
    cat = catalogue or audit_store.load_control_catalogue()
    if framework not in control_catalogue.FRAMEWORK_IDS:
        raise KeyError(framework)
    fw = cat["frameworks"][framework]
    counts = snap.report_counts()
    archive = archive_numbers(snap)
    items_out = []
    mapped_reports = set()
    for item in control_catalogue.item_list(cat, framework):
        reports = []
        for key, meta in audit_store.COMPLIANCE_REPORTS.items():
            for m in cat["reports"][key]["controls"]:
                if m["framework"] == framework and m["id"] == item["id"]:
                    mapped_reports.add(key)
                    reports.append({"key": key, "label": meta["label"], "relation": control_catalogue.relation_word(m["confidence"]), "confidence": m["confidence"],
                                    "rows": counts[key], "rationale": m["rationale"], "limits": list(m["limits"]), "known_limits": list(cat["reports"][key]["known_limits"])})
        evidence = []
        for e in cat["framework_evidence"]:
            if e["framework"] == framework and e["id"] == item["id"]:
                if e["source"] == "archive":
                    rows, text, title = archive["events"], archive_text(archive), "The archive as a whole"
                else:
                    rows, text, title = changes_seen, f"Changes seen in period: {changes_seen:,}", "Change history"
                # Change history's limits 1, 2 and 5 are worded for a file in the catalogue; this view is a screen (and its exports are not a package)
                limits = change_history_package.screen_limits(e["limits"]) if e["source"] == "change_history" else list(e["limits"])
                evidence.append({"source": e["source"], "title": title, "rows": rows, "text": text, "relation": control_catalogue.relation_word(e["confidence"]),
                                 "confidence": e["confidence"], "rationale": e["rationale"], "limits": limits})
        no_report = item.get("no_report")
        items_out.append({"id": item["id"], "cite": control_catalogue.cite(cat, framework, item["id"]), "label": item["label"], "area": item["area"], "area_name": item["area_name"],
                          "display_label": control_catalogue.item_display_label(cat, framework, item["label"]),
                          "reports": reports, "evidence": evidence, "no_report": no_report["reason"] if no_report else None})
    areas = []
    for a in fw["areas"]:
        its = [i for i in items_out if i["area"] == a["id"]]
        if its:
            areas.append({"id": a["id"], "name": a["name"], "items": its})
    not_mapped = []
    for key, meta in audit_store.COMPLIANCE_REPORTS.items():
        reason = [n["reason"] for n in cat["reports"][key].get("not_mapped", []) if n["framework"] == framework]
        if reason:
            not_mapped.append({"key": key, "label": meta["label"], "reason": reason[0], "rows": counts[key]})
    texts = cat["texts"]
    cov = snap.coverage()
    return {
        "framework": {"id": framework, "name": fw["name"], "short": fw["short"], "item_word": fw["item_word"], "cite": fw["cite"]},
        "period": snap.period.as_dict(), "has_coverage": bool(cov["has_coverage"]), "scope": report_sheet.scope_badge(snap.scope()),
        "data_as_of": cov["data_as_of"], "coverage": coverage_line(cov), "label": texts["label"], "disclaimer": texts["disclaimer"], "notes": list(fw["note"]),
        "repeat_note": texts["repeat_note"], "zero_rows": texts["zero_rows"], "no_report": texts["no_report"], "objective_prefix": texts["sox_objective_prefix"],
        "archive": archive, "areas": areas, "not_mapped": not_mapped, "not_mapped_heading": {"iso27001_2022": "Reports with no proposed ISO control", "sox_itgc": "Reports with no proposed SOX objective",
                                                                          "soc2": "Reports with no proposed SOC 2 criterion"}[framework],
        "catalogue_version": cat["version"],
    }


def flat_rows(groupings):
    """The rows of framework-groupings.csv and of the CSV export: one per (item, report), then one per framework-level source (the archive, Change history),
    then one for an item OCW has no report for, in catalogue item order. A row never holds two reports and no count is a sum over reports."""
    fw = groupings["framework"]
    out = []
    for area in groupings["areas"]:
        for it in area["items"]:
            base = [fw["id"], it["id"], it["display_label"], area["name"]]
            for r in it["reports"]:
                out.append(base + ["report", r["key"], r["rows"], r["relation"], "proposed", ""])
            for e in it["evidence"]:
                out.append(base + [e["source"], "", e["rows"], e["relation"], "proposed", ""])
            if it["no_report"]:
                out.append(base + ["none", "", "", "", "proposed", it["no_report"]])
    return out


def to_markdown(groupings):
    """The grouping as Markdown, with the disclaimer, the framework note, the range and the scope inside (spec 8.1, exports)."""
    fw, p = groupings["framework"], groupings["period"]
    out = [f"# {fw['name']}: reports grouped under its items", "", f"**{groupings['label']}**", "", groupings["disclaimer"], ""]
    out += [n for note in groupings["notes"] for n in (note, "")]
    out += [f"Period: {p['start']} to {p['end']} (UTC, both days included). {groupings['scope']['text']}.", groupings["coverage"]["text"], ""]
    for area in groupings["areas"]:
        out += [f"## {area['name']}", ""]
        for it in area["items"]:
            out += [f"### {it['cite']}: {it['display_label']}", ""]
            if it["no_report"]:
                out += [f"{groupings['no_report']} {it['no_report']}" if it["no_report"] != "" else groupings["no_report"], ""]
            if it["reports"]:
                out += ["| Report | Relation | Rows in period | Why it relates |", "| --- | --- | ---: | --- |"]
                for r in it["reports"]:
                    out.append(f"| {r['label']} | {r['relation']} | {r['rows']:,} | {r['rationale']} |")
                    if r["rows"] == 0:
                        out.append(f"|  |  |  | {groupings['zero_rows']} |")
                out += ["", "What OCW cannot show:"] + [f"- {r['label']}: {x}" for r in it["reports"] for x in r["limits"]] + [""]
            for e in it["evidence"]:
                out += [f"**{e['title']}** ({e['relation']}): {e['rationale']}", "", e["text"], "", "What OCW cannot show:"] + [f"- {x}" for x in e["limits"]] + [""]
    if groupings["not_mapped"]:
        out += [f"## {groupings['not_mapped_heading']}", ""] + [f"- {n['label']}: {n['reason']}" for n in groupings["not_mapped"]] + [""]
    out += [groupings["repeat_note"], ""]
    return "\n".join(out)


def to_csv(groupings):
    """The grouping as CSV bytes: a few lines before the header that carry the label, the disclaimer, the framework note, the period and the scope (so the
    file never travels without them), a blank line, then the same columns as framework-groupings.csv in the evidence package."""
    p = groupings["period"]
    pre = [[groupings["label"]], [groupings["disclaimer"]]] + [[n] for n in groupings["notes"]]
    pre += [[f"Period: {p['start']} to {p['end']} (UTC, both days included)"], [groupings["scope"]["text"] + ". " + groupings["scope"]["description"]], [groupings["coverage"]["text"]],
            [groupings["repeat_note"]], []]
    return b"".join(core.csv_line(r) for r in pre + [list(CSV_COLUMNS)] + flat_rows(groupings))
