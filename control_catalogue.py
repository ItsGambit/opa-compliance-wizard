"""5.71.0: the control catalogue, format 2 (server/control_catalogue.json), its strict validator and the framework helpers.

The catalogue is data that ships inside the release and is read only by the code it ships with (docs/evidence-package-format.md describes the
format). Every reader goes through audit_store.load_control_catalogue(), which validates the whole file once. A catalogue that fails the check
does not stop the server: the readers that need it (the report list, report pages and exports, the framework groupings, the "How this report
was produced" sheet and evidence package builds) answer with the named error, and collection, the archive, integrity checks, Change history,
Settings and the updater carry on, because the archive is the only copy past Okta's 90 days and the updater has to stay usable to install a fixed
release. The same validator runs in the tests and in tools/release.py before a tarball is built.
"""
import re

FORMAT = 2
FRAMEWORK_IDS = ("soc2", "iso27001_2022", "sox_itgc")
STATUS = "proposed"
CONFIDENCE = ("high", "medium", "low_medium", "low")
RELATION_WORDS = {"high": "Closely related", "medium": "Partly related", "low_medium": "Loosely to partly related", "low": "Loosely related"}
SOURCES = ("archive", "change_history")
ISO_NUMBERS = ("5.15", "5.16", "5.17", "5.18", "8.2", "8.5", "8.9", "8.15", "8.16", "8.32")
SOX_ITEMS = ("APD-1", "APD-2", "APD-3", "APD-4", "APD-5", "APD-6", "PC-1", "PC-2", "CO-1", "CO-2", "PD-1")
SOX_NO_REPORT = ("APD-4", "PC-2", "CO-1", "PD-1")
ID_PATTERNS = {
    "soc2": re.compile(r"^CC\d+\.\d+$"),
    "iso27001_2022": re.compile(r"^[58]\.\d{1,2}$"),
    "sox_itgc": re.compile(r"^(APD|PC|CO|PD)-\d$"),
}
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+-\d+$")
TEXT_KEYS = ("label", "disclaimer", "non_affiliation", "no_report", "zero_rows", "repeat_note", "sox_objective_prefix")


class CatalogueError(Exception):
    """The catalogue shipped with this version failed its check. str(exc) is the named rule; message() is the sentence a route answers with."""

    def __init__(self, rule):
        super().__init__(rule)
        self.rule = rule

    def message(self):
        return f"The control catalogue shipped with this version failed its check: {self.rule}. Reports and packages are unavailable until it is fixed."


def _text(value):
    return isinstance(value, str) and bool(value.strip())


def _texts(values):
    return isinstance(values, list) and all(_text(v) for v in values)


def _fail(rule):
    raise CatalogueError(rule)


def _check_mapping(where, m, items, source_kind):
    expected = {"framework", "id", "status", "confidence", "rationale", "limits"} | ({"source"} if source_kind == "evidence" else set())
    if not isinstance(m, dict) or set(m) != expected:
        _fail(f"{where} has the wrong fields")
    if m["framework"] not in FRAMEWORK_IDS:
        _fail(f"{where} names an unknown framework")
    if m["status"] != STATUS:
        _fail(f"{where} has a status other than 'proposed'")
    if m["confidence"] not in CONFIDENCE:
        _fail(f"{where} has an unknown confidence")
    if not _text(m["rationale"]):
        _fail(f"{where} has no rationale")
    if not _texts(m["limits"]):
        _fail(f"{where} has a limit that is not text")
    if source_kind == "evidence" and m["source"] not in SOURCES:
        _fail(f"{where} has an unknown source")
    if m["id"] not in items[m["framework"]]:
        _fail(f"{where} names an item the framework does not list")


def validate(data, report_keys):
    """Raises CatalogueError(rule) for the first rule the catalogue breaks. `report_keys` is audit_store.COMPLIANCE_REPORTS' keys."""
    if not isinstance(data, dict):
        _fail("the file is not an object")
    if data.get("format") != FORMAT:
        _fail(f"format is not {FORMAT}")
    if not isinstance(data.get("version"), str) or not VERSION_RE.match(data["version"]):
        _fail("version is not of the form 5.71.0-1")
    texts = data.get("texts")
    if not isinstance(texts, dict) or any(not _text(texts.get(k)) for k in TEXT_KEYS):
        _fail("texts is missing a fixed text")
    fws = data.get("frameworks")
    if not isinstance(fws, dict) or set(fws) != set(FRAMEWORK_IDS):
        _fail("frameworks are not exactly soc2, iso27001_2022 and sox_itgc")
    items = {}
    no_report = {}
    for fid in FRAMEWORK_IDS:
        f = fws[fid]
        for key in ("name", "short", "item_word"):
            if not _text(f.get(key)):
                _fail(f"{fid} has no {key}")
        if not _text(f.get("cite")) or "{id}" not in f["cite"]:
            _fail(f"{fid} has no cite form containing {{id}}")
        if not _texts(f.get("note")) or not f["note"]:
            _fail(f"{fid} has no note")
        areas = f.get("areas")
        if not isinstance(areas, list) or not areas or any(not isinstance(a, dict) or not _text(a.get("id")) or not _text(a.get("name")) for a in areas):
            _fail(f"{fid} has no areas")
        area_ids = [a["id"] for a in areas]
        if len(set(area_ids)) != len(area_ids):
            _fail(f"{fid} repeats an area")
        its = f.get("items")
        if not isinstance(its, list) or not its:
            _fail(f"{fid} has no items")
        seen = []
        for it in its:
            if not isinstance(it, dict) or not set(it) <= {"id", "label", "area", "no_report"} or not {"id", "label", "area"} <= set(it):
                _fail(f"{fid} has an item with the wrong fields")
            if not isinstance(it["id"], str) or not ID_PATTERNS[fid].match(it["id"]):
                _fail(f"{fid} has an item id of the wrong form")
            if it["id"] in seen:
                _fail(f"{fid} repeats the item {it['id']}")
            seen.append(it["id"])
            if not _text(it["label"]):
                _fail(f"{fid} item {it['id']} has no label")
            if it["area"] not in area_ids:
                _fail(f"{fid} item {it['id']} names an area that does not exist")
            if "no_report" in it:
                nr = it["no_report"]
                if not isinstance(nr, dict) or set(nr) != {"reason"} or not _text(nr["reason"]):
                    _fail(f"{fid} item {it['id']} has a no_report without a reason")
                no_report.setdefault(fid, set()).add(it["id"])
        if fid == "iso27001_2022" and tuple(seen) != ISO_NUMBERS:
            _fail("the ISO items are not exactly the ten approved numbers, in their order")
        if fid == "sox_itgc" and (tuple(seen) != SOX_ITEMS or no_report.get(fid) != set(SOX_NO_REPORT)):
            _fail("the SOX items are not the agreed objectives with no_report on APD-4, PC-2, CO-1 and PD-1 only")
        items[fid] = set(seen)
    reports = data.get("reports")
    if not isinstance(reports, dict) or set(reports) != set(report_keys):
        _fail("the reports are not exactly the report definitions")
    reached = {fid: set() for fid in FRAMEWORK_IDS}
    for key, r in reports.items():
        if not isinstance(r, dict) or not {"controls", "known_limits", "methodology"} <= set(r) or not set(r) <= {"controls", "known_limits", "methodology", "not_mapped"}:
            _fail(f"report {key} has the wrong fields")
        if not _text(r["methodology"]) or not _texts(r["known_limits"]) or not r["known_limits"]:
            _fail(f"report {key} has no methodology or limits")
        if not isinstance(r["controls"], list):
            _fail(f"report {key} controls are not a list")
        pairs = set()
        for i, m in enumerate(r["controls"]):
            where = f"report {key} mapping {i + 1}"
            _check_mapping(where, m, items, "report")
            p = (m["framework"], m["id"])
            if p in pairs:
                _fail(f"report {key} maps {m['id']} twice in {m['framework']}")
            pairs.add(p)
            if m["id"] in no_report.get(m["framework"], ()):
                _fail(f"report {key} maps {m['id']}, which has no OCW report")
            reached[m["framework"]].add(m["id"])
        nms = r.get("not_mapped", [])
        if not isinstance(nms, list):
            _fail(f"report {key} not_mapped is not a list")
        nm_fw = []
        for n in nms:
            if not isinstance(n, dict) or set(n) != {"framework", "reason"} or n["framework"] not in FRAMEWORK_IDS or not _text(n["reason"]):
                _fail(f"report {key} has a not_mapped entry without a framework or reason")
            nm_fw.append(n["framework"])
        if len(set(nm_fw)) != len(nm_fw):
            _fail(f"report {key} has two not_mapped entries for one framework")
        mapped_fw = {m["framework"] for m in r["controls"]}
        for fid in FRAMEWORK_IDS:
            if fid in mapped_fw and fid in nm_fw:
                _fail(f"report {key} both maps and does not map in {fid}")
            if fid not in mapped_fw and fid not in nm_fw:
                _fail(f"report {key} neither maps nor says why not in {fid}")
    ev = data.get("framework_evidence")
    if not isinstance(ev, list):
        _fail("framework_evidence is not a list")
    seen_ev = set()
    for i, m in enumerate(ev):
        _check_mapping(f"framework evidence {i + 1}", m, items, "evidence")
        p = (m["framework"], m["id"])
        if p in seen_ev:
            _fail(f"framework evidence repeats {m['id']} in {m['framework']}")
        seen_ev.add(p)
        if m["id"] in no_report.get(m["framework"], ()):
            _fail(f"framework evidence maps {m['id']}, which has no OCW report")
        reached[m["framework"]].add(m["id"])
    for fid in FRAMEWORK_IDS:
        missing = items[fid] - reached[fid] - no_report.get(fid, set())
        if missing:
            _fail(f"{fid} item {sorted(missing)[0]} is reached by no mapping and is not marked as having no OCW report")
    return data


# ---------------------------------------------------------------------------
# Helpers over a validated catalogue
# ---------------------------------------------------------------------------
def item_list(data, fid):
    """The framework's items in catalogue order, each with its area name."""
    f = data["frameworks"][fid]
    names = {a["id"]: a["name"] for a in f["areas"]}
    return [{**it, "area_name": names[it["area"]]} for it in f["items"]]


def cite(data, fid, item_id):
    return data["frameworks"][fid]["cite"].replace("{id}", item_id)


def item_display_label(data, fid, label):
    """The text every place that shows an item's label uses. SOX objectives are sentences in this project's own wording; they never appear without the
    prefix that says they are this project's wording (the screen, both CSV files, the cover sheet, the Markdown export and the README)."""
    if fid == "sox_itgc":
        return f"{data['texts']['sox_objective_prefix']} {label}"
    return label


def relation_word(confidence):
    return RELATION_WORDS[confidence]


def framework_summaries(data):
    """What the screens and the API need to draw a framework: everything except the per-report data."""
    out = []
    for fid in FRAMEWORK_IDS:
        f = data["frameworks"][fid]
        out.append({"id": fid, "name": f["name"], "short": f["short"], "cite": f["cite"], "note": list(f["note"]), "item_word": f["item_word"],
                    "areas": [dict(a) for a in f["areas"]], "items": [dict(i) for i in f["items"]]})
    return out
