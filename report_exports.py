"""5.71.0: the report export that carries its own "How this report was produced" sheet (spec section 6.1).

`build_report_zip` writes one report's rows for a UTC period, the sheet as text and JSON, and the CSV's own size and SHA-256 inside the sheet, from
ONE evidence_core snapshot, so the rows, the counts and the sheet cannot disagree. The CSV inside the zip is byte for byte the file `export.csv`
serves. `production` gives the same sheet without a file (the screen). Nothing here reads Okta or OPA."""
import hashlib
import io
import json
import zipfile

import audit_store
import evidence_core as core
import report_sheet


class HashingFile:
    """A write-only wrapper over a binary file object that counts and hashes what passes through it."""

    def __init__(self, fp):
        self._fp = fp
        self._sha = hashlib.sha256()
        self.bytes = 0

    def write(self, data):
        self._sha.update(data)
        self.bytes += len(data)
        return self._fp.write(data)

    def hexdigest(self):
        return self._sha.hexdigest()


def csv_name(report_key, period):
    return f"opa-report-{report_key}-{period.start.isoformat()}-to-{period.end.isoformat()}.csv"


def zip_name(report_key, period):
    return f"opa-report-{report_key}-{period.start.isoformat()}-to-{period.end.isoformat()}.zip"


def _environment_info(environment_name, app_version, now):
    return {"app_version": app_version, "environment_label": environment_name, "generated_at": report_sheet.utc_now_text(now)}


def write_csv_and_sheet(environment_id, environment_name, report_key, period, out, *, app_version="", now=None, prune_records=None):
    """Writes the report CSV into the binary file object `out` and returns (rows, sheet). The sheet is the framework-neutral one with the CSV's name,
    byte count and SHA-256. Raises evidence_core.EvidenceError when the archive cannot be read and ValueError when the file and the counts disagree."""
    with core.open_snapshot(environment_id, period, now=now, prune_records=prune_records) as snap:
        hf = HashingFile(out)
        rows = core.write_report_csv(hf, snap.report_rows(report_key))
        info = _environment_info(environment_name, app_version, now)
        sheet = report_sheet.build_sheet(snap, report_key, framework=None, rows_in_file=rows, order="oldest first",
                                         files=[{"name": csv_name(report_key, period), "bytes": hf.bytes, "sha256": hf.hexdigest()}], **info)
        if rows != sheet["counts"]["total"]:
            raise ValueError("the rows written differ from the snapshot's count")
    return rows, sheet


def build_report_zip(zip_fp, csv_fp, report_key, period, sheet):
    """Packs the CSV (read from `csv_fp`, positioned at 0) and the sheet into the zip file object `zip_fp`. Returns the zip's size in bytes."""
    with zipfile.ZipFile(zip_fp, "w", zipfile.ZIP_DEFLATED) as zf:
        with zf.open(csv_name(report_key, period), "w", force_zip64=False) as dst:
            while True:
                block = csv_fp.read(1024 * 1024)
                if not block:
                    break
                dst.write(block)
        zf.writestr("how-this-report-was-produced.txt", report_sheet.render_text(sheet).encode("utf-8"))
        zf.writestr("how-this-report-was-produced.json", report_sheet.sheet_json_bytes(sheet))
    zip_fp.flush()
    return zip_fp.tell()


def production(environment_id, environment_name, report_key, period, *, app_version="", limit=1000, now=None, prune_records=None):
    """The sheet for the screen: the range on screen, framework-neutral, describing the table (capped at `limit` rows) and the exports (not capped)."""
    with core.open_snapshot(environment_id, period, now=now, prune_records=prune_records) as snap:
        total = snap.report_breakdown(report_key)["total"]
        return report_sheet.build_sheet(snap, report_key, framework=None, rows_in_file=min(total, limit), order="newest first", kind="screen",
                                        **_environment_info(environment_name, app_version, now))
