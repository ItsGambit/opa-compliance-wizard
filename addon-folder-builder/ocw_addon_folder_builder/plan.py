"""Folder Builder: the folder plan (5.62.0). Parsing the rows, finding what exists, executing the plan.

Moved here unchanged from the engine file; the plan code that only reads and the code that creates folders live together because
nothing else uses either.
"""
import csv
import re

import create_secret_folders as engine

NAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]+$")


# ENG2-12: OPA's spec documents no pattern or length for a secret-folder
# name (SecretFolderCreateRequest.name is a bare string); 255 is the limit
# the same spec gives its other names, used here so an over-long name
# fails before the run instead of mid-way. "." and ".." pass the character
# rule but are path syntax, not names.
FOLDER_NAME_MAX_LEN = 255


def is_valid_folder_name(name):
    """The one folder-name rule, shared by the CLI (validate_names), the
    dashboard (serve.py's _run_pipeline) and mirrored in
    frontend/src/utils/validate.ts."""
    return (
        isinstance(name, str)
        and 0 < len(name) <= FOLDER_NAME_MAX_LEN
        and name not in (".", "..")
        and NAME_PATTERN.fullmatch(name) is not None
    )


# ---------------------------------------------------------------------------
# Row parsing -> ordered folder tree
# ---------------------------------------------------------------------------
def parse_rows(rows, warn=True):
    """Shared core used by both the CLI (rows read from a CSV file) and the
    dashboard server (rows built interactively and submitted as JSON). Each
    row is a dict with 'path' (required, '/'-delimited) and optional
    'description'.

    Returns an ordered list of path tuples (parents before children) and a
    dict mapping path tuple -> description (only set where a row gave one
    explicitly; implied ancestor folders default to "")."""
    descriptions = {}
    seen_paths = set()

    for row_num, row in enumerate(rows, start=1):
        # ENG2-12: a JSON row whose path isn't a string used to raise
        # AttributeError (-> 500); it's the caller's input, so a 400.
        if not isinstance(row, dict):
            raise ValueError(f"Row {row_num}: each row must be an object with a 'path'.")
        if row.get("path") is not None and not isinstance(row.get("path"), str):
            raise ValueError(f"Row {row_num}: 'path' must be a string.")
        if row.get("description") is not None and not isinstance(row.get("description"), str):
            raise ValueError(f"Row {row_num}: 'description' must be a string.")
        raw_path = (row.get("path") or "").strip()
        if not raw_path:
            if warn:
                engine.log_event("WARN", "cli", "cli.command", f"Row {row_num}: empty path, skipping.")
            continue
        segments = tuple(seg.strip() for seg in raw_path.split("/") if seg.strip())
        if not segments:
            if warn:
                engine.log_event("WARN", "cli", "cli.command", f"Row {row_num}: path '{raw_path}' has no usable segments, skipping.")
            continue

        description = (row.get("description") or "").strip()
        if segments in seen_paths and description and warn:
            engine.log_event("WARN", "cli", "cli.command", f"Row {row_num}: duplicate path '{'/'.join(segments)}', keeping first description.")
        seen_paths.add(segments)
        if description and segments not in descriptions:
            descriptions[segments] = description

        # Register every ancestor too, so intermediate folders always get created.
        for depth in range(1, len(segments)):
            seen_paths.add(segments[:depth])

    ordered = sorted(seen_paths, key=lambda p: (len(p), p))
    return ordered, descriptions


def parse_csv(csv_path):
    """Reads a CSV file (columns: path, description) and delegates to
    parse_rows for the actual tree-building logic.

    ENG2-12 / ENG2-13: header names are matched trimmed and
    case-insensitively (a spreadsheet's "Path " used to pass the header
    check and then be ignored on every row, ending in a misleading "No
    usable paths found"), and a file that isn't UTF-8 ends with a clear
    message instead of a traceback."""
    try:
        with open(csv_path, newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            if reader.fieldnames:
                reader.fieldnames = [(c or "").strip().lower() for c in reader.fieldnames]
            if not reader.fieldnames or "path" not in reader.fieldnames:
                engine.die(f"CSV must have a 'path' column header. Found: {reader.fieldnames}")
            rows = list(reader)
    except UnicodeDecodeError:
        engine.die(f"{csv_path} is not UTF-8 text. Save it as 'CSV UTF-8' and try again.")
    return parse_rows(rows)


def rows_from_tree(ordered_paths, descriptions):
    """Inverse of parse_rows: flattens the tree back into CSV-shaped rows,
    used when the dashboard saves an interactively-built tree to disk."""
    return [
        {"path": "/".join(path), "description": descriptions.get(path, "")}
        for path in ordered_paths
    ]


def validate_names(ordered_paths):
    """OPA rejects folder names containing anything but letters, digits,
    '-', '_', '.' (see module docstring fact #3). Check locally so a bad
    name fails fast with every offender listed, instead of a mid-run 400
    that aborts whatever hasn't been created yet."""
    invalid = [path for path in ordered_paths if not is_valid_folder_name(path[-1])]
    if invalid:
        engine.log_event("ERROR", "cli", "cli.command", "These folder names will be rejected (only A-Z a-z 0-9 . _ - are allowed, " f"at most {FOLDER_NAME_MAX_LEN} characters, and not '.' or '..'):")
        for path in invalid:
            engine.log_event("ERROR", "cli", "cli.command", f" '{path[-1]}' (from path '{'/'.join(path)}')")
        engine.die("Fix the CSV and re-run.")


def detect_name_collisions(ordered_paths):
    """OPA enforces folder-name uniqueness per PROJECT, not per parent (see
    module docstring fact #1). Warn if the CSV implies two different tree
    positions sharing the same folder name -- the second create will 409."""
    name_to_paths = {}
    for path in ordered_paths:
        name_to_paths.setdefault(path[-1], []).append(path)
    return {name: paths for name, paths in name_to_paths.items() if len(paths) > 1}


def detect_case_variant_names(ordered_paths):
    """ENG2-12: names that differ only by letter case (DB vs db). Whether
    OPA treats them as the same name is not documented, so this is a
    warning, not a block: {casefolded name: [paths]} for every name that
    appears in more than one spelling."""
    groups = {}
    for path in ordered_paths:
        groups.setdefault(path[-1].casefold(), []).append(path)
    return {key: paths for key, paths in groups.items() if len({p[-1] for p in paths}) > 1}


# ---------------------------------------------------------------------------
# Existing-folder resolution
# ---------------------------------------------------------------------------
def _folder_path_tuple(folder, by_id):
    """The folder's full path as a tuple of names, from its parent chain
    (a name may in principle contain "/", so this never splits a joined
    string). None if any name on the chain is missing or the chain loops."""
    names = []
    current = folder
    visited = set()
    while current is not None:
        name = current.get(engine.FIELD_NAME)
        if not name:
            return None
        names.append(name)
        parent_id = current.get("parent_id")
        if not parent_id:
            break
        if parent_id in visited:
            return None
        visited.add(parent_id)
        current = by_id.get(parent_id)
        if current is None:
            return None
    return tuple(reversed(names))


def resolve_existing_folders(client, resource_group_id, project_id, ordered_paths):
    """Returns (existing, name_in_use): existing maps a planned path tuple
    to the id of the folder that already exists AT THAT EXACT PATH;
    name_in_use maps a planned path that doesn't exist yet to the path of
    an existing folder elsewhere in the project with the same name
    (compared case-insensitively), for the plan to show.

    ENG2-02 (external review, 2026-10-05): this used to match by leaf name
    only, project-wide. With Dev/DB in the project, a plan for
    Prod/DB/creds marked Prod/DB as "[exists]" with Dev/DB's id, and
    creds was created under Dev/DB -- inheriting Dev's policy grants --
    while the results CSV recorded Prod/DB/creds as created. Now only an
    exact path match is adopted. A same-named folder elsewhere is never
    used as a parent: the create is attempted at the planned location and
    OPA decides (fact #1 in the header says it refuses a name already used
    anywhere in the project; if it doesn't, the folder lands where the CSV
    says). Either way nothing is created under the wrong parent."""
    folders = engine.fetch_all_folders(client, resource_group_id, project_id)
    engine.log("INFO", f"Scanned {len(folders)} existing folder(s) in project (recursive, all depths).")
    by_id = {f.get(engine.FIELD_ID): f for f in folders if f.get(engine.FIELD_ID)}
    path_to_id = {}
    paths_by_name = {}
    for f in folders:
        fid = f.get(engine.FIELD_ID)
        if not fid:
            continue
        path = _folder_path_tuple(f, by_id)
        if path is None:
            continue
        if path in path_to_id:
            engine.log_event("WARN", "cli", "cli.command", f"Tenant already has more than one folder at '{'/'.join(path)}'; using the first one found.")
            continue
        path_to_id[path] = fid
        paths_by_name.setdefault(path[-1].casefold(), []).append(path)

    existing = {path: path_to_id[path] for path in ordered_paths if path in path_to_id}
    name_in_use = {}
    for path in ordered_paths:
        if path in existing:
            continue
        elsewhere = sorted(p for p in paths_by_name.get(path[-1].casefold(), []) if p != path)
        if elsewhere:
            name_in_use[path] = "/".join(elsewhere[0])
    return existing, name_in_use


# ---------------------------------------------------------------------------
# Plan / execute
# ---------------------------------------------------------------------------
def print_plan(ordered_paths, existing, collisions, name_in_use=None, case_variants=None):
    name_in_use = name_in_use or {}
    if collisions:
        engine.log_event("WARN", "cli", "cli.command", "Name collisions detected -- OPA requires folder names to be unique per project:")
        for name, paths in collisions.items():
            where = ", ".join("/".join(p) for p in paths)
            engine.log_event("WARN", "cli", "cli.command", f" '{name}' is used at multiple positions: {where}")
        engine.log_event("WARN", "cli", "cli.command", "Only the first folder created with each name will succeed; the rest will error with 409.")
    if case_variants:
        engine.log_event("WARN", "cli", "cli.command", "Names that differ only by letter case (OPA may treat them as the same name):")
        for _key, paths in case_variants.items():
            engine.log_event("WARN", "cli", "cli.command", f" {', '.join('/'.join(p) for p in paths)}")

    engine.log("INFO", "Planned folder tree:")
    for path in ordered_paths:
        indent = "  " * (len(path) - 1)
        if path in existing:
            marker = "[exists]     "
        elif path in name_in_use:
            marker = "[name in use]"
        else:
            marker = "[will create]"
        suffix = f"  -- a folder with this name already exists at '{name_in_use[path]}'" if path in name_in_use else ""
        engine.log("INFO", f"  {indent}{marker} {path[-1]}  (full path: {'/'.join(path)}){suffix}")


def execute_plan(client, resource_group_id, project_id, ordered_paths, descriptions, existing):
    """Creates every planned folder that doesn't exist yet, parents first.
    Always returns one result row per planned path.

    ENG2-06 (external review, 2026-10-05): a network failure (now an
    engine.OpaApiError with status "network", see http_json_request) used to
    escape as URLError/TimeoutError, losing every result already
    recorded: no results CSV, no folders.execute audit entry, a traceback
    in the CLI -- although folders had been created. Now that row is an
    error, and every later row is reported as not attempted (a dead
    network would only fail them one by one); a re-run picks up where it
    stopped, since existing folders are detected."""
    results = []
    folder_ids = dict(existing)
    network_failed = False

    for path in ordered_paths:
        if network_failed and path not in folder_ids:
            results.append((path, "", "error", engine.NOT_ATTEMPTED_AFTER_NETWORK_FAILURE))
            continue
        if path in folder_ids:
            results.append((path, folder_ids[path], "skipped_exists", ""))
            continue

        parent_id = folder_ids.get(path[:-1]) if len(path) > 1 else None
        if len(path) > 1 and not parent_id:
            msg = f"Parent path '{'/'.join(path[:-1])}' was not created successfully; skipping."
            engine.log_event("ERROR", "cli", "cli.command", msg)
            results.append((path, "", "error", msg))
            continue

        name = path[-1]
        description = descriptions.get(path, "")
        try:
            created = client.create_folder(
                resource_group_id, project_id, name, description, parent_id=parent_id
            )
            new_id = (created or {}).get(engine.FIELD_ID, "")
            if not new_id:
                raise engine.OpaApiError(engine.API_STATUS_INVALID_RESPONSE, "create_folder", f"no '{engine.FIELD_ID}' in the create response")
            folder_ids[path] = new_id
            results.append((path, new_id, "created", ""))
            engine.log("SUCCESS", f"Created '{'/'.join(path)}' (id={new_id})")
        except engine.OpaApiError as e:
            engine.log_event("ERROR", "cli", "cli.command", f"Failed to create '{'/'.join(path)}': {e}")
            results.append((path, "", "error", str(e)))
            if engine._is_network_error(e):
                network_failed = True

    return results


def _csv_safe_cell(value):
    """ENG2-15 (external review, 2026-10-05): a cell a spreadsheet would
    evaluate as a formula (a folder named "-A1" is a valid OPA name) gets
    a leading single quote. Only for output-only files -- never applied to
    a CSV this tool reads back."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(engine._FORMULA_PREFIXES) else text


def _write_results_rows(f, results):
    writer = csv.writer(f)
    writer.writerow(["path", "folder_id", "status", "error_message"])
    for path, folder_id, status, error_message in results:
        writer.writerow([_csv_safe_cell(v) for v in ("/".join(path), folder_id, status, error_message)])


def write_results_csv(output_path, results):
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        _write_results_rows(f, results)
    engine.log("INFO", f"Results written to {output_path}")
