"""Folder Builder: the routes (5.62.0). Moved here from the server's route chain; the bodies are the ones that shipped in 5.61.0.

Core runs everything about WHO before a handler is called: the add-on must be on, the caller must have an active environment, hold
the permission the route declares (`tenant_write` for every change), and for a change on a server must have confirmed with MFA in
the last ten minutes. A handler then builds its write client from the add-on's own credential (credentials.py) and does the work.
`req` is core's `_AddonRequest`; a handler answers with `req.send_json`, writes audit entries with `req.audit`, and never touches
anything else of core's.
"""
import csv as _csv
import io
import json
import os
import re
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote

import create_secret_folders as engine

from . import credentials, plan, policy

POLICY_WRITE_ATTEMPTS = 3  # a 429 on the policy PUT: wait, re-read, re-compare, retry
# Real-world Group Push/SCIM propagation can take well over a few seconds under load: 20 x 1.5 s gives it room before the page
# falls back to the "still propagating, refresh" message.
GROUP_PUSH_PROPAGATION_RETRIES = 20
GROUP_PUSH_PROPAGATION_DELAY_SECS = 1.5

# ENG2-05: wizard writes to one security policy are serialised. Keyed by (environment_id, policy_id); the dict only ever holds
# one small lock per policy the wizard has written to.
_policy_write_locks_guard = threading.Lock()
_policy_write_locks = {}

# SRV-06: a CSV save is limited to folder-template files: a conservative name, never a result file, an existing file is only
# overwritten if it already is a folder template (header path,description), and new files are capped in number.
_CSV_WRITE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._() -]{0,120}\.csv$", re.ASCII)
_CSV_RESULT_PREFIX = "folders_result_"
FOLDER_TEMPLATE_FIELDS = ["path", "description"]
MAX_PROJECT_CSV_FILES = 500


class _CsvWriteRefused(Exception):
    """The CSV target exists but must not be overwritten (409)."""


MAX_POLICY_LOCKS = 512


def _policy_write_lock(environment_id, policy_id):
    with _policy_write_locks_guard:
        if len(_policy_write_locks) >= MAX_POLICY_LOCKS:     # bounded: forget the locks nobody holds (a held one stays)
            for key in [k for k, lock in _policy_write_locks.items() if not lock.locked()]:
                del _policy_write_locks[key]
        return _policy_write_locks.setdefault((environment_id, policy_id), threading.Lock())


def _validate_ids(**ids):
    """ENG2-16: every id that ends up inside an OPA URL path is checked once at the route (ValueError -> 400)."""
    for label, value in ids.items():
        engine.validate_resource_id(value, label)


def _row_dict(path, folder_id, status, error_message):
    return {"path": "/".join(path), "folder_id": folder_id, "status": status, "error_message": error_message}


def _plan_dict(ordered_paths, existing, collisions, name_in_use=None, case_variants=None):
    name_in_use = name_in_use or {}
    return {
        "tree": [
            {"path": "/".join(p), "depth": len(p) - 1, "exists": p in existing, "folder_id": existing.get(p, ""),
             # ENG2-02: a same-named folder elsewhere in the project (never adopted; OPA decides on the create)
             "name_in_use_at": name_in_use.get(p)}
            for p in ordered_paths
        ],
        "collisions": {name: ["/".join(p) for p in paths] for name, paths in collisions.items()},
        "case_variants": [["/".join(p) for p in paths] for paths in (case_variants or {}).values()],
    }


def _run_pipeline(active_client, rows, resource_group_id, project_id):
    """Shared by preview and execute: parse -> validate -> collision check -> existing-folder lookup."""
    if not isinstance(rows, list):
        raise ValueError("rows must be a list")
    ordered_paths, descriptions = plan.parse_rows(rows, warn=False)
    invalid_names = [{"path": "/".join(p), "name": p[-1]} for p in ordered_paths if not plan.is_valid_folder_name(p[-1])]
    collisions = plan.detect_name_collisions(ordered_paths)
    case_variants = plan.detect_case_variant_names(ordered_paths)
    existing, name_in_use = plan.resolve_existing_folders(active_client, resource_group_id, project_id, ordered_paths)
    return ordered_paths, descriptions, existing, collisions, invalid_names, name_in_use, case_variants


def _safe_csv_path(req, filename):
    raw = (filename or "").strip() if isinstance(filename, str) else ""
    name = os.path.basename(raw)
    if not name or name != raw or "\\" in raw or not name.lower().endswith(".csv"):
        raise ValueError("filename must be a bare name ending in .csv")
    return Path(req.csv_dir()) / name


def _count_template_csv_files(req):
    try:
        names = os.listdir(req.csv_dir())
    except OSError:
        return 0
    return sum(1 for n in names if n.casefold().endswith(".csv") and not n.casefold().startswith(_CSV_RESULT_PREFIX))


def _writable_template_csv_path(req, filename):
    csv_path = _safe_csv_path(req, filename)
    name = csv_path.name
    if not _CSV_WRITE_NAME_RE.match(name):
        raise ValueError("filename may only use ASCII letters, digits, spaces and . _ ( ) - and must end in lower-case .csv")
    if name.casefold().startswith(_CSV_RESULT_PREFIX):
        raise _CsvWriteRefused(f"{name} is an execution result record and can't be overwritten -- save under another name.")
    if csv_path.exists() and csv_path.stat().st_size > 0:
        try:
            with open(csv_path, newline="", encoding="utf-8-sig") as f:
                header = next(_csv.reader(f), None)
        except (OSError, UnicodeDecodeError, _csv.Error):
            header = None
        if [h.strip().lower() for h in (header or [])] != FOLDER_TEMPLATE_FIELDS:
            raise _CsvWriteRefused(f"{name} exists and is not a folder-template CSV (path,description) -- save under another name.")
    elif _count_template_csv_files(req) >= MAX_PROJECT_CSV_FILES:
        raise _CsvWriteRefused(f"Too many CSV files in the project folder (limit {MAX_PROJECT_CSV_FILES}) -- "
                               "remove some or overwrite an existing template.")
    return csv_path


def _write_clients(req, need_okta=False):
    """(opa_write_client, okta_write_client) or None after answering 409 'needs a write credential'."""
    try:
        return credentials.write_clients(req.env_id, req.engine_owner, need_okta=need_okta)
    except credentials.NoWriteCredential as exc:
        req.send_json(409, {"error": str(exc), "reason": "write_credential_needed"})
        return None


# ---------------------------------------------------------------------------------------------------------------------
# status and the write credential
# ---------------------------------------------------------------------------------------------------------------------
def status(req):
    meta = engine.list_all_environments().get(req.env_id) or {}
    return req.send_json(200, {"environment": req.env_name, "write_credential": credentials.describe(req.env_id, bool(meta.get("okta_url")))})


def _may_manage_credential(req):
    exists, owner = engine.environment_owner(req.env_id)
    return exists and (owner == req.engine_owner or req.can_admin())


def save_credentials(req):
    if not _may_manage_credential(req):
        return req.send_json(403, {"error": "Only the environment's owner or an administrator can change its write credential."})
    if not isinstance(req.payload, dict):
        return req.send_json(400, {"error": "The request must be a JSON object."})
    try:
        saved = credentials.save(req.env_id, {k: req.payload.get(k) for k in credentials.FIELDS})
    except ValueError as exc:
        return req.send_json(400, {"error": str(exc)})
    if not saved:
        return req.send_json(400, {"error": "Nothing to save: enter the OPA key id and secret, and/or an Okta API token."})
    req.audit("addon.credentials_saved", {"env_name": req.env_name, "environment_id": req.env_id, "fields": saved})   # names only, never values
    meta = engine.list_all_environments().get(req.env_id) or {}
    return req.send_json(200, {"saved": saved, "write_credential": credentials.describe(req.env_id, bool(meta.get("okta_url")))})


def remove_credentials(req):
    if not _may_manage_credential(req):
        return req.send_json(403, {"error": "Only the environment's owner or an administrator can change its write credential."})
    credentials.forget(req.env_id)
    req.audit("addon.credentials_removed", {"env_name": req.env_name, "environment_id": req.env_id})
    meta = engine.list_all_environments().get(req.env_id) or {}
    return req.send_json(200, {"removed": True, "write_credential": credentials.describe(req.env_id, bool(meta.get("okta_url")))})


# ---------------------------------------------------------------------------------------------------------------------
# creating things in OPA
# ---------------------------------------------------------------------------------------------------------------------
def create_resource_group(req):
    payload = req.payload if isinstance(req.payload, dict) else {}
    name = (payload.get("name") or "").strip()
    if not name:
        return req.send_json(400, {"error": "name is required"})
    group_ids = payload.get("group_ids") or []
    if not group_ids:
        return req.send_json(400, {"error": "At least one group is required to create a resource group in OPA."})
    wc = _write_clients(req)
    if wc is None:
        return
    created = wc[0].create_resource_group(name, payload.get("description", ""), delegated_resource_admin_group_ids=group_ids)
    req.audit("resource_group.create", {"env_name": req.env_name, "name": name, "resource_group_id": created.get("id")})
    return req.send_json(201, {"resource_group": created})


def create_project(req):
    payload = req.payload if isinstance(req.payload, dict) else {}
    rg_id = req.params["rg"]
    name = (payload.get("name") or "").strip()
    if not rg_id or not name:
        return req.send_json(400, {"error": "resource_group_id (in URL) and name are required"})
    engine.validate_resource_id(rg_id, "resource_group_id")
    wc = _write_clients(req)
    if wc is None:
        return
    created = wc[0].create_project(rg_id, name)
    req.audit("project.create", {"env_name": req.env_name, "resource_group_id": rg_id, "name": name, "project_id": created.get("id")})
    return req.send_json(201, {"project": created})


def folder_policy(req):
    payload = req.payload if isinstance(req.payload, dict) else {}
    rg_id, proj_id, folder_id = req.params["rg"], req.params["proj"], req.params["folder"]
    if not rg_id or not proj_id or not folder_id:
        return req.send_json(400, {"error": "missing resource_group_id, project_id, or folder_id"})
    _validate_ids(resource_group_id=rg_id, project_id=proj_id, folder_id=folder_id)

    mode = payload.get("mode")
    if mode not in ("new", "existing"):
        return req.send_json(400, {"error": "mode must be 'new' or 'existing'"})
    # ENG2-05: every browser-supplied part is checked before any OPA call -- privileges must be real booleans ("false" used to
    # grant), refs need ids, mfa has exactly its two fields.
    privileges = policy.validate_secret_privilege_flags(payload.get("privileges"))
    mfa = policy.validate_mfa_condition(payload.get("mfa"))
    group_refs = policy.validate_principal_refs(payload.get("group_refs"), "group_refs")
    workload_role_refs = policy.validate_principal_refs(payload.get("workload_role_refs"), "workload_role_refs")
    rule_name = payload.get("rule_name")
    if rule_name is not None and not isinstance(rule_name, str):
        return req.send_json(400, {"error": "rule_name must be a string"})
    policy_id = payload.get("policy_id")
    if mode == "existing":
        if not policy_id:
            return req.send_json(400, {"error": "policy_id is required to attach to an existing policy"})
        engine.validate_resource_id(policy_id, "policy_id")
    wc = _write_clients(req)
    if wc is None:
        return
    client = wc[0]
    # The folder must really be in this project, and its name (written into the rule's selector) comes from OPA, not from the request.
    try:
        folder = client.get_folder(rg_id, proj_id, folder_id)
    except engine.OpaApiError as exc:
        if exc.status in (400, 404):
            return req.send_json(400, {"error": "That folder was not found in this project."})
        raise
    folder_name = (folder or {}).get("name") if isinstance(folder, dict) else None
    if not isinstance(folder_name, str) or not folder_name:
        return req.send_json(502, {"error": "OPA returned the folder without a name; try again."})
    rule_name = (rule_name or "").strip() or f"{folder_name}-access"

    if mode == "new":
        name = (payload.get("name") or "").strip()
        if not name:
            return req.send_json(400, {"error": "name is required to create a new policy"})
        policy_body = {
            "name": name,
            "description": payload.get("description", ""),
            "active": True,
            "type": "default",
            "resource_group": {"id": rg_id},
            "principals": policy.merge_principals(None, group_refs, workload_role_refs),
            "rules": [],
        }
        policy.upsert_folder_rule_in_policy(policy_body, folder_id, folder_name, rule_name, privileges, mfa=mfa)
        created = client.create_security_policy(policy_body)
        req.audit("policy.create", {"env_name": req.env_name, "resource_group_id": rg_id, "folder_id": folder_id,
                                    "policy_name": name, "policy_id": created.get("id")})
        return req.send_json(201, {"policy": engine.summarize_security_policy(created)})

    # ENG2-05: PUT replaces the whole policy and OPA offers no ETag/If-Match for it, so this is a read-modify-write: wizard
    # writes to one policy are serialised, and the policy is re-read right before the PUT -- if it changed, nothing is written
    # and the admin is asked to reload (409). That narrows the window to one round trip; it cannot close it.
    with _policy_write_lock(req.env_id, policy_id):
        current = client.get_security_policy(policy_id)
        if not isinstance(current, dict):
            return req.send_json(502, {"error": "OPA returned an unreadable policy; try again."})
        if (current.get("resource_group") or {}).get("id") != rg_id:
            return req.send_json(400, {"error": "That policy does not belong to this resource group."})
        before = policy.policy_fingerprint(current)
        working = json.loads(json.dumps(current))
        working["principals"] = policy.merge_principals(working.get("principals"), group_refs, workload_role_refs)
        # UI-01: a rule whose selector already names more than just this one folder can't be safely replaced from this
        # single-folder form -- refuse rather than silently dropping the other folders' access.
        try:
            policy.upsert_folder_rule_in_policy(working, folder_id, folder_name, rule_name, privileges, mfa=mfa)
        except policy.MultiTargetRuleError as exc:
            return req.send_json(409, {"error": str(exc)})
        # The re-read and the PUT go out back to back: any rate-limit wait happens BEFORE the re-read, and the PUT itself never
        # waits (a 429 on it re-waits and re-reads here, a few times at most).
        for attempt in range(POLICY_WRITE_ATTEMPTS):
            client.wait_for_rate_limit()
            latest = client.get_security_policy(policy_id)
            if policy.policy_fingerprint(latest) != before:
                return req.send_json(409, {
                    "error": "This policy was changed in OPA while your change was being prepared. "
                             "Nothing was saved -- reload the policy and try again.",
                })
            try:
                client.update_security_policy(policy_id, working, rate_limit_wait=False)
                break
            except engine.OpaApiError as exc:
                if exc.status != 429 or attempt == POLICY_WRITE_ATTEMPTS - 1:
                    raise
        updated = client.get_security_policy(policy_id)
    req.audit("policy.update", {"env_name": req.env_name, "resource_group_id": rg_id, "folder_id": folder_id, "policy_id": policy_id})
    return req.send_json(200, {"policy": engine.summarize_security_policy(updated)})


def create_group(req):
    payload = req.payload if isinstance(req.payload, dict) else {}
    if not req.require_okta_client():
        return
    name = (payload.get("name") or "").strip()
    if not name:
        return req.send_json(400, {"error": "name is required"})
    wc = _write_clients(req, need_okta=True)
    if wc is None:
        return
    client, okta = wc

    app = okta.find_privileged_access_app()
    okta_group = okta.create_group(name, payload.get("description", ""))
    okta.create_group_push_mapping(app["id"], okta_group["id"], name)

    opa_group = None
    for _attempt in range(GROUP_PUSH_PROPAGATION_RETRIES):
        matches = client.list_groups(contains=name)
        opa_group = next((g for g in matches if g.get("name") == name), None)
        if opa_group:
            break
        time.sleep(GROUP_PUSH_PROPAGATION_DELAY_SECS)

    if not opa_group:
        req.audit("group.create", {"env_name": req.env_name, "name": name, "visible_in_opa": False})
        return req.send_json(202, {
            "created_in_okta": True,
            "pushed": True,
            "visible_in_opa": False,
            "message": f"Group '{name}' was created in Okta and pushed, but hasn't appeared in "
                       "OPA yet. Try refreshing the group list in a few seconds.",
        })

    # Every group this dashboard creates is meant to be usable by the dashboard itself without an extra manual step: add the
    # service account to it now. Non-blocking: a failure here is surfaced as a warning and never undoes the group creation.
    service_account_added = False
    service_account_warning = None
    try:
        me = client.get_current_user()
        client.add_user_to_group(name, me["name"])
        service_account_added = True
    except engine.OpaApiError as exc:
        service_account_warning = f"Group created, but couldn't automatically add the service account to it: {exc}"

    req.audit("group.create", {"env_name": req.env_name, "name": name, "visible_in_opa": True, "group_id": (opa_group or {}).get("id")})
    return req.send_json(201, {
        "created_in_okta": True,
        "pushed": True,
        "visible_in_opa": True,
        "group": opa_group,
        "service_account_added": service_account_added,
        "service_account_warning": service_account_warning,
    })


def join_group(req):
    payload = req.payload if isinstance(req.payload, dict) else {}
    group_id = payload.get("group_id")
    if not group_id:
        return req.send_json(400, {"error": "group_id is required"})
    wc = _write_clients(req)
    if wc is None:
        return
    client = wc[0]
    group = next((g for g in client.list_groups() if g.get("id") == group_id), None)
    if not group:
        return req.send_json(404, {"error": f"Unknown group id '{group_id}'"})
    me = client.get_current_user()
    client.add_user_to_group(group["name"], me["name"])
    req.audit("service_account.join_group", {"env_name": req.env_name, "group_id": group_id})
    return req.send_json(200, {"added": True, "group_id": group_id})


# ---------------------------------------------------------------------------------------------------------------------
# the folder plan: save a template, preview (reads only), execute, delete a folder, remove a member
# ---------------------------------------------------------------------------------------------------------------------
def save_csv(req):
    payload = req.payload if isinstance(req.payload, dict) else {}
    try:
        csv_path = _writable_template_csv_path(req, payload.get("file"))
    except _CsvWriteRefused as exc:
        return req.send_json(409, {"error": str(exc)})
    rows = payload.get("rows") or []
    if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
        return req.send_json(400, {"error": "rows must be a list of objects"})
    buf = io.StringIO()
    writer = _csv.DictWriter(buf, fieldnames=FOLDER_TEMPLATE_FIELDS)
    writer.writeheader()
    for row in rows:
        writer.writerow({"path": row.get("path", ""), "description": row.get("description", "")})
    # Atomic (temp file + os.replace): a crash mid-save can't leave a truncated template behind.
    try:
        mode = csv_path.stat().st_mode & 0o777  # keep an existing template's permissions
    except OSError:
        mode = 0o600
    engine._atomic_write_text(str(csv_path), buf.getvalue(), mode=mode)
    engine.log("INFO", f"Saved {len(rows)} row(s) to {csv_path.name}")
    req.audit("csv.save", {"file": csv_path.name, "row_count": len(rows)})
    return req.send_json(200, {"saved": True, "file": csv_path.name, "row_count": len(rows)})


def preview(req):
    payload = req.payload if isinstance(req.payload, dict) else {}
    rg_id, proj_id = payload.get("resource_group_id"), payload.get("project_id")
    if not rg_id or not proj_id:
        return req.send_json(400, {"error": "resource_group_id and project_id are required"})
    _validate_ids(resource_group_id=rg_id, project_id=proj_id)
    # A preview only reads: it uses the reporting credential, never the write credential.
    ordered_paths, _descriptions, existing, collisions, invalid_names, name_in_use, case_variants = _run_pipeline(
        req.client, payload.get("rows") or [], rg_id, proj_id)
    result = _plan_dict(ordered_paths, existing, collisions, name_in_use, case_variants)
    result["invalid_names"] = invalid_names
    return req.send_json(200, result)


def execute(req):
    payload = req.payload if isinstance(req.payload, dict) else {}
    rg_id, proj_id = payload.get("resource_group_id"), payload.get("project_id")
    if not rg_id or not proj_id:
        return req.send_json(400, {"error": "resource_group_id and project_id are required"})
    _validate_ids(resource_group_id=rg_id, project_id=proj_id)
    wc = _write_clients(req)
    if wc is None:
        return
    client = wc[0]
    ordered_paths, descriptions, existing, collisions, invalid_names, _name_in_use, _case = _run_pipeline(
        client, payload.get("rows") or [], rg_id, proj_id)
    if invalid_names:
        return req.send_json(400, {"error": "Invalid folder name(s); fix and retry.", "invalid_names": invalid_names})
    results = plan.execute_plan(client, rg_id, proj_id, ordered_paths, descriptions, existing)
    output_path = Path(req.csv_dir()) / f"folders_result_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.csv"
    # ENG2-06: folders now exist -- a failure to write the results file must not also lose the audit entry and the response.
    try:
        plan.write_results_csv(output_path, results)
        output_file = output_path.name
        engine.log("INFO", f"Execute complete: results written to {output_file}")
    except OSError as exc:
        output_file = None
        engine.log_error("http", "op.error", "The execute finished, but its results file could not be written.", exc, level="ERROR")
    req.audit("folders.execute", {
        "env_name": req.env_name, "resource_group_id": rg_id, "project_id": proj_id,
        "output_file": output_file, "folder_count": len(results),
        "created": sum(1 for r in results if r[2] == "created"),
        "errors": sum(1 for r in results if r[2] == "error"),
    })
    return req.send_json(200, {
        "results": [_row_dict(*r) for r in results],
        "collisions": {name: ["/".join(p) for p in paths] for name, paths in collisions.items()},
        "output_file": output_file,
    })


def delete_folder(req):
    rg_id, proj_id, folder_id = req.params["rg"], req.params["proj"], req.params["folder"]
    if not rg_id or not proj_id or not folder_id:
        return req.send_json(400, {"error": "missing resource_group_id, project_id, or folder_id"})
    _validate_ids(resource_group_id=rg_id, project_id=proj_id, folder_id=folder_id)
    wc = _write_clients(req)
    if wc is None:
        return
    client = wc[0]
    # The raw API gives no cascade guarantee for a non-empty folder, so a non-empty folder is refused rather than risk orphaning
    # or mass-deleting its contents.
    items = client.list_folder_items(rg_id, proj_id, folder_id)
    if items:
        return req.send_json(409, {"error": f"Folder is not empty ({len(items)} item(s) inside) -- "
                                            "remove or move its contents first, then delete it."})
    client.delete_folder(rg_id, proj_id, folder_id)
    req.audit("folder.delete", {"env_name": req.env_name, "resource_group_id": rg_id, "project_id": proj_id, "folder_id": folder_id})
    return req.send_json(200, {"deleted": folder_id})


def remove_member(req):
    group_id = req.params["group"]
    user_name = unquote(req.params["user"].rstrip("/"))
    if not group_id or not user_name:
        return req.send_json(400, {"error": "missing group_id or user_name"})
    wc = _write_clients(req)
    if wc is None:
        return
    client = wc[0]
    group = next((g for g in client.list_groups() if g.get("id") == group_id), None)
    if not group:
        return req.send_json(404, {"error": f"Unknown group id '{group_id}'"})
    client.remove_user_from_group(group["name"], user_name)
    req.patch_scan_member_removed(group_id, user_name)
    req.audit("group.remove_member", {"env_name": req.env_name, "group_id": group_id, "user_name": user_name})
    return req.send_json(200, {"removed": True, "group_id": group_id, "user_name": user_name})
