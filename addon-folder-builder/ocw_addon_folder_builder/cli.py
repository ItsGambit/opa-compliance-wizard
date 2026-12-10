"""Folder Builder: the command line (5.62.0), `python -m ocw_addon_folder_builder.cli --csv folders.csv ...`.

Dry run by default; add --execute to create the folders. It reads the OPA service credentials from the environment or from the
dashboard's active environment, as the engine's command line used to. This is the add-on's own copy: core has no command line
that creates anything."""
import argparse
import os
import sys
from datetime import datetime, timezone

import create_secret_folders as engine

from . import clients, plan

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
_CLI_CREDENTIAL_VARS = (engine.ENV_BASE_DOMAIN, engine.ENV_TEAM_NAME, engine.ENV_KEY_ID, engine.ENV_KEY_SECRET)


def _resolve_cli_credentials():
    """ENG2-13 (external review, 2026-10-05): ONE source, all four values --
    all from the environment (shell or .env), else all from the
    dashboard's active environment. Mixing field by field let a leftover
    OPA_TEAM_NAME (or a preview-org OPA_BASE_DOMAIN) combine with
    production's key while the engine.log said the dashboard environment was in
    use. A partial set in the environment now stops with the names that
    are missing."""
    from_env = {name: os.environ.get(name, "").strip() for name in _CLI_CREDENTIAL_VARS}
    supplied = [name for name, value in from_env.items() if value]
    if supplied and len(supplied) < len(_CLI_CREDENTIAL_VARS):
        missing = [name for name in _CLI_CREDENTIAL_VARS if not from_env[name]]
        engine.die(
            f"Only some credentials are set in the environment/.env ({', '.join(supplied)}); missing: "
            f"{', '.join(missing)}. Set all four, or unset them all to use the dashboard's active environment."
        )
    if supplied:
        return tuple(from_env[name] for name in _CLI_CREDENTIAL_VARS)
    try:
        active = engine.get_active_environment_credentials()
    except engine.CredentialStoreUnavailable as exc:
        engine.die(str(exc))
    if not active:
        engine.die(
            f"No credentials found. Set {', '.join(_CLI_CREDENTIAL_VARS)} as environment variables or in a "
            "local .env file, or activate an environment in the dashboard."
        )
    values = tuple((active.get(field) or "").strip() for field in ("base_domain", "team_name", "key_id", "key_secret"))
    missing = [name for name, value in zip(_CLI_CREDENTIAL_VARS, values) if not value]
    if missing:
        engine.die(f"The dashboard's active environment ('{active.get('name')}') is missing: {', '.join(missing)}.")
    engine.log("INFO", f"Using credentials from the dashboard's active environment ('{active.get('name')}').")
    return values


def main():
    parser = argparse.ArgumentParser(
        description="Bulk-create Okta Privileged Access secret folders from a CSV of paths."
    )
    parser.add_argument("--csv", required=True, help="Path to input CSV (columns: path, description)")
    parser.add_argument("--resource-group-id", required=True)
    parser.add_argument("--project-id", required=True)
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Actually create folders. Without this flag, only a dry-run preview is shown.",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Output results CSV path (default: folders_result_<timestamp>.csv). Must not exist unless --force.",
    )
    parser.add_argument("--force", action="store_true", help="Allow --output to overwrite an existing file.")
    args = parser.parse_args()

    if not os.path.isfile(args.csv):
        engine.die(f"CSV file not found: {args.csv}")

    base_domain, team_name, key_id, key_secret = _resolve_cli_credentials()

    engine.log("INFO", f"OPA Secret Folder Bulk Creator v{engine.SCRIPT_VERSION}")
    engine.log("INFO", f"Mode: {'EXECUTE' if args.execute else 'DRY-RUN (no changes will be made)'}")

    ordered_paths, descriptions = plan.parse_csv(args.csv)
    if not ordered_paths:
        engine.die("No usable paths found in CSV.")

    plan.validate_names(ordered_paths)
    collisions = plan.detect_name_collisions(ordered_paths)
    case_variants = plan.detect_case_variant_names(ordered_paths)

    try:
        client = clients.OpaWriteClient(base_domain, team_name, key_id, key_secret)
        existing, name_in_use = plan.resolve_existing_folders(client, args.resource_group_id, args.project_id, ordered_paths)
    except engine.OpaApiError as e:  # network failures are OpaApiError too since 5.40.6 (ENG2-06)
        engine.die(f"Failed during setup/lookup: {e}")

    plan.print_plan(ordered_paths, existing, collisions, name_in_use, case_variants)

    if not args.execute:
        engine.log("INFO", "Dry-run complete. Re-run with --execute to actually create the folders above.")
        return

    # ENG2-13: the results file is opened BEFORE anything is created -- a
    # bad directory used to fail only after every folder existed, losing
    # the record -- and an existing file is never overwritten silently.
    output_path = args.output or f"folders_result_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.csv"
    try:
        results_file = open(output_path, "w" if args.force else "x", newline="", encoding="utf-8")
    except FileExistsError:
        engine.die(f"{output_path} already exists. Choose another --output, or add --force to overwrite it.")
    except OSError as e:
        engine.die(f"Cannot write the results file {output_path}: {e.strerror}")
    with results_file:
        results = plan.execute_plan(client, args.resource_group_id, args.project_id, ordered_paths, descriptions, existing)
        plan._write_results_rows(results_file, results)
    engine.log("INFO", f"Results written to {output_path}")

    created = sum(1 for r in results if r[2] == "created")
    skipped = sum(1 for r in results if r[2] == "skipped_exists")
    errors = sum(1 for r in results if r[2] == "error")
    engine.log("SUCCESS", f"Done. Created={created} Skipped(existing)={skipped} Errors={errors}")
    if errors:
        sys.exit(1)


if __name__ == "__main__":
    main()
