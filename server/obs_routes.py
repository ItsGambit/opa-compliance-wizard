"""5.59.0 observability contract, part 2: the route-template table.

Every route the server answers has ONE template here. The request log line
(`route`), the error ring, the metrics labels and the Logs filter all use
these strings and nothing else: never the raw path, never a query string,
never an id from the path. A path that matches no template is `other` (API)
or `static` (everything else).

`:name` style segments each match exactly one path segment. The existing
routes are the ones in tests/test_http_authz_matrix.py (the test
tests/test_observability_contracts.py asserts the two lists agree, so a new
route cannot ship without a template). `since` says when a route appears:
None (already shipped), "5.58.2" (the leak-fix release this one is rebased
onto) or "5.59.0" (new in this release).

Plain data and one matcher; standard library only.
"""
import re
from collections import namedtuple

RouteTemplate = namedtuple("RouteTemplate", "method template kind since")


def R(method, template, kind, since=None):
    return RouteTemplate(method, template, kind, since)


# kind: public | open | admin | env | session | mixed (same words as the authorisation matrix)
ROUTE_TABLE = (
    R("GET", "/api/version", "public"),
    R("GET", "/healthz", "public"),
    R("GET", "/api/whoami", "open"),
    R("GET", "/api/environments", "open"),
    R("GET", "/api/banner", "open"),
    R("GET", "/api/settings/status", "open"),
    R("GET", "/api/settings/environments", "open"),
    R("POST", "/api/settings/unlock", "open"),
    R("POST", "/api/settings/lock", "open"),
    R("GET", "/api/environments/:name/okta/key", "env"),
    R("GET", "/api/environments/:name/refresh/status", "env"),
    R("GET", "/api/environments/:name/sync/status", "env"),
    R("GET", "/api/environments/:name/integrity", "env"),
    R("GET", "/api/environments/:name/reports/:report/export.csv", "env"),
    R("GET", "/api/environments/:name/okta_admins", "env"),
    R("GET", "/api/environments/:name/ad_account_changes", "env"),
    R("GET", "/api/environments/:name/access_map/expand", "env"),
    R("GET", "/api/environments/:name/access_map/search", "env"),
    R("GET", "/api/environments/:name/access_map/paths", "env"),
    R("GET", "/api/environments/:name/access_map/find", "env"),
    R("GET", "/api/environments/:name/okta_apps_policies", "env"),
    R("GET", "/api/environments/:name/okta_apps_policies/links", "env"),
    R("GET", "/api/environments/:name/okta_apps_policies/search", "env"),
    R("GET", "/api/environments/:name/okta_apps_policies/policy", "env"),
    R("GET", "/api/environments/:name/change_history/status", "env"),
    R("GET", "/api/environments/:name/change_history/object", "env"),
    R("GET", "/api/environments/:name/change_history/diff", "env"),
    R("GET", "/api/environments/:name/change_history/export.json", "env"),
    R("GET", "/api/environments/:name/change_history/feed.csv", "env"),
    R("GET", "/api/environments/:name/change_history", "env"),
    R("GET", "/api/environments/:name/cross_checks", "env"),
    R("GET", "/api/environments/:name/config_snapshots/diff", "env"),
    R("GET", "/api/environments/:name/config_snapshots/export", "env"),
    R("GET", "/api/environments/:name/config_snapshots", "env"),
    R("GET", "/api/overview", "mixed"),
    R("GET", "/api/overview/people", "admin"),
    R("GET", "/api/overview/privileged", "admin"),
    R("GET", "/api/archives/orphaned", "admin"),
    R("GET", "/api/reports", "env"),
    R("GET", "/api/reports/:report", "env"),
    R("GET", "/api/resources/:folder/history", "env"),
    R("GET", "/api/active_directory_connections/:rg/discovery_config", "session"),
    R("GET", "/api/resource_groups", "session"),
    R("GET", "/api/resource_groups/:rg/projects", "session"),
    R("GET", "/api/groups", "session"),
    R("GET", "/api/resource_groups/:rg/projects/:project/folders", "session"),
    R("GET", "/api/resource_groups/:rg/projects/:project/secrets_access_report", "session"),
    R("GET", "/api/service_accounts_report", "session"),
    R("GET", "/api/resource_groups/:rg/security_policies", "session"),
    R("GET", "/api/workload_roles", "session"),
    R("GET", "/api/service_account", "session"),
    R("GET", "/api/access/model", "session"),
    R("GET", "/api/access/bootstrap/status", "session"),
    R("GET", "/api/access/bootstrap/result", "session"),
    R("POST", "/api/evidence_packages/prepare", "env"),
    R("GET", "/api/evidence_packages/:job/download", "open"),
    R("GET", "/api/evidence_packages/:job", "open"),
    R("GET", "/api/csv_files", "open"),
    R("GET", "/api/csv", "open"),
    R("GET", "/api/audit_log", "admin"),
    R("GET", "/api/access_control", "admin"),
    R("GET", "/api/upgrade/status", "admin"),
    R("GET", "/api/upgrade/bundle", "admin"),
    R("GET", "/api/upgrade/report", "admin"),
    R("POST", "/api/upgrade/settings", "admin"),
    R("POST", "/api/upgrade/check", "admin"),
    R("POST", "/api/upgrade/preview", "admin"),
    R("POST", "/api/upgrade/request", "admin"),
    R("GET", "/api/upgrade/notice", "open"),
    R("GET", "/api/shared_permissions", "admin"),
    R("POST", "/api/banner", "admin"),
    R("POST", "/api/access_control/prepare", "admin"),
    R("POST", "/api/access_control/save", "admin"),
    R("POST", "/api/audit_log/backfill_mfa", "admin"),
    R("POST", "/api/environment_changes/save", "open"),
    R("POST", "/api/shared_permissions", "admin"),
    R("POST", "/api/environments", "open"),
    R("POST", "/api/environments/:name/activate", "env"),
    R("POST", "/api/environments/:name/share", "env"),
    R("POST", "/api/environments/:name/okta/key", "env"),
    R("POST", "/api/environments/:name/okta/key/promote", "env"),
    R("POST", "/api/environments/:name/okta/test", "env"),
    R("POST", "/api/environments/:name/sync/reset_watermark", "env"),
    R("POST", "/api/environments/:name/sync_schedule", "env"),
    R("POST", "/api/environments/:name/refresh/cancel", "env"),
    R("POST", "/api/environments/:name/refresh", "env"),
    R("POST", "/api/environments/:name/sync/start", "env"),
    R("POST", "/api/environments/:name/sync/import_csv", "env"),
    R("POST", "/api/environments/:name/change_history/rebuild", "env"),
    R("POST", "/api/environments/:name/okta_snapshots/capture", "env"),
    R("POST", "/api/environments/:name/okta_admins/export_log", "env"),
    R("POST", "/api/environments/:name/access_map/export_log", "env"),
    R("POST", "/api/environments/:name/access_explorer/export_log", "env"),
    R("POST", "/api/access/bootstrap/start", "session"),
    R("POST", "/api/access/users/:user/resource_access", "session"),
    R("DELETE", "/api/archives/:id", "admin"),
    R("DELETE", "/api/environments/:name", "env"),
    # --- 5.58.2 (rebased in) ---
    R("GET", "/api/server_health", "admin", "5.58.2"),
    R("GET", "/api/diagnostics", "admin", "5.58.2"),
    # --- 5.59.0, new (spec sections 6.3, 7, 8, 9, 11) ---
    R("GET", "/api/status", "open", "5.59.0"),
    R("GET", "/api/health/system", "admin", "5.59.0"),
    R("POST", "/api/health/check_now", "admin", "5.59.0"),
    R("GET", "/api/logs", "admin", "5.59.0"),
    R("GET", "/api/logs/download", "admin", "5.59.0"),
    R("GET", "/api/logs/settings", "admin", "5.59.0"),
    R("POST", "/api/logs/settings", "admin", "5.59.0"),
    R("GET", "/api/activity", "admin", "5.59.0"),
    R("GET", "/api/upgrade/whats_new", "admin", "5.59.0"),
    R("GET", "/api/alerts/settings", "admin", "5.59.0"),
    R("POST", "/api/alerts/settings", "admin", "5.59.0"),
    R("POST", "/api/alerts/test", "admin", "5.59.0"),
    R("GET", "/api/storage/status", "admin", "5.69.0"),
    R("POST", "/api/storage/check", "admin", "5.69.0"),
    R("POST", "/api/storage/acknowledge", "admin", "5.69.0"),
    R("POST", "/api/storage/settings", "admin", "5.69.0"),
    # --- 5.72.0: encrypted backups
    R("GET", "/api/backups/status", "admin", "5.72.0"),
    R("POST", "/api/backups/challenge", "admin", "5.72.0"),
    R("POST", "/api/backups/confirm_key", "admin", "5.72.0"),
    R("POST", "/api/backups/real_check", "admin", "5.72.0"),
    R("POST", "/api/backups/settings", "admin", "5.72.0"),
    # --- 5.71.0: the report sheet, the zip, the framework groupings and the framework list
    R("GET", "/api/environments/:name/reports/:report/export.zip", "env", "5.71.0"),
    R("GET", "/api/environments/:name/reports/:report/production", "env", "5.71.0"),
    R("GET", "/api/environments/:name/groupings", "env", "5.71.0"),
    R("GET", "/api/frameworks", "open", "5.71.0"),
    # --- 5.62.0: add-ons. Core knows only these; an add-on's own routes get their templates when it is loaded (add_templates), and
    # anything else under its prefix is the catch-all below (so no path, id or query of an add-on is ever a log label).
    R("GET", "/api/addons", "open", "5.62.0"),
    R("POST", "/api/addons/enable", "admin", "5.62.0"),
    R("POST", "/api/addons/disable", "admin", "5.62.0"),
    R("POST", "/api/addons/unlock", "open", "5.62.0"),
    R("GET", "/api/addons/:name/:route", "open", "5.62.0"),
    R("POST", "/api/addons/:name/:route", "open", "5.62.0"),
    R("DELETE", "/api/addons/:name/:route", "open", "5.62.0"),
)

TEMPLATES = frozenset(r.template for r in ROUTE_TABLE)
NEW_ROUTES = tuple(r for r in ROUTE_TABLE if r.since == "5.59.0")
OTHER = "other"
STATIC = "static"


def _compile(template):
    parts = []
    for seg in template.split("/"):
        parts.append("[^/]+" if seg.startswith(":") else re.escape(seg))
    return re.compile("^" + "/".join(parts) + "$")


_COMPILED = tuple((r.method, _compile(r.template), r.template) for r in ROUTE_TABLE)


_ADDON_TEMPLATES = []   # [(method, compiled, template)] registered while an add-on is loaded (see addons.load)


def add_templates(rows):
    """5.62.0: rows of (method, template) for a loaded add-on's routes, with `:name` segments. Replaces what that add-on gave before."""
    for method, template in rows:
        entry = (method, _compile(template), template)
        if entry[2] not in [e[2] for e in _ADDON_TEMPLATES if e[0] == method]:
            _ADDON_TEMPLATES.append(entry)


def template_for(method, path):
    """The route template for a request, or `other` (an /api path or /healthz
    that matches nothing) or `static` (anything else). `path` may carry a
    query string; it is dropped. Exact matches win over parameterised ones,
    and the first parameterised match in table order wins."""
    path = path.split("?", 1)[0].split("#", 1)[0]
    for m, rx, template in _ADDON_TEMPLATES:
        if m == method and rx.match(path):
            return template
    if path in TEMPLATES:
        for r in ROUTE_TABLE:
            if r.method == method and r.template == path:
                return path
    for m, rx, template in _COMPILED:
        if m == method and rx.match(path):
            return template
    if path.startswith("/api/") or path == "/healthz":
        return OTHER
    return STATIC
