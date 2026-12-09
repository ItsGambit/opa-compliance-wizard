"""OPA Compliance Wizard add-on: Folder Builder (5.62.0).

Creates OPA vault folders, resource groups, projects and security policies, can change an existing policy, and can create an
Okta group and push it to OPA. It is the only part of the tool that writes to OPA or Okta, and it is not part of the main
download: it is a separate signed package, installed on purpose (docs/folder-builder-addon.md), with the same version as the tool.

Core loads this package only after checking its signature and every file (addons.py) and calls `register` once. What it may hand
to core is deliberately small: its routes (all under /api/addons/folder-builder/), the audit actions it may write, and one hook
that lets it forget its credentials when an environment is deleted.
"""
import re

from . import clients, credentials, plan, policy, routes  # noqa: F401  (imported here, once, so nothing is imported lazily later)

ADDON = "folder-builder"
P = "/api/addons/folder-builder/"
_RG = r"resource_groups/(?P<rg>[^/]+)"
_PROJ = r"/projects/(?P<proj>[^/]+)"
RG_ID = "aaaaaaaa-0000-4000-8000-000000000001"
PROJ_ID = "aaaaaaaa-0000-4000-8000-000000000002"
FOLDER_ID = "aaaaaaaa-0000-4000-8000-000000000003"

AUDIT_ACTIONS = ("resource_group.create", "project.create", "policy.create", "policy.update", "group.create",
                 "service_account.join_group", "csv.save", "folders.execute", "folder.delete", "group.remove_member",
                 "addon.credentials_saved", "addon.credentials_removed")


def register(api):
    r = api.route
    e = re.escape(P)
    # (method, pattern, handler, permission, needs the fresh second factor, a sample path)
    r("GET", f"^{e}status$", routes.status, "live_read", sample=P + "status")
    r("POST", f"^{e}credentials$", routes.save_credentials, "tenant_write", unlock=True, sample=P + "credentials")
    r("DELETE", f"^{e}credentials$", routes.remove_credentials, "tenant_write", unlock=True, sample=P + "credentials")
    r("POST", f"^{e}resource_groups$", routes.create_resource_group, "tenant_write", unlock=True, sample=P + "resource_groups")
    r("POST", f"^{e}{_RG}/projects$", routes.create_project, "tenant_write", unlock=True, sample=f"{P}resource_groups/{RG_ID}/projects")
    r("POST", f"^{e}{_RG}{_PROJ}/folders/(?P<folder>[^/]+)/policy$", routes.folder_policy, "tenant_write", unlock=True,
      sample=f"{P}resource_groups/{RG_ID}/projects/{PROJ_ID}/folders/{FOLDER_ID}/policy")
    r("DELETE", f"^{e}{_RG}{_PROJ}/folders/(?P<folder>[^/]+)$", routes.delete_folder, "tenant_write", unlock=True,
      sample=f"{P}resource_groups/{RG_ID}/projects/{PROJ_ID}/folders/{FOLDER_ID}")
    r("POST", f"^{e}groups$", routes.create_group, "tenant_write", unlock=True, sample=P + "groups")
    r("DELETE", f"^{e}groups/(?P<group>[^/]+)/members/(?P<user>[^/]+)$", routes.remove_member, "tenant_write", unlock=True,
      sample=P + "groups/g1/members/someone")
    r("POST", f"^{e}service_account/groups$", routes.join_group, "tenant_write", unlock=True, sample=P + "service_account/groups")
    r("POST", f"^{e}csv$", routes.save_csv, None, needs_env=False, sample=P + "csv")
    r("POST", f"^{e}preview$", routes.preview, "live_read", sample=P + "preview")
    r("POST", f"^{e}execute$", routes.execute, "tenant_write", unlock=True, sample=P + "execute")
    api.declare_audit_actions(*AUDIT_ACTIONS)
    api.on_environment_deleted(credentials.forget)
    credentials.ensure_state()
