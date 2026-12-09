"""The Folder Builder add-on's write clients (5.62.0).

Core's OpaClient and OktaClient only read: their transport refuses every other request. These two classes widen the allowed
methods at construction and add the calls that create, change and delete things. They are built only from the add-on's own
write credential (see credentials.py); core never builds one.
"""
import urllib.parse

import create_secret_folders as engine

WRITE_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "DELETE"})

# Paths that only the write calls use (they used to sit in the engine file).
GROUP_MEMBERS_PATH = engine.GROUPS_PATH + "/{group_name}/users"
GROUP_MEMBER_ITEM_PATH = GROUP_MEMBERS_PATH + "/{user_name}"


class OpaWriteClient(engine.OpaClient):
    def __init__(self, base_domain, team_name, key_id, key_secret):
        super().__init__(base_domain, team_name, key_id, key_secret, allow_methods=WRITE_METHODS)

    def create_resource_group(self, name, description="", delegated_resource_admin_group_ids=None):
        """Confirmed live: OPA requires at least one group in
        delegated_resource_admin_groups to create a resource group."""
        path = engine.RESOURCE_GROUPS_PATH.format(team=self.team_name)
        body = {engine.FIELD_NAME: name}
        if description:
            body[engine.FIELD_DESCRIPTION] = description
        if delegated_resource_admin_group_ids:
            body["delegated_resource_admin_groups"] = [
                {"id": gid} for gid in delegated_resource_admin_group_ids
            ]
        return self.request("POST", path, body=body)

    def create_project(self, resource_group_id, name):
        path = engine.PROJECTS_PATH.format(team=self.team_name, resource_group_id=engine._path_id(resource_group_id))
        return self.request("POST", path, body={engine.FIELD_NAME: name})

    def add_user_to_group(self, group_name, user_name):
        """Adds a user (human OR service) to a group directly via OPA's own
        membership API -- independent of, and in addition to, whatever
        membership a group already has via Okta Group Push. This is how a
        service-user API key (which has no Okta identity and so can never
        be an Okta group member) can still gain a security-policy grant
        that targets a user_group principal. Requires the caller to hold
        the `pam_admin` role (per the API spec) -- raises OpaApiError (403)
        if it doesn't."""
        path = GROUP_MEMBERS_PATH.format(team=self.team_name, group_name=urllib.parse.quote(group_name, safe=""))
        return self.request("POST", path, body={"name": user_name})

    def remove_user_from_group(self, group_name, user_name):
        """Symmetric counterpart to add_user_to_group(). Not currently
        wired into the dashboard UI (nothing asked for it yet), but kept
        alongside it since the API supports it and every other create/
        delete pair in this engine is symmetric too."""
        path = GROUP_MEMBER_ITEM_PATH.format(
            team=self.team_name,
            group_name=urllib.parse.quote(group_name, safe=""),
            user_name=urllib.parse.quote(user_name, safe=""),
        )
        return self.request("DELETE", path, idempotent=True)

    def create_security_policy(self, policy_body):
        path = engine.SECURITY_POLICY_PATH.format(team=self.team_name)
        return self.request("POST", path, body=policy_body)

    def update_security_policy(self, security_policy_id, policy_body, rate_limit_wait=True):
        """PUT is a full replace, not a patch -- confirmed live 2026-08-14
        (returns 204, no body). Callers must GET the current policy first
        and submit the complete modified object; see
        upsert_folder_rule_in_policy for the one place that matters here.
        rate_limit_wait=False: sent at once, a 429 is raised rather than
        waited out (see http_json_request; ENG2-05)."""
        path = engine.SECURITY_POLICY_ITEM_PATH.format(team=self.team_name, security_policy_id=engine._path_id(security_policy_id))
        return self.request("PUT", path, body=policy_body, rate_limit_wait=rate_limit_wait, idempotent=True)

    def delete_security_policy(self, security_policy_id):
        path = engine.SECURITY_POLICY_ITEM_PATH.format(team=self.team_name, security_policy_id=engine._path_id(security_policy_id))
        return self.request("DELETE", path, idempotent=True)

    def create_folder(self, resource_group_id, project_id, name, description, parent_id=None):
        path = engine.FOLDERS_COLLECTION_PATH.format(
            team=self.team_name, resource_group_id=engine._path_id(resource_group_id), project_id=engine._path_id(project_id)
        )
        body = {engine.FIELD_NAME: name}
        if description:
            body[engine.FIELD_DESCRIPTION] = description
        if parent_id:
            body[engine.FIELD_PARENT_ID] = parent_id
        return self.request("POST", path, body=body)

    def delete_folder(self, resource_group_id, project_id, folder_id):
        """The API gives no cascade guarantee for a folder that still has
        children, and CreateSecretFolder's docs confirm nested creation is
        gated by a `folder_create` security-policy privilege separate from
        top-level creation -- there's no reason to assume delete is any
        less strict, and no safe way to find out by experiment (a wrong
        guess either orphans real data or mass-deletes it). Callers MUST
        check list_folder_items() first and refuse to delete a non-empty
        folder; see the server route."""
        path = engine.FOLDER_ITEM_PATH.format(
            team=self.team_name, resource_group_id=engine._path_id(resource_group_id), project_id=engine._path_id(project_id), folder_id=engine._path_id(folder_id)
        )
        return self.request("DELETE", path, idempotent=True)


class OktaWriteClient(engine.OktaClient):
    def __init__(self, org_url, api_token):
        super().__init__(org_url, api_token, allow_methods=WRITE_METHODS)

    def create_group(self, name, description=""):
        body = {"profile": {"name": name, "description": description or ""}}
        return self.request("POST", "/api/v1/groups", body=body)

    def create_group_push_mapping(self, app_id, source_group_id, target_group_name):
        path = f"/api/v1/apps/{app_id}/group-push/mappings"
        body = {"sourceGroupId": source_group_id, "status": "ACTIVE", "targetGroupName": target_group_name}
        return self.request("POST", path, body=body)
