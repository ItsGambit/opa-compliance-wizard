"""Fictional worlds for the selector-naming tests (5.68.0). Every id is a random-looking UUID from a seeded generator (stable between runs);
every name, domain and label is a placeholder."""
import random
import uuid

import create_secret_folders as engine
import selector_naming as naming


class Ids:
    def __init__(self, seed=6800):
        self._rng = random.Random(seed)

    def __call__(self):
        return str(uuid.UUID(int=self._rng.getrandbits(128), version=4))


def server(ids, host, labels=None, state="ACTIVE", rg="rg-a", deleted=None, project="proj-a", **extra):
    return {"id": ids(), "hostname": host, "labels": labels if labels is not None else {}, "state": state, "deleted_at": deleted,
            "os": extra.pop("os", "Ubuntu 24.04"), "os_type": extra.pop("os_type", "linux"), "project_id": project,
            "project_name": "Example Project", "resource_group_id": rg, **extra}


def ad_account(ids, name, domain="example.test", account_type="INDIVIDUAL", status="MATCH", owner=None, rg="rg-a", **extra):
    out = {"id": ids(), "account_name": name, "sam_account_name": extra.pop("sam", name), "upn": extra.pop("upn", f"{name}@{domain}" if domain else None),
           "domain": {"id": "dom", "name": domain} if domain else None, "account_type": account_type, "match_status": status,
           "project_id": "proj-a", "project_name": "Example Project", "resource_group_id": rg}
    if owner is not None:
        out["matched_user"] = {"id": owner, "name": extra.pop("owner_name", "Example Person")}
    out.update(extra)
    return out


def db_account(ids, name, connection="conn-1", rg="rg-a"):
    return {"id": ids(), "account_name": name, "database_connection": {"id": connection, "name": "Example DB"},
            "project_id": "proj-a", "project_name": "Example Project", "resource_group_id": rg}


def user(uid, groups=(), groups_error=False):
    out = {"id": uid, "name": f"person-{uid[:4]}", "groups": [{"id": g, "name": g} for g in groups]}
    if groups_error:
        out["groups_error"] = True
    return out


def namer(servers=(), team="same", ad=(), db=(), users=(), users_complete=True):
    """team: "same" (the team-wide list equals the servers read), None (the team-wide read failed), or a list of items."""
    team_servers = [{"id": s["id"], "labels": s.get("labels"), "state": s.get("state"), "deleted_at": s.get("deleted_at")} for s in servers] if team == "same" else team
    return naming.Namer(list(servers), team_servers, None if ad is None else list(ad), None if db is None else list(db), list(users),
                        users_complete=users_complete, check=engine._credential_shaped)


def label_rule(**labels):
    """A server-label selector shaped as OPA returns it: the read-only `_type` discriminator at the top and inside the account selector, and the account
    selector fields (5.69.0: 5.68.0's fixtures had none of these, so the real shape was never tested)."""
    return {"_type": "server_label", "account_selector_type": "all", "account_selector": {"_type": "all"}, "server_selector": {"labels": labels}}


def ad_selector(condition=None, domains=None, names=None, shared_domains=None, specific=None, servers=None):
    out = {"_type": "active_directory"}
    individual = {}
    if condition:
        individual["by_condition"] = {"account_name_format": condition[0], "value": condition[1]}
    if domains:
        individual["by_domain"] = list(domains)
    if individual:
        out["individual_accounts"] = individual
    shared = {}
    if names:
        shared["by_matching_names"] = list(names)
    if shared_domains:
        shared["by_domain"] = list(shared_domains)
    if specific:
        shared["specific_accounts"] = [{"account_name": n, "account_sid": "S-1-5-21-1-2-3-1001", "domain": "example.test"} for n in specific]
    if shared:
        out["shared_accounts"] = shared
    if servers:
        out["servers"] = {"selectors": servers}
    return out


def db_selector(conditions, connection="conn-1"):
    return {"_type": "database", "database_connections": [{"id": connection, "name": "Example DB", "type": "mysql"}],
            "database_accounts": [{"account_name_format": f, "value": v} for f, v in conditions]}


def resolve(nm, selector_type, selector, rg="rg-a", groups=frozenset()):
    """(rows, empty text) for one selector, through the same cleaning the scan applies."""
    rule = {"resource_type": "x", "resource_selector": {"selectors": [{"selector_type": selector_type, "selector": selector}]}}
    rows, empty, inputs = engine._resolve_rule(rule, {"namer": nm}, rg, groups)
    return rows, empty


def codes(rows):
    return [r["reason"]["code"] for r in rows if r.get("kind") == "not_named"]


def kinds(rows):
    return [r["kind"] for r in rows]
