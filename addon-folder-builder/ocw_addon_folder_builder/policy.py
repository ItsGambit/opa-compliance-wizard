"""Folder Builder: building and editing a security-policy rule for one folder (5.62.0). Moved here unchanged from the engine file."""
import json  # noqa: F401

import create_secret_folders as engine

def build_secret_privilege(flags):
    """flags is a dict of {field: bool}, possibly partial -- any of the 8
    required SecurityPolicySecretPrivilege fields not present default to
    False (the API requires all 8 present on every write)."""
    value = {f: bool((flags or {}).get(f)) for f in engine.SECRET_PRIVILEGE_FIELDS}
    value["_type"] = "secret"
    return value


def build_secret_folder_selector(folder_id, folder_name):
    return {
        "_type": "secret_based_resource",
        "selectors": [
            {
                "selector_type": "secret_folder",
                "selector": {"_type": "secret_folder", "secret_folder": {"id": folder_id, "name": folder_name}},
            }
        ],
    }


def build_mfa_condition(reauth_seconds, acr_values):
    return {
        "condition_type": "mfa",
        "condition_value": {
            "_type": "mfa",
            "re_auth_frequency_in_seconds": reauth_seconds,
            "acr_values": acr_values,
        },
    }


def _rule_targets_folder(rule, folder_id):
    for entry in (rule.get("resource_selector") or {}).get("selectors") or []:
        if entry.get("selector_type") == "secret_folder":
            ref = (entry.get("selector") or {}).get("secret_folder") or {}
            if ref.get("id") == folder_id:
                return True
    return False


class MultiTargetRuleError(Exception):
    """Raised by upsert_folder_rule_in_policy when the matched rule's
    selector names more than just this one folder -- see that function's
    docstring (UI-01) for why replacing it outright would be destructive."""


def upsert_folder_rule_in_policy(policy, folder_id, folder_name, rule_name, privilege_flags, mfa=None):
    """Mutates and returns policy["rules"]: replaces the rule that already
    targets this exact folder (by secret_folder id), or appends a new one.
    `policy` must be the full object from get_security_policy -- PUT is a
    full replace (see OpaClient.update_security_policy), never a patch.

    SECURITY/CORRECTNESS FIX (external review, 2026-10-05, UI-01): this
    used to replace the matched rule WHOLESALE with a brand-new one built
    from only what the current form submitted -- silently dropping any
    non-MFA condition the form has no UI for at all (e.g. a gateway or
    access-request condition), and -- worse -- every OTHER folder the old
    rule's selector also named, since the new rule's selector only ever
    lists this one folder. Two independent guards now:
    1. Raises MultiTargetRuleError, refusing the replace outright, if the
       matched rule's selector names MORE than this one folder -- there
       is no safe way to "replace" a shared rule from a single-folder
       form without silently dropping the other folders' access. The
       caller (serve.py) turns this into a 409 telling the admin to edit
       the rule in OPA directly.
    2. Any condition on the matched rule whose condition_type ISN'T "mfa"
       is always carried over into the new rule, since this form has no
       field for those at all -- there's nothing the caller could have
       meant to replace it WITH. The mfa condition itself is exactly what
       `mfa` says (a dict to set/replace it, falsy to clear it) -- a real
       user choice via the dialog's "Require MFA" checkbox, which the
       frontend now prefills from the existing rule (see
       AssignAccessDialog.tsx) rather than always defaulting to off, so
       leaving it unchecked when the rule already had MFA is a genuine
       "turn it off" action, not an accidental drop."""
    other_conditions = []
    for rule in policy.get("rules") or []:
        if _rule_targets_folder(rule, folder_id):
            selectors = (rule.get("resource_selector") or {}).get("selectors") or []
            if len(selectors) > 1:
                raise MultiTargetRuleError(
                    f"The matched rule '{rule.get('name')}' targets {len(selectors)} resources, not just "
                    f"'{folder_name}'. Edit this rule directly in OPA to avoid dropping access to the others."
                )
            other_conditions = [c for c in (rule.get("conditions") or []) if c.get("condition_type") != "mfa"]
            break

    conditions = other_conditions + ([build_mfa_condition(**mfa)] if mfa else [])

    new_rule = {
        "name": rule_name,
        "resource_type": "secret_based_resource",
        "resource_selector": build_secret_folder_selector(folder_id, folder_name),
        "privileges": [{"privilege_type": "secret", "privilege_value": build_secret_privilege(privilege_flags)}],
        "conditions": conditions,
    }
    rules = policy.setdefault("rules", [])
    for i, rule in enumerate(rules):
        if _rule_targets_folder(rule, folder_id):
            rules[i] = new_rule
            return policy
    rules.append(new_rule)
    return policy


def merge_principals(principals, group_refs, workload_role_refs):
    """Dedups by id, adding any of group_refs/workload_role_refs
    ({"id","name"} dicts, already resolved by the caller) not already
    present. Principals apply to the WHOLE policy, not per-rule -- adding
    a group here grants it every other rule already in the policy too.

    ENG2-05 (external review, 2026-10-05): returns a copy of `principals`
    with only those two lists changed -- any other key the API returns
    there is kept rather than dropped on the PUT (the spec documents only
    user_groups and workload_roles today). Existing entries without an id
    (ENG2-11) no longer raise KeyError."""
    merged = dict(principals) if isinstance(principals, dict) else {}
    for key, refs in (("user_groups", group_refs), ("workload_roles", workload_role_refs)):
        current = list(merged.get(key) or [])
        seen = {e.get("id") for e in current if isinstance(e, dict)}
        for ref in refs or []:
            if ref["id"] not in seen:
                current.append(ref)
                seen.add(ref["id"])
        merged[key] = current
    return merged


def validate_principal_refs(refs, label):
    """ENG2-05: group/workload-role refs arrive from the browser and go to
    OPA as sent. Each must be an object with a valid id; only id, name and
    type are passed on. Raises ValueError (-> 400)."""
    if refs is None:
        return []
    if not isinstance(refs, list):
        raise ValueError(f"{label} must be a list")
    out = []
    for ref in refs:
        if not isinstance(ref, dict):
            raise ValueError(f"every entry of {label} must be an object with an id")
        clean = {"id": engine.validate_resource_id(ref.get("id"), f"{label} id")}
        for key in ("name", "type"):
            if ref.get(key) is not None:
                if not isinstance(ref[key], str):
                    raise ValueError(f"{label} {key} must be a string")
                clean[key] = ref[key]
        out.append(clean)
    return out


def validate_secret_privilege_flags(flags):
    """ENG2-05: build_secret_privilege used bool(value), so a non-UI client
    sending "false" (a non-empty string) GRANTED the privilege. Every known
    field present must now be a real boolean. Unknown keys are ignored, as
    before (they never reach OPA: only the 8 known fields are emitted)."""
    if flags is None:
        return {}
    if not isinstance(flags, dict):
        raise ValueError("privileges must be an object of {field: true|false}")
    for field in engine.SECRET_PRIVILEGE_FIELDS:
        if field in flags and not isinstance(flags[field], bool):
            raise ValueError(f"privileges.{field} must be true or false")
    return flags


def validate_mfa_condition(mfa):
    """ENG2-05: build_mfa_condition(**mfa) raised TypeError (-> 500) on any
    unexpected key. Returns None (no MFA) or a clean
    {"reauth_seconds": int >= 0, "acr_values": non-empty str}."""
    if not mfa:
        return None
    if not isinstance(mfa, dict) or set(mfa) != {"reauth_seconds", "acr_values"}:
        raise ValueError("mfa must be null or {reauth_seconds, acr_values}")
    seconds, acr = mfa["reauth_seconds"], mfa["acr_values"]
    if isinstance(seconds, bool) or not isinstance(seconds, int) or seconds < 0:
        raise ValueError("mfa.reauth_seconds must be a whole number of seconds, 0 or more")
    if not isinstance(acr, str) or not acr.strip():
        raise ValueError("mfa.acr_values must be a non-empty string")
    return {"reauth_seconds": seconds, "acr_values": acr.strip()}


def policy_fingerprint(policy):
    """A stable digest of a policy object as returned by GET, for the
    ENG2-05 compare-before-PUT check. List order is ignored (every list,
    at any depth, is compared as a sorted multiset): nothing documents
    that two GETs of an unchanged policy return principals or rules in the
    same order, and a false "changed" would block every assignment, while
    a pure re-ordering changes nothing a PUT of the first copy would lose."""
    def canonical(value):
        if isinstance(value, dict):
            return {k: canonical(v) for k, v in value.items()}
        if isinstance(value, list):
            return sorted((canonical(v) for v in value), key=lambda v: json.dumps(v, sort_keys=True, default=str))
        return value
    return json.dumps(canonical(policy), sort_keys=True, separators=(",", ":"), default=str)
