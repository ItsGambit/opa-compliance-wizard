"""Naming the resources an OPA policy rule selects (5.68.0).

Many rules do not list resources, they select them (server labels, Active Directory accounts by name, shared accounts, database
accounts). This module turns each selector into the resources it reaches, from data the scan already read. Nothing here calls OPA
or Okta.

The one rule: a selector is named only when every reading the open questions allow gives the same set. Where they differ the part
that differs is one "Not named" row with a code and a reason; nothing is ever guessed. Two parts are named
partially because the scan holds the data to do it exactly: an account selector whose policy has a resource group (the accounts
inside the group are named, the others are counted), and a label rule when some servers could not be read (the servers that were
read are named, the others are counted).

Row kinds in a rule's `resolutions`:
  resolved      one named resource (kept as before; an AD or database account also carries its owner)
  server_set    a reference to `model.server_sets[set_id]`: the named servers of one label rule, stored once and shared
  not_named     one honest row for the part that is not named, with a category, a code and a reason
  standing_name a shared-by-name rule whose name matches no account today (it still matches one added later)
A rule that matches nothing in lists that were read completely has no rows and `rule["empty"]`.

The decisions behind this are in docs/features.md (Access Explorer, how selectors are named)."""
import hashlib
import json
import re

NAMING_RULES_VERSION = 2
CHECKED = "2026-12-12"

# Fixed facts, with how strongly each is established. Every fact has a test that asserts its behaviour.
FACTS = [
    {"id": "F1a", "statement": "A rule on system.* labels matches enrolled servers team-wide, whatever the policy's resource group.",
     "evidence": "access_report", "scope": "one test org, 2026-12-12", "checked": CHECKED},
    {"id": "F1b", "statement": "A rule on custom labels matches enrolled servers team-wide too. Assumed, not yet observed.",
     "evidence": "extrapolated", "scope": "from the documented 'every enrolled server that includes a matching label'", "checked": CHECKED},
    {"id": "F2", "statement": "Labels, system.* included, are read from each server's own labels.",
     "evidence": "observed_data", "scope": "10 of 10 servers, one org", "checked": CHECKED},
    {"id": "F3", "statement": "An Active Directory individual-account STARTS_WITH name condition ignores letter case.",
     "evidence": "access_report", "scope": "one account; EQUALS, ENDS_WITH and CONTAINS keep exact and folded readings", "checked": CHECKED},
    {"id": "F4", "statement": "An individual Active Directory account belongs to its matched person when the match is MATCH or MANUAL MATCH.",
     "evidence": "documented+access_report", "scope": "one org", "checked": CHECKED},
    {"id": "F5", "statement": "A shared account is available to every principal of the rule.",
     "evidence": "documented+access_report", "scope": "one org", "checked": CHECKED},
    {"id": "F6", "statement": "A server marked deleted is not enrolled and is matched by no rule.",
     "evidence": "documented", "scope": "applied on both sides of the completeness check", "checked": CHECKED},
    {"id": "F7", "statement": "An individual account with no match to a person is reachable by nobody.",
     "evidence": "documented", "scope": "'A user can only view their own individual account'; a NO MATCH account that still names a person is counted as unconfirmed (owner_match_open)", "checked": CHECKED},
    {"id": "F8", "statement": "A database rule with an empty name list matches no account.",
     "evidence": "documented", "scope": "'If you leave this field empty, the rule matches no accounts from that integration'", "checked": CHECKED},
    {"id": "F9", "statement": "A shared-by-name rule matches every shared account with that name, now or added later.",
     "evidence": "documented", "scope": "the basis of the standing row", "checked": CHECKED},
]

# Open questions: each is a set of readings. When they differ the code says which question is open.
OPEN = [
    {"id": "O1", "question": "an Active Directory name condition together with a domain: both, or either", "code": "name_domain_combination_open"},
    {"id": "O2", "question": "which Active Directory name is compared: account name, sAMAccountName or the UPN's first part", "code": "name_field_open"},
    {"id": "O3", "question": "several labels in one rule: all of them, or any", "code": "label_combination_open"},
    {"id": "O4", "question": "whether the policy's resource group limits account selectors", "code": "resource_group_scope_open"},
    {"id": "O5", "question": "whether a label rule reaches servers that are not active", "code": "server_not_active"},
    {"id": "O6", "question": "whether label matching ignores letter case", "code": "label_case_open"},
    {"id": "O7", "question": "whether an Active Directory domain match ignores letter case", "code": "domain_case_open"},
    {"id": "O8", "question": "several database name conditions: all or any; and whether values ignore letter case", "code": "database_conditions_open"},
    {"id": "O9", "question": "an account rule in a policy with no resource group", "code": "no_resource_group"},
    {"id": "O10", "question": "whether a shared-account rule also matches individual accounts", "code": "account_type_open"},
    {"id": "O11", "question": "whether an individual-account rule also matches shared accounts", "code": "account_type_open"},
    {"id": "O12", "question": "who owns an account whose match to a person is partial or duplicated", "code": "owner_match_open"},
    {"id": "O13", "question": "whether the labels of a server scope match across the team or only in the policy's resource group", "code": "label_scope_open"},
    {"id": "O14", "question": "whether shared names and EQUALS, ENDS_WITH or CONTAINS name conditions ignore letter case", "code": "name_case_open"},
]

NOT_NAMED_CODES = {
    "list_not_read": ("accounts_unavailable", "servers_unavailable", "server_labels_unreadable", "account_type_unreadable",
                      "owner_unreadable", "domain_unreadable"),
    "rule_open": ("label_combination_open", "label_case_open", "server_not_active", "name_field_open", "name_case_open",
                  "name_domain_combination_open", "domain_case_open", "database_conditions_open", "database_case_open",
                  "account_type_open", "owner_match_open", "resource_group_scope_open", "no_resource_group", "label_scope_open"),
    "rule_not_understood": ("unsupported_selector", "unsupported_selector_kind", "unsupported_name_format", "no_selector"),
}
CATEGORY_OF = {code: cat for cat, codes in NOT_NAMED_CODES.items() for code in codes}
ALL_CODES = tuple(CATEGORY_OF)

MAX_TEXT = 512
ACTIVE = "ACTIVE"
NAME_FORMATS = ("STARTS_WITH", "ENDS_WITH", "CONTAINS", "EQUALS")
INDIVIDUAL, SHARED = "INDIVIDUAL", "SHARED"
OWNED_STATUSES = ("MATCH", "MANUAL MATCH")
UNCONFIRMED_STATUSES = ("PARTIAL MATCH", "DUPLICATE")
RESOURCE_KIND_AD = "individual_active_directory_account"
RESOURCE_KIND_DB = "individual_database_account"


def _plural(n, noun, plural=None):
    return f"{n} {noun if n == 1 else (plural or noun + 's')}"


def reason_text(code, n=None, kind=None):
    """The words after "Not listed: " for a code."""
    if code == "accounts_unavailable":
        return f"the latest scan could not read every project's {kind or 'Active Directory'} accounts."
    if code == "servers_unavailable":
        if n is None:
            return "the latest scan could not read the team's full server list."
        return f"{_plural(n, 'server')} could not be read in the latest scan."
    if code == "server_labels_unreadable":
        return "some servers' labels could not be read in the latest scan."
    if code == "account_type_unreadable":
        return "the scan could not read which accounts are shared and which are individual."
    if code == "owner_unreadable":
        return "the scan could not read the full list of people, so it cannot tell who these accounts belong to."
    if code == "domain_unreadable":
        return f"{_plural(n or 0, 'account')} in the scan {'has' if n == 1 else 'have'} no domain field, so the scan cannot tell whether this domain rule covers {'it' if n == 1 else 'them'}."
    if code == "label_combination_open":
        return "the scan cannot yet tell how this rule's labels combine."
    if code == "label_case_open":
        return "the scan cannot yet tell whether this rule's labels ignore letter case."
    if code == "server_not_active":
        return f"{_plural(n or 0, 'server')} with these labels {'is' if n == 1 else 'are'} not active, and the scan cannot yet tell whether this rule reaches {'it' if n == 1 else 'them'}."
    if code == "name_field_open":
        return "the scan cannot yet tell which account name this rule compares."
    if code == "name_case_open":
        return "the scan cannot yet tell whether this rule's account names ignore letter case."
    if code == "name_domain_combination_open":
        return "the scan cannot yet tell how this rule's name and domain conditions combine."
    if code == "domain_case_open":
        return "the scan cannot yet tell whether this rule's domain ignores letter case."
    if code == "database_conditions_open":
        return "the scan cannot yet tell how this rule's name conditions combine."
    if code == "database_case_open":
        return "the scan cannot yet tell whether this rule's name values ignore letter case."
    if code == "account_type_open":
        return f"the scan cannot yet tell whether this rule also covers {kind or 'shared'} accounts."
    if code == "owner_match_open":
        return "OPA has not confirmed which person these accounts belong to."
    if code == "resource_group_scope_open":
        return (f"{_plural(n or 0, 'matching account')} {'is' if n == 1 else 'are'} in a different resource group from the policy's, and the scan cannot yet "
                "tell whether the policy's resource group limits this rule.")
    if code == "no_resource_group":
        return "the policy has no resource group, and the scan cannot yet tell which accounts such a rule covers."
    if code == "label_scope_open":
        return "the scan cannot yet tell whether this scope's labels match across the team or only in this policy's resource group."
    if code == "no_selector":
        return "the rule lists no resources the scan can read."
    if code == "unsupported_name_format":
        return "the scan does not understand this rule's name condition."
    return "the scan does not understand this rule's selector."


def reason(code, n=None, kind=None, codes=None, text=None):
    out = {"category": CATEGORY_OF[code], "code": code, "text": text or reason_text(code, n, kind)}
    if codes and len(codes) > 1:
        out["codes"] = list(codes)
    return out


def _join_reasons(codes_with_text):
    """One reason for several codes: the first code, all codes listed, the sentences joined."""
    codes = []
    texts = []
    for code, text in codes_with_text:
        if code not in codes:
            codes.append(code)
            texts.append(text)
    out = {"category": CATEGORY_OF[codes[0]], "code": codes[0], "text": " ".join(t[0].upper() + t[1:] if i else t for i, t in enumerate(texts))}
    if len(codes) > 1:
        out["codes"] = codes
    return out


def not_named(code, heading, rule_text, n=None, count=None, kind=None, codes=None, text=None, extra=None):
    row = {"kind": "not_named", "heading": heading, "rule_text": rule_text, "reason": reason(code, n if n is not None else count, kind, codes, text)}
    if count is not None:
        row["count"] = count
    if extra:
        row.update(extra)
    return row


def set_id_of(ids):
    """The first 32 hex characters of the SHA-256 of the canonical JSON of the sorted id list."""
    data = json.dumps(sorted(ids), separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(data).hexdigest()[:32]


def _pattern(fmt, value):
    return {"STARTS_WITH": f"{value}*", "ENDS_WITH": f"*{value}", "CONTAINS": f"*{value}*"}.get(fmt, value)


def _label_pairs_ok(pairs):
    return isinstance(pairs, list) and bool(pairs) and all(
        isinstance(p, (list, tuple)) and len(p) == 2 and all(isinstance(x, str) and x for x in p) for p in pairs)


def agreement(readings, dims):
    """readings: {tuple of dim values: frozenset}. dims: the dimension names, in key order.
    -> (set, []) when every reading gives the same set, else (None, [names of the dimensions that make the sets differ])."""
    sets = list(readings.values())
    if all(s == sets[0] for s in sets):
        return sets[0], []
    differing = []
    keys = list(readings)
    for i, dim in enumerate(dims):
        for k in keys:
            for k2 in keys:
                if all(k[j] == k2[j] for j in range(len(dims)) if j != i) and k[i] != k2[i] and readings[k] != readings[k2]:
                    differing.append(dim)
                    break
            else:
                continue
            break
    return None, differing or list(dims)


def _fold(text):
    return text.lower()


def _upn_local(upn):
    return upn.split("@", 1)[0] if isinstance(upn, str) and upn else None


def _domain_values(account):
    """The spellings of the account's domain that hold text (the domain is a named object; a plain string is read too)."""
    dom = account.get("domain")
    vals = [dom.get("name") if isinstance(dom, dict) else None, dom if isinstance(dom, str) else None,
            dom.get("domain") if isinstance(dom, dict) else None, account.get("domain_name"), account.get("dns_name")]
    return [v for v in vals if isinstance(v, str) and v]


def _domain_hints(account):
    """Domain names in the UPN suffix or the distinguished name, used only to notice accounts that have no domain field."""
    hints = []
    upn = account.get("upn")
    if isinstance(upn, str) and "@" in upn:
        hints.append(upn.rsplit("@", 1)[1])
    dn = account.get("distinguished_name")
    if isinstance(dn, str):
        parts = re.findall(r"DC=([^,]+)", dn, flags=re.IGNORECASE)
        if parts:
            hints.append(".".join(parts))
    return hints


# ----------------------------------------------------------------------------------------------------------------------
# The selector as the resolver reads it: an allow-listed, cleaned copy ("naming input"), built once from the raw selector
# ----------------------------------------------------------------------------------------------------------------------
class _Clean:
    """Cleans values taken from a selector. `check` (optional) says whether a string looks like a credential; such a value becomes
    "[redacted]" and sets `altered`. Strings that are too long and entries that are not strings are dropped and set `altered`."""

    def __init__(self, check=None):
        self.check = check
        self.altered = False

    def text(self, value):
        if not isinstance(value, str):
            if value is not None:
                self.altered = True
            return None
        if len(value) > MAX_TEXT:
            self.altered = True
            return None
        if self.check and self.check(value):
            self.altered = True
            return "[redacted]"
        return value

    def texts(self, values):
        if values is None:
            return None
        if not isinstance(values, list):
            self.altered = True
            return None
        out = []
        for v in values:
            t = self.text(v)
            if t is not None:
                out.append(t)
        return out

    def keys(self, obj, allowed):
        if isinstance(obj, dict) and any(k not in allowed for k in obj):
            self.altered = True


_AD_KEYS = {"individual_accounts", "shared_accounts", "servers", "ssh_servers"}
_SCOPE_SCHEMA = {"selectors": ("list", {"selector_type": None, "selector": {"server": {"id": None, "name": None, "type": None}, "labels": None}})}
# The keys a selector may carry (None: anything below is read as a value). A key outside it, at any level, marks the rule altered and it is not named.
_SCHEMAS = {
    "server_label": {"server_selector": {"labels": None}, "account_selector_type": None, "account_selector": {"usernames": None}},
    "active_directory": {
        "individual_accounts": {"by_condition": {"account_name_format": None, "value": None}, "by_domain": None},
        "shared_accounts": {"by_matching_names": None, "by_domain": None, "specific_accounts": ("list", {"account_name": None, "account_sid": None, "domain": None})},
        "servers": _SCOPE_SCHEMA, "ssh_servers": _SCOPE_SCHEMA,
    },
    "database": {"database_connections": ("list", {"id": None, "name": None, "type": None}), "database_accounts": ("list", {"account_name_format": None, "value": None})},
}
# OPA's own read-only discriminator ("_type", required by the API spec) is on every selector and on several objects inside it. It carries no meaning for naming and
# is never "an unknown key": 5.68.0 treated it as one, marked every real selector altered and named nothing on a real tenant.
IGNORED_KEYS = frozenset({"_type"})


def unknown_keys(value, schema):
    """True when `value` (a selector) holds a key the schema does not know, at any level."""
    if schema is None or not isinstance(value, (dict, list)):
        return False
    if isinstance(schema, tuple):
        if not isinstance(value, list):
            return True
        return any(isinstance(v, dict) and unknown_keys(v, schema[1]) or not isinstance(v, dict) for v in value)
    if not isinstance(value, dict):
        return True
    return any(k not in IGNORED_KEYS and (k not in schema or unknown_keys(v, schema[k])) for k, v in value.items())


_SCOPE_KINDS = {"server_label": "labels", "individual_server": "server"}


def discriminator_mismatch(selector_type, sel):
    """True when the selector's own type fields disagree with each other or name a kind OCW does not know. On a real tenant every `_type` equals its sibling
    discriminator wherever both exist, so a difference means a shape this reader was not written for: the rule is not named, not guessed at. `_type` may be absent
    (Active Directory and database selectors have none at the top)."""
    if not isinstance(sel, dict):
        return False
    if "_type" in sel and sel["_type"] != selector_type:
        return True
    acc = sel.get("account_selector")
    if isinstance(acc, dict) and "_type" in acc and acc["_type"] != sel.get("account_selector_type"):
        return True
    if selector_type == "active_directory":
        for scope in ("servers", "ssh_servers"):
            block = sel.get(scope)
            entries = block.get("selectors") if isinstance(block, dict) else None
            for e in entries if isinstance(entries, list) else []:
                if not isinstance(e, dict) or e.get("selector_type") not in _SCOPE_KINDS or not isinstance(e.get("selector"), dict):
                    return True
                inner, kind = e["selector"], e["selector_type"]
                if "_type" in inner and inner["_type"] != kind:
                    return True
                want = _SCOPE_KINDS[kind]
                if want not in inner or any(k in inner for k in _SCOPE_KINDS.values() if k != want):
                    return True            # exactly the one key that matches the kind: labels for a label scope, server for a single server
    return False


def _scope_entries(block, clean):
    """The server scope of an Active Directory rule as a list of {"server_id"} / {"labels": [[k, v]]} / {"unknown": True}."""
    out = []
    if block is None:
        return out
    if not isinstance(block, dict):
        clean.altered = True
        return [{"unknown": True}]
    entries = block.get("selectors")
    if entries is not None and not isinstance(entries, list):
        clean.altered = True                 # a scalar where a list of scope entries belongs: not understood, never "no scope"
        return [{"unknown": True}]
    for e in entries or []:
        if not isinstance(e, dict):
            continue
        sel = e.get("selector") if isinstance(e.get("selector"), dict) else {}
        labels = sel["labels"] if isinstance(sel.get("labels"), dict) and sel["labels"] else None
        server = sel.get("server") if isinstance(sel.get("server"), dict) else None
        if e.get("selector_type") == "individual_server" or server is not None:
            sid = clean.text((server or {}).get("id"))
            out.append({"server_id": sid} if sid else {"unknown": True})
        elif labels:
            pairs = [[clean.text(k), clean.text(v)] for k, v in labels.items()]
            out.append({"labels": pairs} if _label_pairs_ok(pairs) else {"unknown": True})
        else:
            out.append({"unknown": True})
    return out


def build_input(selector_type, selector, rule_text, check=None):
    """The naming input of one selector entry: only the fields the resolver reads, cleaned. Never raises."""
    clean = _Clean(check)
    sel = selector if isinstance(selector, dict) else {}
    out = {"type": selector_type if isinstance(selector_type, str) else None, "rule_text": clean.text(rule_text)}
    try:
        if discriminator_mismatch(selector_type, sel):
            clean.altered = True
        if selector_type == "server_label":
            labels = (sel.get("server_selector") or {}).get("labels") if isinstance(sel.get("server_selector"), dict) else None
            pairs = [[clean.text(k), clean.text(v)] for k, v in labels.items()] if isinstance(labels, dict) else []
            out["labels"] = pairs
            clean.altered = clean.altered or unknown_keys(sel, _SCHEMAS["server_label"])
        elif selector_type == "active_directory":
            clean.altered = clean.altered or unknown_keys(sel, _SCHEMAS["active_directory"])
            ind = sel.get("individual_accounts") if isinstance(sel.get("individual_accounts"), dict) else {}
            cond = ind.get("by_condition") if isinstance(ind.get("by_condition"), dict) else None
            out["individual"] = {
                "format": clean.text(cond.get("account_name_format")) if cond else None,
                "match_value": clean.text(cond.get("value")) if cond else None,
                "has_condition": bool(cond),
                "domains": clean.texts(ind.get("by_domain")) if ind.get("by_domain") else None,
            }
            sh = sel.get("shared_accounts") if isinstance(sel.get("shared_accounts"), dict) else {}
            names = sh.get("by_matching_names")
            name_list, names_ok = [], True
            if names:
                items = names if isinstance(names, list) else (names.get("names") if isinstance(names, dict) else None)
                if not isinstance(items, list):
                    names_ok = False
                    clean.altered = True
                else:
                    for item in items:
                        value = item.get("account_name") or item.get("name") or item.get("value") if isinstance(item, dict) else item
                        t = clean.text(value)
                        if t:
                            name_list.append(t)
                        else:
                            names_ok = False
            specific = []
            for entry in sh.get("specific_accounts") or []:
                if isinstance(entry, dict):
                    ref = entry.get("shared_account") if isinstance(entry.get("shared_account"), dict) else entry
                    t = clean.text(ref.get("account_name") or ref.get("name"))
                    if t:
                        specific.append(t)
            out["shared"] = {"names": name_list if names else None, "names_ok": names_ok, "domains": clean.texts(sh.get("by_domain")) if sh.get("by_domain") else None,
                             "specific": specific}
            out["servers"] = _scope_entries(sel.get("servers"), clean)
            out["ssh_servers"] = _scope_entries(sel.get("ssh_servers"), clean)
        elif selector_type == "database":
            clean.altered = clean.altered or unknown_keys(sel, _SCHEMAS["database"])
            conns = [c for c in sel.get("database_connections") or [] if isinstance(c, dict)]
            out["connection_ids"] = [clean.text(c.get("id")) for c in conns if isinstance(c.get("id"), str)]
            out["connection_names"] = [clean.text(c.get("name")) for c in conns if isinstance(c.get("name"), str)]
            raw_conditions = sel.get("database_accounts")
            if raw_conditions is not None and (not isinstance(raw_conditions, list) or any(not isinstance(c, dict) for c in raw_conditions)):
                clean.altered = True           # F8 covers an absent or empty list only; any other shape is not understood
            out["conditions"] = [{"format": clean.text(c.get("account_name_format")), "match_value": clean.text(c.get("value"))}
                                 for c in raw_conditions or [] if isinstance(c, dict)] if isinstance(raw_conditions, list) else []
        else:
            return None
    except (AttributeError, TypeError, KeyError):
        clean.altered = True
        out["broken"] = True
    out["altered"] = clean.altered
    return out


# ----------------------------------------------------------------------------------------------------------------------
class Namer:
    """Resolves the rules of one scan. Built once from the lists the scan read; `resolve_rule` is then called per rule.

    servers        the project walk's servers (each with labels), or the model's stored list
    team_servers   items of the team-wide server list, or None when that read failed
    ad_accounts / db_accounts   every project's accounts, or None when any project's list could not be read
    users          the scan's users (id, groups, groups_error)
    users_complete False when the users list is known to be partial (owners then read as unreadable)
    check          optional callable: does this string look like a credential (selector values are redacted if so)"""

    def __init__(self, servers, team_servers, ad_accounts, db_accounts, users, users_complete=True, check=None, describe=None,
                 missing_override=None):
        self.check, self.describe = check, describe
        self.servers_all = [s for s in servers or [] if isinstance(s, dict) and isinstance(s.get("id"), str)]
        self.read = [s for s in self.servers_all if not s.get("deleted_at")]          # F6
        self.read_ids = {s["id"] for s in self.read}
        self.deleted_ids = {s["id"] for s in self.servers_all if s.get("deleted_at")}
        self.by_id = {s["id"]: s for s in self.read}
        self.team_ok = team_servers is not None
        self.team_servers = [s for s in team_servers or [] if isinstance(s, dict) and isinstance(s.get("id"), str) and not s.get("deleted_at")]
        if missing_override is not None:
            self.missing = missing_override
        else:
            self.missing = [s for s in self.team_servers if s["id"] not in self.read_ids] if self.team_ok else []
        self.missing_ids = {s["id"] for s in self.missing}
        self.ad, self.db = ad_accounts, db_accounts
        self.users = {u["id"]: u for u in users or [] if isinstance(u, dict) and isinstance(u.get("id"), str)}
        self.users_complete = users_complete
        self.sets = {}
        self.altered_missing_ids = set()
        self.absent_owners = set()      # owner ids named by an account that the scan's user list does not hold (B2)
        self._labels = {}            # server id -> (exact dict, folded dict) or None when unreadable
        self._ad_cache = {}
        for s in self.read:
            self._labels[s["id"]] = self._label_dicts(s.get("labels"))
        self._missing_labels = {s["id"]: self._label_dicts(s.get("labels")) for s in self.missing}

    # -- helpers ------------------------------------------------------------------------------------------------------
    @staticmethod
    def _label_dicts(labels):
        if not isinstance(labels, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in labels.items()):
            return None
        folded = {}
        for k, v in labels.items():                   # two labels that differ only in case both count: a folded key holds every value it has
            folded.setdefault(k.lower(), set()).add(v.lower())
        return labels, folded

    def register(self, ids):
        ids = sorted(ids)
        sid = set_id_of(ids)
        self.sets.setdefault(sid, ids)
        return sid

    def completeness(self):
        """model.server_completeness: team-wide and project counts, how many are missing, whether the team-wide list was read."""
        return {"team_wide": len(self.team_servers) if self.team_ok else None, "in_projects": len(self.read),
                "missing": len(self.missing) if self.team_ok else None, "read": self.team_ok}

    def missing_servers_input(self):
        """The servers the project lists did not show, with their labels cleaned: a credential-shaped label key or value becomes "[redacted]" and the
        server is listed in `altered_missing_ids` (a recompute then refuses the rules that read labels)."""
        out = []
        for s in self.missing:
            labels = s.get("labels") if isinstance(s.get("labels"), dict) else None
            if labels is not None and self.check:
                cleaned = {}
                for k, v in labels.items():
                    kk = "[redacted]" if isinstance(k, str) and self.check(k) else k
                    vv = "[redacted]" if isinstance(v, str) and self.check(v) else v
                    if (kk, vv) != (k, v):
                        self.altered_missing_ids.add(s["id"])
                    cleaned[kk] = vv
                labels = cleaned
            out.append({"id": s["id"], "state": s.get("state") if isinstance(s.get("state"), str) else None, "labels": labels})
        return out

    # -- server labels (5.2) -------------------------------------------------------------------------------------------
    def _label_sets(self, pairs):
        """-> ({reading: frozenset of read server ids}, [ids whose labels cannot be read], missing_may_match, missing_unreadable)."""
        multi = len(pairs) > 1
        readings = {}
        for fold in (False, True):
            for combine in (("all", all), ("any", any)) if multi else (("all", all),):
                hits = set()
                for s in self.read:
                    d = self._labels.get(s["id"])
                    if d is None:
                        continue
                    exact, folded = d
                    if fold:
                        ok = combine[1]((v.lower() in folded.get(k.lower(), ())) for k, v in pairs)
                    else:
                        ok = combine[1]((k in exact and exact[k] == v) for k, v in pairs)
                    if ok:
                        hits.add(s["id"])
                readings[(combine[0], fold)] = frozenset(hits)
        unreadable = [s["id"] for s in self.read if self._labels.get(s["id"]) is None]
        may_match = 0
        for sid, d in self._missing_labels.items():
            if d is None:
                may_match += 1
                continue
            exact, folded = d
            for fold in (False, True):
                found = False
                for combine in (all, any) if multi else (all,):
                    if fold:
                        found = combine((v.lower() in folded.get(k.lower(), ())) for k, v in pairs)
                    else:
                        found = combine((k in exact and exact[k] == v) for k, v in pairs)
                    if found:
                        break
                if found:
                    may_match += 1
                    break
        return readings, unreadable, may_match

    def server_outcome(self, pairs, heading, rule_text, policy_rg_id=None, scope_rg=False):
        """The outcome of a label selector: {"set": frozenset of ACTIVE ids or None, "rows": [not_named...], "empty": bool,
        "differ": codes, "matched": frozenset}. `scope_rg` also reads the AD server-scope question (O13)."""
        readings, unreadable, may_match = self._label_sets(pairs)
        agreed, differing = agreement(readings, ("combine", "case"))
        rows, codes = [], []
        if agreed is None:
            names = []
            for d in differing:
                names.append({"combine": "label_combination_open", "case": "label_case_open"}[d])
            rows.append(not_named(names[0], heading, rule_text, codes=names, extra=None))
            if len(names) > 1:
                rows[0]["reason"] = _join_reasons([(c, reason_text(c)) for c in names])
            codes = names
        active, inactive, unknown_state = set(), 0, 0
        if agreed is not None:
            for i in agreed:
                state = self.by_id[i].get("state")
                if state == ACTIVE:
                    active.add(i)
                elif isinstance(state, str) and state:
                    inactive += 1
                else:
                    unknown_state += 1             # no state in the scan: not "not active", not named
            if inactive:
                rows.append(not_named("server_not_active", heading, rule_text, count=inactive))
            may_match += unknown_state
        if unreadable:
            rows.append(not_named("server_labels_unreadable", heading, rule_text, count=len(unreadable)))
        if not self.team_ok:
            rows.append(not_named("servers_unavailable", heading, rule_text, n=None))
        elif may_match:
            rows.append(not_named("servers_unavailable", heading, rule_text, n=may_match, count=may_match))
        # empty: no server that was read matches and no server that was not read could (its labels were read from the team list, and none match)
        empty = agreed is not None and not agreed and not unreadable and self.team_ok and not may_match
        return {"set": frozenset(active) if agreed is not None else None, "rows": rows, "empty": empty, "differ": codes,
                "matched": agreed if agreed is not None else frozenset(), "inactive": inactive}

    def _scope(self, inp, policy_rg_id):
        """The server scope of an Active Directory input, in plain words, with the servers it names once as a set.
        -> {"text", "set_id", "reason"} or None when the rule has no scope."""
        texts, ids, reasons, any_scope, blocked = [], set(), [], False, False   # blocked: a reading differs, so the scope's servers are not listed
        for key, word in (("servers", "servers"), ("ssh_servers", "SSH servers")):
            for e in inp.get(key) or []:
                any_scope = True
                if "server_id" in e:
                    hit = self.by_id.get(e["server_id"])
                    shown = (hit or {}).get("hostname") or e["server_id"]
                    texts.append(f"{word} {shown}")
                    if hit is not None:
                        if hit.get("state") == ACTIVE:
                            ids.add(hit["id"])
                        elif isinstance(hit.get("state"), str) and hit.get("state"):
                            reasons.append(("server_not_active", reason_text("server_not_active", 1)))
                        else:
                            reasons.append(("servers_unavailable", reason_text("servers_unavailable", 1)))
                    elif e["server_id"] in self.deleted_ids:
                        pass                       # F6: a deleted server is not enrolled; the rule reaches nothing there
                    elif not self.team_ok or e["server_id"] in self.missing_ids:
                        reasons.append(("servers_unavailable", reason_text("servers_unavailable", 1 if self.team_ok else None)))
                elif "labels" in e:
                    pairs = [tuple(p) for p in e["labels"]]
                    texts.append(f"{word} labelled " + ", ".join(f"{k} = {v}" for k, v in pairs))
                    out = self.server_outcome(pairs, "", "")
                    if out["differ"]:
                        blocked = True
                        reasons.extend((c, reason_text(c)) for c in out["differ"])
                        continue
                    if policy_rg_id:
                        in_rg = {i for i in out["matched"] if self.by_id[i].get("resource_group_id") == policy_rg_id}
                        if in_rg != set(out["matched"]):
                            blocked = True
                            reasons.append(("label_scope_open", reason_text("label_scope_open")))
                            continue
                    ids |= out["set"] or set()
                    for r in out["rows"]:
                        reasons.append((r["reason"]["code"], r["reason"]["text"]))
                else:
                    texts.append(f"{word} (a scope the scan cannot read)")
                    blocked = True
                    reasons.append(("unsupported_selector", reason_text("unsupported_selector")))
        if not any_scope:
            return None
        return {"text": "Only on " + "; or ".join(texts), "set_id": None if blocked else self.register(ids),
                "reason": _join_reasons(reasons) if reasons else None}

    # -- accounts ---------------------------------------------------------------------------------------------------
    def _name_counts(self, accounts):
        counts = {}
        for a in accounts:
            if isinstance(a.get("account_name"), str):
                counts[a["account_name"]] = counts.get(a["account_name"], 0) + 1
        return counts

    def _owner_info(self, a, policy_groups):
        """(owner id or None, owner name, owner_in_scan, owner_is_principal, status). B2, E7 and honesty (a)."""
        status = a.get("match_status") if isinstance(a.get("match_status"), str) else None
        mu = a.get("matched_user") if isinstance(a.get("matched_user"), dict) else None
        if mu and isinstance(mu.get("id"), str) and status in OWNED_STATUSES:
            oid = mu["id"]
            user = self.users.get(oid)
            in_scan = user is not None
            if not in_scan and self.users_complete:
                self.absent_owners.add(oid)
            principal = None
            if user is not None and not user.get("groups_error") and isinstance(user.get("groups"), list):
                mine = {g.get("id") for g in user["groups"] if isinstance(g, dict)}
                principal = bool(mine & policy_groups)
            return oid, mu.get("name") if isinstance(mu.get("name"), str) else None, in_scan, principal, status
        return None, None, None, None, status

    def _ad_row(self, a, selector_text, matched_by, sub_label, name_counts, policy_groups, owned_row=True):
        owner, owner_name, in_scan, principal, status = self._owner_info(a, policy_groups) if a.get("account_type") == INDIVIDUAL else (None, None, None, None, None)
        name = a.get("upn") if isinstance(a.get("upn"), str) and a.get("upn") else (a.get("account_name") or a["id"])
        row = {
            "kind": "resolved", "id": a["id"], "name": name, "resource_kind": RESOURCE_KIND_AD,
            "project_id": a.get("project_id"), "project_name": a.get("project_name"), "resource_group_id": a.get("resource_group_id"),
            "access_tracking_id": a["id"], "via_selector": selector_text, "sub_label": sub_label,
            "account_name": a.get("account_name") if isinstance(a.get("account_name"), str) and a.get("account_name") else None,
            "name_unique": name_counts.get(a.get("account_name")) == 1,
            "account_type": a.get("account_type") if a.get("account_type") in (INDIVIDUAL, SHARED) else None,
            "matched_by": matched_by, "match_status": a.get("match_status") if isinstance(a.get("match_status"), str) else None,
            "upn": a.get("upn") if isinstance(a.get("upn"), str) else None,
        }
        if a.get("account_type") == INDIVIDUAL:
            row.update({"owner": owner, "owner_name": owner_name, "owner_in_scan": in_scan, "owner_is_principal": principal})
        return row

    def _match_fields(self, a):
        return {"account_name": a.get("account_name") if isinstance(a.get("account_name"), str) else None,
                "sam_account_name": a.get("sam_account_name") if isinstance(a.get("sam_account_name"), str) else None,
                "upn_local": _upn_local(a.get("upn"))}

    def _individual(self, inp, policy_rg_id, policy_groups, heading, rule_text, scope):
        """-> (rows, not_named rows, empty flag)."""
        ind = inp["individual"]
        accounts = self.ad
        if accounts is None:
            return [], [not_named("accounts_unavailable", heading, rule_text, kind="Active Directory")], False
        if not policy_rg_id:
            return [], [not_named("no_resource_group", heading, rule_text)], False
        cond = bool(ind.get("has_condition"))
        domains = ind.get("domains")
        fmt, value = ind.get("format"), ind.get("match_value")
        if cond:
            if fmt not in NAME_FORMATS:
                return [], [not_named("unsupported_name_format", heading, rule_text)], False
            if not isinstance(value, str) or not value:
                return [], [not_named("unsupported_name_format", heading, rule_text)], False
        if domains is not None and (not domains or not all(isinstance(d, str) and d for d in domains)):
            return [], [not_named("unsupported_selector", heading, rule_text)], False
        if not cond and not domains:
            return [], [not_named("unsupported_selector", heading, rule_text)], False
        extra_rows = []
        # accounts whose type cannot be read are needed only if they match some reading
        fields = ("account_name", "sam_account_name", "upn_local")
        fields_by_id = {a["id"]: self._match_fields(a) for a in accounts if isinstance(a.get("id"), str)}
        wanted_domains = {d for d in domains or []}
        wanted_domains_f = {d.lower() for d in domains or []}
        domain_known, no_domain = {}, set()
        if domains:
            for a in accounts:
                vals = _domain_values(a)
                if vals:
                    domain_known[a["id"]] = vals
                elif isinstance(a.get("id"), str):
                    no_domain.add(a["id"])           # no domain field: the scan cannot tell whether it is in the wanted domain
        name_cases = (True,) if (cond and fmt == "STARTS_WITH") else (False, True)

        def name_match(text, fold):
            if text is None:
                return False
            v = value.lower() if fold else value
            t = text.lower() if fold else text
            return {"STARTS_WITH": t.startswith(v), "ENDS_WITH": t.endswith(v), "CONTAINS": v in t, "EQUALS": t == v}[fmt]

        cond_sets = {}
        if cond:
            for field in fields:
                for fold in name_cases:
                    cond_sets[(field, fold)] = frozenset(i for i, f in fields_by_id.items() if name_match(f[field], fold))
        dom_sets = {}
        if domains:
            for fold in (False, True):
                w = wanted_domains_f if fold else wanted_domains
                dom_sets[fold] = frozenset(i for i, vals in domain_known.items() if any((v.lower() if fold else v) in w for v in vals))
        by_id = {a["id"]: a for a in accounts if isinstance(a.get("id"), str)}
        readings = {}
        combos = (("and", "or") if (cond and domains) else ("one",))
        for field in (fields if cond else ("-",)):
            for ncase in (name_cases if cond else (None,)):
                for dcase in ((False, True) if domains else (None,)):
                    for combo in combos:
                        c = cond_sets.get((field, ncase)) if cond else None
                        d = dom_sets.get(dcase) if domains else None
                        if c is not None and d is not None:
                            s = (c & d) if combo == "and" else (c | d)
                        else:
                            s = c if c is not None else d
                        readings[(field, ncase, dcase, combo)] = s
        union_all = frozenset().union(*readings.values())
        union_cond = frozenset().union(*cond_sets.values()) if cond_sets else frozenset()
        bad_type = {i for i in union_all if by_id[i].get("account_type") not in (INDIVIDUAL, SHARED)}
        if bad_type:
            extra_rows.append(not_named("account_type_unreadable", heading, rule_text, count=len(bad_type)))
        typed = {}
        for key, s in readings.items():
            s = s - bad_type
            typed[key + ("individual",)] = frozenset(i for i in s if by_id[i].get("account_type") == INDIVIDUAL)
            typed[key + ("any",)] = s
        agreed, differing = agreement(typed, ("field", "name_case", "domain_case", "combo", "type"))
        if cond:
            no_domain &= union_cond                  # with a name condition too, only an account that matches by name could be in doubt
        if no_domain:
            extra_rows.append(not_named("domain_unreadable", heading, rule_text, count=len(no_domain), n=len(no_domain)))
        if agreed is None:
            codes = []
            for d in differing:
                codes.append({"field": "name_field_open", "name_case": "name_case_open", "domain_case": "domain_case_open",
                              "combo": "name_domain_combination_open", "type": "account_type_open"}[d])
            joined = _join_reasons([(c, reason_text(c, kind="shared" if c == "account_type_open" else None)) for c in codes])
            row = not_named(codes[0], heading, rule_text)
            row["reason"] = joined
            return [], [row] + extra_rows, False
        return self._account_rows(agreed, by_id, policy_rg_id, policy_groups, heading, rule_text, scope, "individual", extra_rows,
                                  lambda a: "name" if cond else "domain", lambda a: (_domain_values(a) or [None])[0])

    def _account_rows(self, matched, by_id, policy_rg_id, policy_groups, heading, rule_text, scope, family, extra_rows, matched_by, sub_label,
                      owner_split=True):
        accounts = list(by_id.values())
        name_counts = self._name_counts(accounts)
        inside = [by_id[i] for i in matched if by_id[i].get("resource_group_id") == policy_rg_id]
        no_group = sum(1 for i in matched if not isinstance(by_id[i].get("resource_group_id"), str) or not by_id[i].get("resource_group_id"))
        outside = len(matched) - len(inside) - no_group
        rows, notes = [], list(extra_rows)
        if no_group:
            notes.append(not_named("accounts_unavailable", heading, rule_text, count=no_group, kind=None, text="the scan could not read which resource group these accounts are in."))
        unconfirmed, unread_owner = 0, 0
        for a in sorted(inside, key=lambda a: ((a.get("account_name") or "").lower(), a["id"])):
            if owner_split and a.get("account_type") == INDIVIDUAL:
                status = a.get("match_status")
                mu = a.get("matched_user") if isinstance(a.get("matched_user"), dict) else None
                if mu and status not in OWNED_STATUSES:
                    unconfirmed += 1
                    continue
                if mu and status in OWNED_STATUSES and not isinstance(mu.get("id"), str):
                    unread_owner += 1             # a confirmed match with no person id: the scan cannot say who
                    continue
                if mu and status in OWNED_STATUSES and mu["id"] not in self.users and not self.users_complete:
                    unread_owner += 1
                    continue
            row = self._ad_row(a, rule_text, matched_by(a), sub_label(a), name_counts, policy_groups)
            if scope:
                row["scope_text"] = scope["text"]
                if scope["set_id"]:
                    row["scope_set"] = scope["set_id"]
                if scope["reason"]:
                    row["scope_reason"] = scope["reason"]
            rows.append(row)
        if unconfirmed:
            notes.append(not_named("owner_match_open", f"{_plural(unconfirmed, 'account')} whose match to a person is not confirmed", rule_text, count=unconfirmed))
        if unread_owner:
            notes.append(not_named("owner_unreadable", heading, rule_text, count=unread_owner))
        if outside:
            notes.append(not_named("resource_group_scope_open", heading, rule_text, count=outside))
        return rows, notes, not matched and not extra_rows

    def _shared(self, inp, policy_rg_id, policy_groups, heading_for, rule_text, scope):
        """-> (rows, not_named rows, standing rows, empty flag) for a shared by-name / by-domain / listed selector."""
        sh = inp.get("shared") or {}
        rows, notes, standing = [], [], []
        # listed accounts (their names are in the rule itself)
        accounts = self.ad
        listed = self._listed(sh.get("specific") or [], accounts or [], rule_text, scope)
        rows.extend(listed)
        names, domains = sh.get("names"), sh.get("domains")
        if not names and not domains:
            return rows, notes, standing
        h = heading_for
        if accounts is None:
            notes.append(not_named("accounts_unavailable", h, rule_text, kind="Active Directory"))
            return rows, notes, standing
        if not policy_rg_id:
            notes.append(not_named("no_resource_group", h, rule_text))
            return rows, notes, standing
        by_id = {a["id"]: a for a in accounts if isinstance(a.get("id"), str)}
        if names is not None and not sh.get("names_ok", True):
            notes.append(not_named("unsupported_selector", h, rule_text))
            names = None
        if names and domains:
            return self._shared_both(by_id, names, domains, policy_rg_id, policy_groups, rule_text, scope, rows, notes, standing)
        if names:
            fields_by_id = {i: self._match_fields(a) for i, a in by_id.items()}
            differ_names, differ_codes = [], []
            matched_all = set()
            for name in names:
                readings = {}
                for field in ("account_name", "sam_account_name", "upn_local"):
                    for fold in (False, True):
                        n = name.lower() if fold else name
                        base = frozenset(i for i, f in fields_by_id.items() if f[field] is not None and (f[field].lower() if fold else f[field]) == n)
                        readings[(field, fold, "shared")] = frozenset(i for i in base if by_id[i].get("account_type") == SHARED)
                        readings[(field, fold, "any")] = base
                union = frozenset().union(*readings.values())
                if not union:
                    standing.append({"kind": "standing_name", "name": name, "heading": f"Shared accounts named {name}", "rule_text": rule_text,
                                     "note": "No account with this name in the latest scan. Matches every shared account with this name, including ones added later.",
                                     **({"scope_text": scope["text"]} if scope else {}), **({"scope_set": scope["set_id"]} if scope and scope["set_id"] else {})})
                    continue
                bad = {i for i in union if by_id[i].get("account_type") not in (INDIVIDUAL, SHARED)}
                if bad:
                    notes.append(not_named("account_type_unreadable", h, rule_text, count=len(bad)))
                    readings = {k: v - bad for k, v in readings.items()}
                agreed, differing = agreement(readings, ("field", "name_case", "type"))
                if agreed is None:
                    differ_names.append(name)
                    differ_codes.extend({"field": "name_field_open", "name_case": "name_case_open", "type": "account_type_open"}[d] for d in differing)
                else:
                    matched_all |= agreed
            if differ_names:
                codes = list(dict.fromkeys(differ_codes))
                row = not_named(codes[0], f"Shared accounts named {', '.join(differ_names)}", rule_text)
                row["reason"] = _join_reasons([(c, reason_text(c, kind="individual" if c == "account_type_open" else None)) for c in codes])
                notes.append(row)
            r, n, _e = self._account_rows(matched_all, by_id, policy_rg_id, policy_groups, h, rule_text, scope, "shared", [], lambda a: "name",
                                          lambda a: (_domain_values(a) or [None])[0], owner_split=False)
            rows.extend(r)
            notes.extend(n)
        if domains:
            wanted, wanted_f = set(domains), {d.lower() for d in domains}
            readings, no_domain = {}, set()
            dom_vals = {}
            for i, a in by_id.items():
                vals = _domain_values(a)
                if vals:
                    dom_vals[i] = vals
                else:
                    no_domain.add(i)
            for fold in (False, True):
                w = wanted_f if fold else wanted
                base = frozenset(i for i, vals in dom_vals.items() if any((v.lower() if fold else v) in w for v in vals))
                readings[(fold, "shared")] = frozenset(i for i in base if by_id[i].get("account_type") == SHARED)
                readings[(fold, "any")] = base
            union = frozenset().union(*readings.values())
            bad = {i for i in union if by_id[i].get("account_type") not in (INDIVIDUAL, SHARED)}
            if bad:
                notes.append(not_named("account_type_unreadable", f"Shared accounts in {', '.join(domains)}", rule_text, count=len(bad)))
                readings = {k: v - bad for k, v in readings.items()}
            if no_domain:
                notes.append(not_named("domain_unreadable", f"Shared accounts in {', '.join(domains)}", rule_text, count=len(no_domain), n=len(no_domain)))
            agreed, differing = agreement(readings, ("domain_case", "type"))
            dh = f"Shared accounts in {', '.join(domains)}"
            if agreed is None:
                codes = [{"domain_case": "domain_case_open", "type": "account_type_open"}[d] for d in differing]
                row = not_named(codes[0], dh, rule_text)
                row["reason"] = _join_reasons([(c, reason_text(c, kind="individual" if c == "account_type_open" else None)) for c in codes])
                notes.append(row)
            else:
                r, n, _e = self._account_rows(agreed, by_id, policy_rg_id, policy_groups, dh, rule_text, scope, "shared", [], lambda a: "domain",
                                              lambda a: (_domain_values(a) or [None])[0], owner_split=False)
                rows.extend(r)
                notes.extend(n)
        return rows, notes, standing

    def _shared_both(self, by_id, names, domains, policy_rg_id, policy_groups, rule_text, scope, rows, notes, standing):
        """A shared rule with names AND domains: read as both together and as either, and named only when every reading agrees (O1 for shared rules)."""
        fields_by_id = {i: self._match_fields(a) for i, a in by_id.items()}
        heading = f"Shared accounts named {', '.join(names)} in {', '.join(domains)}"
        any_match = set()
        by_name = {}                                 # (field, fold) -> every account any of the names matches
        for name in names:
            union = set()
            for field in ("account_name", "sam_account_name", "upn_local"):
                for fold in (False, True):
                    n = name.lower() if fold else name
                    hit = {i for i, f in fields_by_id.items() if f[field] is not None and (f[field].lower() if fold else f[field]) == n}
                    by_name.setdefault((field, fold), set()).update(hit)
                    union |= hit
            if not union:
                standing.append({"kind": "standing_name", "name": name, "heading": f"Shared accounts named {name}", "rule_text": rule_text,
                                 "note": "No account with this name in the latest scan. Matches every shared account with this name, including ones added later.",
                                 **({"scope_text": scope["text"]} if scope else {}), **({"scope_set": scope["set_id"]} if scope and scope["set_id"] else {})})
            any_match |= union
        dom_vals = {i: _domain_values(a) for i, a in by_id.items()}
        no_domain = {i for i, v in dom_vals.items() if not v} & any_match
        wanted, wanted_f = set(domains), {d.lower() for d in domains}
        by_dom = {fold: {i for i, v in dom_vals.items() if v and any((x.lower() if fold else x) in (wanted_f if fold else wanted) for x in v)} for fold in (False, True)}
        bad = {i for i in any_match | by_dom[False] | by_dom[True] if by_id[i].get("account_type") not in (INDIVIDUAL, SHARED)}
        if bad:
            notes.append(not_named("account_type_unreadable", heading, rule_text, count=len(bad)))
        readings = {}
        for (field, nfold), n_ids in by_name.items():
            for dfold, d_ids in by_dom.items():
                for combo in ("and", "or"):
                    base = (n_ids & d_ids) if combo == "and" else (n_ids | d_ids)
                    base = base - bad
                    readings[(field, nfold, dfold, combo, "shared")] = frozenset(i for i in base if by_id[i].get("account_type") == SHARED)
                    readings[(field, nfold, dfold, combo, "any")] = frozenset(base)
        if no_domain:
            notes.append(not_named("domain_unreadable", heading, rule_text, count=len(no_domain), n=len(no_domain)))
        if not readings:
            return rows, notes, standing
        agreed, differing = agreement(readings, ("field", "name_case", "domain_case", "combo", "type"))
        if agreed is None:
            codes = [{"field": "name_field_open", "name_case": "name_case_open", "domain_case": "domain_case_open",
                      "combo": "name_domain_combination_open", "type": "account_type_open"}[d] for d in differing]
            row = not_named(codes[0], heading, rule_text)
            row["reason"] = _join_reasons([(c, reason_text(c, kind="individual" if c == "account_type_open" else None)) for c in codes])
            notes.append(row)
        else:
            r, n, _e = self._account_rows(agreed, by_id, policy_rg_id, policy_groups, heading, rule_text, scope, "shared", [], lambda a: "name",
                                          lambda a: (_domain_values(a) or [None])[0], owner_split=False)
            rows.extend(r)
            notes.extend(n)
        return rows, notes, standing

    def _listed(self, names, accounts, rule_text, scope):
        out = []
        name_counts = self._name_counts(accounts)
        for name in names:
            hit = next((a for a in accounts if a.get("account_name") == name and name_counts.get(name) == 1), None)
            if hit is None and "@" in name:
                local, dom = name.rsplit("@", 1)
                cands = [a for a in accounts if a.get("upn") == name or (a.get("account_name") == local and any(v.lower() == dom.lower() for v in _domain_values(a)))]
                hit = cands[0] if len(cands) == 1 else None
            shown = hit["account_name"] if hit and isinstance(hit.get("account_name"), str) and hit["account_name"] else name
            domain = (_domain_values(hit) or [None])[0] if hit else (name.rsplit("@", 1)[1] if "@" in name else None)
            row = {"kind": "resolved", "id": (hit or {}).get("id") or f"shared:{name}", "name": shown, "resource_kind": RESOURCE_KIND_AD,
                   "project_id": (hit or {}).get("project_id"), "project_name": (hit or {}).get("project_name"),
                   "resource_group_id": (hit or {}).get("resource_group_id"), "via_selector": "Shared AD account(s) named in the rule",
                   "sub_label": domain, "account_name": shown, "name_unique": bool(accounts) and name_counts.get(shown, 0) == 1,
                   "account_type": SHARED, "matched_by": "listed"}
            if hit:
                row["access_tracking_id"] = hit["id"]
            if scope:
                row["scope_text"] = scope["text"]
                if scope["set_id"]:
                    row["scope_set"] = scope["set_id"]
                if scope["reason"]:
                    row["scope_reason"] = scope["reason"]
            out.append(row)
        return out

    # -- database (5.5) ---------------------------------------------------------------------------------------------
    def _database(self, inp, policy_rg_id, heading, rule_text):
        accounts = self.db
        if accounts is None:
            return [], [not_named("accounts_unavailable", heading, rule_text, kind="database")], False
        conn_ids = {c for c in inp.get("connection_ids") or [] if c}
        conds = inp.get("conditions") or []
        if not conn_ids:
            return [], [not_named("unsupported_selector", heading, rule_text)], False
        if not conds:
            return [], [], True            # F8: an empty name list matches no account
        if not policy_rg_id:
            return [], [not_named("no_resource_group", heading, rule_text)], False
        for c in conds:
            if c.get("format") not in NAME_FORMATS or not isinstance(c.get("match_value"), str) or not c["match_value"]:
                return [], [not_named("unsupported_name_format", heading, rule_text)], False
        scope = [a for a in accounts if isinstance(a.get("id"), str) and (a.get("database_connection") or {}).get("id") in conn_ids]
        readings = {}
        for fold in (False, True):
            for combine in (("all", all), ("any", any)) if len(conds) > 1 else (("all", all),):
                hits = set()
                for a in scope:
                    name = a.get("account_name")
                    if not isinstance(name, str):
                        continue
                    t = name.lower() if fold else name
                    tests = []
                    for c in conds:
                        v = c["match_value"].lower() if fold else c["match_value"]
                        tests.append({"STARTS_WITH": t.startswith(v), "ENDS_WITH": t.endswith(v), "CONTAINS": v in t, "EQUALS": t == v}[c["format"]])
                    if combine[1](tests):
                        hits.add(a["id"])
                readings[(combine[0], fold)] = frozenset(hits)
        agreed, differing = agreement(readings, ("combine", "case"))
        if agreed is None:
            codes = [{"combine": "database_conditions_open", "case": "database_case_open"}[d] for d in differing]
            row = not_named(codes[0], heading, rule_text)
            row["reason"] = _join_reasons([(c, reason_text(c)) for c in codes])
            return [], [row], False
        by_id = {a["id"]: a for a in scope}
        name_counts = self._name_counts(accounts)
        inside = [by_id[i] for i in agreed if by_id[i].get("resource_group_id") == policy_rg_id]
        outside = len(agreed) - len(inside)
        rows = []
        for a in sorted(inside, key=lambda a: ((a.get("account_name") or "").lower(), a["id"])):
            rows.append({
                "kind": "resolved", "id": a["id"], "name": a.get("account_name") or a["id"], "resource_kind": RESOURCE_KIND_DB,
                "project_id": a.get("project_id"), "project_name": a.get("project_name"), "resource_group_id": a.get("resource_group_id"),
                "access_tracking_id": a["id"], "via_selector": rule_text, "sub_label": (a.get("database_connection") or {}).get("name"),
                "account_name": a.get("account_name") if isinstance(a.get("account_name"), str) and a.get("account_name") else None,
                "name_unique": name_counts.get(a.get("account_name")) == 1,
            })
        notes = [not_named("resource_group_scope_open", heading, rule_text, count=outside)] if outside else []
        return rows, notes, not agreed

    # -- one selector entry ---------------------------------------------------------------------------------------------
    def heading_for(self, inp):
        t = inp.get("type")
        if t == "server_label":
            pairs = inp.get("labels") or []
            return (f"Servers labelled {pairs[0][0]} = {pairs[0][1]}" if len(pairs) == 1
                    else f"Servers matched by {len(pairs)} labels ({', '.join(f'{k} = {v}' for k, v in pairs)})")
        if t == "active_directory":
            ind = inp.get("individual") or {}
            doms = ind.get("domains")
            if ind.get("has_condition") and ind.get("format") in NAME_FORMATS and isinstance(ind.get("match_value"), str):
                pat = _pattern(ind["format"], ind["match_value"])
                return f"Accounts named {pat}" + (f" in {', '.join(doms)}" if doms else "")
            if doms:
                return f"Accounts in {', '.join(doms)}"
            sh = inp.get("shared") or {}
            if sh.get("names"):
                return f"Shared accounts named {', '.join(sh['names'])}"
            if sh.get("domains"):
                return f"Shared accounts in {', '.join(sh['domains'])}"
        if t == "database":
            conds = inp.get("conditions") or []
            names = ", ".join(inp.get("connection_names") or []) or "the connection"
            if conds and conds[0].get("format") in NAME_FORMATS and isinstance(conds[0].get("match_value"), str):
                return f"Accounts named {_pattern(conds[0]['format'], conds[0]['match_value'])} on {names}"
        return inp.get("rule_text") or "Selector"

    def resolve_input(self, inp, policy_rg_id, policy_groups):
        """-> (resolutions, empty text or None) for one cleaned selector entry."""
        rule_text = inp.get("rule_text") or ""
        heading = self.heading_for(inp)
        t = inp.get("type")
        if inp.get("broken") or inp.get("altered"):
            # a selector that was changed on its way in (a credential-shaped value, an unknown key) is never named, never empty, never a standing row
            return [not_named("unsupported_selector", heading, rule_text)], None
        if t == "server_label":
            pairs = [tuple(p) for p in inp.get("labels") or []]
            if not _label_pairs_ok([list(p) for p in pairs]):
                return [not_named("unsupported_selector", heading, rule_text)], None
            out = self.server_outcome(pairs, heading, rule_text, policy_rg_id)
            rows = []
            if out["set"]:
                rows.append({"kind": "server_set", "set_id": self.register(out["set"]), "labels_matched": [list(p) for p in pairs],
                             "label_scope": "team", "matched_by": "label", "via_selector": rule_text})
            rows.extend(out["rows"])
            return rows, (heading if out["empty"] and not rows else None)
        if t == "database":
            rows, notes, empty = self._database(inp, policy_rg_id, heading, rule_text)
            return rows + notes, (heading if empty and not rows and not notes else None)
        if t == "active_directory":
            scope = self._scope(inp, policy_rg_id)
            ind = inp.get("individual") or {}
            sh = inp.get("shared") or {}
            rows, notes, standing = [], [], []
            empty, parts = True, 0
            if ind.get("has_condition") or ind.get("domains"):
                parts += 1
                r, n, e = self._individual(inp, policy_rg_id, policy_groups, heading, rule_text, scope)
                rows += r
                notes += n
                empty = empty and e
            if sh.get("specific") or sh.get("names") is not None or sh.get("domains"):
                parts += 1
                r, n, s = self._shared(inp, policy_rg_id, policy_groups, self.heading_for({**inp, "individual": {}}), rule_text, scope)
                rows += r
                notes += n
                standing += s
                empty = empty and not r and not n and not s
            if not parts:
                return [not_named("unsupported_selector", heading, rule_text)], None
            seen, out = set(), []
            for r in rows:
                key = (r.get("resource_kind"), r.get("id"), r.get("scope_text"))
                if key in seen:
                    continue
                seen.add(key)
                out.append(r)
            return out + standing + notes, (heading if empty and not out and not standing and not notes else None)
        return [not_named("unsupported_selector_kind", rule_text or "Selector", rule_text)], None


# ----------------------------------------------------------------------------------------------------------------------
# Recompute (tests and release gates only): the naming of a stored scan, again, from the scan itself
# ----------------------------------------------------------------------------------------------------------------------
def recompute(model):
    """Re-resolves every rule of a stored (cleaned) model from its own lists and its naming inputs.
    -> {"resolutions": {policy id: {rule index: [rows]}}, "refused": [(policy id, rule index, why)], "labels_altered": n, "sets": {...}}.
    A rule whose inputs were altered when the scan was stored is refused, and so is a rule that reads server labels when the safety pass
    changed or dropped some server's labels: the stored data can no longer reproduce its answer."""
    inputs = model.get("naming_inputs") if isinstance(model.get("naming_inputs"), dict) else {}
    completeness = model.get("server_completeness") if isinstance(model.get("server_completeness"), dict) else {}
    warnings = [w for w in model.get("warnings") or [] if isinstance(w, dict) and isinstance(w.get("section"), str)]
    ad_ok = not any(w["section"].startswith("Active Directory accounts in project") for w in warnings)
    db_ok = not any(w["section"].startswith("database accounts in project") for w in warnings)
    namer = Namer(model.get("servers"), [] if completeness.get("read") else None,
                  model.get("active_directory_accounts") if ad_ok else None, model.get("database_accounts") if db_ok else None,
                  model.get("users"), users_complete=not any(w["section"].startswith("users") for w in warnings),
                  missing_override=[s for s in inputs.get("missing_servers") or [] if isinstance(s, dict) and isinstance(s.get("id"), str)])
    touched = set(inputs.get("touched_server_ids") or [])
    out, refused, labels_altered = {}, [], 0
    policies = {p["id"]: p for p in model.get("policies") or [] if isinstance(p, dict) and isinstance(p.get("id"), str)}
    for pid, rules in (inputs.get("rules") or {}).items():
        policy = policies.get(pid) or {}
        principals = policy.get("principals") if isinstance(policy.get("principals"), dict) else {}
        groups = frozenset(g.get("id") for g in principals.get("user_groups") or [] if isinstance(g, dict) and isinstance(g.get("id"), str))
        rg = (policy.get("resource_group") or {}).get("id") if isinstance(policy.get("resource_group"), dict) else None
        for index, entry in rules.items():
            if entry.get("altered"):
                refused.append((pid, index, "altered"))
                continue
            reads_labels = any(i.get("type") == "server_label" or i.get("servers") or i.get("ssh_servers") for i in entry["selectors"])
            if touched and reads_labels:
                labels_altered += 1
                refused.append((pid, index, "labels_altered"))
                continue
            rows, seen = [], set()
            for inp in entry["selectors"]:
                new, _empty = namer.resolve_input(inp, rg, groups)
                for r in new:
                    if r.get("kind") == "resolved":
                        key = (r.get("resource_kind"), r.get("id"), r.get("scope_text"))
                        if key in seen:
                            continue
                        seen.add(key)
                    rows.append(r)
            out.setdefault(pid, {})[index] = rows
    return {"resolutions": out, "refused": refused, "labels_altered": labels_altered, "sets": namer.sets}
