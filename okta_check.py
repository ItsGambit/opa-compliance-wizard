"""The Okta connection test (5.64.0): one read per feature, with a plain result for each. Works for both ways of signing in.

Reads only, statuses only: nothing returned here carries data from Okta (no names, ids or counts), only whether each read worked and,
if not, which scope or role is missing. For an OIDC app it also checks that the token holds read scopes only and (when the app's role
can read them) that the app's own grants hold no write scope.
"""
import threading
import time

import create_secret_folders as engine
import okta_oidc as oo

COOLDOWN_SECONDS = 30
_state_lock = threading.Lock()
_last_run = {}      # environment id -> time of the last test
_running = set()

ROLE_NOTE = ("Group push and admin roles can only be read by an app that holds the Super Administrator role. "
             "While the app is granted read scopes only, it still cannot change anything. (Okta: E0000006)")

# (id, label, scope the OIDC app needs, path, needs a role the app may not have)
FEATURES = (
    ("logs", "System Log", "okta.logs.read", "/api/v1/logs?limit=1", False),
    ("users", "Users", "okta.users.read", "/api/v1/users?limit=1", False),
    ("groups", "Groups", "okta.groups.read", "/api/v1/groups?limit=1", False),
    ("apps", "Applications", "okta.apps.read", "/api/v1/apps?limit=1", False),
    ("policies", "Sign-on policies", "okta.policies.read", "/api/v1/policies?type=OKTA_SIGN_ON&limit=1", False),
    ("devices", "Devices", "okta.devices.read", "/api/v1/devices?limit=1", False),
    ("device_assurance", "Device assurance policies", "okta.deviceAssurance.read", "/api/v1/device-assurances", False),
    ("authenticators", "Authenticators", "okta.authenticators.read", "/api/v1/authenticators", False),
    ("iam_roles", "Admin roles and resource sets (the Okta admins report)", "okta.roles.read", "/api/v1/iam/roles?limit=1", True),
    # the Access map's Okta groups: the OPA app's group push mappings (read by okta_apps_policies, not here)
    ("group_push", "Group push mappings (the Access map's Okta groups)", "okta.apps.read", None, True),
)


PENDING_PASS_SECONDS = 600
_pending_pass = {}    # environment id -> {"kid": the pending key's id, "at": time, "result": the test result}; memory only


def test_passed(result):
    """A test result that lets a pending key be promoted: it got a token with read scopes only and the app holds no write grant."""
    return ((result or {}).get("sign_in") or {}).get("result") == "ok" and ((result or {}).get("grants") or {}).get("result") != "blocked"


def remember_pending_pass(environment_id, creds, result, now=None):
    """Keeps (in memory, a few minutes) that the PENDING key passed the OIDC test, so Promote right after Test does not repeat it.
    Only an OIDC test of the pending key counts, and only with the key id `run()` itself signed with; the pass is bound to the Okta URL and
    Client ID it was made with (and is dropped when the environment is saved or deleted)."""
    with _state_lock:
        if (result or {}).get("method") == "oidc" and (result or {}).get("key") == "pending" and result.get("kid") and test_passed(result):
            _pending_pass[environment_id] = {"kid": result["kid"], "url": (creds.get("okta_url") or "").rstrip("/"), "client": creds.get("okta_client_id") or "",
                                             "at": time.time() if now is None else now, "result": result}
        else:
            _pending_pass.pop(environment_id, None)


def recent_pending_pass(environment_id, kid, creds, now=None):
    """The stored result when the SAME pending key (same kid), against the same Okta URL and Client ID, passed within the last PENDING_PASS_SECONDS."""
    now = time.time() if now is None else now
    with _state_lock:
        got = _pending_pass.get(environment_id)
        if (got and got["kid"] == kid and got["url"] == (creds.get("okta_url") or "").rstrip("/") and got["client"] == (creds.get("okta_client_id") or "")
                and 0 <= now - got["at"] <= PENDING_PASS_SECONDS):
            return got["result"]
    return None


def forget_pending_pass(environment_id):
    with _state_lock:
        _pending_pass.pop(environment_id, None)


class TooSoon(Exception):
    def __init__(self, wait):
        super().__init__("wait")
        self.wait = wait


def _claim(environment_id, now=None):
    now = time.time() if now is None else now
    with _state_lock:
        if environment_id in _running:
            raise TooSoon(1)
        wait = COOLDOWN_SECONDS - (now - _last_run.get(environment_id, 0))
        if wait > 0:
            raise TooSoon(int(wait) + 1)
        _running.add(environment_id)
        _last_run[environment_id] = now


def _release(environment_id):
    with _state_lock:
        _running.discard(environment_id)


def classify(exc, oidc, scope, needs_role):
    """(result, message) for a failed read."""
    if isinstance(exc, (oo.OidcError, engine.OktaSignInError)):     # the sign-in itself failed: say so, not "Okta refused"
        return "error", exc.message
    status = getattr(exc, "status", None)
    challenge = getattr(exc, "auth_challenge", None) or {}
    if status == 403 or status == 401:
        if oidc and challenge.get("error") == "insufficient_scope":
            return "missing_scope", f"The app has not been granted the scope {scope}. In Okta, open the app, Okta API Scopes, and grant it."
        if oidc and needs_role:
            return "needs_role", ROLE_NOTE
        if oidc:
            return "forbidden", f"The app is missing the scope {scope} or the role it needs."
        if needs_role:
            return "needs_role", "The admin who made the API token needs the Super Administrator role (or a custom role that can read this) for it. (Okta: E0000006)"
        return "forbidden", "The admin who created the API token needs a role that can read this."
    if status in (404, 410) or status == "n/a":
        return "not_available", "Okta does not offer this on this organisation (feature or licence)."
    if status == "network":
        return "error", "The tool could not reach Okta."
    return "error", f"Okta answered with an error ({status})."


def run(creds, environment_id, key="active", client_factory=None):
    """The whole test. `key` is "active" or "pending" (the pending key is tested before it is promoted). Returns the result dict.
    The caller has already claimed the cooldown."""
    method = (creds.get("okta_auth") or "token")
    out = {"method": method, "key": key if method == "oidc" else None, "ok": False, "sign_in": None, "scopes": None, "grants": None, "features": [],
           "warnings": []}
    oidc = method == "oidc"
    if client_factory is None and creds.get("okta_url"):
        # Both methods: the test sends requests to the saved Okta URL, so it must not be a way to probe internal services (M3, 5.64.0).
        # The requests themselves connect only to the address checked here (see engine._PublicOnlyHTTPSConnection).
        try:
            engine.check_okta_host_is_public(creds["okta_url"])
        except engine._BlockedAddress as exc:
            out["sign_in"] = {"result": "error", "code": "blocked_host", "message": f"{exc} Use your Okta organisation's address (for example https://your-org.okta.com)."}
            return out
    try:
        if client_factory is not None:
            client, auth = client_factory(creds, key)
        elif oidc:
            pem = engine.pending_oidc_key_pem(environment_id) if key == "pending" else engine.keyring_get(environment_id, "okta_oidc_private_key")
            if not pem or not creds.get("okta_client_id") or not creds.get("okta_url"):
                out["sign_in"] = {"result": "error", "message": "The Okta URL, the client id and a key are needed first."}
                return out
            auth = oo.OidcAuth(creds["okta_url"], creds["okta_client_id"], None, engine._okta_client_credentials_exchange, pem=pem)
            out["kid"] = auth.kid          # the key this test signed with (a key replaced meanwhile is a different one)
            client = engine.OktaClient(creds["okta_url"], None, auth=auth)
            client.public_only = True
        else:
            client = engine.okta_client_for(creds)
            auth = None
            if client is None:
                out["sign_in"] = {"result": "error", "message": "The Okta URL and the API token are needed first."}
                return out
            client.public_only = True
    except oo.OidcError as exc:
        out["sign_in"] = {"result": "error", "code": exc.code, "message": exc.message}
        return out
    granted = None
    if oidc:
        try:
            granted = auth.fresh_token_scopes()
        except oo.OidcError as exc:
            out["sign_in"] = {"result": "error", "code": exc.code, "message": exc.message}
            return out
        out["sign_in"] = {"result": "ok", "message": "Okta issued a token with read scopes only."}
        missing = [s for s in oo.READ_SCOPES if s not in granted]
        out["scopes"] = {"granted": granted, "missing": missing}
        out["grants"] = _grants(client, creds, granted, out["warnings"])
        if out["grants"]["result"] == "blocked":
            if hasattr(auth, "record_grants_blocked"):
                auth.record_grants_blocked(oo.OidcError(out["grants"]["code"], out["grants"]["message"]))
            return out
    else:
        out["sign_in"] = {"result": "ok", "message": "The tool uses the stored API token. Okta checks it on each read below."}
    all_ok = True
    for fid, label, scope, path, needs_role in FEATURES:
        row = {"id": fid, "label": label, "needs": scope if oidc else None}
        if oidc and granted is not None and scope not in granted:
            row.update(result="missing_scope", message=f"The app has not been granted the scope {scope}. In Okta, open the app, Okta API Scopes, and grant it.")
        else:
            try:
                with engine.expected_refusals():     # a refusal here is an answer, not a failure: it is not logged as one
                    if path is None:
                        import okta_apps_policies
                        okta_apps_policies.probe_group_push(client)
                    else:
                        client.request("GET", path)
                row.update(result="ok", message="")
            except Exception as exc:        # any failure of one read is that feature's result, never an error of the whole test
                result, message = classify(exc, oidc, scope, needs_role)
                row.update(result=result, message=message)
        if row["result"] not in ("ok", "not_available"):
            all_ok = False
        out["features"].append(row)
    out["ok"] = all_ok
    return out


def _grants(client, creds, granted, warnings):
    note = ("Could not check this app's granted scopes (its role cannot read them). Make sure it has only read scopes.")
    if "okta.appGrants.read" not in granted:
        warnings.append(note)
        return {"result": "unchecked", "message": note}
    try:
        with engine.expected_refusals():
            path = f"/api/v1/apps/{engine._path_id(creds['okta_client_id'])}/grants"
            grants = client.list_all(path) if hasattr(client, "list_all") else client.request("GET", path)     # every page (L5)
    except engine.OktaApiError as exc:
        if getattr(exc, "status", None) in (401, 403):
            warnings.append(note)
            return {"result": "unchecked", "message": note}
        warnings.append("Could not check this app's granted scopes (Okta answered with an error).")
        return {"result": "unchecked", "message": warnings[-1]}
    try:
        ids = oo.check_app_grants(grants)
    except oo.OidcError as exc:
        return {"result": "blocked", "code": exc.code, "message": exc.message}
    return {"result": "ok", "message": "The app holds read scopes only.", "scopes": ids}
