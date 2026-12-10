"""Okta OIDC API Services app as a second way to sign in to Okta (5.64.0).

The tool signs in with the OAuth 2.0 client-credentials flow and `private_key_jwt` (the only method Okta allows for a service app):
it signs a short client assertion with an RSA key pair it generated itself, sends it to the org's token endpoint, and uses the
returned bearer token (valid for one hour) on the read-only calls. Everything here is standard library plus PyJWT/cryptography (already
pinned). No network call is made by this module: the caller passes in a `post(url, form)` function (the engine's own HTTP helper),
which keeps this file testable and keeps every vendor call going through one place.

Read-only by construction:
  * the scopes requested are the fixed READ_SCOPES below, never a `.manage` scope;
  * a token whose granted scopes include anything outside READ_SCOPES is refused (`write_scope`) and never used;
  * the engine's OktaClient still only sends READ_METHODS.

Secrets: the private key (PEM) lives only in the OS credential store (create_secret_folders.keyring_*), is never returned by any API
and is never logged. It is never part of a credentials dict: the auth object loads it through `key_loader` and keeps only the key
object. The assertion and the access token are NOT registered as known secrets (they are hourly, and that list is capped); both are
JWT-shaped, which the log scrubbers already redact.

What "read-only" means here: the TOOL never asks for a write scope and its transport sends only reads. Whether the KEY could write
depends on the scopes granted to the app in Okta (a leaked key can ask for any of them), so the app's own grants are read and a `.manage`
(or any other non-read) grant stops the tool from running (check_app_grants).
"""

import base64
import hashlib
import re
import threading
import time
import uuid

import jwt  # PyJWT, with the `crypto` extra (cryptography): pinned in requirements.txt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

# The one list of scopes the tool asks for: all read-only (okta.logs.read, users, groups, apps, policies, devices, device assurance,
# roles, authenticators). Adding a scope here is a deliberate, reviewed change; a `.manage` scope must never appear.
READ_SCOPES = (
    "okta.logs.read", "okta.users.read", "okta.groups.read", "okta.apps.read", "okta.policies.read",
    "okta.devices.read", "okta.deviceAssurance.read", "okta.roles.read", "okta.authenticators.read",
)
# Optional: lets the tool read its OWN app's grants (GET /api/v1/apps/{client id}/grants) to see that no write scope has been granted.
# Live check 2026-12-10: 200 when the app holds Super Administrator, 403 E0000006 with Read-only Administrator (then the check cannot run and
# the screens say so, as a warning that does not block). Not being granted it is fine.
OPTIONAL_SCOPES = ("okta.appGrants.read",)
ALLOWED_SCOPES = READ_SCOPES + OPTIONAL_SCOPES      # the only scopes the tool requests, and the only ones a token or a grants list may hold
assert all(s.endswith(".read") for s in ALLOWED_SCOPES)

TOKEN_PATH = "/oauth2/v1/token"
ASSERTION_LIFETIME_SECONDS = 300           # Okta accepts up to 60 minutes; five minutes survives small clock drift, the unique jti covers replay
TOKEN_MAX_LIFETIME_SECONDS = 3600          # Okta fixes it at one hour
RENEW_BEFORE_SECONDS = 300                 # renew with five minutes left, not at expiry
CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{6,64}$")
RSA_BITS = 2048

# What a failure is called to the person reading it. Messages never contain the assertion, the token, the key or the request.
CODES = ("invalid_client", "dpop_required", "write_scope", "blocked_host", "no_scope_info", "invalid_scope", "no_key", "clock", "network", "token_error")


class OidcError(Exception):
    def __init__(self, code, message, status=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


def validate_client_id(value):
    if not isinstance(value, str) or not CLIENT_ID_RE.match(value.strip()):
        raise ValueError("The client id looks wrong: it is the 'Client ID' shown on the app in Okta (letters, digits, dash, underscore).")
    return value.strip()


def _b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _int_b64u(n):
    return _b64u(n.to_bytes((n.bit_length() + 7) // 8, "big"))


def kid_of_public_key(public_key):
    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return _b64u(hashlib.sha256(der).digest())[:22]


def generate_private_key_pem():
    """A new RSA-2048 key, as an unencrypted PKCS#8 PEM string: it goes straight into the credential store and nowhere else."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_BITS)
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode("ascii")


def load_private_key(pem):
    try:
        key = serialization.load_pem_private_key(pem.encode("ascii") if isinstance(pem, str) else pem, password=None)
    except Exception:
        raise OidcError("no_key", "The stored sign-in key cannot be read. Create a new key and add its public part to the app in Okta.") from None
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
        raise OidcError("no_key", "The stored sign-in key is not an RSA key of at least 2048 bits. Create a new key.")
    return key


def public_jwk(pem):
    """The PUBLIC half as the JWK the admin pastes into Okta (Client Credentials, Public keys, Add key). Safe to show."""
    public = load_private_key(pem).public_key()
    numbers = public.public_numbers()
    return {"kty": "RSA", "alg": "RS256", "use": "sig", "kid": kid_of_public_key(public), "e": _int_b64u(numbers.e), "n": _int_b64u(numbers.n)}


def build_assertion(key_or_pem, client_id, org_url, now=None):
    """A fresh RS256 client assertion: iss = sub = client id, aud = the token endpoint, valid for 5 minutes, unique jti.
    Never cached, never logged."""
    key = key_or_pem if isinstance(key_or_pem, rsa.RSAPrivateKey) else load_private_key(key_or_pem)
    issued = int(time.time() if now is None else now)
    claims = {"iss": client_id, "sub": client_id, "aud": org_url.rstrip("/") + TOKEN_PATH, "iat": issued,
              "exp": issued + ASSERTION_LIFETIME_SECONDS, "jti": uuid.uuid4().hex}
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": kid_of_public_key(key.public_key())})


def token_scopes(access_token, scope_field):
    """The scopes a token response grants. The token's own `scp` claim is authoritative (Okta access tokens are JWTs; the claim is read
    without verifying the signature, because the token just came over TLS from the pinned host and nothing is trusted from it beyond
    this list); then the response's `scope` field. If neither is present the token is refused: a response that says nothing about
    its scopes must not be assumed read-only."""
    scp = None
    if isinstance(access_token, str) and access_token.count(".") == 2:
        try:
            claims = jwt.decode(access_token, options={"verify_signature": False, "verify_aud": False, "verify_exp": False})
            scp = claims.get("scp") if isinstance(claims, dict) else None
        except Exception:
            scp = None
    if isinstance(scp, str):
        scp = scp.split()
    if isinstance(scp, (list, tuple)) and scp:
        return [str(x) for x in scp]
    if isinstance(scope_field, str) and scope_field.strip():
        return scope_field.split()
    if isinstance(scope_field, (list, tuple)) and scope_field:
        return [str(x) for x in scope_field]
    raise OidcError("no_scope_info", "Okta's sign-in answer does not say which scopes the token has, so the tool did not use it. Test the connection again; "
                                     "if it repeats, open an issue.")


def check_granted_scopes(granted):
    """Refuse the token when it holds anything outside READ_SCOPES (a `.manage` scope above all). Returns the list."""
    extra = sorted(str(x) for x in granted if x not in ALLOWED_SCOPES)
    if extra:
        manage = [x for x in extra if x.endswith(".manage")]
        shown = ", ".join((manage or extra)[:3])
        raise OidcError("write_scope", f"The sign-in token has scopes that allow changes ({shown}). The tool only reads, so it did not use it: remove them from "
                                       "the app in Okta (Okta API Scopes), then test the connection again.")
    return list(granted)


def check_app_grants(grants):
    """`grants` is the app's own grants list (GET /api/v1/apps/{client_id}/grants): [{scopeId, status, ...}]. Returns the active scope
    ids. Raises OidcError('write_scope') while any active grant is not a read scope the tool uses: a leaked key could ask for it."""
    ids = []
    for g in grants if isinstance(grants, list) else []:
        if isinstance(g, dict) and str(g.get("status", "ACTIVE")).upper() == "ACTIVE" and isinstance(g.get("scopeId"), str):
            ids.append(g["scopeId"])
    extra = sorted(x for x in ids if x not in ALLOWED_SCOPES)
    if extra:
        manage = [x for x in extra if x.endswith(".manage")]
        shown = ", ".join((manage or extra)[:3])
        raise OidcError("write_scope", f"The Okta app has been granted scopes the tool does not use ({shown}). A key that leaked could use them to make "
                                       "changes in Okta, so the tool will not run with this app until they are removed (Okta API Scopes).")
    return ids


def explain_token_error(status, body):
    """(code, message) for a failed token request. `body` is Okta's own error JSON (parsed or text); only its `error` code and
    description are used, so nothing the tool sent can be echoed."""
    err, desc = "", ""
    if isinstance(body, dict):
        err, desc = str(body.get("error") or ""), str(body.get("error_description") or "")
    elif isinstance(body, str):
        m = re.search(r'"error"\s*:\s*"([^"]{1,60})"', body)
        err = m.group(1) if m else ""
        d = re.search(r'"error_description"\s*:\s*"([^"]{1,300})"', body)
        desc = d.group(1) if d else ""
    low = (err + " " + desc).lower()
    if "dpop" in low:
        return "dpop_required", (f"This Okta app requires DPoP (Okta answered: {err or 'invalid_dpop_proof'}). The tool does not use DPoP. In Okta, open the "
                                 "app, General, Client Credentials (or General Settings), and turn off 'Require Demonstrating Proof of Possession (DPoP) "
                                 "header in token requests'. Then test the connection again.")
    if err == "invalid_scope" or "invalid_scope" in low:
        return "invalid_scope", ("Okta refused one of the scopes (" + (desc[:200] or "invalid_scope") + "): the app has not been granted all the read scopes the "
                                 "tool asks for. In Okta, open the app, Okta API Scopes, and grant the read scopes listed in the guide.")
    if err in ("invalid_client", "invalid_request") or status in (400, 401):
        if "exp" in low or "iat" in low or "expired" in low or "clock" in low:
            return "clock", ("Okta says the sign-in assertion is out of date. This server's clock may be wrong: check the time (NTP) and try again.")
        return "invalid_client", ("Okta did not accept the app's sign-in (" + (err or f"HTTP {status}") + "). Check the Client ID, that the public key shown here "
                                  "was added to the app in Okta (Client Credentials, Public keys) and is active, and that the app is active.")
    return "token_error", f"Okta could not issue a token (HTTP {status}{', ' + err if err else ''})."


class StaticTokenAuth:
    """The API token (SSWS): exactly what the tool has always sent."""
    oidc = False

    def __init__(self, token):
        self.token = token

    def header(self):
        return f"SSWS {self.token}"

    def on_unauthorized(self, used_header):
        return False


_cache = {}                 # (org_url, client_id, kid) -> {"token", "expires_at", "scopes"}; memory only, never written anywhere
_granted = {}               # (org_url, client_id, kid) -> the read scopes the app has been granted (worked out once; see _grantable)
_cache_lock = threading.Lock()
_renew_locks = {}
RETRIES = 3
GRANTS_RECHECK_SECONDS = 24 * 3600          # the app's own grants are read at most once a day, when a token is renewed
_grants_state = {}                          # key -> {"at": time, "blocked": OidcError | None}
RETRY_PAUSE_SECONDS = 1.0


def drop_cached_tokens(org_url=None, client_id=None):
    """Forget cached tokens and granted-scope sets (credentials changed, the key was promoted, the environment was deleted)."""
    base = org_url.rstrip("/") if org_url else None
    with _cache_lock:
        for table in (_cache, _granted, _grants_state):
            for key in [k for k in table if (base is None or k[0] == base) and (client_id is None or k[1] == client_id)]:
                table.pop(key, None)
        for key in [k for k in _renew_locks if (base is None or k[0] == base) and (client_id is None or k[1] == client_id)]:
            _renew_locks.pop(key, None)


class OidcAuth:
    """Bearer tokens for an OIDC service app. `exchange(org_url, form)` sends the token request (the engine's own fixed-URL function)
    and returns the parsed JSON, or raises an exception with `.status` and `.body`. `key_loader()` returns the ACTIVE private key PEM."""
    oidc = True

    def __init__(self, org_url, client_id, key_loader, exchange, clock=time.time, sleep=time.sleep, pem=None, grants_fetch=None):
        self.org_url = org_url.rstrip("/")
        self.client_id = client_id
        self._exchange = exchange
        self._clock = clock
        self._sleep = sleep
        self._grants_fetch = grants_fetch   # optional: grants_fetch(bearer_header) -> the app's grants list (raises on a refusal)
        self._private_key = load_private_key(pem if pem is not None else key_loader())   # only the key object is kept, not the PEM text
        self._kid = kid_of_public_key(self._private_key.public_key())
        self._key = (self.org_url, client_id, self._kid)
        with _cache_lock:
            self._lock = _renew_locks.setdefault(self._key, threading.Lock())

    @property
    def kid(self):
        return self._kid

    def header(self):
        return "Bearer " + self._token()

    def on_unauthorized(self, used_header):
        """A 401: drop the token that was rejected (only if nobody replaced it already) so the next header() gets a new one."""
        with _cache_lock:
            current = _cache.get(self._key)
            if current and "Bearer " + current["token"] == used_header:
                _cache.pop(self._key, None)
        return True

    def granted_scopes(self):
        self._token()
        with _cache_lock:
            entry = _cache.get(self._key)
        return list(entry["scopes"]) if entry else []

    def fresh_token_scopes(self):
        """For the connection test: always asks Okta (never the cache), forgets what was worked out about the grants, and returns the
        scopes of the new token. Raises OidcError with the reason it failed."""
        with self._lock:
            with _cache_lock:
                _granted.pop(self._key, None)
                _cache.pop(self._key, None)
            entry = self._fetch()
            with _cache_lock:
                _cache[self._key] = entry
        return list(entry["scopes"])

    def _token(self):
        now = self._clock()
        with _cache_lock:
            entry = _cache.get(self._key)
            blocked = (_grants_state.get(self._key) or {}).get("blocked")
        if blocked is not None:
            raise blocked
        if entry and entry["expires_at"] - now > RENEW_BEFORE_SECONDS:
            return entry["token"]
        with self._lock:                       # one renewal at a time; the others wait for the same result
            with _cache_lock:
                entry = _cache.get(self._key)
            if entry and entry["expires_at"] - self._clock() > RENEW_BEFORE_SECONDS:
                return entry["token"]
            entry = self._fetch()
            with _cache_lock:
                _cache[self._key] = entry
            self._daily_grants_check(entry)
            return entry["token"]

    def _daily_grants_check(self, entry):
        """Once a day (when a token is renewed), if the app's role lets it read its own grants: refuse to run while any write grant exists.
        A refusal to read them (its role cannot) is not an error here: the screens say the check could not be made."""
        if self._grants_fetch is None or "okta.appGrants.read" not in entry["scopes"]:
            return
        now = self._clock()
        with _cache_lock:
            state = _grants_state.get(self._key)
        if state and now - state["at"] < GRANTS_RECHECK_SECONDS and state.get("blocked") is None:
            return
        blocked = None
        try:
            check_app_grants(self._grants_fetch("Bearer " + entry["token"]))
        except OidcError as exc:
            blocked = exc
        except Exception:
            blocked = None
        with _cache_lock:
            _grants_state[self._key] = {"at": now, "blocked": blocked}
        if blocked is not None:
            raise blocked

    def _request_token(self, scopes):
        """One token request, with its own small retry loop: every attempt signs a NEW assertion (new jti, new times), so a retry never
        replays one. 4xx answers are final; network errors, 5xx and 429 are retried."""
        last = None
        for attempt in range(RETRIES):
            assertion = build_assertion(self._private_key, self.client_id, self.org_url, now=self._clock())
            form = {"grant_type": "client_credentials", "scope": " ".join(scopes), "client_assertion_type": CLIENT_ASSERTION_TYPE,
                    "client_assertion": assertion}
            try:
                return self._exchange(self.org_url, form)
            except OidcError:
                raise
            except Exception as exc:           # the engine's OktaApiError: status and Okta's own error body
                status = getattr(exc, "status", None)
                if status == "network" or status == 429 or (isinstance(status, int) and status >= 500):
                    last = OidcError("network", "The tool could not get a sign-in from Okta (the network or Okta did not answer). Check the network and the "
                                                "Okta URL, then try again.", status if isinstance(status, int) else None)
                    if attempt + 1 < RETRIES:
                        self._sleep(RETRY_PAUSE_SECONDS * (attempt + 1))
                        continue
                    raise last from None
                code, message = explain_token_error(status if isinstance(status, int) else None, getattr(exc, "body", None))
                raise OidcError(code, message, status if isinstance(status, int) else None) from None
        raise last or OidcError("network", "The tool could not get a sign-in from Okta.")

    def _fetch(self):
        with _cache_lock:
            known = _granted.get(self._key)
        scopes = list(known) if known else list(ALLOWED_SCOPES)
        try:
            resp = self._request_token(scopes)
        except OidcError as exc:
            if exc.code != "invalid_scope":
                raise
            scopes = self._grantable(exc)
            with _cache_lock:
                _granted[self._key] = list(scopes)
            resp = self._request_token(scopes)
        if not isinstance(resp, dict) or not isinstance(resp.get("access_token"), str) or not resp["access_token"]:
            raise OidcError("token_error", "Okta answered the sign-in without a token.")
        granted = check_granted_scopes(token_scopes(resp["access_token"], resp.get("scope")))
        try:
            lifetime = int(resp.get("expires_in") or TOKEN_MAX_LIFETIME_SECONDS)
        except (TypeError, ValueError):
            lifetime = TOKEN_MAX_LIFETIME_SECONDS
        lifetime = max(60, min(lifetime, TOKEN_MAX_LIFETIME_SECONDS))
        return {"token": resp["access_token"], "expires_at": self._clock() + lifetime, "scopes": granted}

    def _grantable(self, failure):
        """The read scopes the app has been granted. First from Okta's own error text if it names the ones it refused; otherwise one
        request per scope. Worked out ONCE and remembered until the next connection test (never on a renewal)."""
        text = getattr(failure, "message", "") or ""
        named = [s for s in ALLOWED_SCOPES if s in text]
        if named and len(named) < len(ALLOWED_SCOPES):
            return [s for s in ALLOWED_SCOPES if s not in named]
        ok = []
        for scope in ALLOWED_SCOPES:
            try:
                self._request_token([scope])
                ok.append(scope)
            except OidcError as exc:
                if exc.code != "invalid_scope":
                    raise
        if not [x for x in ok if x in READ_SCOPES]:
            raise OidcError("invalid_scope", "The app has been granted none of the read scopes the tool asks for. In Okta, open the app, Okta API Scopes, "
                                             "and grant the read scopes listed in the guide.")
        return ok
