"""5.64.0: the Okta OIDC service app as a second way to sign in (okta_oidc.py and the engine's use of it). No network: a scripted
exchange stands in for Okta's token endpoint."""
import base64
import json
import threading
import time

import jwt
import pytest
from cryptography.hazmat.primitives import serialization

import create_secret_folders as engine
import okta_oidc as oo

ORG = "https://example.okta.com"
CLIENT = "0oaEXAMPLEclient01"


@pytest.fixture(scope="module")
def pem():
    return oo.generate_private_key_pem()


@pytest.fixture(autouse=True)
def _clean():
    oo.drop_cached_tokens()
    yield
    oo.drop_cached_tokens()


_n = [0]


def make_token(scp=None, **extra):
    _n[0] += 1
    claims = {"iss": ORG, "sub": CLIENT, "exp": int(time.time()) + 3600, "jti": f"t{_n[0]}", **extra}
    if scp is not None:
        claims["scp"] = scp
    return jwt.encode(claims, "x" * 32, algorithm="HS256")


class Exchange:
    def __init__(self, scp=None, scope_field=None, expires_in=3600, fail=None):
        self.calls, self.scp, self.scope_field, self.expires_in, self.fail = [], scp, scope_field, expires_in, list(fail or [])

    def __call__(self, org_url, form):
        self.calls.append((org_url, dict(form)))
        if self.fail:
            exc = self.fail.pop(0)
            if exc:
                raise exc
        resp = {"token_type": "Bearer", "expires_in": self.expires_in, "access_token": make_token(self.scp)}
        if self.scope_field is not None:
            resp["scope"] = self.scope_field
        return resp


class Err(Exception):
    def __init__(self, status, body):
        super().__init__(str(status))
        self.status, self.body = status, body


def auth(pem, ex, **kw):
    return oo.OidcAuth(ORG, CLIENT, lambda: pem, ex, sleep=lambda s: None, **kw)


# ---- keys and the assertion ----------------------------------------------------------------------------------------
def test_generated_key_is_rsa_2048_pkcs8_and_jwk_is_public_only(pem):
    assert pem.startswith("-----BEGIN PRIVATE KEY-----")
    jwk = oo.public_jwk(pem)
    assert set(jwk) == {"kty", "alg", "use", "kid", "e", "n"} and jwk["kty"] == "RSA" and jwk["alg"] == "RS256" and jwk["e"] == "AQAB"
    assert "d" not in jwk and "p" not in jwk and len(base64.urlsafe_b64decode(jwk["n"] + "==")) == 256
    assert oo.public_jwk(pem)["kid"] == jwk["kid"]            # deterministic


def test_assertion_claims_signature_and_freshness(pem):
    a1 = oo.build_assertion(pem, CLIENT, ORG + "/", now=1000)
    a2 = oo.build_assertion(pem, CLIENT, ORG, now=1000)
    pub = serialization.load_pem_private_key(pem.encode(), None).public_key()
    c1 = jwt.decode(a1, pub, algorithms=["RS256"], audience=ORG + "/oauth2/v1/token", options={"verify_exp": False, "verify_iat": False})
    assert c1["iss"] == c1["sub"] == CLIENT and c1["exp"] - c1["iat"] == 300
    assert jwt.get_unverified_header(a1)["kid"] == oo.public_jwk(pem)["kid"]
    assert c1["jti"] != jwt.decode(a2, options={"verify_signature": False})["jti"]


def test_small_or_non_rsa_keys_are_refused():
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    small = rsa.generate_private_key(65537, 1024).private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    ecp = ec.generate_private_key(ec.SECP256R1()).private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    for bad in (small, ecp, "not a key"):
        with pytest.raises(oo.OidcError) as e:
            oo.load_private_key(bad)
        assert e.value.code == "no_key" and "BEGIN" not in e.value.message


# ---- H1: the granted scopes are read from the token, then the field; neither = refused -------------------------------
def test_scp_claim_is_authoritative(pem):
    ex = Exchange(scp=["okta.users.read", "okta.groups.read"], scope_field="okta.users.read okta.groups.manage")
    a = auth(pem, ex)
    assert a.header().startswith("Bearer ") and a.granted_scopes() == ["okta.users.read", "okta.groups.read"]


def test_scope_field_is_used_when_the_token_has_no_scp(pem):
    a = auth(pem, Exchange(scp=None, scope_field="okta.users.read okta.apps.read"))
    a.header()
    assert a.granted_scopes() == ["okta.users.read", "okta.apps.read"]


def test_no_scope_information_refuses_the_token(pem):
    a = auth(pem, Exchange(scp=None, scope_field=None))
    with pytest.raises(oo.OidcError) as e:
        a.header()
    assert e.value.code == "no_scope_info"


@pytest.mark.parametrize("scp", [["okta.users.read", "okta.groups.manage"], ["okta.apps.manage"], ["okta.users.read", "okta.users.read.self"]])
def test_any_scope_outside_the_read_list_refuses_the_token(pem, scp):
    with pytest.raises(oo.OidcError) as e:
        auth(pem, Exchange(scp=scp)).header()
    assert e.value.code == "write_scope" and "token" not in e.value.message.lower().replace("sign-in token", "")


def test_the_request_asks_for_read_scopes_only(pem):
    ex = Exchange(scp=list(oo.ALLOWED_SCOPES))
    auth(pem, ex).header()
    org, form = ex.calls[0]
    assert org == ORG and set(form["scope"].split()) == set(oo.ALLOWED_SCOPES) and "okta.appGrants.read" in form["scope"].split() and not any(s.endswith(".manage") for s in form["scope"].split())
    assert form["grant_type"] == "client_credentials" and form["client_assertion_type"] == oo.CLIENT_ASSERTION_TYPE


# ---- cache, renewal, 401 ---------------------------------------------------------------------------------------------
def test_token_is_cached_and_renewed_five_minutes_before_expiry(pem):
    now = [1000.0]
    ex = Exchange(scp=list(oo.ALLOWED_SCOPES))
    a = oo.OidcAuth(ORG, CLIENT, lambda: pem, ex, clock=lambda: now[0], sleep=lambda s: None)
    h1 = a.header(); a.header()
    assert len(ex.calls) == 1
    now[0] += 3600 - 299
    a.header()
    assert len(ex.calls) == 2


def test_expires_in_is_capped_at_one_hour(pem):
    now = [0.0]
    ex = Exchange(scp=list(oo.ALLOWED_SCOPES), expires_in=999999)
    a = oo.OidcAuth(ORG, CLIENT, lambda: pem, ex, clock=lambda: now[0], sleep=lambda s: None)
    a.header(); now[0] = 3600 - 299; a.header()
    assert len(ex.calls) == 2


def test_one_renewal_under_many_threads(pem):
    ex = Exchange(scp=list(oo.ALLOWED_SCOPES))
    a = auth(pem, ex)
    out = []
    ts = [threading.Thread(target=lambda: out.append(a.header())) for _ in range(20)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert len(ex.calls) == 1 and len(set(out)) == 1


def test_on_unauthorized_drops_only_the_token_that_was_rejected(pem):
    ex = Exchange(scp=list(oo.ALLOWED_SCOPES))
    a = auth(pem, ex)
    h = a.header()
    assert a.on_unauthorized("Bearer something-else") and a.header() == h and len(ex.calls) == 1
    a.on_unauthorized(h)
    a.header()
    assert len(ex.calls) == 2


def test_each_retry_signs_a_new_assertion_and_gives_up_after_three(pem):
    ex = Exchange(scp=list(oo.ALLOWED_SCOPES), fail=[Err(503, "x"), Err("network", "x")])
    auth(pem, ex).header()
    jtis = [jwt.decode(c[1]["client_assertion"], options={"verify_signature": False})["jti"] for c in ex.calls]
    assert len(ex.calls) == 3 and len(set(jtis)) == 3
    oo.drop_cached_tokens()
    ex2 = Exchange(fail=[Err(503, "x")] * 5)
    with pytest.raises(oo.OidcError) as e:
        auth(pem, ex2).header()
    assert e.value.code == "network" and len(ex2.calls) == 3


def test_a_4xx_answer_is_final_and_not_retried(pem):
    ex = Exchange(fail=[Err(401, json.dumps({"error": "invalid_client", "error_description": "The client_assertion is invalid"}))])
    with pytest.raises(oo.OidcError) as e:
        auth(pem, ex).header()
    assert e.value.code == "invalid_client" and len(ex.calls) == 1


# ---- error wording ---------------------------------------------------------------------------------------------------
def test_dpop_required_is_named_and_says_how_to_turn_it_off(pem):
    body = json.dumps({"error": "invalid_dpop_proof", "error_description": "DPoP proof is required"})
    with pytest.raises(oo.OidcError) as e:
        auth(pem, Exchange(fail=[Err(400, body)])).header()
    assert e.value.code == "dpop_required" and "invalid_dpop_proof" in e.value.message and "turn off" in e.value.message


def test_a_partly_granted_request_is_read_from_the_token(pem):
    """Okta answers 200 and drops the scopes the app was not granted: the granted set is whatever the token says."""
    a = auth(pem, Exchange(scp=["okta.users.read", "okta.groups.read"], scope_field="okta.users.read okta.groups.read"))
    a.header()
    assert a.granted_scopes() == ["okta.users.read", "okta.groups.read"]


def test_nothing_granted_is_consent_required_and_says_so(pem):
    body = json.dumps({"error": "consent_required", "error_description": "You are not allowed any of the requested scopes."})
    with pytest.raises(oo.OidcError) as e:
        auth(pem, Exchange(fail=[Err(400, body)])).header()
    assert e.value.code == "invalid_scope" and "none of the read scopes" in e.value.message
    with pytest.raises(oo.OidcError) as e2:                      # a token with no read scope at all is refused the same way
        auth(pem, Exchange(scp=["okta.appGrants.read"])).header()
    assert e2.value.code == "invalid_scope"


def test_a_key_id_mismatch_tells_the_admin_to_paste_the_whole_public_key(pem):
    body = json.dumps({"error": "invalid_client", "error_description": "The client_assertion signature is invalid"})
    with pytest.raises(oo.OidcError) as e:
        auth(pem, Exchange(fail=[Err(401, body)])).header()
    assert e.value.code == "invalid_client" and 'including "kid"' in e.value.message and "does not match" in e.value.message


def test_blocked_host_and_exchange_url_are_fixed(monkeypatch):
    import socket
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("10.0.0.5", 443))])
    with pytest.raises(oo.OidcError) as e:
        engine._okta_client_credentials_exchange("https://internal.example.com", {"a": "b"})
    assert e.value.code == "blocked_host"
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 443))])
    seen = {}
    monkeypatch.setattr(engine, "http_json_request", lambda method, url, **kw: seen.update(method=method, url=url, **kw) or {"ok": 1})
    engine._okta_client_credentials_exchange("https://example.okta.com/", {"a": "b"})
    assert seen["method"] == "POST" and seen["url"] == "https://example.okta.com/oauth2/v1/token" and seen["idempotent"] is False
    assert seen["form"] == {"a": "b"} and seen["rate_limit_wait"] is False


# ---- the client ------------------------------------------------------------------------------------------------------
def test_token_environment_is_unchanged():
    c = engine.OktaClient(ORG, "00abc")
    assert c.auth.header() == "SSWS 00abc" and c.api_token == "00abc"
    assert engine.okta_client_for({"okta_url": ORG, "okta_api_token": "t"}).auth.header() == "SSWS t"
    assert engine.okta_client_for({"okta_url": ORG, "okta_api_token": ""}) is None
    assert engine.has_okta_credential({"okta_url": ORG, "okta_api_token": "t"}) and not engine.has_okta_credential({"okta_url": "", "okta_api_token": "t"})


def test_oidc_environment_never_falls_back_to_the_stored_token(monkeypatch):
    creds = {"okta_url": ORG, "okta_api_token": "00realtoken", "okta_auth": "oidc", "okta_client_id": CLIENT, "environment_id": "env-1"}
    monkeypatch.setattr(engine, "has_oidc_key", lambda env: False)
    assert engine.okta_client_for(creds) is None and not engine.has_okta_credential(creds)


def test_oidc_client_sends_a_bearer_and_retries_a_401_once(pem, monkeypatch):
    ex = Exchange(scp=list(oo.ALLOWED_SCOPES))
    a = auth(pem, ex)
    client = engine.OktaClient(ORG, None, auth=a)
    seen = []

    def fake(method, url, headers=None, **kw):
        seen.append(headers["Authorization"])
        if len(seen) == 1:
            raise engine.OktaApiError(401, url, "{}")
        return {"ok": True}
    monkeypatch.setattr(engine, "http_json_request", fake)
    assert client.request("GET", "/api/v1/users") == {"ok": True}
    assert len(seen) == 2 and seen[0].startswith("Bearer ") and seen[0] != seen[1] and len(ex.calls) == 2


def test_a_second_401_is_reported(pem, monkeypatch):
    client = engine.OktaClient(ORG, None, auth=auth(pem, Exchange(scp=list(oo.ALLOWED_SCOPES))))
    monkeypatch.setattr(engine, "http_json_request", lambda *a, **k: (_ for _ in ()).throw(engine.OktaApiError(401, "u", "{}")))
    with pytest.raises(engine.OktaApiError):
        client.request("GET", "/api/v1/users")


def test_the_oidc_client_cannot_write(pem):
    client = engine.OktaClient(ORG, None, auth=auth(pem, Exchange(scp=list(oo.ALLOWED_SCOPES))))
    for m in ("POST", "PUT", "PATCH", "DELETE"):
        with pytest.raises(Exception):
            client.request(m, "/api/v1/groups")


def test_insufficient_scope_challenge_is_parsed_not_stored_raw():
    class H(dict):
        pass
    e = engine.OktaApiError(403, "u", "{}")
    engine._attach_challenge(e, H({"WWW-Authenticate": 'Bearer authorization_uri="https://x/y", realm="http://x", scope="okta.users.read", error="insufficient_scope", error_description="x"'}))
    assert e.auth_challenge == {"error": "insufficient_scope", "scope": "okta.users.read"}


# ---- app grants (H2) -----------------------------------------------------------------------------------------------
def test_app_grants_with_a_manage_scope_stop_the_tool():
    ok = [{"scopeId": s, "status": "ACTIVE"} for s in oo.ALLOWED_SCOPES]
    assert oo.check_app_grants(ok) == list(oo.ALLOWED_SCOPES)
    with pytest.raises(oo.OidcError) as e:
        oo.check_app_grants(ok + [{"scopeId": "okta.groups.manage", "status": "ACTIVE"}])
    assert e.value.code == "write_scope" and "okta.groups.manage" in e.value.message
    assert oo.check_app_grants(ok + [{"scopeId": "okta.groups.manage", "status": "REVOKED"}])


# ---- the pending / active key states (M3) -----------------------------------------------------------------------------
class FakeRing:
    def __init__(self):
        self.d = {}


@pytest.fixture
def ring(monkeypatch):
    store = {}
    monkeypatch.setattr(engine, "keyring_get", lambda env, field: store.get((env, field)))
    monkeypatch.setattr(engine, "keyring_set", lambda env, field, v: store.__setitem__((env, field), v))
    monkeypatch.setattr(engine, "keyring_delete", lambda env, field: store.pop((env, field), None))
    return store


def test_pending_key_does_not_sign_until_promoted_and_old_key_goes(ring):
    assert not engine.has_oidc_key("e1")
    j1 = engine.create_pending_oidc_key("e1")
    assert not engine.has_oidc_key("e1") and engine.oidc_key_state("e1")["pending"]["jwk"]["kid"] == j1["kid"]
    engine.promote_pending_oidc_key("e1")
    assert engine.has_oidc_key("e1") and engine.oidc_key_state("e1")["pending"] is None
    old = ring[("e1", "okta_oidc_private_key")]
    j2 = engine.create_pending_oidc_key("e1")
    assert ring[("e1", "okta_oidc_private_key")] == old          # still signing with the active key
    engine.promote_pending_oidc_key("e1")
    assert oo.public_jwk(ring[("e1", "okta_oidc_private_key")])["kid"] == j2["kid"] != j1["kid"]


def test_key_fields_are_not_in_the_credentials_secret_tuple():
    assert "okta_oidc_private_key" not in engine.ENVIRONMENT_SECRET_FIELDS
    assert set(engine.ENVIRONMENT_KEY_FIELDS) >= {"okta_oidc_private_key", "okta_oidc_private_key_pending"}


def test_client_id_validation():
    assert oo.validate_client_id(" 0oaEXAMPLE123 ") == "0oaEXAMPLE123"
    for bad in ("", "a b", "x" * 100, "../x"):
        with pytest.raises(ValueError):
            oo.validate_client_id(bad)


# ---- the transport: the only POST is the token request, to its exact URL (H3d) --------------------------------------------
def test_the_only_post_an_oidc_client_ever_sends_is_the_token_request(pem, monkeypatch):
    import io
    import socket
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 443))])
    sent = []

    class Resp:
        def __init__(self, body):
            self.headers, self.status, self._b = {}, 200, body
        def read(self):
            return self._b
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False

    def fake_open(req, timeout=None):
        sent.append((req.get_method(), req.full_url, req.data))
        if req.full_url.endswith("/oauth2/v1/token"):
            return Resp(json.dumps({"expires_in": 3600, "access_token": make_token(list(oo.ALLOWED_SCOPES))}).encode())
        return Resp(b"[]")
    monkeypatch.setattr(engine._SAFE_OPENER, "open", fake_open)
    monkeypatch.setattr(engine._PUBLIC_OPENER, "open", fake_open)         # the token request is pinned to a public address
    client = engine.OktaClient(ORG, None, auth=oo.OidcAuth(ORG, CLIENT, lambda: pem, engine._okta_client_credentials_exchange))
    client.request("GET", "/api/v1/users")
    client.request("GET", "/api/v1/groups")
    posts = [s for s in sent if s[0] != "GET"]
    assert [p[0] for p in posts] == ["POST"] and posts[0][1] == ORG + "/oauth2/v1/token"
    assert b"client_assertion=" in posts[0][2] and b"grant_type=client_credentials" in posts[0][2]
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        with pytest.raises(Exception):
            client.request(method, "/api/v1/users")
    assert [s for s in sent if s[0] != "GET"] == posts      # the refused writes never left the machine


# ---- scrubbers (L2): a private key is redacted wherever it turns up --------------------------------------------------------
def test_a_private_key_is_redacted_in_every_shape(pem):
    import sys
    sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent.parent / "server" / "updater" / "root"))
    import ocw_scrub
    red = ocw_scrub.Redactor() if hasattr(ocw_scrub, "Redactor") else None
    assert red is not None
    for shape in (pem, pem.replace("\n", "\\n"), "key: " + pem.strip().replace("\n", " ")):
        out = red.redact("logged: " + shape + " done")
        assert "PRIVATE KEY-----\nMII" not in out and "MIIEv" not in out and "[REDACTED" in out


def test_the_model_refuses_a_value_that_is_a_private_key(pem):
    assert engine._exact_credential_shape(pem) and engine._credential_shaped("x " + pem.replace("\n", "\\n"))


# ---- the connection test table ----------------------------------------------------------------------------------------------
import okta_check  # noqa: E402


def _fake_factory(responses, granted=None):
    class C:
        def request(self, method, path, **kw):
            key = next((k for k in responses if path.startswith(k)), None)
            r = responses.get(key)
            if isinstance(r, Exception):
                raise r
            return r if r is not None else []

    class A:
        def fresh_token_scopes(self):
            return list(granted if granted is not None else oo.ALLOWED_SCOPES)
    return lambda creds, key: (C(), A())


def _oidc_creds():
    return {"okta_auth": "oidc", "okta_client_id": CLIENT, "okta_url": ORG}


def test_the_table_lists_missing_scopes_and_the_role_sentence(monkeypatch):
    forbidden = engine.OktaApiError(403, "u", '{"errorCode":"E0000006"}')
    res = okta_check.run(_oidc_creds(), "e", client_factory=_fake_factory(
        {"/api/v1/iam/roles": forbidden, "/api/v1/apps/": engine.OktaApiError(403, "u", "{}")},
        granted=[s for s in oo.READ_SCOPES if s != "okta.devices.read"] + ["okta.appGrants.read"]))
    rows = {r["id"]: r for r in res["features"]}
    assert rows["devices"]["result"] == "missing_scope" and "okta.devices.read" in rows["devices"]["message"]
    assert rows["iam_roles"]["result"] == "needs_role" and "Super Administrator" in rows["iam_roles"]["message"] and "it still cannot change anything" in rows["iam_roles"]["message"]
    assert res["ok"] is False and res["scopes"]["missing"] == ["okta.devices.read"]
    assert any("Could not check this app's granted scopes" in w for w in res["warnings"]) and res["grants"]["result"] == "unchecked"


def test_a_403_with_an_insufficient_scope_challenge_is_a_missing_scope_not_a_role():
    exc = engine.OktaApiError(403, "u", "{}")
    exc.auth_challenge = {"error": "insufficient_scope", "scope": "okta.users.read.self"}   # Okta names a .self scope: only the error code is keyed on
    result, message = okta_check.classify(exc, True, "okta.groups.read", False)
    assert result == "missing_scope" and "okta.groups.read" in message and ".self" not in message


def test_the_table_has_a_group_push_row_and_an_absent_opa_app_is_not_an_error(monkeypatch):
    import okta_apps_policies
    seen = []
    monkeypatch.setattr(okta_apps_policies, "probe_group_push", lambda c: seen.append(1) or (_ for _ in ()).throw(engine.OktaApiError(403, "u", "{}")))
    res = okta_check.run(_oidc_creds(), "e", client_factory=_fake_factory({}))
    rows = {r["id"]: r for r in res["features"]}
    assert seen and rows["group_push"]["result"] == "needs_role" and "Super Administrator" in rows["group_push"]["message"]
    monkeypatch.setattr(okta_apps_policies, "probe_group_push", lambda c: (_ for _ in ()).throw(engine.OktaApiError("n/a", "x", "no OPA app")))
    assert {r["id"]: r for r in okta_check.run(_oidc_creds(), "e", client_factory=_fake_factory({}))["features"]}["group_push"]["result"] == "not_available"


def test_an_expected_refusal_is_not_logged_as_a_failure(monkeypatch):
    logged = []
    monkeypatch.setattr(engine, "log_event", lambda *a, **k: logged.append(a))
    with engine.expected_refusals():
        exc = engine._vendor_failed(engine.OktaApiError, "https://x/api/v1/iam/roles", 403, "{}", 1)
    assert isinstance(exc, engine.OktaApiError) and exc.status == 403 and not logged
    engine._vendor_failed(engine.OktaApiError, "https://x/api/v1/iam/roles", 403, "{}", 1)
    assert logged


def test_a_write_grant_stops_the_test_and_the_tool():
    grants = [{"scopeId": s, "status": "ACTIVE"} for s in oo.ALLOWED_SCOPES] + [{"scopeId": "okta.groups.manage", "status": "ACTIVE"}]
    res = okta_check.run(_oidc_creds(), "e", client_factory=_fake_factory({"/api/v1/apps/": grants}))
    assert res["grants"]["result"] == "blocked" and res["features"] == [] and res["ok"] is False


def test_the_daily_grants_check_blocks_the_auth_when_a_write_grant_exists(pem):
    grants = [{"scopeId": "okta.users.read", "status": "ACTIVE"}, {"scopeId": "okta.apps.manage", "status": "ACTIVE"}]
    a = oo.OidcAuth(ORG, CLIENT, lambda: pem, Exchange(scp=list(oo.ALLOWED_SCOPES)), sleep=lambda s: None, grants_fetch=lambda bearer: grants)
    with pytest.raises(oo.OidcError) as e:
        a.header()
    assert e.value.code == "write_scope"
    with pytest.raises(oo.OidcError):
        a.header()                                            # stays refused until the grants are fixed and re-read


def test_a_refused_grants_read_does_not_block(pem):
    def refuse(bearer):
        raise engine.OktaApiError(403, "u", "{}")
    a = oo.OidcAuth(ORG, CLIENT, lambda: pem, Exchange(scp=list(oo.ALLOWED_SCOPES)), sleep=lambda s: None, grants_fetch=refuse)
    assert a.header().startswith("Bearer ")


def test_token_environment_table_uses_the_token_and_names_no_scopes(monkeypatch):
    import okta_apps_policies
    monkeypatch.setattr(okta_apps_policies, "probe_group_push", lambda c: None)
    res = okta_check.run({"okta_auth": "token", "okta_url": ORG, "okta_api_token": "00x"}, "e", client_factory=lambda c, k: (type("C", (), {"request": lambda self, m, p, **kw: []})(), None))
    assert res["ok"] and res["method"] == "token" and all(r["needs"] is None for r in res["features"])


def test_one_test_at_a_time_with_a_cooldown():
    okta_check._claim("env-x", now=1000)
    with pytest.raises(okta_check.TooSoon):
        okta_check._claim("env-x", now=1001)
    okta_check._release("env-x")
    with pytest.raises(okta_check.TooSoon) as e:
        okta_check._claim("env-x", now=1010)
    assert e.value.wait <= 30
    okta_check._claim("env-x", now=1031)
    okta_check._release("env-x")


def test_key_state_and_credentials_never_carry_a_private_key(ring):
    engine.create_pending_oidc_key("e2")
    engine.promote_pending_oidc_key("e2")
    engine.create_pending_oidc_key("e2")
    shown = json.dumps(engine.oidc_key_state("e2"))
    assert "PRIVATE" not in shown and "BEGIN" not in shown and '"d"' not in shown and '"p"' not in shown
    assert not any(f in engine.ENVIRONMENT_SECRET_FIELDS for f in engine.ENVIRONMENT_KEY_FIELDS)
    creds = {"okta_url": ORG}
    ring[("e2", "okta_auth")] = "oidc"
    ring[("e2", "okta_client_id")] = CLIENT
    settings = engine._okta_auth_settings("e2")
    assert settings == {"okta_auth": "oidc", "okta_client_id": CLIENT}
    assert "okta_oidc_private_key" not in json.dumps(settings)


def test_a_deleted_environment_clears_every_key_field(ring):
    engine.create_pending_oidc_key("e3")
    engine.promote_pending_oidc_key("e3")
    for f in engine.ENVIRONMENT_SECRET_FIELDS + engine.ENVIRONMENT_OKTA_AUTH_FIELDS + engine.ENVIRONMENT_KEY_FIELDS:
        engine.keyring_delete("e3", f)
    assert not [k for k in ring if k[0] == "e3"]


def test_okta_auth_defaults_to_token_and_ignores_unknown_values(ring):
    assert engine._okta_auth_settings("e4")["okta_auth"] == "token"
    ring[("e4", "okta_auth")] = "bogus"
    assert engine._okta_auth_settings("e4")["okta_auth"] == "token"


# ---- review fixes (5.64.0 code and security review) ----------------------------------------------------------------------
class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def test_M1_a_blocked_app_is_checked_again_when_the_grant_is_fixed_without_a_restart(pem):
    grants = [{"scopeId": "okta.users.read", "status": "ACTIVE"}, {"scopeId": "okta.apps.manage", "status": "ACTIVE"}]
    clock = Clock()
    a = oo.OidcAuth(ORG, CLIENT, lambda: pem, Exchange(scp=list(oo.ALLOWED_SCOPES)), clock=clock, sleep=lambda s: None, grants_fetch=lambda bearer: grants)
    with pytest.raises(oo.OidcError):
        a.header()
    del grants[1]                                  # the admin removes the write grant in Okta
    with pytest.raises(oo.OidcError):
        a.header()                                 # still inside the short interval: refused
    clock.t += oo.BLOCKED_RECHECK_SECONDS + 1
    assert a.header().startswith("Bearer ")        # re-read: runs again


def test_M1_a_fresh_test_forgets_the_block_and_the_table_never_says_grants_ok_while_features_fail(pem, monkeypatch):
    import okta_apps_policies
    monkeypatch.setattr(okta_apps_policies, "probe_group_push", lambda c: None)
    grants = [{"scopeId": s, "status": "ACTIVE"} for s in oo.ALLOWED_SCOPES] + [{"scopeId": "okta.apps.manage", "status": "ACTIVE"}]
    auth_ = oo.OidcAuth(ORG, CLIENT, lambda: pem, Exchange(scp=list(oo.ALLOWED_SCOPES)), sleep=lambda s: None, grants_fetch=lambda bearer: grants)
    with pytest.raises(oo.OidcError):
        auth_.header()                             # blocked by the daily check

    class C:
        def request(self, method, path, **kw):
            auth_.header()                         # what the real client does first
            return grants if "/grants" in path else []
    del grants[-1]                                 # fixed in Okta; now the admin presses Test
    res = okta_check.run(_oidc_creds(), "e", client_factory=lambda creds, key: (C(), auth_))
    assert res["grants"]["result"] == "ok"
    assert res["ok"] is True and all(r["result"] in ("ok", "not_available") for r in res["features"])
    assert not any("write_scope" in str(r) or "allow changes" in r["message"] for r in res["features"])


def test_M1_a_test_that_finds_a_write_grant_blocks_the_engine_too(pem):
    grants = [{"scopeId": s, "status": "ACTIVE"} for s in oo.ALLOWED_SCOPES] + [{"scopeId": "okta.apps.manage", "status": "ACTIVE"}]
    auth_ = oo.OidcAuth(ORG, CLIENT, lambda: pem, Exchange(scp=list(oo.ALLOWED_SCOPES)), sleep=lambda s: None)

    class C:
        def request(self, method, path, **kw):
            return grants
    res = okta_check.run(_oidc_creds(), "e", client_factory=lambda creds, key: (C(), auth_))
    assert res["grants"]["result"] == "blocked"
    with pytest.raises(oo.OidcError) as e:
        auth_.header()
    assert e.value.code == "write_scope"


def test_M2_a_token_endpoint_outage_during_a_refresh_is_an_okta_api_error_so_a_section_degrades(pem):
    clock = Clock()
    net = engine.OktaApiError("network", "u", "down")
    ex = Exchange(scp=list(oo.ALLOWED_SCOPES), expires_in=60)
    a = oo.OidcAuth(ORG, CLIENT, lambda: pem, ex, clock=clock, sleep=lambda s: None)
    client = engine.OktaClient(ORG, None, auth=a)
    a.header()                                     # one good token, which then expires
    clock.t += 4000
    ex.fail = [net, net, net]
    with pytest.raises(engine.OktaApiError) as e:
        client.request("GET", "/api/v1/users?limit=1")
    assert isinstance(e.value, engine.OktaSignInError) and e.value.status == "network" and e.value.code == "network"
    assert "could not get a sign-in" in str(e.value)
    # the same handler a token environment relies on catches it
    try:
        client.request("GET", "/api/v1/users?limit=1") if ex.fail.extend([net, net, net]) is None else None
    except engine.OktaApiError as again:
        assert again.status == "network"
    # a refused key is a 401 of the same kind, not a crash
    ex.fail = [engine.OktaApiError(401, "u", json.dumps({"error": "invalid_client"}))]
    with pytest.raises(engine.OktaApiError) as e2:
        client.request("GET", "/api/v1/users?limit=1")
    assert e2.value.status == 401 and e2.value.code == "invalid_client"
    assert okta_check.classify(e2.value, True, "okta.users.read", False)[0] == "error"


def test_L1_only_whole_words_make_a_clock_problem():
    body = json.dumps({"error": "invalid_client", "error_description": "The key was expected to be explicit about the exponent"})
    assert oo.explain_token_error(401, body)[0] == "invalid_client"
    assert oo.explain_token_error(401, json.dumps({"error": "invalid_client", "error_description": "The exp claim is in the past"}))[0] == "clock"
    assert oo.explain_token_error(401, json.dumps({"error": "invalid_client", "error_description": "iat is in the future"}))[0] == "clock"


# M3: the address guard
def _gai(*answers):
    seq = list(answers)
    calls = []

    def fake(host, port, *a, **k):
        calls.append(host)
        r = seq.pop(0) if len(seq) > 1 else seq[0]
        if isinstance(r, Exception):
            raise r
        return [(2, 1, 6, "", (ip, port)) for ip in r]
    fake.calls = calls
    return fake


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.5", "192.168.1.9", "169.254.169.254", "100.64.0.7", "0.0.0.0", "224.0.0.1", "::1", "fe80::1"])
def test_M3_non_public_addresses_are_refused(monkeypatch, ip):
    monkeypatch.setattr(engine.socket, "getaddrinfo", _gai([ip]))
    with pytest.raises(engine._BlockedAddress):
        engine._resolve_public_address("x.example.com")


def test_M3_a_failed_lookup_fails_closed_and_one_bad_address_among_good_ones_refuses(monkeypatch):
    monkeypatch.setattr(engine.socket, "getaddrinfo", _gai(OSError("no")))
    with pytest.raises(engine._BlockedAddress):
        engine._resolve_public_address("x.example.com")
    monkeypatch.setattr(engine.socket, "getaddrinfo", _gai(["93.184.216.34", "10.0.0.1"]))
    with pytest.raises(engine._BlockedAddress):
        engine._resolve_public_address("x.example.com")


def test_M3_the_connection_goes_to_the_address_that_was_checked_not_to_a_second_lookup(monkeypatch):
    gai = _gai(["93.184.216.34"], ["127.0.0.1"])           # the second answer is what a rebinding resolver would give
    monkeypatch.setattr(engine.socket, "getaddrinfo", gai)
    connected = []

    class Stop(Exception):
        pass

    def fake_connect(addr, timeout=None, source=None):
        connected.append(addr)
        raise Stop
    monkeypatch.setattr(engine.socket, "create_connection", fake_connect)
    conn = engine._PublicOnlyHTTPSConnection("rebind.example.com", 443)
    with pytest.raises(Stop):
        conn.connect()
    assert connected == [("93.184.216.34", 443)] and len(gai.calls) == 1


def test_M3_a_blocked_address_never_connects_and_is_never_retried(monkeypatch):
    monkeypatch.setattr(engine.socket, "getaddrinfo", _gai(["10.0.0.5"]))
    made = []
    monkeypatch.setattr(engine.socket, "create_connection", lambda *a, **k: made.append(a))
    with pytest.raises(engine.OktaApiError) as e:
        engine.http_json_request("GET", "https://internal.example.com/api/v1/users", error_cls=engine.OktaApiError, public_only=True)
    assert e.value.status == "network" and "_BlockedAddress" in str(e.value.body) and not made


def test_M3_the_exchange_turns_a_blocked_address_into_blocked_host_and_a_failed_lookup_too(monkeypatch):
    monkeypatch.setattr(engine.socket, "getaddrinfo", _gai(OSError("no")))
    with pytest.raises(oo.OidcError) as e:
        engine._okta_client_credentials_exchange("https://nowhere.example.com", {"a": "b"})
    assert e.value.code == "blocked_host"


@pytest.mark.parametrize("method", ["token", "oidc"])
def test_M3_the_connection_test_refuses_an_internal_okta_url_for_both_methods(monkeypatch, method):
    monkeypatch.setattr(engine.socket, "getaddrinfo", _gai(["10.0.0.5"]))
    sent = []
    monkeypatch.setattr(engine, "http_json_request", lambda *a, **k: sent.append(a) or {})
    creds = {"okta_auth": method, "okta_url": "https://internal.example.com", "okta_api_token": "00x", "okta_client_id": CLIENT, "environment_id": "e"}
    res = okta_check.run(creds, "e")
    assert res["ok"] is False and res["sign_in"]["code"] == "blocked_host" and res["features"] == [] and not sent


def test_M3_the_test_client_is_pinned_to_public_addresses(monkeypatch):
    monkeypatch.setattr(engine.socket, "getaddrinfo", _gai(["93.184.216.34"]))
    seen = []
    monkeypatch.setattr(engine, "http_json_request", lambda method, url, **kw: seen.append(kw.get("public_only")) or [])
    import okta_apps_policies
    monkeypatch.setattr(okta_apps_policies, "probe_group_push", lambda c: None)
    okta_check.run({"okta_auth": "token", "okta_url": ORG, "okta_api_token": "00x"}, "e")
    assert seen and all(seen)


def test_L3_key_dates_and_the_client_id_are_not_registered_as_secrets(monkeypatch):
    store = {}
    monkeypatch.setattr(engine, "KEYRING_AVAILABLE", True)
    monkeypatch.setattr(engine, "_require_keyring", lambda: None)
    monkeypatch.setattr(engine.keyring, "set_password", lambda svc, f, v: store.__setitem__((svc, f), v))
    monkeypatch.setattr(engine.keyring, "get_password", lambda svc, f: store.get((svc, f)))
    before = set(engine.known_secret_values())
    engine.keyring_set("env-l3", "okta_client_id", "0oaLowSecret1")
    engine.keyring_set("env-l3", "okta_oidc_key_created", "2026-12-10T10:00:00Z")
    engine.keyring_get("env-l3", "okta_client_id")
    assert set(engine.known_secret_values()) == before
    engine.keyring_set("env-l3", "okta_api_token", "00realsecretvalue")
    assert "00realsecretvalue" in engine.known_secret_values()


def test_L5_the_grants_read_follows_every_page(monkeypatch):
    pages = {
        "/api/v1/apps/%s/grants" % CLIENT: ([{"scopeId": "okta.users.read", "status": "ACTIVE"}], {"Link": '<https://example.okta.com/api/v1/apps/%s/grants?after=2>; rel="next"' % CLIENT}),
        "/api/v1/apps/%s/grants?after=2" % CLIENT: ([{"scopeId": "okta.apps.manage", "status": "ACTIVE"}], {}),
    }
    import email.message

    def fake(method, url, **kw):
        body, h = pages[url.replace("https://example.okta.com", "")]
        m = email.message.Message()
        for k, v in h.items():
            m[k] = v
        return body, m
    monkeypatch.setattr(engine, "http_json_request", fake)
    monkeypatch.setattr(engine, "has_oidc_key", lambda e: True)
    monkeypatch.setattr(engine, "keyring_get", lambda e, f: oo.generate_private_key_pem())
    client = engine.okta_client_for({"okta_auth": "oidc", "okta_url": ORG, "okta_client_id": CLIENT, "environment_id": "e"})
    got = client.auth._grants_fetch("Bearer x")
    assert [g["scopeId"] for g in got] == ["okta.users.read", "okta.apps.manage"]
    with pytest.raises(oo.OidcError):
        oo.check_app_grants(got)


CREDS = {"okta_url": ORG, "okta_client_id": CLIENT, "okta_auth": "oidc"}


def _pass(pem, **over):
    return {"method": "oidc", "key": "pending", "kid": oo.public_jwk(pem)["kid"], "sign_in": {"result": "ok"}, "grants": {"result": "ok"}, **over}


def _promote_env(monkeypatch, pem_text, ran, run_kid=None):
    import types
    import server.serve as serve
    stub = types.SimpleNamespace(_caller=lambda: ("k", "owner", "a@example.com", "sub"), _okta_env_owned=lambda name: ({"environment_id": "env-l4", "name": name}, None),
                                 _log_audit_event=lambda *a, **k: None)
    monkeypatch.setattr(engine, "pending_oidc_key_pem", lambda e: pem_text)
    monkeypatch.setattr(engine, "get_environment_credentials_by_id", lambda e, owner=None: dict(CREDS))
    monkeypatch.setattr(engine, "promote_pending_oidc_key", lambda e, expected_kid=None: {"kid": "k1"})
    monkeypatch.setattr(serve, "_drop_sessions_for_environment", lambda *a, **k: None)
    monkeypatch.setattr(serve, "_okta_key_state_public", lambda e: {})
    monkeypatch.setattr(okta_check, "run", lambda *a, **k: ran.append(1) or _pass(pem_text, **({"kid": run_kid} if run_kid else {})))
    okta_check._release("env-l4")
    okta_check._last_run.pop("env-l4", None)
    okta_check.forget_pending_pass("env-l4")
    return lambda: serve.Handler._exec_okta_oidc_key_promote(stub, {"name": "dev"}, False, True)


def test_L4_test_then_promote_right_away_promotes_without_a_second_test(monkeypatch, pem):
    ran = []
    promote = _promote_env(monkeypatch, pem, ran)
    okta_check._claim("env-l4")                       # the Test button just ran
    okta_check._release("env-l4")
    okta_check.remember_pending_pass("env-l4", CREDS, _pass(pem))
    status, body = promote()
    assert status == 200 and body["promoted"] is True and not ran
    assert okta_check.recent_pending_pass("env-l4", oo.public_jwk(pem)["kid"], CREDS) is None       # used up... a second promote needs a new test


def test_L4_promote_with_no_recent_test_runs_its_own_under_the_cooldown(monkeypatch, pem):
    ran = []
    promote = _promote_env(monkeypatch, pem, ran)
    status, body = promote()
    assert status == 200 and ran == [1]
    okta_check._last_run.pop("env-l4", None)
    okta_check.forget_pending_pass("env-l4")
    okta_check._claim("env-l4")                       # a test (of something else) ran a moment ago and left no pass for this key
    okta_check._release("env-l4")
    status, body = promote()
    assert status == 429 and "A test just ran" in body["error"] and body["retry_after"] > 0 and ran == [1]


def test_L4_a_stale_or_other_key_pass_is_not_used(monkeypatch, pem):
    ran = []
    promote = _promote_env(monkeypatch, pem, ran)
    kid = oo.public_jwk(pem)["kid"]
    okta_check.remember_pending_pass("env-l4", CREDS, _pass(pem, kid="some-other-kid"))
    assert okta_check.recent_pending_pass("env-l4", kid, CREDS) is None
    okta_check.remember_pending_pass("env-l4", CREDS, _pass(pem), now=time.time() - okta_check.PENDING_PASS_SECONDS - 5)
    assert okta_check.recent_pending_pass("env-l4", kid, CREDS) is None
    okta_check.remember_pending_pass("env-l4", CREDS, _pass(pem, grants={"result": "blocked"}))
    assert okta_check.recent_pending_pass("env-l4", kid, CREDS) is None       # a failed test leaves nothing to reuse
    status, _ = promote()
    assert status == 200 and ran == [1]               # so it ran its own test


def test_F2_only_an_oidc_test_of_the_pending_key_can_leave_a_pass(pem):
    okta_check.forget_pending_pass("env-f2")
    kid = oo.public_jwk(pem)["kid"]
    for bad in (_pass(pem, method="token"), _pass(pem, key="active"), {k: v for k, v in _pass(pem).items() if k != "kid"}):
        okta_check.remember_pending_pass("env-f2", CREDS, bad)
        assert okta_check.recent_pending_pass("env-f2", kid, CREDS) is None, bad       # the method="token" trick sets sign_in ok without calling Okta
    okta_check.remember_pending_pass("env-f2", CREDS, _pass(pem))
    assert okta_check.recent_pending_pass("env-f2", kid, CREDS) is not None


def test_F2_a_pass_is_bound_to_the_okta_url_and_client_id_and_dropped_on_save(pem):
    kid = oo.public_jwk(pem)["kid"]
    okta_check.remember_pending_pass("env-f2", CREDS, _pass(pem))
    assert okta_check.recent_pending_pass("env-f2", kid, {**CREDS, "okta_client_id": "0oaOTHER"}) is None
    assert okta_check.recent_pending_pass("env-f2", kid, {**CREDS, "okta_url": "https://other.okta.com"}) is None
    assert okta_check.recent_pending_pass("env-f2", kid, CREDS) is not None
    okta_check.forget_pending_pass("env-f2")
    assert okta_check.recent_pending_pass("env-f2", kid, CREDS) is None


def test_F2_a_key_replaced_while_the_promotions_own_test_ran_is_not_promoted(monkeypatch, pem):
    ran = []
    promote = _promote_env(monkeypatch, pem, ran, run_kid="a-different-kid")
    status, body = promote()
    assert status == 409 and "replaced while it was being tested" in body["error"] and ran == [1]


def test_F2_run_reports_the_kid_it_signed_with(pem, monkeypatch):
    monkeypatch.setattr(engine, "pending_oidc_key_pem", lambda e: pem)
    monkeypatch.setattr(engine, "check_okta_host_is_public", lambda u: None)
    res = okta_check.run({"okta_auth": "oidc", "okta_url": ORG, "okta_client_id": CLIENT, "environment_id": "e"}, "e", key="pending")
    assert res["kid"] == oo.public_jwk(pem)["kid"]      # (the sign-in itself fails offline; the kid is known before any call)


# F1: behind an outbound proxy
def test_F1_behind_a_proxy_the_okta_host_is_checked_and_the_connection_goes_through_the_tunnel(monkeypatch):
    import http.client
    monkeypatch.setattr(engine.socket, "getaddrinfo", _gai(["93.184.216.34"]))
    calls = []
    monkeypatch.setattr(http.client.HTTPSConnection, "connect", lambda self: calls.append(("tunnel", self.host, self._tunnel_host)))
    monkeypatch.setattr(engine.socket, "create_connection", lambda *a, **k: calls.append(("direct",)) or (_ for _ in ()).throw(AssertionError("pinned path used behind a proxy")))
    conn = engine._PublicOnlyHTTPSConnection("proxy.corp.example", 3128)       # urllib's ProxyHandler gives the PROXY as the host and tunnels to Okta
    conn.set_tunnel("example.okta.com")
    conn.connect()
    assert calls == [("tunnel", "proxy.corp.example", "example.okta.com")]


def test_F1_behind_a_proxy_an_okta_host_on_a_private_address_or_a_failed_lookup_is_still_refused(monkeypatch):
    for answer in (["10.0.0.5"], OSError("no dns")):
        monkeypatch.setattr(engine.socket, "getaddrinfo", _gai(answer))
        conn = engine._PublicOnlyHTTPSConnection("proxy.corp.example", 3128)
        conn.set_tunnel("internal.example.com")
        with pytest.raises(engine._BlockedAddress):
            conn.connect()


def test_L6_a_blank_client_id_removes_the_stored_one_and_an_absent_one_leaves_it(monkeypatch, tmp_audit_store, tmp_environments_file):
    import audit_store
    audit_store.run_migrations()
    store = {("svc", "okta_client_id"): CLIENT}
    deleted = []
    monkeypatch.setattr(engine, "keyring_get", lambda e, f: store.get(("svc", f)))
    monkeypatch.setattr(engine, "keyring_delete", lambda e, f: deleted.append(f) or store.pop(("svc", f), None))
    monkeypatch.setattr(engine, "keyring_set", lambda e, f, v: store.__setitem__(("svc", f), v))
    base = {"base_domain": "a.example.com", "team_name": "t", "key_id": "k", "key_secret": "s"}
    name, env_id = engine.upsert_environment("l6", {**base, "okta_url": ORG, "okta_auth": "oidc", "okta_client_id": CLIENT}, owner="o-l6")
    engine.upsert_environment("l6", {**base}, owner="o-l6", environment_id=env_id)
    assert deleted == []                                           # not mentioned: untouched
    engine.upsert_environment("l6", {**base, "okta_client_id": ""}, owner="o-l6", environment_id=env_id)
    assert deleted == ["okta_client_id"] and ("svc", "okta_client_id") not in store


def test_F5_token_mode_does_not_claim_a_sign_in_and_marks_the_role_rows_like_oidc(monkeypatch):
    import okta_apps_policies
    monkeypatch.setattr(okta_apps_policies, "probe_group_push", lambda c: (_ for _ in ()).throw(engine.OktaApiError(403, "u", "{}")))
    forbidden = engine.OktaApiError(403, "u", '{"errorCode":"E0000006"}')

    class C:
        def request(self, method, path, **kw):
            if "/iam/" in path:
                raise forbidden
            return []
    res = okta_check.run({"okta_auth": "token", "okta_url": ORG, "okta_api_token": "00x"}, "e", client_factory=lambda c, k: (C(), None))
    assert "worked" not in res["sign_in"]["message"] and "stored API token" in res["sign_in"]["message"]
    rows = {r["id"]: r for r in res["features"]}
    assert rows["iam_roles"]["result"] == "needs_role" and rows["group_push"]["result"] == "needs_role" and "Super Administrator" in rows["iam_roles"]["message"]
    assert "Okta refused" not in rows["iam_roles"]["message"]


def test_a_sign_in_failure_in_a_job_says_what_happened_not_http_401():
    import server.refresh_jobs as rj
    state, text = rj.log_failure("sign_in", None, "The Okta app has been granted scopes the tool does not use (okta.groups.manage).")
    assert state == "refused" and "could not sign in to Okta" in text and "okta.groups.manage" in text and "401" not in text


def test_R1_promote_refuses_when_the_pending_key_is_not_the_tested_one(monkeypatch):
    store = {}
    monkeypatch.setattr(engine, "keyring_get", lambda e, f: store.get(f))
    monkeypatch.setattr(engine, "keyring_set", lambda e, f, v: store.__setitem__(f, v))
    monkeypatch.setattr(engine, "keyring_delete", lambda e, f: store.pop(f, None))
    monkeypatch.setattr(oo, "drop_cached_tokens", lambda *a, **k: None)
    tested, replaced = oo.generate_private_key_pem(), oo.generate_private_key_pem()
    store["okta_oidc_private_key_pending"] = replaced            # the key was replaced after the test read its PEM
    with pytest.raises(engine.PendingKeyChanged):
        engine.promote_pending_oidc_key("e", expected_kid=oo.public_jwk(tested)["kid"])
    assert "okta_oidc_private_key" not in store and store["okta_oidc_private_key_pending"] == replaced      # nothing was promoted
    assert engine.promote_pending_oidc_key("e", expected_kid=oo.public_jwk(replaced)["kid"])["kid"] == oo.public_jwk(replaced)["kid"]
    assert store["okta_oidc_private_key"] == replaced


def test_R1_the_promote_route_answers_409_when_the_key_changed_at_the_last_moment(monkeypatch, pem):
    ran = []
    promote = _promote_env(monkeypatch, pem, ran)

    def changed(e, expected_kid=None):
        raise engine.PendingKeyChanged("x")
    monkeypatch.setattr(engine, "promote_pending_oidc_key", changed)
    status, body = promote()
    assert status == 409 and "replaced after it was tested" in body["error"]
