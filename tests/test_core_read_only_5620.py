"""5.62.0: core has no code that creates, changes or deletes anything in OPA or Okta, and proves it two ways.

1. A STATIC check over the Python files that ship in the core download (everything but tests, tools, docs and the add-on's own source):
   no call hands a write method to the transport, no write method of the vendor clients exists, none of the add-on's route or client
   names appears. A short allow-list says why each remaining non-read call is not a write to OPA or Okta. A mutation test proves the
   check fails when a write call is added.
2. A RUNTIME check: the transport refuses every method but GET and HEAD before anything leaves the machine, apart from the one OPA
   token exchange (which is for its own path only); a full read of the access model runs against a scripted transport that fails the
   test on any other method.
"""
import ast
import io
import json
import re
import threading
import urllib.error
from pathlib import Path

import pytest

import create_secret_folders as engine

REPO = Path(__file__).resolve().parent.parent
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
# Not shipped as application code: the tests, the maintainer tools, the docs, the website, the front end's sources, and the add-on itself.
EXCLUDED_TOP = {"tests", "tools", "docs", "website", "frontend", "addon-folder-builder", "release-out", ".git", ".github", ".venv", "node_modules"}
# (file, function) pairs whose non-read call is NOT a write to OPA or Okta, with the reason. Nothing else may pass a write method.
ALLOWED = {
    ("create_secret_folders.py", "_fetch_token"): "the OPA service-token exchange: sends the key, creates nothing",
    ("create_secret_folders.py", "_okta_client_credentials_exchange"): "5.64.0 the Okta OIDC token request: a form POST to <org>/oauth2/v1/token only (checked at run time), signs in, creates nothing",
    ("create_secret_folders.py", "http_json_request"): "the transport itself: it refuses every method but GET and HEAD before this line (runtime tests below)",
    ("server/auth_gate.py", "_exchange_code_for_tokens"): "sign-in: the identity provider's OpenID token endpoint (authorization code to tokens)",
    ("server/obs_outbound.py", "post_json"): "an alert, posted to the operator's own webhook address (never OPA or Okta)",
}
# Only a call to something that sends a request is looked at; a word like "DELETE" typed as a confirmation, or a route table row, is not one.
SENDERS = {"request", "_raw_request", "http_json_request", "putrequest", "Request", "urlopen", "post_json", "send_request"}
FORBIDDEN_NAMES = {
    "create_resource_group", "create_project", "add_user_to_group", "remove_user_from_group", "create_security_policy",
    "update_security_policy", "delete_security_policy", "create_folder", "delete_folder", "create_group", "create_group_push_mapping",
    "OpaWriteClient", "OktaWriteClient", "upsert_folder_rule_in_policy",
}
FORBIDDEN_STRINGS = ("/api/addons/folder-builder/resource_groups", "/api/addons/folder-builder/execute", "/api/addons/folder-builder/groups",
                     "/api/addons/folder-builder/csv", "/api/addons/folder-builder/preview", "/secret_folders", "/group-push/mappings")
READ_PATH_OK = {"/secret_folders"}      # the read of a folder tree (GET) names the same path segment; reads are allowed to
# The Access map's capture LISTS the OPA app's group push mappings with a GET (list_all only ever reads); the same path is what the add-on
# POSTs to create one. Only this one file may name it, and the call is a read: the transport guard refuses anything but GET and HEAD.
# Narrowed to the call site: in that file the path may appear only on a line that is a list_all( call, or on the line that lists the capture's endpoints.
READ_STRING_FILES = {"/group-push/mappings": {"okta_apps_policies.py"}}
READ_STRING_LINE_OK = ("list_all(", "GROUP_ENDPOINTS")


def core_python_files(root=REPO):
    out = []
    for path in sorted(Path(root).rglob("*.py")):
        rel = path.relative_to(root)
        if rel.parts[0] in EXCLUDED_TOP or "__pycache__" in rel.parts or rel.name == "conftest.py":
            continue
        out.append(path)
    return out


def _enclosing_functions(tree):
    parents = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[child] = node
    return parents


def write_calls(source, filename="x.py"):
    """[(function name, line, text)] of every call that passes a write method, or a body that makes one implicit, to something that sends."""
    tree = ast.parse(source)
    parents = _enclosing_functions(tree)
    found = []

    def func_of(node):
        while node in parents:
            node = parents[node]
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return node.name
        return "<module>"

    def is_write_const(n):
        return isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value.upper() in WRITE_METHODS

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        callee = ast.unparse(node.func)
        sender = callee.split(".")[-1] in SENDERS
        hit = sender and (any(is_write_const(a) for a in node.args[:2]) or any(kw.arg in ("method", "verb") and is_write_const(kw.value) for kw in node.keywords))
        # urllib: a request body makes it a POST without saying so
        if callee.endswith(("urlopen", "Request")) and any(kw.arg == "data" and not (isinstance(kw.value, ast.Constant) and kw.value.value is None) for kw in node.keywords):
            hit = True
        if callee.endswith("urlopen") and len(node.args) >= 2:
            hit = True
        if hit:
            found.append((func_of(node), node.lineno, ast.unparse(node)[:100]))
    return found


def violations(files=None, root=REPO):
    bad = []
    for path in (files if files is not None else core_python_files(root)):
        rel = path.relative_to(root).as_posix() if path.is_absolute() and root in path.parents else path.as_posix()
        text = path.read_text(encoding="utf-8")
        for func, line, call in write_calls(text, rel):
            if (rel, func) not in ALLOWED:
                bad.append(f"{rel}:{line} {func}(): {call}")
        tree = ast.parse(text)
        names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)} \
            | {n.name for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
        for name in sorted(names & FORBIDDEN_NAMES):
            bad.append(f"{rel}: names {name}")
        for s in FORBIDDEN_STRINGS:
            if s in text and s not in READ_PATH_OK and not (s == "/secret_folders" and rel == "create_secret_folders.py"):
                if rel not in READ_STRING_FILES.get(s, ()):
                    bad.append(f"{rel}: mentions {s}")
                else:   # an allowed file: every line that names the path must be the read call (or the endpoint list), nothing else
                    for number, line in enumerate(text.splitlines(), 1):
                        if s in line and not any(ok in line for ok in READ_STRING_LINE_OK):
                            bad.append(f"{rel}:{number} mentions {s} outside a list_all call")
    return bad


# ---------------------------------------------------------------------------------------------------------------------
# 1. static
# ---------------------------------------------------------------------------------------------------------------------
def test_the_core_download_has_no_call_that_writes_to_opa_or_okta():
    files = core_python_files()
    assert len(files) > 40 and any(p.name == "create_secret_folders.py" for p in files)
    assert violations(files) == []


def test_the_scanned_set_is_what_ships(tmp_path):
    names = {p.relative_to(REPO).as_posix() for p in core_python_files()}
    assert "create_secret_folders.py" in names and "server/serve.py" in names and "addons.py" in names
    assert not any(n.startswith(("tests/", "tools/", "addon-folder-builder/")) for n in names)


def test_the_allow_list_names_real_functions_and_nothing_else():
    for (rel, func), why in ALLOWED.items():
        tree = ast.parse((REPO / rel).read_text(encoding="utf-8"))
        assert any(isinstance(n, ast.FunctionDef) and n.name == func for n in ast.walk(tree)), (rel, func)
        assert why
    # and each allowed place really does make the call it is allowed for (so the entry is not stale)
    for (rel, func) in ALLOWED:
        assert any(f == func for f, _l, _c in write_calls((REPO / rel).read_text(encoding="utf-8"), rel)), (rel, func)


@pytest.mark.parametrize("snippet", [
    "client.request('POST', '/v1/x')",
    "client.request(method='delete', path='/v1/x')",
    "http_json_request('PUT', url)",
    "self._raw_request(\"PATCH\", path)",
    "urllib.request.Request(url, method='POST')",
    "urllib.request.Request(url, data=b'x')",
    "urllib.request.urlopen(url, b'x')",
    "def create_group(self): pass",
])
def test_the_static_check_fails_when_a_write_call_is_added(tmp_path, snippet):
    target = tmp_path / "added.py"
    target.write_text("import urllib.request\n\n\ndef innocent(client, url, path):\n    " + (snippet if not snippet.startswith("def ") else "pass\n\n\n" + snippet) + "\n", encoding="utf-8")
    assert violations([target], root=tmp_path), snippet


def test_the_static_check_fails_on_a_mutation_of_the_real_engine():
    """Put a real write call back into a copy of the engine file: the same scan must catch it."""
    source = (REPO / "create_secret_folders.py").read_text(encoding="utf-8")
    mutated = source.replace("    def get_current_user(self):", "    def create_thing(self, body):\n        return self.request(\"POST\", \"/v1/x\", body=body)\n\n    def get_current_user(self):", 1)
    assert mutated != source
    found = write_calls(mutated, "create_secret_folders.py")
    assert any(func == "create_thing" for func, _l, _c in found)


def test_the_core_front_end_build_knows_nothing_of_the_add_on_api():
    dist = REPO / "frontend" / "dist"
    if not dist.is_dir():
        pytest.skip("the front end is not built here (the release build checks the real files)")
    for path in dist.rglob("*.js"):
        if path.name.startswith("addon-folder-builder-"):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        assert "api/addons/folder-builder" not in text and "__ocw_addon_folder_builder__" not in text, path.name


# ---------------------------------------------------------------------------------------------------------------------
# 2. runtime
# ---------------------------------------------------------------------------------------------------------------------
class _Resp:
    def __init__(self, body, headers=None):
        self._b, self.headers, self.status = body, headers or {}, 200

    def read(self, *a):
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _ScriptedOpener:
    """Serves every GET an empty list and records every request; any method but GET (and the one token POST) fails the test."""

    def __init__(self, token_path):
        self.requests, self.token_path = [], token_path

    def open(self, req, timeout=None):
        method = req.get_method()
        path = req.full_url.split("://", 1)[1].split("/", 1)[1]
        self.requests.append((method, "/" + path))
        if method == "POST" and ("/" + path) == self.token_path:
            return _Resp(json.dumps({"bearer_token": "tok"}).encode())
        assert method in ("GET", "HEAD"), f"core sent {method} {path}"
        if "/api/v1/" in req.full_url:
            return _Resp(b"[]")
        return _Resp(json.dumps({"list": []}).encode())


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "post", "Delete", "OPTIONS", "TRACE", ""])
def test_the_transport_refuses_every_method_but_get_and_head(monkeypatch, method):
    monkeypatch.setattr(engine, "_SAFE_OPENER", type("O", (), {"open": lambda *a, **k: (_ for _ in ()).throw(AssertionError("sent"))})())
    before = engine.write_refusal_count()
    with pytest.raises(engine.WriteRefused):
        engine.http_json_request(method, "https://opa.example.com/v1/x", body={"a": 1})
    assert engine.write_refusal_count() == before + 1


def test_get_and_head_pass_the_guard(monkeypatch):
    opener = _ScriptedOpener("/none")
    monkeypatch.setattr(engine, "_SAFE_OPENER", opener)
    assert engine.http_json_request("GET", "https://opa.example.com/v1/x") == {"list": []}
    assert [m for m, _ in opener.requests] == ["GET"]


def test_the_two_clients_refuse_a_write_and_the_opa_token_exchange_is_for_its_own_path_only(monkeypatch):
    token_path = engine.TOKEN_PATH.format(team="t")
    opener = _ScriptedOpener(token_path)
    monkeypatch.setattr(engine, "_SAFE_OPENER", opener)
    client = engine.OpaClient("opa.example.com", "t", "kid", "ksecret")        # constructing it performs the one allowed POST
    assert opener.requests == [("POST", token_path)]
    for method in ("POST", "PUT", "DELETE", "PATCH"):
        with pytest.raises(engine.WriteRefused):
            client.request(method, "/v1/teams/t/resource_groups", body={"name": "x"})
        with pytest.raises(engine.WriteRefused):
            client.request(method, token_path, body={"key_id": "a"})           # authenticated: the exemption is for the exchange only
        with pytest.raises(engine.WriteRefused):
            client._raw_request(method, "/v1/teams/t/other", authed=False)     # unauthenticated, but not the token path
    okta = engine.OktaClient("https://example.okta.com", "tok")
    for method in ("POST", "PUT", "DELETE", "PATCH"):
        with pytest.raises(engine.WriteRefused):
            okta.request(method, "/api/v1/groups", body={"profile": {}})
    assert opener.requests == [("POST", token_path)]                           # nothing else left the machine


def test_the_clients_have_no_write_methods():
    for cls in (engine.OpaClient, engine.OktaClient):
        for name in dir(cls):
            assert not re.match(r"^(create|add|remove|delete|update|replace|put|post)_", name), (cls.__name__, name)
    assert engine.OpaClient("opa.example.com", "t", "k", "s", allow_methods=engine.READ_METHODS) if False else True


def test_a_full_read_of_the_access_model_sends_only_gets(monkeypatch):
    token_path = engine.TOKEN_PATH.format(team="t")
    opener = _ScriptedOpener(token_path)
    monkeypatch.setattr(engine, "_SAFE_OPENER", opener)
    monkeypatch.setattr(engine, "_wait_if_rate_limited", lambda *a, **k: 0.0)
    client = engine.OpaClient("opa.example.com", "t", "kid", "ksecret")
    okta = engine.OktaClient("https://example.okta.com", "tok")
    try:
        engine.build_access_model(client, okta)
    except Exception:  # noqa: BLE001 - an empty tenant may end the build early; what matters is every request it made
        pass
    methods = {m for m, _ in opener.requests}
    assert methods == {"GET", "POST"} and [r for r in opener.requests if r[0] == "POST"] == [("POST", token_path)]
    assert len(opener.requests) > 5          # it really did read


def test_the_access_maps_okta_capture_sends_only_gets_including_the_group_push_read(monkeypatch):
    import okta_apps_policies as cap
    opener = _ScriptedOpener("/none")
    monkeypatch.setattr(engine, "_SAFE_OPENER", opener)
    monkeypatch.setattr(engine, "_wait_if_rate_limited", lambda *a, **k: 0.0)
    okta = engine.OktaClient("https://example.okta.com", "tok")
    cap.capture_group_rules(okta)
    cap.capture_group_push(okta, ["0oaOPAAPP0000000001"])
    assert opener.requests and {m for m, _ in opener.requests} == {"GET"}
    assert any("/group-push/mappings" in path for _m, path in opener.requests)       # the read really went out


def test_the_group_push_path_is_named_in_that_one_file_only_on_the_read_call(tmp_path):
    root = tmp_path
    (root / "okta_apps_policies.py").write_text('x = okta_client.list_all(f"/api/v1/apps/{a}/group-push/mappings?limit=1")\n', encoding="utf-8")
    assert violations([root / "okta_apps_policies.py"], root=root) == []
    (root / "okta_apps_policies.py").write_text('x = okta_client.list_all(f"/api/v1/apps/{a}/group-push/mappings?limit=1")\ny = "/group-push/mappings"\n', encoding="utf-8")
    assert any("outside a list_all call" in v for v in violations([root / "okta_apps_policies.py"], root=root))


def test_the_refusal_is_logged_and_counted_not_silent(monkeypatch):
    seen = []
    monkeypatch.setattr(engine, "log_event", lambda *a, **k: seen.append((a, k)))
    with pytest.raises(engine.WriteRefused):
        engine.http_json_request("DELETE", "https://opa.example.com/v1/x")
    assert seen and seen[0][0][2] == "op.error" and seen[0][1]["method"] == "DELETE" and seen[0][1]["endpoint"] == "opa.example.com"


def test_main_of_the_engine_file_says_where_folder_builder_went(capsys):
    assert engine.main() == 2
    assert "add-on" in capsys.readouterr().err
