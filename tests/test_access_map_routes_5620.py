"""5.62.0 Access map routes: permissions (both view_archive and live_read), audit (never the typed text), bad input, and that a page holds a page."""
import json

import pytest

import access_map as am
import create_secret_folders as engine
from access_map_fixture import model, seal, seal_okta
from test_http_authz_matrix import OWNER_A, OWNER_B, _call, _seed_owner_a_with_session, _who, matrix_server  # noqa: F401

BASE = "/api/environments/dev/access_map/"


def _audit_rows(path):
    rows = []
    for line in open(path, encoding="utf-8"):
        try:
            rows.append(json.loads(line))
        except ValueError:
            pass
    return rows


@pytest.fixture
def served(matrix_server):  # noqa: F811
    base_url, serve = matrix_server
    env_id = _seed_owner_a_with_session(serve)
    am.clear_cache()
    seal(env=env_id, scan=model(extra_people=40))
    seal_okta(env=env_id)
    yield base_url, env_id
    am.clear_cache()


def test_expand_returns_one_page_never_the_whole_group(served):
    base_url, _ = served
    r = _call(base_url, "GET", BASE + "expand?node=group:g-eng&dir=in", headers=_who(OWNER_A))
    assert r.status_code == 200
    body = r.json()
    assert len(body["children"]) == 10 and body["total"] > 40
    assert len(r.content) < 20000                       # a page, not the 44 people with all their facts
    more = _call(base_url, "GET", BASE + f"expand?node=group:g-eng&dir=in&after={body['next']}", headers=_who(OWNER_A)).json()
    assert len(more["children"]) == 25 and not ({c["key"] for c in more["children"]} & {c["key"] for c in body["children"]})


def test_a_caller_with_only_one_of_the_two_capabilities_is_refused_and_nothing_is_drawn(served):
    base_url, env_id = served
    engine.set_environment_shared("dev", OWNER_A, True)
    for deny in ("view_archive", "live_read"):
        engine.set_shared_permissions({"view_archive": "allow", "live_read": "allow", deny: "deny"}, environment_id=env_id)
        for op, q in (("expand", "node=user:ou-alex&dir=out"), ("search", "kind=user&q=al"), ("paths", "root=user:ou-alex&dir=out"), ("find", "root=user:ou-alex&dir=out&q=pr")):
            r = _call(base_url, "GET", BASE + op + "?" + q, headers=_who(OWNER_B))
            assert r.status_code == 403 and "alex@example.com" not in r.text, (deny, op)


def test_bad_input_is_a_400_and_an_unknown_item_a_404(served):
    base_url, _ = served
    h = _who(OWNER_A)
    for path in ("expand?node=nonsense&dir=out", "expand?node=user:ou-alex&dir=sideways", "search?kind=user&q=a", "search?kind=box&q=ab", "paths?root=resource:s1&dir=out",
                 "find?root=user:ou-alex&dir=out", "expand?node=user:ou-alex&dir=out&as_of=not-a-date"):
        assert _call(base_url, "GET", BASE + path, headers=h).status_code == 400, path
    assert _call(base_url, "GET", BASE + "expand?node=user:nobody&dir=out", headers=h).status_code == 404


def test_opening_a_map_and_a_search_are_audited_without_the_typed_text_and_a_step_down_is_not(served, tmp_audit_log):
    base_url, _ = served
    h = _who(OWNER_A)
    _call(base_url, "GET", BASE + "expand?node=user:ou-alex&dir=out&via=user:ou-alex", headers=h)          # the start naming itself: an opening
    _call(base_url, "GET", BASE + "expand?node=group:g-eng&dir=out&via=user:ou-alex", headers=h)          # a step down names the same root: no second line
    _call(base_url, "GET", BASE + "search?kind=user&q=secret-typed-text", headers=h)
    _call(base_url, "GET", BASE + "find?root=user:ou-alex&dir=out&q=prod", headers=h)
    _call(base_url, "POST", BASE + "export_log", body={"format": "png", "root": "user:ou-alex", "dir": "out", "drawn": {"resource": 3}, "omitted": {"resource": 1}}, headers=h)
    rows = _audit_rows(tmp_audit_log)
    actions = [r["action"] for r in rows if r.get("action", "").startswith("access_map.")]
    assert actions == ["access_map.opened", "access_map.search", "access_map.find", "access_map.exported"]
    raw = open(tmp_audit_log, encoding="utf-8").read()
    assert "secret-typed-text" not in raw and "alex@example.com" not in raw
    exported = next(r for r in rows if r.get("action") == "access_map.exported")
    assert exported["details"]["drawn"] == {"resource": 3} and exported["details"]["format"] == "png"


def test_m4_what_counts_as_an_opening_is_decided_by_the_server_not_by_a_flag_the_client_sends(served, tmp_audit_log):
    base_url, _ = served
    h = _who(OWNER_A)
    # a script that leaves out `root=1` and `via` is still opening a map every time it asks about a start
    for node in ("user:ou-alex", "user:ou-sam", "group:g-eng"):
        _call(base_url, "GET", BASE + f"expand?node={node}&dir=out", headers=h)
    # a client that sends root=1 on a step down changes nothing: the root it names (`via`) was already recorded
    _call(base_url, "GET", BASE + "expand?node=group:g-ops&dir=out&root=1&via=user:ou-alex", headers=h)
    opened = [r for r in _audit_rows(tmp_audit_log) if r.get("action") == "access_map.opened"]
    assert [r["details"]["root"] for r in opened] == ["user:ou-alex", "user:ou-sam", "group:g-eng"]
    # the same opening again within a minute is one line (a click on the root's details is not a second opening)
    _call(base_url, "GET", BASE + "expand?node=user:ou-alex&dir=out&via=user:ou-alex&limit=0", headers=h)
    assert len([r for r in _audit_rows(tmp_audit_log) if r.get("action") == "access_map.opened"]) == 3


def test_m4_a_script_that_claims_a_different_via_on_every_call_is_still_audited_for_each(served, tmp_audit_log):
    base_url, _ = served
    h = _who(OWNER_A)
    for via in ("user:ou-alex", "user:ou-sam", "user:ou-kim"):
        _call(base_url, "GET", BASE + f"expand?node=group:g-eng&dir=out&via={via}", headers=h)
    _call(base_url, "GET", BASE + "expand?node=group:g-ops&dir=out&via=user:ou-sam", headers=h)           # the same claimed root again: one line
    opened = [r["details"]["root"] for r in _audit_rows(tmp_audit_log) if r.get("action") == "access_map.opened"]
    assert opened == ["user:ou-alex", "user:ou-sam", "user:ou-kim"]
    assert _call(base_url, "GET", BASE + "expand?node=group:g-eng&dir=out&via=nonsense", headers=h).status_code == 400


def test_m4_reading_the_detailed_path_list_is_audited_on_its_first_page_only(served, tmp_audit_log):
    base_url, _ = served
    h = _who(OWNER_A)
    _call(base_url, "GET", BASE + "paths?root=user:ou-alex&dir=out&detail=1&limit=500", headers=h)
    _call(base_url, "GET", BASE + "paths?root=user:ou-alex&dir=out&detail=1&limit=500&after=500", headers=h)
    _call(base_url, "GET", BASE + "paths?root=user:ou-alex&dir=out&limit=50", headers=h)
    actions = [r["action"] for r in _audit_rows(tmp_audit_log) if r.get("action", "").startswith("access_map.")]
    assert actions == ["access_map.export_read", "access_map.list_read"]
    assert "alex@example.com" not in open(tmp_audit_log, encoding="utf-8").read()


def test_the_export_log_rejects_a_bad_format_and_bad_counts(served):
    base_url, _ = served
    h = _who(OWNER_A)
    for body in ({"format": "exe", "root": "user:u1"}, {"format": "png", "root": "x" * 300}, {"format": "png", "root": "user:u1", "drawn": {"resource": -1}},
                 {"format": "png", "root": "user:u1", "drawn": {"resource": "many"}}, {"format": "png", "root": "user:u1", "drawn": [1]}):
        body.setdefault("drawn", {})
        body.setdefault("omitted", {})
        assert _call(base_url, "POST", BASE + "export_log", body=body, headers=h).status_code == 400, body


def test_the_paths_route_pages_and_gives_true_totals_on_the_first_page(served):
    base_url, _ = served
    h = _who(OWNER_A)
    first = _call(base_url, "GET", BASE + "paths?root=resource:s1&dir=in&limit=2", headers=h).json()
    assert len(first["rows"]) == 2 and first["totals"]["distinct"]["user"] >= 3
    later = _call(base_url, "GET", BASE + "paths?root=resource:s1&dir=in&limit=2&after=2", headers=h).json()
    assert "totals" not in later


def test_a_map_that_is_not_built_yet_answers_building_at_once_and_then_serves(matrix_server, tmp_audit_log):  # noqa: F811
    import time
    base_url, serve = matrix_server
    env_id = _seed_owner_a_with_session(serve)
    am.clear_cache()
    seal(env=env_id)
    am.set_background(True)
    try:
        r = _call(base_url, "GET", BASE + "expand?node=user:ou-alex&dir=out&via=user:ou-alex", headers=_who(OWNER_A))
        assert r.status_code == 200
        first = r.json()
        for _ in range(100):
            if first.get("state") == "ok":
                break
            assert first["state"] == "building" and first["children"] if "children" in first else True
            time.sleep(0.05)
            first = _call(base_url, "GET", BASE + "expand?node=user:ou-alex&dir=out&via=user:ou-alex", headers=_who(OWNER_A)).json()
        assert first["state"] == "ok" and first["children"]
    finally:
        am.set_background(False)
