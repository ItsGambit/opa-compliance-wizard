"""5.68.0 (R1): every reader of what a rule resolved to goes through the shared expander (access_rows.py), because a label rule's servers are not in the
rule's `resolutions` but in a shared server set. This test fails on a direct read anywhere else, and a planted violation proves it can fail.
The writer (the resolver in create_secret_folders.py) and the expanders themselves are the only files allowed to touch the raw lists."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
ALLOWED = {"access_rows.py", "selector_naming.py", "create_secret_folders.py"}
SKIP_DIRS = {"tests", "frontend", "node_modules", ".git", "website", "dist", "build", "__pycache__", "venv", ".venv"}
DIRECT_READ = re.compile(r"""\.resolutions\b|\[\s*["']resolutions["']\s*\]|\.get\(\s*["']resolutions["']|resolved_resources""")


def violations(root, allowed=ALLOWED):
    found = []
    for path in sorted(Path(root).rglob("*.py")):
        rel = path.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts) or rel.name in allowed:
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if DIRECT_READ.search(line.split("#", 1)[0]):
                found.append(f"{rel}:{number}")
    return found


def test_no_python_module_reads_resolutions_directly_outside_the_expanders():
    assert violations(REPO) == []


def test_the_guard_fails_on_a_planted_violation(tmp_path):
    (tmp_path / "reader.py").write_text("def f(rule):\n    return [r for r in rule.get('resolutions')]\n")
    (tmp_path / "other.py").write_text("x = rule['resolutions']\ny = a.resolved_resources\nz = rule.resolutions\n")
    (tmp_path / "access_rows.py").write_text("x = rule['resolutions']\n")           # an allowed file
    (tmp_path / "ok.py").write_text("# rule.resolutions is explained here\nname = 'resolutions of a rule'\n")
    found = violations(tmp_path)
    assert sorted(found) == ["other.py:1", "other.py:2", "other.py:3", "reader.py:2"]


def test_the_server_only_inputs_are_named_only_where_they_are_built_and_stripped():
    """naming_inputs never reaches the browser, a snapshot, an export, the support bundle or the evidence package: the key appears only in the files that
    build it (the scan), recompute it (selector_naming) and strip it (served_model)."""
    users = []
    for path in sorted(REPO.rglob("*.py")):
        rel = path.relative_to(REPO)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        if "naming_inputs" in path.read_text(encoding="utf-8", errors="replace"):
            users.append(str(rel))
    assert users == ["create_secret_folders.py", "selector_naming.py"]


def test_every_route_that_sends_the_model_goes_through_served_model():
    """The stored model keeps the server-only inputs; nothing may send it raw. Every place serve.py puts an access job's result or a view's model into a
    response goes through engine.served_model (the two routes are also driven in tests/test_two_owner_collision.py)."""
    source = (REPO / "server" / "serve.py").read_text(encoding="utf-8")
    sends = [line.strip() for line in source.splitlines() if "_send_json" in line and ("job[\"result\"]" in line or "view[\"model\"]" in line or "[\"model\"]" in line)]
    assert all("served_model" in line for line in sends), sends
    payload = source[source.index("def _access_model_payload"):source.index("def _unreadable_sections")]
    assert "engine.served_model(model, environment_id)" in payload
    assert 'engine.served_model(job["result"], local_env_id)' in source
