"""5.72.0 G13 (part): no web route writes backup keys or the backup folder, lowers how many backups are kept, or deletes a backup.
The check is on the route table of the server source and on the one step-up executor the backups page uses."""
import ast
import os
import re

SERVE = os.path.join(os.path.dirname(__file__), "..", "server", "serve.py")


def _src():
    with open(SERVE, encoding="utf-8") as fh:
        return fh.read()


def test_backup_routes_are_exactly_the_five_and_none_is_a_key_folder_or_delete_route():
    src = _src()
    routes = sorted(set(re.findall(r'path == "(/api/backups/[a-z_]+)"', src)))
    assert routes == ["/api/backups/challenge", "/api/backups/confirm_key", "/api/backups/real_check", "/api/backups/settings", "/api/backups/status"]
    assert not re.findall(r'"/api/backups/(?:keys?|destination|folder|keep|delete|prune|download|restore)', src)


def test_the_step_up_executor_has_no_kind_for_keys_folder_lowering_or_deletion():
    tree = ast.parse(_src())
    fn = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_exec_backup_update"][0]
    body = ast.unparse(fn)
    assert "('schedule', 'run_now', 'keep_raise', 'restore_test', 'notice')" in body
    for word in ("delete_backups", "plan_delete", "unlink", "set_keep", "add_key", "remove_key", "set_destination", "prune"):
        assert word not in body, word


def test_only_the_cli_child_and_retention_call_the_deletion_code():
    for root in (os.path.dirname(SERVE), os.path.join(os.path.dirname(SERVE), "updater")):
        for fn in os.listdir(root):
            if fn.endswith(".py") and fn != "backup.py":
                with open(os.path.join(root, fn), encoding="utf-8") as fh:
                    assert "delete_backups(" not in fh.read(), fn


def test_the_raise_request_is_the_only_backup_message_the_app_sends_root():
    with open(os.path.join(os.path.dirname(SERVE), "updater", "upgrade.py"), encoding="utf-8") as fh:
        up = fh.read()
    assert up.count('"backup_keep_raise"') == 1
    assert "def request_backup_keep_raise" in up and "3 <= keep <= 365" in up


def test_no_web_route_or_app_module_runs_restore_prepare():
    assert "restore_prepare" not in _src()
    for fn in os.listdir(os.path.dirname(SERVE)):
        if fn.endswith(".py") and fn not in ("restore_prepare.py",):
            with open(os.path.join(os.path.dirname(SERVE), fn), encoding="utf-8") as fh:
                assert "restore_prepare" not in fh.read() or fn == "backup_keys.py" and False, fn
