"""The add-on's write clients: every method that takes an id quotes it into one path segment (ENG2-16), and sends the method it should."""
import inspect

import create_secret_folders as engine
import ocw_addon_folder_builder.clients as clients


def test_every_write_client_method_quotes_ids_and_names_into_one_path_segment():
    seen = []

    class _Client(clients.OpaWriteClient):
        def __init__(self):
            self.team_name = "team"
            self.base_url = "https://opa.example.com"
            self.allow_methods = clients.WRITE_METHODS

        def request(self, method, path, **kwargs):
            seen.append((method, path))
            return {}

    id_params = {"resource_group_id", "project_id", "folder_id", "security_policy_id", "group_name", "user_name"}
    client = _Client()
    exercised = 0
    for name, fn in inspect.getmembers(clients.OpaWriteClient, inspect.isfunction):
        if name.startswith("_") or name in ("request",) or fn.__qualname__.split(".")[0] != "OpaWriteClient":
            continue
        params = list(inspect.signature(fn).parameters)[1:]
        if not id_params & set(params):
            continue
        args = ["../x?y#z" if p in id_params else ({} if p == "policy_body" else "name") for p in params
                if inspect.signature(fn).parameters[p].default is inspect.Parameter.empty]
        seen.clear()
        getattr(client, name)(*args)
        exercised += 1
        assert seen and seen[0][0] in ("POST", "PUT", "DELETE"), name
        for _m, path in seen:
            assert "../" not in path and "?" not in path and "#" not in path, (name, path)
    assert exercised >= 7


def test_put_and_delete_are_marked_safe_to_repeat_and_post_is_not():
    calls = []

    class _Client(clients.OpaWriteClient):
        def __init__(self):
            self.team_name = "t"

        def request(self, method, path, **kwargs):
            calls.append((method, kwargs.get("idempotent")))
            return {}

    c = _Client()
    c.update_security_policy("p", {})
    c.delete_security_policy("p")
    c.create_security_policy({})
    assert calls == [("PUT", True), ("DELETE", True), ("POST", None)]
