"""Fixtures for the Folder Builder add-on's tests (registered by the root conftest.py as a plugin, so a second file called conftest.py never
shadows the first). The add-on is built and signed once per session with a throwaway key (the real signing code and a fake KMS), installed
into a temporary add-ons folder per test the way `launch.py addon install` does, and turned on through core's own loader."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import addon_fixtures as af  # noqa: E402
import addons  # noqa: E402
import create_secret_folders as engine  # noqa: E402
from test_http_authz_matrix import matrix_server  # noqa: E402,F401  (the fixture)


def _purge():
    for name in [m for m in sys.modules if m == "ocw_addon_folder_builder" or m.startswith("ocw_addon_folder_builder.")]:
        del sys.modules[name]


@pytest.fixture(scope="session")
def built_addon(tmp_path_factory):
    return af.build_signed(tmp_path_factory.mktemp("addon-build"))


@pytest.fixture
def addon_env(tmp_path, built_addon, monkeypatch):
    """An add-ons folder holding the signed package for this version, the key list pinned for it, and the state files in a temp folder.
    Nothing is turned on."""
    root = tmp_path / "addons"
    af.install(built_addon, root)
    monkeypatch.setenv("OCW_ADDONS_DIR", str(root))
    monkeypatch.setattr(addons, "_key_list", lambda: built_addon["key_list"])
    monkeypatch.setattr(addons, "_state_path", lambda: tmp_path / "addons_state.json")
    monkeypatch.setattr(engine, "_data_dir", lambda: str(tmp_path / "data"))
    (tmp_path / "data").mkdir(exist_ok=True)
    addons.reset_for_tests()
    _purge()
    yield {"root": root, "built": built_addon, "tmp": tmp_path}
    addons.reset_for_tests()
    _purge()   # the next test (or a unit test that imports the source tree) must not meet a copy that was loaded from a deleted folder


class Keychain:
    """An in-memory credential store for the add-on (the real one would be the operating system's)."""

    def __init__(self):
        self.items = {}

    def install(self, monkeypatch, credentials):
        monkeypatch.setattr(credentials, "_kr_get", lambda env, field: self.items.get((env, field)))
        monkeypatch.setattr(credentials, "_kr_set", lambda env, field, value: self.items.__setitem__((env, field), value))
        monkeypatch.setattr(credentials, "_kr_delete", lambda env, field: self.items.pop((env, field), None))


@pytest.fixture
def addon_server(matrix_server, addon_env, monkeypatch):
    """The matrix server with the add-on installed AND turned on, and its write clients replaced by probes (a call that reaches one
    answers 502, which proves the request got past every guard). Yields (base_url, serve, module namespace)."""
    base_url, serve = matrix_server
    addons.enable("folder-builder", actor="test")
    pkg = sys.modules["ocw_addon_folder_builder"]
    cred = sys.modules["ocw_addon_folder_builder.credentials"]
    probe = engine.OpaClient("x", "t", "k", "s")   # (the matrix server's probe: constructing it never touches the network)
    keychain = Keychain()
    keychain.install(monkeypatch, cred)
    monkeypatch.setattr(cred, "write_clients", lambda env_id, owner, need_okta=False: (probe, probe))
    yield base_url, serve, type("NS", (), {"pkg": pkg, "cred": cred, "keychain": keychain, "probe": probe, "addon_env": addon_env})
