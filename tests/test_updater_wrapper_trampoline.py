"""Updater self-refresh, step 2 (ADR revision 2): `ocw-updater` is a fixed trampoline; the commands, the usage text and the choice of account
moved into ocw_cli; the updater can check the command against a grammar and run it once (`status --json`) before trusting it."""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import updater_fakes as uf
import ocw_cli
import ocw_wrapper as ow

REPO = Path(__file__).resolve().parent.parent
TEMPLATE = (REPO / "server" / "ocw-updater.sh").read_text()
VALUES = {"__OPT_DIR__": "/opt/x", "__DATA_DIR__": "/var/lib/x", "__PYTHON3__": "/usr/bin/python3", "__ARTIFACTS_DIR__": "/var/lib/ocw-updater/artifacts",
          "__ENV_FILE__": "/etc/x.env"}
HAS_BASH = sys.platform != "win32" and bool(shutil.which("bash"))


def rendered(**over):
    return ow.render(TEMPLATE, {**VALUES, **over})


# ---- the template and its grammar ---------------------------------------------------------------------------------------------
def test_the_shipped_template_renders_and_passes_the_grammar():
    text = rendered()
    assert ow.validate(text) == {"OPT": "/opt/x", "DATA": "/var/lib/x", "PY3": "/usr/bin/python3", "ARTIFACTS": "/var/lib/ocw-updater/artifacts", "ENV_FILE": "/etc/x.env"}
    assert "__" not in text


def test_the_trampoline_is_small_and_has_no_dispatch():
    body = "\n".join(ln for ln in TEMPLATE.splitlines() if ln.strip() and not ln.strip().startswith("#"))
    assert len(body.splitlines()) <= 14
    for word in ("case ", "runuser", "usage", "eval", "$(", "`"):
        assert word not in body


@pytest.mark.parametrize("mutate", [
    lambda t: t + 'echo hi\n',
    lambda t: t.replace('"$@"', '"$@" ; true'),
    lambda t: t.replace("exec env -i", "exec env"),
    lambda t: t.replace(" -I -B ", " "),
    lambda t: t.replace('cli "$@"', 'cli'),
    lambda t: t.replace('OPT="/opt/x"', 'OPT="/opt/x"\nOPT="/opt/y"'),
    lambda t: t.replace('DATA="/var/lib/x"\n', ""),
    lambda t: t.replace('PY3="/usr/bin/python3"', 'PY3="/tmp/$(id)"'),
    lambda t: t.replace('PY3="/usr/bin/python3"', 'PY3="/usr/bin/python3 -c x"'),
    lambda t: t.replace("#!/bin/bash", "#!/bin/sh"),
    lambda t: t.replace("set -euo pipefail", "set +e"),
    lambda t: t.replace("LANG=C.UTF-8", "LANG=C.UTF-8 LD_PRELOAD=/tmp/x.so"),
    lambda t: t.replace('cli "$@"', 'cli "$@" > /dev/null'),
    lambda t: "x" * 9000,
])
def test_anything_but_the_trampoline_is_refused(mutate):
    with pytest.raises(ow.WrapperError):
        ow.validate(mutate(rendered()))


def test_comments_and_blank_lines_are_allowed_but_not_inside_a_command_line():
    ow.validate(rendered().replace("set -euo", "# a note\n\nset -euo"))
    with pytest.raises(ow.WrapperError):
        ow.validate(rendered().replace('cli "$@"', 'cli \\\n# sneaky\n"$@"'))


def test_render_refuses_unsafe_values_and_leftovers():
    for bad in ("", "a b", "a;b", "$(x)", "x" * 300, "a|b"):
        with pytest.raises(ow.WrapperError):
            rendered(__OPT_DIR__=bad)
    with pytest.raises(ow.WrapperError):
        ow.render(TEMPLATE + "# __NEW_WORD__\n", VALUES)
    with pytest.raises(ow.WrapperError):
        ow.render(TEMPLATE, {k: v for k, v in VALUES.items() if k != "__ENV_FILE__"})


def test_install_sh_renders_every_word_the_template_carries():
    words = set(re.findall(r"__[A-Z0-9_]+__", TEMPLATE))
    assert words == set(ow.PLACEHOLDERS)
    install = (REPO / "server" / "install.sh").read_text()
    for w in words:
        assert w in install, w


# ---- the trampoline really runs: a clean environment, the arguments, nothing else ----------------------------------------------
def _fake_python(tmp_path):
    fake = tmp_path / "py3"
    fake.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "' + str(tmp_path) + '/args"\nenv | sort > "' + str(tmp_path) + '/env"\n')
    fake.chmod(0o755)
    wrapper = tmp_path / "ocw-updater"
    wrapper.write_text(rendered(__PYTHON3__=str(fake), __OPT_DIR__=str(tmp_path / "opt")))
    wrapper.chmod(0o755)
    return wrapper


@pytest.mark.skipif(not HAS_BASH, reason="needs bash")
def test_the_arguments_and_only_the_named_proxy_settings_reach_the_updater(tmp_path):
    wrapper = _fake_python(tmp_path)
    subprocess.run([str(wrapper), "apply", "5.9.9", "--at", "2030-01-01 02:00"], capture_output=True, text=True,
                   env={"PATH": os.environ["PATH"], "https_proxy": "http://proxy.example.com:3128", "LD_PRELOAD": "/tmp/evil.so", "OCW_FAST": "1",
                        "OCW_TEST_MODE": "1", "PYTHONPATH": "/tmp/evil", "SUDO_USER": "someone"})
    args = (tmp_path / "args").read_text().splitlines()
    assert args == ["-I", "-B", str(tmp_path / "opt" / "updater" / "ocw_activate.py"), "cli", "apply", "5.9.9", "--at", "2030-01-01 02:00"]
    env = dict(line.split("=", 1) for line in (tmp_path / "env").read_text().splitlines() if "=" in line)
    assert env["https_proxy"] == "http://proxy.example.com:3128" and env["SUDO_USER"] == "someone" and env["OCW_OPT_DIR"] == str(tmp_path / "opt")
    for bad in ("LD_PRELOAD", "OCW_FAST", "OCW_TEST_MODE", "PYTHONPATH", "HTTP_PROXY"):
        assert bad not in env


# ---- the dispatch moved into ocw_cli ------------------------------------------------------------------------------------------
@pytest.fixture
def m(tmp_path):
    return uf.Machine(tmp_path)


def cli(m, *argv):
    return ocw_cli.main(list(argv), m.cfg(), m.host)


def test_help_prints_the_usage_and_every_command_is_in_it(m, capsys):
    for flag in ("help", "-h", "--help"):
        assert cli(m, flag) == 0
    assert capsys.readouterr().out.count("ocw-updater status") == 3
    parser = ocw_cli.build_parser()
    commands = set(next(a for a in parser._actions if getattr(a, "choices", None)).choices) - {"log", "service-settings"}
    for c in commands | set(ocw_cli.APP_COMMANDS):
        assert c in ocw_cli.USAGE, c


def test_no_arguments_means_status(m, capsys):
    assert cli(m) == 0
    assert "installed" in capsys.readouterr().out


def test_an_unknown_command_is_refused_with_exit_2(m):
    assert cli(m, "frobnicate") == 2


class Done:
    returncode = 7


@pytest.mark.parametrize("cmd", ocw_cli.APP_COMMANDS)
def test_the_update_check_commands_run_as_the_application_account_with_only_the_proxy_settings(m, monkeypatch, cmd):
    calls = []
    monkeypatch.setattr(ocw_cli.subprocess, "run", lambda argv, **kw: calls.append((argv, kw)) or Done())
    monkeypatch.setattr(ocw_cli.os, "geteuid", lambda: 0)
    monkeypatch.setenv("https_proxy", "http://proxy.example.com:3128")
    monkeypatch.setenv("LD_PRELOAD", "/tmp/evil.so")
    cfg = m.cfg()
    cfg.app_user = "appuser"
    assert ocw_cli.main([cmd, "--x"], cfg, m.host) == 7
    argv, kw = calls[0]
    assert argv[:4] == ["runuser", "-u", "appuser", "--"] and argv[4].endswith("/current/.venv/bin/python")
    assert argv[5:] == ["-m", "server.updater", cmd, "--x"]
    assert kw["cwd"].endswith("/current") and kw["env"]["OPA_DATA_DIR"] == cfg.data and kw["env"]["https_proxy"] == "http://proxy.example.com:3128"
    assert "LD_PRELOAD" not in kw["env"] and kw["env"]["PYTHONDONTWRITEBYTECODE"] == "1"


def test_a_non_root_caller_runs_the_check_directly_and_a_root_one_needs_the_account(m, monkeypatch):
    calls = []
    monkeypatch.setattr(ocw_cli.subprocess, "run", lambda argv, **kw: calls.append(argv) or Done())
    cfg = m.cfg()
    cfg.app_user = "appuser"
    monkeypatch.setattr(ocw_cli.os, "geteuid", lambda: 1000)
    assert ocw_cli.main(["check"], cfg, m.host) == 7 and calls[0][0].endswith("/.venv/bin/python")
    monkeypatch.setattr(ocw_cli.os, "geteuid", lambda: 0)
    cfg.app_user = ""
    assert ocw_cli.main(["check"], cfg, m.host) == 2 and len(calls) == 1


def test_commands_that_change_the_installation_never_see_the_proxy_settings(m, monkeypatch):
    monkeypatch.setenv("https_proxy", "http://proxy.example.com:3128")
    seen = {}
    monkeypatch.setattr(ocw_cli, "cmd_status", lambda a, cfg, host: seen.update(p=os.environ.get("https_proxy")) or 0)
    assert ocw_cli.main(["status"], m.cfg(), m.host) == 0
    assert seen["p"] is None


# ---- the smoke test: the new command is run once before anything trusts it -------------------------------------------------------
class R:
    def __init__(self, rc, out):
        self.returncode, self.stdout = rc, out


def test_smoke_accepts_json_and_refuses_everything_else(tmp_path):
    assert ow.smoke("/x", run=lambda *a, **k: R(0, b'{"installed": "5.1.0"}')) == {"installed": "5.1.0"}
    for rc, out in ((1, b"{}"), (0, b"not json"), (0, b"[1]"), (0, b"")):
        with pytest.raises(ow.WrapperError):
            ow.smoke("/x", run=lambda *a, rc=rc, out=out, **k: R(rc, out))

    def boom(*a, **k):
        raise subprocess.TimeoutExpired("x", 1)
    with pytest.raises(ow.WrapperError):
        ow.smoke("/x", run=boom)
    with pytest.raises(ow.WrapperError):
        ow.smoke(str(tmp_path / "missing"))


@pytest.mark.skipif(not HAS_BASH, reason="needs bash")
def test_the_rendered_command_really_runs_status_json_end_to_end(tmp_path):
    """The rendered trampoline, the launcher, the updater's own files and a minimal config: `status --json` exits 0 and prints one JSON object."""
    opt, data = tmp_path / "opt", tmp_path / "data"
    lib = opt / "updater" / "lib" / "v1"
    lib.mkdir(parents=True)
    data.mkdir()
    root = REPO / "server" / "updater" / "root"
    for f in root.glob("*.py"):
        if f.name != "ocw_launcher.py":
            shutil.copy(f, lib / f.name)
    shutil.copy(REPO / "server" / "nginx_bake.py", lib / "nginx_bake.py")
    shutil.copy(root / "ocw_launcher.py", opt / "updater" / "ocw_activate.py")
    os.symlink("lib/v1", opt / "updater" / "current")
    (opt / "updater" / "config.json").write_text(json.dumps({"app_user": "nobody", "backend_service": "x", "artifacts_dir": str(tmp_path / "art"),
                                                              "env_file": str(tmp_path / "e")}))
    (opt / "releases").mkdir()
    wrapper = tmp_path / "ocw-updater"
    wrapper.write_text(rendered(__PYTHON3__=sys.executable, __OPT_DIR__=str(opt), __DATA_DIR__=str(data), __ARTIFACTS_DIR__=str(tmp_path / "art"),
                                __ENV_FILE__=str(tmp_path / "e")))
    wrapper.chmod(0o755)
    ow.validate(wrapper.read_text())
    doc = ow.smoke(str(wrapper))
    assert "installed" in doc and "keys" in doc
