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
    fake.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "' + str(tmp_path) + '/args"\nenv -0 > "' + str(tmp_path) + '/env"\n')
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
    env = dict(item.split("=", 1) for item in (tmp_path / "env").read_text().split("\0") if "=" in item)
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
    commands = set(next(a for a in parser._actions if getattr(a, "choices", None)).choices) - {"log", "service-settings", "refresh-apply"}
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


# ================= fix-check additions (fixes 8, 9, 10, 11) =================================================================
@pytest.mark.parametrize("mutate", [
    lambda t: t.replace("\n", "\r\n"),                                                 # CRLF
    lambda t: t.replace("set -euo", "set\r -euo"),                                     # a CR inside a word
    lambda t: t.replace("set -euo pipefail", "set -euo pipefail"),                # a no-break space
    lambda t: t.replace("set -euo pipefail", "set\x0b-euo pipefail"),                  # a vertical tab
    lambda t: t.replace("set -euo pipefail", "set -euo pipefail\n "),             # a line holding only a no-break space
    lambda t: t.replace("set -euo pipefail", "set -euo pipefail\n\x1c"),               # a control character alone on a line
    lambda t: t.replace("set -euo pipefail", "set\t-euo pipefail"),                    # a tab
    lambda t: t.replace('cli "$@"', 'cli "$@"\\ \n'),                                  # backslash then space
    lambda t: t.replace('ENV_FILE="/etc/x.env"', 'ENV_FILE="etc/x.env"'),             # relative values
    lambda t: t.replace('PY3="/usr/bin/python3"', 'PY3="python3"'),
    lambda t: t.replace('PY3="/usr/bin/python3"', 'PY3="-x"'),
    lambda t: t.replace('PY3="/usr/bin/python3"', 'PY3="/usr/bin/python3\n"'),         # a value ending in a newline
    lambda t: t.replace("#!/bin/bash -p", "#!/bin/bash"),                              # the -p is part of the grammar
])
def test_text_bash_reads_differently_is_refused(mutate):
    with pytest.raises(ow.WrapperError):
        ow.validate(mutate(rendered()))


def test_render_refuses_a_value_that_ends_in_a_newline_or_is_relative():
    for bad in ("/opt/x\n", "opt/x", "-x", "python3"):
        with pytest.raises(ow.WrapperError):
            rendered(__PYTHON3__=bad)


def test_any_accepted_text_is_the_rendered_template_plus_comments_and_blank_lines():
    """The property the grammar exists for: whatever passes is, once comments and blank lines are removed, byte-identical to the rendered template."""
    import random
    base = rendered()
    core = [ln for ln in base.split("\n") if ln.strip() and not ln.strip().startswith("#")]
    rng = random.Random(7)
    accepted = 0
    for _ in range(400):
        lines = list(base.split("\n"))
        for _ in range(rng.randint(1, 3)):
            i = rng.randrange(len(lines))
            op = rng.choice(["del", "dup", "comment", "blank", "mutate"])
            if op == "del":
                lines.pop(i)
            elif op == "dup":
                lines.insert(i, lines[i])
            elif op == "comment":
                lines.insert(i, "# note")
            elif op == "blank":
                lines.insert(i, "")
            elif lines[i]:
                j = rng.randrange(len(lines[i]))
                lines[i] = lines[i][:j] + rng.choice([" ", "x", "\\", ";", "$", " ", "\r"]) + lines[i][j + 1:]
        text = "\n".join(lines)
        try:
            ow.validate(text)
        except ow.WrapperError:
            continue
        accepted += 1
        kept = [ln for ln in text.split("\n") if ln.strip() and not ln.strip().startswith("#")]
        norm = lambda ln: re.sub(r'^(OPT|DATA|PY3|ARTIFACTS|ENV_FILE)="[^"]*"$', r'\1=<value>', re.sub(r" +", " ", ln.strip()))  # noqa: E731
        assert [norm(ln) for ln in kept] == [norm(ln) for ln in core]      # (the five values themselves are checked by the grammar: absolute, safe characters)
    assert accepted > 0


@pytest.mark.skipif(not HAS_BASH, reason="needs bash")
@pytest.mark.parametrize("name", ["https_proxy", "HTTPS_PROXY", "http_proxy", "HTTP_PROXY", "no_proxy", "NO_PROXY", "SUDO_USER"])
def test_hostile_values_arrive_as_one_value_under_the_fixed_name(tmp_path, name):
    wrapper = _fake_python(tmp_path)
    hostile = ['a b', '-u PATH LD_PRELOAD=/x', '$(touch ' + str(tmp_path) + '/pwned)', '`touch ' + str(tmp_path) + '/pwned`', 'x\nLD_PRELOAD=/evil', '*', '-S foo', 'a=b', 'back\\slash']
    for value in hostile:
        for f in ("args", "env"):
            (tmp_path / f).unlink(missing_ok=True)
        subprocess.run([str(wrapper), "--x", "y", "*"], capture_output=True, text=True, env={"PATH": os.environ["PATH"], name: value})
        got = dict(item.split("=", 1) for item in (tmp_path / "env").read_text().split("\0") if "=" in item)
        assert got.get(name) == value, (name, value, got)
        assert "LD_PRELOAD" not in got or name != "LD_PRELOAD"
        assert (tmp_path / "args").read_text().splitlines()[-3:] == ["--x", "y", "*"]
        assert not (tmp_path / "pwned").exists()
    allowed = {"PATH", "LANG", "SUDO_USER", "OCW_OPT_DIR", "OCW_DATA_DIR", "OCW_ARTIFACTS_DIR", "OCW_ENV_FILE", "PWD", "SHLVL", "_", "OLDPWD", name}
    assert set(got) <= allowed, set(got) - allowed


@pytest.mark.skipif(not HAS_BASH, reason="needs bash")
def test_bash_startup_files_and_exported_functions_do_not_run(tmp_path):
    wrapper = _fake_python(tmp_path)
    be = tmp_path / "bashenv"
    be.write_text(f"touch {tmp_path}/ran-bash-env\n")
    subprocess.run([str(wrapper), "status"], capture_output=True,
                   env={"PATH": os.environ["PATH"], "BASH_ENV": str(be), "ENV": str(be), "BASH_FUNC_env%%": "() { touch " + str(tmp_path) + "/ran-function; }"})
    assert (tmp_path / "args").exists()                 # the trampoline itself ran
    assert not (tmp_path / "ran-bash-env").exists() and not (tmp_path / "ran-function").exists()


# ---- fix 9a: the settings the update check reads come from the application's own settings file -------------------------------------
def test_the_settings_file_allow_list_reaches_the_child_and_nothing_else_does(m, tmp_path, monkeypatch):
    envfile = tmp_path / "app.env"
    envfile.write_text('# comment\nOPA_UPDATE_CHECK=off\nOPA_RELEASE_BASE_URL="https://mirror.example.com/rel"\nSSL_CERT_FILE=/etc/ssl/corp.pem\n'
                       'https_proxy=http://filep:1\nSECRET_KEY=hunter2hunter2\nOPA_SMTP_PASSWORD=verysecret\nexport OPA_UPDATE_CHANNEL=stable\n')
    calls = []
    monkeypatch.setattr(ocw_cli.subprocess, "run", lambda argv, **kw: calls.append(kw) or Done())
    monkeypatch.setattr(ocw_cli.os, "geteuid", lambda: 1000)
    monkeypatch.setenv("https_proxy", "http://callerp:2")
    monkeypatch.setenv("OPA_UPDATE_CHECK", "on")          # the caller's own value of a settings name does not count
    cfg = m.cfg()
    cfg.env_file = str(envfile)
    ocw_cli.main(["check"], cfg, m.host)
    env = calls[0]["env"]
    assert env["OPA_UPDATE_CHECK"] == "off" and env["OPA_RELEASE_BASE_URL"] == "https://mirror.example.com/rel" and env["SSL_CERT_FILE"] == "/etc/ssl/corp.pem"
    assert env["OPA_UPDATE_CHANNEL"] == "stable" and env["https_proxy"] == "http://callerp:2"       # the caller's proxy wins
    assert "SECRET_KEY" not in env and "OPA_SMTP_PASSWORD" not in env
    assert set(env) <= {"PATH", "LANG", "OPA_DATA_DIR", "PYTHONDONTWRITEBYTECODE", "LOGNAME", "USER", *ocw_cli.APP_SETTING_NAMES}


def test_a_settings_file_that_is_a_link_or_too_big_or_missing_gives_nothing(tmp_path):
    real = tmp_path / "real.env"
    real.write_text("OPA_UPDATE_CHECK=off\n")
    link = tmp_path / "link.env"
    link.symlink_to(real)
    assert ocw_cli.read_app_settings(str(link)) == {} and ocw_cli.read_app_settings(str(tmp_path / "nope")) == {} and ocw_cli.read_app_settings("") == {}
    big = tmp_path / "big.env"
    big.write_text("OPA_UPDATE_CHECK=off\n" + "# x\n" * 40000)
    assert ocw_cli.read_app_settings(str(big)) == {}
    ctl = tmp_path / "ctl.env"
    ctl.write_text("OPA_UPDATE_CHECK=of\x07f\nOPA_UPDATE_CHANNEL=stable\n")
    assert ocw_cli.read_app_settings(str(ctl)) == {"OPA_UPDATE_CHANNEL": "stable"}


# ---- fix 10 and 11: the audit actor, signals, harmless commands ------------------------------------------------------------------------
def test_the_check_commands_carry_the_callers_name_for_the_audit_actor(m, monkeypatch):
    calls = []
    monkeypatch.setattr(ocw_cli.subprocess, "run", lambda argv, **kw: calls.append(kw) or Done())
    monkeypatch.setattr(ocw_cli.os, "geteuid", lambda: 0)
    monkeypatch.setattr(ocw_cli, "_caller_name", lambda: "root")
    cfg = m.cfg()
    cfg.app_user = "appuser"
    ocw_cli.main(["enable-check"], cfg, m.host)
    assert calls[0]["env"]["LOGNAME"] == "root" and calls[0]["env"]["USER"] == "root"


def test_a_child_killed_by_a_signal_and_a_keyboard_interrupt_exit_like_a_shell(m, monkeypatch):
    class Killed:
        returncode = -2
    monkeypatch.setattr(ocw_cli.subprocess, "run", lambda argv, **kw: Killed())
    monkeypatch.setattr(ocw_cli.os, "geteuid", lambda: 1000)
    assert ocw_cli.main(["check"], m.cfg(), m.host) == 130

    def interrupted(*a, **k):
        raise KeyboardInterrupt
    monkeypatch.setattr(ocw_cli.subprocess, "run", interrupted)
    assert ocw_cli.main(["check"], m.cfg(), m.host) == 130


def test_bare_command_help_and_dash_h_work_as_root_without_an_application_account(tmp_path, monkeypatch):
    import ocw_activate
    monkeypatch.setattr(ocw_activate.os, "geteuid", lambda: 0)
    monkeypatch.setenv("OCW_OPT_DIR", str(tmp_path / "opt"))
    monkeypatch.setenv("OCW_DATA_DIR", str(tmp_path / "data"))
    for args in (["cli"], ["cli", "-h"], ["cli", "--help"], ["cli", "help"], ["cli", "status"]):
        assert ocw_activate.main(args) == 0, args
    assert ocw_activate.main(["cli", "apply", "5.0.0"]) == 2          # still refused: it would run the database tool as root


# ---- smoke: a hanging command and one that prints too much are killed ------------------------------------------------------------------
@pytest.mark.skipif(not HAS_BASH, reason="needs bash")
def test_smoke_kills_a_hanging_command_and_one_that_prints_too_much(tmp_path):
    hang = tmp_path / "hang"
    hang.write_text("#!/bin/sh\nsleep 30\n")
    hang.chmod(0o755)
    with pytest.raises(ow.WrapperError, match="too long"):
        ow.smoke(str(hang), timeout=1)
    flood = tmp_path / "flood"
    flood.write_text("#!/bin/sh\nyes '{\"a\": 1}'\n")
    flood.chmod(0o755)
    with pytest.raises(ow.WrapperError, match="too much"):
        ow.smoke(str(flood), timeout=20, max_output=100000)
    good = tmp_path / "good"
    good.write_text('#!/bin/sh\necho \'{"installed": "5.1.0"}\'\n')
    good.chmod(0o755)
    assert ow.smoke(str(good)) == {"installed": "5.1.0"}


# ---- fix 5: the updater's code never goes backwards ------------------------------------------------------------------------------------
def test_self_update_never_replaces_the_lib_with_an_older_release(m):
    up = m.updater()
    m.build_release("5.47.0")
    cfg = m.cfg()
    lib = m.opt / "updater" / "lib"
    (lib / "v5.50.0").mkdir(parents=True, exist_ok=True)
    cur = m.opt / "updater" / "current"
    cur.unlink() if cur.is_symlink() else None
    cur.symlink_to("lib/v5.50.0")
    out = up.self_update("5.47.0")
    assert out.startswith("kept") and "older" in out
    assert os.readlink(cur) == "lib/v5.50.0"
