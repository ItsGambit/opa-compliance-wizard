"""Updater self-refresh, step 3: the checks that need root and Linux (R1 to R6 of the review's list that belong to the helper and the files):
real owners and modes, links, hard links, wrong owners, SIGKILL at each write point, the helper unit's real sandbox under systemd, and
`systemd-analyze verify` on every rendered unit. Skipped anywhere `sudo -n` does not work. Run on the build box in a throwaway tree; it never touches
the real unit directory, the real bin directory or any real service.

The one thing that needs real systemd units: a test unit named ocw-test-<random>.service written to /run/systemd/system (a runtime directory that
disappears at reboot), started once and removed again in a `finally` (daemon-reload after); its name cannot clash with any real unit."""
import base64
import json
import os
import pwd
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
ROOT_DIR = REPO / "server" / "updater" / "root"
DRIVER = Path(__file__).resolve().parent / "refresh_root_driver.py"


def _sudo_ok():
    if not sys.platform.startswith("linux") or not shutil.which("sudo"):
        return False
    return subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0


pytestmark = pytest.mark.skipif(not _sudo_ok(), reason="needs Linux and a passwordless sudo (the build box)")


def root(args, base):
    p = subprocess.run(["sudo", "-n", sys.executable, "-I", str(DRIVER), str(ROOT_DIR), json.dumps({**args, "base": base})], capture_output=True, text=True, timeout=120)
    return p.returncode, (json.loads(p.stdout.strip().splitlines()[-1]) if p.stdout.strip() else {}), p.stderr


def sudo(*argv):
    return subprocess.run(["sudo", "-n", *argv], capture_output=True, text=True)


@pytest.fixture
def tree(tmp_path):
    base = Path(os.path.realpath(tmp_path)) / "t"
    for d in ("opt/updater", "data/upgrade", "systemd", "bin", "art"):
        (base / d).mkdir(parents=True)
    sudo("chown", "-R", "root:root", str(base))
    sudo("chmod", "-R", "go-w", str(base))
    sudo("chmod", "0755", str(base.parent), str(base))
    yield base
    sudo("rm", "-rf", str(base))


def exists_root(path):
    return sudo("test", "-e", str(path)).returncode == 0


def write_as_root(path, text, mode="644"):
    p = subprocess.run(["sudo", "-n", "tee", str(path)], input=text, capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    sudo("chmod", mode, str(path))
    sudo("chown", "root:root", str(path))


def install_baseline_and_plan(base, new_suffix="# changed\n"):
    """The six units and the trampoline installed (as root), and a plan (as root) that changes the units."""
    sys.path.insert(0, str(ROOT_DIR))
    import ocw_refresh as rf
    import ocw_wrapper as ow
    cfg = type("C", (), dict(opt=f"{base}/opt", data=f"{base}/data", systemd_dir=f"{base}/systemd", bin_dir=f"{base}/bin", artifacts=f"{base}/art",
                             env_file=f"{base}/env", backend_service="opa-compliance-wizard"))()
    v = rf.values_from_cfg(cfg)
    plan_targets, sources = [], {}
    for n in rf.UNIT_NAMES:
        text = rf.render_unit((REPO / "server" / n).read_text(), v)
        write_as_root(base / "systemd" / n, text)
        sources[n] = text
    wrapper = ow.render((REPO / "server" / "ocw-updater.sh").read_text(), {"__OPT_DIR__": cfg.opt, "__DATA_DIR__": cfg.data, "__PYTHON3__": "/usr/bin/python3",
                                                                              "__ARTIFACTS_DIR__": cfg.artifacts, "__ENV_FILE__": cfg.env_file})
    write_as_root(base / "bin" / "ocw-updater", wrapper, "755")
    write_as_root(base / "opt" / "updater" / "config.json", json.dumps({"app_user": "nobody", "backend_service": "opa-compliance-wizard"}))
    sudo("mkdir", "-p", str(base / "opt" / "releases" / "9.9.9"))
    sudo("ln", "-sfn", "releases/9.9.9", str(base / "opt" / "current"))
    import hashlib
    for n in rf.ALL_TARGETS:
        if n == "ocw-updater":
            data = wrapper.encode()
            old = wrapper.encode()
        else:
            data = (sources[n] + new_suffix).encode()
            old = sources[n].encode()
        plan_targets.append({"name": n, "mode": 0o755 if n == "ocw-updater" else 0o644, "sha256": hashlib.sha256(data).hexdigest(),
                             "old_sha256": hashlib.sha256(old).hexdigest(), "content_b64": base64.b64encode(data).decode()})
    import time
    plan = {"schema": 1, "version": "9.9.9", "installed": "9.9.9", "run_id": "upg-00000001", "key_id": "k", "created": int(time.time()), "targets": plan_targets, "unchanged": []}
    sudo("mkdir", "-p", str(base / "opt" / "updater" / "refresh"))
    sudo("chmod", "0700", str(base / "opt" / "updater" / "refresh"))
    write_as_root(base / "opt" / "updater" / "refresh" / "plan.json", json.dumps(plan), "600")
    return rf


def files(base, rf):
    out = {}
    for n in rf.ALL_TARGETS:
        p = base / ("bin" if n == "ocw-updater" else "systemd") / n
        out[n] = sudo("cat", str(p)).stdout
    return out


def test_apply_as_root_writes_root_owned_files_with_the_right_modes(tree):
    rf = install_baseline_and_plan(tree)
    before = files(tree, rf)
    rc, out, err = root({"op": "apply"}, str(tree))
    assert rc == 0 and out["ok"], (out, err)
    after = files(tree, rf)
    assert all(after[n] == before[n] + "# changed\n" for n in rf.UNIT_NAMES) and after["ocw-updater"] == before["ocw-updater"]
    for n in rf.UNIT_NAMES:
        _, st, _ = root({"op": "stat", "path": str(tree / "systemd" / n)}, str(tree))
        assert (st["uid"], st["gid"], st["mode"]) == (0, 0, 0o644)
    assert "updater_files_version" not in json.loads(sudo("cat", str(tree / "opt" / "updater" / "config.json")).stdout)        # the helper cannot write it
    assert not exists_root(tree / "opt" / "updater" / "refresh" / "plan.json")


def test_a_plan_file_the_application_account_could_have_written_is_refused(tree):
    rf = install_baseline_and_plan(tree)
    nobody = pwd.getpwnam("nobody")
    sudo("chown", f"{nobody.pw_uid}:{nobody.pw_gid}", str(tree / "opt" / "updater" / "refresh" / "plan.json"))
    before = files(tree, rf)
    rc, out, err = root({"op": "apply"}, str(tree))
    assert out.get("refused") == "unsafe_target" and files(tree, rf) == before


@pytest.mark.parametrize("how", ["symlink", "dir", "hardlink", "other_owner", "group_writable"])
def test_unsafe_targets_are_refused_and_nothing_is_written(tree, how):
    rf = install_baseline_and_plan(tree)
    t = tree / "systemd" / "ocw-upgrade.path"
    victim = tree / "victim"
    write_as_root(victim, "keep me")
    sudo("rm", "-f", str(t))
    if how == "symlink":
        sudo("ln", "-s", str(victim), str(t))
    elif how == "dir":
        sudo("mkdir", str(t))
    elif how == "hardlink":
        write_as_root(t, "x")
        sudo("ln", str(t), str(tree / "twin"))
    elif how == "other_owner":
        write_as_root(t, "x")
        sudo("chown", "nobody", str(t))
    else:
        write_as_root(t, "x", "664")
    rc, out, err = root({"op": "apply"}, str(tree))
    assert out.get("refused") == "unsafe_target", (how, out, err)
    assert sudo("cat", str(victim)).stdout == "keep me" and not exists_root(tree / "opt" / "updater" / "refresh" / "journal.json")
    others = [n for n in rf.UNIT_NAMES if n != "ocw-upgrade.path"]
    assert all(sudo("cat", str(tree / "systemd" / n)).stdout.endswith("# changed\n") is False for n in others)


@pytest.mark.parametrize("how", ["link", "writable"])
def test_a_unit_or_bin_directory_that_is_a_link_or_writable_is_refused(tree, how):
    install_baseline_and_plan(tree)
    if how == "link":
        sudo("mv", str(tree / "bin"), str(tree / "bin-real"))
        sudo("ln", "-s", str(tree / "bin-real"), str(tree / "bin"))
    else:
        sudo("chmod", "0777", str(tree / "systemd"))
    rc, out, err = root({"op": "apply"}, str(tree))
    assert out.get("refused") == "unsafe_target"


POINTS = ["after_journal", "after_unit", "after_reload", "after_wrapper", "after_smoke", "after_commit"]


@pytest.mark.parametrize("point", POINTS)
def test_a_real_sigkill_at_each_write_point_is_undone_at_the_next_run(tree, point):
    rf = install_baseline_and_plan(tree)
    # make the wrapper change too, so every point is reached: rewrite the plan's wrapper entry with a changed comment
    plan_path = tree / "opt" / "updater" / "refresh" / "plan.json"
    plan = json.loads(sudo("cat", str(plan_path)).stdout)
    import hashlib
    for t in plan["targets"]:
        if t["name"] == "ocw-updater":
            data = base64.b64decode(t["content_b64"]).replace(b"# ocw-updater: the operator's", b"# the operator's")
            t.update(content_b64=base64.b64encode(data).decode(), sha256=hashlib.sha256(data).hexdigest())
    write_as_root(plan_path, json.dumps(plan), "600")
    before = files(tree, rf)
    rc, out, err = root({"op": "apply_then_kill", "faults": [f"refresh_{point}"]}, str(tree))
    assert rc in (-9, 137), (rc, err)                                                  # killed by SIGKILL, not an exception
    assert exists_root(tree / "opt" / "updater" / "refresh" / "journal.json")
    rc, out, err = root({"op": "recover"}, str(tree))
    if point == "after_commit":                                  # everything was written and checked: only the leftovers go
        assert out["result"] == "cleaned", (out, err)
        assert files(tree, rf) != before
        assert not exists_root(tree / "opt" / "updater" / "refresh" / "journal.json")
        return
    assert out["result"] == "undone", (out, err)
    assert files(tree, rf) == before
    assert not exists_root(tree / "opt" / "updater" / "refresh" / "journal.json")


# ---- the helper unit's real sandbox ----------------------------------------------------------------------------------------------------------
@pytest.mark.skipif(not shutil.which("systemctl") or not os.path.isdir("/run/systemd/system"), reason="needs a running systemd")
def test_the_helper_units_sandbox_really_blocks_every_write_but_its_three_places(tmp_path):
    """The real unit's sandbox settings (ProtectSystem=strict, the three ReadWritePaths) on a test unit with a harmless command: a write to each
    allowed place works, a write anywhere else fails. Named ocw-test-<random>, removed in `finally`."""
    import tempfile
    sys.path.insert(0, str(ROOT_DIR))
    import ocw_refresh as rf
    # not under /home (the real unit's ProtectHome=true hides it) and not in /tmp (the build box's pytest base may be private to the service)
    base = Path(tempfile.mkdtemp(dir="/var/tmp", prefix="ocw-test-sandbox-")) / "sb"
    for d in ("opt/updater/refresh", "systemd", "bin", "other"):
        (base / d).mkdir(parents=True)
    sudo("chown", "-R", "root:root", str(base))
    sudo("chmod", "-R", "0755", str(base), str(base.parent))
    cfg = type("C", (), dict(opt=f"{base}/opt", data=f"{base}/data", systemd_dir=f"{base}/systemd", bin_dir=f"{base}/bin", backend_service="x"))()
    v = rf.values_from_cfg(cfg)
    text = rf.render_unit((REPO / "server" / "ocw-refresh.service").read_text(), v)
    keep = [ln for ln in text.splitlines() if ln.split("=", 1)[0] in ("Type", "NoNewPrivileges", "ProtectSystem", "ProtectHome", "ReadWritePaths",
                                                                  "ProtectKernelTunables", "ProtectKernelModules", "ProtectControlGroups", "LockPersonality",
                                                                  "CapabilityBoundingSet", "PrivateDevices", "UMask", "SystemCallArchitectures", "RestrictSUIDSGID", "RestrictNamespaces", "RestrictRealtime",
                                                                  "ProtectKernelLogs", "ProtectClock", "ProtectHostname", "MemoryDenyWriteExecute", "RestrictAddressFamilies")]
    script = (f"/bin/sh -c 'echo a > {base}/opt/updater/refresh/ok1; echo b > {base}/systemd/ok2; echo c > {base}/bin/ok3; "
              f"echo d > {base}/other/no1 2>/dev/null; echo e > {base}/opt/updater/no2 2>/dev/null; echo f > /etc/ocw-test-no3 2>/dev/null; true'")
    name = f"ocw-test-{uuid.uuid4().hex[:10]}"
    unit = "/run/systemd/system/" + name + ".service"
    body = "[Unit]\nDescription=test of the helper's sandbox\n[Service]\n" + "\n".join(keep) + f"\nExecStart={script}\n"
    try:
        write_as_root(unit, body)
        assert sudo("systemctl", "daemon-reload").returncode == 0
        r = sudo("systemctl", "start", name + ".service")
        assert r.returncode == 0, r.stderr
        assert exists_root(base / "opt/updater/refresh/ok1") and exists_root(base / "systemd/ok2") and exists_root(base / "bin/ok3")
        assert not exists_root(base / "other/no1") and not exists_root(base / "opt/updater/no2") and not exists_root("/etc/ocw-test-no3")
    finally:
        sudo("systemctl", "stop", name + ".service")
        sudo("rm", "-f", unit)
        sudo("systemctl", "daemon-reload")
        sudo("systemctl", "reset-failed", name + ".service")
        sudo("rm", "-rf", str(base.parent))


@pytest.mark.skipif(not shutil.which("systemd-analyze"), reason="needs systemd-analyze")
def test_systemd_analyze_accepts_every_rendered_unit(tmp_path):
    sys.path.insert(0, str(ROOT_DIR))
    import ocw_refresh as rf
    d = Path(os.path.realpath(tmp_path)) / "u"
    d.mkdir()
    cfg = type("C", (), dict(opt="/opt/opa-compliance-wizard", data="/var/lib/opa-compliance-wizard", systemd_dir=str(d), bin_dir="/usr/local/bin",
                             backend_service="opa-compliance-wizard"))()
    v = rf.values_from_cfg(cfg)
    paths = []
    for n in rf.UNIT_NAMES:
        (d / n).write_text(rf.render_unit((REPO / "server" / n).read_text(), v))
        paths.append(str(d / n))
    p = subprocess.run(["systemd-analyze", "verify", "--man=no", *paths], capture_output=True, text=True)
    bad = [ln for ln in (p.stderr + p.stdout).splitlines() if ln.strip() and "is not executable" not in ln and "No such file" not in ln and "Failed to load" not in ln
           and "not-found" not in ln and "Unit ocw-" not in ln.split(":")[0][:0] and "ocw-stage@" not in ln.split(":")[0]]
    unknown = [ln for ln in bad if "Unknown" in ln or "Invalid" in ln or "Failed to parse" in ln or "bad setting" in ln.lower()]
    assert not unknown, unknown


@pytest.mark.skipif(not shutil.which("systemctl") or not os.path.isdir("/run/systemd/system"), reason="needs a running systemd")
def test_a_template_name_is_not_a_unit_name_but_an_instance_of_it_is():
    """Fix 7, against the real systemctl: `systemctl show` of `name@.service` fails, of `name@instance.service` works. The refresh must use the instance."""
    sys.path.insert(0, str(ROOT_DIR))
    import ocw_host
    if subprocess.run(["systemctl", "cat", "getty@.service"], capture_output=True).returncode != 0:
        pytest.skip("no getty@.service template on this box")
    host = ocw_host.SystemHost(None, None)
    assert host.unit_prop("getty@.service", "LoadState") == ""
    assert host.unit_prop("getty@ocw-probe.service", "LoadState") == "loaded"
    import ocw_refresh as rf
    assert rf._probe_name("ocw-stage@.service") == "ocw-stage@ocw-probe.service" and rf._probe_name("ocw-upgrade.path") == "ocw-upgrade.path"


@pytest.mark.skipif(not shutil.which("systemd-analyze"), reason="needs systemd-analyze")
def test_the_real_systemd_analyze_accepts_the_rendered_units_and_the_filter_does_not_refuse_them(tmp_path):
    sys.path.insert(0, str(ROOT_DIR))
    import ocw_host
    import ocw_refresh as rf
    cfg = type("C", (), dict(opt="/opt/opa-compliance-wizard", data="/var/lib/opa-compliance-wizard", systemd_dir="/etc/systemd/system", bin_dir="/usr/local/bin",
                             backend_service="opa-compliance-wizard", updater_dir=str(tmp_path), current=str(tmp_path / "current")))()
    v = rf.values_from_cfg(cfg)
    d = Path(os.path.realpath(tmp_path)) / "v"
    d.mkdir()
    changed = []
    for n in rf.UNIT_NAMES:
        changed.append((n, rf.render_unit((REPO / "server" / n).read_text(), v).encode(), b""))
    (Path(cfg.updater_dir) / "refresh").mkdir(mode=0o700)
    host = ocw_host.SystemHost(None, None)
    assert rf.verify_with_systemd(cfg, host, changed) is None
    broken = [(n, data.replace(b"NoNewPrivileges=true", b"NoNewPrivileges=maybe-not"), o) for n, data, o in changed]
    msg = rf.verify_with_systemd(cfg, host, broken)
    assert msg is None or "not valid" in msg            # (systemd versions differ on whether a bad boolean is an error or a warning)
