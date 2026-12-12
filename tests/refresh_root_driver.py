"""Run as ROOT by tests/test_updater_refresh_root_linux.py (through `sudo -n python3 -I`): real chown, O_NOFOLLOW, hard links and SIGKILL against a throwaway
tree. No systemd is touched: the host stand-in only answers the questions the refresh asks."""
import json
import os
import signal
import sys
import types

ROOT_DIR, args = sys.argv[1], json.loads(sys.argv[2])
sys.path.insert(0, ROOT_DIR)
import ocw_refresh as rf  # noqa: E402
import ocw_wrapper as ow  # noqa: E402


class Host:
    def __init__(self):
        self.reloads = 0

    def daemon_reload(self):
        self.reloads += 1
        return True

    def try_restart(self, unit):
        return True

    def unit_prop(self, unit, prop):
        return "loaded" if prop == "LoadState" else ""

    def unit_active(self, unit):
        return True

    def unit_enabled(self, unit):
        return True

    def analyze_verify(self, paths):
        return 127, ""


def cfg_for(base):
    return types.SimpleNamespace(opt=base + "/opt", data=base + "/data", systemd_dir=base + "/systemd", bin_dir=base + "/bin", artifacts=base + "/art",
                                 env_file=base + "/env", backend_service="opa-compliance-wizard", updater_dir=base + "/opt/updater",
                                 upgrade=base + "/data/upgrade", current=base + "/opt/current", faults=set(args.get("faults") or []))


cfg = cfg_for(args["base"])
op = args["op"]
out = {}
try:
    if op == "apply":
        ow.smoke = lambda path, **kw: {"ok": True}            # the real run of the command is checked elsewhere
        ok, code, msg = rf.apply_plan(cfg, Host())
        out = {"ok": ok, "code": code, "message": msg}
    elif op == "apply_then_kill":
        ow.smoke = lambda path, **kw: {"ok": True}

        def die(c, point):
            if c.faults and f"refresh_{point}" in c.faults:
                os.kill(os.getpid(), signal.SIGKILL)
        rf._fault = die
        rf.apply_plan(cfg, Host())
    elif op == "recover":
        out = {"result": rf.recover(cfg, Host())}
    elif op == "read_plain":
        data = rf.read_plain(args["path"])
        out = {"len": None if data is None else len(data)}
    elif op == "check_directory":
        rf.check_directory(args["path"])
        out = {"ok": True}
    elif op == "stat":
        st = os.lstat(args["path"])
        out = {"uid": st.st_uid, "gid": st.st_gid, "mode": st.st_mode & 0o7777}
except rf.RefreshError as exc:
    out = {"refused": exc.code, "message": exc.message}
print(json.dumps(out))
