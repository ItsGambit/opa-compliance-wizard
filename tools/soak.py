#!/usr/bin/env python3
"""Release soak check (5.58.2): runs the BUILT release's own server for a while under load on every GET route and fails when
open files, threads or memory grow past a budget. A leak (the 5.58.0/5.58.1 incident: ~500 leaked database connections in
9 hours) shows up here in minutes instead of in production.

    python tools/soak.py [--root DIR] [--seconds 600] [--threads 8] [--addon-package ocw-addon-NAME-X.Y.Z.tar.gz]

--root is the folder holding the release's server/serve.py (default: this checkout; for a release, the extracted tarball).
--addon-package (5.62.0) also installs that add-on package (signed for this run by a throwaway key, pinned only in the scratch release) next to the server, turns it on, and sends every method to every route
it registers (a release soaks twice: core alone, then core with the add-on on; the real signature is made after the soak passes).
The routes come from tests/test_http_authz_matrix.py (which another test pins to the router table, so a new route cannot be
missed). Exit code 0 = within budget, 1 = over budget (or the server died), 2 = could not run. Linux or macOS."""
import argparse
import importlib.util
import json
import os
import random
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SECRET = "soak-proxy-secret"
HEADERS = {"X-Nginx-Proxy-Secret": SECRET, "X-Auth-Sub": "00uSOAKADMIN", "X-Auth-Is-Admin": "true", "Cookie": "opa_wizard_session=soak"}
# Budget: growth between the end of warm-up and the end of the run.
MAX_FD_GROWTH = 20
MAX_THREAD_GROWTH = 5
MAX_RSS_GROWTH_MB = 64
WARMUP_SECONDS = 120    # 5.68.0 (tracker #193): a fixed length, so a longer run measures from the same point, not a later, higher one
BASELINE_SAMPLES = 3    # the baseline is the median of the first readings after the warm-up
LAST_SAMPLES = 5        # the memory verdict is the median of this many samples at the end, not one reading that a short spike can hit
MAX_FD_PEAK = 60        # the most open files at ANY sample above the count before the load (a leak that the garbage collector clears now and then still shows)
MAX_THREAD_PEAK = 40


def warmup_seconds(seconds):
    """How long to warm up: the fixed length, but never more than half of a short run."""
    return min(WARMUP_SECONDS, seconds * 0.5)


def median_rss(samples, count=LAST_SAMPLES):
    """The median resident size (MB) of the last `count` samples: a single spike at the end of the run does not decide the verdict."""
    tail = sorted(s[2] for s in samples[-count:])
    return tail[len(tail) // 2] if len(tail) % 2 else (tail[len(tail) // 2 - 1] + tail[len(tail) // 2]) / 2


def baseline_rss(samples, count=BASELINE_SAMPLES):
    """The warm-up baseline (MB): the median of the first `count` samples taken after the warm-up, so one odd reading does not set it either."""
    head = sorted(s[2] for s in samples[:count])
    return head[len(head) // 2] if len(head) % 2 else (head[len(head) // 2 - 1] + head[len(head) // 2]) / 2


def memory_growth(after_warmup, count=LAST_SAMPLES):
    """MB grown between the baseline and the end of the run: median of the last readings minus median of the first readings after warm-up."""
    return median_rss(after_warmup, count) - baseline_rss(after_warmup)


def judge(samples, after_warmup, end, baseline, start_files, start_threads, requests, routes, out=print, backup_5xx=0, backup_runs=None):
    """The verdict of a run: 0 = within budget, 1 = over budget. A run with no reading after the warm-up cannot say anything about growth, so it fails.
    A 5xx answer from a backup route fails it too (R2 M6), and so does a run in which the backup job never produced a file."""
    if backup_5xx:
        out(f"soak: FAIL, {backup_5xx} backup route answer(s) were 5xx. Do not release.")
        return 1
    if backup_runs is not None:
        out(f"soak: the backup job made {backup_runs} backup file(s) while the routes were requested")
        if backup_runs < 3:
            out("soak: FAIL, the backup job did not run during the soak. Do not release.")
            return 1
    if not after_warmup:
        out("soak: FAIL, no reading was taken after the warm-up, so growth cannot be judged. Run it longer (--seconds).")
        return 1
    baseline = baseline or samples[0]
    grown = (end[0] - baseline[0], end[1] - baseline[1], memory_growth(after_warmup + [end]))
    out(f"soak: {requests} requests over {routes} routes; growth since warm-up: files {grown[0]:+d} (max {MAX_FD_GROWTH}), "
        f"threads {grown[1]:+d} (max {MAX_THREAD_GROWTH}), memory {grown[2]:+.0f} MB, median of the last {LAST_SAMPLES} samples (max {MAX_RSS_GROWTH_MB})")
    peak_files, peak_threads = max(s[0] for s in samples + [end]), max(s[1] for s in samples + [end])
    out(f"soak: peak open files {peak_files} (started at {start_files}, max +{MAX_FD_PEAK}), peak threads {peak_threads} (started at {start_threads}, max +{MAX_THREAD_PEAK})")
    if (grown[0] > MAX_FD_GROWTH or grown[1] > MAX_THREAD_GROWTH or grown[2] > MAX_RSS_GROWTH_MB
            or peak_files > start_files + MAX_FD_PEAK or peak_threads > start_threads + MAX_THREAD_PEAK):
        out("soak: FAIL, over budget. Do not release.")
        return 1
    out("soak: PASS")
    return 0


# 5.72.0 (R2 M6): the backup job really runs during the soak. A fictional key is made here (its private half exists only in this process and is
# dropped when the seed ends), checked through the module's own check-file steps, and root's file is made in the soak's own folder. The server is
# started through BOOT, which (in this tool only, never in the server) trusts the soak user as "root" for that file and runs the job every few
# seconds on its own thread, so the job and the web routes run together under load.
BACKUP_SEED = """
import os, sys
repo, tmp = os.environ["SOAK_REPO"], os.environ["SOAK_TMP"]
sys.path.insert(0, repo); sys.path.insert(0, repo + "/server"); sys.path.insert(0, repo + "/server/updater/root")
import ocw_backupkeys as bk
from server import age_lite as al, backup
try:
    al.probe()
except Exception as exc:
    print("NO-ML-KEM " + type(exc).__name__); sys.exit(3)
upd, dest = tmp + "/upd", tmp + "/dest"
os.mkdir(upd, 0o755); os.chmod(upd, 0o755); os.mkdir(dest, 0o700)
actor = {"actor": "cli:soak", "actor_uid": os.getuid(), "loginuid": str(os.getuid())}
store = bk.Store(upd, owner=None)
seed = os.urandom(32)
store.add_key(al.recipient_from_seed(seed), "Soak key", actor)
store.set_destination(dest, actor, os.getuid(), strict=False)  # the soak folder sits under a temp dir (/tmp or a build box home): the grant rules are tested elsewhere
store.set_keep(7, actor)
ctx = backup.Ctx(tmp, tmp + "/audit_store.db", tmp + "/audit_log.jsonl", keyring_dir=tmp + "/keyrings", updater_dir=upd, root_uid=os.getuid(), from_dir=tmp,
                 audit=lambda *a, **k: None, notify=lambda *a, **k: None, busy=lambda: None, version="soak", env={"KEYRING_UNLOCK_PASSWORD": "soak-" + "0" * 20})
b = backup.Backups(ctx)
fp = al.fingerprint(al.recipient_from_seed(seed))
name, data = b.make_challenge(fp)
b.confirm_key(fp, al.decrypt_bytes(data, [seed], strict=True).decode().strip())
print("checked")
"""
BOOT = """
import os, runpy, sys, threading, time
root = sys.argv[1]
sys.path.insert(0, root); sys.path.insert(0, root + "/server")
from server import backup, backup_keys
backup.TRUSTED_ROOT_UID = os.getuid()
_load = backup_keys.load
backup_keys.load = lambda *a, **kw: _load(*a, **dict(kw, from_dir=os.environ["SOAK_FROM_DIR"]))
def _job():
    time.sleep(8)
    while True:
        try:
            res = sys.modules["__main__"]._backups().run_backup("manual")
            if not res.get("ok"):
                open(os.environ["SOAK_FROM_DIR"] + "/job.log", "a").write("refused: %r\\n" % (res,))
        except BaseException:
            import traceback
            open(os.environ["SOAK_FROM_DIR"] + "/job.log", "a").write(traceback.format_exc())
        time.sleep(float(os.environ.get("SOAK_JOB_EVERY", "6")))
threading.Thread(target=_job, daemon=True).start()
sys.argv = [os.path.join(root, "server", "serve.py")] + sys.argv[2:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""


def route_samples():
    spec = importlib.util.spec_from_file_location("_matrix", REPO / "tests" / "test_http_authz_matrix.py")
    sys.path.insert(0, str(REPO))
    sys.path.insert(0, str(REPO / "tests"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return sorted({r.sample for r in module.ROUTES.values() if r.method == "GET"})


SEED = """
import os, sys
sys.path.insert(0, os.environ["SOAK_REPO"]); sys.path.insert(0, os.environ["SOAK_REPO"] + "/tests")
import create_secret_folders as engine
import audit_store
engine.keyring_set = lambda *a, **k: None
engine.keyring_get = lambda *a, **k: None
audit_store.run_migrations()
_, env_id = engine.upsert_environment("dev", {"base_domain": "a.example.com", "team_name": "t", "key_id": "k", "key_secret": "s", "okta_url": "https://a.example.com", "okta_api_token": "tok"}, owner=os.environ["SOAK_OWNER"])
import access_map_fixture as fx
fx.seal(env=env_id, scan=fx.hier_model()); fx.seal_okta(env=env_id)
print(env_id)
"""
MAP_PATHS = ["/api/environments/dev/access_map/expand?node=user:ou-alex&dir=out&via=user:ou-alex",
             "/api/environments/dev/access_map/expand?node=group:g-eng&dir=in&via=resource:s1&limit=100",
             "/api/environments/dev/access_map/paths?root=user:ou-alex&dir=out&detail=1&limit=500",
             "/api/environments/dev/access_map/find?root=user:ou-alex&dir=out&target=resource:s1",
             "/api/environments/dev/access_map/search?kind=user&q=al",
             # 5.62.2: resource group and project starts, and past dates (each date is a map of its own; the cache keeps the last two)
             "/api/environments/dev/access_map/search?kind=project&q=data",
             "/api/environments/dev/access_map/expand?node=resource:rg1&dir=out&via=resource:rg1",
             "/api/environments/dev/access_map/expand?node=resource:pr1&dir=in&via=resource:pr1",
             "/api/environments/dev/access_map/paths?root=resource:rg1&dir=in&detail=1&limit=500",
             "/api/environments/dev/access_map/expand?node=user:ou-alex&dir=out&via=user:ou-alex&as_of=2026-11-01",
             "/api/environments/dev/access_map/expand?node=user:ou-alex&dir=out&via=user:ou-alex&as_of=2026-11-02",
             "/api/environments/dev/access_map/expand?node=user:ou-alex&dir=out&via=user:ou-alex&as_of=2026-11-03",
             "/api/environments/dev/access_map/expand?node=user:ou-alex&dir=out&via=user:ou-alex&as_of=2099-01-01"]


def _read_proc(pid):
    """(open files, threads, rss MB) of a process, from /proc (Linux) or lsof and ps (macOS)."""
    if os.path.isdir(f"/proc/{pid}/fd"):
        fds = len(os.listdir(f"/proc/{pid}/fd"))
        status = Path(f"/proc/{pid}/status").read_text()
        threads = int(next(l for l in status.splitlines() if l.startswith("Threads:")).split()[1])
        rss = int(next(l for l in status.splitlines() if l.startswith("VmRSS:")).split()[1]) / 1024
        return fds, threads, rss
    fds = max(0, len(subprocess.run(["lsof", "-p", str(pid)], capture_output=True, text=True).stdout.splitlines()) - 1)
    threads = max(0, len(subprocess.run(["ps", "-M", "-p", str(pid)], capture_output=True, text=True).stdout.splitlines()) - 1)
    rss = int(subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True).stdout.strip() or 0) / 1024
    return fds, threads, rss


# 5.72.0: the encrypted-backup routes. The soak server has no root key file, so every answer is a refusal or a step-up request: that is the guards
# and the rate limits working under load (a 4xx or 202 is a pass; the point is that no file, thread or memory is left behind).
BACKUP_PATHS = ["/api/backups/status"]
BACKUP_SHARE = 0.08          # the backup routes have their own share of the mix, so the earlier routes are requested as before
BACKUP_REQUESTS = [("POST", "/api/backups/challenge", {"fingerprint": "a" * 64}),
                   ("POST", "/api/backups/confirm_key", {"fingerprint": "a" * 64, "code": "AAAAA-AAAAA"}),
                   ("POST", "/api/backups/real_check", {"name": "ocw-backup-20260101T000000Z.tar.gz.age", "fingerprint": "a" * 64, "code": "AAAAA-AAAAA", "variant": "full"}),
                   ("POST", "/api/backups/settings", {"kind": "restore_test", "date": "2026-01-01"}),
                   ("POST", "/api/backups/settings", {"kind": "keep_raise", "keep": 30}),
                   ("POST", "/api/backups/settings", {"kind": "notice", "channel": "webhook", "on": False}),
                   ("POST", "/api/backups/settings", {"kind": "schedule", "on": True})]


def addon_requests(package):
    """[(method, path, body)] the add-on says it should be soaked with, read from its own package (never imported by the server)."""
    import tarfile
    with tempfile.TemporaryDirectory(prefix="opa-soak-addon-") as d:
        with tarfile.open(package, "r:gz") as tar:
            member = next(m for m in tar if m.name.endswith("/soak_requests.py"))
            if not member.isreg() or member.size > 100_000 or ".." in member.name or member.name.startswith("/"):
                raise SystemExit("soak: the add-on package's soak_requests.py is not a plain small file")
            (Path(d) / "soak_requests.py").write_bytes(tar.extractfile(member).read())
        spec = importlib.util.spec_from_file_location("_soak_requests", Path(d) / "soak_requests.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return list(mod.REQUESTS)


def _throwaway_signed_copy(package, root, scratch):
    """The soak runs BEFORE the release is signed, so the package it is given has no signature yet. This makes a copy signed by a key
    that exists only for this run, and pins that key in the scratch copy of the release it soaks (never in a checkout). The package's
    bytes, and the verifier and loader that check it, are the real ones; only whose key signs it differs."""
    sys.path.insert(0, str(REPO))
    sys.path.insert(0, str(REPO / "tools"))
    import json as _json
    import tarfile
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    import signing_backends as sb
    from server.updater import minisign
    key = Ed25519PrivateKey.generate()
    spki = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    entry = sb.ed25519_entry_from_spki(spki, "5.0.0")

    class _Local(sb.RawSignerBackend):
        key_id = entry["key_id"]

        def sign_raw(self, message):
            return key.sign(message)

    keys_file = Path(root) / "server" / "release_keys.json"
    kl = _json.loads(keys_file.read_text(encoding="utf-8"))
    kl["keys"].append(entry)
    keys_file.write_text(_json.dumps(kl), encoding="utf-8")
    src = Path(package)
    copy = Path(scratch) / src.name
    copy.write_bytes(src.read_bytes())
    with tarfile.open(copy, "r:gz") as tar:
        manifest = _json.loads(tar.extractfile("manifest.json").read())
    _prehash, sha256, _ = minisign.hash_file(copy)
    comment = (f"file={copy.name} version={manifest['version']} sha256={sha256} addon={manifest['addon']} core={manifest['core_version']}"
               + (f" timestamp={manifest['built_at']}" if manifest.get("built_at") else ""))
    _Local().sign_file(copy, comment, str(copy) + ".minisig")
    return copy


def install_addon(root, package, addons_dir, data_dir):
    """Install and turn on the package the way an administrator would, with the release's own code (so its verifier and its key list
    are what is tested): returns None, or a message when it did not work."""
    if Path(root).resolve() == REPO.resolve():
        return "refusing to pin a throwaway key in a checkout: soak a built release (release.py soak) instead"
    with tempfile.TemporaryDirectory(prefix="opa-soak-sign-") as scratch:
        try:
            pkg = _throwaway_signed_copy(package, root, scratch)
        except Exception as exc:  # noqa: BLE001
            return f"could not sign the package for this run: {exc}"
        code = (
            "import sys, os\n"
            "sys.path.insert(0, os.getcwd())\n"
            "import create_secret_folders as engine\n"
            "from server.updater import addon_install, keys\n"
            "tar, sig, name, root = sys.argv[1:5]\n"
            "info = addon_install.install(tar, sig, name, engine.SCRIPT_VERSION, root, keys.effective_key_list())\n"
            "import addons\n"
            "addons.enable(name, actor='soak')\n"
            "print('installed', info.version)\n"
        )
        proc = subprocess.run([sys.executable, "-c", code, str(pkg), str(pkg) + ".minisig", "folder-builder", str(addons_dir)], cwd=str(root),
                              env=dict(os.environ, OPA_WIZARD_SKIP_DOTENV="1", OPA_DATA_DIR=str(data_dir), OCW_ADDONS_DIR=str(addons_dir), OCW_SOAK="1",
                                       PYTHONDONTWRITEBYTECODE="1"),
                              capture_output=True, text=True)
    return None if proc.returncode == 0 else (proc.stderr or proc.stdout)[-400:]


def run(root, seconds=600, threads=8, out=print, addon_package=None):
    paths = route_samples()
    extra = []
    tmp = tempfile.mkdtemp(prefix="opa-soak-")
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    env = dict(os.environ, OPA_WIZARD_SKIP_DOTENV="1", OPA_AUDIT_DB_PATH=tmp + "/audit_store.db", HOME=tmp, OPA_DATA_DIR=tmp,
               DEPLOYMENT_MODE="hosted", NGINX_PROXY_SECRET=SECRET, PYTHONDONTWRITEBYTECODE="1")
    # 5.62.0: a seeded environment with a sealed OPA state and an Okta push, so the Access map routes build, save and serve a real index under load
    seeded = subprocess.run([sys.executable, "-c", SEED], env=dict(env, SOAK_REPO=str(REPO), SOAK_OWNER="00uSOAKADMIN"), cwd=str(REPO), capture_output=True, text=True)
    if seeded.returncode != 0:
        out("soak: could not seed the Access map data: " + seeded.stderr.strip()[-300:])
        return 2
    paths = paths + MAP_PATHS
    backup_mix = [("GET", p, None) for p in BACKUP_PATHS] + list(BACKUP_REQUESTS)
    extra = []
    (Path(tmp) / "keyrings").mkdir(mode=0o700)
    (Path(tmp) / "keyrings" / "login.keyring").write_bytes(b"GnomeKeyring\n\r\x00\n" + b"soak" * 64)
    seeded = subprocess.run([sys.executable, "-c", BACKUP_SEED], env=dict(env, SOAK_REPO=str(REPO), SOAK_TMP=tmp), cwd=str(REPO), capture_output=True, text=True)
    if seeded.returncode != 0:
        out("soak: could not make the fictional backup key: " + (seeded.stdout.strip() + " " + seeded.stderr.strip())[-300:])
        return 2
    env.update(OCW_UPDATER_DIR=tmp + "/upd", SOAK_FROM_DIR=tmp)
    if addon_package:
        extra = extra + addon_requests(addon_package)
        problem = install_addon(root, addon_package, Path(tmp) / "addons", tmp)
        if problem:
            out("soak: could not install the add-on package: " + problem)
            return 2
        env["OCW_ADDONS_DIR"] = str(Path(tmp) / "addons")
        env["OCW_SOAK"] = "1"
    proc = subprocess.Popen([sys.executable, "-c", BOOT, str(root), "--port", str(port), "--no-browser"],
                            env=env, cwd=str(root), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(150):
            try:
                urllib.request.urlopen(base + "/api/version", timeout=2).read()
                break
            except Exception:
                if proc.poll() is not None:
                    out("soak: the server did not start")
                    return 2
                time.sleep(0.2)
        # the map must build in the background and then answer: a build that never finishes fails the soak
        built = False
        for _ in range(300):
            try:
                body = urllib.request.urlopen(urllib.request.Request(base + MAP_PATHS[0], headers=HEADERS), timeout=15).read()
                if b'"state": "ok"' in body or b'"state":"ok"' in body:
                    built = True
                    break
            except Exception:
                pass
            time.sleep(0.2)
        if not built:
            out("soak: FAIL, the Access map was not built in the background")
            return 1
        start_files, start_threads, _ = _read_proc(proc.pid)
        stop = threading.Event()
        count = [0]
        five_xx = [0]

        def worker():
            rnd = random.Random()
            while not stop.is_set():
                try:
                    if rnd.random() < BACKUP_SHARE:           # R2 M6: the backup routes, a share of their own
                        method, path, body = rnd.choice(backup_mix)
                        data = json.dumps(body).encode() if body is not None else None
                        try:
                            urllib.request.urlopen(urllib.request.Request(base + path, data=data, method=method,
                                                                          headers={**HEADERS, "Content-Type": "application/json"}), timeout=15).read()
                        except urllib.error.HTTPError as exc:
                            if exc.code >= 500:
                                five_xx[0] += 1                # a refusal (4xx) or a step-up request (202) is a pass; a 5xx is a failure
                    elif extra and rnd.random() < 0.4:      # the add-on's routes, every method (a 4xx answer is a pass: it is the guards working)
                        method, path, body = rnd.choice(extra)
                        data = json.dumps(body).encode() if body is not None else None
                        urllib.request.urlopen(urllib.request.Request(base + path, data=data, method=method,
                                                                      headers={**HEADERS, "Content-Type": "application/json"}), timeout=15).read()
                    else:
                        urllib.request.urlopen(urllib.request.Request(base + rnd.choice(paths), headers=HEADERS), timeout=15).read()
                except urllib.error.HTTPError:
                    pass
                except Exception:
                    if proc.poll() is not None:
                        return
                count[0] += 1

        pool = [threading.Thread(target=worker, daemon=True) for _ in range(threads)]
        for t in pool:
            t.start()
        start = time.time()
        warm_end = start + warmup_seconds(seconds)
        baseline = None
        samples = []
        after_warmup = []
        while time.time() - start < seconds:
            time.sleep(min(10, max(0.5, seconds / 60)))
            if proc.poll() is not None:
                out(f"soak: FAIL, the server exited with code {proc.returncode}")
                return 1
            sample = _read_proc(proc.pid)
            samples.append(sample)
            if time.time() >= warm_end:
                after_warmup.append(sample)
                if baseline is None:
                    baseline = sample
            out(f"soak: {int(time.time() - start):>4}s requests {count[0]:>7} files {sample[0]:>4} threads {sample[1]:>3} rss {sample[2]:.0f} MB")
        stop.set()
        time.sleep(1)
        end = _read_proc(proc.pid)
        made = len([f for f in os.listdir(tmp + "/dest") if f.endswith(".tar.gz.age")]) if os.path.isdir(tmp + "/dest") else 0
        pruned = (Path(tmp) / "dest" / "backups-index.json")
        runs = made
        try:
            runs = max(made, len(json.loads(pruned.read_text()).get("backups", [])))
        except (OSError, ValueError):
            pass
        if runs < 3 and (Path(tmp) / "job.log").exists():
            out("soak: the backup job said: " + (Path(tmp) / "job.log").read_text()[-600:])
        return judge(samples, after_warmup, end, baseline, start_files, start_threads, count[0], len(paths), out, backup_5xx=five_xx[0], backup_runs=runs)
    finally:
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--root", default=str(REPO))
    parser.add_argument("--seconds", type=int, default=600)
    parser.add_argument("--threads", type=int, default=8)
    parser.add_argument("--addon-package", help="a signed add-on package to install and turn on for this run (5.62.0)")
    args = parser.parse_args()
    sys.exit(run(args.root, args.seconds, args.threads, addon_package=args.addon_package))


if __name__ == "__main__":
    main()
