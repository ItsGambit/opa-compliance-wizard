#!/usr/bin/env python3
"""Release soak check (5.58.2): runs the BUILT release's own server for a while under load on every GET route and fails when
open files, threads or memory grow past a budget. A leak (the 5.58.0/5.58.1 incident: ~500 leaked database connections in
9 hours) shows up here in minutes instead of in production.

    python tools/soak.py [--root DIR] [--seconds 600] [--threads 8]

--root is the folder holding the release's server/serve.py (default: this checkout; for a release, the extracted tarball).
The routes come from tests/test_http_authz_matrix.py (which another test pins to the router table, so a new route cannot be
missed). Exit code 0 = within budget, 1 = over budget (or the server died), 2 = could not run. Linux or macOS."""
import argparse
import importlib.util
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
MAX_FD_PEAK = 60        # the most open files at ANY sample above the count before the load (a leak that the garbage collector clears now and then still shows)
MAX_THREAD_PEAK = 40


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
fx.seal(env=env_id); fx.seal_okta(env=env_id)
print(env_id)
"""
MAP_PATHS = ["/api/environments/dev/access_map/expand?node=user:ou-alex&dir=out&via=user:ou-alex",
             "/api/environments/dev/access_map/expand?node=group:g-eng&dir=in&via=resource:s1&limit=100",
             "/api/environments/dev/access_map/paths?root=user:ou-alex&dir=out&detail=1&limit=500",
             "/api/environments/dev/access_map/find?root=user:ou-alex&dir=out&target=resource:s1",
             "/api/environments/dev/access_map/search?kind=user&q=al"]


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


def run(root, seconds=600, threads=8, out=print):
    paths = route_samples()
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
    proc = subprocess.Popen([sys.executable, str(Path(root) / "server" / "serve.py"), "--port", str(port), "--no-browser"],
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
        # the map must build in the background and then answer: a build that never finishes, or an index that is not saved, fails the soak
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
        if not built or not list(Path(tmp, "access-map-cache").glob("*.idx")):
            out("soak: FAIL, the Access map was not built and saved in the background")
            return 1
        start_files, start_threads, _ = _read_proc(proc.pid)
        stop = threading.Event()
        count = [0]

        def worker():
            rnd = random.Random()
            while not stop.is_set():
                try:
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
        warm_end = start + seconds * 0.2
        baseline = None
        samples = []
        while time.time() - start < seconds:
            time.sleep(min(10, max(0.5, seconds / 60)))
            if proc.poll() is not None:
                out(f"soak: FAIL, the server exited with code {proc.returncode}")
                return 1
            sample = _read_proc(proc.pid)
            samples.append(sample)
            if baseline is None and time.time() >= warm_end:
                baseline = sample
            out(f"soak: {int(time.time() - start):>4}s requests {count[0]:>7} files {sample[0]:>4} threads {sample[1]:>3} rss {sample[2]:.0f} MB")
        stop.set()
        time.sleep(1)
        end = _read_proc(proc.pid)
        baseline = baseline or samples[0]
        grown = (end[0] - baseline[0], end[1] - baseline[1], end[2] - baseline[2])
        out(f"soak: {count[0]} requests over {len(paths)} routes; growth since warm-up: files {grown[0]:+d} (max {MAX_FD_GROWTH}), "
            f"threads {grown[1]:+d} (max {MAX_THREAD_GROWTH}), memory {grown[2]:+.0f} MB (max {MAX_RSS_GROWTH_MB})")
        peak_files, peak_threads = max(s[0] for s in samples + [end]), max(s[1] for s in samples + [end])
        out(f"soak: peak open files {peak_files} (started at {start_files}, max +{MAX_FD_PEAK}), peak threads {peak_threads} (started at {start_threads}, max +{MAX_THREAD_PEAK})")
        if (grown[0] > MAX_FD_GROWTH or grown[1] > MAX_THREAD_GROWTH or grown[2] > MAX_RSS_GROWTH_MB
                or peak_files > start_files + MAX_FD_PEAK or peak_threads > start_threads + MAX_THREAD_PEAK):
            out("soak: FAIL, over budget. Do not release.")
            return 1
        out("soak: PASS")
        return 0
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
    args = parser.parse_args()
    sys.exit(run(args.root, args.seconds, args.threads))


if __name__ == "__main__":
    main()
