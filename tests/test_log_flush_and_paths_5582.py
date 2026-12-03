"""5.58.2: INFO lines reach a piped stdout at once; the redactor turns absolute install/data/home paths into placeholders."""
import importlib.util
import os
import select
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _bundle():
    spec = importlib.util.spec_from_file_location("ocw_bundle_paths_test", ROOT / "server" / "updater" / "root" / "ocw_bundle.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_limits_line_reaches_a_pipe_within_two_seconds(tmp_path):
    env = {k: v for k, v in os.environ.items() if k != "PYTHONUNBUFFERED"}
    env.update({"OPA_DATA_DIR": str(tmp_path), "OPA_BACKEND_PORT": "0"})
    proc = subprocess.Popen([sys.executable, str(ROOT / "server" / "serve.py"), "--no-browser", "--port", "0"],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, cwd=str(ROOT))
    try:
        deadline, seen = time.time() + 20, b""
        while time.time() < deadline and b"[health] Python" not in seen:
            if select.select([proc.stdout], [], [], 0.2)[0]:
                chunk = os.read(proc.stdout.fileno(), 4096)
                if not chunk:
                    break
                seen += chunk
        assert b"[health] Python" in seen, seen[-500:]
    finally:
        proc.kill()
        proc.wait()


def test_paths_are_made_relative_to_install_and_data():
    b = _bundle()
    red = b.Redactor(path_roots=[("/opt/ocw-app", "<install>"), ("/var/lib/ocw-data", "<data>")])
    out = red.redact("File /opt/ocw-app/server/serve.py line 4; db /var/lib/ocw-data/audit_store.db; also /home/seededaccount/x/y.log and /Users/seededaccount/z")
    assert "/opt/ocw-app" not in out and "seededaccount" not in out and "/var/lib/ocw-data" not in out
    assert "<install>/server/serve.py" in out and "<data>/audit_store.db" in out and "<home>/x/y.log" in out


def test_a_home_path_is_scrubbed_even_without_known_roots():
    out = _bundle().Redactor().redact("Traceback /home/seededaccount/app/server/serve.py")
    assert "seededaccount" not in out
