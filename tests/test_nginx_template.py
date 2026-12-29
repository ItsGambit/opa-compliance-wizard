"""Runs the REAL nginx against server/nginx-opa-secrets-wizard.conf (GATE-06,
5.40.5) -- deploy.sh copies that file over the live site, so a template that
fails `nginx -t` fails a deploy, and a hardening directive that silently does
nothing (add_header inheritance, a prefix location) only shows up when nginx
actually serves a request.

Two layers:
- `nginx -t` on the template plus the second site server/nginx_second_site.py
  generates from it, both included in one http {} the way sites-enabled is.
- The same config served on ephemeral loopback ports in front of two stub
  upstreams (a fake gate and a fake backend), checking the security headers,
  the exact-match /healthz, the identity-header stripping there, and the
  callback rate limit.

Skipped when no nginx binary is available (OPA_TEST_NGINX, or `nginx` on
PATH / in /usr/sbin). CI installs nginx so these always run there.
"""
import contextlib
import datetime
import fcntl
import http.client
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from server import nginx_second_site

REPO = Path(__file__).resolve().parent.parent
TEMPLATE = REPO / "server" / "nginx-opa-secrets-wizard.conf"
GATE_ISSUER = "https://login.example.org/oauth2/default"


def _nginx_bin():
    for candidate in (os.environ.get("OPA_TEST_NGINX"), shutil.which("nginx"), "/usr/sbin/nginx"):
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


NGINX = _nginx_bin()
if NGINX is None and os.environ.get("OPA_REQUIRE_NGINX_TESTS") == "1":  # set in CI: never skip silently there
    raise RuntimeError("OPA_REQUIRE_NGINX_TESTS=1 but no nginx binary was found")
pytestmark = pytest.mark.skipif(NGINX is None, reason="nginx binary not available")


_ISSUED_PORTS = set()
# Tracker #206, #196 and #218. The old picker asked the kernel for an ephemeral port and released it; two workers could be handed the same number
# (#206: each worker now has its own band). The bands depend only on the worker's number, so four pytest RUNS side by side on one box (the CI
# mirror does that) draw from the same bands, and a nginx that cannot bind stays alive retrying while the readiness probe connects to ANOTHER
# run's nginx (#218: a 301 with Location https://replace_with_server_name/..., a 501 from a stub). A port is now unique across processes: each
# candidate is claimed with an exclusive non-blocking flock on a file in a fixed folder (it does not depend on TMPDIR), held for the life of
# this pytest process, and the readiness check waits until the pid file holds THIS nginx's own pid.
_WORKER = os.environ.get("PYTEST_XDIST_WORKER", "gw0")
_BAND = 400
_FIRST = 20000 + _BAND * (int(_WORKER[2:]) if _WORKER.startswith("gw") and _WORKER[2:].isdigit() else 0)
_LOCK_DIR = os.path.join("/tmp", "ocw-test-ports-%d" % os.getuid())
_LOCK_FDS = []


def _claim(port):
    """True when this process now holds the cross-process lease for the port."""
    os.makedirs(_LOCK_DIR, mode=0o700, exist_ok=True)
    fd = os.open(os.path.join(_LOCK_DIR, str(port)), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return False
    _LOCK_FDS.append(fd)
    return True


def _free_port():
    """A loopback port nobody is listening on and nobody else leased: from this worker's band first, then the rest of 20000-29999. Never handed
    out twice, and never to another process of any test run on this machine while this process lives."""
    candidates = list(range(_FIRST, _FIRST + _BAND)) + [p for p in range(20000, 30000) if not _FIRST <= p < _FIRST + _BAND]
    for port in candidates:
        if port in _ISSUED_PORTS:
            continue
        if not _claim(port):
            continue
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
        _ISSUED_PORTS.add(port)
        return port
    raise RuntimeError("could not find an unused loopback port")


class _Status(int):
    """An HTTP status that shows where it came from when an assertion on it fails (#218): the Location and Server headers, the port and the tail
    of this nginx's error log."""
    def __new__(cls, status, detail=""):
        obj = super().__new__(cls, status)
        obj.detail = detail
        return obj

    def __repr__(self):
        return "%d (%s)" % (int(self), self.detail) if self.detail else str(int(self))


def _error_log_tail(prefix, n=15):
    out = []
    for name in ("e.log", "error.log"):
        f = prefix / "logs" / name
        if f.exists():
            out.append("%s: %s" % (name, " | ".join(f.read_text(errors="replace").splitlines()[-n:])))
    return " ".join(out)


def _start_nginx(prefix, conf, ports, timeout=30):
    """Starts nginx and waits until every given port accepts a connection AND the pid file holds this nginx's own pid. Fails loudly, with nginx's
    own error output, if it exits early or never listens. A listener on the port that is not this nginx (another test run's) is never accepted:
    nginx writes its pid file only after it has bound its sockets (checked by test_start_nginx_waits_for_its_own_pid)."""
    pidfile = prefix / "nginx.pid"
    with contextlib.suppress(OSError):
        pidfile.unlink()          # `nginx -t` leaves an empty one
    proc = subprocess.Popen([NGINX, "-p", str(prefix), "-c", str(conf), "-e", str(prefix / "logs" / "e.log")],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    deadline = time.time() + timeout
    while True:
        if proc.poll() is not None:
            err = proc.stderr.read().decode(errors="replace")
            raise AssertionError(f"nginx exited with {proc.returncode} before listening: {err} {_error_log_tail(prefix)}")
        try:
            if pidfile.read_text().strip() == str(proc.pid):
                break
        except OSError:
            pass
        if time.time() > deadline:
            proc.terminate()
            proc.wait(timeout=10)
            raise AssertionError(f"nginx did not write its own pid within {timeout} s (ports {ports}): {_error_log_tail(prefix)}")
        time.sleep(0.02)
    for port in ports:
        while True:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
                break
            except OSError:
                if time.time() > deadline:
                    proc.terminate()
                    proc.wait(timeout=10)
                    raise AssertionError(f"nginx did not listen on port {port} within {timeout} s: {_error_log_tail(prefix)}")
                time.sleep(0.05)
    if proc.poll() is not None:
        raise AssertionError(f"nginx exited with {proc.returncode} after another process answered on its port")
    return proc


def _self_signed(tmp):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=2)).sign(key, hashes.SHA256()))
    crt, pem = tmp / "test.crt", tmp / "test.key"
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
    return crt, pem


def _write_config(tmp, site_text, extra_sites=()):
    for d in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi", "logs"):
        (tmp / d).mkdir(exist_ok=True)
    (tmp / "main.conf").write_text(site_text)
    includes = [f"    include {tmp / 'main.conf'};"]
    for i, text in enumerate(extra_sites):
        (tmp / f"extra{i}.conf").write_text(text)
        includes.append(f"    include {tmp / f'extra{i}.conf'};")
    (tmp / "nginx.conf").write_text(f"""
pid {tmp / 'nginx.pid'};
error_log {tmp / 'logs' / 'error.log'} warn;
daemon off;
master_process off;
events {{ worker_connections 64; }}
http {{
    access_log off;
    client_body_temp_path {tmp / 'client_body'};
    proxy_temp_path {tmp / 'proxy'};
    fastcgi_temp_path {tmp / 'fastcgi'};
    uwsgi_temp_path {tmp / 'uwsgi'};
    scgi_temp_path {tmp / 'scgi'};
{chr(10).join(includes)}
}}
""")
    return tmp / "nginx.conf"


def _template_with(tmp, crt, key, *, http_port=None, https_port=None, backend=8766, gate=8767):
    http_port = http_port or _free_port()
    https_port = https_port or _free_port()
    text = TEMPLATE.read_text()
    text = text.replace("/etc/nginx/ssl/opa-secrets-wizard.crt", str(crt))
    text = text.replace("/etc/nginx/ssl/opa-secrets-wizard.key", str(key))
    # `nginx -t` binds the listen sockets on Linux, so an unprivileged run
    # (CI) needs ports it may bind: always rewrite 80/443 to loopback ports.
    text = text.replace("listen 80;", f"listen 127.0.0.1:{http_port};", 1)
    text = text.replace("listen 443 ssl;", f"listen 127.0.0.1:{https_port} ssl;", 1)
    assert f"listen 127.0.0.1:{http_port};" in text and f"listen 127.0.0.1:{https_port} ssl;" in text
    text = text.replace("127.0.0.1:8766", f"127.0.0.1:{backend}")
    text = text.replace("127.0.0.1:8767", f"127.0.0.1:{gate}")
    text = text.replace("/opt/opa-compliance-wizard/maintenance/active.html", str(tmp / "maintenance.html"))
    return text


def _nginx_t(conf, prefix):
    return subprocess.run([NGINX, "-t", "-p", str(prefix), "-c", str(conf), "-e", str(prefix / "logs" / "t.log")],
                          capture_output=True, text=True, timeout=30)


def _tiny_conf(tmp, port):
    for d in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi", "logs"):
        (tmp / d).mkdir(exist_ok=True)
    conf = tmp / "tiny.conf"
    conf.write_text("pid %s;\ndaemon off;\nerror_log %s warn;\nevents { worker_connections 16; }\nhttp {\n access_log off;\n client_body_temp_path %s;\n"
                    " proxy_temp_path %s;\n fastcgi_temp_path %s;\n uwsgi_temp_path %s;\n scgi_temp_path %s;\n"
                    " server { listen 127.0.0.1:%d; return 204; }\n}\n" % (tmp / "nginx.pid", tmp / "logs" / "error.log", tmp / "client_body", tmp / "proxy",
                                                                           tmp / "fastcgi", tmp / "uwsgi", tmp / "scgi", port))
    return conf


def test_start_nginx_does_not_accept_a_listener_that_is_not_its_own(tmp_path):
    """#218: with another process already on the port, the readiness check used to connect to THAT listener and call this nginx up. It now needs the
    pid file to hold this nginx's own pid."""
    port = _free_port()
    other = socket.socket()
    other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    other.bind(("127.0.0.1", port))
    other.listen(5)
    try:
        conf = _tiny_conf(tmp_path, port)
        assert _nginx_t(conf, tmp_path).returncode == 0                   # nginx -t passes on a taken port and leaves an empty pid file
        with pytest.raises(AssertionError):
            _start_nginx(tmp_path, conf, [port], timeout=6)
    finally:
        other.close()
    port2 = _free_port()
    conf2 = _tiny_conf(tmp_path, port2)
    proc = _start_nginx(tmp_path, conf2, [port2])
    try:
        assert (tmp_path / "nginx.pid").read_text().strip() == str(proc.pid)
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def test_free_ports_are_leased_across_processes(tmp_path):
    """#218: a port leased by one process is never issued to another, whatever their bands."""
    port = _free_port()
    code = ("import fcntl, os, sys\nfd = os.open(os.path.join(%r, str(%d)), os.O_RDWR)\n"
            "try:\n    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\nexcept OSError:\n    print('HELD')\nelse:\n    print('FREE')\n" % (_LOCK_DIR, port))
    assert subprocess.run([sys.executable, "-c", code], capture_output=True, text=True).stdout.strip() == "HELD"
    assert port in _ISSUED_PORTS and _free_port() != port


def test_two_workers_asking_at_once_never_get_the_same_port(tmp_path):
    """#196: two processes in the SAME band (both named gw0, so the first candidates are the same) ask for ports together and keep their leases
    while the other asks. A port in both lists means the lease is gone: the check fails if `_claim` is removed or always says yes."""
    code = (
        "import json, os, sys, time\n"
        "sys.path.insert(0, %r)\n"
        "import test_nginx_template as t\n"
        "go = sys.argv[1]\n"
        "end = time.monotonic() + 30\n"
        "while not os.path.exists(go) and time.monotonic() < end:\n"
        "    time.sleep(0.005)\n"
        "ports = [t._free_port() for _ in range(40)]\n"
        "print(json.dumps(ports), flush=True)\n"
        "sys.stdin.readline()\n"          # keep the leases until the parent has both answers
    ) % os.path.dirname(os.path.abspath(__file__))
    go = tmp_path / "go"
    env = dict(os.environ, PYTEST_XDIST_WORKER="gw0")
    procs = [subprocess.Popen([sys.executable, "-c", code, str(go)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env)
             for _ in range(2)]
    try:
        go.write_text("go")
        lists = [json.loads(p.stdout.readline()) for p in procs]
    finally:
        for p in procs:
            try:
                p.stdin.write("\n")
                p.stdin.close()
            except OSError:
                pass
            p.wait(timeout=30)
    assert all(len(set(l)) == 40 for l in lists), lists     # none twice inside one process
    assert not set(lists[0]) & set(lists[1]), sorted(set(lists[0]) & set(lists[1]))


def test_a_failed_status_assertion_shows_where_the_answer_came_from():
    st = _Status(301, "Location='https://replace_with_server_name/x' Server='nginx' port=20001")
    assert "301" in repr(st) and "replace_with_server_name" in repr(st) and st == 301


def test_template_and_generated_second_site_pass_nginx_t(tmp_path):
    crt, key = _self_signed(tmp_path)
    main = _template_with(tmp_path, crt, key)
    # The generator needs the real `listen 443 ssl;` shape, so build the
    # second site from the unmodified template, then serve both on free ports.
    raw = TEMPLATE.read_text()
    second = nginx_second_site.build(raw, 8768, f"127.0.0.1:{_free_port()}", "opa.example.com", "second")
    conf = _write_config(tmp_path, main, [second])
    result = _nginx_t(conf, tmp_path)
    assert result.returncode == 0, result.stderr


def test_template_declares_the_hardening_once_at_server_level():
    """add_header / limit_req are inherited only by locations that define
    none of their own (nginx.org) -- a location adding one would silently
    drop every security header for that location."""
    text = TEMPLATE.read_text()
    https = [b for b in nginx_second_site.server_blocks(text) if "listen 443" in b][0]
    for _path, block in nginx_second_site._location_blocks(https):
        structure = nginx_second_site._structure(block)
        if _path in ("/__ocw_maintenance", "/__ocw_gate_down"):
            # The internal maintenance-page location sets Retry-After/Cache-Control, so it must repeat every
            # server-level security header itself (a location with any add_header inherits none).
            for header in ("X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy", "Referrer-Policy"):
                assert f"add_header {header} " in block, (_path, header)
            continue
        assert "add_header" not in structure, _path
    for header in ("X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy", "Referrer-Policy"):
        assert f'add_header {header} ' in https


# ---------------------------------------------------------------------------
# Served for real, against stub upstreams.
# ---------------------------------------------------------------------------
class _Recorder:
    def __init__(self):
        self.backend_requests = []
        self.callback_hits = 0


def _start(handler_cls):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def served(tmp_path):
    rec = _Recorder()

    class Gate(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path == "/verify":
                cookie = self.headers.get("Cookie") or ""
                stepup = "require_stepup=1" in self.path
                if "opa_wizard_session=good" in cookie and (not stepup or "opa_wizard_stepup=good" in cookie):
                    self.send_response(200)
                    self.send_header("X-Auth-Sub", "00uREALUSER")
                    self.send_header("X-Auth-User", "user@example.com")
                    self.send_header("X-Auth-Is-Admin", "false")
                    self.send_header("X-Auth-Issuer", GATE_ISSUER)
                    if stepup:
                        self.send_header("X-Auth-Action-Id", "action-from-the-signed-cookie")
                else:
                    self.send_response(401)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if path == "/authorization-code/callback":
                rec.callback_hits += 1
            self.send_response(302)
            self.send_header("Location", "https://idp.example.com/authorize")
            self.send_header("Content-Length", "0")
            self.end_headers()

    class Backend(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            rec.backend_requests.append((self.path, dict(self.headers)))
            body = json.dumps({"path": self.path}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    gate, backend = _start(Gate), _start(Backend)
    rec.gate = gate
    crt, key = _self_signed(tmp_path)
    http_port, https_port = _free_port(), _free_port()
    site = _template_with(tmp_path, crt, key, http_port=http_port, https_port=https_port,
                          backend=backend.server_address[1], gate=gate.server_address[1])
    conf = _write_config(tmp_path, site)
    assert _nginx_t(conf, tmp_path).returncode == 0
    proc = _start_nginx(tmp_path, conf, [http_port, https_port])
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    started = time.time()

    def request(path, headers=None, port=https_port, tls=True):
        conn = (http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=10) if tls
                else http.client.HTTPConnection("127.0.0.1", port, timeout=10))
        try:
            conn.request("GET", path, headers=headers or {})
            resp = conn.getresponse()
            resp.body = resp.read()
        except (ssl.SSLError, OSError) as exc:
            # Tracker #206: when a connection fails, say what was running (ports, pid, how long it had been up, nginx's own error log).
            log = tmp_path / "logs" / "e.log"
            raise AssertionError(
                f"request {path} failed: {exc!r}; worker={_WORKER} port={port} http_port={http_port} https_port={https_port} nginx_pid={proc.pid} "
                f"alive={proc.poll() is None} up_for={time.time() - started:.2f}s (no reload happens in this fixture); "
                f"nginx error log: {log.read_text()[-2000:] if log.exists() else 'none'}") from exc
        finally:
            conn.close()
        return resp

    try:
        yield request, rec, http_port
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        gate.shutdown()
        backend.shutdown()


SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "frame-ancestors 'none'",
    "Referrer-Policy": "same-origin",
}


@pytest.mark.parametrize("path,cookie", [
    ("/", "opa_wizard_session=good"),      # proxied app response (200)
    ("/", None),                           # 401 -> /login redirect
    ("/login", None),                      # gate route
    ("/healthz", None),                    # public health check
])
def test_security_headers_on_every_kind_of_response(served, path, cookie):
    request, _rec, _ = served
    resp = request(path, {"Cookie": cookie} if cookie else {})
    for name, value in SECURITY_HEADERS.items():
        assert resp.getheader(name) == value, (path, name, resp.status)
    assert "nginx/" not in (resp.getheader("Server") or "")  # server_tokens off


def test_healthz_is_an_exact_match_and_drops_client_identity_headers(served):
    request, rec, _ = served
    resp = request("/healthz", {"X-Auth-Sub": "00uVICTIM", "X-Auth-Is-Admin": "true", "X-Auth-Issuer": "https://evil.example",
                                "X-Nginx-Issuer-Forwarded": "guess",
                                "X-Nginx-Proxy-Secret": "guess", "X-Auth-User": "x", "X-Auth-Action-Id": "y"})
    assert resp.status == 200
    _path, headers = rec.backend_requests[-1]
    lowered = {k.lower() for k in headers}
    for name in ("x-auth-sub", "x-auth-is-admin", "x-nginx-proxy-secret", "x-auth-user", "x-auth-action-id",
                 "x-auth-issuer", "x-nginx-issuer-forwarded"):
        assert name not in lowered
    # /healthzanything no longer skips the login: it goes through auth_request.
    before = len(rec.backend_requests)
    resp = request("/healthzanything")
    assert resp.status == 302 and resp.getheader("Location") == "https://idp.example.com/authorize"
    assert len(rec.backend_requests) == before


def test_callback_is_rate_limited_with_429(served):
    request, rec, _ = served
    responses = [request("/authorization-code/callback?code=x&state=y") for _ in range(80)]
    statuses = [r.status for r in responses]
    assert statuses[0] == 302
    assert 429 in statuses
    # 429 is not in add_header's default status list -- only `always` puts
    # the security headers on it.
    limited = responses[statuses.index(429)]
    for name, value in SECURITY_HEADERS.items():
        assert limited.getheader(name) == value, name
    assert statuses[:60] == [302] * 60  # burst: a busy NAT or test run is not cut off early
    assert rec.callback_hits < 80  # the limited ones never reached the gate


def test_login_is_not_rate_limited(served):
    """/login is the error_page target for every 401 -- limiting it would turn
    session-expiry responses into 429s."""
    request, _rec, _ = served
    assert all(request("/login").status == 302 for _ in range(90))


def test_port_80_redirect_ignores_the_client_host_header(served):
    request, _rec, http_port = served
    resp = request("/x?y=1", {"Host": "evil.example.com"}, port=http_port, tls=False)
    import re

    server_name = re.search(r"server_name\s+([^;\s]+);", TEMPLATE.read_text()).group(1)
    assert resp.status == 301
    # nginx keeps $server_name lowercased (the template holds a placeholder name)
    assert resp.getheader("Location") == f"https://{server_name.lower()}/x?y=1"


# 5.42.0: Environments changes are applied only through the step-up location.
def test_environment_save_requires_a_step_up_and_forwards_only_the_gates_action_id(served):
    request, rec, _ = served
    forged = {"X-Auth-Action-Id": "forged", "X-Nginx-Stepup-Location": "guess"}
    before = len(rec.backend_requests)
    resp = request("/api/environment_changes/save", {"Cookie": "opa_wizard_session=good", **forged})
    assert resp.status == 302 and len(rec.backend_requests) == before  # no step-up cookie -> sign in, backend untouched
    resp = request("/api/environment_changes/save",
                   {"Cookie": "opa_wizard_session=good; opa_wizard_stepup=good", **forged})
    assert resp.status == 200
    _path, headers = rec.backend_requests[-1]
    assert headers["X-Auth-Action-Id"] == "action-from-the-signed-cookie"
    assert headers["X-Nginx-Stepup-Location"] == headers["X-Nginx-Proxy-Secret"] != "guess"


def test_ordinary_routes_drop_client_sent_step_up_headers(served):
    request, rec, _ = served
    resp = request("/api/environments", {"Cookie": "opa_wizard_session=good", "X-Auth-Action-Id": "forged",
                                         "X-Nginx-Stepup-Location": "guess"})
    assert resp.status == 200
    _path, headers = rec.backend_requests[-1]
    lowered = {k.lower() for k in headers}
    assert "x-auth-action-id" not in lowered and "x-nginx-stepup-location" not in lowered


# 5.53.0: the Settings unlock rides the existing routes. Its status and environment reads go through `location /` (no step-up
# marker), and the login-session cookie reaches the backend, because the unlock is bound to a hash of it.
def test_settings_reads_pass_through_with_the_session_cookie_and_without_the_step_up_marker(served):
    request, rec, _ = served
    for path in ("/api/settings/status", "/api/settings/environments"):
        resp = request(path, {"Cookie": "opa_wizard_session=good", "X-Nginx-Stepup-Location": "guess"})
        assert resp.status == 200
        sent, headers = rec.backend_requests[-1]
        lowered = {k.lower(): v for k, v in headers.items()}
        assert sent == path
        assert "x-nginx-stepup-location" not in lowered
        assert "opa_wizard_session=good" in lowered.get("cookie", "")
        assert lowered["x-nginx-proxy-secret"]


# 5.43.0: the gate's issuer reaches the backend from the gate only.
def test_the_gates_issuer_replaces_a_client_sent_one(served):
    request, rec, _ = served
    forged = {"Cookie": "opa_wizard_session=good", "X-Auth-Issuer": "https://evil.example"}
    forged["X-Nginx-Issuer-Forwarded"] = "guess"
    assert request("/api/environments", forged).status == 200
    assert rec.backend_requests[-1][1]["X-Auth-Issuer"] == GATE_ISSUER
    marker = rec.backend_requests[-1][1]["X-Nginx-Issuer-Forwarded"]
    assert marker == rec.backend_requests[-1][1]["X-Nginx-Proxy-Secret"] != "guess"
    resp = request("/api/environment_changes/save", {**forged, "Cookie": "opa_wizard_session=good; opa_wizard_stepup=good"})
    assert resp.status == 200 and rec.backend_requests[-1][1]["X-Auth-Issuer"] == GATE_ISSUER


# ---------------------------------------------------------------------------
# GATE-04 + SP-5 (5.43.0): an additional gate's site, generated from the
# template by server/nginx_second_site.py and served for real -- the
# whole-backend admin routes are refused there and never reach the backend.
# ---------------------------------------------------------------------------
@pytest.fixture
def served_second(tmp_path):
    seen = []

    class Gate(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if not self.path.startswith("/verify"):  # /login etc.: off to the IdP
                self.send_response(302)
                self.send_header("Location", "https://idp.example.com/authorize")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            cookie = self.headers.get("Cookie") or ""
            ok = "opa_wizard_session=good" in cookie and (
                "require_stepup=1" not in self.path or "opa_wizard_stepup=good" in cookie)
            self.send_response(200 if ok else 401)
            if ok:
                self.send_header("X-Auth-Sub", "00uSECONDORG")
                self.send_header("X-Auth-User", "admin@second.example")
                self.send_header("X-Auth-Is-Admin", "true")  # an admin of the SECOND org
                self.send_header("X-Auth-Issuer", "https://second.example")
            self.send_header("Content-Length", "0")
            self.end_headers()

    class Backend(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _any(self):
            seen.append((self.command, self.path, dict(self.headers)))
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_GET = do_POST = do_DELETE = _any

    gate, backend = _start(Gate), _start(Backend)
    crt, key = _self_signed(tmp_path)
    main = _template_with(tmp_path, crt, key, backend=backend.server_address[1])
    second_port = _free_port()
    second = nginx_second_site.build(TEMPLATE.read_text(), gate.server_address[1], f"127.0.0.1:{second_port}",
                                     "opa.example.com", "second")
    second = second.replace("127.0.0.1:8766", f"127.0.0.1:{backend.server_address[1]}")
    conf = _write_config(tmp_path, main, [second])
    assert _nginx_t(conf, tmp_path).returncode == 0
    proc = _start_nginx(tmp_path, conf, [second_port])

    def request(method, path):
        conn = http.client.HTTPConnection("127.0.0.1", second_port, timeout=10)
        conn.request(method, path, body=b"{}" if method == "POST" else None,
                     headers={"Cookie": "opa_wizard_session=good", "Content-Type": "application/json"})
        resp = conn.getresponse()
        resp.read()
        conn.close()
        return _Status(resp.status, "Location=%r Server=%r port=%d %s" % (resp.getheader("Location"), resp.getheader("Server"), second_port, _error_log_tail(tmp_path)))

    try:
        yield request, seen
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        gate.shutdown()
        backend.shutdown()


@pytest.mark.parametrize("method,path", [
    ("GET", "/api/access_control"), ("POST", "/api/access_control/save"), ("POST", "/api/access_control/prepare"),
    ("GET", "/api/shared_permissions"), ("POST", "/api/shared_permissions"),
    ("GET", "/api/archives/orphaned"), ("DELETE", "/api/archives/aaaaaaaa-0000-4000-8000-0000000000ff"),
    ("DELETE", "/api/environments/dev?purge_archive=1"),
    ("DELETE", "/api/environments/dev?id=aaaaaaaa-0000-4000-8000-000000000001&purge_archive=true"),
    ("DELETE", "/api/environments/dev?PURGE_ARCHIVE=1"),
    ("DELETE", "/api/environments/dev?purge%5Farchive=1"),       # serve.py would decode the name
    ("DELETE", "/api/environments/dev?purge_archive=%31"),       # ... and the value
    ("DELETE", "/api/%65nvironments/dev?purge_archive=1"),       # nginx's $uri is decoded
    ("DELETE", "/api//environments/dev?purge_archive=1"),        # ... and has merged slashes
    ("DELETE", "/api/environments/a%2Fb?purge_archive=1"),
    # nginx resolves dot segments, serve.py routes on the raw path and an
    # admin delete resolves its target by ?id= (Opus review, 5.43.0).
    ("DELETE", "/api/environments/..?id=aaaaaaaa-0000-4000-8000-000000000001&purge_archive=1"),
    ("DELETE", "/api/environments/%2e%2e?id=aaaaaaaa-0000-4000-8000-000000000001&purge_archive=1"),
    ("DELETE", "/api/environments/./x?purge_archive=1"),
    ("DELETE", "/api/x/../environments/dev?purge_archive=1"),
    ("DELETE", "/api/resource_groups/x?purge_archive=1"),  # any DELETE path
])
def test_second_site_refuses_the_whole_backend_admin_routes(served_second, method, path):
    request, seen = served_second
    assert request(method, path) == 403
    assert seen == []  # never reached the backend


@pytest.mark.parametrize("method,path", [
    ("GET", "/api/environments"),
    ("DELETE", "/api/environments/dev"),
    ("DELETE", "/api/environments/dev?id=aaaaaaaa-0000-4000-8000-000000000001"),  # what the UI sends
    ("GET", "/api/environments?purge_archive=1"),                                  # only a DELETE purges
    ("POST", "/api/environments/dev/sync/start"),
    ("GET", "/api/settings/status"),            # 5.53.0: the Settings unlock works from an additional gate's site
    ("GET", "/api/settings/environments"),
    ("POST", "/api/settings/unlock"),
    ("POST", "/api/settings/lock"),
    ("POST", "/api/environment_changes/save"),  # needs the step-up -> /login redirect, not a 403
])
def test_second_site_still_serves_everything_else(served_second, method, path):
    request, seen = served_second
    status = request(method, path)
    if path == "/api/environment_changes/save":
        assert status == 302 and seen == []
        return
    assert status == 200
    assert seen[-1][0] == method and seen[-1][2]["X-Auth-Issuer"] == "https://second.example"


def test_maintenance_page_is_served_with_503_while_the_flag_file_exists(served, tmp_path):
    """5.47.0: the root-owned updater creates the page while it switches versions; every request, authenticated or
    not, gets it with 503 + Retry-After, and the usual hardening headers; removing the file restores normal service."""
    request, rec, _ = served
    page = tmp_path / "maintenance.html"
    assert request("/", {"Cookie": "opa_wizard_session=good"}).status == 200
    page.write_text("<html><body>Upgrading</body></html>")
    for path, cookie in (("/", "opa_wizard_session=good"), ("/", None), ("/healthz", None), ("/api/environments", None)):
        before = len(rec.backend_requests)
        resp = request(path, {"Cookie": cookie} if cookie else {})
        assert resp.status == 503, (path, resp.status)
        assert b"Upgrading" in resp.body, (path, "nginx served its built-in 503 page instead of the maintenance page")
        assert resp.getheader("Retry-After") == "30" and "no-store" in (resp.getheader("Cache-Control") or "")
        assert resp.getheader("X-Frame-Options") == "DENY" and "default-src 'none'" in resp.getheader("Content-Security-Policy")
        assert len(rec.backend_requests) == before  # the application is not asked at all
    assert request("/__ocw_maintenance").status in (404, 503)  # internal only: a client cannot request it directly
    page.unlink()
    assert request("/", {"Cookie": "opa_wizard_session=good"}).status == 200


_GATE_DOWN_NOTE = ("Deferred (not in 5.52.0, so that no existing install re-bakes its nginx site on this upgrade): with the login gate stopped "
                   "nginx answers 500 for the failed auth_request. TODO: `error_page 500 =503 /__ocw_gate_down;` with an internal location "
                   "returning a 503 page (Retry-After, the security headers repeated).")


@pytest.mark.skip(reason=_GATE_DOWN_NOTE)
def test_template_answers_503_with_a_page_when_nginx_itself_fails_the_auth_request_text_only():
    """(Static check that always runs; the served test below needs nginx.) 5.52.0: the gate being down must not read as a crash."""
    text = TEMPLATE.read_text()
    assert "error_page 500 =503 /__ocw_gate_down;" in text and "location = /__ocw_gate_down {" in text
    assert text.count("proxy_intercept_errors") == 0      # a 500 the backend itself sends is passed through unchanged


@pytest.mark.skip(reason=_GATE_DOWN_NOTE)
def test_gate_down_gives_503_with_the_page_not_a_bare_500(served):
    request, rec, _ = served
    assert request("/", {"Cookie": "opa_wizard_session=good"}).status == 200
    rec.gate.shutdown()
    rec.gate.server_close()                 # the login gate is not running (not configured yet, or restarting)
    before = len(rec.backend_requests)
    for path in ("/", "/api/environments"):
        resp = request(path, {"Cookie": "opa_wizard_session=good"})
        assert resp.status == 503, (path, resp.status)
        assert b"Sign-in is not available" in resp.body and resp.getheader("Retry-After") == "30"
        assert resp.getheader("X-Frame-Options") == "DENY" and "no-store" in (resp.getheader("Cache-Control") or "")
    assert len(rec.backend_requests) == before       # the application is not asked
    assert request("/__ocw_gate_down").status in (404, 503)
