"""5.59.0 alerting: the outbound guard (spec 9.1, V-28). No network: names resolve through an injected resolver and the
connection is a socket pair to a thread that plays the server."""
import socket
import ssl
import threading
from email.message import EmailMessage

import pytest

from server import obs_outbound as ob


# ---------------------------------------------------------------------------------------------- the address rules
@pytest.mark.parametrize("addr", [
    "127.0.0.1", "127.1.2.3", "::1", "169.254.169.254", "169.254.0.1", "fe80::1", "fd00:ec2::254", "100.100.100.200",
    "192.0.0.192", "169.254.170.2", "0.0.0.0", "::", "224.0.0.1", "ff02::1", "255.255.255.255", "0.1.2.3",
    "::ffff:127.0.0.1", "::ffff:169.254.169.254", "64:ff9b::7f00:1", "2002:7f00:1::", "::7f00:1",
    "2001:0:4136:e378:8000:63bf:80ff:fffe",       # a Teredo address whose client is 127.0.0.1
])
def test_refused_addresses(addr):
    assert ob.refusal(addr) == ob.R_REFUSED, addr


@pytest.mark.parametrize("addr", ["10.1.2.3", "172.16.0.9", "192.168.1.20", "8.8.8.8", "2606:4700::1111", "fd12:3456::1",
                                  "::ffff:10.0.0.5"])
def test_private_and_public_addresses_are_allowed(addr):
    # private ranges are allowed on purpose (decision D-6): self-hosted chat and alert tools live there
    assert ob.refusal(addr) is None, addr


def test_loopback_is_allowed_only_when_asked_for_mail():
    assert ob.refusal("127.0.0.1", allow_loopback=True) is None
    assert ob.refusal("169.254.169.254", allow_loopback=True) == ob.R_REFUSED     # never, for anyone


@pytest.mark.parametrize("url, reason", [
    ("http://chat.example.com/hook", ob.R_SCHEME),
    ("ftp://chat.example.com/hook", ob.R_SCHEME),
    ("//chat.example.com/hook", ob.R_SCHEME),
    ("https://user:pw@chat.example.com/hook", ob.R_USERINFO),
    ("https://user@chat.example.com/hook", ob.R_USERINFO),
    ("https:///hook", ob.R_URL),
    ("https://chat.example.com/hook#frag", ob.R_URL),
    ("https://chat.example.com:99999/hook", ob.R_URL),
    ("https://chat.example.com/ho ok", ob.R_URL),
    ("https://chat.example.com/\nHost: evil", ob.R_URL),
    ("", ob.R_URL), (None, ob.R_URL), ("https://" + "a" * 3000, ob.R_URL),
])
def test_bad_addresses(url, reason):
    with pytest.raises(ob.OutboundError) as exc:
        ob.check_url(url)
    assert exc.value.reason == reason


def test_good_address_parts():
    assert ob.check_url("https://chat.example.com/services/T0/B0/xyz?a=1") == ("chat.example.com", 443, "/services/T0/B0/xyz?a=1")
    assert ob.check_url("https://chat.example.com:8443") == ("chat.example.com", 8443, "/")


def test_the_applications_own_ports_are_refused():
    with pytest.raises(ob.OutboundError) as exc:
        ob.pin("chat.example.com", 8766, resolver=lambda h, p: ["10.0.0.5"], own_ports=(8766,))
    assert exc.value.reason == ob.R_OWN_PORT
    assert ob.pin("chat.example.com", 443, resolver=lambda h, p: ["10.0.0.5"], own_ports=(8766,)) == "10.0.0.5"


def test_a_name_that_resolves_to_loopback_or_metadata_is_refused():
    for bad in ("127.0.0.1", "169.254.169.254", "::1", "fe80::1"):
        with pytest.raises(ob.OutboundError) as exc:
            ob.pin("evil.example.com", 443, resolver=lambda h, p, b=bad: [b])
        assert exc.value.reason == ob.R_REFUSED


def test_a_mixed_answer_is_refused_whole():
    """One public and one loopback answer: DNS rebinding by round-robin must not get through."""
    with pytest.raises(ob.OutboundError):
        ob.pin("evil.example.com", 443, resolver=lambda h, p: ["8.8.8.8", "127.0.0.1"])
    with pytest.raises(ob.OutboundError):
        ob.pin("evil.example.com", 443, resolver=lambda h, p: ["127.0.0.1", "8.8.8.8"])


def test_an_address_literal_is_judged_without_asking_dns():
    def boom(h, p):
        raise AssertionError("DNS must not be asked for a literal")
    with pytest.raises(ob.OutboundError):
        ob.pin("169.254.169.254", 443, resolver=boom)
    assert ob.pin("10.1.1.1", 443, resolver=boom) == "10.1.1.1"


# ---------------------------------------------------------------------------------------------- a fake HTTPS server
class FakeContext(ssl.SSLContext):
    """Stands in for an ssl.SSLContext: records the server name the certificate would be checked against and hands the
    plain socket back."""

    server_names = None

    def __new__(cls):
        ctx = ssl.SSLContext.__new__(cls, ssl.PROTOCOL_TLS_CLIENT)
        ctx.server_names = []
        return ctx

    def wrap_socket(self, sock, server_hostname=None, **kw):
        self.server_names.append(server_hostname)
        return sock


class FakeHttpServer(object):
    def __init__(self, answer=b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"):
        self.answer = answer
        self.requests = []
        self.connected_to = []
        self.threads = []

    def connector(self, ip, port, timeout):
        self.connected_to.append((ip, port))
        a, b = socket.socketpair()
        t = threading.Thread(target=self._serve, args=(b,))
        t.daemon = True
        t.start()
        self.threads.append(t)
        return a

    def _serve(self, s):
        try:
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = s.recv(4096)
                if not chunk:
                    return
                data += chunk
            head, _, rest = data.partition(b"\r\n\r\n")
            length = 0
            for line in head.split(b"\r\n"):
                if line.lower().startswith(b"content-length:"):
                    length = int(line.split(b":")[1])
            while len(rest) < length:
                rest += s.recv(4096)
            self.requests.append((head, rest))
            s.sendall(self.answer)
        finally:
            s.close()


def _post(server, url="https://chat.example.com/hook", body=b'{"text":"x"}', resolver=None, ctx=None, **kw):
    return ob.post_json(url, body, resolver=resolver or (lambda h, p: ["10.0.0.5"]), connector=server.connector,
                        context=ctx or FakeContext(), **kw)


def test_a_good_post_goes_to_the_pinned_address_and_checks_the_certificate_for_the_name():
    srv, ctx = FakeHttpServer(), FakeContext()
    calls = []

    def resolver(h, p):
        calls.append((h, p))
        return ["10.0.0.5"]
    assert _post(srv, resolver=resolver, ctx=ctx) == 200
    assert calls == [("chat.example.com", 443)]                  # resolved ONCE
    assert srv.connected_to == [("10.0.0.5", 443)]               # and the connection went to that address
    assert ctx.server_names == ["chat.example.com"]              # the certificate is checked against the NAME, not the address
    head, body = srv.requests[0]
    assert head.startswith(b"POST /hook HTTP/1.1") and b"Host: chat.example.com" in head and b"Content-Type: application/json" in head
    assert body == b'{"text":"x"}'


def test_rebinding_is_not_possible_because_the_name_is_not_asked_twice():
    """The resolver answers differently on a second ask. The code asks once, so the second answer is never seen."""
    srv = FakeHttpServer()
    answers = [["8.8.8.8"], ["127.0.0.1"]]
    asked = []

    def resolver(h, p):
        asked.append(h)
        return answers[len(asked) - 1]
    _post(srv, resolver=resolver)
    assert len(asked) == 1 and srv.connected_to == [("8.8.8.8", 443)]


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_redirects_are_never_followed(status):
    srv = FakeHttpServer(("HTTP/1.1 %d Moved\r\nLocation: https://169.254.169.254/\r\nContent-Length: 0\r\n\r\n" % status).encode())
    with pytest.raises(ob.OutboundError) as exc:
        _post(srv)
    assert exc.value.reason == ob.R_REDIRECT and exc.value.status == status
    assert len(srv.connected_to) == 1                 # no second connection, to the Location or anywhere else


def test_an_error_status_is_reported_without_the_body():
    srv = FakeHttpServer(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 28\r\n\r\nsecret-token-in-error-page-xx")
    with pytest.raises(ob.OutboundError) as exc:
        _post(srv)
    assert exc.value.reason == ob.R_STATUS and exc.value.status == 403
    assert "secret-token" not in repr(exc.value) and "secret-token" not in str(exc.value)


def test_plain_http_and_refused_hosts_never_connect():
    srv = FakeHttpServer()
    for url, resolver in (("http://chat.example.com/h", None), ("https://x.example.com/h", lambda h, p: ["127.0.0.1"]),
                          ("https://x.example.com/h", lambda h, p: ["169.254.169.254"]), ("https://127.0.0.1/h", None),
                          ("https://[::1]/h", None), ("https://169.254.169.254/latest", None)):
        with pytest.raises(ob.OutboundError):
            _post(srv, url=url, resolver=resolver)
    assert srv.connected_to == []


def test_the_application_port_is_refused_at_send_time():
    srv = FakeHttpServer()
    with pytest.raises(ob.OutboundError) as exc:
        _post(srv, url="https://chat.example.com:8766/h", own_ports=(8766,))
    assert exc.value.reason == ob.R_OWN_PORT and srv.connected_to == []


def test_the_message_is_capped_at_28_kb():
    srv = FakeHttpServer()
    with pytest.raises(ob.OutboundError) as exc:
        _post(srv, body=b"x" * (28 * 1024 + 1))
    assert exc.value.reason == ob.R_TOO_BIG
    assert _post(FakeHttpServer(), body=b"x" * (28 * 1024)) == 200


def test_a_timeout_and_a_network_failure_are_told_apart():
    def slow(ip, port, timeout):
        raise ob.OutboundError(ob.R_TIMEOUT)
    with pytest.raises(ob.OutboundError) as exc:
        ob.post_json("https://chat.example.com/h", b"{}", resolver=lambda h, p: ["10.0.0.5"], connector=slow, context=FakeContext())
    assert exc.value.reason == ob.R_TIMEOUT

    def dead(ip, port, timeout):
        raise OSError("refused")
    with pytest.raises(ob.OutboundError) as exc:
        ob.post_json("https://chat.example.com/h", b"{}", resolver=lambda h, p: ["10.0.0.5"],
                     connector=lambda i, p, t: ob.default_connector("127.0.0.1", 1, 0.5), context=FakeContext())
    assert exc.value.reason == ob.R_NETWORK


def test_a_server_that_never_answers_times_out():
    a, b = socket.socketpair()
    a.settimeout(0.2)
    with pytest.raises(ob.OutboundError) as exc:
        ob.post_json("https://chat.example.com/h", b"{}", timeout=0.2, resolver=lambda h, p: ["10.0.0.5"],
                     connector=lambda i, p, t: a, context=FakeContext())
    assert exc.value.reason == ob.R_TIMEOUT
    b.close()


def test_the_default_resolver_reports_a_missing_name_as_a_reason_only():
    with pytest.raises(ob.OutboundError) as exc:
        ob.default_resolver("no-such-host.invalid", 443)
    assert exc.value.reason == ob.R_DNS


# ---------------------------------------------------------------------------------------------- SMTP
class FakeSmtpServer(object):
    def __init__(self, starttls=True, auth=True, reject_auth=False):
        self.starttls, self.auth, self.reject_auth = starttls, auth, reject_auth
        self.connected_to = []
        self.messages = []
        self.logins = []
        self.saw_starttls = False

    def connector(self, ip, port, timeout):
        self.connected_to.append((ip, port))
        a, b = socket.socketpair()
        t = threading.Thread(target=self._serve, args=(b,))
        t.daemon = True
        t.start()
        return a

    def _serve(self, s):
        f = s.makefile("rwb")

        def say(line):
            f.write(line.encode() + b"\r\n")
            f.flush()
        try:
            say("220 mail.example.com ready")
            data_mode, buf = False, []
            while True:
                raw = f.readline()
                if not raw:
                    return
                line = raw.decode().rstrip("\r\n")
                if data_mode:
                    if line == ".":
                        self.messages.append("\n".join(buf))
                        data_mode = False
                        say("250 queued")
                    else:
                        buf.append(line)
                    continue
                cmd = line.split(" ")[0].upper()
                if cmd in ("EHLO", "HELO"):
                    ext = ["250-mail.example.com"]
                    if self.starttls and not self.saw_starttls:
                        ext.append("250-STARTTLS")
                    if self.auth:
                        ext.append("250-AUTH PLAIN LOGIN")
                    ext.append("250 8BITMIME")
                    for e in ext:
                        say(e)
                elif cmd == "STARTTLS":
                    self.saw_starttls = True
                    say("220 go ahead")
                elif cmd == "AUTH":
                    self.logins.append(line)
                    say("535 5.7.8 bad credentials" if self.reject_auth else "235 ok")
                elif cmd in ("MAIL", "RCPT"):
                    say("250 ok")
                elif cmd == "DATA":
                    data_mode = True
                    say("354 go")
                elif cmd == "QUIT":
                    say("221 bye")
                    return
                else:
                    say("250 ok")
        finally:
            try:
                s.close()
            except OSError:
                pass


def _mail():
    m = EmailMessage()
    m["Subject"] = "[Critical] test"
    m["From"] = "alerts@example.com"
    m["To"] = "admin@example.com"
    m.set_content("Body line one.")
    return m


def test_mail_over_starttls_goes_to_the_pinned_address_and_names_the_host_for_the_certificate():
    srv, ctx = FakeSmtpServer(), FakeContext()
    ob.send_mail("smtp.example.com", 587, "starttls", "user", "pw", _mail(), resolver=lambda h, p: ["10.0.0.9"],
                 connector=srv.connector, context=ctx)
    assert srv.connected_to == [("10.0.0.9", 587)] and srv.saw_starttls
    assert ctx.server_names == ["smtp.example.com"] and len(srv.messages) == 1 and "Body line one." in srv.messages[0]
    assert srv.logins


def test_mail_over_implicit_tls():
    srv, ctx = FakeSmtpServer(starttls=False), FakeContext()
    ob.send_mail("smtp.example.com", 465, "tls", None, None, _mail(), resolver=lambda h, p: ["10.0.0.9"],
                 connector=srv.connector, context=ctx)
    assert ctx.server_names[0] == "smtp.example.com" and len(srv.messages) == 1 and not srv.logins


def test_mail_refuses_to_send_in_clear_when_starttls_is_missing():
    srv = FakeSmtpServer(starttls=False)
    with pytest.raises(ob.OutboundError) as exc:
        ob.send_mail("smtp.example.com", 587, "starttls", None, None, _mail(), resolver=lambda h, p: ["10.0.0.9"],
                     connector=srv.connector, context=FakeContext())
    assert exc.value.reason == ob.R_TLS and srv.messages == []


def test_mail_login_failure_is_a_status_only():
    srv = FakeSmtpServer(reject_auth=True)
    with pytest.raises(ob.OutboundError) as exc:
        ob.send_mail("smtp.example.com", 587, "starttls", "user", "hunter2", _mail(), resolver=lambda h, p: ["10.0.0.9"],
                     connector=srv.connector, context=FakeContext())
    assert exc.value.reason == ob.R_STATUS and exc.value.status == 535 and "hunter2" not in repr(exc.value)


def test_mail_refuses_link_local_and_metadata_hosts_and_its_own_port():
    srv = FakeSmtpServer()
    for host, ip in (("smtp.example.com", "169.254.169.254"), ("smtp.example.com", "fe80::1"), ("169.254.169.254", None)):
        with pytest.raises(ob.OutboundError):
            ob.send_mail(host, 587, "starttls", None, None, _mail(), resolver=lambda h, p, ip=ip: [ip],
                         connector=srv.connector, context=FakeContext())
    with pytest.raises(ob.OutboundError) as exc:
        ob.send_mail("smtp.example.com", 8766, "starttls", None, None, _mail(), resolver=lambda h, p: ["10.0.0.9"],
                     connector=srv.connector, context=FakeContext(), own_ports=(8766,))
    assert exc.value.reason == ob.R_OWN_PORT and srv.connected_to == []


def test_a_local_mail_relay_on_loopback_is_allowed_for_mail():
    srv = FakeSmtpServer(starttls=False, auth=False)
    ob.send_mail("localhost", 25, "tls", None, None, _mail(), resolver=lambda h, p: ["127.0.0.1"], connector=srv.connector,
                 context=FakeContext())
    assert len(srv.messages) == 1
