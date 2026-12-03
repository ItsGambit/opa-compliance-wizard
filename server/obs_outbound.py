"""5.59.0 outbound guard for alert delivery (spec 9.1 "Outbound safety", ADR-3).

The server may send an alert to an address an administrator typed in. That makes it a request-forgery tool unless the
destination is checked. The rules, in the order they are applied:

* Webhooks are HTTPS only, with no user name or password in the address, a bounded address length and a body of at most
  28 KB (the Teams limit is the smallest of the chat tools).
* The host name is resolved ONCE. Every address it resolves to is checked, and the connection goes to the address that was
  checked (the "pin"); the name is used only for the TLS server name and the Host header. A second look-up between the
  check and the connection (DNS rebinding) is therefore impossible.
* Loopback, link-local (including the cloud metadata addresses), unspecified and multicast addresses are refused, and so is
  any of the application's own ports. Private ranges are allowed (decision D-6): self-hosted chat and alert tools live there.
  An IPv4 address inside an IPv6 one (::ffff:127.0.0.1, 64:ff9b::7f00:1, 2002:7f00:1::) is judged as the IPv4 address.
* Redirects are never followed: any 3xx answer is a failed delivery. The response body is never read into a message, shown
  or logged; only the status code is used.
* SMTP uses the same resolve-once pin and the same refusal of link-local and metadata addresses. It also refuses the
  application's own ports (the sign-in gate's too). Loopback is allowed for mail only, and only on the mail ports 25, 465 and 587.
* Every delivery has an absolute deadline (15 s for a webhook, 30 s for mail) as well as a per-read timeout.

Standard library only. Python 3.9 compatible. Network access is injected (`resolver`, `connector`) so every rule is tested
without a network.
"""
import http.client
import ipaddress
import re
import smtplib
import socket
import ssl
import threading
import time
from urllib.parse import urlsplit

MAX_URL_CHARS = 2048
MAX_BODY_BYTES = 28 * 1024
CONNECT_TIMEOUT_S = 5.0
# The per-read timeout above does not bound a peer that sends one byte every few seconds: each delivery also has an absolute deadline
# after which its socket is shut down, so the one alert thread can never be held up for longer than this.
WEBHOOK_DEADLINE_S = 15.0
MAIL_DEADLINE_S = 30.0
MAIL_LOOPBACK_PORTS = (25, 465, 587)    # a local mail relay listens on one of these; no other local service is a mail server

# Reasons (closed list). The text a person sees comes from the caller, never from the network.
R_SCHEME = "not_https"
R_URL = "bad_address"
R_USERINFO = "address_has_credentials"
R_DNS = "no_such_host"
R_REFUSED = "refused_address"
R_OWN_PORT = "own_port"
R_TOO_BIG = "too_big"
R_REDIRECT = "redirect"
R_STATUS = "status"
R_TIMEOUT = "timeout"
R_TLS = "tls"
R_NETWORK = "network"


class OutboundError(Exception):
    """A refused or failed delivery. `reason` is one of the R_ codes; `status` is the HTTP status when there was one.
    The message never carries anything from the response."""

    def __init__(self, reason, status=None):
        Exception.__init__(self, reason)
        self.reason = reason
        self.status = status


# Cloud metadata services. 169.254.169.254 and fd00:ec2::254 are covered by link-local / listed explicitly; 100.100.100.200
# (Alibaba) sits in the shared address space, and 192.0.0.192 (Oracle) in a reserved block, so they are named here.
_METADATA = frozenset(ipaddress.ip_address(a) for a in (
    "169.254.169.254", "169.254.170.2", "100.100.100.200", "192.0.0.192", "fd00:ec2::254"))


def _embedded_v4(addr):
    """The IPv4 address hidden inside an IPv6 one (mapped, NAT64, 6to4, Teredo), or None."""
    if addr.version != 6:
        return None
    if addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    packed = addr.packed
    if packed[:12] == bytes.fromhex("0064ff9b0000000000000000"):            # 64:ff9b::/96 (NAT64)
        return ipaddress.IPv4Address(packed[12:])
    if packed[:2] == b"\x20\x02":                                           # 2002::/16 (6to4)
        return ipaddress.IPv4Address(packed[2:6])
    if packed[:4] == b"\x20\x01\x00\x00":                                   # 2001:0::/32 (Teredo): client is the inverted tail
        return ipaddress.IPv4Address(bytes(b ^ 0xFF for b in packed[12:]))
    if packed[:12] == b"\x00" * 12 and packed[12:] != b"\x00" * 4:          # ::a.b.c.d (deprecated IPv4-compatible)
        return ipaddress.IPv4Address(packed[12:])
    return None


def refusal(addr, allow_loopback=False):
    """None when the address may be used, otherwise the reason it is refused. `addr` is an ipaddress object or a string."""
    if not isinstance(addr, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        try:
            addr = ipaddress.ip_address(str(addr).split("%", 1)[0])
        except ValueError:
            return R_REFUSED
    inner = _embedded_v4(addr)
    for a in ((inner, addr) if inner is not None else (addr,)):
        if a in _METADATA or a.is_link_local or a.is_unspecified or a.is_multicast:
            return R_REFUSED
        if a.is_loopback and not allow_loopback:
            return R_REFUSED
        if a.version == 4 and (a.packed[0] == 0 or a.packed == b"\xff\xff\xff\xff"):    # "this network", broadcast
            return R_REFUSED
    return None


def check_url(url):
    """(host, port, path) for an acceptable webhook address; raises OutboundError otherwise. Does no network access."""
    if not isinstance(url, str) or not url or len(url) > MAX_URL_CHARS or any(ord(c) < 33 or ord(c) == 127 for c in url):
        raise OutboundError(R_URL)
    try:
        parts = urlsplit(url)
        port = parts.port
        host = parts.hostname
    except ValueError:
        raise OutboundError(R_URL)
    if parts.scheme.lower() != "https":
        raise OutboundError(R_SCHEME)
    if not host or parts.fragment:
        raise OutboundError(R_URL)
    if parts.username is not None or parts.password is not None or "@" in (parts.netloc or ""):
        raise OutboundError(R_USERINFO)
    if len(host) > 253 or not re.match(r"^[A-Za-z0-9.:_-]+$", host):
        raise OutboundError(R_URL)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return host, (port or 443), path


def default_resolver(host, port):
    """Every address the name resolves to (strings), by one `getaddrinfo` call."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise OutboundError(R_DNS)
    except UnicodeError:
        raise OutboundError(R_URL)
    seen, out = set(), []
    for info in infos:
        ip = info[4][0]
        if ip not in seen:
            seen.add(ip)
            out.append(ip)
    if not out:
        raise OutboundError(R_DNS)
    return out


def pin(host, port, resolver=None, own_ports=(), allow_loopback=False):
    """Resolves `host` once and returns the one address to connect to. Raises OutboundError if the port is the
    application's own, or if ANY address the name resolves to is refused (a name that answers with one public and one
    loopback address is not trusted)."""
    if port in set(own_ports or ()):
        raise OutboundError(R_OWN_PORT)
    try:
        literal = ipaddress.ip_address(host)
        addrs = [str(literal)]
    except ValueError:
        addrs = list((resolver or default_resolver)(host, port))
    if not addrs:
        raise OutboundError(R_DNS)
    chosen = None
    for a in addrs:
        why = refusal(a, allow_loopback)
        if why:
            raise OutboundError(why)
        if chosen is None:
            chosen = a
    return chosen


class _Deadline:
    """Shuts a delivery's socket down when its absolute deadline passes, which wakes a blocked read at once (it then fails as a
    timeout). `get_sock` is called when the timer fires, because the socket may not exist when the delivery starts."""

    def __init__(self, seconds, get_sock):
        self.fired = False
        self._get_sock = get_sock
        self._timer = threading.Timer(seconds, self._fire)
        self._timer.daemon = True
        self._timer.start()

    def _fire(self):
        self.fired = True
        sock = None
        try:
            sock = self._get_sock()
        except Exception:
            pass
        if sock is not None:
            for call in (lambda: sock.shutdown(socket.SHUT_RDWR), sock.close):
                try:
                    call()
                except Exception:
                    pass

    def cancel(self):
        self._timer.cancel()


def default_connector(ip, port, timeout):
    try:
        return socket.create_connection((ip, port), timeout=timeout)
    except socket.timeout:
        raise OutboundError(R_TIMEOUT)
    except OSError:
        raise OutboundError(R_NETWORK)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connects to the pinned address and verifies the certificate against the original host name."""

    def __init__(self, host, port, ip, timeout, context, connector):
        http.client.HTTPSConnection.__init__(self, host, port, timeout=timeout, context=context)
        self._ip = ip
        self._connector = connector

    def connect(self):
        sock = self._connector(self._ip, self.port, self.timeout)
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except Exception:
            try:
                sock.close()
            except OSError:
                pass
            raise


def post_json(url, body, timeout=CONNECT_TIMEOUT_S, resolver=None, connector=None, context=None, own_ports=(),
              allow_loopback=False, deadline_s=WEBHOOK_DEADLINE_S):
    """POSTs `body` (bytes, JSON) to a webhook. Returns the HTTP status for a 2xx answer. Raises OutboundError for a
    refused address, a redirect, a non-2xx answer (reason `status`, with the code), a timeout or a network or TLS failure.
    The response body is never read."""
    if not isinstance(body, (bytes, bytearray)) or len(body) > MAX_BODY_BYTES:
        raise OutboundError(R_TOO_BIG)
    host, port, path = check_url(url)
    ip = pin(host, port, resolver, own_ports, allow_loopback)
    ctx = context or ssl.create_default_context()
    conn = _PinnedHTTPSConnection(host, port, ip, timeout, ctx, connector or default_connector)
    dl = _Deadline(deadline_s, lambda: conn.sock)
    try:
        conn.putrequest("POST", path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host if port == 443 else "%s:%d" % (host, port))
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", str(len(body)))
        conn.putheader("User-Agent", "OPA-Compliance-Wizard-alerts")
        conn.putheader("Connection", "close")
        conn.endheaders(bytes(body))
        resp = conn.getresponse()
        status = resp.status
    except OutboundError:
        raise
    except socket.timeout:
        raise OutboundError(R_TIMEOUT)
    except ssl.SSLError:
        raise OutboundError(R_TIMEOUT if dl.fired else R_TLS)
    except (OSError, http.client.HTTPException):
        raise OutboundError(R_TIMEOUT if dl.fired else R_NETWORK)
    finally:
        dl.cancel()
        try:
            conn.close()
        except Exception:
            pass
    if 300 <= status < 400:
        raise OutboundError(R_REDIRECT, status)
    if not 200 <= status < 300:
        raise OutboundError(R_STATUS, status)
    return status


# ---------------------------------------------------------------------------------------------- SMTP
class _PinnedSMTP(smtplib.SMTP):
    def __init__(self, host, port, ip, timeout, connector):
        self._pin_ip = ip
        self._connector = connector
        smtplib.SMTP.__init__(self, host, port, timeout=timeout)

    def _get_socket(self, host, port, timeout):
        return self._connector(self._pin_ip, port, timeout)


class _PinnedSMTPSSL(smtplib.SMTP_SSL):
    def __init__(self, host, port, ip, timeout, connector, context):
        self._pin_ip = ip
        self._connector = connector
        smtplib.SMTP_SSL.__init__(self, host, port, timeout=timeout, context=context)

    def _get_socket(self, host, port, timeout):
        sock = self._connector(self._pin_ip, port, timeout)
        try:
            return self.context.wrap_socket(sock, server_hostname=self._host)
        except Exception:
            try:
                sock.close()
            except OSError:
                pass
            raise


def send_mail(host, port, security, username, password, message, timeout=CONNECT_TIMEOUT_S, resolver=None,
              connector=None, context=None, own_ports=(), deadline_s=MAIL_DEADLINE_S):
    """Sends one `email.message.EmailMessage`. `security` is 'starttls' or 'tls'. Raises OutboundError (reason only)."""
    if security not in ("starttls", "tls"):
        raise OutboundError(R_URL)
    if not isinstance(host, str) or not host or len(host) > 253 or not re.match(r"^[A-Za-z0-9.:_-]+$", host):
        raise OutboundError(R_URL)
    ip = pin(host, int(port), resolver, own_ports, allow_loopback=True)
    try:
        is_loopback = ipaddress.ip_address(ip).is_loopback
    except ValueError:
        is_loopback = False
    if is_loopback and int(port) not in MAIL_LOOPBACK_PORTS:
        raise OutboundError(R_REFUSED)      # a mail relay on this machine, not another local service (a cache, an admin console)
    ctx = context or ssl.create_default_context()
    raw_connector = connector or default_connector
    held = []

    def conn_fn(ip_, port_, timeout_):       # the socket is known to the deadline from the moment it exists (the greeting is read in the constructor)
        sock_ = raw_connector(ip_, port_, timeout_)
        held.append(sock_)
        return sock_
    smtp = None
    sent = False
    started = time.monotonic()
    dl = _Deadline(deadline_s, lambda: getattr(smtp, "sock", None) or (held[-1] if held else None))
    try:
        if security == "tls":
            smtp = _PinnedSMTPSSL(host, int(port), ip, timeout, conn_fn, ctx)
        else:
            smtp = _PinnedSMTP(host, int(port), ip, timeout, conn_fn)
            smtp.ehlo()
            if not smtp.has_extn("starttls"):
                raise OutboundError(R_TLS)
            smtp.starttls(context=ctx)
            smtp.ehlo()
        if username:
            smtp.login(username, password or "")
        smtp.send_message(message)
        sent = True
    except OutboundError:
        raise
    except socket.timeout:
        raise OutboundError(R_TIMEOUT)
    except smtplib.SMTPServerDisconnected:
        raise OutboundError(R_TIMEOUT if dl.fired else R_NETWORK)
    except smtplib.SMTPAuthenticationError:
        raise OutboundError(R_STATUS, 535)
    except smtplib.SMTPResponseException as exc:
        raise OutboundError(R_STATUS, exc.smtp_code)
    except ssl.SSLError:
        raise OutboundError(R_TIMEOUT if dl.fired else R_TLS)
    except (OSError, smtplib.SMTPException):
        raise OutboundError(R_TIMEOUT if dl.fired else R_NETWORK)
    finally:
        # One deadline for the whole exchange, the closing QUIT included: the timer is cancelled only after the close. A QUIT is tried
        # only after a good send and while time is left, with the socket timeout set to what is left; otherwise the socket is just closed.
        if smtp is not None:
            try:
                left = deadline_s - (time.monotonic() - started)
                if sent and not dl.fired and left > 0.05:
                    try:
                        if getattr(smtp, "sock", None) is not None:
                            smtp.sock.settimeout(left)
                    except Exception:
                        pass
                    smtp.quit()
                else:
                    smtp.close()
            except Exception:
                try:
                    smtp.close()
                except Exception:
                    pass
        dl.cancel()
    return 250
