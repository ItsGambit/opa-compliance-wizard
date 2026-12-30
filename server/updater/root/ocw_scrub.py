"""One redactor for the support bundle and the application log (stdlib only).

The support bundle (ocw_bundle.py, built by the root-owned updater) and the structured application log
(server/ocwlog.py: write-time scrub of free text, export-time scrub of downloads) must not drift apart, so the
patterns and the Redactor live here once. This file is imported by both; it has no I/O and no dependencies.

Redaction (applied to a text):
  * the literal values of this server's secrets, wherever they appear, and `NAME=value` / `"name": "value"` forms of
    secret-looking names;
  * Authorization / Cookie / Set-Cookie / X-Nginx-Proxy-Secret header values;
  * Okta SSWS tokens, JWT-shaped strings, and any 32+ character base64/hex run;
  * e-mail addresses -> user-<hash6>@redacted; Okta subject ids -> sub-<hash6>;
  * tenant connection details (`tenant_values`: host names, team names, key ids) -> [REDACTED:tenant], always;
  * absolute install/data directories (`path_roots`) -> <install>/<data>, and home directories -> <home>;
  * host names and IP addresses -> host-<hash6>, and environment names -> env-<hash6>, UNLESS include_hosts.
The hash uses a salt: the same value maps to the same placeholder inside one Redactor but cannot be linked across salts.
"""

import hashlib
import os
import re
import secrets as _secrets

ENV_KEYS = ("environment", "environment_name", "env", "env_name", "tenant", "team_name", "base_domain", "org_url",
            "okta_url", "domain", "environment_id")
# A dotted name is treated as a host only when its last label is a real top-level domain: audit action names
# ("upgrade.step"), unit names and file names are dotted too and must stay readable.
HOST_TLDS = frozenset(
    "com net org io dev edu gov mil int info biz co app cloud tech xyz online site store us uk de fr nl se no fi dk es it pl cz ch at be ie "
    "eu ca au nz jp cn in br mx za ru ua tr il ae sg hk kr tw local internal lan corp intranet home localdomain test example invalid".split())
FILE_LIKE_TLDS = frozenset(
    "py db json jsonl service path timer socket target conf sh txt log lock gz html js md pyc so key pem yml yaml cfg ini "
    "tar minisig css map png svg ico csv sqlite wal shm bak tmp new old staging staged rejected pid".split())

_EMAIL = re.compile(r"[A-Za-z0-9._%+'-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
_SUB = re.compile(r"\b00[uUgG][A-Za-z0-9]{16,20}\b")
_SSWS = re.compile(r"\b00[A-Za-z0-9_-]{40}\b")
# 5.64.0: a private key block (the OIDC app's signing key): the whole block, with real line breaks or escaped ones, and a lone BEGIN line
_PEM = re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----(?:.|\\n|\n)*?(?:-----END (?:[A-Z]+ )?PRIVATE KEY-----|$)")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
# A run that follows "=" is still a token (sig=<hex>, code=<hex>, key_id=<hex>): only a letter, digit, "_", "+" or "-" before it
# means it is the middle of a longer word.
_LONG_RUN = re.compile(r"(?<![A-Za-z0-9_+-])(?:[A-Fa-f0-9]{32,}|[A-Za-z0-9_+-]{32,}={0,2})(?![A-Za-z0-9=_+-])")
_HEADER = re.compile(r"(?im)^(\s*(?:authorization|cookie|set-cookie|x-nginx-proxy-secret|proxy-authorization)\s*:\s*).*$")
_HEADER_JSON = re.compile(r'(?i)("(?:authorization|cookie|set-cookie|x-nginx-proxy-secret)"\s*:\s*)"(?:[^"\\]|\\.)*"')
# the same names inside one line of free text (an exception message), not only at the start of a header line
# (a Python dict or a JSON object puts a quote between the name and the colon, and one before the value: 'Authorization': 'SSWS 00abc')
_HEADER_INLINE = re.compile(r"(?i)\b(authorization|proxy-authorization|x-nginx-proxy-secret)\b(['\"]?\s*[:=]\s*['\"]?)(?:(?:bearer|basic|ssws|token)\s+)?[^\s,;|\"']+")
_COOKIE_INLINE = re.compile(r"(?i)\b(set-cookie|cookie)\b(['\"]?\s*[:=]\s*['\"]?)[^\n\"|]*")
# "Bearer <anything>", however short or odd the token is
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+(?!\[REDACTED)[A-Za-z0-9._~+/=-]+")
# a secret-looking NAME followed by "=" or ":", in every shape a message carries it: NAME=value, name: value, "name": "value",
# {'password': 'x'}, client_secret: x, ?sig=...&key_id=...
_NAMED_SECRET = re.compile(
    r"(?i)(?<![A-Za-z0-9])([A-Za-z0-9_.-]*(?:secret|token|password|passwd|pwd|key|sig|signature|credential|credentials|assertion)"
    r"(?:_id|_value|_hash)?)(['\"]?)(\s*[:=]\s*)(\"(?:[^\"\\]|\\.)*\"|'[^']*'|[^\s,;&)}\]'\"]+)")
_QUERY_SECRET = re.compile(r"(?i)([?&](?:code|state|assertion|sas|sv|se|sp|spr|skoid)=)[^&\s'\"#]+")
_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_IPV6 = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){4,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")
_HOST = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+([A-Za-z]{2,24})\b")

_HOME_PATH = re.compile(r"(?<![A-Za-z0-9_.-])/(?:home|Users)/[^/\s\"'<>:,;)]+")


class Redactor:
    def __init__(self, salt=None, secret_values=(), include_hosts=False, env_names=(), tenant_values=(), path_roots=(), keep_env_names=False, whole_word_tenants=False):
        # 5.58.2: [(absolute directory, label)], longest first: "/opt/app/server/x.py" becomes "<install>/server/x.py".
        self.path_roots = sorted({(os.path.normpath(p).rstrip("/"), l) for p, l in path_roots
                                  if isinstance(p, str) and os.path.isabs(p) and len(os.path.normpath(p)) > 1}, key=lambda t: -len(t[0]))
        self.salt = salt or _secrets.token_bytes(16)
        self.include_hosts = bool(include_hosts)
        self.keep_env_names = bool(keep_env_names)    # environment names stay readable but host names and addresses are still replaced
        self.secret_values = sorted({v for v in secret_values if isinstance(v, str) and len(v) >= 6}, key=len, reverse=True)
        self.env_names = sorted({n for n in env_names if isinstance(n, str) and len(n) >= 3}, key=len, reverse=True)
        self.tenant_values = sorted({v for v in tenant_values if isinstance(v, str) and len(v) >= 3}, key=len, reverse=True)
        self.whole_word_tenants = bool(whole_word_tenants)    # 5.72.0: tenant values match as whole words (a short name inside an ordinary word stays readable)
        self._tenant_pattern = (re.compile(r"(?<![A-Za-z0-9])(?:" + "|".join(re.escape(v) for v in self.tenant_values) + r")(?![A-Za-z0-9])")
                                if self.whole_word_tenants and self.tenant_values else None)
        self.counts = {}

    def _h(self, value):
        return hashlib.sha256(self.salt + value.encode("utf-8", "replace")).hexdigest()[:6]

    def _count(self, kind, n=1):
        self.counts[kind] = self.counts.get(kind, 0) + n

    def _sub(self, pattern, repl, text, kind):
        def fn(m):
            self._count(kind)
            return repl(m)
        return pattern.sub(fn, text)

    def redact(self, text):
        if not isinstance(text, str):
            text = str(text)
        text = text.replace("\x00", "")        # P4b: the placeholders below use NUL, so input must not hold any (a forged "\x007\x00" raised IndexError or borrowed a label)
        markers = []
        for value in self.secret_values:         # held as a placeholder too: a tenant word equal to a marker word ("secret") must not cut "[REDACTED:secret]"
            if value in text:
                self._count("secrets", text.count(value))
                text = text.replace(value, "\x00%d\x00" % (markers.append("[REDACTED:secret]") or len(markers) - 1))
        for root, label in self.path_roots:     # a configured folder goes whole, before tenant words: a tenant word inside its name must not leave the rest of the name behind
            pat = re.compile(r"(?<![A-Za-z0-9_.-])" + re.escape(root) + r"(?![A-Za-z0-9_-])")
            text = self._sub(pat, lambda m, label=label: "\x00%d\x00" % (markers.append(label) or len(markers) - 1), text, "paths")
        if self.whole_word_tenants:
            if self._tenant_pattern:
                text = self._sub(self._tenant_pattern, lambda m: "[REDACTED:tenant]", text, "tenant")
        else:
            for value in self.tenant_values:
                if value in text:
                    self._count("tenant", text.count(value))
                    text = text.replace(value, "[REDACTED:tenant]")
        text = self._sub(_HOME_PATH, lambda m: "<home>", text, "paths")
        text = self._sub(_HEADER, lambda m: m.group(1) + "[REDACTED:header]", text, "headers")
        text = self._sub(_HEADER_INLINE, lambda m: m.group(1) + m.group(2) + "[REDACTED:header]", text, "headers")
        text = self._sub(_COOKIE_INLINE, lambda m: m.group(1) + m.group(2) + "[REDACTED:header]", text, "headers")
        text = self._sub(_HEADER_JSON, lambda m: m.group(1) + '"[REDACTED:header]"', text, "headers")
        text = self._sub(_NAMED_SECRET, self._named_secret, text, "secrets")
        text = self._sub(_QUERY_SECRET, lambda m: m.group(1) + "[REDACTED:secret]", text, "secrets")
        text = self._sub(_BEARER, lambda m: m.group(1) + " [REDACTED:token]", text, "tokens")
        text = self._sub(_PEM, lambda m: "[REDACTED:private-key]", text, "secrets")
        text = self._sub(_JWT, lambda m: "[REDACTED:token]", text, "tokens")
        text = self._sub(_SSWS, lambda m: "[REDACTED:token]", text, "tokens")
        def email(m):
            if m.group(0).rsplit(".", 1)[-1].lower() in FILE_LIKE_TLDS or not m.group(0).rsplit(".", 1)[-1].isalpha():
                return m.group(0)  # ocw-stage@5.47.0.service is a unit instance, not an address
            self._count("emails")
            return f"user-{self._h(m.group(0).lower())}@redacted"
        text = _EMAIL.sub(email, text)
        text = self._sub(_SUB, lambda m: f"sub-{self._h(m.group(0))}", text, "sub_ids")
        if not self.include_hosts:
            for name in ([] if self.keep_env_names else self.env_names):
                pat = re.compile(r"(?<![A-Za-z0-9])" + re.escape(name) + r"(?![A-Za-z0-9])")
                text = self._sub(pat, lambda m: f"env-{self._h(m.group(0))}", text, "env_names")
            text = self._sub(_IPV4, lambda m: f"host-{self._h(m.group(0))}", text, "hosts")
            text = self._sub(_IPV6, lambda m: f"host-{self._h(m.group(0))}", text, "hosts")

            def host(m):
                if m.group(1).lower() not in HOST_TLDS:
                    return m.group(0)
                self._count("hosts")
                return f"host-{self._h(m.group(0).lower())}"
            text = _HOST.sub(host, text)
        text = _LONG_RUN.sub(self._long_run, text)
        if markers:         # the folder markers go in last: no word list or pattern above can cut into a marker such as "<backup-folder>"
            text = re.sub("\x00(\\d+)\x00", lambda m: markers[int(m.group(1))], text)
        return text

    @staticmethod
    def _named_secret(m):
        value = m.group(4)
        if value.startswith("[REDACTED"):
            return m.group(0)
        quote = value[0] if value[0] in "\"'" else ""
        return m.group(1) + m.group(2) + m.group(3) + quote + "[REDACTED:secret]" + quote

    def add_env_name(self, name):
        """Teaches the redactor an environment name it meets while it works (a line written between two passes of a download)."""
        if isinstance(name, str) and len(name) >= 3 and name not in self.env_names:
            self.env_names = sorted(set(self.env_names) | {name}, key=len, reverse=True)

    def hash_of(self, value):
        return self._h(value)

    def _long_run(self, m):
        run = m.group(0)
        # Words joined by hyphens (a unit or file name) are not secrets; a long run
        # with a digit and at most two separators is treated as one.
        if len(re.findall(r"[-_]", run)) >= 3 and not re.fullmatch(r"[A-Fa-f0-9]+", run):
            return run
        if not re.search(r"\d", run):
            return run
        self._count("tokens")
        return "[REDACTED:token]"

    def report(self):
        lines = ["Redaction report (counts only; the values are not recorded)", ""]
        for kind in ("secrets", "headers", "tokens", "emails", "sub_ids", "hosts", "env_names", "tenant"):
            lines.append(f"{kind:10} {self.counts.get(kind, 0)}")
        lines += ["", "host names / IP addresses / environment names: " +
                  ("INCLUDED unredacted (the administrator chose this)" if self.include_hosts else "replaced by host-xxxxxx / env-xxxxxx"),
                  "The hash salt is random per bundle: placeholders cannot be linked to another bundle."]
        return "\n".join(lines) + "\n"
