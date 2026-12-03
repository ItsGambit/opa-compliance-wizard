"""The redacted support bundle (stdlib only; built by the root-owned updater).

An operator who has no shell on the server can still hand the maintainers
everything needed to reproduce a failed upgrade: a small .tar.gz, built by the
updater the moment an upgrade fails (or on request), offered for download from
the failed upgrade's entry in the Audit Log. It is never uploaded anywhere.

What goes in (the caller passes these; this module only scrubs and packs):
  report.txt              the plain-language upgrade report (first member), and report.jsonl, its machine-readable twin
  summary.json            versions, reason code, failed step, timings, system
                          versions, free space, the manifest, health results,
                          schema and audit-chain-head comparison, state history
  journal-<unit>.txt      last lines of each OPA unit and of the updater
  nginx-test.txt          `nginx -t` output
  status-<unit>.txt       `systemctl status`
  audit-<correlation>.jsonl   only the audit entries of this upgrade
  redaction-report.txt    what was redacted and how many times (never the values)

What never goes in: the environment file, anything from the keyring, the
session key, the archive database or any row from it, environment (tenant)
metadata, the nginx site file (it holds the proxy secret), request bodies,
cookies. This module cannot add them because it is only ever handed the
texts above; tests seed secrets into every input and check they are absent.

Redaction (applied to EVERY text before it is packed):
  * the literal values of this server's secrets (every variable of the
    environment file whose name ends in SECRET, TOKEN, PASSWORD or KEY) wherever
    they appear, and `NAME=value` / `"name": "value"` forms of such names;
  * Authorization / Cookie / Set-Cookie / X-Nginx-Proxy-Secret header values;
  * Okta SSWS tokens, JWT-shaped strings, and any 32+ character base64/hex run;
  * e-mail addresses -> user-<hash6>@redacted; Okta subject ids -> sub-<hash6>;
  * host names and IP addresses -> host-<hash6>, and environment / tenant names
    (values of the keys in ENV_KEYS found in the audit entries) -> env-<hash6>,
    UNLESS the admin ticked "include host names and environment names".
The hash uses a random per-bundle salt: the same value maps to the same
placeholder inside one bundle but cannot be linked across bundles.
"""

import hashlib
import io
import json
import os
import re
import secrets as _secrets
import tarfile
import time

MAX_BUNDLE_BYTES = 5 * 1024 * 1024
SENSITIVE_NAME = re.compile(r"(SECRET|TOKEN|PASSWORD|KEY)$", re.I)

from ocw_scrub import (ENV_KEYS, FILE_LIKE_TLDS, HOST_TLDS, Redactor)  # noqa: E402,F401  one redactor, shared with the application log


REPORT_FIRST = ("report.txt", "report.jsonl")
APP_LOG_LEVELS = ("WARN", "WARNING", "ERROR", "CRIT", "CRITICAL", "FATAL")


def filter_app_journal(text, correlation_id=None, cap=200):
    """The application's own log is free text we cannot fully scrub (sync progress, display names, folder names). Keep only
    JSON lines at WARN or above, or carrying this upgrade's correlation id, at most `cap` (the newest)."""
    keep = []
    for line in text.splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if not isinstance(rec, dict):
            continue
        level = str(rec.get("level", "")).upper()
        if level in APP_LOG_LEVELS or (correlation_id and rec.get("correlation_id") == correlation_id):
            keep.append(line)
    return "\n".join(keep[-cap:]) + ("\n" if keep else "")


def collect_env_names(audit_entries):
    """Environment / tenant names found in audit entries' details (values of ENV_KEYS)."""
    found = set()

    def walk(obj, depth=0):
        if depth > 6:
            return
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k in ENV_KEYS and isinstance(v, str):
                    found.add(v)
                else:
                    walk(v, depth + 1)
        elif isinstance(obj, list):
            for v in obj[:200]:
                walk(v, depth + 1)
    for e in audit_entries:
        walk(e.get("details") if isinstance(e, dict) else None)
    return found


def truncate_middle(text, limit):
    if len(text) <= limit:
        return text
    half = max(0, (limit - 80) // 2)
    cut = len(text) - 2 * half
    return text[:half] + f"\n[... {cut} characters omitted to keep the bundle small ...]\n" + text[-half:]


def _tar_bytes(files, now):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=9) as tar:
        # the report first (a reader opens the first member), then its machine twin, then the raw files
        for name in sorted(files, key=lambda n: (REPORT_FIRST.index(n) if n in REPORT_FIRST else len(REPORT_FIRST), n)):
            data = files[name].encode("utf-8")
            info = tarfile.TarInfo(name)
            info.size, info.mtime, info.mode, info.uid, info.gid = len(data), int(now), 0o600, 0, 0
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def build(dest_dir, stem, summary, texts, audit_entries, redactor, now=None, cap=MAX_BUNDLE_BYTES, gid=None):
    """Writes <dest_dir>/<stem>-<random>.tar.gz and returns
    {"name", "path", "size", "sha256", "redaction": counts}.
    `texts` maps member names (journal-*.txt etc.) to raw text; they and the
    summary and audit entries are redacted here, then the archive is shrunk
    (journals truncated head+tail) until it fits `cap`."""
    now = now or time.time()
    audit_text = "".join(json.dumps(e, sort_keys=True, separators=(",", ":")) + "\n" for e in audit_entries)
    members = {n: redactor.redact(t) for n, t in texts.items()}
    members["summary.json"] = redactor.redact(json.dumps(summary, indent=2, sort_keys=True, default=str))
    cid = summary.get("correlation_id") or "none"
    members[f"audit-{cid}.jsonl"] = redactor.redact(audit_text)
    members["redaction-report.txt"] = redactor.report()
    def shape(name, text, limit):
        if name in REPORT_FIRST:
            return truncate_middle(text, max(limit, 256 << 10))
        if name.startswith("journal-"):
            return truncate_middle(text, limit) if limit else f"[omitted: the bundle would exceed {cap} bytes]\n"
        if name.startswith(("status-", "nginx-")):
            return truncate_middle(text, max(limit, 4096))
        return text
    blob = b""
    for limit in (1 << 20, 256 << 10, 64 << 10, 16 << 10, 4 << 10, 0):
        blob = _tar_bytes({n: shape(n, t, limit) for n, t in members.items()}, now)
        if len(blob) <= cap:
            break
    if len(blob) > cap:
        raise ValueError("support bundle cannot be made smaller than the cap")
    name = f"{stem}-{_secrets.token_hex(2)}.tar.gz"
    os.makedirs(dest_dir, exist_ok=True)
    path = os.path.join(dest_dir, name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o640)
    os.fchmod(fd, 0o640)   # not at the mercy of the umask
    with os.fdopen(fd, "wb") as fh:
        fh.write(blob)
        fh.flush()
        os.fsync(fh.fileno())
    if gid is not None:
        try:
            os.chown(path, -1, gid)
        except OSError:
            os.chmod(path, 0o600)
    return {"name": name, "path": path, "size": len(blob), "sha256": hashlib.sha256(blob).hexdigest(),
            "redaction": dict(redactor.counts)}
