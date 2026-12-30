"""5.59.0 outward alerting (spec 9.1, ADR-3): the alert manager, its durable outbox, the settings and the senders.

How it fits together
* The manager READS the health monitor's memory (`HealthMonitor.system_health()` and a few small readings, through one
  `source` object) on its own thread every 30 seconds. It never touches the archive database to decide anything.
* A condition opens an alert (after its own rule: two checks in a row, 15 minutes, or at once), reminds while it stays open
  and resolves after 10 clean minutes (flap damping). Quiet hours hold Warning and Info and send one summary at the end of
  the window; Critical ignores them unless the setting says otherwise. At most 20 messages an hour and 100 a day.
* Every message becomes one outbox record per channel (`logs/alerts-outbox.jsonl`), written before any attempt, so a restart
  loses nothing. The same thread delivers: 5 second timeouts, a first try and up to three retries after 5 s, 30 s and 2 min,
  then the record is marked failed and the channel shows on System health. A wrong address (a refusal or a 4xx answer) is
  not retried.
* The destination of a webhook and the mail password are secrets: write-only, kept in the credential store (never in the
  settings file, the outbox, the log or any API answer). The message text carries only fixed sentences, numbers and the
  operator's own instance label (see `scrub_text`): no names, e-mails, hosts, tokens, log lines or exception text.

Standard library only. Python 3.9 compatible. Time and the network are injected, so every rule is tested without either.
"""
import collections
import json
import logging
import os
import re
import secrets as _secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from urllib.parse import urlsplit

from server import backup_alerts
from server import obs_copy as copy
from server import obs_outbound as outbound

SETTINGS_FILE = "alerts.json"
STATE_FILE = "alerts-state.json"
OUTBOX_FILE = "alerts-outbox.jsonl"

TICK_S = 30
SLEEP_S = 1.0
CHECKS_IN_A_ROW = 2
WARNING_SUSTAIN_S = 15 * 60
CLEAN_S = 10 * 60
MISSED_RETRY_S = 5 * 60            # an open alert a channel could not take is sent again this long after the last failure, if nothing else has shown the channel works
PROBE_BACKOFF_S = (5 * 60, 30 * 60, 2 * 3600, 6 * 3600)      # waits before the 1st..4th probe of a channel that stays down; after the 4th the rest are released
LAST_PASS_SAVE_S = 60              # the time of the last pass is saved this often, so a restart after the clock was put back is noticed
CLOCK_STEP_S = 5.0                 # a pass that sees a time this much earlier than the last pass saw a clock step, not jitter
BACKOFF_S = (5, 30, 120)                 # waits before the 2nd, 3rd and 4th attempt
MAX_ATTEMPTS = len(BACKOFF_S) + 1
OUTBOX_PENDING_MAX = 200
OUTBOX_CRITICAL_RESERVE = 20           # of those places, 20 are kept for Critical messages (F-M5)
OUTSIDE_CAPS_PER_HOUR = 3              # messages of one kind that skip the caps, per hour (F-M5); the rest become one summary line
OUTBOX_KEEP_DONE = 100
OUTBOX_EXPIRE_S = 24 * 3600
OUTBOX_EXPIRE_RECORD_S = 14 * 86400    # the "Backup made" record (the off-server sha256) is kept 14 days; every other message 24 hours (design SW-M11)
RECORD_RETRY_S = 3600                  # after its four quick attempts a "Backup made" record is tried again every hour until it expires
RECORD_COND = "backup.made"
UNDELIVERED_KEEP_S = 30 * 86400
UNDELIVERED_MAX = 200
TEST_COOLDOWN_S = 30
HELD_BACK_RENOTIFY_S = 3600
MAX_TEXT = 1500
MAX_LABEL = 40
MAX_RECIPIENTS = 5
SUMMARY_LINES = 10
SEVERITIES = ("Info", "Warning", "Critical")
FORMATS = ("generic", "slack", "teams")
SECURITIES = ("starttls", "tls")
CHANNELS = ("webhook", "email")
SECRET_NAMES = ("webhook_url", "email_password")

# key, severity, label (the wording the Settings page shows), default on, default threshold
CONDITIONS = (
    ("health_critical", "Critical", "A System health item is Critical", True, None),
    ("health_warning", "Warning", "A System health item is Warning", True, None),
    ("archive_unavailable", "Critical", "The archive database is unavailable", True, None),
    ("unclean_restart", "Warning", "Stopped unexpectedly and restarted", True, None),
    ("refresh_failed", "Warning", "A scheduled refresh failed", True, 2),
    ("upgrade_failed", "Critical", "An upgrade failed or rolled back", True, None),
    ("settle_failed", "Warning", "The settle check after an upgrade did not pass", True, None),
    ("unexpected_errors", "Warning", "Unexpected errors (more than 5 an hour; Critical over 50)", True, None),
    ("update_available", "Info", "An update is available", False, None),
    # 5.72.0 (backups). The first three are always on: the settings page cannot turn them off (a pause, a folder fault or a security setting
    # change is never something an administrator should be able to silence by a switch). backup_result can be turned off with a warning.
    ("backup_result", "Warning", "A backup failed, or none has finished in time", True, None),
    ("backup_paused", "Critical", "Backups are paused", True, None),
    ("backup_folder", "Warning", "The backup folder can't be written or checked", True, None),
    ("backup_setting", "Warning", "Scheduled backups or the Backup made notice were turned off", True, None),
    ("backup_prune", "Warning", "Older backups could not be removed", True, None),
    ("backup_staging", "Warning", "A restore staging folder is left on this server", True, None),
    ("backup_ops", "Warning", "The backup schedule check or the backup records are failing", True, None),
)
ALWAYS_ON_CONDITIONS = ("backup_paused", "backup_folder", "backup_setting")
CONDITION_KEYS = tuple(c[0] for c in CONDITIONS)
REFRESH_JOBS = ("scheduled_refresh",)

DEFAULTS = {
    "v": 1,
    "webhook": {"configured": False, "host": None, "format": "generic"},
    "email": {"configured": False, "host": None, "port": 587, "security": "starttls", "username": None,
              "password_set": False, "from_address": None, "recipients": []},
    "conditions": {c[0]: {"enabled": c[3], "threshold": c[4]} for c in CONDITIONS},
    "quiet_hours": {"enabled": False, "start": "22:00", "end": "07:00", "zone": "server", "days": [],
                    "critical_ignores": True},
    "instance_label": "",
    "include_link": True,
    "site_address": "",
    "reminder_critical_hours": 1,
    "reminder_warning_hours": 6,
    "max_per_hour": 20,
    "max_per_day": 100,
}

# Wording for the alert text (the copy table in obs_copy has the test, delivered, refused and held-back lines; these cover the
# rest). Fixed sentences only.
def _one_change(text, n):
    return text.replace("more changes of this kind", "more change of this kind") if n == 1 else text


BOUND_TEXT = "{n} more changes of this kind in the last hour: see the Audit Log."

TEXT = {
    "reminder_prefix": "Still open, {severity}",
    "no_todo": "Open System health.",
    "link": "Open System health: {url}",
    "unclean": "The server stopped unexpectedly and has restarted.",
    "archive": "The archive database is unavailable.",
    "refresh": "A scheduled refresh has failed {n} times in a row.",
    "settle": "The new version did not pass its settle check.",
    "update": "An update to version {version} is available.",
    "summary_head": "[Summary] OPA Compliance Wizard{label}: {n} alerts were held during quiet hours.",
    "refused": "This address can't be used. It must start with https:// and must not point at this server or at a "
               "link-local address.",
    "dns": "The address could not be found. Check the name.",
    "tls": "The secure connection could not be set up. Check the certificate.",
    "network": "The server could not be reached.",
    "mail_status": "The mail server answered {status}. Check the settings.",
    "too_big": "The message was too long to send.",
    "failed": "Not delivered.",
    "no_secret": "The saved address or password could not be read. Save it again.",
    "not_configured": "Set up this channel and save it first.",
    "wait": "Wait a few seconds before sending another test.",
}
TODO_REFRESH = "Open the run in Activity and the matching lines in Logs."
TODO_UNCLEAN = "Open Logs at the time of the stop and download the diagnostics file."
TODO_ARCHIVE = "Check the disk, the folder's permissions and the open files."
TODO_SETTLE = "Roll back from Updates, or restart and watch."
TODO_UPDATE = "Open Updates."

_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
_HOST_RE = re.compile(r"^[A-Za-z0-9.:_-]{1,253}$")
_TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


class AlertError(Exception):
    """A rejected request. `status` is the HTTP status to answer; `reason` a short code; the message is for the person."""

    def __init__(self, message, status=400, reason="invalid", retry_after=None):
        Exception.__init__(self, message)
        self.status = status
        self.reason = reason
        self.retry_after = retry_after


# --------------------------------------------------------------------------------------------- text safety
_SCRUBS = (
    (re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"), ""),                       # e-mail addresses
    (re.compile(r"\b[a-z][a-z0-9+.-]*://\S+", re.I), ""),                    # URLs
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), ""),                        # IPv4 addresses
    (re.compile(r"\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}\b", re.I), ""),     # IPv6 addresses
    (re.compile(r"\b(?:[A-Za-z0-9-]+\.)+(?:com|net|org|io|dev|local|internal|lan|corp|cloud|app)\b", re.I), ""),
    (re.compile(r"\b[A-Za-z0-9_\-]{24,}\b"), ""),                            # token-shaped runs
    (re.compile(r"(?:/[\w.-]+){2,}"), ""),                                   # file paths
)


_redact_hook = None


def set_redactor(fn):
    """Installs the server's one redactor for alert text (a callable text -> text that knows this server's secrets, tenant details and
    environment names: the same module and sources as the log). Alert text leaves the server, so it passes through it after the pattern removal below."""
    global _redact_hook
    _redact_hook = fn


def scrub_text(text, limit=300):
    """Defence in depth for any text that comes from another part of the server before it goes outside: removes e-mail addresses, URLs,
    IP addresses, host names, token-shaped runs and paths and control characters, then the server's one redactor (secrets, tenant
    details, environment names), and caps the length."""
    s = "".join(ch if ch >= " " and ch != "\x7f" else " " for ch in str(text or ""))
    for pattern, repl in _SCRUBS:
        s = pattern.sub(repl, s)
    if _redact_hook is not None:
        try:
            s = _redact_hook(s)
        except Exception:
            s = ""      # when the redactor fails nothing goes outside
    s = re.sub(r"\s{2,}", " ", s).strip()
    return s[:limit]


def _sentence(text):
    t = (text or "").strip()
    return t if not t or t[-1] in ".!?" else t + "."


def _iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _short_day(t):
    d = datetime.fromtimestamp(t, timezone.utc)
    return "%d %s" % (d.day, d.strftime("%b"))


def _atomic_write(path, data, mode=0o600):
    tmp = "%s.%d.tmp" % (path, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.replace(tmp, path)


def _read_json(path, default):
    try:
        with open(path, "rb") as f:
            data = json.loads(f.read().decode("utf-8"))
        return data if isinstance(data, type(default)) else default
    except (OSError, ValueError):
        return default


def _deep(d):
    return json.loads(json.dumps(d))


# --------------------------------------------------------------------------------------------- settings validation
def valid_address(addr):
    return isinstance(addr, str) and len(addr) <= 254 and bool(_EMAIL_RE.match(addr)) and ".." not in addr


def _bool(v, name):
    if not isinstance(v, bool):
        raise AlertError("%s must be true or false." % name)
    return v


def _int(v, name, lo, hi):
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise AlertError("%s must be a whole number from %d to %d." % (name, lo, hi))
    return v


def _zone(name):
    if name in ("", None, "server"):
        return "server"
    if not isinstance(name, str) or len(name) > 64 or not re.match(r"^[A-Za-z0-9_+./-]+$", name):
        raise AlertError("The time zone is not recognised.")
    try:
        from zoneinfo import ZoneInfo
        ZoneInfo(name)
    except Exception:
        raise AlertError("The time zone is not recognised.")
    return name


def validate_secret_webhook(url, own_ports=()):
    """The address is HTTPS with no credentials, and (if it is an IP address) not a refused one. DNS names are checked
    again, at the moment of sending."""
    host, port, _path = outbound.check_url(url)       # raises OutboundError
    if port in set(own_ports or ()):
        raise outbound.OutboundError(outbound.R_OWN_PORT)
    import ipaddress
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host
    why = outbound.refusal(host)
    if why:
        raise outbound.OutboundError(why)
    return host


def merge_settings(current, update, own_ports=()):
    """(new_settings, changes). `update` is the body of POST /api/alerts/settings (AlertSettingsUpdate). Pure: no secret
    is stored here. `changes` lists the setting names touched, `secrets` which secret values arrived (names only)."""
    if not isinstance(update, dict):
        raise AlertError("The request must be a JSON object.")
    unknown = set(update) - {"webhook_url", "webhook_format", "email_password", "settings"}
    if unknown:
        raise AlertError("Unknown field: %s." % sorted(unknown)[0][:40])
    new = _deep(current)
    changes = []
    secrets_in = {}

    wurl = update.get("webhook_url")
    if wurl is not None:
        if not isinstance(wurl, str):
            raise AlertError("The webhook address must be text.")
        if wurl.strip() == "":
            new["webhook"].update({"configured": False, "host": None})
            secrets_in["webhook_url"] = ""
            changes.append("webhook_removed")
        else:
            try:
                host = validate_secret_webhook(wurl.strip(), own_ports)
            except outbound.OutboundError as exc:
                raise AlertError(TEXT["refused"] if exc.reason != outbound.R_URL else
                                 "The webhook address is not a valid web address.", reason=exc.reason)
            new["webhook"].update({"configured": True, "host": host})
            secrets_in["webhook_url"] = wurl.strip()
            changes.append("webhook_url")
    fmt = update.get("webhook_format")
    if fmt is not None:
        if fmt not in FORMATS:
            raise AlertError("The webhook format must be generic, slack or teams.")
        if fmt != new["webhook"].get("format"):
            changes.append("webhook_format")
        new["webhook"]["format"] = fmt
    pw = update.get("email_password")
    if pw is not None:
        if not isinstance(pw, str) or len(pw) > 512 or any(ord(c) < 32 for c in pw):
            raise AlertError("The e-mail password is not valid.")
        secrets_in["email_password"] = pw
        new["email"]["password_set"] = pw != ""
        changes.append("email_password" if pw else "email_password_removed")

    s = update.get("settings")
    if s is not None:
        if not isinstance(s, dict):
            raise AlertError("settings must be an object.")
        _merge_plain(new, s, changes)
    # The stored mail password belongs to the mail server and account it was entered for: if either changes without a new password in
    # the same save, it is removed, so it can never be sent to a server somebody else typed in.
    if "email_password" not in secrets_in and current.get("email", {}).get("password_set") and any(
            new["email"].get(k) != current["email"].get(k) for k in ("host", "port", "security", "username")):
        secrets_in["email_password"] = ""
        new["email"]["password_set"] = False
        changes.append("email_password_removed")
    if current.get("email", {}).get("host") and not new["email"].get("host"):
        changes.append("email_removed")
        if "email_password" not in secrets_in and current["email"].get("password_set"):
            secrets_in["email_password"] = ""
            new["email"]["password_set"] = False
            changes.append("email_password_removed")
    _finish_email(new)
    return new, changes, secrets_in


def _merge_plain(new, s, changes):
    allowed = {"email", "conditions", "quiet_hours", "instance_label", "include_link", "site_address",
               "reminder_critical_hours", "reminder_warning_hours", "max_per_hour", "max_per_day", "webhook"}
    unknown = set(s) - allowed
    if unknown:
        raise AlertError("Unknown setting: %s." % sorted(unknown)[0][:40])
    if "webhook" in s and isinstance(s["webhook"], dict) and "format" in s["webhook"]:
        fmt = s["webhook"]["format"]
        if fmt not in FORMATS:
            raise AlertError("The webhook format must be generic, slack or teams.")
        if fmt != new["webhook"]["format"]:
            changes.append("webhook_format")
        new["webhook"]["format"] = fmt
    if "email" in s:
        e = s["email"]
        if not isinstance(e, dict):
            raise AlertError("email must be an object.")
        em = new["email"]
        for k in e:
            if k not in ("host", "port", "security", "username", "from_address", "recipients"):
                raise AlertError("Unknown e-mail setting: %s." % str(k)[:40])
        if "host" in e:
            h = (e["host"] or "").strip() if isinstance(e["host"], str) or e["host"] is None else None
            if h is None or (h and not _HOST_RE.match(h)):
                raise AlertError("The mail server name is not valid.")
            em["host"] = h or None
        if "port" in e:
            em["port"] = _int(e["port"], "The mail port", 1, 65535)
        if "security" in e:
            if e["security"] not in SECURITIES:
                raise AlertError("The mail security must be starttls or tls.")
            em["security"] = e["security"]
        if "username" in e:
            u = e["username"]
            if u is not None and (not isinstance(u, str) or len(u) > 254 or any(ord(c) < 32 for c in u)):
                raise AlertError("The mail user name is not valid.")
            em["username"] = (u or "").strip() or None
        if "from_address" in e:
            f = e["from_address"]
            f = (f or "").strip() if f is None or isinstance(f, str) else None
            if f is None or (f and not valid_address(f)):
                raise AlertError("The from address is not a valid e-mail address.")
            em["from_address"] = f or None
        if "recipients" in e:
            r = e["recipients"]
            if not isinstance(r, list) or len(r) > MAX_RECIPIENTS:
                raise AlertError("Use up to %d recipients." % MAX_RECIPIENTS)
            out = []
            for a in r:
                a = a.strip() if isinstance(a, str) else a
                if not valid_address(a):
                    raise AlertError("Each recipient must be an e-mail address.")
                if a.lower() not in [x.lower() for x in out]:
                    out.append(a)
            em["recipients"] = out
        changes.append("email")
    if "conditions" in s:
        cl = s["conditions"]
        if not isinstance(cl, list):
            raise AlertError("conditions must be a list.")
        for c in cl:
            if not isinstance(c, dict) or c.get("key") not in CONDITION_KEYS:
                raise AlertError("Unknown condition.")
            slot = new["conditions"][c["key"]]
            if "enabled" in c:
                slot["enabled"] = _bool(c["enabled"], "enabled")
                if c["key"] in ALWAYS_ON_CONDITIONS and not slot["enabled"]:
                    raise AlertError("This alert can't be turned off.")
            if "threshold" in c and c["threshold"] is not None:
                if c["key"] != "refresh_failed":
                    raise AlertError("Only the refresh condition has a threshold.")
                slot["threshold"] = _int(c["threshold"], "The refresh threshold", 1, 5)
        changes.append("conditions")
    if "quiet_hours" in s:
        q = s["quiet_hours"]
        if not isinstance(q, dict):
            raise AlertError("quiet_hours must be an object.")
        nq = new["quiet_hours"]
        for k, v in q.items():
            if k == "enabled" or k == "critical_ignores":
                nq[k] = _bool(v, k)
            elif k in ("start", "end"):
                if not isinstance(v, str) or not _TIME_RE.match(v):
                    raise AlertError("Quiet hours times look like 22:00.")
                nq[k] = v
            elif k == "zone":
                nq[k] = _zone(v)
            elif k == "days":
                if not isinstance(v, list) or any(isinstance(d, bool) or not isinstance(d, int) or not 0 <= d <= 6 for d in v):
                    raise AlertError("Days are numbers from 0 (Monday) to 6 (Sunday).")
                nq[k] = sorted(set(v)) if len(set(v)) < 7 else []
            else:
                raise AlertError("Unknown quiet hours setting.")
        changes.append("quiet_hours")
    if "instance_label" in s:
        v = s["instance_label"]
        if not isinstance(v, str) or len(v.strip()) > MAX_LABEL or any(ord(c) < 32 or ord(c) == 127 for c in v):
            raise AlertError("The instance label is at most %d characters of plain text." % MAX_LABEL)
        new["instance_label"] = v.strip()
        changes.append("instance_label")
    if "include_link" in s:
        new["include_link"] = _bool(s["include_link"], "include_link")
        changes.append("include_link")
    if "site_address" in s:
        new["site_address"] = _site(s["site_address"])
        changes.append("site_address")
    for k, lo, hi in (("reminder_critical_hours", 1, 168), ("reminder_warning_hours", 1, 168),
                      ("max_per_hour", 1, 1000), ("max_per_day", 1, 10000)):
        if k in s:
            new[k] = _int(s[k], k, lo, hi)
            changes.append(k)
    if new["max_per_day"] < new["max_per_hour"]:
        raise AlertError("The daily limit cannot be lower than the hourly limit.")


def _site(v):
    if v in (None, ""):
        return ""
    if not isinstance(v, str) or len(v) > 200:
        raise AlertError("The site address must be an https:// address.")
    try:
        p = urlsplit(v.strip())
        host = p.hostname
        p.port
    except ValueError:
        raise AlertError("The site address must be an https:// address.")
    if p.scheme != "https" or not host or not _HOST_RE.match(host) or p.username or p.password or p.query or p.fragment:
        raise AlertError("The site address must be an https:// address with no sign-in details.")
    return v.strip().rstrip("/")


def _finish_email(new):
    e = new["email"]
    if e.get("host"):
        if not e.get("from_address") or not e.get("recipients"):
            raise AlertError("The e-mail channel needs a from address and at least one recipient.")
        e["configured"] = True
    else:
        e["configured"] = False


# --------------------------------------------------------------------------------------------- the manager
class Source(object):
    """What the manager reads. `MonitorSource` adapts the health monitor; tests pass a fake."""

    def health(self):
        return {"sections": []}

    def alert_meta(self):
        """5.72.0: {"items": {row key: alert fields}, "hold": [prefixes], "close": {alert key: clear text}} from the backup rows (never in the public API)."""
        return {}

    def job_failures(self):
        return {}

    def last_restart(self):
        return None

    def settle(self):
        return {"state": "none"}

    def update_available(self):
        return None

    def breaker_open(self):
        return False


class MonitorSource(Source):
    """Reads a `HealthMonitor` (memory only) through its public readers only."""

    def __init__(self, monitor):
        self.m = monitor

    def health(self):
        return self.m.system_health()

    def alert_meta(self):
        return self.m.alert_meta()

    def job_failures(self):
        return self.m.job_failure_counts()

    def last_restart(self):
        prev = self.m.marker.previous
        return dict(prev) if prev else None

    def settle(self):
        return self.m.settle

    def update_available(self):
        try:
            from server.updater import service
            st = service.load()["state"]
            latest = st.get("latest_version")
            return latest if latest and service.newer(latest, self.m.version) else None
        except Exception:
            return None

    def breaker_open(self):
        try:
            return bool(self.m.archive_breaker_open())
        except Exception:
            return False


class Candidate(object):
    __slots__ = ("key", "cond", "severity", "what", "todo", "mode", "check_id", "item", "caps", "clear_text")

    def __init__(self, key, cond, severity, what, todo, mode, check_id=None, item=None, caps=True, clear_text=None):
        self.key, self.cond, self.severity, self.what, self.todo = key, cond, severity, what, todo
        self.mode, self.check_id, self.item = mode, check_id, item
        self.caps, self.clear_text = caps, clear_text


_CHECK_RX = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")


def _check_of(key):
    """The System health item an alert key names ('health_critical|process.open_files' -> 'process.open_files'), or None."""
    tail = str(key or "").rsplit("|", 1)[-1]
    return tail if _CHECK_RX.match(tail) else None


def _opened_fields(key, alert, state=None):
    """The log fields that say WHICH item an alert is about and how bad it is (the timeline sentence needs both)."""
    out = {}
    check = _check_of(key)
    if check:
        out["check"] = check
    sev = {"Critical": "critical", "Warning": "warning"}.get(alert.get("severity"))
    if state or sev:
        out["state"] = state or sev
    return out


def _alert_fields(rec):
    out = {}
    if rec.get("channel") in ("webhook", "email"):
        out["channel"] = rec["channel"]
    if rec.get("check"):
        out["check"] = rec["check"]
    return out


class AlertManager(object):
    def __init__(self, data_dir, source=None, clock=time.time, secret_get=None, secret_set=None, secret_delete=None,
                 post_fn=None, mail_fn=None, log_fn=None, audit_fn=None, own_ports_fn=None, env_site=None):
        self.data_dir = data_dir
        self.logs_dir = os.path.join(data_dir, "logs")
        self.source = source or Source()
        self.clock = clock
        self._secret_get = secret_get or (lambda name: None)
        self._secret_set = secret_set or (lambda name, value: None)
        self._secret_delete = secret_delete or (lambda name: None)
        self._post = post_fn or self._default_post
        self._mail = mail_fn or self._default_mail
        self._log_fn = log_fn
        self._audit_fn = audit_fn
        self._own_ports_fn = own_ports_fn or (lambda: ())
        self._env_site = env_site
        self._lock = threading.RLock()
        self._settings_path = os.path.join(data_dir, SETTINGS_FILE)
        self._state_path = os.path.join(data_dir, STATE_FILE)
        self._outbox_path = os.path.join(self.logs_dir, OUTBOX_FILE)
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread = None
        self.on_outcome = None             # called (outside this manager's lock) after each delivery outcome, so System health shows the channel row at once
        self._last_eval = 0.0
        self._last_now = None              # the wall time of the previous pass: a pass that sees an earlier time knows the clock was stepped back
        self._cand = {}                    # alert key -> {"first", "checks", "last_check"}
        self._closers = {}                 # alert key -> the clear text the provider gives for it on this pass
        self._hold = []                    # alert-key prefixes the provider could not evaluate on the last pass (never cleared by absence)
        self._outside = {}                 # condition -> {"sent": [times], "extra": n}: the bound on alerts that skip the caps (F-M5)
        self._tests = {}                   # channel -> last test time (monotonic-ish clock value)
        self.settings = self._load_settings()
        st = _read_json(self._state_path, {})
        self.state = {
            "open": st.get("open") if isinstance(st.get("open"), dict) else {},
            "sent": [t for t in st.get("sent", []) if isinstance(t, (int, float))],
            "held": st.get("held") if isinstance(st.get("held"), dict) else {},
            "was_quiet": bool(st.get("was_quiet")),
            "held_back": int(st.get("held_back") or 0),
            "held_back_day": st.get("held_back_day"),
            "cap_notified_at": float(st.get("cap_notified_at") or 0),
            "last": st.get("last") if isinstance(st.get("last"), dict) else {},
            "fails": st.get("fails") if isinstance(st.get("fails"), dict) else {},
            "missed_at": {c: float(v) for c, v in (st.get("missed_at") or {}).items() if isinstance(v, (int, float))} if isinstance(st.get("missed_at"), dict) else {},
            "missed": {c: [x for x in v if isinstance(x, str)][-50:] for c, v in (st.get("missed") or {}).items() if isinstance(v, list)} if isinstance(st.get("missed"), dict) else {},
            "missed_n": {c: int(v) for c, v in (st.get("missed_n") or {}).items() if isinstance(v, int)} if isinstance(st.get("missed_n"), dict) else {},
            "permanent": {c: True for c, v in (st.get("permanent") or {}).items() if v} if isinstance(st.get("permanent"), dict) else {},
            "outage": {c: True for c, v in (st.get("outage") or {}).items() if v} if isinstance(st.get("outage"), dict) else {},
            "last_pass": float(st.get("last_pass") or 0) if isinstance(st.get("last_pass"), (int, float)) else 0.0,
            "seen_oneshot": st.get("seen_oneshot") if isinstance(st.get("seen_oneshot"), list) else [],
            "undelivered": [u for u in (st.get("undelivered") or []) if isinstance(u, dict) and isinstance(u.get("ref"), str)][-UNDELIVERED_MAX:],
        }
        self._loop_at = time.monotonic()                   # the alert thread stamps this every pass (design H5)
        self._last_resort_at = None
        self.outbox = self._load_outbox()
        now0 = self.clock()
        if self.state["last_pass"] > now0 + CLOCK_STEP_S:
            self._last_now = self.state["last_pass"]       # the clock is earlier than at the last pass before the restart: the first pass rebases (M5)
        for r in self.outbox:
            if r["state"] == "pending" and isinstance(r.get("next_at"), (int, float)) and float(r["next_at"]) > now0 + RECORD_RETRY_S:
                r["next_at"] = now0 + RECORD_RETRY_S          # no wait is longer than the longest retry gap, whatever time the file was written at
        self._last_pass_saved = now0
        self._expire_outbox(now0)

    # ------------------------------------------------------------------ plumbing
    def _log(self, level, event, msg, **fields):
        fn = self._log_fn
        if fn is None:
            return
        try:
            fn(level, event, msg, **fields)
        except Exception as exc:     # a log line never stops an alert; the loss is noted on the process log (the journal)
            logging.getLogger("ocw.alerts").warning("alert log line lost: %s %s", event, type(exc).__name__)

    def _audit(self, action, details):
        fn = self._audit_fn
        if fn is None:
            return
        try:
            fn(action, details)
        except Exception as exc:
            logging.getLogger("ocw.alerts").warning("alert audit line lost: %s %s", action, type(exc).__name__)

    def _load_settings(self):
        raw = _read_json(self._settings_path, {})
        s = _deep(DEFAULTS)
        for k in ("webhook", "email", "quiet_hours"):
            if isinstance(raw.get(k), dict):
                s[k].update({kk: vv for kk, vv in raw[k].items() if kk in s[k]})
        if isinstance(raw.get("conditions"), dict):
            for ck, cv in raw["conditions"].items():
                if ck in s["conditions"] and isinstance(cv, dict):
                    s["conditions"][ck].update({kk: vv for kk, vv in cv.items() if kk in ("enabled", "threshold")})
        for k in ("instance_label", "include_link", "site_address", "reminder_critical_hours", "reminder_warning_hours",
                  "max_per_hour", "max_per_day"):
            if k in raw and isinstance(raw[k], type(DEFAULTS[k])):
                s[k] = raw[k]
        return s

    def _save_settings(self):
        os.makedirs(self.data_dir, exist_ok=True)
        _atomic_write(self._settings_path, json.dumps(self.settings, indent=1, sort_keys=True).encode("utf-8"))

    def _save_state(self):
        try:
            data = dict(self.state)
            data["sent"] = [t for t in self.state["sent"] if self.clock() - t < 86400 + 60]
            blob = json.dumps(data, sort_keys=True).encode("utf-8")
            if blob == getattr(self, "_state_blob", None):
                return
            _atomic_write(self._state_path, blob)
            self._state_blob = blob
        except OSError:
            self._log("WARN", "alerts.delivery_failed", "Alert state could not be saved.", outcome="failed", kind="disk_full")

    def _load_outbox(self):
        out = []
        try:
            with open(self._outbox_path, "rb") as f:
                for line in f:
                    try:
                        r = json.loads(line.decode("utf-8"))
                    except ValueError:
                        continue
                    if isinstance(r, dict) and r.get("id") and r.get("channel") in CHANNELS and isinstance(r.get("payload"), dict):
                        out.append(r)
        except FileNotFoundError:
            pass                                          # no outbox yet
        except OSError as exc:
            self._log("ERROR", "alerts.delivery_failed", "The alert outbox could not be read.", outcome="failed", kind="disk_full" if getattr(exc, "errno", None) == 28 else "bug",
                      err=type(exc).__name__)
        return out

    def _save_outbox(self):
        done = [r for r in self.outbox if r["state"] != "pending"][-OUTBOX_KEEP_DONE:]
        pending = [r for r in self.outbox if r["state"] == "pending"]
        keep = set(id(r) for r in done + pending)
        self.outbox = [r for r in self.outbox if id(r) in keep]
        try:
            os.makedirs(self.logs_dir, exist_ok=True)
            data = b"".join(json.dumps(r, sort_keys=True).encode("utf-8") + b"\n" for r in self.outbox)
            _atomic_write(self._outbox_path, data)
        except OSError:
            self._log("WARN", "alerts.delivery_failed", "The alert outbox could not be saved.", outcome="failed", kind="disk_full")

    def _expire_outbox(self, now):
        """A pending message older than its limit is dropped with `alerts.expired` in the log. A "Backup made" record that expires (or that
        fails for good) is also remembered, so its backup is marked "record not delivered" and the A22 row can say how many (design SW-M11)."""
        changed = False
        for r in self.outbox:
            is_record = (r.get("payload") or {}).get("condition") == RECORD_COND
            limit = OUTBOX_EXPIRE_RECORD_S if is_record else OUTBOX_EXPIRE_S
            if r["state"] == "pending" and now - float(r.get("created") or now) > limit:
                r["state"], r["reason"] = "failed", "expired"
                changed = True
                self._log("WARN", "alerts.expired", "An alert message expired before it was delivered.", outcome="failed", channel=r.get("channel"),
                          condition=(r.get("payload") or {}).get("condition"), minutes=int(limit // 60))
                self._remember_missed(r, now)
                if is_record:
                    self._remember_undelivered(r, "expired", now)
        if changed:
            waiting = {r["channel"] for r in self.outbox if r["state"] == "pending"}
            for ch in list(self.state.get("retry", {})):
                if ch not in waiting:
                    self.state["retry"].pop(ch, None)           # nothing is waiting to be tried again, so the "next try" note goes (M8)
            self._save_outbox()
            self._save_state()

    def _remember_undelivered(self, r, why, now):
        ref = (r.get("payload") or {}).get("reference")
        if isinstance(ref, str) and r.get("channel") in CHANNELS:
            u = [x for x in self.state["undelivered"] if now - float(x.get("at") or 0) < UNDELIVERED_KEEP_S]
            if not any(x["ref"] == ref and x.get("channel") == r["channel"] for x in u):
                u.append({"ref": ref, "channel": r["channel"], "at": now, "why": str(why)[:30]})
            self.state["undelivered"] = u[-UNDELIVERED_MAX:]

    def undelivered_records(self):
        """[{ref, channel, at, why}]: "Backup made" records that never reached a channel (expired or refused), newest 30 days. Read by the backup rows."""
        now = self.clock()
        with self._lock:
            return [dict(x) for x in self.state["undelivered"] if now - float(x.get("at") or 0) < UNDELIVERED_KEEP_S]

    def open_keys(self):
        """The keys of the alerts open now (for /healthz?strict=1)."""
        with self._lock:
            return list(self.state["open"].keys())

    def loop_age(self):
        """Seconds since the alert thread last went round its loop (monotonic clock)."""
        return max(0.0, time.monotonic() - self._loop_at)

    def last_resort_send(self, text=None):
        """A24: one message straight to each channel, outside the outbox and the caps, for when the alert thread itself has stopped.
        Tried once per channel; returns how many channels took it. Never raises."""
        sent = 0
        now = self.clock()
        try:
            payload = self._payload(text or LAST_RESORT_TEXT, "Critical", "alert_thread", "open", None, None, now)
            channels = list(self.channels_configured())
        except Exception as exc:      # noqa: BLE001
            self._log("ERROR", "alerts.last_resort_failed", "The last-resort message could not be built.", outcome="failed", err=type(exc).__name__)
            return 0
        for ch in channels:
            try:
                self._deliver(ch, payload)
                sent += 1
            except Exception as exc:      # noqa: BLE001
                self._log("ERROR", "alerts.last_resort_failed", "The last-resort message was not delivered.", outcome="failed", channel=ch,
                          err=type(exc).__name__, reason=getattr(exc, "reason", None))
        self._last_resort_at = now
        self._log("ERROR" if not sent else "WARN", "alerts.last_resort", "The alert thread had stopped; a last-resort message was sent.",
                  outcome="ok" if sent else "failed", count=sent)
        return sent

    # ------------------------------------------------------------------ settings API
    def own_ports(self):
        try:
            return tuple(self._own_ports_fn() or ())
        except Exception:
            return ()

    def site_address(self):
        site = self.settings.get("site_address") or ""
        if not site and self._env_site:
            try:
                site = _site(self._env_site)
            except AlertError:
                site = ""
        return site

    def channels_configured(self):
        out = []
        if self.settings["webhook"].get("configured"):
            out.append("webhook")
        if self.settings["email"].get("configured"):
            out.append("email")
        return out

    def view(self):
        """The body of GET /api/alerts/settings (AlertSettings). Secrets are never in it: the webhook shows its host only
        and the mail password only whether one is set."""
        with self._lock:
            s = self.settings
            last = self.state["last"]
            conds = []
            for key, sev, label, _on, _thr in CONDITIONS:
                c = s["conditions"][key]
                conds.append({"key": key, "enabled": bool(c["enabled"]), "severity": sev, "label": label,
                              "threshold": c.get("threshold")})
            w, e = s["webhook"], s["email"]
            return {
                "webhook": {"configured": bool(w["configured"]), "host": w.get("host"), "format": w["format"],
                            "last_result": last.get("webhook")},
                "email": {"configured": bool(e["configured"]), "host": e.get("host"), "port": e["port"],
                          "security": e["security"], "username": e.get("username"), "password_set": bool(e["password_set"]),
                          "from_address": e.get("from_address"), "recipients": list(e.get("recipients") or []),
                          "last_result": last.get("email")},
                "conditions": conds,
                "quiet_hours": dict(s["quiet_hours"], days=list(s["quiet_hours"].get("days") or range(7))),
                "instance_label": s["instance_label"],
                "include_link": bool(s["include_link"]),
                "site_address_set": bool(self.site_address()),
                "site_address": s.get("site_address") or None,
                "reminder_critical_hours": s["reminder_critical_hours"],
                "reminder_warning_hours": s["reminder_warning_hours"],
                "max_per_hour": s["max_per_hour"],
                "max_per_day": s["max_per_day"],
            }

    def check_update(self, update):
        """Validates a settings save without changing anything (the dry run). Raises AlertError."""
        with self._lock:
            merge_settings(self.settings, update, self.own_ports())

    def apply_update(self, update):
        """Validates and saves. Returns (view, changes): `changes` are setting names and secret names only, never values.
        Secrets go to the credential store first; if that fails nothing else is saved."""
        with self._lock:
            new, changes, secrets_in = merge_settings(self.settings, update, self.own_ports())
            try:
                for name, value in secrets_in.items():
                    if value == "":
                        self._secret_delete(name)
                    else:
                        self._secret_set(name, value)
            except Exception:
                raise AlertError("The secret could not be saved: this server has no secure store available.",
                                 status=503, reason="secret_store")
            self.settings = new
            self._save_settings()
            if self.state["permanent"]:
                self.state["permanent"] = {}                     # settings were saved: a channel that refused for good is tried again
                for ch in self.state.get("missed", {}):
                    self.state["missed_at"][ch] = 0.0
                    self.state["missed_n"].pop(ch, None)
                self._save_state()
            self._wake.set()
        return self.view(), changes

    # ------------------------------------------------------------------ tests (send a test)
    def send_test(self, channel):
        """Sends the fixed test message to one channel now (not through the outbox, not counted by the limits).
        Returns {"ok": bool, "message": str}. Raises AlertError 400/409/429."""
        if channel not in CHANNELS:
            raise AlertError("The channel must be webhook or email.")
        now = self.clock()
        with self._lock:
            if not self.settings[channel].get("configured"):
                raise AlertError(TEXT["not_configured"], status=409, reason="not_configured")
            last = self._tests.get(channel)
            if last is not None and now - last < TEST_COOLDOWN_S:
                raise AlertError(TEXT["wait"], status=429, reason="rate_limited",
                                 retry_after=int(TEST_COOLDOWN_S - (now - last)) + 1)
            self._tests[channel] = now
        payload = self._payload(copy.ALERT_TEMPLATES["test"], "Info", "test", "test", None, None, now)
        try:
            self._deliver(channel, payload)
            ok, msg = True, copy.COPY["alert_test_delivered"]
        except outbound.OutboundError as exc:
            ok, msg = False, self.describe(channel, exc)
        except Exception:
            ok, msg = False, TEXT["failed"]
        with self._lock:
            self._note_result(channel, ok, now, msg)
            if ok:
                self.state["permanent"].pop(channel, None)               # a test that works: the channel is no longer held as refused
            self._save_state()
        self._fire_outcome()
        self._audit("alerts.test", {"channel": channel, "outcome": "delivered" if ok else "failed"})
        return {"ok": ok, "message": msg}

    def describe(self, channel, exc):
        r = getattr(exc, "reason", None)
        if r == outbound.R_STATUS:
            if channel == "email":
                return TEXT["mail_status"].format(status=exc.status)
            return copy.COPY["alert_test_refused"].format(status=exc.status)
        if r == outbound.R_REDIRECT:
            return copy.COPY["alert_test_refused"].format(status=exc.status)
        if r == outbound.R_TIMEOUT:
            return copy.COPY["alert_test_timeout"]
        if r in (outbound.R_SCHEME, outbound.R_URL, outbound.R_USERINFO, outbound.R_REFUSED, outbound.R_OWN_PORT):
            return TEXT["refused"]
        if r == outbound.R_DNS:
            return TEXT["dns"]
        if r == outbound.R_TLS:
            return TEXT["tls"]
        if r == outbound.R_NETWORK:
            return TEXT["network"]
        if r == outbound.R_TOO_BIG:
            return TEXT["too_big"]
        if r == "no_secret":
            return TEXT["no_secret"]
        return TEXT["failed"]

    def _note_retry(self, rec, err, now):
        """A failed attempt that will be tried again is visible now: one log line (no address) and a note on the channel's row, not only after the last try."""
        ch = rec["channel"]
        why = self.describe(ch, err).split(". ")[0].rstrip(".").strip()
        why = why[:1].lower() + why[1:]
        at = datetime.fromtimestamp(float(rec["next_at"]), timezone.utc).strftime("%H:%M UTC")
        self.state.setdefault("retry", {})[ch] = "The last try failed (%s). Next try at %s." % (why, at)
        self._log("WARN", "alerts.attempt_failed", "Alert delivery failed (try %d of %d); next try at %s." % (min(rec["attempts"], MAX_ATTEMPTS), MAX_ATTEMPTS, at),
                  outcome="failed", attempt=int(rec["attempts"]), reason=str(err.reason)[:40], kind="timeout" if err.reason == outbound.R_TIMEOUT else "vendor_api", **_alert_fields(rec))

    def _note_result(self, channel, ok, now, msg):
        self.state.get("retry", {}).pop(channel, None)
        self.state["last"][channel] = ("Delivered %s" if ok else "Failed %s") % _short_day(now)
        n = 0 if ok else int(self.state["fails"].get(channel, 0)) + 1
        self.state["fails"][channel] = n
        if not ok:
            self.state.setdefault("why", {})[channel] = msg

    # ------------------------------------------------------------------ message building
    def _link(self):
        if not self.settings["include_link"]:
            return None
        site = self.site_address()
        return (site + "/#/health") if site else None

    def _label(self):
        return self.settings["instance_label"]

    def _since(self, opened_at, now):
        a = datetime.fromtimestamp(opened_at, timezone.utc)
        b = datetime.fromtimestamp(now, timezone.utc)
        return a.strftime("%H:%M UTC") if a.date() == b.date() else a.strftime("%d %b %H:%M UTC")

    def _payload(self, text, severity, cond, state, opened_at, reference, now):
        link = self._link()
        if link and state != "test":
            text = text + " " + TEXT["link"].format(url=link)
        return {"text": text[:MAX_TEXT], "severity": severity, "condition": cond, "state": state,
                "instance": self._label(), "opened_at": _iso(opened_at) if opened_at else None,
                "reference": reference, "url": link if state != "test" else None}

    def _opened_text(self, alert, now, reminder=False):
        label = self._label()
        sev = TEXT["reminder_prefix"].format(severity=alert["severity"]) if reminder else alert["severity"]
        t = copy.ALERT_TEMPLATES["opened"].format(
            severity=sev, label=label, what=_sentence(alert["what"]), todo=_sentence(alert["todo"] or TEXT["no_todo"]),
            since=self._since(alert["opened_at"], now), reference=alert["ref"])
        return t if label else t.replace(" ()", "", 1)

    @staticmethod
    def _plain_close(alert):
        """True when the close is a notice that the alert was set aside, not a recovery (the schedule was turned off): plain text, Info."""
        return bool(alert.get("clear_text")) and scrub_text(alert["clear_text"], 200) in {scrub_text(t, 200) for t in backup_alerts.PLAIN_CLOSE_TEXTS}

    def _resolved_text(self, alert, now):
        label = self._label()
        if self._plain_close(alert):
            return _sentence(alert["clear_text"])
        if alert.get("clear_text"):
            t = "[Resolved] OPA Compliance Wizard (%s): %s" % (label, _sentence(alert["clear_text"]))
            return t if label else t.replace(" ()", "", 1)
        dur = max(1, int((now - alert["opened_at"]) // 60))
        d = "%d minute%s" % (dur, "" if dur == 1 else "s") if dur < 120 else "%d hours" % (dur // 60)
        t = copy.ALERT_TEMPLATES["resolved"].format(label=label, what=_sentence(alert["what"]), duration=d)
        return t if label else t.replace(" ()", "", 1)

    # ------------------------------------------------------------------ the decision: open, remind, resolve
    def tick(self, now=None):
        """One pass: evaluate the conditions, flush quiet hours, deliver what is due. Safe to call from tests."""
        now = self.clock() if now is None else now
        self._clock_step_check(now)
        if now - getattr(self, "_last_pass_saved", 0.0) >= LAST_PASS_SAVE_S or now < getattr(self, "_last_pass_saved", 0.0):
            with self._lock:
                self.state["last_pass"] = now
                self._last_pass_saved = now
                self._save_state()
        try:
            if now - self._last_eval >= TICK_S or self._last_eval == 0.0:
                self._last_eval = now
                self.evaluate(now)
        except Exception as exc:
            self._log("ERROR", "alerts.delivery_failed", "Alert evaluation failed.", outcome="failed", kind="bug", err=type(exc).__name__)
        self.deliver_due(now)

    def _closer_text(self, key):
        """The clear text a provider named for this alert key: an exact key, or a key ending in "|" that the alert key starts with (one closer for
        an alert whose key carries a reason code that the closing side does not know)."""
        if key in self._closers:
            return self._closers[key]
        for k, text in self._closers.items():
            if k.endswith("|") and key.startswith(k):
                return text
        return None

    def _clock_step_check(self, now):
        """The wall clock went back since the last pass (a resumed VM, a time sync): every time this manager kept ahead of the new time would hold
        evaluation, retries and clears until the clock caught up, so alerts opened late or never. Rebase them to the new time, once, and log it."""
        last, self._last_now = self._last_now, now
        if last is None or now >= last - CLOCK_STEP_S:
            return
        with self._lock:
            self._last_eval = 0.0
            for a in self.state["open"].values():
                for f in ("opened_at", "last_sent", "clean_since"):
                    if isinstance(a.get(f), (int, float)) and a[f] > now:
                        a[f] = now
            for c in self._cand.values():
                if c.get("first", 0) > now:
                    c["first"] = now
            for r in self.outbox:
                if r["state"] == "pending" and float(r["next_at"]) > now:
                    r["next_at"] = now
            self.state["sent"] = [min(t, now) for t in self.state["sent"]]
            for ch, v in list(self.state.get("missed_at", {}).items()):
                if v > now:
                    self.state["missed_at"][ch] = now
            if self.state["cap_notified_at"] > now:
                self.state["cap_notified_at"] = now
            for b in self._outside.values():
                b["sent"] = [min(x, now) for x in b.get("sent", [])]
                if b.get("first_extra", 0) > now:
                    b["first_extra"] = now
            self.state["last_pass"] = now
            self._last_pass_saved = now
            self._save_outbox()
            self._save_state()
        self._log("WARN", "clock.stepped_back", "The server's clock went back; alert checks carry on from the new time.", minutes=int((last - now) // 60))

    def _cond_on(self, key):
        return bool(self.settings["conditions"][key]["enabled"])

    def observe(self, now):
        """The alerts that should be open right now, from the health monitor's memory: {key: Candidate}."""
        bad = {}
        self._hold = []
        self._closers = {}
        h = self.source.health() or {}
        meta = self.source.alert_meta() or {}
        self._hold = [str(p) for p in (meta.get("hold") or []) if isinstance(p, str)]
        self._closers = {str(k): scrub_text(v, 200) for k, v in (meta.get("close") or {}).items() if isinstance(v, str)}
        extra = meta.get("items") or {}
        for sec in h.get("sections", []):
            if sec.get("key") in ("alerting", "last_restart"):
                continue
            for it in sec.get("items", []):
                self._observe_item(dict(it, **(extra.get(it.get("key")) or {})), bad)
        if self._cond_on("refresh_failed"):
            need = int(self.settings["conditions"]["refresh_failed"].get("threshold") or 2)
            for job, n in sorted((self.source.job_failures() or {}).items()):
                if job in REFRESH_JOBS and n >= need:
                    bad["refresh_failed|" + job] = Candidate(
                        "refresh_failed|" + job, "refresh_failed", "Warning", TEXT["refresh"].format(n=n), TODO_REFRESH, "now")
        if self._cond_on("settle_failed"):
            st = self.source.settle() or {}
            if st.get("state") == "failed":
                bad["settle_failed"] = Candidate("settle_failed", "settle_failed", "Warning", TEXT["settle"], TODO_SETTLE, "now")
        if self._cond_on("update_available"):
            v = self.source.update_available()
            if v:
                bad["update_available"] = Candidate("update_available", "update_available", "Info",
                                                    TEXT["update"].format(version=scrub_text(v, 20)), TODO_UPDATE, "now")
        if self._cond_on("archive_unavailable") and self.source.breaker_open():
            bad.setdefault("archive_unavailable", Candidate(
                "archive_unavailable", "archive_unavailable", "Critical", TEXT["archive"], TODO_ARCHIVE, "checks"))
        return bad

    def _observe_item(self, it, bad):
        key, state = it.get("key") or "", it.get("state")
        if key == "jobs.backup":
            return                    # the result row owns backup lateness and failure (design D3); the job row only shows the last run
        if state not in ("warning", "critical"):
            return
        if it.get("alert") is False:
            return                                          # a row that only records an event for the page (SW-H1)
        if it.get("alert_cond") and it.get("alert_key"):
            # 5.72.0: the row says exactly what the channel gets: fixed text, its own identity, its own clear text (F-H1, SW-M2).
            cond = str(it["alert_cond"])
            if cond in CONDITION_KEYS and self._cond_on(cond):
                what = scrub_text(it.get("alert_what"), 300)
                todo = scrub_text(it.get("alert_todo"), 140) or None
                bad[str(it["alert_key"])] = Candidate(
                    str(it["alert_key"]), cond, "Critical" if state == "critical" else "Warning", what, todo, it.get("alert_mode") or "now",
                    it.get("checked_at"), caps=bool(it.get("caps", True)), clear_text=scrub_text(it.get("clear_text"), 200) or None)
            return
        label, reading = scrub_text(it.get("label"), 60), scrub_text(it.get("reading"), 200)
        what = "%s: %s" % (label, reading) if reading else label
        todo = scrub_text(it.get("what_to_do"), 600 if key.startswith("updater.") else 250) or None
        chk = it.get("checked_at")
        if key == "database.opens_and_writes":
            if state == "critical" and self._cond_on("archive_unavailable"):
                bad["archive_unavailable"] = Candidate("archive_unavailable", "archive_unavailable", "Critical",
                                                       TEXT["archive"], todo or TODO_ARCHIVE, "checks", chk)
            return
        if key == "process.errors":
            if self._cond_on("unexpected_errors"):
                bad["unexpected_errors"] = Candidate("unexpected_errors", "unexpected_errors",
                                                     "Critical" if state == "critical" else "Warning", what, todo, "now")
            return
        if key == "updater.archive_check":
            if self._cond_on("upgrade_failed"):
                bad["upgrade_failed|archive"] = Candidate("upgrade_failed|archive", "upgrade_failed", "Critical", what, todo, "now")
            return
        if key == "updater.state":
            if reading.startswith("The last upgrade"):
                if self._cond_on("upgrade_failed"):
                    bad["upgrade_failed"] = Candidate("upgrade_failed", "upgrade_failed", "Critical", what, todo, "now")
                return
            if "settle check" in reading:
                return
        if key == "jobs.scheduled_refresh" and state == "warning" and self._cond_on("refresh_failed"):
            return
        if state == "critical" and self._cond_on("health_critical"):
            bad["health_critical|" + key] = Candidate("health_critical|" + key, "health_critical", "Critical", what, todo,
                                                      "checks", chk)
        elif state == "warning" and self._cond_on("health_warning"):
            bad["health_warning|" + key] = Candidate("health_warning|" + key, "health_warning", "Warning", what, todo,
                                                     "sustain", chk)

    def evaluate(self, now):
        with self._lock:
            if not self.channels_configured():
                return
            bad = self.observe(now)
            self._restart_oneshot(now)
            for k, c in bad.items():
                st = self._cand.setdefault(k, {"first": now, "checks": 0, "last_check": None})
                if c.mode == "checks" and (c.check_id is None or c.check_id != st["last_check"]):
                    st["checks"] += 1
                    st["last_check"] = c.check_id
                ready = (c.mode == "now" or (c.mode == "checks" and st["checks"] >= CHECKS_IN_A_ROW)
                         or (c.mode == "sustain" and now - st["first"] >= WARNING_SUSTAIN_S))
                a = self.state["open"].get(k)
                if a is not None:
                    a["clean_since"] = None
                    a["what"], a["todo"] = c.what, c.todo
                    a["caps"], a["clear_text"] = c.caps, c.clear_text
                    if SEVERITIES.index(c.severity) > SEVERITIES.index(a["severity"]):
                        a["severity"], a["opened_at"], a["last_sent"] = c.severity, now, now
                        self._emit("opened", a, now)
                    else:
                        a["severity"] = c.severity
                        gap = (self.settings["reminder_critical_hours"] if a["severity"] == "Critical"
                               else self.settings["reminder_warning_hours"]) * 3600
                        if a["severity"] != "Info" and now - a["last_sent"] >= gap:
                            a["last_sent"] = now
                            self._emit("reminder", a, now)
                elif ready:
                    a = {"key": k, "cond": c.cond, "severity": c.severity, "what": c.what, "todo": c.todo,
                         "opened_at": st["first"], "last_sent": now, "clean_since": None, "ref": copy.format_reference(_secrets.token_hex(6)),
                         "caps": c.caps, "clear_text": c.clear_text}
                    self.state["open"][k] = a
                    self._cand.pop(k, None)
                    self._log("INFO", "alerts.opened", "Alert opened.", correlation_id=a["ref"].replace("-", ""),
                              **_opened_fields(k, a))
                    self._emit("opened", a, now)
            for k in [k for k in self._cand if k not in bad]:
                del self._cand[k]
            for k, a in list(self.state["open"].items()):
                if k in bad:
                    continue
                if any(k.startswith(p) for p in self._hold):
                    a["clean_since"] = None                  # held: not evaluated this time, so neither cleared nor confirmed
                    continue
                if a.get("clean_since") is None:
                    a["clean_since"] = now
                closer = self._closer_text(k)
                if closer is not None or now - a["clean_since"] >= CLEAN_S:
                    # the provider names a closer when it has the fact that ends this alert (a newer good backup, design 5.4): it clears in this
                    # pass; every other alert waits out the clean period
                    if closer is not None:
                        a["clear_text"] = closer
                    del self.state["open"][k]
                    self._log("INFO", "alerts.resolved", "Alert resolved.", correlation_id=a["ref"].replace("-", ""),
                              **_opened_fields(k, a, state="ok"))
                    self._emit("resolved", a, now)
            self._flush_quiet(now)
            self._flush_outside(now)
            self._save_state()

    def _restart_oneshot(self, now):
        if not self._cond_on("unclean_restart"):
            return
        prev = self.source.last_restart()
        if not prev or prev.get("classification") != "unclean":
            return
        marker = "unclean|%s" % (prev.get("at") or "")
        if marker in self.state["seen_oneshot"]:
            return
        self.state["seen_oneshot"] = (self.state["seen_oneshot"] + [marker])[-20:]
        a = {"key": marker, "cond": "unclean_restart", "severity": "Warning", "what": TEXT["unclean"], "todo": TODO_UNCLEAN,
             "opened_at": now, "last_sent": now, "clean_since": None, "ref": copy.format_reference(_secrets.token_hex(6))}
        self._log("INFO", "alerts.opened", "Alert opened.", correlation_id=a["ref"].replace("-", ""))
        self._emit("opened", a, now)

    # ------------------------------------------------------------------ quiet hours, caps, enqueue
    def in_quiet(self, now):
        q = self.settings["quiet_hours"]
        if not q.get("enabled"):
            return False
        local = self._local(now, q.get("zone"))
        mins = local.hour * 60 + local.minute
        s = int(q["start"][:2]) * 60 + int(q["start"][3:])
        e = int(q["end"][:2]) * 60 + int(q["end"][3:])
        days = q.get("days") or list(range(7))
        if s == e:
            return False
        if s < e:
            return s <= mins < e and local.weekday() in days
        if mins >= s:
            return local.weekday() in days
        return mins < e and (local.weekday() - 1) % 7 in days

    @staticmethod
    def _local(now, zone):
        if zone and zone != "server":
            try:
                from zoneinfo import ZoneInfo
                return datetime.fromtimestamp(now, ZoneInfo(zone))
            except Exception:
                pass
        return datetime.fromtimestamp(now)

    def _quiet_applies(self, severity, now):
        if not self.in_quiet(now):
            return False
        if severity == "Critical" and self.settings["quiet_hours"].get("critical_ignores", True):
            return False
        return True

    def _emit(self, kind, alert, now):
        """One alert event (opened, reminder or resolved): held for quiet hours, counted against the caps, or queued.
        An alert with `caps` False (the backup pauses and security settings) skips both, within the bound of `_outside_caps`."""
        if alert.get("caps") is False:
            self._enqueue_outside_caps(kind, alert, now)
            return
        if self._quiet_applies(alert["severity"], now):
            text = self._resolved_text(alert, now) if kind == "resolved" else self._opened_text(alert, now, kind == "reminder")
            h = self.state["held"].setdefault(alert["key"], {"first": kind, "severity": alert["severity"], "cond": alert["cond"],
                                                             "ref": alert["ref"], "opened_at": alert["opened_at"]})
            h["last"], h["text"] = kind, text
            return
        self._enqueue(kind, alert, now)

    def _outside_ok(self, cond, now):
        """The bound on a kind that skips quiet hours and the caps: at most OUTSIDE_CAPS_PER_HOUR an hour, then it is counted for one summary."""
        b = self._outside.setdefault(cond, {"sent": [], "extra": 0})
        b["sent"] = [x for x in b["sent"] if now - x < 3600]
        if len(b["sent"]) >= OUTSIDE_CAPS_PER_HOUR:
            b["extra"] += 1
            b.setdefault("first_extra", now)
            return False
        b["sent"].append(now)
        return True

    def _flush_outside(self, now):
        """One "<n> more changes of this kind" line per kind, once its hour has passed."""
        for cond, b in list(self._outside.items()):
            b["sent"] = [x for x in b["sent"] if now - x < 3600]
            if b["extra"] and now - b.get("first_extra", now) >= 3600:           # one summary an hour for as long as the storm lasts (F-M5)
                n, b["extra"] = b["extra"], 0
                b.pop("first_extra", None)
                self._queue(self._payload(_one_change(BOUND_TEXT.format(n=n), n), "Warning", cond, "open", None, None, now), now)

    def _enqueue_outside_caps(self, kind, alert, now, text=None):
        if alert["cond"] != "backup_paused" and not self._outside_ok(alert["cond"], now):
            return False
        if text is None:
            text = self._resolved_text(alert, now) if kind == "resolved" else self._opened_text(alert, now, kind == "reminder")
        p = self._payload(text, "Info" if kind == "resolved" and self._plain_close(alert) else alert["severity"], alert["cond"], {"opened": "open", "reminder": "reminder", "resolved": "resolved"}.get(kind, kind),
                          alert["opened_at"], alert["ref"], now)
        self._queue(p, now, check=_check_of(alert.get("key")))
        return True

    def _cap(self, now):
        s = self.state["sent"]
        s[:] = [t for t in s if now - t < 86400]
        hour = sum(1 for t in s if now - t < 3600)
        if hour >= self.settings["max_per_hour"]:
            return "hour"
        if len(s) >= self.settings["max_per_day"]:
            return "day"
        return None

    def _enqueue(self, kind, alert, now, text=None):
        which = self._cap(now)
        if which:
            self.state["held_back"] += 1
            self.state["held_back_day"] = _short_day(now)
            if now - self.state["cap_notified_at"] >= HELD_BACK_RENOTIFY_S:
                self.state["cap_notified_at"] = now
                self._log("WARN", "alerts.held_back", "Alerts held back by a limit.")
                self._queue(self._payload(copy.COPY["alert_held_back_short"], "Warning", "held_back", "held_back", None, None, now), now)
            return False
        self.state["sent"].append(now)
        if text is None:
            text = self._resolved_text(alert, now) if kind == "resolved" else self._opened_text(alert, now, kind == "reminder")
        p = self._payload(text, "Info" if kind == "resolved" and self._plain_close(alert) else alert["severity"], alert["cond"], {"opened": "open", "reminder": "reminder", "resolved": "resolved"}.get(kind, kind),
                          alert["opened_at"], alert["ref"], now)
        if self._queue(p, now, check=_check_of(alert.get("key"))) == 0 and now in self.state["sent"]:
            self.state["sent"].remove(now)                   # nothing went out (the channel is down and a probe covers it): it does not count against the cap
        return True

    def _queue(self, payload, now, check=None, skip=(), probe=False):
        """Returns how many channels the message was queued for."""
        queued = 0
        for ch in self.channels_configured():
            if ch in skip:
                continue
            if not probe and (payload or {}).get("state") == "reminder" and (self.state["permanent"].get(ch) or self.state["outage"].get(ch)):
                self._remember_ref(ch, payload or {}, now)   # a channel that refuses for good, or is down, gets the probe only: not every reminder too
                continue
            pending = sum(1 for r in self.outbox if r["state"] == "pending")
            rec = {"id": _secrets.token_hex(8), "channel": ch, "payload": payload, "attempts": 0, "next_at": now,
                   "state": "pending", "created": now}
            if probe:
                rec["probe"] = True
            if check:
                rec["check"] = check   # the System health item this message is about (for the log and the timeline; never sent)
            critical = (payload or {}).get("severity") == "Critical"
            if pending >= OUTBOX_PENDING_MAX or (not critical and pending >= OUTBOX_PENDING_MAX - OUTBOX_CRITICAL_RESERVE):
                rec["state"], rec["reason"] = "failed", "outbox_full"
                self._remember_ref(ch, payload, now)
                if critical:
                    self._log("ERROR", "alerts.critical_dropped", "A Critical alert message was dropped: the outbox is full.", outcome="failed", kind="bug")
            self.outbox.append(rec)
            queued += 1
        self._save_outbox()
        self._wake.set()
        return queued

    _KEEP_PATTERNS = (re.compile(r"\b[0-9a-f]{64}\b"), re.compile(r"\bocw-backup-\d{8}T\d{6}Z\.tar\.gz\.age\b"))

    def notify_direct(self, text, severity, condition, reference=None, skip=(), caps=False, state="open"):
        """5.72.0 (backups): one message to every configured channel now. `caps=False` (the "Backup made" notice and the all-channel
        security Warnings the spec lists: key changes, a refused key file, the schedule or the notice turned off, a lowered keep) goes outside
        the per-hour and per-day caps and quiet hours; `caps=True` (a failed backup) obeys both like any other alert.
        The text gets the normal scrub (e-mail addresses, URLs, addresses, host names, token-shaped runs, paths, the server's redactor). Only two
        shapes are put back after it, each checked against its exact pattern: a 64-hex digest and a backup file name (R1 M4)."""
        now = self.clock()
        raw = str(text or "")
        kept = {}
        for pat in self._KEEP_PATTERNS:
            for m in pat.findall(raw):
                if m not in kept:
                    kept[m] = "OCWK%s%d" % (_secrets.token_hex(4), len(kept))
        for val, ph in kept.items():
            raw = raw.replace(val, ph)
        try:
            s = scrub_text(raw, MAX_TEXT)
        except Exception:
            return False
        if not s:
            return False
        for val, ph in kept.items():
            s = s.replace(ph, val)
        with self._lock:
            if not self.channels_configured():
                return False
            if not caps and condition not in ("backup.made",) and not self._outside_ok(condition, now):
                return False                                                 # past the bound: counted for the one summary line (F-M5)
            if caps:
                if self._quiet_applies(severity, now):
                    key = "direct:%s:%s" % (condition, reference)
                    self.state["held"][key] = {"first": "opened", "last": "opened", "severity": severity, "cond": condition, "ref": reference,
                                               "opened_at": now, "text": s}
                    return True
                if self._cap(now):
                    self.state["held_back"] += 1
                    self.state["held_back_day"] = _short_day(now)
                    return False
                self.state["sent"].append(now)
            self._queue(self._payload(s, severity, condition, state, now, reference, now), now, skip=tuple(skip))
        return True

    def _flush_quiet(self, now):
        quiet = self.in_quiet(now)
        held = self.state["held"]
        if held:
            # Critical alerts held because the setting says critical obeys quiet hours are released like the rest.
            if not quiet or all(not self._quiet_applies(h["severity"], now) for h in held.values()):
                self._send_summary(now)
        self.state["was_quiet"] = quiet

    def _send_summary(self, now):
        held, self.state["held"] = self.state["held"], {}
        lines = []
        for key, h in sorted(held.items(), key=lambda kv: kv[1]["opened_at"]):
            if h["first"] == "opened" and h["last"] == "resolved":
                continue                                    # came and went inside the window
            lines.append(h["text"])
        if not lines:
            return
        label = self._label()
        head = TEXT["summary_head"].format(n=len(lines), label=(" (%s)" % label) if label else "")
        body = head + "\n" + "\n".join(lines[:SUMMARY_LINES])
        if len(lines) > SUMMARY_LINES:
            body += "\n(and %d more)" % (len(lines) - SUMMARY_LINES)
        sev = "Critical" if any(h["severity"] == "Critical" for h in held.values()) else "Warning"
        self._enqueue("summary", {"severity": sev, "cond": "quiet_summary", "opened_at": now, "ref": None, "key": "summary"},
                      now, text=body)

    # ------------------------------------------------------------------ delivery
    def deliver_due(self, now=None):
        now = self.clock() if now is None else now
        with self._lock:
            self._expire_outbox(now)
            self._probe_missed(now)
            due = [r for r in self.outbox if r["state"] == "pending" and float(r["next_at"]) <= now][:10]
        for r in due:
            self._loop_at = time.monotonic()                   # a pass that is delivering is alive: stamp before each send, so a slow peer is not "alerts stopped"
            err = None
            try:
                self._deliver(r["channel"], r["payload"])
            except outbound.OutboundError as exc:
                err = exc
            except Exception:
                err = outbound.OutboundError("unknown")
            with self._lock:
                r["attempts"] = int(r["attempts"]) + 1
                if err is None:
                    r["state"] = "sent"
                    self._note_result(r["channel"], True, now, "")
                    resend = [a for a in self._missed_open(r["channel"], now) if a.get("ref") != (r["payload"] or {}).get("reference")]
                    was_out = self.state["outage"].pop(r["channel"], None)
                    self.state["missed_n"].pop(r["channel"], None)
                    self.state["permanent"].pop(r["channel"], None)       # it delivered: it is no longer held as refused
                    self._log("INFO", "alerts.sent", "Alert sent.", outcome="ok", **_alert_fields(r))
                    self._audit("alert.sent", {"channel": r["channel"], "severity": r["payload"].get("severity"),
                                               "condition": r["payload"].get("condition"), "state": r["payload"].get("state"),
                                               "reference": r["payload"].get("reference")})
                else:
                    permanent = self._permanent(err)
                    is_record = (r["payload"] or {}).get("condition") == RECORD_COND
                    if is_record and not permanent and r["attempts"] >= MAX_ATTEMPTS:
                        r["next_at"] = now + RECORD_RETRY_S          # the record waits for the channel to come back, up to 14 days (SW-M11)
                        self._note_retry(r, err, now)
                    elif permanent or r["attempts"] >= MAX_ATTEMPTS:
                        r["state"], r["reason"] = "failed", err.reason
                        if permanent:
                            self.state["permanent"][r["channel"]] = True
                        self._remember_missed(r, now)
                        self._note_result(r["channel"], False, now, self.describe(r["channel"], err))
                        self._log("WARN", "alerts.delivery_failed", "Alert could not be delivered.", outcome="failed",
                                  reason=str(err.reason)[:40], kind="timeout" if err.reason == outbound.R_TIMEOUT else "vendor_api", **_alert_fields(r))
                        if not self.state["outage"].get(r["channel"]):       # one audit row for an outage, not one for every try of every probe (M2)
                            self.state["outage"][r["channel"]] = True
                            self._audit("alert.delivery_failed", {"channel": r["channel"], "condition": r["payload"].get("condition"),
                                                                 "reason": err.reason, "status": err.status})
                        if is_record:
                            self._remember_undelivered(r, err.reason, now)
                    else:
                        r["next_at"] = now + BACKOFF_S[r["attempts"] - 1]
                        self._note_retry(r, err, now)
                if err is None and resend:
                    self._resend_missed(r["channel"], resend, now)
                if err is None and was_out:
                    self._audit("alert.resent", {"channel": r["channel"], "count": len(resend) + (1 if r.get("probe") else 0)})   # one row per recovery
                self._save_outbox()
                self._save_state()
            self._fire_outcome()

    def _fire_outcome(self):
        fn = self.on_outcome
        if fn is None:
            return
        try:
            fn()
        except Exception:      # noqa: BLE001  a page refresh must never stop a delivery pass
            pass

    def _remember_missed(self, rec, now):
        """A message about an alert that is still open ran out of tries (or expired): remember it for that channel, so it is sent again when the channel works."""
        self._remember_ref(rec["channel"], rec.get("payload") or {}, now, touch=True)

    def _remember_ref(self, channel, pl, now, touch=False):
        """`touch`: a real failed try just happened, so the probe clock restarts. A message that was only held back does not move it."""
        if pl.get("state") not in ("open", "reminder") or not pl.get("reference"):
            return
        if touch or channel not in self.state.get("missed_at", {}):
            self.state.setdefault("missed_at", {})[channel] = now
        refs = self.state.setdefault("missed", {}).setdefault(channel, [])
        if pl["reference"] not in refs:
            refs.append(pl["reference"])
            del refs[:-50]

    def _open_by_ref(self, ref):
        for a in self.state["open"].values():
            if a.get("ref") == ref:
                return a
        return None

    def _probe_missed(self, now):
        """A channel that took no delivery since its last failure has nothing to show it works again. The first still-open alert it missed is sent
        again as a probe, after 5 minutes, then 30 minutes, 2 hours and 6 hours; a probe that fails costs one message, not all of them. A delivery
        that works sends the rest (once). After the last probe fails the rest are released, and the channel row keeps saying it failed.
        A channel that refuses for good is not probed: its settings have to be saved first."""
        for ch in list(self.state.get("missed", {})):
            if ch not in self.channels_configured() or self.state["permanent"].get(ch):
                continue
            if any(r["state"] == "pending" and r["channel"] == ch for r in self.outbox):
                continue
            n = int(self.state["missed_n"].get(ch, 0))
            if n >= len(PROBE_BACKOFF_S):
                self.state["missed"].pop(ch, None)
                self.state["missed_n"].pop(ch, None)
                self.state["outage"].pop(ch, None)           # normal sending resumes: the next message is tried like any other
                self._log("WARN", "alerts.delivery_failed", "Alerts this channel could not take were released after the last try.", outcome="failed", channel=ch, kind="vendor_api")
                continue
            if now - float(self.state.get("missed_at", {}).get(ch) or 0) < PROBE_BACKOFF_S[n]:
                continue
            alerts = [a for a in (self._open_by_ref(x) for x in self.state["missed"].get(ch, [])) if a is not None and a.get("clean_since") is None]
            if not alerts:
                self.state["missed"].pop(ch, None)
                continue
            if self._resend_missed(ch, alerts[:1], now, probe=True):
                self.state["missed_n"][ch] = n + 1

    def _missed_open(self, channel, now):
        """The alerts still open whose message to `channel` ran out of tries; the list is cleared (once per recovery)."""
        refs = self.state.get("missed", {}).pop(channel, [])
        return [a for a in (self._open_by_ref(x) for x in refs) if a is not None and a.get("clean_since") is None]      # one that is clean now is about to close

    def _resend_missed(self, channel, alerts, now, probe=False):
        """Send open alerts again to one channel. A re-send is a send: quiet hours and the caps apply as for any message (an alert that skips them
        skips them here), and one that has to wait stays remembered. Returns how many were queued. One audit row per recovery, none per probe."""
        skip = tuple(c for c in self.channels_configured() if c != channel)
        queued = 0
        for a in alerts:
            if a.get("caps") is not False and (self._quiet_applies(a["severity"], now) or self._cap(now)):
                self._remember_ref(channel, {"state": "open", "reference": a["ref"]}, now)
                continue
            if a.get("caps") is not False:
                self.state["sent"].append(now)
            text = self._opened_text(a, now, False).rstrip() + " (First raised %s; sent again because this channel could not take it then.)" % self._since(a["opened_at"], now)
            p = self._payload(text, a["severity"], a["cond"], "open", a["opened_at"], a["ref"], now)
            self._queue(p, now, check=_check_of(a.get("key")), skip=skip, probe=probe)
            queued += 1
        return queued

    def _missed_count(self, channel):
        return sum(1 for x in self.state.get("missed", {}).get(channel, []) if self._open_by_ref(x) is not None)

    @staticmethod
    def _permanent(err):
        if err.reason in (outbound.R_SCHEME, outbound.R_URL, outbound.R_USERINFO, outbound.R_REFUSED, outbound.R_OWN_PORT,
                          outbound.R_TOO_BIG, outbound.R_REDIRECT, "no_secret"):
            return True
        if err.reason == outbound.R_STATUS and err.status is not None and 400 <= err.status < 500 and err.status not in (408, 429):
            return True
        return False

    def _body(self, payload):
        fmt = self.settings["webhook"].get("format", "generic")
        if fmt == "generic":
            data = {k: payload.get(k) for k in ("text", "severity", "condition", "state", "instance", "opened_at", "reference", "url")}
        else:       # slack and teams: the text only (the Teams card form waits for a lab test against a real workflow)
            data = {"text": payload.get("text")}
        return json.dumps(data, sort_keys=True).encode("utf-8")

    def _deliver(self, channel, payload):
        if channel == "webhook":
            url = self._secret_get("webhook_url")
            if not url:
                raise outbound.OutboundError("no_secret")
            self._post(url, self._body(payload))
            return
        e = self.settings["email"]
        password = None
        if e.get("username"):
            password = self._secret_get("email_password")
            if not password:
                raise outbound.OutboundError("no_secret")
        msg = EmailMessage()
        label = self._label()
        subject = "[%s] OPA Compliance Wizard%s: %s" % (payload.get("severity") or "Info", (" (%s)" % label) if label else "",
                                                        scrub_text(payload.get("text"), 70).split(". ")[0])
        msg["Subject"] = " ".join(subject.split())[:200]
        msg["From"] = e["from_address"]
        msg["To"] = ", ".join(e["recipients"])
        msg.set_content(payload.get("text") or "")
        self._mail(e, password, msg)

    def _default_post(self, url, body):
        outbound.post_json(url, body, own_ports=self.own_ports())

    def _default_mail(self, cfg, password, message):
        outbound.send_mail(cfg["host"], cfg["port"], cfg["security"], cfg.get("username"), password, message,
                           own_ports=self.own_ports())

    # ------------------------------------------------------------------ System health provider
    def alerting_items(self):
        """For `HealthMonitor.register_provider("alerting", ...)`: one item per set-up channel."""
        out = []
        with self._lock:
            names = {"webhook": "Webhook", "email": "Email"}
            pending = collections.Counter(r["channel"] for r in self.outbox if r["state"] == "pending")
            for ch in self.channels_configured():
                last = self.state["last"].get(ch)
                fails = int(self.state["fails"].get(ch, 0))
                missed = self._missed_count(ch)
                again = "it will be sent again once %s works" % names[ch] if missed == 1 else "they will be sent again once %s works" % names[ch]
                if self.state["permanent"].get(ch):
                    again = "%s will not be tried again until you save its settings" % names[ch]
                note = (" %d open alert%s not reach %s; %s." % (missed, " did" if missed == 1 else "s did", names[ch], again)) if missed else ""
                retry = self.state.get("retry", {}).get(ch)
                if retry and not fails:
                    out.append({"key": ch, "label": names[ch], "state": "warning", "reading": retry + note, "what_to_do": "No action yet: it is trying again. Check the settings if it keeps failing."})
                elif fails:
                    out.append({"key": ch, "label": names[ch], "state": "warning",
                                "reading": "The last message could not be delivered. %s" % (self.state.get("why", {}).get(ch) or "") + note,
                                "what_to_do": "Check the settings, then send a test."})
                else:
                    reading = last or "Set up. No message sent yet."
                    if pending[ch]:
                        reading += " %d waiting." % pending[ch]
                    out.append({"key": ch, "label": names[ch], "state": "ok", "reading": reading.strip(), "what_to_do": None})
            if out and self.state["held_back"]:
                out.append({"key": "held_back", "label": "Held-back alerts", "state": "warning",
                            "reading": "%d alerts were held back by the message limits." % self.state["held_back"],
                            "what_to_do": "Open Logs to see what was held back, or raise the limits in Settings."})
        return out

    # ------------------------------------------------------------------ thread
    def start(self):
        if self._thread is not None:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="ocw-alerts", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        self._wake.set()
        t = self._thread
        if t is not None:
            t.join(timeout=5)
        self._thread = None

    def _run(self):
        self._loop_at = time.monotonic()
        while not self._stop.is_set():
            self._loop_at = time.monotonic()
            try:
                self.tick()
            except Exception as exc:      # the thread must not die; the cause goes to the log (design H5)
                self._log("ERROR", "alerts.thread_error", "The alert thread's pass failed.", outcome="failed", kind="bug", err=type(exc).__name__,
                          errno=exc.errno if isinstance(getattr(exc, "errno", None), int) else None)
            self._wake.wait(SLEEP_S)
            self._wake.clear()


LAST_RESORT_TEXT = backup_alerts.EVENTS["A24"]

MANAGER = None


def install(manager):
    global MANAGER
    MANAGER = manager
    return manager


def get():
    return MANAGER
