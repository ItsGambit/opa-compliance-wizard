"""5.59.0 observability contract, part 5: the API response shapes.

ONE source of truth. These dataclasses are the shapes of the new endpoints.
`tools/gen_obs_types.py` generates `frontend/src/types/observability.ts` from
them (and from the registries), and a test fails when the generated file is
stale, so the Python server and the React pages cannot drift.

Rules for anyone adding an endpoint:
  * Add a field here (optional, with a default) rather than inventing one in
    a handler. Then run `python tools/gen_obs_types.py`.
  * Times are ISO-8601 UTC strings with a trailing Z. The page shows local
    time with the UTC time on hover.
  * No handler may return a secret, a host name of a tenant, an e-mail
    address of a person, or an exception text through these shapes.
Standard library only; Python 3.9 compatible.
"""
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

try:  # Python 3.8+
    from typing import Literal
except ImportError:  # pragma: no cover
    Literal = None

HealthState = Literal["ok", "warning", "critical", "unknown", "off"]
Level = Literal["DEBUG", "INFO", "WARN", "ERROR", "CRITICAL"]
Trend = Literal["rising", "steady", "falling"]
AppState = Literal["ok", "degraded", "maintenance"]
FeatureState = Literal["ok", "warning", "critical", "unknown"]


class LogRecord:
    """Marker: a log line, generated from obs_schema.FIELDS."""


class Serializable:
    def to_dict(self):
        return asdict(self)


# ---- error shape (11.1) -------------------------------------------------------
@dataclass
class ErrorBody(Serializable):
    error: str
    code: str
    temporary: bool
    what_to_do: str
    correlation_id: str


# ---- GET /api/status (any signed-in person) ----------------------------------
@dataclass
class StatusPart(Serializable):
    key: Literal["database", "disk", "okta", "opa", "scheduler", "errors"]
    state: Literal["ok", "degraded"]


@dataclass
class StatusResponse(Serializable):
    """No numbers and no detail: it is read by every signed-in person (viewers too)."""
    state: AppState
    parts: List[StatusPart] = field(default_factory=list)
    notice: Optional[str] = None
    alerting_on: bool = False          # chooses the viewer sentence in the degraded bar
    disk_free: Optional[str] = None    # "1.2 GB": free space on the data volume, only while the disk part is degraded (not a secret)
    as_of: Optional[str] = None        # ISO time of the last good Okta or OPA answer, only while that vendor is degraded


# ---- GET /api/logs, /api/logs/download, /api/logs/settings -------------------
@dataclass
class LogsQuery(Serializable):
    """Query parameters of GET /api/logs (all optional; limit at most 500)."""
    level: Optional[Level] = None      # at least this level
    component: Optional[str] = None    # comma-separated list
    since: Optional[str] = None
    until: Optional[str] = None
    ref: Optional[str] = None          # '3f9a-1c2b-77d0' or '3f9a1c2b77d0'
    route: Optional[str] = None
    event: Optional[str] = None
    env: Optional[str] = None
    kind: Optional[str] = None
    q: Optional[str] = None            # matches msg and err_msg only
    cursor: Optional[str] = None
    limit: int = 100


@dataclass
class LogsPage(Serializable):
    lines: List[LogRecord] = field(default_factory=list)
    next_cursor: Optional[str] = None  # opaque: file id + byte offset
    stopped_at: Optional[str] = None   # the 5-second search budget ran out here
    file_ok: bool = True               # False: show logs_unreadable
    reference_found: Optional[bool] = None   # set when `ref` was searched
    audit_log_has_entries: bool = False      # links "Audit Log entries with this reference"
    live_poll_ms: int = 2000
    live_max_minutes: int = 15
    keep_days: int = 30                # how long the log is kept here (the setting), for "kept for N days"


@dataclass
class LogsDownloadQuery(Serializable):
    """GET /api/logs/download?... : the same filters, plus these."""
    all: bool = False                  # "Download all"
    keep_env_names: bool = False       # off by default
    # The answer is a .jsonl.gz (at most 50 MB), one per 30 s per administrator (429 otherwise).


@dataclass
class LogSettings(Serializable):
    rotate_mb: int = 10
    keep_total_mb: int = 100
    keep_days: int = 30
    level: Literal["INFO", "DEBUG"] = "INFO"
    request_lines: Literal["all", "errors_and_slow"] = "all"
    debug_until: Optional[str] = None  # set while DEBUG is on (reverts after 1 hour)
    activity_keep_days: int = 400
    activity_keep_mb: int = 20
    # POST accepts any subset of the fields above; needs the MFA unlock; audited as logs.settings_changed.


# ---- GET /api/health/system (administrators; from memory only) ---------------
@dataclass
class HealthItem(Serializable):
    key: str                           # stable id, e.g. 'process.open_files'
    label: str
    state: HealthState
    reading: str                       # plain numbers: '212 of 8,192, steady'
    checked_at: Optional[str]          # None: never checked (HEALTH_NEVER_CHECKED)
    what_to_do: Optional[str] = None   # hidden when OK
    trend: Optional[Trend] = None
    sparkline: Optional[List[float]] = None    # last 24 hours, one point a minute at most 288 points
    projection_hours: Optional[float] = None   # 'at this rate the limit is reached in about N hours'
    logs_filter: Optional[str] = None  # query string for #/logs (component filter)
    reason: Optional[str] = None       # why Unknown, in plain words


@dataclass
class HealthSection(Serializable):
    key: Literal["process", "database", "disk", "jobs", "integrations", "updater", "time", "runtime", "certificate", "alerting", "last_restart"]
    label: str
    state: HealthState                 # the worst item, ignoring Off
    items: List[HealthItem] = field(default_factory=list)


@dataclass
class LastRestart(Serializable):
    classification: Literal["clean", "upgrade", "host", "unclean"]
    text: str                          # from the copy table; 'likely' always shown for unclean
    at: Optional[str] = None


@dataclass
class SystemHealth(Serializable):
    overall: HealthState               # worst item, ignoring Off
    generated_at: str
    version: str
    uptime_seconds: int
    sections: List[HealthSection] = field(default_factory=list)
    last_restart: Optional[LastRestart] = None
    warning_count: int = 0             # for the Overview line 'System health: Warning (2 items). Open'
    critical_count: int = 0
    summary_text: str = ""             # the 'Copy summary' plain text, no names


# ---- GET /api/activity --------------------------------------------------------
@dataclass
class ActivityEntry(Serializable):
    ts: str
    kind: Literal["lifecycle", "upgrade", "job", "import", "rollup", "prune", "evidence", "check", "alert", "config", "degraded", "update"]
    text: str                          # a plain sentence from the copy table; never an actor
    outcome: Optional[Literal["ok", "failed", "partial", "cancelled", "skipped"]] = None
    env: Optional[str] = None
    correlation_id: Optional[str] = None
    has_audit_entries: bool = False    # shows 'Audit Log' link to #/audit_log?ref=
    event: str = ""
    report_run: Optional[str] = None   # 5.60.0: an upgrade entry whose run has a report: the page links to its details


@dataclass
class ActivityPage(Serializable):
    entries: List[ActivityEntry] = field(default_factory=list)
    next_cursor: Optional[str] = None


# ---- GET /api/upgrade/whats_new ----------------------------------------------
@dataclass
class WhatsNewSections(Serializable):
    added: List[str] = field(default_factory=list)
    changed: List[str] = field(default_factory=list)
    fixed: List[str] = field(default_factory=list)
    removed: List[str] = field(default_factory=list)
    security_and_privacy: List[str] = field(default_factory=list)
    known_limitations: List[str] = field(default_factory=list)


@dataclass
class WhatsNewEntry(Serializable):
    version: str
    headline: str
    sections: WhatsNewSections = field(default_factory=WhatsNewSections)


@dataclass
class WhatsNew(Serializable):
    from_version: Optional[str]
    to_version: str
    installed_at: Optional[str]
    entries: List[WhatsNewEntry] = field(default_factory=list)
    highlights: List[str] = field(default_factory=list)   # the three most important lines
    settle_passed: Optional[bool] = None                  # None: still settling


# ---- alert settings and test (9.1) -------------------------------------------
@dataclass
class WebhookChannel(Serializable):
    configured: bool = False
    host: Optional[str] = None         # only the host; the URL is a secret and is write-only
    format: Literal["generic", "slack", "teams"] = "generic"
    last_result: Optional[str] = None


@dataclass
class EmailChannel(Serializable):
    configured: bool = False
    host: Optional[str] = None
    port: int = 587
    security: Literal["starttls", "tls"] = "starttls"
    username: Optional[str] = None
    password_set: bool = False         # the password is write-only
    from_address: Optional[str] = None
    recipients: List[str] = field(default_factory=list)   # at most 5
    last_result: Optional[str] = None


@dataclass
class AlertCondition(Serializable):
    key: str
    enabled: bool
    severity: Literal["Info", "Warning", "Critical"]
    label: str
    threshold: Optional[int] = None    # e.g. refresh failures in a row (1 to 5)


@dataclass
class QuietHours(Serializable):
    enabled: bool = False
    start: str = "22:00"
    end: str = "07:00"
    zone: str = "server"               # 'server' or a named zone
    days: List[int] = field(default_factory=list)   # 0=Monday; empty means every day
    critical_ignores: bool = True


@dataclass
class AlertSettings(Serializable):
    webhook: WebhookChannel = field(default_factory=WebhookChannel)
    email: EmailChannel = field(default_factory=EmailChannel)
    conditions: List[AlertCondition] = field(default_factory=list)
    quiet_hours: QuietHours = field(default_factory=QuietHours)
    instance_label: str = ""           # at most 40 characters; sent to the destination
    include_link: bool = True
    site_address_set: bool = False     # the link needs the configured site address (the saved one, or the app environment's DASHBOARD_ORIGIN)
    site_address: Optional[str] = None  # the address saved in Settings (https only; the site's own address, not a secret)
    reminder_critical_hours: int = 1
    reminder_warning_hours: int = 6
    max_per_hour: int = 20
    max_per_day: int = 100


@dataclass
class EmailSettingsUpdate(Serializable):
    host: Optional[str] = None
    port: Optional[int] = None
    security: Optional[Literal["starttls", "tls"]] = None
    username: Optional[str] = None
    from_address: Optional[str] = None
    recipients: Optional[List[str]] = None


@dataclass
class AlertConditionUpdate(Serializable):
    key: str
    enabled: bool
    threshold: Optional[int] = None


@dataclass
class AlertSettingsPayload(Serializable):
    """The non-secret fields a save may carry (any subset; the server rejects anything else)."""
    email: Optional[EmailSettingsUpdate] = None
    conditions: Optional[List[AlertConditionUpdate]] = None
    quiet_hours: Optional[QuietHours] = None
    instance_label: Optional[str] = None
    include_link: Optional[bool] = None
    site_address: Optional[str] = None         # https only, no sign-in details; empty clears it
    reminder_critical_hours: Optional[int] = None
    reminder_warning_hours: Optional[int] = None
    max_per_hour: Optional[int] = None
    max_per_day: Optional[int] = None


@dataclass
class AlertSettingsUpdate(Serializable):
    """POST /api/alerts/settings: any subset; needs the MFA unlock; audited.
    The two secrets are write-only: send them to set or replace, never read back."""
    webhook_url: Optional[str] = None          # secret (HTTPS only)
    webhook_format: Optional[str] = None
    email_password: Optional[str] = None       # secret
    settings: Optional[AlertSettingsPayload] = None  # the non-secret fields


@dataclass
class AlertTestRequest(Serializable):
    channel: Literal["webhook", "email"]


@dataclass
class AlertTestResult(Serializable):
    ok: bool
    message: str       # 'Delivered.' / 'The server answered 403. Check the address.' / 'No answer within 5 seconds.'
    # The raw response body is never returned or logged. One test per channel per 30 s (429).


# ---- POST /api/health/check_now ------------------------------------------------
@dataclass
class CheckNowResult(Serializable):
    started: bool
    message: str


# Every dataclass the type generator exports, in dependency order.
EXPORTED = (
    ErrorBody, StatusPart, StatusResponse, LogsQuery, LogsPage, LogsDownloadQuery, LogSettings,
    HealthItem, HealthSection, LastRestart, SystemHealth, ActivityEntry, ActivityPage,
    WhatsNewSections, WhatsNewEntry, WhatsNew, WebhookChannel, EmailChannel, AlertCondition,
    QuietHours, AlertSettings, EmailSettingsUpdate, AlertConditionUpdate, AlertSettingsPayload, AlertSettingsUpdate, AlertTestRequest, AlertTestResult, CheckNowResult,
)

# Which shape each new endpoint returns (and takes). The stub handlers and the
# generated client map use this one table.
ENDPOINTS = {
    ("GET", "/api/status"): {"query": None, "body": None, "response": "StatusResponse"},
    ("GET", "/api/health/system"): {"query": None, "body": None, "response": "SystemHealth"},
    ("POST", "/api/health/check_now"): {"query": None, "body": None, "response": "CheckNowResult"},
    ("GET", "/api/logs"): {"query": "LogsQuery", "body": None, "response": "LogsPage"},
    ("GET", "/api/logs/download"): {"query": "LogsDownloadQuery", "body": None, "response": "application/gzip"},
    ("GET", "/api/logs/settings"): {"query": None, "body": None, "response": "LogSettings"},
    ("POST", "/api/logs/settings"): {"query": None, "body": "LogSettings", "response": "LogSettings"},
    ("GET", "/api/activity"): {"query": None, "body": None, "response": "ActivityPage"},
    ("GET", "/api/upgrade/whats_new"): {"query": None, "body": None, "response": "WhatsNew"},
    ("GET", "/api/alerts/settings"): {"query": None, "body": None, "response": "AlertSettings"},
    ("POST", "/api/alerts/settings"): {"query": None, "body": "AlertSettingsUpdate", "response": "AlertSettings"},
    ("POST", "/api/alerts/test"): {"query": None, "body": "AlertTestRequest", "response": "AlertTestResult"},
}
