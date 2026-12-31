"""The in-app upgrade flow, application side (5.48.0).

What the web application does -- and, deliberately, all it does -- to upgrade the
installation:

  * PREVIEW: fetch the release's `.minisig` and `manifest.json` (a few KB, never
    the archive), check the signature file's trusted comment against the pinned
    signing keys, and compute the preflight (disk, Python, SQLite, sync, updater).
    The sha256 the administrator approves is the one in that signed comment.
  * REQUEST: write ONE advisory request file into the updater's inbox
    (upgrade/inbox/requests/<correlation id>.json, the interface the root-owned
    updater defines). The updater re-verifies everything (signature, hash,
    version, replay, size) and does the install; this process never touches code.
  * SCHEDULE: keep a scheduled upgrade in its own small file and write the same
    request when the time comes (the scheduler tick). If the application is not
    running within MISSED_GRACE of that time the upgrade is marked MISSED and is
    never run late.
  * TWO-PERSON RULE (optional, off by default): the first administrator's
    approval is held for 24 hours until a DIFFERENT administrator approves it.

The approval of a human is the step-up MFA transaction in serve.py; this module
holds no identity logic. Nothing here is trusted by the updater beyond "install
this genuine newer release, now".
"""

import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import check
from . import keys as keylib
from . import minisign
from . import service

SCHEDULE_FILE_ENV = "OPA_UPGRADE_SCHEDULE_PATH"
PREVIEW_FILE_ENV = "OPA_UPGRADE_PREVIEW_PATH"
RELEASE_BASE_ENV = "OPA_RELEASE_BASE_URL"
OPT_DIR_ENV = "OCW_OPT_DIR"
MISSED_GRACE = timedelta(minutes=15)
MIN_LEAD = timedelta(minutes=2)
MAX_AHEAD = timedelta(days=31)
APPROVAL_TTL = timedelta(hours=24)
ROLLBACK_WINDOW = timedelta(hours=24)
QUIESCE = timedelta(minutes=10)
WAIT_FOR_SYNC = timedelta(minutes=10)
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_SIG_BYTES = 16 * 1024

CID_RE = re.compile(r"^upg-[0-9a-f]{8}$")
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
ACTION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
ZONE_RE = re.compile(r"^[A-Za-z0-9_+\-/]{1,64}$")

_lock = threading.RLock()
_quiesce_until = [None]
_PY_MIN = (3, 10, 0)
_SQLITE_MIN = (3, 35, 0)


def _engine():
    return keylib._engine()


def _iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(text):
    return service._parse_iso(text)


# --- paths -----------------------------------------------------------------------------------------------------------
def data_dir():
    return Path(os.environ.get("OPA_DATA_DIR") or keylib.REPO_ROOT)


def schedule_path():
    return Path(os.environ.get(SCHEDULE_FILE_ENV) or data_dir() / "upgrade_schedule.json")


def preview_path():
    return Path(os.environ.get(PREVIEW_FILE_ENV) or data_dir() / "upgrade_preview.json")


def inbox_dir():
    return service.upgrade_dir() / "inbox" / "requests"


def opt_dir():
    env = os.environ.get(OPT_DIR_ENV)
    if env:
        return Path(env)
    real = Path(keylib.REPO_ROOT).resolve()
    return real.parent.parent if real.parent.name == "releases" else None


def updater_activator_version():
    """The installed activator's version, read from its file (root-owned, world-readable), or None."""
    opt = opt_dir()
    if not opt:
        return None
    # Since 5.47.0 <updater>/ocw_activate.py is a fixed launcher (no version in it); the code is the file the `current` link points to.
    # A layout from before the launcher has the activator itself at the top level.
    for path in (opt / "updater" / "current" / "ocw_activate.py", opt / "updater" / "ocw_activate.py"):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")[:200000]
        except OSError:
            continue
        m = re.search(r'^ACTIVATOR_VERSION = "([^"]+)"', text, re.M)
        if m:
            return m.group(1)
    return None


def updater_has_recovery_seal_rule():
    """5.65.1: True when the installed root updater's chain check knows that a new version sealing older events at its first start moves
    the chain heads (the file it is in is root-owned and world-readable, like the activator's), False when it does not, None on doubt.
    The marker is the name of that check's function; an updater older than 5.65.1 stops an upgrade across 5.65.0 for an operator."""
    opt = opt_dir()
    if not opt:
        return None
    for path in (opt / "updater" / "current" / "ocw_host.py", opt / "updater" / "ocw_host.py"):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        return "def recovery_explained(" in text
    return None


RECOVERY_RULE_VERSION = (5, 65, 0)


GATE_FIX_MIN_ACTIVATOR = (5, 53, 0)
GATE_REFRESH_COMMAND = "sudo bash get-ocw.sh --refresh-updater --version 5.53.0"


def _unit_state(verb, unit):
    """`systemctl is-enabled|is-active <unit>` read as True, False or None (doubt: no systemctl, no bus, no answer, an unfamiliar state).
    Only the plain answers count: is-active exit 3 with "inactive"/"failed", is-enabled "disabled". Other output is doubt."""
    try:
        r = subprocess.run(["systemctl", verb, unit], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=5, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    word = r.stdout.decode("utf-8", "replace").strip().split("\n")[0].strip() if r.stdout else ""
    if verb == "is-active":
        if r.returncode == 0:
            return True if word == "active" or not word else None
        return False if r.returncode == 3 and word in ("inactive", "failed") else None
    if word in ("enabled", "enabled-runtime", "static", "alias"):
        return True
    return False if word == "disabled" else None


def unset_gate_with_old_activator():
    """5.53.0: True when the installed activator is older than 5.53.0 AND the main login gate's unit is installed but neither
    enabled nor running AND the login is not configured (no OKTA_ORG_URL): the state a one-line install is left in until Okta
    setup. Such an activator restarts that gate and health-checks it; it crash-loops, so the upgrade fails and its rollback
    fails too. Any doubt (activator unknown, systemctl unanswered) answers False: only a certain hazard refuses."""
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)$", str(updater_activator_version() or ""))
    if not m or tuple(int(x) for x in m.groups()) >= GATE_FIX_MIN_ACTIVATOR:
        return False
    unit = "opa-auth-gate"
    if not (Path(os.environ.get("OCW_UNIT_DIR") or "/etc/systemd/system") / f"{unit}.service").is_file():
        return False   # a server fronted by something else has no main gate unit
    if (os.environ.get("OKTA_ORG_URL") or "").strip():
        return False
    return _unit_state("is-enabled", unit) is False and _unit_state("is-active", unit) is False


def updater_state():
    """{'ready': bool, 'reason': None | code, 'message': text, 'activator': version | None}."""
    inbox = inbox_dir()
    activator = updater_activator_version()
    if not inbox.is_dir():
        return {"ready": False, "reason": "updater_not_installed", "activator": activator,
                "message": "This server does not use the privileged updater (no upgrade inbox). Run server/install.sh once, "
                           "or upgrade with deploy.sh --release from a shell (README, \"Upgrading\")."}
    if not os.access(inbox, os.W_OK):
        return {"ready": False, "reason": "inbox_not_writable", "activator": activator,
                "message": "The upgrade inbox exists but this application cannot write to it. Re-run server/install.sh."}
    return {"ready": True, "reason": None, "activator": activator, "message": ""}


# --- server zone -----------------------------------------------------------------------------------------------------
def server_zone():
    """The server's IANA zone name (what the schedule dialog shows next to the browser's), best effort."""
    try:
        from zoneinfo import ZoneInfo
    except ImportError:  # pragma: no cover
        return None
    tz = os.environ.get("TZ")
    if tz and ZONE_RE.match(tz.lstrip(":")):
        try:
            ZoneInfo(tz.lstrip(":"))
            return tz.lstrip(":")
        except Exception:  # noqa: BLE001
            pass
    try:
        target = os.path.realpath("/etc/localtime")
        if "zoneinfo/" in target:
            name = target.split("zoneinfo/", 1)[1]
            if ZONE_RE.match(name):
                return name
    except OSError:
        pass
    try:
        name = Path("/etc/timezone").read_text(encoding="utf-8").strip()
        if ZONE_RE.match(name):
            return name
    except OSError:
        pass
    return "UTC" if (datetime.now().astimezone().utcoffset() or timedelta(0)) == timedelta(0) else None


def convert_local(entered_local, zone):
    """UTC ISO string of a wall-clock 'YYYY-MM-DDTHH:MM' in IANA zone `zone` (or 'UTC'), else ValueError."""
    if not isinstance(entered_local, str) or not isinstance(zone, str) or not ZONE_RE.match(zone):
        raise ValueError("bad time zone or time")
    naive = datetime.strptime(entered_local, "%Y-%m-%dT%H:%M")
    if zone.upper() == "UTC":
        return _iso(naive.replace(tzinfo=timezone.utc))
    from zoneinfo import ZoneInfo
    return _iso(naive.replace(tzinfo=ZoneInfo(zone)))


# --- the schedule / pending approval file -------------------------------------------------------------------------------
def _empty():
    return {"schedule": None, "pending_approval": None, "last": None}


def load_schedule():
    try:
        with open(schedule_path(), encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            out = _empty()
            for k in out:
                if isinstance(data.get(k), dict):
                    out[k] = data[k]
            return out
    except (OSError, ValueError):
        pass
    return _empty()


def save_schedule(data):
    _engine()._atomic_write_json(str(schedule_path()), data)


def pending_approval(now=None):
    """The held first approval, or None (an expired one is dropped and noted)."""
    with _lock:
        data = load_schedule()
        pa = data["pending_approval"]
        if not pa:
            return None
        exp = _parse(pa.get("expires_at"))
        if exp is not None and (now or datetime.now(timezone.utc)) > exp:
            data["pending_approval"] = None
            data["last"] = {"kind": "approval_expired", "version": pa.get("version"), "at": _iso(now or datetime.now(timezone.utc)),
                            "correlation_id": pa.get("correlation_id")}
            save_schedule(data)
            _audit("upgrade.cancelled", {"correlation_id": pa.get("correlation_id"), "version": pa.get("version"),
                                         "reason": "the second approval was not given within 24 hours (expired)"})
            return None
        return pa


def _audit(action, details, actor=None):
    eng = _engine()
    details = dict(details)
    details.setdefault("correlation_id", eng.CORRELATION_ID.get())
    eng.log("INFO", f"{action}: {details}")
    eng.log_audit_event(actor[0] if actor else None, actor[1] if actor else None, action, details)


# --- preview ------------------------------------------------------------------------------------------------------------
def load_preview():
    try:
        with open(preview_path(), encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def save_preview(data):
    _engine()._atomic_write_json(str(preview_path()), data)


def release_base():
    base = (os.environ.get(RELEASE_BASE_ENV) or check.DEFAULT_RELEASE_DOWNLOAD_BASE).rstrip("/")
    hosts = check.hosts_for(base) if os.environ.get(RELEASE_BASE_ENV) else check.GITHUB_HOSTS
    return base, hosts


class PreviewError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def _verify_trusted_comment(sig, version):
    """Check the signature file's trusted comment is signed by a pinned, currently acceptable release key. (The archive
    itself is not here to hash; the updater checks the archive against this same sha256 before installing.)"""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        fields = minisign.parse_trusted_comment(sig.trusted_comment, optional=("timestamp",))
        keylib.parse_version(fields["version"])
        eff = keylib.effective_key_list()
        pub = keylib.pick_signer(eff, sig.key_id, "release", fields.get("timestamp"), fields["version"])
    except (minisign.SignatureError, keylib.KeyListError) as exc:
        raise PreviewError(getattr(exc, "code", "signature_invalid"), str(exc))
    if not hasattr(pub, "raw") or pub.key_id != sig.key_id:
        raise PreviewError("unknown_alg", "the signing key uses an algorithm this version cannot check")
    try:
        Ed25519PublicKey.from_public_bytes(pub.raw).verify(sig.global_sig, sig.sig + sig.trusted_comment.encode("utf-8"))
    except InvalidSignature:
        raise PreviewError("bad_trusted_comment", "the signature file's trusted comment was altered")
    if fields["version"] != version or fields["file"] != f"ocw-{version}.tar.gz" or not SHA_RE.match(fields["sha256"]):
        raise PreviewError("name_mismatch", "the signature file is not for this release")
    entry = next((k for k in eff["keys"] if k["key_id"] == sig.key_id), {})
    return fields, entry


def _cap_text(value, limit):
    return check._plain(value, limit)


def _manifest_view(raw, version):
    try:
        m = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise PreviewError("bad_manifest", "manifest.json is not valid JSON")
    if not isinstance(m, dict) or m.get("schema") != 1 or m.get("version") != version:
        raise PreviewError("bad_manifest", "manifest.json is not for this release")
    migrations = []
    for item in (m.get("migrations") or [])[:200]:
        if isinstance(item, dict) and isinstance(item.get("version"), int) and not isinstance(item["version"], bool):
            migrations.append({"version": item["version"], "since": _cap_text(item.get("since"), 20),
                               "rollback_safe": item.get("rollback_safe") is True,
                               "description": _cap_text(item.get("description") or item.get("summary"), 200)})
    num = lambda v: v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 10 ** 6 else None  # noqa: E731
    excerpt = _cap_text(m.get("changelog_excerpt"), 2000)
    return {"version": version, "min_upgrade_from": _cap_text(m.get("min_upgrade_from"), 20), "downtime_estimate_seconds": num(m.get("downtime_estimate_seconds")),
            "migrations": migrations, "expected_schema_version": num(m.get("expected_schema_version")),
            "changelog_excerpt": excerpt, "nginx_template_changed": m.get("nginx_template_changed") is True,
            "activator_version": _cap_text(m.get("activator_version"), 20), "built_at": _cap_text(m.get("built_at"), 30),
            "min_python": _cap_text(m.get("min_python"), 12), "min_sqlite": _cap_text(m.get("min_sqlite"), 12),
            # updater self-refresh: what the release says about the units, the ocw-updater command and the installer
            "install_sh_min_version": _cap_text(m.get("install_sh_min_version"), 20), "requires_install_sh": m.get("requires_install_sh") is True,
            "install_sh_operator_version": _cap_text(m.get("install_sh_operator_version"), 20),
            "updater_refresh_version": (m.get("updater_refresh") or {}).get("version") if isinstance(m.get("updater_refresh"), dict)
            and isinstance((m.get("updater_refresh") or {}).get("version"), int) and not isinstance((m.get("updater_refresh") or {}).get("version"), bool) else None}


def _vtuple(text, default):
    try:
        return tuple(int(p) for p in str(text).split("."))
    except ValueError:
        return default


def _size(n):
    """Sizes as the Updates page shows them: GB with one decimal from 1 GB, else whole MB (or KB)."""
    n = int(n or 0)
    if n >= 10 ** 9:
        return f"{n / 10 ** 9:.1f} GB"
    if n >= 10 ** 6:
        return f"{round(n / 10 ** 6)} MB"
    return f"{max(1, round(n / 10 ** 3))} KB"


def _utc_hm(text):
    try:
        return datetime.strptime(str(text)[:19], "%Y-%m-%dT%H:%M:%S").strftime("%H:%M")
    except ValueError:
        return None


REFRESH_SCHEMAS = (1,)   # the layouts of `updater_refresh` this application knows about (the root updater knows its own list)


def updater_records():
    """What the root updater's config.json says about the installer and the units (root-owned, world-readable): install_sh_version,
    updater_files_version, self_refresh, install_method. {} when unreadable."""
    opt = opt_dir()
    if opt is None:
        return {}
    try:
        with open(opt / "updater" / "config.json", encoding="utf-8") as fh:
            c = json.load(fh)
    except (OSError, ValueError):
        return {}
    return c if isinstance(c, dict) else {}


def refresh_helper_installed():
    """The helper unit is a file in the unit directory (the root updater also asks systemd whether it is loaded; this is the part a web page can see)."""
    return os.path.isfile(os.path.join(os.environ.get("OPA_SYSTEMD_DIR") or "/etc/systemd/system", "ocw-refresh.service"))


def installer_options(method, version):
    """The installer command(s) for how this server was installed, as plain commands (no quoting) with when each applies, for the page's copyable boxes:
    [{"when": "installed with get-ocw.sh" | "installed from a release folder", "command": "...", "where": "" | "from the unpacked release folder"}]."""
    oneline = {"when": "installed with get-ocw.sh", "command": f"sudo bash get-ocw.sh --refresh-updater --version {version}", "where": ""}
    folder = {"when": "installed from a release folder", "command": "sudo server/install.sh --refresh-updater", "where": "from the unpacked release folder"}
    if method == "get-ocw":
        return [oneline]
    if method == "release-folder":
        return [folder]
    return [oneline, folder]


def installer_command(method, version):
    """The command that runs the installer for how this server was installed (never the bare `sudo server/install.sh`: that is a full reinstall)."""
    folder = "`sudo server/install.sh --refresh-updater` from the unpacked release folder"
    oneline = f"`sudo bash get-ocw.sh --refresh-updater --version {version}`"
    if method == "get-ocw":
        return oneline
    if method == "release-folder":
        return folder
    return f"{oneline} if it was installed with get-ocw.sh, or {folder} if it was installed from a release folder"


def _vt(text):
    try:
        return tuple(int(p) for p in str(text).split("."))
    except ValueError:
        return None


def installer_decision(manifest, version, records, capable):
    """The same rule as the root updater's install_sh_decision (a test pins them to each other on one table), so the approval screen can say what will
    happen: ("proceed"|"refresh"|"refuse", reason)."""
    need = (manifest or {}).get("install_sh_min_version")
    if need is None:
        if not (manifest or {}).get("requires_install_sh"):
            return "proceed", None
        need = version
    need_t = _vt(need)
    if need_t is None:
        return "refuse", "bad_min"
    have = [t for t in (_vt(records.get("install_sh_version")) if records.get("install_sh_version") else None,
                        _vt(records.get("updater_files_version")) if records.get("updater_files_version") else None) if t is not None]
    if have and max(have) >= need_t:
        return "proceed", None
    if (manifest or {}).get("updater_refresh_version") not in REFRESH_SCHEMAS:
        return "refuse", "no_refresh_block"
    if not capable:
        return "refuse", "not_capable"
    if records.get("self_refresh", "on") != "on":
        return "refuse", "switch_off"
    operator_t = _vt((manifest or {}).get("install_sh_operator_version"))
    isv = _vt(records.get("install_sh_version")) if records.get("install_sh_version") else None
    if operator_t is None:
        return "refuse", "operator_unknown"
    if isv is None or isv < operator_t:
        return "refuse", "operator_needed"
    return "refresh", None


_INSTALLER_WHY = {
    "not_capable": "This server's updater cannot refresh its own files itself yet.",
    "no_refresh_block": "This release was not built for the updater to refresh its own files.",
    "switch_off": "The updater's own refresh is switched off on this server.",
    "operator_needed": "This release also changes something only the installer does.",
    "operator_unknown": "This release does not say whether the installer is needed.",
    "bad_min": "This release's installer requirement is not readable.",
}


def installer_step(manifest, version):
    """The preflight line about the units and the ocw-updater command, or None when this release changes nothing there (or says nothing)."""
    records = updater_records()
    decision, why = installer_decision(manifest, version, records, refresh_helper_installed())
    if decision == "proceed":
        return None
    if decision == "refresh":
        return {"id": "installer", "ok": True,
                "text": "This release also updates the updater's own files (the systemd units and the ocw-updater command). The updater does this itself after "
                        "the upgrade passes its health checks. If the refresh fails, it puts the old files back; if it cannot, it says so and pauses upgrades. "
                        "If it is interrupted, this page says how to finish it. You should not need to run the installer."}
    need = (manifest or {}).get("install_sh_min_version") or version
    have = records.get("install_sh_version") or ""
    return {"id": "installer", "ok": False,
            "text": f"{version} needs installer version {need} or newer; this server's installer is {have or 'not recorded'}. {_INSTALLER_WHY.get(why, '')} "
                    f"Run {installer_command(records.get('install_method'), version)} on the server first (it touches no data), then check again."}


def updater_files_view():
    """The state of the updater's own units and command for the Updates page: only when a refresh failed or was skipped (None otherwise). Fixed sentences
    only (never the raw text the root side wrote); `unfinished` means some files may be half-replaced and the repair is `--recover`."""
    st = service.refresh_state()
    if not st or st["state"] == "ok":
        return None
    records = updater_records()
    return {"state": st["state"], "reason": st["reason"], "unfinished": st["unfinished"], "code": st["code"], "unchecked": st["code"] == "record_cleared", "version": st["version"], "at": st["at"],
            "command": "sudo ocw-updater refresh-updater --recover" if st["unfinished"] else "sudo ocw-updater refresh-updater",
            "installer_command": installer_command(records.get("install_method"), st["version"] or "X.Y.Z"),
            "installer_options": installer_options(records.get("install_method"), st["version"] or "X.Y.Z")}


def preflight(manifest, size, ctx, now):
    """[{id, ok, text}]: what the Updates page shows as 'Preflight'. `ctx` (all optional): sync_running (bool), evidence_build_running (bool), db_bytes, audit_log_bytes,
    backups_total (bytes of the updater's published pre-upgrade copies), sync_hint ({last_sync_completed_at, daily_run_times_utc}),
    run (state.json fields or None)."""
    items = []
    opt = opt_dir() or Path(keylib.REPO_ROOT)
    data = data_dir()
    db = ctx.get("db_bytes") or 0
    need_opt = 3 * (size or 20 * 2**20) + 100 * 2**20
    need_data = 3 * db + 100 * 2**20
    try:
        free = shutil.disk_usage(str(opt)).free
        items.append({"id": "disk_opt", "ok": free >= need_opt, "text": f"Disk, code volume: {_size(free)} free; {_size(need_opt)} needed (3× the archive file + its environment). "
                      + ("Passed." if free >= need_opt else "Not enough.")})
    except OSError:
        items.append({"id": "disk_opt", "ok": False, "text": "Disk, code volume: could not read the free space."})
    try:
        free = shutil.disk_usage(str(data)).free
        items.append({"id": "disk_data", "ok": free >= need_data, "text": f"Disk, data volume: {_size(free)} free; {_size(need_data)} needed"
                      + (f" for a {_size(db)} archive backup with headroom" if db else "") + ". " + ("Passed." if free >= need_data else "Not enough.")})
    except OSError:
        items.append({"id": "disk_data", "ok": False, "text": "Disk, data volume: could not read the free space."})
    if db:
        parts = [f"{_size(db)} audit_store.db"]
        if ctx.get("audit_log_bytes"):
            parts.append(f"{_size(ctx['audit_log_bytes'])} audit_log.jsonl")
        parts.append("access_control.json")
        extra = f" Existing pre-upgrade backups: {_size(ctx['backups_total'])} (kept; never deleted automatically)." if ctx.get("backups_total") else ""
        items.append({"id": "backup", "ok": True, "text": "Backup size: " + " + ".join(parts) + "." + extra})
    want_py = _vtuple((manifest or {}).get("min_python"), _PY_MIN)
    have_py = sys.version_info[:3]
    py_ok = have_py >= want_py
    want_txt = ".".join(map(str, want_py[:3] if want_py[2:3] and want_py[2] else want_py[:2]))
    have_txt = ".".join(map(str, have_py))
    if py_ok:
        items.append({"id": "python", "ok": True, "text": f"Python {have_txt} ≥ {want_txt}."})
    else:
        target = ctx.get("target_version") or (manifest or {}).get("version") or "this release"
        items.append({"id": "python", "ok": False, "have": have_txt, "need": want_txt,
                      "text": f"OCW {target} needs Python {want_txt} or newer. This server has Python {have_txt}. Nothing was changed"
                              + (f", and this server keeps running {ctx['installed_version']}" if ctx.get("installed_version") else "")
                              + ". To upgrade, move OCW to a server with a supported system (Ubuntu 24.04, or Debian 12 or newer): "
                              "see Supported platforms."})
    try:     # 5.69.0: a manifest's platform_floor (reader only; no release sets one yet)
        from server import platform_support
        floor_text = platform_support.floor_decline(manifest, ctx.get("target_version") or (manifest or {}).get("version") or "this release", ctx.get("installed_version"))
    except Exception:  # noqa: BLE001  (an unreadable table never blocks an upgrade by itself)
        floor_text = None
    if floor_text:
        items.append({"id": "platform", "ok": False, "text": floor_text, "have": None, "need": None})
    want_sql = _vtuple((manifest or {}).get("min_sqlite"), _SQLITE_MIN)
    have_sql = tuple(int(p) for p in sqlite3.sqlite_version.split("."))
    items.append({"id": "sqlite", "ok": have_sql >= want_sql, "text": f"SQLite {sqlite3.sqlite_version} ≥ {'.'.join(map(str, want_sql))}."
                  + ("" if have_sql >= want_sql else " Too old.")})
    hint = ctx.get("sync_hint") or {}
    last = _utc_hm(hint.get("last_sync_completed_at"))
    runs = hint.get("daily_run_times_utc") or []
    when = (f" Last sync finished {last} UTC." if last else "") + (f" Next scheduled {', '.join(runs)} UTC." if runs else "")
    items.append({"id": "sync", "ok": not ctx.get("sync_running"),
                  "text": ("No sync running." + when) if not ctx.get("sync_running")
                  else "A sync is running: the upgrade waits up to 10 minutes for it to finish, then refuses to start." + when})
    # 5.53.0: an evidence package build is a long read of the archive; the upgrade restarts the application, which would
    # end it and delete its half-written file. Refused (not waited for) until the build is over (minutes, never hours).
    items.append({"id": "evidence_build", "ok": not ctx.get("evidence_build_running"),
                  "text": "No evidence package is being built." if not ctx.get("evidence_build_running")
                  else "An evidence package is being built. Wait for it to finish (a few minutes), then try again. "
                  "A scheduled upgrade waits for a build only as long as it waits for a sync (10 minutes), then proceeds."})
    waiting = ctx.get("evidence_package_waiting_until")
    hm = _utc_hm(waiting) if waiting else None
    if waiting:
        items.append({"id": "evidence_package_waiting", "ok": False,
                      "text": f"A package is waiting to be downloaded (until {hm or '?'} UTC). The restart an upgrade needs deletes finished "
                              "packages: download it first, or wait until its 15 minutes are over."})
    run = ctx.get("run") or {}
    busy = bool(run) and run.get("result") is None and bool(run.get("step"))
    if busy:
        items.append({"id": "in_flight", "ok": False, "text": "Another upgrade is in progress."})
    if unset_gate_with_old_activator():
        items.append({"id": "gate_not_set_up", "ok": False,
                      "text": "The login gate is installed but not set up yet (disabled, no Okta settings), and this server's updater is older than "
                              "5.53.0: it would restart the gate, the gate would fail to start, and the upgrade and its automatic rollback would both fail. "
                              f"Run `{GATE_REFRESH_COMMAND}` on the server first (it refreshes the updater and touches no data), or finish the "
                              "gate setup, then upgrade."})
    refresh = service.refresh_state()
    if refresh and refresh.get("unfinished"):
        # A refresh of the updater's own files did not finish: the root updater refuses every apply until it is undone (refresh_blocked, after the MFA).
        items.append({"id": "updater_files_refresh", "ok": False,
                      "text": "A refresh of the updater's own files did not finish. Upgrades are paused until you run `sudo ocw-updater refresh-updater --recover` on the server."})
    step = installer_step(manifest or {}, (manifest or {}).get("version") or ctx.get("version") or "X.Y.Z")
    if step:
        items.append(step)
    try:
        crossing = (keylib.parse_version(ctx.get("installed_version")) < RECOVERY_RULE_VERSION <= keylib.parse_version(ctx.get("target_version")))
    except keylib.KeyListError:
        crossing = False
    if crossing and updater_has_recovery_seal_rule() is False:
        # Advice, not a refusal: the upgrade works unless the archive holds older events the new version seals at its first start; then
        # the old updater stops for an operator (data intact) and the retry passes. Refreshing the updater first avoids that.
        # The command names the release being installed (it carries the same updater fix and anything newer, such as the updater that refreshes
        # its own files), and the installer's own wording for how this server was installed.
        target = ctx.get("target_version") or (manifest or {}).get("version") or "X.Y.Z"
        items.append({"id": "updater_recovery_rule", "ok": True, "kind": "advice",
                      "text": "Optional: this server's updater is older than 5.65.1. If this upgrade has to seal older events when it first starts, the old "
                              "updater can stop and wait for an operator; your data is not affected. To avoid that, run "
                              f"{installer_command(updater_records().get('install_method'), target)} on the server first. It refreshes the updater and "
                              "touches no data. Then upgrade."})
    st = updater_state()
    if st["ready"]:
        act = st["activator"]
        newer = bool(act and (manifest or {}).get("activator_version") and (manifest or {}).get("activator_version") != act)
        items.append({"id": "updater", "ok": True,
                      "text": "Updater present" + (". It will update itself after this release verifies" if newer else "")
                      + ("." if busy else ". No other upgrade in flight.")})
    else:
        items.append({"id": "updater", "ok": False, "text": st["message"]})
    return items


def _free_bytes():
    out = {}
    for key, path in (("opt", opt_dir() or Path(keylib.REPO_ROOT)), ("data", data_dir())):
        try:
            out[key] = shutil.disk_usage(str(path)).free
        except OSError:
            out[key] = None
    return out


def build_preview(installed_version, size, ctx, now=None):
    """Fetch and verify the latest release's signature file and manifest, compute the preflight, store and return the
    preview. Raises PreviewError (stable code, plain message)."""
    now = now or datetime.now(timezone.utc)
    st = service.load()["state"]
    latest = st.get("latest_version")
    if not latest or not service.newer(latest, installed_version):
        raise PreviewError("no_update", "No newer release is known: use Check now first.")
    base, hosts = release_base()
    texts = {}
    for name, cap in ((f"ocw-{latest}.tar.gz.minisig", MAX_SIG_BYTES), ("manifest.json", MAX_MANIFEST_BYTES)):
        got = check.fetch(f"{base}/v{latest}/{name}", hosts, None, check.USER_AGENT, max_bytes=cap, accept="application/octet-stream")
        if got.status != "ok":
            raise PreviewError("fetch_failed", f"Could not read {name} from the release server ({got.detail or got.code}).")
        texts[name] = got.body
    try:
        sig = minisign.parse_signature(texts[f"ocw-{latest}.tar.gz.minisig"].decode("utf-8"))
    except (minisign.SignatureError, UnicodeDecodeError) as exc:
        raise PreviewError("signature_invalid", f"The signature file is malformed: {exc}")
    fields, key_entry = _verify_trusted_comment(sig, latest)
    manifest = _manifest_view(texts["manifest.json"], latest)
    if manifest["min_upgrade_from"]:
        try:
            if keylib.parse_version(installed_version) < keylib.parse_version(manifest["min_upgrade_from"]):
                raise PreviewError("too_old", f"This release can only be installed over {manifest['min_upgrade_from']} or newer "
                                              f"(installed: {installed_version}). Upgrade to that first.")
        except keylib.KeyListError:
            pass
    preview = {"schema": 1, "version": latest, "installed_version": installed_version, "sha256": fields["sha256"],
               "file": fields["file"], "size": size, "key_id": sig.key_id, "key_status": key_entry.get("status"),
               "key_since": key_entry.get("since"), "key_role": key_entry.get("role"), "signed_at": fields.get("timestamp"),
               "manifest": manifest, "manifest_source": "the release's manifest.json asset (not itself signed; the updater re-verifies the "
                                                        "signed copy inside the archive before installing)",
               "checked_at": _iso(now), "db_bytes": ctx.get("db_bytes"), "backup_dir": str(service.upgrade_dir() / "backups"),
               "free_bytes": _free_bytes(),
               "preflight": preflight(manifest, size, dict(ctx, installed_version=installed_version, target_version=latest), now)}
    preview["preflight_ok"] = all(i["ok"] for i in preview["preflight"])
    save_preview(preview)
    return preview


def refresh_preflight(ctx, now=None):
    now = now or datetime.now(timezone.utc)
    p = load_preview()
    if not p:
        return None
    p["preflight"] = preflight(p.get("manifest"), p.get("size"), dict(ctx, installed_version=p.get("installed_version"), target_version=p.get("version")), now)
    p["preflight_ok"] = all(i["ok"] for i in p["preflight"])
    p["free_bytes"] = _free_bytes()
    p["checked_at"] = _iso(now)
    save_preview(p)
    return p


def current_preview(latest_version):
    p = load_preview()
    return p if p and p.get("version") == latest_version else None


# --- request file -------------------------------------------------------------------------------------------------------
def new_correlation_id():
    return "upg-" + uuid.uuid4().hex[:8]


# Deleting the pre-upgrade copies is a command-line operation only (`ocw-updater prune-backups`): the root-held copies are the
# ones a compromised web process cannot reach, so the inbox does not take a request to delete them.
ACTION_KINDS = {"rollback": ("confirm",), "restore": ("confirm", "backup"), "clear_failure": (), "bundle": ("include_hosts", "for_correlation_id")}
OPERATIONS_MIN_ACTIVATOR = (5, 48, 0)


def activator_too_old(activator):
    """True when the installed activator is known to be older than the one that takes the in-app operations (None = unknown: not refused)."""
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)$", str(activator or ""))
    return bool(m) and tuple(int(x) for x in m.groups()) < OPERATIONS_MIN_ACTIVATOR
BACKUP_NAME_RE = re.compile(r"^audit_store-pre-[0-9A-Za-z._-]{1,80}\.db$")


def _write_inbox(req):
    """Write one advisory request into the updater's inbox: created beside it and renamed in (atomic), mode 0600, never
    through a link. The updater re-validates everything."""
    inbox = inbox_dir()
    cid = req["correlation_id"]
    stage = inbox.parent / f".{cid}.tmp"
    fd = os.open(str(stage), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(req, fh)
        fh.flush()
        os.fsync(fh.fileno())
    final = inbox / f"{cid}.json"
    os.replace(str(stage), str(final))
    return final


def _base_request(action, correlation_id, action_id, actor, trigger_kind, now):
    if not CID_RE.match(correlation_id):
        raise ValueError("invalid correlation id")
    if action_id is not None and not ACTION_ID_RE.match(str(action_id)):
        action_id = None
    return {"schema": 1, "action": action, "correlation_id": correlation_id, "action_id": action_id, "requested_at": _iso(now),
            "origin": "app", "actor": (actor or "")[:120] or None, "trigger_kind": trigger_kind}


def write_request(*, correlation_id, version, sha256, action_id, actor, trigger_kind, entered=None, now=None):
    """Write an 'apply' request. NEVER carries a `not_before`: the updater treats the inbox as 'now'; scheduling is this
    module's job. Returns the path."""
    now = now or datetime.now(timezone.utc)
    if not VERSION_RE.match(version) or not SHA_RE.match(sha256):
        raise ValueError("invalid request fields")
    req = _base_request("apply", correlation_id, action_id, actor, trigger_kind, now)
    req.update(version=version, sha256=sha256, not_before=None)
    if entered:
        req["entered"] = str(entered)[:80]
    path = _write_inbox(req)
    with _lock:
        _quiesce_until[0] = now + QUIESCE
    return path


def write_action(action, *, correlation_id, action_id, actor, trigger_kind="app", now=None, **fields):
    """Write a rollback / restore / clear_failure / bundle request (closed set of fields, checked here and again
    by the updater). The typed confirmations are part of the request: the updater refuses it without them."""
    now = now or datetime.now(timezone.utc)
    if action not in ACTION_KINDS or set(fields) - set(ACTION_KINDS[action]):
        raise ValueError("invalid request kind or fields")
    req = _base_request(action, correlation_id, action_id, actor, trigger_kind, now)
    if action == "rollback" and fields.get("confirm") != "ROLLBACK":
        raise ValueError("rollback needs the typed confirmation")
    if action == "restore":
        if fields.get("confirm") != "RESTORE":
            raise ValueError("restore needs the typed confirmation")
        if not isinstance(fields.get("backup"), str) or not BACKUP_NAME_RE.match(fields["backup"]):
            raise ValueError("restore must name the backup copy")
    if action == "bundle":
        if not isinstance(fields.get("include_hosts", False), bool):
            raise ValueError("include_hosts must be true or false")
        fc = fields.get("for_correlation_id")
        if fc is not None and not CID_RE.match(str(fc)):
            raise ValueError("invalid correlation id")
    req.update({k: v for k, v in fields.items() if v is not None})
    path = _write_inbox(req)
    with _lock:
        _quiesce_until[0] = now + QUIESCE
    return path


_last_storage_request = [0.0]


def request_storage_check(actor=None, now=None):
    """5.69.0: ask the root updater to look at the storage again (the application's "Check now"). Unlike the upgrade requests it does NOT
    pause syncs. At most one a minute; True when a request was written, False when there is no updater here or one was just sent."""
    import time as _time
    if _time.time() - _last_storage_request[0] < 60:
        return False
    try:
        if not inbox_dir().is_dir():
            return False
        _write_inbox(_base_request("storage_check", new_correlation_id(), None, actor, "app", now or datetime.now(timezone.utc)))
    except (OSError, ValueError):
        return False
    _last_storage_request[0] = _time.time()
    return True


def request_backup_keep_raise(keep, actor=None, now=None):
    """5.72.0: ask root to RAISE the number of encrypted backups kept (the web can raise it, never lower it). Root applies it only when it is
    higher than its file says and at most 365; a lower value is refused there and audited. It pauses nothing. True when written."""
    if type(keep) is not int or not 3 <= keep <= 365:
        return False
    try:
        if not inbox_dir().is_dir():
            return False
        req = _base_request("backup_keep_raise", new_correlation_id(), None, actor, "app", now or datetime.now(timezone.utc))
        req["keep"] = keep
        _write_inbox(req)
    except (OSError, ValueError):
        return False
    return True


def quiesced(now=None):
    """No new sync starts: for ten minutes after this application handed the updater a request, or while the updater's own
    quiesce file (upgrade/quiesce.json, root-written) says so."""
    now = now or datetime.now(timezone.utc)
    until = _quiesce_until[0]
    if until and now < until:
        return True
    try:
        with open(service.upgrade_dir() / "quiesce.json", encoding="utf-8") as fh:
            until = _parse(json.load(fh).get("until"))
    except (OSError, ValueError, AttributeError):
        return False
    return bool(until and now < until < now + timedelta(minutes=15))


def rejection(correlation_id):
    """The updater's refusal of this request (root writes upgrade/rejections/<id>.json), or None."""
    if not isinstance(correlation_id, str) or not CID_RE.match(correlation_id):
        return None
    try:
        with open(service.upgrade_dir() / "rejections" / f"{correlation_id}.json", encoding="utf-8") as fh:
            r = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(r, dict):
        return None
    out = {"correlation_id": correlation_id, "code": str(r.get("code"))[:40], "message": str(r.get("message"))[:300], "at": r.get("at")}
    for k in ("reason_text", "changed", "next_step"):  # 5.51.0: the updater's own plain words (older refusals have none)
        out[k] = str(r[k])[:600] if isinstance(r.get(k), str) else None
    return out


# --- schedule tick -----------------------------------------------------------------------------------------------------
def tick(installed_version, ctx_fn, now=None):
    """Called from the scheduler loop each poll. Starts a due scheduled upgrade by writing its request; a time the application
    missed (not running within MISSED_GRACE) becomes 'missed' and is never run late. Never raises."""
    now = now or datetime.now(timezone.utc)
    try:
        with _lock:
            data = load_schedule()
            entry = data["schedule"]
            pending_approval(now)  # expire a stale held approval
            if not entry or entry.get("status") != "scheduled":
                return None
            when = _parse(entry.get("when_utc"))
            if when is None:
                data["schedule"]["status"] = "missed"
                save_schedule(data)
                return "invalid"
            if now < when:
                return None
            if now - when > MISSED_GRACE:
                entry["status"] = "missed"
                entry["noticed_at"] = _iso(now)
                data["last"] = {"kind": "missed", "version": entry.get("version"), "at": _iso(now), "correlation_id": entry.get("correlation_id")}
                save_schedule(data)
                _audit("upgrade.missed", {"correlation_id": entry.get("correlation_id"), "version": entry.get("version"),
                                          "when_utc": entry.get("when_utc"), "reason_code": "app_not_running",
                                          "detail": "the application was not running at the scheduled time; the upgrade was not run late"})
                _engine().log_event("WARN", "scheduler", "job.finished", "Job finished.", job="scheduled_upgrade", outcome="skipped", ms=0)
                return "missed"
            if service.load().get("integrity"):      # 5.72.1 (#236): a settings file that cannot be trusted keeps the two-person rule on; an approved schedule does not start
                entry["status"] = "missed"
                data["last"] = {"kind": "failed_to_start", "version": entry.get("version"), "at": _iso(now),
                                "correlation_id": entry.get("correlation_id"), "message": "the updates settings file can't be trusted"}
                save_schedule(data)
                _audit("upgrade.failed", {"correlation_id": entry.get("correlation_id"), "version_to": entry.get("version"),
                                          "step": "scheduled start", "reason_code": "settings_damaged",
                                          "detail": "the updates settings file can't be trusted, so the scheduled upgrade was not started"})
                return "not_started"
            ctx = ctx_fn()
            if (ctx.get("sync_running") or ctx.get("evidence_build_running")) and now - when < WAIT_FOR_SYNC:
                return "waiting_for_sync"      # a running sync (or evidence package build) is allowed to finish first
            state = updater_state()
            run = ctx.get("run") or {}
            if not state["ready"] or (run.get("result") is None and run.get("step")):
                entry["status"] = "missed"
                data["last"] = {"kind": "failed_to_start", "version": entry.get("version"), "at": _iso(now),
                                "correlation_id": entry.get("correlation_id"),
                                "message": state["message"] or "another upgrade was in progress"}
                save_schedule(data)
                _audit("upgrade.failed", {"correlation_id": entry.get("correlation_id"), "version_to": entry.get("version"),
                                          "step": "scheduled start", "reason_code": state["reason"] or "in_flight",
                                          "detail": data["last"]["message"]})
                return "not_started"
            preview = current_preview(entry.get("version"))
            if not preview or preview.get("sha256") != entry.get("sha256"):
                entry["status"] = "missed"
                data["last"] = {"kind": "failed_to_start", "version": entry.get("version"), "at": _iso(now),
                                "correlation_id": entry.get("correlation_id"), "message": "the release changed since it was approved"}
                save_schedule(data)
                _audit("upgrade.failed", {"correlation_id": entry.get("correlation_id"), "version_to": entry.get("version"),
                                          "step": "scheduled start", "reason_code": "target_changed",
                                          "detail": "the signed release information changed since the approval; nothing was installed"})
                return "target_changed"
            write_request(correlation_id=entry["correlation_id"], version=entry["version"], sha256=entry["sha256"],
                          action_id=entry.get("action_id"), actor=entry.get("actor_email") or entry.get("actor_sub"),
                          trigger_kind=f"schedule {entry['when_utc']}", entered=entry.get("entered"), now=now)
            entry["status"] = "started"
            entry["started_at"] = _iso(now)
            save_schedule(data)
            _audit("upgrade.started_by_schedule", {"correlation_id": entry["correlation_id"], "version": entry["version"],
                                                    "sha256": entry["sha256"], "when_utc": entry["when_utc"]})
            _engine().log_event("INFO", "scheduler", "job.started", "Job started.", job="scheduled_upgrade")
            _engine().log_event("INFO", "scheduler", "job.finished", "Job finished.", job="scheduled_upgrade", outcome="ok", ms=0)
            return "started"
    except Exception as exc:  # noqa: BLE001 - a schedule problem must never take the scheduler loop down
        try:
            _engine().log_error("scheduler", "op.error", "The scheduled-upgrade check failed.", exc)
        except Exception:  # noqa: BLE001
            pass
        return None


# --- what the Updates page reads -----------------------------------------------------------------------------------------
_DETAIL_KEYS = ("request", "source", "signed_by", "files_verified", "free_opt_mb", "free_data_mb", "sync_waited_s", "nginx_template_changed",
                "name", "size", "integrity", "current", "previous", "units", "passed", "total")


def _step_detail(d):
    """The few plain facts each step recorded (file names, counts, sizes) for the progress list; nothing else from the state file."""
    out = {}
    for k in _DETAIL_KEYS:
        v = (d or {}).get(k) if isinstance(d, dict) else None
        if isinstance(v, (int, float, bool)) or v is None:
            out[k] = v
        elif isinstance(v, str):
            out[k] = v[:120]
        elif k == "units" and isinstance(v, list):
            out[k] = [str(u)[:60] for u in v[:8]]
    return {k: v for k, v in out.items() if v is not None}


RUN_EXTRA = ("steps_done", "health", "rollback_health", "rolled_back_to", "rollback_seconds", "failure", "signed_by", "sha256",
             "requested_by", "schema_before", "schema_after", "backup", "manifest", "downtime_estimate_seconds", "step_started_at", "progress", "maintenance_seconds")


def _read_state():
    try:
        with open(service.upgrade_dir() / "state.json", encoding="utf-8") as fh:
            st = json.load(fh)
        return st if isinstance(st, dict) else None
    except (OSError, ValueError):
        return None


def run_view():
    st = _read_state()
    if st is None:
        return None
    out = {k: st.get(k) for k in service._RUN_FIELDS}
    for k in ("reason_text", "changed", "next_step"):  # plain text written by the root-owned updater: bounded, shown as text only
        out[k] = str(out[k])[:600] if isinstance(out.get(k), str) else None
    heads = st.get("chain_heads_before")
    out["chain_heads_recorded"] = len(heads) if isinstance(heads, dict) else None
    for k in RUN_EXTRA:
        v = st.get(k)
        if k == "backup" and isinstance(v, dict):
            v = {kk: v.get(kk) for kk in ("name", "size", "integrity")}
        if k == "manifest" and isinstance(v, dict):
            v = {kk: v.get(kk) for kk in ("migrations", "expected_schema_version")}
        if k == "progress":
            v = ({kk: (v.get(kk) if isinstance(v.get(kk), (int, float)) and not isinstance(v.get(kk), bool) else None) for kk in ("pct", "done", "total", "rate_bps", "eta_s", "elapsed_s")}
                 | {"phase": v.get("phase") if v.get("phase") in ("backup", "restore") else None, "label": str(v.get("label") or "")[:40],
                    "stage": v.get("stage") if v.get("stage") in ("copy", "check") else None}) if isinstance(v, dict) else None
        if k == "steps_done" and isinstance(v, list):
            v = [{"step": s.get("step"), "at": s.get("at"), "seconds": s.get("seconds"), "detail": _step_detail(s.get("detail"))}
                 for s in v if isinstance(s, dict)][:20]
        if k in ("health", "rollback_health") and isinstance(v, list):
            v = [{"id": h.get("id"), "ok": h.get("ok"), "detail": str(h.get("detail"))[:200]} for h in v if isinstance(h, dict)][:20]
        if k == "failure" and isinstance(v, dict):
            v = {kk: (str(v.get(kk))[:300] if v.get(kk) is not None else None) for kk in ("step", "reason_code", "detail", "at")}
        out[k] = v
    return out


_REPORT_RESULTS = ("completed", "rolled_back", "restored_stayed_on_old", "failed", "failed_needs_operator", "interrupted")
_ARCHIVE_STATES = ("intact", "restored", "damaged_not_restored", "not_checked", "not_touched", "unknown_interrupted")


def history_view(limit=10):
    out = []
    have_reports = service.report_runs()
    try:
        with open(service.upgrade_dir() / "history.jsonl", encoding="utf-8") as fh:
            lines = fh.readlines()[-200:]
    except OSError:
        return out
    for line in lines:
        try:
            h = json.loads(line)
        except ValueError:
            continue
        if isinstance(h, dict) and h.get("action") in ("apply", "rollback", "restore"):
            b = h.get("backup")
            out.append({"correlation_id": h.get("correlation_id"), "action": h.get("action"), "version_from": h.get("version_from"),
                        "version_to": h.get("version_to"), "result": h.get("result"), "reason_code": h.get("reason_code"),
                        "reason_text": str(h["reason_text"])[:600] if isinstance(h.get("reason_text"), str) else None,
                        "changed": str(h["changed"])[:200] if isinstance(h.get("changed"), str) else None,
                        "next_step": str(h["next_step"])[:600] if isinstance(h.get("next_step"), str) else None,
                        "started_at": h.get("started_at"), "updated_at": h.get("updated_at"), "seconds": h.get("seconds"),
                        "backup": os.path.basename(b) if isinstance(b, str) else None, "bundle": h.get("bundle"),
                        "report": h.get("correlation_id") in have_reports,
                        "report_result": h.get("report_result") if h.get("report_result") in _REPORT_RESULTS else None,
                        "archive_state": h.get("archive_state") if h.get("archive_state") in _ARCHIVE_STATES else None})
    return out[-limit:][::-1]


def failures_view():
    try:
        with open(service.upgrade_dir() / "failures.json", encoding="utf-8") as fh:
            f = json.load(fh)
        v = f.get("versions") if isinstance(f, dict) else None
        return {k: {"count": int(x.get("count", 0)), "last_code": x.get("last_code")} for k, x in (v or {}).items()
                if isinstance(x, dict)} if isinstance(v, dict) else {}
    except (OSError, ValueError, TypeError):
        return {}


def backups_view():
    """The updater's published list of pre-upgrade copies (upgrade/backups-status.json): names, sizes, dates, integrity. No paths."""
    try:
        with open(service.upgrade_dir() / "backups-status.json", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    rows = []
    for r in (data.get("backups") if isinstance(data, dict) else None) or []:
        if isinstance(r, dict) and isinstance(r.get("name"), str) and BACKUP_NAME_RE.match(r["name"]):
            rows.append({"name": r["name"], "size": r.get("size") if isinstance(r.get("size"), int) else None,
                         "taken_at": str(r.get("taken_at"))[:20], "taken_before": str(r.get("taken_before"))[:20] if r.get("taken_before") else None,
                         "integrity": str(r.get("integrity"))[:20] if r.get("integrity") else None})
    return {"backups": rows[-100:], "updated_at": str(data.get("updated_at"))[:20], "total_bytes": data.get("total_bytes")}


# The releases the updater never starts again (the same list as the root updater's UNSAFE_VERSIONS; a test keeps them equal).
UNSAFE_VERSIONS = frozenset({"5.59.0", "5.59.1"})


def rollback_view(run, now=None):
    """Is the 24-hour 'roll back' available, and to what? (Advice for the page; the CLI enforces it.)"""
    now = now or datetime.now(timezone.utc)
    if not run or run.get("result") != "completed" or run.get("action") != "apply":
        return None
    done = _parse(run.get("updated_at"))
    if done is None or run.get("version_from") in UNSAFE_VERSIONS:   # no roll back onto a release that can damage the archive
        return None
    until = done + ROLLBACK_WINDOW
    return {"available": now < until, "until": _iso(until), "to": run.get("version_from")}


NOTICE_STEPS = ("validated", "downloaded", "staged", "preflight", "backup", "switching", "restarting", "health_check", "completed", "rolling_back")


def notice(installed_version, is_admin, now=None):
    """The one-line banner every signed-in user may see: kind none | available (admins) | scheduled | running | failed."""
    now = now or datetime.now(timezone.utc)
    run = _read_state() or {}
    if run.get("result") is None and run.get("step"):
        # the step's name only (the maintenance page shows the same names): the banner words the phase, never "within a minute"
        step = run.get("step") if run.get("step") in NOTICE_STEPS else None
        return {"kind": "running", "version": run.get("version_to"), "started_at": run.get("started_at"), "step": step}
    if run.get("result") in ("rolled_back", "failed", "failed_needs_operator") and not run.get("operator_closed_at"):
        done = _parse(run.get("updated_at"))
        if done and now - done < timedelta(hours=48):
            rep = run.get("report") if isinstance(run.get("report"), dict) else {}
            # What the banner may claim comes from the run's record: "nothing was changed" only when the switch never began.
            gone = ("switching", "restarting", "health_check", "rolling_back")
            began = (bool(run.get("switched")) or any(isinstance(d, dict) and d.get("step") in gone for d in (run.get("steps_done") or []))
                     or run.get("step") in gone or (run.get("archive") or {}).get("state") not in (None, "not_touched"))
            return {"kind": "failed", "result": run.get("result"), "version": run.get("version_to"), "rolled_back_to": run.get("rolled_back_to"),
                    "at": run.get("updated_at"), "archive_restored": rep.get("archive") == "restored" or run.get("reason_code") == "archive_restored",
                    "nothing_changed": run.get("result") == "failed" and not began}
    entry = load_schedule()["schedule"]
    if entry and entry.get("status") == "scheduled":
        return {"kind": "scheduled", "version": entry.get("version"), "when_utc": entry.get("when_utc"),
                "downtime_estimate_seconds": (current_preview(entry.get("version")) or {}).get("manifest", {}).get("downtime_estimate_seconds")}
    if is_admin:
        data = service.load()
        enabled, _src = service.is_enabled(data)
        latest = data["state"].get("latest_version")
        if enabled and latest and service.newer(latest, installed_version):
            return {"kind": "available", "version": latest}
    return {"kind": "none"}
