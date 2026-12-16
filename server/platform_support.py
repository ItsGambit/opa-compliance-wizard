"""5.69.0: which operating system and Python this runs on, and when their makers stop fixing security problems.

The table is `server/platform_support.json`, shipped with (and signed as part of) the release and never fetched: the app works offline, and
a fetched table could be changed by someone else. The dates are the vendors' own (see docs/supported-platforms.md).

  * `evaluate()` is the System health item "Platform support": ok, a warning from 92 days before an end, a warning after one.
  * `floor_decline()` reads a release manifest's `platform_floor` ({"ubuntu": "24.04", "debian": "12"}) and gives the plain decline text
    when this system is below it. 5.69.0 sets no floor; the reader is here so the release after 1 June 2027 can.
Standard library only.
"""
import json
import os
import platform
import re
import sys
from datetime import date, datetime, timedelta, timezone

_TABLE = None
_MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December")
SUPPORT_PAGE_WORDS = "see Supported platforms"


def table():
    global _TABLE
    if _TABLE is None:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "platform_support.json"), encoding="utf-8") as fh:
            _TABLE = json.load(fh)
    return _TABLE


def _d(text):
    return datetime.strptime(text, "%Y-%m-%d").date()


def long_date(d):
    return "%d %s %d" % (d.day, _MONTHS[d.month - 1], d.year)


def month_year(d):
    return "%s %d" % (_MONTHS[d.month - 1], d.year)


def detect(os_release_text=None, version_info=None, base_prefix=None, system=None, mac_ver=None, win_build=None, win_product=None):
    """{"os_id", "os_version", "os_name", "python_minor", "python_full", "system_python"}: arguments are for the tests."""
    system = system or platform.system()
    vi = version_info or sys.version_info
    info = {"os_id": None, "os_version": None, "os_name": None, "python_minor": "%d.%d" % tuple(vi[:2]),
            "python_full": ".".join(map(str, vi[:3])), "system_python": False}
    prefix = base_prefix if base_prefix is not None else getattr(sys, "base_prefix", sys.prefix)
    if system == "Linux":
        text = os_release_text
        if text is None:
            try:
                with open("/etc/os-release", encoding="utf-8", errors="replace") as fh:
                    text = fh.read(8192)
            except OSError:
                text = ""
        kv = {}
        for line in text.splitlines():
            k, sep, v = line.partition("=")
            if sep:
                kv[k.strip()] = v.strip().strip('"\'')
        info.update(os_id=(kv.get("ID") or "").lower() or None, os_version=kv.get("VERSION_ID") or None, os_name=kv.get("PRETTY_NAME") or kv.get("NAME"))
        info["system_python"] = prefix == "/usr"
    elif system == "Darwin":
        ver = mac_ver if mac_ver is not None else platform.mac_ver()[0]
        info.update(os_id="macos", os_version=ver.split(".")[0] if ver else None, os_name="macOS " + (ver.split(".")[0] if ver else ""))
    elif system == "Windows":
        wv = getattr(sys, "getwindowsversion", lambda: None)()
        build = win_build if win_build is not None else getattr(wv, "build", 0)
        product = win_product if win_product is not None else getattr(wv, "product_type", 1)
        if product != 1:            # a Windows Server edition follows its own dates: it is not on OCW's list, never judged as Windows 10
            info.update(os_id="windows_server", os_version=str(build), os_name="Windows Server")
        else:
            info.update(os_id="windows", os_version="11" if build >= 22000 else "10", os_name="Windows " + ("11" if build >= 22000 else "10"))
    return info


def _os_label(info):
    n = {"ubuntu": "Ubuntu", "debian": "Debian"}.get(info["os_id"])
    return "%s %s" % (n, info["os_version"]) if n and info["os_version"] else (info.get("os_name") or "This operating system")


def _applicable(info):
    """[(entry, ends date or None)] for the Python and OS this runs on."""
    out = []
    py_entries = [e for e in table()["entries"] if e["kind"] == "python" and e["match"]["minor"] == info["python_minor"]]
    chosen = None
    for e in py_entries:      # a more specific entry (system Python of a named OS) wins
        of = e["match"].get("system_python_of")
        if of is not None:
            if info["system_python"] and "%s-%s" % (info["os_id"], info["os_version"]) in of:
                chosen = e
                break
        elif chosen is None:
            chosen = e
    if chosen:
        out.append(chosen)
    for e in table()["entries"]:
        if e["kind"] != "os":
            continue
        m = e["match"]
        if m["id"] != info["os_id"]:
            continue
        if "max_major" in m:
            try:
                if int(info["os_version"] or 0) <= m["max_major"]:
                    out.append(e)
            except ValueError:
                pass
        elif m.get("version") == info["os_version"]:
            out.append(e)
    return out


def evaluate(now=None, info=None, min_python=(3, 10, 0)):
    """(state, reading, what_to_do) for the Platform support item. `now` is a datetime or date (tests inject it)."""
    info = info or detect()
    today = (now.date() if isinstance(now, datetime) else now) or datetime.now(timezone.utc).date()
    warn = timedelta(days=int(table().get("warn_days", 92)))
    problems, soon, fine = [], [], []
    for e in _applicable(info):
        ends = None if e["ends"] == "past" else _d(e["ends"])
        label = e["label"]
        if e["kind"] == "os" and e["match"]["id"] in ("ubuntu", "debian"):
            label = _os_label(info)
        if ends is None or today >= ends:
            problems.append((e, label, ends))
        elif ends - today <= warn:
            soon.append((e, label, ends))
        else:
            fine.append((e, label, ends))
    soon.sort(key=lambda t: t[0]["kind"] != "os")        # the operating system is named first when both end together
    problems.sort(key=lambda t: t[0]["kind"] != "os")
    if soon or problems:
        if soon and not problems:                          # something already past its end is said before something about to end
            e, label, ends = soon[0]
            if e["kind"] == "os":
                return ("warning", "%s stops getting security fixes on %s. The first OCW release after that date won't install on it. "
                        "Move this server before then: %s." % (label, long_date(ends), SUPPORT_PAGE_WORDS), "Move this server to a supported system before %s: %s." % (long_date(ends), SUPPORT_PAGE_WORDS))
            todo = ("Move this server to a supported system before %s: %s." % (long_date(ends), SUPPORT_PAGE_WORDS)) if info["system_python"] else "Install Python 3.12 or newer before %s." % long_date(ends)
            return ("warning", "%s stops getting security fixes on %s. %s" % (label, long_date(ends), todo), todo)
        e, label, ends = problems[0]
        if e["kind"] == "os":
            when = " on %s" % long_date(ends) if ends else ""
            return ("warning", "%s stopped getting security fixes%s. Move this server to a supported system: %s." % (label, when, SUPPORT_PAGE_WORDS),
                    "Move to Ubuntu 24.04, or Debian 12 or newer: %s." % SUPPORT_PAGE_WORDS)
        when = " on %s" % long_date(ends) if ends else ""
        todo = ("Move this server to a supported system: %s." % SUPPORT_PAGE_WORDS) if info["system_python"] else "Install Python 3.12 or newer."
        return ("warning", "%s%s stopped getting security fixes%s. %s" % (
            label, " from python.org" if info["python_minor"] == "3.10" and not info["system_python"] else "", when, todo), todo)
    if info["os_id"] is None or not any(e["kind"] == "os" for e, _l, _x in fine):
        known = "%s isn't on OCW's tested list. The rule still applies: use a release its vendor still patches." % _os_label(info)
        py = "Python %s gets security fixes." % info["python_minor"] if fine else "Python %s: no end date is recorded for it." % info["python_minor"]
        return "ok", known + " " + py, None
    osl = next(l for e, l, _x in fine if e["kind"] == "os")
    ose = next(x for e, _l, x in fine if e["kind"] == "os")
    return "ok", "%s and Python %s: both get security fixes (%s until %s)." % (osl, info["python_minor"], osl.split(" ")[0], month_year(ose)), None


def _vt(text):
    try:
        return tuple(int(p) for p in str(text).split("."))
    except ValueError:
        return None


def floor_decline(manifest, target, installed, info=None, today=None):
    """The plain decline text when the manifest's `platform_floor` is above this system, else None. Reads {"ubuntu": "24.04", "debian": "12"}:
    a system is fine when it is one of the named distributions at or above its floor. A system the floor does not name, or a floor this code
    cannot read, is not refused here (the Python check and the later steps still run)."""
    floor = (manifest or {}).get("platform_floor")
    if not isinstance(floor, dict) or not floor:
        return None
    info = info or detect()
    mine = floor.get(info["os_id"])
    if mine is None:
        return None
    need, have = _vt(mine), _vt(info["os_version"])
    if need is None or have is None or have >= need:
        return None
    named = ", or ".join("%s %s or newer" % ({"ubuntu": "Ubuntu", "debian": "Debian"}.get(k, k.title()), v) for k, v in sorted(floor.items(), key=lambda kv: kv[0] != "ubuntu"))
    ended = ""
    for e in _applicable(info):
        if e["kind"] == "os" and e["ends"] != "past":
            ended = ", which stopped getting security fixes on %s" % long_date(_d(e["ends"])) if (today or date.today()) >= _d(e["ends"]) else ", which stops getting security fixes on %s" % long_date(_d(e["ends"]))
    return ("OCW %s needs %s. This server runs %s%s. Nothing was changed, and this server keeps running %s. To upgrade, move OCW to a supported "
            "system: %s." % (target, named, _os_label(info), ended, installed or "the installed release", SUPPORT_PAGE_WORDS))
