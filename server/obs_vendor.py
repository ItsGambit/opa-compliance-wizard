"""5.59.0 (drill follow-up): how a call to Okta or OPA ended, in words an administrator can act on.

The blind fault drill of 5.58.2 found that a rejected credential, a vendor outage and a network fault all read "failed: OpaApiError".
This module turns the HTTP status (or the network failure) of a call into a fixed category, reduces the URL to a kind of call
("users.roles", never an id or a host), tracks when a vendor starts failing and when it answers again, and gives the one plain sentence
for each category. Standard library only; it holds no secret and keeps no URL, host, body or name.
"""
import re
import threading
import time

CATEGORY_TEXT = {
    "credentials_rejected": "{vendor} rejected the credentials (the key or token is wrong, expired or revoked). Replace it in Settings > Environments.",
    "not_permitted": "{vendor} refused the request: the credentials are valid but not allowed to do this. Check the role or capability they hold.",
    "rate_limited": "{vendor} is limiting how fast it answers; the call gave up after waiting.",
    "service_error": "{vendor} answered with a server error and did not recover in time. Check its status page.",
    "cannot_connect": "The server could not reach {vendor}. Check its network access, proxy and DNS.",
    "certificate": "The server could not verify {vendor}'s certificate. Check the clock and any TLS inspection in between.",
    "invalid_response": "{vendor} sent an answer this version cannot read.",
    "not_found": "{vendor} says what was asked for does not exist.",
    "client_error": "{vendor} refused the request as malformed.",
}
VENDOR_NAME = {"okta": "Okta", "opa": "OPA"}

_ID = re.compile(r"^(?:[0-9][A-Za-z0-9_-]*|[A-Za-z0-9_-]*\d[A-Za-z0-9_-]*|[A-Fa-f0-9-]{8,}|[A-Za-z0-9_-]{20,})$")
_WORD = re.compile(r"^[a-z][a-z_]{1,30}$")
_SKIP = frozenset({"api", "v1", "v2", "v3", "teams", "oauth2", "default"})
_COLLECTIONS = frozenset({"teams", "resource_groups", "projects", "groups", "users", "devices", "apps", "policies", "roles", "folders",
                          "secret_folders", "rules", "authorizationservers", "clients", "idps", "factors"})


def vendor_of(error_cls_name):
    return "okta" if error_cls_name == "OktaApiError" else "opa"


def endpoint_class(url_or_path):
    """'/api/v1/users/00uABC/roles' -> 'users.roles'; '/v1/teams/acme/service_token' -> 'service_token'. Only lower-case words that are
    not ids survive; the host, the query and every id or name are dropped. 'other' when nothing is left."""
    text = str(url_or_path or "")
    if "://" in text:
        text = text.split("://", 1)[1]
        text = "/" + text.split("/", 1)[1] if "/" in text else ""
    text = text.split("?", 1)[0].split("#", 1)[0]
    words = []
    previous = ""
    for seg in [x for x in text.split("/") if x]:
        # a segment right after a collection word is an id or a name, whatever it looks like
        if _WORD.match(seg) and seg not in _SKIP and not _ID.match(seg) and previous not in _COLLECTIONS:
            words.append(seg)
        previous = seg
    return ".".join(words[:5]) or "other"


def category_of(status, body=None):
    """The fixed category for an HTTP status int or the engine's non-HTTP statuses ('network', 'invalid_response')."""
    if isinstance(status, int):
        if status == 401:
            # OPA answers 401 "Missing capability: ..." for a valid key that lacks a permission
            return "not_permitted" if "missing capability" in str(body or "").lower() else "credentials_rejected"
        if status == 403:
            return "not_permitted"
        if status == 404:
            return "not_found"
        if status == 429:
            return "rate_limited"
        if status >= 500:
            return "service_error"
        return "client_error"
    if status == "invalid_response":
        return "invalid_response"
    text = str(body or "").lower()
    if "certificate" in text or "ssl" in text or "tls" in text:
        return "certificate"
    return "cannot_connect"


def sentence(vendor, category):
    return CATEGORY_TEXT.get(category, CATEGORY_TEXT["client_error"]).format(vendor=VENDOR_NAME.get(vendor, "The vendor"))


FAILING_FOR_S = 900   # a failure older than 15 minutes with no call since is not reported as "failing now"


class VendorTracker(object):
    """Per vendor: since when its calls have been failing (5xx or no connection) and how many calls were hurt. `observe` is called with
    every answer the app already receives (no call is made to measure). Returns ('recovered', count, seconds) once, when the first good
    answer arrives after a run of failures, else None."""

    def __init__(self, clock=time.time):
        self._clock = clock
        self._lock = threading.Lock()
        self._state = {}

    def observe(self, vendor, status):
        failing = status == "network" or (isinstance(status, int) and status >= 500)
        good = isinstance(status, int) and status < 500
        now = self._clock()
        with self._lock:
            st = self._state.setdefault(vendor, {"since": None, "calls": 0, "last": None})
            if failing:
                if st["since"] is None:
                    st["since"] = now
                st["calls"] += 1
                st["last"] = now
                return None
            if good and st["since"] is not None:
                out = ("recovered", st["calls"], now - st["since"])
                st["since"], st["calls"] = None, 0
                return out
        return None

    def failing(self, max_age_s=FAILING_FOR_S):
        """{vendor: {'since': epoch, 'calls': n}} for vendors whose last answers were failures. A vendor with no call for `max_age_s`
        is left out: nothing says it is still failing, and the next call will tell (the app makes no call just to look)."""
        now = self._clock()
        with self._lock:
            return {v: {"since": s["since"], "calls": s["calls"]} for v, s in self._state.items()
                    if s["since"] is not None and now - (s.get("last") or s["since"]) <= max_age_s}

    def reset(self):
        with self._lock:
            self._state.clear()


TRACKER = VendorTracker()
