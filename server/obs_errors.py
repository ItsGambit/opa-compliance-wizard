"""5.59.0 observability contract, part 3: the error-code table (spec 11.1).

One error shape for every API route. `error` keeps its old meaning (a
sentence a person can read); the other fields are additive:

    {"error": "...", "code": "...", "temporary": true,
     "what_to_do": "...", "correlation_id": "3f9a1c2b77d0"}

Every response also carries the header `X-OCW-Reference` (the same id).
Codes are a CLOSED list: a route may only answer with a code in ERROR_CODES.
Resource failures (archive will not open, disk full, open files) answer 503
with `Retry-After: 30`. A vendor failure stays 502. A bug stays 500.

`source` records where the wording came from: "spec" means the spec words it
exactly; "drafted" means it follows the spec's voice (calm, three parts: what
happened, whether temporary, what to do) and needs the ux-copy review.
"""
from collections import namedtuple

RETRY_AFTER_S = 30

ErrorSpec = namedtuple(
    "ErrorSpec",
    "code status temporary error what_to_do log_kind page evidence_unaffected source")
# page: which branded error page a NON-API request with this failure gets
#       ("not_found", "trouble", "fault", "not_answering", "maintenance", None)
# evidence_unaffected: the "Your stored evidence is not affected" sentence may
#       be shown (only where it is true: nothing is written while the archive
#       is closed). Never for integrity failures.


def _e(code, status, temporary, error, what_to_do, log_kind=None, page=None, evidence=False, source="drafted"):
    return ErrorSpec(code, status, temporary, error, what_to_do, log_kind, page, evidence, source)


ERROR_SPECS = (
    _e("database_unavailable", 503, True,
       "The server can't reach its archive right now.",
       "Wait a minute and try again.",
       "database_unavailable", "trouble", True, "spec"),
    _e("credential_store_unavailable", 503, True,
       "The server can't reach its stored credentials right now.",
       "Wait a minute and try again. If this lasts, tell your administrator.",
       None, None),
    _e("disk_full", 503, True,
       "The server's disk is full, so it can't save anything right now.",
       "Wait a minute and try again. If this lasts, tell your administrator.",
       "disk_full", "trouble", True),
    _e("open_files", 503, True,
       "The server has run out of open files and can't finish this request.",
       "Wait a minute and try again. If this lasts, tell your administrator.",
       "open_files", "trouble", True),
    _e("out_of_memory", 503, True,
       "The server is short of memory and can't finish this request.",
       "Wait a minute and try again. If this lasts, tell your administrator.",
       "out_of_memory", "trouble", False),
    _e("archive_integrity", 500, False,
       "The archive failed its integrity check.",
       "Tell your administrator. Don't change anything until they have checked.",
       None, "fault", False),
    _e("vendor_unavailable", 502, True,
       "Okta or OPA didn't answer in time.",
       "Try again in a minute.",
       "vendor_api", None),
    _e("vendor_refused", 502, False,
       "Okta or OPA refused the request.",
       "Ask your administrator to check the connection in Settings.",
       "vendor_api", None),
    _e("timeout", 504, True,
       "This took longer than the server allows.",
       "Try again with fewer items, or at a quieter time.",
       "timeout", None),
    _e("internal", 500, False,
       "Something went wrong on our side.",
       "This is a fault in OPA Compliance Wizard, not something you did. It has been recorded. Try again, and give your administrator the reference if it keeps happening.",
       "bug", "fault"),
    _e("not_found", 404, False,
       "We can't find that.",
       "Check the address, or go back to the Overview.",
       None, "not_found"),
    _e("bad_request", 400, False,
       "The request wasn't understood.",
       "Check what you entered and try again.",
       None),
    _e("unauthenticated", 401, False,
       "You're signed out.",
       "Sign in again.",
       None),
    _e("forbidden", 403, False,
       "You don't have access to this.",
       "Ask your administrator if you need it.",
       None),
    _e("unlock_required", 403, False,
       "This needs the settings unlock.",
       "Unlock Settings with your second sign-in step, then try again.",
       None),
    _e("conflict", 409, False,
       "This can't be done right now because something else is in progress or has changed.",
       "Wait for it to finish, then try again.",
       None),
    _e("too_large", 413, False,
       "That is too large to accept.",
       "Send a smaller file or fewer items.",
       None),
    _e("rate_limited", 429, True,
       "Too many requests too quickly.",
       "Wait a moment and try again.",
       None),
    _e("maintenance", 503, True,
       "OPA Compliance Wizard is being upgraded.",
       "This takes a few minutes. The page tries again on its own.",
       None, "maintenance"),
)
ERROR_CODES = tuple(s.code for s in ERROR_SPECS)
BY_CODE = {s.code: s for s in ERROR_SPECS}

# Fields every API error body carries (V-18). `error` first for old clients.
ERROR_BODY_FIELDS = ("error", "code", "temporary", "what_to_do", "correlation_id")
REFERENCE_HEADER = "X-OCW-Reference"


def error_body(code, correlation_id):
    """The JSON body for `code`. Raises KeyError for a code not in the closed list."""
    s = BY_CODE[code]
    return {"error": s.error, "code": s.code, "temporary": s.temporary,
            "what_to_do": s.what_to_do, "correlation_id": correlation_id}


def error_response(code, correlation_id):
    """(status, headers, body) for `code`: Retry-After on 503 and the reference header on all."""
    s = BY_CODE[code]
    headers = {REFERENCE_HEADER: correlation_id}
    if s.status == 503:
        headers["Retry-After"] = str(RETRY_AFTER_S)
    return s.status, headers, error_body(code, correlation_id)


def code_for_status(status):
    """The default code for a bare HTTP status (used to wrap legacy
    `{"error": ...}` answers without a code). 5xx other than 502/503/504
    become `internal`; unknown 4xx become `bad_request`."""
    for s in ERROR_SPECS:
        if s.status == status and s.code not in ("disk_full", "open_files", "out_of_memory", "maintenance", "archive_integrity", "vendor_refused", "unlock_required"):
            return s.code
    return "internal" if status >= 500 else "bad_request"
