# 5.59.0 contracts: what is fixed and who owns what

This note is for the people building 5.59.0 "Observability and transparency" in three lanes. It says what is already decided in code, where it lives, and what each lane builds. It is a developer note, not a user guide.

## What is fixed (change only with the manager)

| Contract | File | What it holds |
|---|---|---|
| Log schema `v:1` | `server/obs_schema.py` | Components, levels, outcomes, error kinds, jobs; the **field registry** (the only field names a line may carry); the **event registry** (codes, owning component, allowed levels, required fields, whether it is an activity event, the fixed message); writer, storm, rotation and retention constants; `validate_record`, `validate_line` and `json_schema()`. |
| Route templates | `server/obs_routes.py` | One template for every route (existing, 5.58.2, and the 5.59.0 additions); `template_for(method, path)`. The log, error ring and metrics use these strings only. |
| Error codes | `server/obs_errors.py` | The closed list of codes with status, `temporary`, the sentence and the "what to do"; `error_body`, `error_response` (adds `Retry-After: 30` on 503 and the `X-OCW-Reference` header). |
| Copy | `server/obs_copy.py` | Error pages, degraded bar per role, status words and icons, the Logs and Activity strings, alert texts, restart and upgrade lines, `format_reference` and `parse_reference`. |
| API shapes | `server/obs_api.py` | Dataclasses for every new endpoint and `ENDPOINTS` (which shape each route takes and returns). |
| TypeScript types | `frontend/src/types/observability.ts` | **Generated** from the files above by `python tools/gen_obs_types.py`. Do not edit by hand. A test fails when it is stale. |
| Fixture endpoints | `server/obs_stubs.py` | Stub handlers for all new routes. Off unless `OCW_OBS_STUBS=1`. |
| Acceptance conditions | `tests/test_observability_v_conditions.py` | V-1 to V-32 as named tests, marked `xfail(run=False, strict=True)`. |
| Contract tests | `tests/test_observability_contracts.py` | Pins the above and the authorisation-matrix agreement. They stay green. |

The one-source rule: change a shape in `obs_api.py`, then run `python tools/gen_obs_types.py`. Never hand-write a response type in the front end.

## Using the stubs (pages lane)

Start the server with `OCW_OBS_STUBS=1`. The new routes then answer fixture data (fictional names only). Add `?stub=<scenario>`:

- `/api/status`: `ok` (default), `degraded`, `maintenance`
- `/api/health/system`: `ok`, `warning`, `critical`, `unknown`
- `/api/logs`: `full`, `empty`, `unreadable`; `ref=3f9a-1c2b-77d0` finds the fixture reference
- `/api/activity`: `full`, `empty`
- any route: `error` answers the `database_unavailable` error shape (503, `Retry-After`)

Administrators only, except `/api/status` (any signed-in person). A lane replaces a stub by building the real handler, removing the route from `STUB_ROUTES` (or letting the real handler win, since the stub hook sits first in `do_GET` and `do_POST`), and keeping the shape tests green. The hook in `server/serve.py` is two short blocks and `_send_stub`; remove them when the last stub is replaced.

## Who owns what

- **Server core (WP1)**: `server/ocwlog.py` (queue, writer, rotation, scrub, storm collapse), `engine.log_event`, the shared redaction module, call-site migration, the `legacy` ratchet (`LEGACY_CALL_RATCHET`), V-1 to V-8, V-30.
- **Server health and errors (WP2)**: self-check thread, gauge ring, projections, run marker, crash hooks, `/api/health/system`, `/api/status`, reserve handles, breaker, error shape on every route, branded pages, V-12 to V-20.
- **Server activity (WP3)**: activity store and API, audit `correlation_id`, what-changed API, settle check, V-22 to V-24.
- **Server alerting (WP4)**: alert manager, outbox, webhook and e-mail senders, outbound guard, alert settings API, V-26 to V-29.
- **Pages (WP5)**: Logs, System health, Activity pages; degraded bar; `ErrorNotice`; bell and banner links; Settings sections; V-9, V-13, V-21, V-32.
- **Manager (WP7)**: lab replay (V-12 lab, V-25, V-27), soak (V-31), review.

## Decisions made in WP0 where the spec left a gap

These are contract choices, not product decisions; the manager can change them before the lanes build on them.

1. Added field `count` for the per-minute summary line (`request.summary`) the spec describes but does not name a field for.
2. `trace` frames are strings `file.py:LINE:function`.
3. Added routes the spec implies but does not name: `POST /api/health/check_now` ("Check now"), `GET` and `POST /api/logs/settings`, `GET` and `POST /api/alerts/settings`, `POST /api/alerts/test`.
4. Error codes beyond the spec's example are a drafted closed list (see `source` in `ERROR_SPECS`); wording marked "drafted" needs the ux-copy review. The spec words `database_unavailable` and the three branded pages exactly.
5. The old Overview and About lines for viewers (installed version and date) have no new route: the lanes may extend `/api/version` additively.
6. The `CHANGELOG.md` entry is written by the docs lane (WP6); WP0 changes no user-visible behaviour with the flag off.
