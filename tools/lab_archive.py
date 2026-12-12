#!/usr/bin/env python3
"""Lab archive generator: builds a production-sized, fully synthetic archive database through the application's own code.

    python tools/lab_archive.py [--root DIR] [--db FILE] [--target-gb 3.2] [--seed 1] [--envs 4] [--reflag-events N]

Why: a fault that only shows on a large archive (a long write-ahead log, sorts that spill to temporary files, a checkpoint of
thousands of pages at a stop) is invisible on the empty archives the lab used before 2026-12-03. The lab archive must be over
3 GB and at least twice the size of the largest production archive.

How it is built (nothing here writes SQL of its own):
* the schema comes from the release's own audit_store.run_migrations();
* every event is a System-Log-shaped JSON document, normalised by audit_store._normalize_live_event and stored by
  audit_store._insert_rows (the code path of a real sync: events, event_targets, correlation columns, the heat-map rollup);
* shape: a few environment ids repeated across millions of rows (60/25/10/5 %), the release's own curated event types plus
  uncurated sign-on noise, timestamps that advance batch by batch (as real ingestion does) with a day/night rhythm.

Deterministic: batch N depends only on --seed and N. Resumable and appendable: progress is kept in FILE.lab.json; run it again
with a larger --target-gb to grow the same archive (the seed and the environment count must match). --root lets the same script
build an archive with any release (the extracted tarball), so an upgrade test starts from the schema of the older version.

--reflag-events N (5.65.1) seeds the case that stopped a real 5.64.0 to 5.65.0 upgrade: N events per environment of the change-history
types that 5.65.0 started to curate, stored unsealed and uncurated as 5.64.0 stores them, and one sealed manifest per environment so the
chain has a recorded head. Build with --root set to the PREVIOUS release (5.64.0 or older); the upgrade's first start then seals them at
once, the chain heads move without a sync, and the updater's chain_heads check has to accept that. Not repeated when run again.

No real data: the names, addresses (documentation ranges) and ids are all made up from the seed. Standard library only.
Exit code 0 = at or over the target, 1 = failed, 2 = could not run.
"""
import argparse
import json
import os
import random
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
BATCH = 4000                      # events per transaction (a real sync commits a page at a time; larger keeps the build fast)
EPOCH = datetime(2025, 6, 1, tzinfo=timezone.utc)   # the first batch's day; fixed, so the data never depends on today's date
BATCH_SPAN_S = 216000             # the stretch of time one batch covers: 2.5 days, about 1,600 events a day across the environments
ENV_WEIGHTS = (60, 25, 10, 5, 3, 2, 1, 1)
UNCURATED = ("user.authentication.sso", "app.oauth2.token.grant.access_token", "user.authentication.verify",
             "system.api_token.create", "app.user_management.push_profile_success", "user.session.end")
AGENTS = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36",
          "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", "okta-sdk-python/3.0 python/3.13 Linux/6.8")
CITIES = (("Springfield", "Oregon", "United States"), ("Riverton", "Ontario", "Canada"), ("Lakeside", "Bavaria", "Germany"),
          ("Hillview", "Victoria", "Australia"), ("Brookfield", "Texas", "United States"))
ALNUM = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"


def _rid(rng, prefix, n=17):
    return prefix + "".join(rng.choice(ALNUM) for _ in range(n))


class Shape(object):
    """The fixed cast of one archive (environments, users, groups, servers), derived from the seed alone."""

    def __init__(self, seed, envs, curated_types):
        rng = random.Random("%s:shape" % seed)
        self.envs = [str(uuid.UUID(int=rng.getrandbits(128), version=4)) for _ in range(envs)]
        self.env_weights = list(ENV_WEIGHTS[:envs]) + [1] * max(0, envs - len(ENV_WEIGHTS))
        self.users = [(_rid(rng, "00u"), "User %05d" % i, "user%05d@example.com" % i) for i in range(6000)]
        self.groups = [(_rid(rng, "00g"), "Group %03d" % i) for i in range(300)]
        self.servers = [(str(uuid.UUID(int=rng.getrandbits(128), version=4)), "srv-%04d" % i) for i in range(1500)]
        self.apps = [(_rid(rng, "0oa"), "App %03d" % i) for i in range(120)]
        curated = sorted(curated_types)
        # sign-on and MFA dominate a real log; the lifecycle and privilege events are rare
        heavy = {"policy.evaluate_sign_on": 30, "user.authentication.auth_via_mfa": 18, "user.session.start": 16, "pam.auth_token.issue": 8,
                 "group.user_membership.add": 3, "group.user_membership.remove": 2}
        self.types = curated + list(UNCURATED)
        self.type_weights = [heavy.get(t, 0.4) for t in curated] + [9, 6, 5, 0.2, 2, 6]


REFLAG_TYPES = ("policy.lifecycle.update", "policy.rule.delete", "application.lifecycle.update", "group.application_assignment.add",
                "policy.lifecycle.delete")     # the change-history types 5.65.0 re-flags as curated


def make_event(rng, shape, when, etype=None):
    """One System-Log-shaped event (the fields the application reads, plus the bulk a real event carries)."""
    etype = etype or rng.choices(shape.types, shape.type_weights)[0]
    actor = shape.users[min(int(rng.paretovariate(1.2)) - 1, len(shape.users) - 1)]     # a few very busy accounts, a long tail
    city = rng.choice(CITIES)
    ip = "%s.%d" % (rng.choice(("198.51.100", "203.0.113", "192.0.2")), rng.randrange(1, 255))
    ok = rng.random() < 0.93
    targets = []
    if etype.startswith(("group.", "user.lifecycle", "user.account", "user.mfa", "system.import", "user.realm", "user.session.clear")):
        u = rng.choice(shape.users)
        targets.append({"id": u[0], "type": "User", "alternateId": u[2], "displayName": u[1], "detailEntry": None})
        if etype.startswith("group."):
            g = rng.choice(shape.groups)
            targets.append({"id": g[0], "type": "UserGroup", "alternateId": "unknown", "displayName": g[1], "detailEntry": None})
    elif etype.startswith("pam.") or rng.random() < 0.25:
        s = rng.choice(shape.servers)
        targets.append({"id": s[0], "type": "Server", "alternateId": s[1], "displayName": s[1], "detailEntry": {"serverAccount": "svc-%02d" % rng.randrange(40)}})
    else:
        a = rng.choice(shape.apps)
        targets.append({"id": a[0], "type": "AppInstance", "alternateId": a[1], "displayName": a[1], "detailEntry": {"signOnModeType": "SAML_2_0"}})
    request_id = _rid(rng, "", 32)
    return {
        "actor": {"id": actor[0], "type": "User", "alternateId": actor[2], "displayName": actor[1], "detailEntry": None},
        "client": {"userAgent": {"rawUserAgent": rng.choice(AGENTS), "os": "Unknown", "browser": "UNKNOWN"}, "zone": "null", "device": "Computer",
                   "id": None, "ipAddress": ip,
                   "geographicalContext": {"city": city[0], "state": city[1], "country": city[2], "postalCode": "%05d" % rng.randrange(99999),
                                           "geolocation": {"lat": round(rng.uniform(-60, 60), 4), "lon": round(rng.uniform(-170, 170), 4)}}},
        "device": None,
        "authenticationContext": {"authenticationProvider": None, "credentialProvider": None, "credentialType": None, "issuer": None,
                                  "interface": None, "authenticationStep": 0, "rootSessionId": _rid(rng, "idx", 22), "externalSessionId": _rid(rng, "idx", 22)},
        "displayMessage": etype.replace(".", " ").replace("_", " ").capitalize(),
        "eventType": etype,
        "outcome": {"result": "SUCCESS" if ok else "FAILURE", "reason": None if ok else "VERIFICATION_ERROR"},
        "published": when.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (when.microsecond // 1000),
        "securityContext": {"asNumber": 64496 + rng.randrange(15), "asOrg": "example network %d" % rng.randrange(40), "isp": "example isp",
                            "domain": "example.net", "isProxy": False},
        "severity": "INFO" if ok else "WARN",
        "debugContext": {"debugData": {"requestId": request_id, "dtHash": _rid(rng, "", 64), "requestUri": "/api/v1/authn/factors/verify",
                                       "url": "/api/v1/authn/factors/verify?rememberDevice=false", "threatSuspected": "false",
                                       "authnRequestId": _rid(rng, "", 32), "risk": "{level=LOW}", "behaviors": "{New Geo-Location=NEGATIVE, New Device=NEGATIVE, New IP=NEGATIVE, New State=NEGATIVE, New Country=NEGATIVE, Velocity=NEGATIVE, New City=NEGATIVE}"}},
        "legacyEventType": "core." + etype.split(".")[-1],
        "transaction": {"type": "WEB", "id": request_id, "detail": {}},
        "uuid": str(uuid.UUID(int=rng.getrandbits(128), version=1)),
        "version": "0",
        "request": {"ipChain": [{"ip": ip, "geographicalContext": {"city": city[0], "state": city[1], "country": city[2]}, "version": "V4", "source": None}]},
        "target": targets,
    }


def make_batch(seed, n, shape):
    """Batch `n`: {environment id: [events]}, the same for the same seed and number, whenever and wherever it is made."""
    rng = random.Random("%s:batch:%d" % (seed, n))
    start = EPOCH + timedelta(seconds=n * BATCH_SPAN_S)
    out = {}
    for _ in range(BATCH):
        offset = rng.random() * BATCH_SPAN_S
        when = start + timedelta(seconds=offset)
        if when.hour < 6 and rng.random() < 0.7:                 # nights are quiet: most night events move into the working day
            when += timedelta(hours=rng.randrange(8, 14))
        out.setdefault(rng.choices(shape.envs, shape.env_weights)[0], []).append(make_event(rng, shape, when))
    return out


def _size(db):
    return os.path.getsize(db) if os.path.exists(db) else 0      # the archive file alone: the write-ahead log is folded in at the end


def seed_reflag(audit_store, conn, shape, seed, per_env, out=print):
    """Per environment: one sealed manifest (the recorded chain head), then `per_env` events of REFLAG_TYPES, stored as they were
    before the release that curates them: uncurated, in no manifest."""
    rng = random.Random("%s:reflag" % seed)
    when = EPOCH + timedelta(days=500)       # after the generated stretch, so the rows are the newest
    for env in shape.envs:
        if not conn.execute("SELECT 1 FROM chain_heads WHERE environment_id = ?", (env,)).fetchone():
            audit_store._record_ingestion_manifest(conn, env, "sync", None, None, [])
        events = [make_event(rng, shape, when + timedelta(seconds=i), REFLAG_TYPES[i % len(REFLAG_TYPES)]) for i in range(per_env)]
        audit_store._insert_rows(conn, env, [audit_store._normalize_live_event(e) for e in events], "all")
    out("lab_archive: seeded %d re-flag events in each of %d environments" % (per_env, len(shape.envs)))


def build(root, db, target_bytes, seed, envs, out=print, reflag_events=0):
    root, db = str(Path(root).resolve()), os.path.abspath(os.path.expanduser(db))
    os.makedirs(os.path.dirname(db), mode=0o700, exist_ok=True)
    state_path = db + ".lab.json"
    state = {"seed": seed, "envs": envs, "batches": 0, "events": 0, "seconds": 0.0}
    if os.path.exists(state_path):
        with open(state_path, encoding="utf-8") as fh:
            state = json.load(fh)
        if (state["seed"], state["envs"]) != (seed, envs):
            out("lab_archive: %s was built with --seed %s --envs %s; use those to grow it, or another --db" % (db, state["seed"], state["envs"]))
            return 2
    elif os.path.exists(db):
        out("lab_archive: %s exists but has no .lab.json beside it; this tool only grows archives it built" % db)
        return 2
    os.environ.update(OPA_AUDIT_DB_PATH=db, OPA_DATA_DIR=os.path.dirname(db), OPA_WIZARD_SKIP_DOTENV="1")
    sys.path[:0] = [root, os.path.join(root, "server")]
    import audit_store
    audit_store.run_migrations()
    conn = audit_store._get_connection()
    shape = Shape(seed, envs, audit_store.COMPLIANCE_EVENT_TYPES)
    t0, last = time.time(), time.time()
    base_seconds = state["seconds"]
    out("lab_archive: %s, %.2f GB now, target %.2f GB, seed %s, %d environments, release %s" % (
        db, _size(db) / 2**30, target_bytes / 2**30, seed, envs, root))
    try:
        while _size(db) < target_bytes:
            for env, events in sorted(make_batch(seed, state["batches"], shape).items()):
                rows = [audit_store._normalize_live_event(e) for e in events]
                inserted, _, _ = audit_store._insert_rows(conn, env, rows, "all")
                state["events"] += inserted
            state["batches"] += 1
            state["seconds"] = round(base_seconds + time.time() - t0, 1)
            tmp = state_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:        # after the batch is committed: a stop in between repeats one batch, which dedupes
                json.dump(state, fh)
            os.replace(tmp, state_path)
            if time.time() - last >= 30:
                last = time.time()
                out("lab_archive: %6.2f GB, %9d events, %5d batches, %4.0f s" % (_size(db) / 2**30, state["events"], state["batches"], time.time() - t0))
        if reflag_events and state.get("reflag_events") != reflag_events:
            seed_reflag(audit_store, conn, shape, seed, reflag_events, out)
            state["reflag_events"] = reflag_events
            with open(state_path, "w", encoding="utf-8") as fh:
                json.dump(state, fh)
        if hasattr(audit_store, "init_db"):
            audit_store.init_db()       # the release's own start-time work (one-time backfills and their markers), as after a first start
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        counts = {t: conn.execute("SELECT count(*) FROM %s" % t).fetchone()[0] for t in ("events", "event_targets")}
        span = conn.execute("SELECT min(published), max(published) FROM events").fetchone()
        schema = conn.execute("SELECT max(version) FROM schema_migrations").fetchone()[0]
    finally:
        audit_store.close_thread_connection()
    out("lab_archive: done. %.2f GB (%d bytes), %d events, %d targets, %s to %s, schema %s, this run %.0f s, all runs %.0f s" % (
        os.path.getsize(db) / 2**30, os.path.getsize(db), counts["events"], counts["event_targets"], span[0][:10], span[1][:10], schema,
        time.time() - t0, state["seconds"]))
    out("lab_archive: environment ids (synthetic): " + " ".join(shape.envs))
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--root", default=str(REPO), help="the release whose code builds the archive (default: this checkout)")
    parser.add_argument("--db", default="~/ocw-lab-db/audit_store.db")
    parser.add_argument("--target-gb", type=float, default=3.2)
    parser.add_argument("--seed", default="1")
    parser.add_argument("--envs", type=int, default=4)
    parser.add_argument("--reflag-events", type=int, default=0, help="seed N unsealed change-history events per environment (see above)")
    args = parser.parse_args()
    try:
        sys.exit(build(args.root, args.db, int(args.target_gb * 2**30), args.seed, args.envs, reflag_events=args.reflag_events))
    except KeyboardInterrupt:
        sys.exit(1)


if __name__ == "__main__":
    main()
