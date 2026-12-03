import type { UpgradeReportView } from '../types/upgradeReport'

/** A replay of a failed upgrade (synthetic data): the archive was found damaged after the previous version stopped and could not be restored.
 * Generated from the renderer's own output so the page is tested against its real words. */
export const FAILED_REPLAY: UpgradeReportView = {
  "run": "upg-0a1b2c3d",
  "text": "Upgrade report: 5.59.0 to 5.59.1  (reference upg-0a1b2c3d)\nStarted 2026-12-03, 22:29:20 UTC. Ended 22:29:27 UTC (7 s).\n\nRESULT: Failed. An operator is needed.\n  Code:     5.59.0 is selected. It is not running. (check: health.version)\n  Service:  Stopped since 22:29:26. Users see the maintenance page. (check: health.service)\n  Archive:  Damaged, not restored. (check: archive_after_stop)\n  Next:     Read the report.\n\nWHY IT FAILED\n  The application reported (app_log, 22:29:26 UTC):\n    \"The archive database file is damaged.\"\n  Checked the archive after the stop.\n  Checked the archive after the stop.: First page is not a database header.\n\nWHAT HAPPENED, STEP BY STEP\n  22:29:22  Backed up the archive. ... ok (2 min 4 s)\n  22:29:24  Checked the archive after the stop. ... DAMAGED (1 s)\n  22:29:25  Checked the archive after the stop. ... FAILED (1 s)\n            First page is not a database header.\n\nARCHIVE\n  Damaged, not restored. (check: archive_after_stop)\n\nWHAT WAS NOT CHECKED\n  - health.healthz: stopped at the first failure\n\nFOR SUPPORT\n  Signature: ?, key ?, sha256 ?. Updater ?. Schema before ?.\n  Machine-readable twin: reports/upg-0a1b2c3d/report.jsonl\n",
  "events": [
    {
      "t": "2026-12-03T22:29:20.000Z",
      "seq": 0,
      "run": "upg-0a1b2c3d",
      "event": "run.started",
      "step": null,
      "ok": null,
      "seconds": null,
      "facts": {
        "version_from": "5.59.0",
        "version_to": "5.59.1",
        "how": "page"
      },
      "text": "Started."
    },
    {
      "t": "2026-12-03T22:29:21.000Z",
      "seq": 1,
      "run": "upg-0a1b2c3d",
      "event": "step.started",
      "step": "backup",
      "ok": null,
      "seconds": null,
      "facts": {},
      "text": "Backing up the archive."
    },
    {
      "t": "2026-12-03T22:29:22.000Z",
      "seq": 2,
      "run": "upg-0a1b2c3d",
      "event": "step.finished",
      "step": "backup",
      "ok": true,
      "seconds": 124.0,
      "facts": {
        "integrity": "ok"
      },
      "text": "Backed up the archive."
    },
    {
      "t": "2026-12-03T22:29:23.000Z",
      "seq": 3,
      "run": "upg-0a1b2c3d",
      "event": "step.started",
      "step": "archive_check",
      "ok": null,
      "seconds": null,
      "facts": {},
      "text": "Checking the archive."
    },
    {
      "t": "2026-12-03T22:29:24.000Z",
      "seq": 4,
      "run": "upg-0a1b2c3d",
      "event": "check",
      "step": "archive_check",
      "ok": false,
      "seconds": 1.0,
      "facts": {
        "check": "archive_after_stop",
        "verdict": "damaged"
      },
      "text": "Checked the archive after the stop."
    },
    {
      "t": "2026-12-03T22:29:25.000Z",
      "seq": 5,
      "run": "upg-0a1b2c3d",
      "event": "step.finished",
      "step": "archive_check",
      "ok": false,
      "seconds": 1.0,
      "facts": {
        "detail": "First page is not a database header."
      },
      "text": "Checked the archive after the stop."
    },
    {
      "t": "2026-12-03T22:29:26.000Z",
      "seq": 6,
      "run": "upg-0a1b2c3d",
      "event": "app_error",
      "step": "start",
      "ok": false,
      "seconds": null,
      "facts": {
        "source": "app_log",
        "unit_version": "5.59.1",
        "quote": "The archive database file is damaged."
      },
      "text": "The new version reported an error."
    },
    {
      "t": "2026-12-03T22:29:27.000Z",
      "seq": 7,
      "run": "upg-0a1b2c3d",
      "event": "final_state",
      "step": null,
      "ok": false,
      "seconds": null,
      "facts": {
        "result": "failed_needs_operator",
        "code": {
          "selected": "5.59.0",
          "running": null,
          "check": "health.version"
        },
        "service": {
          "state": "stopped",
          "since": "2026-12-03T22:29:26.000Z",
          "check": "health.service"
        },
        "archive": {
          "state": "damaged_not_restored",
          "check": "archive_after_stop",
          "at": "2026-12-03T22:29:27.000Z"
        },
        "next": {
          "code": "archive_damaged",
          "text": "Read the report."
        },
        "not_checked": [
          {
            "check": "health.healthz",
            "why": "stopped at the first failure"
          }
        ],
        "reference": "upg-0a1b2c3d"
      },
      "text": "Failed."
    }
  ],
  "summary": {
    "result": "failed_needs_operator",
    "code": "5.59.0 is selected. It is not running. (check: health.version)",
    "service": "Stopped since 22:29:26. Users see the maintenance page. (check: health.service)",
    "archive": "Damaged, not restored. (check: archive_after_stop)",
    "next": "Read the report.",
    "reference": "upg-0a1b2c3d",
    "why": "The archive database file is damaged."
  }
}
