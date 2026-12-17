/** 5.71.0: the three frameworks as GET /api/frameworks answers them (generated from server/control_catalogue.json; synthetic data only). */
import type { FrameworksResponse, ReportSheet } from '../types'

const TEXTS = {
  "disclaimer": "OCW collects and organizes records from Okta and Okta Privileged Access. It does not assess whether your organization conforms to any standard, law or framework, and it does not test whether a control is designed well or working. The groupings are proposed by this project and have not been reviewed by an auditor. The records can fall short of what an audit needs: they hold only what Okta logged and what this archive read (see the coverage statement). OCW is not a substitute for your auditor, your compliance team or legal advice. This is an independent project, not affiliated with or endorsed by Okta, ISO, IEC, the AICPA, the SEC, the PCAOB or COSO.",
  "label": "Proposed mapping, not reviewed by an auditor",
  "no_report": "No OCW report for this item.",
  "non_affiliation": "This is an independent project, not affiliated with or endorsed by Okta, ISO, IEC, the AICPA, the SEC, the PCAOB or COSO.",
  "repeat_note": "A report can appear under more than one item, so rows are not added up across items.",
  "sox_objective_prefix": "Objective (this project's wording):",
  "zero_rows": "No events of these types in the archive for this period. Check the coverage statement before reading this as \"none occurred\"."
}
const FRAMEWORK_DISCLAIMER = TEXTS.disclaimer


export const FRAMEWORKS: FrameworksResponse = { version: '5.71.0-1', texts: TEXTS, frameworks: [
  {
    "id": "soc2",
    "name": "SOC 2 (AICPA Trust Services Criteria, 2017, revised points of focus 2022)",
    "short": "SOC 2",
    "cite": "SOC 2 {id}",
    "note": [
      "Criteria numbers refer to the AICPA Trust Services Criteria. Proposed by this project, not reviewed by an auditor."
    ],
    "item_word": "criterion",
    "areas": [
      {
        "id": "CC6",
        "name": "Access controls, CC6"
      },
      {
        "id": "CC7",
        "name": "System operations, CC7"
      },
      {
        "id": "CC8",
        "name": "Change management, CC8"
      }
    ],
    "items": [
      {
        "area": "CC6",
        "id": "CC6.1",
        "label": "Logged MFA, credential, secret, device and administrator-grant events"
      },
      {
        "area": "CC6",
        "id": "CC6.2",
        "label": "Logged Okta user account creation and lifecycle events"
      },
      {
        "area": "CC6",
        "id": "CC6.3",
        "label": "Logged grants, group membership changes, access requests and checkouts"
      },
      {
        "area": "CC6",
        "id": "CC6.6",
        "label": "Logged blocks and protected-action attempts flagged by Okta"
      },
      {
        "area": "CC7",
        "id": "CC7.2",
        "label": "Logged sign-ins, privileged sessions, security blocks and discovery runs"
      },
      {
        "area": "CC8",
        "id": "CC8.1",
        "label": "Logged changes to Okta and OPA policies and policy rules, and Change history"
      }
    ]
  },
  {
    "id": "iso27001_2022",
    "name": "ISO/IEC 27001:2022, Annex A",
    "short": "ISO/IEC 27001:2022",
    "cite": "ISO/IEC 27001:2022, Annex A, {id}",
    "note": [
      "Numbers refer to Annex A of ISO/IEC 27001:2022. The descriptions are this project's own words and describe the OCW records, not the standard. The standard is published by ISO and IEC and is available from them or from national standards bodies. A certification auditor works from your own Statement of Applicability and procedures. This project checked these ten numbers against public listings of Annex A, not against a licensed copy of the standard. Check each number against your own copy."
    ],
    "item_word": "control",
    "areas": [
      {
        "id": "5",
        "name": "Annex A, section 5"
      },
      {
        "id": "8",
        "name": "Annex A, section 8"
      }
    ],
    "items": [
      {
        "area": "5",
        "id": "5.15",
        "label": "Logged changes to Okta policies and policy rules and to OPA security policies"
      },
      {
        "area": "5",
        "id": "5.16",
        "label": "Logged Okta user account events: creation, profile changes, suspension and removal"
      },
      {
        "area": "5",
        "id": "5.17",
        "label": "Logged events for passwords, API tokens and vaulted secrets: rotation, creation, revocation and reveal"
      },
      {
        "area": "5",
        "id": "5.18",
        "label": "Logged administrator grants, group membership adds and removes, access requests and resource checkouts"
      },
      {
        "area": "8",
        "id": "8.2",
        "label": "Logged administrator grants and revocations, time-bound checkouts, SSH sessions and credential reveals"
      },
      {
        "area": "8",
        "id": "8.5",
        "label": "Logged MFA challenges, sign-in session starts and sign-on policy evaluations"
      },
      {
        "area": "8",
        "id": "8.9",
        "label": "Logged changes to Okta and OPA policy settings, with the actor and time Okta recorded, and Change history"
      },
      {
        "area": "8",
        "id": "8.15",
        "label": "The archive itself: the Okta System Log events OCW read and kept, hash-chained, with a statement of the days covered"
      },
      {
        "area": "8",
        "id": "8.16",
        "label": "Logged blocks and protected-action attempts flagged by Okta, and Okta sign-in session starts"
      },
      {
        "area": "8",
        "id": "8.32",
        "label": "Logged policy and rule changes in Okta and OPA, with the actor and time Okta recorded, and Change history"
      }
    ]
  },
  {
    "id": "sox_itgc",
    "name": "SOX IT general controls (grouping proposed by this project)",
    "short": "SOX ITGC",
    "cite": "SOX ITGC {id}",
    "note": [
      "The Sarbanes-Oxley Act concerns internal control over financial reporting. Records from Okta and Okta Privileged Access matter to it only where they guard systems your company has placed in its SOX scope; your company decides that scope, and OCW does not know it. These records show activity in Okta and OPA, not inside the financial systems themselves.",
      "There is no official list of SOX IT controls. Each company defines its own. The areas shown are the four examples the SEC gives in its 2007 guidance for management; the objectives under them are this project's own wording, offered as a way to group reports. Your auditor decides what evidence they accept and will test how each listing was produced.",
      "The identifiers (APD-1 and so on) are this project's own labels, not references to any standard."
    ],
    "item_word": "objective",
    "areas": [
      {
        "id": "APD",
        "name": "Access to programs and data"
      },
      {
        "id": "PC",
        "name": "Program changes"
      },
      {
        "id": "CO",
        "name": "Computer operations"
      },
      {
        "id": "PD",
        "name": "Program development"
      }
    ],
    "items": [
      {
        "area": "APD",
        "id": "APD-1",
        "label": "New or added access to in-scope systems is requested and approved before it is given"
      },
      {
        "area": "APD",
        "id": "APD-2",
        "label": "Access is removed or reduced promptly when a person leaves or no longer needs it"
      },
      {
        "area": "APD",
        "id": "APD-3",
        "label": "Privileged and administrator access is limited to authorized people, and its use can be traced"
      },
      {
        "area": "APD",
        "id": "APD-4",
        "label": "Access, especially privileged access, is reviewed at set intervals by someone accountable, and the review is recorded",
        "no_report": {
          "reason": "OCW does not record access reviews or their sign-off."
        }
      },
      {
        "area": "APD",
        "id": "APD-5",
        "label": "People sign in with authentication suited to the risk, such as MFA, before reaching in-scope systems"
      },
      {
        "area": "APD",
        "id": "APD-6",
        "label": "Shared, service and system credentials are protected and rotated, and their use can be traced"
      },
      {
        "area": "PC",
        "id": "PC-1",
        "label": "Changes to the configuration of in-scope systems, including access and security settings, are authorized, recorded and traceable to who made them"
      },
      {
        "area": "PC",
        "id": "PC-2",
        "label": "Unexpected or unauthorized configuration changes are detected",
        "no_report": {
          "reason": "OCW keeps a history of policy and app changes but does not compare them with an approved baseline or flag unexpected ones."
        }
      },
      {
        "area": "CO",
        "id": "CO-1",
        "label": "Scheduled and automated jobs that in-scope controls depend on run as planned, and failures are noticed and resolved",
        "no_report": {
          "reason": "OCW does not see your scheduled jobs. Credential rotation runs are listed under APD-6."
        }
      },
      {
        "area": "CO",
        "id": "CO-2",
        "label": "Security events affecting in-scope systems are logged, noticed and followed up"
      },
      {
        "area": "PD",
        "id": "PD-1",
        "label": "New systems and major changes are designed, tested and approved before they go live",
        "no_report": {
          "reason": "OCW holds no records of system development or testing."
        }
      }
    ]
  }
] }

/** A sheet as GET .../reports/<key>/production answers it, for one report. */
export const SHEET: ReportSheet = {
  title: 'How this report was produced',
  identity: { report: 'MFA', report_key: 'mfa', ocw_version: '5.71.0', catalogue_version: '5.71.0-1', environment: 'dev', source: "The Okta System Log of this environment's Okta org. OPA events reach it as pam.* event types.", generated_at: '2026-12-16T10:00:00Z' },
  selection: { event_types: ['user.authentication.auth_via_mfa'], period: { start: '2026-09-17', end: '2026-12-16' }, period_sentence: 'Published between 2026-09-17 00:00:00.000 and 2026-12-16 23:59:59.999 UTC, both days included.', no_other_filter: 'No other filter: every outcome, every actor, every target.', order: 'Rows are sorted newest first, ties by event id.' },
  counts: { total: 3, rows_in_file: 3, by_type: { 'user.authentication.auth_via_mfa': 3 }, by_outcome: { FAILURE: 1, SUCCESS: 2 }, first_event: '2026-10-01T00:00:00.000Z', last_event: '2026-12-01T00:00:00.000Z',
    by_source: { read_through_the_api: 2, imported_from_a_system_log_csv: 1 }, kept_since: { 'user.authentication.auth_via_mfa': null },
    kept_since_lines: ['user.authentication.auth_via_mfa: 3 rows. Kept by this archive since the archive began.'], zero_event_types: [] },
  truncation: 'The table on screen shows all 3 rows.',
  coverage: { days_in_period: 91, days_the_archive_read: 89, gap_days: 0, zero_event_days: 5, pruned_days: 0, before_the_archive_began_days: 1, after_data_as_of_days: 1, archive_start: '2026-06-01', data_as_of: '2026-12-16T02:00:00.000Z',
    scope: { kind: 'curated', text: 'Archive keeps: curated events', description: "The event types OCW's reports and Change history use, sealed and never pruned. Other Okta events, such as sign-on to individual apps and account lockouts, are not kept." }, sentence: 'Days the archive read: 89 of 91 days.', text: 'Days the archive read: 89 of 91 days. Gap days: 0. Before the archive began: 1. After the newest data: 1. Data as of 2026-12-16 02:00:00 UTC.' },
  integrity: { chain_head: 'f'.repeat(64), rows: 3, sealed_when_read: 3, sealed_later: 0, not_sealed: 0, sentence: 'The chain is unkeyed. Checked against a chain head recorded elsewhere, it shows whether sealed records changed, not who changed them; someone able to rewrite the whole archive can recompute it.' },
  exclusions: { known_limits: ['Shows MFA events that happened.'], mappings: [] },
  columns: { User: 'actor.displayName.' },
  independent_count: { api: 'GET /api/v1/logs?since=2026-09-17T00:00:00.000Z&until=2026-12-16T23:59:59.999Z&filter=eventType eq "user.authentication.auth_via_mfa"&sortOrder=ASCENDING', console: 'Okta Admin Console, Reports, System Log.', note: 'Okta returns only the last 90 days; for an older period this count cannot be repeated at the source.' },
  statement: 'OCW states how this listing was selected and what the archive read. It does not state that the listing is complete. OCW is itself a system your auditor can test.',
  disclaimer: { label: 'Proposed mapping, not reviewed by an auditor', text: FRAMEWORK_DISCLAIMER },
  methodology: 'What it shows: MFA events.',
}
