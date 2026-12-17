# Framework groupings: SOC 2, ISO/IEC 27001:2022 and SOX ITGC

Added in 5.71.0. OCW groups its 18 reports under three frameworks so that you can find records by the framework item they relate to. Every grouping is a **proposed mapping, not reviewed by an auditor**. This page lists the three groupings, what each report relates to and what it cannot show.

## Read this first

The label every grouping carries is: Proposed mapping, not reviewed by an auditor.

OCW collects and organizes records from Okta and Okta Privileged Access. It does not assess whether your organization conforms to any standard, law or framework, and it does not test whether a control is designed well or working. The groupings are proposed by this project and have not been reviewed by an auditor. The records can fall short of what an audit needs: they hold only what Okta logged and what this archive read (see the coverage statement). OCW is not a substitute for your auditor, your compliance team or legal advice. This is an independent project, not affiliated with or endorsed by Okta, ISO, IEC, the AICPA, the SEC, the PCAOB or COSO.

Three things follow from that.

- A report appearing under an item shows that records of a kind were logged and archived. It does not show that a control exists, is designed well or works.
- **Relation** is a word, never a score: Closely related, Partly related, Loosely to partly related, Loosely related. It describes how closely the records match what the item is about. OCW adds no totals, percentages or ticks across items.
- A report can appear under more than one item, so rows are not added up across items.

## Where you see the groupings

- **Reports > Framework groupings:** pick a framework and a UTC range; every item is listed with its reports, the rows each holds for the period, why it relates and what OCW cannot show. The same view exports as Markdown and CSV, with the disclaimer, the framework note, the range and the archive's scope inside the file.
- **Reports > Browse Reports:** a Framework picker changes the ids column and the tabs: SOC 2 shows Criteria and ISO shows Annex A numbers; the SOX column is described in the SOX section below.
- **A report's page:** its mappings under all three frameworks, with each id's relation, the reason where a framework has no proposal, and a section "How this report was produced".
- **Reports > Evidence package:** step 1 picks one framework for the package; see [evidence-package.md](evidence-package.md).

## SOC 2

Criteria numbers refer to the AICPA Trust Services Criteria. Proposed by this project, not reviewed by an auditor.

| Id | Label (this project's words, describing OCW's records) |
|---|---|
| CC6.1 | Logged MFA, credential, secret, device and administrator-grant events |
| CC6.2 | Logged Okta user account creation and lifecycle events |
| CC6.3 | Logged grants, group membership changes, access requests and checkouts |
| CC6.6 | Logged blocks and protected-action attempts flagged by Okta |
| CC7.2 | Logged sign-ins, privileged sessions, security blocks and discovery runs |
| CC8.1 | Logged changes to Okta and OPA policies and policy rules, and Change history |

## ISO/IEC 27001:2022, Annex A

Numbers refer to Annex A of ISO/IEC 27001:2022. The descriptions are this project's own words and describe the OCW records, not the standard. The standard is published by ISO and IEC and is available from them or from national standards bodies. A certification auditor works from your own Statement of Applicability and procedures. This project checked these ten numbers against public listings of Annex A, not against a licensed copy of the standard. Check each number against your own copy.

OCW lists exactly ten Annex A numbers. The labels below are this project's own descriptions of OCW's records; they are not the standard's wording.

| Id | Label (this project's words, describing OCW's records) |
|---|---|
| 5.15 | Logged changes to Okta policies and policy rules and to OPA security policies |
| 5.16 | Logged Okta user account events: creation, profile changes, suspension and removal |
| 5.17 | Logged events for passwords, API tokens and vaulted secrets: rotation, creation, revocation and reveal |
| 5.18 | Logged administrator grants, group membership adds and removes, access requests and resource checkouts |
| 8.2 | Logged administrator grants and revocations, time-bound checkouts, SSH sessions and credential reveals |
| 8.5 | Logged MFA challenges, sign-in session starts and sign-on policy evaluations |
| 8.9 | Logged changes to Okta and OPA policy settings, with the actor and time Okta recorded, and Change history |
| 8.15 | The archive itself: the Okta System Log events OCW read and kept, hash-chained, with a statement of the days covered |
| 8.16 | Logged blocks and protected-action attempts flagged by Okta, and Okta sign-in session starts |
| 8.32 | Logged policy and rule changes in Okta and OPA, with the actor and time Okta recorded, and Change history |

## SOX IT general controls (SOX ITGC)

The Sarbanes-Oxley Act concerns internal control over financial reporting. Records from Okta and Okta Privileged Access matter to it only where they guard systems your company has placed in its SOX scope; your company decides that scope, and OCW does not know it. These records show activity in Okta and OPA, not inside the financial systems themselves.

There is no official list of SOX IT controls. Each company defines its own. The areas shown are the four examples the SEC gives in its 2007 guidance for management; the objectives under them are this project's own wording, offered as a way to group reports. Your auditor decides what evidence they accept and will test how each listing was produced.

In Browse Reports the ids column for SOX is headed Objectives.

The identifiers (APD-1 and so on) are this project's own labels, not references to any standard.

Each objective is shown with the prefix "Objective (this project's wording):". Four of the eleven have no OCW report, and the groupings say so rather than leave a gap unmarked.

| Id | Objective (this project's wording) |
|---|---|
| APD-1 | New or added access to in-scope systems is requested and approved before it is given |
| APD-2 | Access is removed or reduced promptly when a person leaves or no longer needs it |
| APD-3 | Privileged and administrator access is limited to authorized people, and its use can be traced |
| APD-4 | Access, especially privileged access, is reviewed at set intervals by someone accountable, and the review is recorded **No OCW report.** |
| APD-5 | People sign in with authentication suited to the risk, such as MFA, before reaching in-scope systems |
| APD-6 | Shared, service and system credentials are protected and rotated, and their use can be traced |
| PC-1 | Changes to the configuration of in-scope systems, including access and security settings, are authorized, recorded and traceable to who made them |
| PC-2 | Unexpected or unauthorized configuration changes are detected **No OCW report.** |
| CO-1 | Scheduled and automated jobs that in-scope controls depend on run as planned, and failures are noticed and resolved **No OCW report.** |
| CO-2 | Security events affecting in-scope systems are logged, noticed and followed up |
| PD-1 | New systems and major changes are designed, tested and approved before they go live **No OCW report.** |

Reasons shown for the objectives OCW has nothing for:

- **APD-4:** OCW does not record access reviews or their sign-off.
- **PC-2:** OCW keeps a history of policy and app changes but does not compare them with an approved baseline or flag unexpected ones.
- **CO-1:** OCW does not see your scheduled jobs. Credential rotation runs are listed under APD-6.
- **PD-1:** OCW holds no records of system development or testing.

## What each report relates to

Each cell is `id (Relation)`. The rationale and the limit of every single mapping are in the report's page and in the Framework groupings view.

| Report | SOC 2 | ISO/IEC 27001:2022 | SOX ITGC |
|---|---|---|---|
| MFA Enforcement | CC6.1 (Loosely to partly related) | 8.5 (Partly related) | APD-5 (Loosely to partly related) |
| Session Activity | CC7.2 (Loosely related) | 8.16 (Loosely related), 8.5 (Loosely related) | APD-5 (Loosely related) |
| Provisioning & De-provisioning | CC6.2 (Partly related), CC6.3 (Loosely to partly related) | 5.16 (Closely related), 5.18 (Partly related) | APD-2 (Partly related), APD-1 (Loosely related) |
| Role/Group Changes | CC6.3 (Partly related) | 5.18 (Partly related) | APD-1 (Partly related), APD-2 (Partly related) |
| Admin Privilege Grants and Revocations | CC6.1 (Loosely to partly related), CC6.3 (Partly related) | 8.2 (Partly related), 5.18 (Partly related) | APD-3 (Partly related) |
| JIT Access Requests | CC6.1 (Loosely related), CC6.3 (Loosely related) | 5.18 (Loosely to partly related) | APD-1 (Loosely related) |
| Threat Detection | CC7.2 (Loosely related), CC6.6 (Loosely to partly related) | 8.16 (Loosely to partly related) | CO-2 (Loosely related) |
| API Token Lifecycle | CC6.1 (Loosely to partly related) | 5.17 (Partly related) | APD-6 (Loosely to partly related) |
| Policy Modifications | CC8.1 (Loosely related) | 8.32 (Loosely related), 8.9 (Loosely related), 5.15 (Partly related) | PC-1 (Loosely related) |
| PAM Secrets | CC6.1 (Partly related) | 5.17 (Partly related) | APD-6 (Partly related) |
| PAM JIT Access (Checkout/Checkin) | CC6.1 (Partly related), CC6.3 (Partly related) | 8.2 (Partly related), 5.18 (Partly related) | APD-3 (Partly related) |
| PAM Sessions | CC7.2 (Loosely related) | 8.2 (Partly related) | APD-3 (Partly related) |
| PAM Credential Reveals | CC6.1 (Partly related) | 5.17 (Partly related), 8.2 (Partly related) | APD-6 (Partly related), APD-3 (Loosely related) |
| PAM Policy Modifications | CC8.1 (Loosely related) | 8.32 (Loosely related), 8.9 (Loosely related), 5.15 (Partly related) | PC-1 (Loosely related) |
| Client Enrollment | CC6.1 (Loosely related) | Not mapped | Not mapped |
| Device Management | CC6.1 (Loosely related) | Not mapped | Not mapped |
| Active Directory Sync Activity | CC7.2 (Loosely related) | 5.16 (Loosely related) | Not mapped |
| Credential Rotation | CC6.1 (Partly related) | 5.17 (Partly related) | APD-6 (Partly related) |

### Reports with no proposal, and why

- **Client Enrollment, ISO/IEC 27001:2022:** No ISO control proposed in this release. This project lists only the ten Annex A numbers it could check against public listings, and none of them fits these records.
- **Client Enrollment, SOX ITGC:** A client enrolling is a step before connecting, not a grant of access to in-scope systems.
- **Device Management, ISO/IEC 27001:2022:** No ISO control proposed in this release. This project lists only the ten Annex A numbers it could check against public listings, and none of them fits these records.
- **Device Management, SOX ITGC:** Device enrollment relates only weakly to access to in-scope systems.
- **Active Directory Sync Activity, SOX ITGC:** These events show that Active Directory discovery ran, not what it found, which is too little to relate to any objective.

## Evidence that belongs to no single report

Some items rest on records that are not one report's rows. They are listed in the groupings under their own names and never added to a report's rows.

- **ISO/IEC 27001:2022 8.15, The archive as a whole (Partly related):** The archive keeps a copy of the Okta System Log events OCW reads, hash-chained, with a statement of which days it covers.
- **ISO/IEC 27001:2022 8.9, Change history (Loosely to partly related):** Sealed configuration snapshots show what a policy or app looked like before and after a change OCW saw between two of its reads.
- **ISO/IEC 27001:2022 8.32, Change history (Loosely related):** Sealed configuration snapshots show what a policy or app looked like before and after a change OCW saw between two of its reads.
- **SOX ITGC PC-1, Change history (Loosely related):** Sealed configuration snapshots show what a policy or app looked like before and after a change OCW saw between two of its reads.
- **SOC 2 CC8.1, Change history (Loosely related):** Sealed configuration snapshots show what a policy or app looked like before and after a change OCW saw between two of its reads.

### The archive as a whole

- Holds only what Okta logged and OCW read; days Okta no longer returns cannot be filled.
- In the curated scope the archive keeps only the curated event types, not the whole System Log.
- The chain is unkeyed. Checked against a chain head recorded elsewhere, it shows whether sealed records changed, not who changed them; someone able to rewrite the whole archive can recompute it.
- Retention depends on this server's settings; curated events are never pruned.
- OCW stores and shows the records; it does not review them.

The grouping shows the events stored for the period, then "Sealed when read", "Sealed later" and "Not sealed" counts. A row counts as sealed later when the seal was made after the row was stored, as an upgrade does for an event type that became kept.

### Change history

Change history is OCW's record of what Okta policies, device assurance policies and apps looked like before and after a change OCW saw between two of its reads. In the groupings and in an evidence package it is an index over sealed configuration snapshots. Its six limits, in the words the package README carries:

1. These files are an index built from sealed configuration snapshots kept on the server. The snapshots are not in this package. The checking program checks that these files are the files the manifest lists and that the events they name inside the period are in events.ndjson; it does not check the changes against the snapshots.
2. A change is dated 'seen between A and B'. B is the time of the sealed snapshot that first showed the new state. A is the last earlier read that showed the old state; where Window basis says 'read', A comes from OCW's own log of reads, which is not sealed. The file does not show the moment of the change.
3. A change made and undone between two reads is not listed, so this is not a list of every configuration change in the period. The Policy Modifications report lists the change events Okta logged.
4. OCW keeps a set number of states per object (Sync settings). Older changes removed from the index are not listed.
5. The file does not say who made a change. It lists System Log events that name the object.
6. Covers Okta policies, device assurance policies and apps only.

## How each report was produced

Every listing OCW produces carries a sheet, "How this report was produced": the exact event types and the period, the counts per event type and outcome, how many rows were read through the API and how many were imported, since when each type has been kept, the coverage, the seals, the report's known limits, what each column comes from, the System Log query that repeats the count at the source, and the size and SHA-256 of the file. It states how the listing was selected and what the archive read. It does not state that the listing is complete.

A SOX auditor tests a listing a company produces before drawing a sample from it. PCAOB staff describe the test of the accuracy and completeness of company-produced information in their Spotlight on the use of data and reports (restating AS 1105, paragraph 10): [Inspection Observations Related to Auditor Use of Data and Reports](https://assets.pcaobus.org/pcaob-dev/docs/default-source/documents/data-and-reports-spotlight.pdf). The sheet states the selection, the counts and the coverage an auditor can use in that test; OCW does not run it.

## Revocations

From the upgrade to 5.71.0 the report "Admin Privilege Grants and Revocations" keeps administrator revocations (`user.account.privilege.revoke`) as curated events: sealed and never pruned, in both ingestion scopes. For a period before the upgrade, having no revocation rows does not show that none happened. The first start of 5.71.0 seals the revocation events an "every event" archive already holds, which moves that environment's chain head once; see [upgrading.md](upgrading.md).

## What the archive keeps

A badge on the Overview, the groupings, a report's page and every sheet says what the archive keeps: **Archive keeps: curated events** or **Archive keeps: every event**.

## Licensing and sources

- Numbers only for ISO/IEC 27001:2022: the ten Annex A numbers above, with this project's own descriptions. The test's list is `tests/data/iso_title_hashes.txt` (digests only); it was made from a public listing, not a licensed copy, and covers the ten numbers, not the five extra numbers considered during design. A test looks for the ten titles as a public listing gives them (it holds their hashes, never the titles) and fails the build if one is found; it cannot find a paraphrase.
- SOX: the four areas are the four examples the SEC gives in its 2007 interpretive guidance for management (Release 33-8810, section II.A.1.d); the objectives under them are this project's own wording. [Federal Register notice](https://www.govinfo.gov/content/pkg/FR-2007-06-27/html/E7-12299.htm).
- COSO is named only. PCAOB standards are cited by standard and paragraph, with a link, and paraphrased.
- This project checked the ten ISO numbers against public listings of Annex A, not against a licensed copy of the standard. Check each number against your own copy. The standard is published by ISO and IEC and is available from them or from national standards bodies.
- This is a product decision made from public sources. It is not legal advice.
- This is an independent project, not affiliated with or endorsed by Okta, ISO, IEC, the AICPA, the SEC, the PCAOB or COSO.
