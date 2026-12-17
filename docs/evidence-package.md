# Evidence packages: the administrator's guide

An evidence package is one zip file that holds the archived events of an audit period, grouped into report files under
proposed SOC 2 criteria, together with the data an auditor needs to check, offline, that the events match the archive's own hash
chain. This page is for the person who builds one and sends it. What is inside, and how an auditor checks it, is in
[evidence-package-format.md](evidence-package-format.md); the limits are in [SECURITY.md](../SECURITY.md), "Evidence packages".

The tool is an independent project and is not affiliated with Okta. The control groupings are **proposed** by this project; no
auditor has reviewed them. A package shows that events were recorded by the source system and archived here. It does not show
that a control operated effectively.

## Before you start

1. **Build it well before the audit date.** An archive can only hold what it has read. Days the tool was not running, or a sync
   that failed, are gaps, and a gap cannot be filled afterwards for events Okta no longer keeps (the System Log is kept for 90
   days). Check the coverage of the period first (below) and fix a failing sync early. We cannot promise any response time from
   anyone: plan for your auditor's questions to need a second package.
2. **Check the archive.** Open the environment's Overview or Compliance Reports, make sure the last sync succeeded and the
   integrity check is intact. A package is refused if the archive's own chain check does not hold.
3. **Know who can build.** The environment's owner always can. Other people the environment is shared with need two permissions:
   *View archived reports* and *Build evidence packages*. The second is **off by default**: the environment form asks "Who can
   build evidence packages" (environment owner only, or the owner and the people it is shared with), and an administrator can also
   set it under Shared permissions. Changing it later needs MFA on a hosted server, like every other change there.
4. **Remember what a package holds.** Names, email addresses, IP addresses and what people did. It is not encrypted and not
   signed. Decide who will receive it, and how, before you build it.
5. **Free disk space.** The build needs free space on the data volume (see [hosting.md](hosting.md), "Evidence packages on the
   server") and refuses, with the numbers, when there is not enough.

## Building

Open **Compliance Reports** and choose **Build an evidence package…** (or **Build evidence package** on the Overview's evidence
card). The page has six steps; each heading takes keyboard focus when you arrive, and progress is announced to screen readers.

1. **Framework.** SOC 2, ISO/IEC 27001:2022 or SOX ITGC, each a proposed mapping, not reviewed by an auditor. A package holds one framework. The step shows the disclaimer; with SOX ITGC chosen it also shows the scoping sentence (your company decides which systems are in SOX scope, and OCW does not know it). The three groupings are described in [frameworks.md](frameworks.md).
2. **Period.** *Last quarter*, *Last 12 months* or custom dates. All dates are **UTC calendar days, both included**; the end date
   cannot be in the future. Events of the last day are in the package only if they were synced; "Data as of" in the package is the
   last successful sync.
3. **Coverage check.** The tool counts each day of the period: *covered with events*, *covered with zero events* (the archive read
   the day and holds nothing for it), *pruned by retention* (the retention setting removed old events; not a gap), *not covered*
   (a **gap**), *before the archive began* and *after the last successful sync* (not a gap). If there are gap days you must tick
   the box that says the archive has no record of reading those days, so events from them may be missing, and that the package
   will list them as gaps. A period with no coverage at all is refused. The wording of every state is text, not colour.
4. **What the package holds.** What each item of the chosen framework will hold, in the framework's own order: its reports, their Relation and the number of rows. A report that relates to two items appears under both. Items OCW has no report for, the archive and Change history are listed too. Every mapping is labelled proposed. Under the table, "Reports with no proposed {ISO control | SOX objective}" names the reports this framework leaves out, with the same reasons as the cover sheet, and says the package holds no file for them. The coverage line reads "Days the archive read": a count of days, not a rating.
5. **Build.** On a hosted server the page sends you through your Okta step-up (fresh MFA) and back; the period and the
   acknowledgement are kept. On a computer without a login gate (local mode) there is no MFA: the build starts at once and the
   build log says "local mode, no MFA". Only one package can be built at a time on a server.
6. **Result.** A download button (the package stays on the server for **15 minutes** after it is finished; you can download it
   again inside that time), the package's **sha256** and the **chain head**. Write both down or leave the page open: the build log
   in the Audit Log (`evidence_package.build_finished`) has the same two values, and an auditor's check prints them, so a match shows
   the file is the one recorded in this server's build log.

A build that fails says why on the page (not enough disk, the size limit, the chain check, a permission that was withdrawn) and leaves
nothing on the server.

## What to send

- The zip file, exactly as downloaded. Do not open and re-zip it: the check fails on any change.
- The **verifier's sha256**, authoritative in the signed release (`manifest.json`, `verifier_sha256`), its release notes and the
  signing-key page (not the package), so the auditor can check the checking program before running it. The package also holds a
  copy of the program and its sha256 on the cover sheet; those are conveniences that came from the same place as the package and
  show nothing about themselves.
- The package's **sha256** and **chain head**, from the page or the build log, by a different route than the file (for example by
  email, with the file shared another way).
- Your own statement of the period, the environment and what you want the auditor to see. The package does not make claims for you.

Send it over a channel you trust and delete your copies when the audit is over. If you need to share it with someone who should see
less, build a package for a shorter period; there is no redaction.

## What auditors usually ask

- *How do I know this is what your system produced?* They run the verifier and compare the zip's sha256 and the chain head with
  yours. State plainly that the package is not signed and the hashes are unkeyed: the verifier detects accidental or partial change
  and checks the exported events against the archive's hash chain as it stood when the package was built. It cannot show who
  produced the events.
- *Is it complete?* Show the coverage statement (`completeness.json`, the cover sheet): gap days you acknowledged, zero-event days,
  pruned days, the archive's start date, the data-as-of time, and which event types had no events in the period.
- *What does "proposed" mean?* The criteria are this project's suggestion, not reviewed by an auditor. Ask them how they map their
  own controls, and use the methodology note of each report (`methodology/`) to explain how rows are chosen and what each report
  cannot show.
- *An older package says Session Activity is "successful sign-ins only" and "across all apps". Is that right?* No. Packages and exports
  built before 5.66.1 carried that sentence, but the report has always held every outcome, failed sign-ins included, and only Okta sign-in
  session starts and OPA web-session token issuance (not sign-ins to individual apps). Use the Outcome column to separate successful and
  failed rows; the outcome is Okta's own value on the session-start event and does not show that a later MFA step succeeded. From 5.66.1
  the methodology note says so. The same applies to the old MFA Enforcement ("success and abandoned"), API Token Lifecycle
  ("service-account") and Policy Modifications ("global") text.
- *Why does Policy Modifications show more rows for the same period than an older package?* From 5.66.1 it also lists policy update,
  delete, activate, deactivate and overwrite and rule delete, activate and deactivate events. These have been kept since this server was upgraded to 5.65.0 or later (earlier
  only where the archive kept all event types and retention had not removed them), so a package for a period after that upgrade shows them
  and an older package does not. For a period before that upgrade, having no rows of these types does not show that none happened.
- *Why do some cells start with an apostrophe?* They began with `=`, `+`, `-` or `@`; the apostrophe stops a spreadsheet program
  from running them as formulas. `events.ndjson` is the authoritative copy and has no apostrophe.
- *Can we see a sample or the raw events?* `events.ndjson` has every event of the period exactly as stored, one per line.
- *What is not in it?* Anything outside the archive: the tool reads the System Log and the OPA structure; it makes no statement about
  token scopes, and events the archive never read are not there.

## If something goes wrong

| You see | What it means |
|---|---|
| "No coverage" | The archive has no record of reading any day of the period. Pick another period, or run a sync and check the schedule. |
| "Confirm the gaps" | Days were not covered. Read the list; if the gaps are expected (the tool was off), tick the box. If not, fix the sync first. |
| "The archive's own chain check does not hold" | Run the integrity check on the environment (Overview or Compliance Reports) and resolve it. A package of a chain that fails would fail the verifier too. |
| "Not enough free disk space" | Free space on the data volume, or choose a shorter period. |
| "Larger than the limit" | Choose a shorter period (two packages are fine). |
| "Another evidence package is being built" | One at a time on a server. Wait a few minutes. |
| The download says the window ended | Build it again. Packages are deleted after 15 minutes and when the server starts. |
| 403 "Not allowed on this shared environment" | You need *View archived reports* and *Build evidence packages* on this environment; ask its owner or an administrator. |


## Storage of the archive (5.69.0)

The cover sheet has a section "Storage of the archive": whether the storage was Encrypted, Not encrypted, Can't tell or Declared encrypted when the package was built, how that was established (detected, with the date and who checked, or declared, with the administrator, the review date and their note), and a note that it shows the state at build time, protects only a disk that is switched off, removed or copied, and is a statement by the application that the checking program does not check. The manifest has a matching additive `storage` object.

## What is new in 5.71.0

- **ISO/IEC 27001:2022 and SOX ITGC** packages, one framework per package, with `framework-groupings.csv` (every item, including the archive, Change history and the objectives OCW has no report for) beside `control-matrix.csv` (the items that have a report). The matrix follows the framework's own order and gains a `confidence` column.
- **How each report was produced.** `methodology/<report>.txt` is now the full sheet for the package's period and framework, and `how-produced.json` holds all of them. The sort order of every report file is oldest first, ties by event id.
- **Change history** in a `change-history/` folder: every change seen in the period with the System Log events that name it, an index over sealed snapshots that are not in the package. Its six limits are in `change-history/README.txt`.
- **Cover sheet:** it opens with the grouping, carries the disclaimer and the framework note, and relabels the coverage line "Days the archive read: n of m days". It carries counts only, no percentage, and the table under it lists the gap days, the days before the archive began and the days after the data-as-of time, so the parts add up.
- **Non-affiliation:** the cover, the README and these docs end the disclaimer with "This is an independent project, not affiliated with or endorsed by Okta, ISO, IEC, the AICPA, the SEC, the PCAOB or COSO."
