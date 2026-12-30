# Features

Full feature documentation for the OPA Compliance Wizard dashboard. See
the main [README](../README.md) for an overview and the install guides;
this doc covers what each part of the dashboard actually does.

## Interactive Dashboard

A local React app + Python backend (the frontend is React 19 + Vite +
TypeScript + Tailwind v4 + Radix UI + TanStack Query; the backend is
Python with SQLite, served by `server/serve.py`). **No credentials are needed
to launch it** — see "Environments" below.

**Install and run it:** see [Install on your computer](install-computer.md) (one person, no sign-in) or
[Install on a server](install-server.md) (a team, with Okta sign-in). Once installed, the same start command is all you need:
`python3 launch.py` (Windows: double-click `Start OPA Compliance Wizard.bat`).

For development, from a source checkout (needs Node.js, see [CONTRIBUTING.md](../CONTRIBUTING.md)):
```bash
cd frontend && npm run build
cd ../server && python3 serve.py   # "python" on Windows
```
**Navigation and the browser's back button.** Every view (tab, sub-tab,
an opened compliance report) is a URL hash route such as
`#/reports/browse/mfa_enforcement`, so Back/Forward, reload and a pasted
link all land on the same view -- Back from a report returns to the
Compliance Reports home (v5.40.1).

The server binds `127.0.0.1` only. If the port is already taken by
another running instance, it fails fast with a clear message instead
of silently double-serving (see the [Changelog](../CHANGELOG.md)).

### Environments (dev / uat / prod, etc.)

On first launch (or whenever no environment is active) the dashboard
shows a **setup screen** asking for a label (e.g. `dev`) and:
- **Base Domain**, **Team Name**, **Key ID**, **Key Secret** — the OPA
  service-user credentials (required).
- **Okta URL**, **Okta API Token** — needed for the Okta System Log
  archive and every Okta report: a sync refuses to run without them
  ("No Okta URL/API token configured for this environment"). They also
  let you create new groups from the dashboard (see "Groups" below).
  The form's heading still calls them optional; that label is out of
  date. See [Install on your computer, step 3](install-computer.md#step-3-connect-opa-and-okta)
  for the URL format and the token.

Saving tests the connection immediately and, once it succeeds, unlocks
the rest of the dashboard. You can save **multiple named
environments** and switch between them from the environment picker in the top bar
(**Manage environments…** opens **Settings** › **Environments**), where you can activate / edit / delete saved
environments. Editing always shows both secret fields blank — leave
blank to keep the existing value, or type a new one to rotate it.
Deleting the active environment locks the dashboard again until
another is activated.

### Compliance Reports Dashboard

**This is the tab most people using this tool will live in day-to-day** —
it's the primary reason this project exists. It answers the question
auditors actually ask — *"prove that X happened, for every occurrence,
over the period we're auditing"* — for both OPA and core Okta activity,
without you needing to know Okta's System Log event-type names or write
a single query.

**Why this exists, in plain terms:** Okta's own System Log only keeps
90 days of history. Most audits (SOC 2 and others) cover a
12-month period. Without something standing between "Okta's 90-day
window" and "your auditor's 12-month ask," you simply can't produce
the evidence — no amount of clicking around the Okta Admin Console
fixes that gap. This dashboard closes it by continuously archiving
System Log events into a local, indefinitely-retained store (SQLite —
see [Hosting on a server](hosting.md#hosting-on-a-server-optional) for why that
choice, not a bigger database, is the right one here), then serving
pre-built reports on top of that archive.

**The reports, under three proposed groupings** (each report lists a named
set of Okta and OPA event types; its limits say which of them were seen in a
real org). The groupings
are **proposed** by this project and not reviewed by an auditor; none is a
statement that any control is met. The three are SOC 2 (criteria CC6, CC7 and
CC8), ISO/IEC 27001:2022 (ten Annex A numbers, with this project's own
descriptions, never the standard's wording) and SOX IT general controls (the
four areas the SEC gives as examples, with objectives in this project's own
wording). [frameworks.md](frameworks.md) lists every item and what each report
relates to. The SOC 2 view of the 18 reports:

- **CC6 - Access Controls:** MFA Enforcement, Provisioning &
  De-provisioning, Role/Group Changes, Admin Privilege Grants and
  Revocations, JIT Access Requests, API Token Lifecycle, PAM Secrets, PAM JIT
  Access (Checkout/Checkin), PAM Credential Reveals, Client Enrollment,
  Device Management, Credential Rotation
- **CC7 - System Operations:** Session Activity, Threat Detection, PAM
  Sessions, Active Directory Sync Activity
- **CC8 - Change Management:** Policy Modifications, PAM Policy
  Modifications

The mappings live in a versioned data file, `server/control_catalogue.json`
(format 2), which ships with each release. For every report it names the items
of each framework it relates to, with a **Relation** (a word, never a score),
why it relates and what the mapping cannot show, or, for a framework where the
report proposes nothing, why not. It also holds a plain-text methodology note
and the report's known limits. The **Reports > Framework groupings** view
shows every item with its reports and the rows each holds for a UTC period,
including the items OCW has no report for (each with its own reason), the archive as a whole and Change history. A report's page has a
section **How this report was produced**: the exact selection, the counts, the
coverage, the seals and the System Log query that repeats the count at the
source. **Export CSV and sheet (zip)** downloads the same CSV with that sheet.
A badge says whether the archive keeps curated events or every event.

Two reports are easy to misread, so they are spelled out here (5.66.1):

- **Session Activity** lists Okta sign-in session starts (`user.session.start`) with **every outcome**: failed sign-ins are rows too,
  and the Outcome column tells them apart. The outcome is that of the session-start event as Okta logs it; Okta says it reflects the
  first authenticator verification attempt, so it does not show that the whole sign-in or a later MFA step succeeded, and not every
  failed attempt necessarily produces one. The report also lists OPA web-session token issuance. It does not list sign-ins to
  individual apps (single sign-on events). The Overview's sign-in figures count successful sign-ins only, so they are lower than or
  equal to this report's row count. Evidence packages and exports built before 5.66.1 described this report as "successful sign-ins
  only" and "across all apps"; the rows were the same as now, so read the Outcome column.
- **Policy Modifications** lists Okta policy and policy rule changes: policy create, update, delete, activate, deactivate and overwrite,
  and rule add, update, delete, activate and deactivate, plus policy mapping create. Before 5.66.1 it listed only creations, rule adds
  and updates, and mapping creations. The update, delete, activate, deactivate and overwrite events and the rule delete, activate and
  deactivate events have been kept since this server was upgraded to 5.65.0 or later (earlier only where the archive kept all event types and retention had not removed
  them), so for a period before that upgrade, having no rows of these types does not show that none happened. Only policy update has been seen
  in a real org so far; a type that has not happened yet has no rows.

Click any report card to open its detail view: a date-range filter and
a results table in the **four-field audit standard** — **User**,
**Action**, **Timestamp**, **Affected Resource** — plus a color-coded
outcome (success/failure/denied) column, which is the shape most audit
evidence requests are written around. Every report supports
**Export CSV** (via the same export mechanism used throughout the rest
of this tool) both from its detail view and directly from its card on
the picker screen (hover to reveal the export icon). To hand an auditor
the whole period at once, **Build an evidence package…** (5.53.0, replacing
the picker's "Export all (CSV)" button; the Overview's evidence card has
the same button) opens the **Evidence package** page: pick SOC 2 (proposed
mapping), a UTC period, read the coverage check (gap, zero-event, pruned
and before-the-archive days, written as text; gap days need an explicit
confirmation), preview the control matrix and build one zip with the
events, report files, the archive's hash chain and a checking program an
auditor runs offline. A package holds people's names and activity and is
not encrypted or signed; see [evidence-package.md](evidence-package.md).

**Getting data into the archive — the sync settings page**
(**Settings** › **Environments** → the environment's row → **Sync settings**,
next to the existing local log retention indicator):

- **Ingestion scope** — a real either/or choice made at the point data
  is written in, not a filter applied afterward:
  - *Curated only* — store just the event types the reports
    above actually use. Smallest footprint; the right default for most
    deployments, especially larger tenants with high daily event
    volume.
  - *Everything* — store every System Log event type, for teams who
    want the full tenant history available for ad-hoc investigation
    beyond these reports. Bigger archive, same reports.
- **Retention** — a separate setting layered on top of whichever scope
  you picked: a time window (e.g. "keep 2 years"), a size cap, or both.
  Curated events are the evidence trail itself, so they're **never**
  auto-pruned by this setting regardless of scope — retention only
  ever prunes non-curated ("everything" scope) events past the
  configured window/size. The per-person weekly sign-in counts behind the
  Overview follow the time window; Okta snapshots (which hold names) are
  never pruned and go with a purge of the environment's archive.
- **Schedule** — enable the daily refresh, choose the run time (shown in
  UTC), and the background job keeps the archive current with
  delta-only pulls (it only asks Okta for events published after the
  last successful sync — never a full re-fetch). Since 5.51.0 the daily
  run is the whole **refresh**: the OPA scan, the Okta scan and this System
  Log sync, each reported on its own. This runs as a
  server-side background thread, so it works unattended on a hosted
  deployment; see [Hosting on a server](hosting.md#hosting-on-a-server-optional).
- **First run, three ways in** — the first time sync is enabled for an
  environment, you're asked how to seed the archive:
  1. **Backfill the last 90 days** via the live Okta API (chunked
     day-by-day under the hood so it works reliably even on tenants
     with thousands of events/day, without hitting API pagination
     limits).
  2. **Import a System Log CSV** you've already exported from the Okta
     Admin Console — useful if you want to seed the archive from a
     specific date range, or simply avoid the API calls entirely.
  3. **Start fresh** — no backfill; the archive just grows from today
     forward.

A manual refresh is always available alongside the schedule: **Sync now**
in the footer (every page) runs the whole refresh, and the Overview's
**Refresh** does the same with a menu for a single part (OPA scan only, Okta
scan only, System Log only). A refresh that is already running is attached to,
never started twice. The sync settings page's **Sync System Log now** runs
the System Log part only.

### Admin roles and the audit log (hosted deployments)

On a server-hosted deployment (behind Okta login — see
[Hosting on a server](hosting.md#hosting-on-a-server-optional)), every saved
environment is private to whoever created it by default, with an
opt-in **Shared** toggle (visible right next to each environment's name
in the manager — a clickable badge showing **Shared** or **Private**)
that makes it usable by every other logged-in user. Environments you
don't own show as disabled for editing/deleting, so it's never
ambiguous whose credentials you're looking at.

For teams that need someone to see and manage *every* environment on a
shared server — for onboarding, cleanup, or troubleshooting another
admin's stuck sync — membership in a designated **Okta group** grants
full admin rights: every environment becomes visible and editable, not
just your own or shared ones, and a new **Audit Log** panel (sidebar,
admin-only in hosted mode; always shown to the single operator of a
local run, which has no login gate) shows every write action ever taken, by whom, across every
user and environment — sourced from the same `audit_log.jsonl` this
tool has always written, just newly given a UI. See
`OKTA_ADMIN_GROUP_ID` in [Hosting on a server](hosting.md#hosting-on-a-server-optional)
for how to set this up. Every admin override action is itself logged
(with an `admin_override: true` marker), so an admin's own use of this
power is just as visible in the audit trail as anyone else's activity —
this is a compliance feature, not a backdoor.

### Shared-environment permissions and MFA for environment changes (5.42.0)

Owners decide whether to share an environment; admins decide what a shared
user may do with it -- view archived reports, run live read queries, write
to the OPA tenant / Okta org, import a CSV into the archive, reset the sync
watermark, run Sync now, change sync settings -- with a global default
(**Settings** › **Shared permissions**) and per-environment overrides
(**Environments → Shared permissions**). Each environment row shows what you
may do with it, and controls you may not use are disabled with the reason.
Out of the box shared users can do exactly what they could before (all but
Sync now and the sync settings). Behind the hosted login gate every change
made in the Environments area -- create, edit, delete, share, sync
settings, watermark reset, CSV import, archive purge, shared permissions --
needs a fresh MFA approval, the same step-up the Access Control save uses;
a form whose approval doesn't complete reopens with your input (secrets
excepted). See [Hosting on a server](hosting.md#hosting-on-a-server-optional).

### Folder Builder is an add-on (5.62.0)

The three sections that follow (**Resource Groups, Projects, and Groups**, **Building the folder tree** and **Policy assignment
(Folder Builder)**) describe Folder Builder, the one part of the tool that creates, changes or deletes anything in OPA or Okta. Since
5.62.0 it is **not part of the main download**: it is a separate signed add-on, installed on the server by someone with root, turned on by
an administrator in **Settings > Add-ons**, and used with a write credential of its own (an environment that used it before 5.62.0 keeps using its reporting credential until one is entered) and, on a server, a fresh second factor within the last 10 minutes before any change. The
main download contains no code that creates, changes or deletes anything in OPA or Okta. Without the add-on the **Build** group is
not in the menu, and nothing about it is shown. Everything in [The Folder Builder add-on](folder-builder-addon.md): install, turn on and off, the
credential, the second factor, upgrades and removal.

What moved with it: the folder tree, Preview and Create, the pickers that create a resource group, a project or a group, **Assign
access**, deleting an empty folder, and the **Remove from group** control in the Access Explorer. The command-line folder creator
(`python create_secret_folders.py --csv ...`) is part of the add-on too (`python -m ocw_addon_folder_builder.cli`). The audit actions
it writes are unchanged, and it adds `addon.installed`, `addon.enabled`, `addon.disabled`, `addon.refused`, `addon.uninstalled`,
`addon.credentials_saved`, `addon.credentials_removed` and `folder_builder.unlocked`.

### Resource Groups, Projects, and Groups

Dropdowns for **Resource Group** and **Project** are populated live
from OPA. Each has a **"+ Create new..."** option:

- **New Project**: just asks for a name (OPA's Project object has no
  group requirement — confirmed live).
- **New Resource Group**: asks for a name/description plus a
  **required Group** (OPA rejects resource-group creation with no
  associated group — confirmed live: `"at least one user group should
  be associated with the resource group"`). The group picker has its
  own **"+ New Group"**, which:
  1. Creates the group in **Okta** (core API `POST /api/v1/groups`) —
     never via OPA's own group endpoint, by design.
  2. Pushes it into the Okta Privileged Access app via Okta's
     **Group Push Mapping API** (`POST /api/v1/apps/{appId}/group-push/mappings`),
     auto-discovering the app by its stable catalog name
     (`okta_privileged_access_sso`) rather than its user-editable label.
  3. Polls OPA's group list for a few seconds waiting for the pushed
     group to appear (usually near-instant, occasionally a few seconds)
     before returning it as selectable — with a manual refresh button
     as a fallback if propagation is unusually slow.

  Creating groups requires the environment's Okta URL + API token (see
  Environments above); the picker/manager shows a clear error if
  they're not configured.

### Building the folder tree

1. Load an existing CSV into the tree editor, or build one from
   scratch — add root folders, add subfolders under any node, edit
   names/descriptions inline. Invalid characters and per-project name
   collisions are flagged as you type.
2. **Save** the tree back to a CSV file (same format the CLI uses).
3. **Preview (dry-run)** — calls the same engine code as
   `python create_secret_folders.py` (no `--execute`), shows
   exists/will-create status inline on the tree.
4. **Create Folders** — behind a confirmation dialog (mirrors the
   CLI's `--execute` opt-in); calls the real OPA API, shows
   created/skipped/error per folder, and writes the same
   `folders_result_<timestamp>.csv` the CLI produces.

**Dev mode** (hot reload): `npm run dev` in `frontend/` (proxies `/api`
to `http://localhost:8766`) with `python serve.py` running separately.

### Access map

Added in 5.62.0 (tracker #158). The first tab of the **Access Explorer**, and the one it opens on. Pick a person, an OPA group, an Okta group, a
policy or a server, and the map draws every **configured** path to the other end of the chain, left to right, in columns:

- **What it can reach** (a person, a group or a policy): person > Okta group > OPA group > policy > resource.
- **Who can reach it** (a server or other resource, a policy or a group): resource > policy > OPA group > Okta group > the people in the OPA group.
  A person can only be followed outwards and a resource only inwards; a group or a policy offers both.

**What it is, and is not.** It shows how access is *configured* in the stored OPA scan and the Okta snapshots. It does not test whether a
sign-in or a connection would succeed: approvals, conditions and session rules are shown, not evaluated. That sentence is under every map, list
and export. Access comes **only** from OPA group membership in the OPA scan: a person appears under an OPA group, and so under its policies and
resources, only if the scan lists them in it. An Okta group and a push explain how they got there; they never grant anything on the map. A person
who is in the pushed Okta group but not in the OPA group gets a link marked "Not in the OPA group" that ends there, and in "Who can reach it" the
group shows "N in Okta only, not in OPA" instead of listing them. A group named through an OPA relationship's **assignment** is drawn ("by
assignment") with that assignment's own resources plus what the policy's ordinary rules grant to every principal, never everything its relationship rules reach.
Nothing is drawn below an "in Okta only" group: not in Find, the List, the CSV, the counts or "Also via". When an Okta group's members were read only in part (more
than 25,000, the Everyone group, a failed read), the people it feeds are shown as "not known (members not read)" and are neither flagged for review nor counted
as "in Okta only".

**The drawing, in lanes (5.63.0).** The map is one lane per kind over the width of the page, with a pinned heading row and an "In Okta" and "In OPA" band.
Each item is a card: the first line is a sample of the link into it and its words, then the full name (wrapped over up to three lines; longer names keep their
start and end, and the whole name is in the tooltip and the details), then what it is. Round corners are Okta, square corners are OPA. The start and the first
path are at the top left. An Okta group and the OPA group of the same name, joined by a push, are one card across the Okta | OPA line; each half is a tree item of
its own. Leaves that share a link are one stack ("SSH, admin, 214 servers") with "Show 25 more" and "Find in these N" inside it; on a wide page a long list of
resources is a small table (Name, Kind, Project, Resource group). The summary, the "to review" chip (it steps through the items and says what each is) and Find in
this map (with Previous and Next path buttons) share one bar. Details dock under the map, sticky to the bottom of the window, or sit beside it on a wide screen in
three widths (left and right arrow keys move between them); the width is the only thing kept in this browser (no names, no e-mail addresses, no starts), under an anonymous key; it is removed at Log out and the next time the Access map is opened by a different
person on the same browser (a salted hash of the sign-in's opaque identifier is kept, never a name or an e-mail address). Below about 900 px of map width the tree is an indented outline (44 px targets, indent capped at four levels). Exports draw
the same lanes with every name wrapped in full. Same data, routes, paging and tree keyboard model as 5.62.2. The opening walk draws the chain to its end within a budget of 40 nodes, where a stack counts as one node, and also stops at 150 drawn rows and opens at most 8 branches at a time.

**Resource groups and projects as starts (5.62.2).** Start from can also be a **Resource group** or a **Project**. *What it can reach* draws the resource group's
projects, and a project's servers, secret folders and other resources that a policy names (only items the sealed scan knows are drawn: the hierarchy comes from
the OPA scan's resource groups, projects and the resolved resources, not from a separate listing of everything in OPA). *Who can reach it* draws every policy that
reaches the container or anything inside it, then the groups and people, each person counted once, with the path through the group that reaches it. Search results
show the project and resource group an item sits in.

**Snapshots sealed by an older version (5.62.2).** The map reads the daily sealed snapshot. One sealed by 5.61.0 has no resource names; one sealed by 5.62.0 or 5.62.1
has names but not which resource group each project and resource sits in. When the latest snapshot lacks this version's map data, the next successful scan seals a
new snapshot once, whatever the 20 hour gate says, and the audit entry `okta_snapshot.captured` carries `reason: map_data_added`. Until then the map and its search
read names and resource groups from the latest stored scan, and say so ("name from the latest scan"); a one-line note above the map says what appears after the next
sealed snapshot, when one is due, and offers **Scan now** to anyone allowed to refresh. If no scan is stored either, resources show ids and the note says so. Only the newest map is completed this way, and only for items the sealed snapshot already knows; a past date shows what its own snapshot held. A scan that could not read the servers of a project or the resource groups is sealed without the map format, so the next complete scan seals again. The extra snapshot counts as the day's snapshot: the 20 hour gate runs from its time. Exports say which names came from the scan (an evidence line, and a "Name source" CSV column).

**Inactive policies and people (5.62.2).** A policy that is inactive in OPA grants nothing: it is drawn under its groups with the link "inactive: grants nothing" (a review item) and reaches no resource, so it is left out of every count, the List, the CSV, Find and Who can reach it. A person who is disabled in OPA, or suspended or deprovisioned in Okta, is drawn with a review link ("not counted"), counts in the "N to review" chip and filter, and has "To review = Yes" in the CSV, but is not counted as able to reach anything (the summary says how many were left out). Okta people are matched to OPA users by login, then e-mail; a person whose Okta login differs from their OPA name and e-mail shows as "in OPA only" and "in Okta only".

**It reads the archive, one node at a time.** No OPA or Okta call is made when a map is drawn, and the browser never receives the whole access
model: each request returns one node's children, sorted by name, 10 on the first call and 25 per "Show 25 more", with the true total and each
child's own count. Closed junctions show counts from a server-side index.

**The map is built in the background.** When a new set of snapshots lands (or on first use) the server builds the index in **one background
job**, one at a time for the whole server, yielding as it goes so other requests stay responsive. Until it is ready the page says "Building the access
map from the latest snapshots… (started 04:41 PM)" and opens by itself. If an older map is built it keeps being served, labelled "Older map" (never "Current"):
"Showing the map from &lt;time&gt;; a newer one is being built", or, if the build failed, "A newer map could not be built (&lt;reason&gt;, &lt;time&gt;); showing the map
from &lt;time&gt;" (it is tried again automatically). The built map lives in memory only, under one cap for all environments (512 MB; `OCW_ACCESS_MAP_CACHE_MB`
changes it; the lists an index keeps for later pages count against it). Nothing is saved on disk: a build takes seconds, and a saved copy would be a second
store of names and e-mail addresses that the evidence chain does not cover. After a restart the map is built again in the background.

**What is on the screen.** Above the map: when each snapshot was read, a summary (each person and each resource counted once) and an "N to review"
chip. **Find in this map** searches every branch under the start; choosing a result opens each branch that reaches it, draws all its paths (at most
50), dims the rest and answers in a sentence ("prod-db-01 is reached by 4 paths through 3 policies: SSH, admin; SSH, sudo; SSH, user"). A leaf that
the start also reaches another way says "Also via 1 more path". Click a node or press Enter for the **details**: why the link exists as numbered
sentences, what it leads to, its facts and which snapshot each fact was read from, with "Start the map from here" and "Open in ...". Links to review
are dotted and in the warning colour with words ("in OPA only", "in Okta only", "push error") and a dashed outline, so colour is never the only signal;
Okta nodes are round and OPA nodes square-cornered. **As of** draws the snapshots as they were at the end of a day. The link is
`#/access/map?start=<kind>:<id>&dir=out&as_of=` (open branches are not in it).

**The List** is the full alternative, not a fallback: a real table with the same paths, sortable headers, rows to review first and a "Show only N to
review" chip, 50 rows at a time, with the true path count ("237 paths to 229 resources, in 12 rows"). Below 560 px of width the Access map opens on the
List (cards), with Map one tap away; details open in a sheet at the bottom of the screen.

**Keyboard and screen reader.** The map is a tree: one tab stop; Up and Down move through the map in order, Right opens (or goes to the first child),
Left closes (or goes to the parent), Home and End, a letter jumps by name, Enter opens details, Escape closes them and returns focus to the node, `+`,
`-` and `0` zoom. Each item's accessible name is a sentence (kind, name, why the link exists, child count, level and position). Loading a branch,
"Showing 35 of 4,812", the 400-item limit and search results are announced politely. Ctrl or Command with the scroll wheel (a trackpad pinch) zooms from 40%
to 200%; drag to move; the buttons zoom and fit. The map opens at 100%, so its text is never below 12 px.

**Export.** One **Export** menu: a **PNG image** and a **PDF** (the browser's print dialog), both always in the light theme, carrying the title, the
environment, each snapshot's time and id, who exported and when, the legend, how many of each kind are drawn and not drawn (drawn plus not drawn equals
the total for every kind) and the configuration sentence; and a **CSV of every path** (never capped; names that start with `=`, `+`, `-` or `@` are
neutralised by the same code every other export uses). An image is twice the drawn size, capped at 16 million pixels and 8,000 px on the long side; a
larger map says so and points to the PDF and the CSV. The exports contain names and e-mail addresses from the map and the e-mail address of the person
exporting; the menu says so. Each export is recorded in the Audit Log (format, start item, counts), and so is opening a map (decided by the server: any request for a start item that is not a step
down from an open map), the first page of the detailed path list an export reads, and each search (the kind and the number of results, never what was typed).

**Who can use it.** The four read routes (`GET /api/environments/<name>/access_map/{expand,search,paths,find}`) need both **View archive** and **Live
read**, like the Okta routes, because they name people and groups. Nothing can be changed from the map.

**Data and limits.** The OPA half reads the sealed daily OPA access state (5.62.0 seals more into it: rule names, privilege types, condition summaries, the
names of resources, projects and resource groups, relationships and assignments; older snapshots draw with ids and say so). The Okta half needs the
**Okta apps, policies and groups capture** (see below). A person is matched to the OPA user by login, then e-mail; the link says "matched by login". An
OPA group is matched to the Okta group that is pushed to it **by exact name**, because the push's target is an Okta app group, not an OPA group (checked
in a live org); the link says "(by name)". Okta group rules are shown only as "Rule X assigns people to this Okta group. This person is a member": Okta
offers no way to read which rule added a given person, so the map never says so. Okta groups are drawn only when they are pushed to OPA; the map cannot say
how many other Okta groups a person is in. A group read past the capture limit (25,000 members for a pushed Okta group) says "members partly read".

### Okta groups, group rules and group push

Added in 5.62.0 (tracker #159), for the Access map. The capture setting is now called **Okta apps, policies and groups capture** (the same on/off
setting as before; it is on by default; off means none of the six parts is read and what is stored stays). After the four 5.61.0 parts, each read also
reads, read-only (`GET` only):

- **Group rules**: `GET /api/v1/groups/rules` (scope `okta.groups.read`). Kept per rule: id, name, status, the groups it assigns people to, and its
  expression text. Stored as the sealed snapshot `okta_group_rules`.
- **Group push**: `GET /api/v1/apps/{appId}/group-push/mappings` for the Okta Privileged Access app (found among the stored apps), the name of the Okta group on
  each end, and the members (id and login) of each **source** group, up to 25,000 per group (marked "members partly read" above that), in chunks. Stored as
  the sealed snapshot `okta_group_push`. Kept per mapping: id, source and target group id, status (`ACTIVE`, `INACTIVE`, `ERROR`), last push time and the error
  summary when Okta gives one.

The group part has **its own time** (10 minutes, and never more than the Okta part has left), runs last, and never takes time from the other parts; a part
that is unchanged since its last stored copy is not stored again; a part that failed or ran out of time is recorded as such with a reason, per part, and the
last time each part was read is kept per part. **Reading group push needs an Okta role that can view it.** A Read-only Administrator token is refused
(E0000006); a Super Administrator token works; the smallest role in between was not tested. A refusal is not an error of the capture: it is recorded, the
refresh says "The group push could not be read with this token's role (Okta refused it)", and the Access map says so and draws no Okta groups. Group rules read
with a Read-only Administrator token. This was checked on an Identity Engine org; **Okta Classic Engine was not tested**.

### Access Explorer

A top-level sidebar item (since 5.56.0 the menu is in groups: Monitor, with
the Overview and the admin-only Audit Log; Evidence, with Compliance Reports,
Access Explorer, Secrets Access, Service Accounts, Okta Admins, AD account
changes, Cross-checks and Evidence package; Build, with Folder Builder (only while that add-on is on); and
Admin, with the admin-only Updates and Settings) for answering "who has
access to what." Since 5.51.0 it opens from the **stored OPA scan**: the
scan (`build_access_model`, run as the OPA part of the refresh job:
`POST /api/environments/<name>/refresh` with `parts: ["opa"]`, polled via
`GET .../refresh/status`) fetches every resource group, project, group,
user (+ their groups), security policy and Okta-managed device once,
resolves each policy rule down to a specific project where possible, and
is kept in the archive database (one replaceable row per environment), so
the page opens at once, also after a restart, and says when the scan was
read ("OPA scan as of 21 Oct 2026, 02:20 UTC · 6 h ago", with an amber
**Stale** badge from 24 hours and a red **Very stale** from 7 days). Only
when no scan was ever stored does the full-page progress show. **Refresh
OPA scan** reads OPA again (the OPA part only; the Overview's **Refresh**
is the "everything" control). This is not a cheap call — one API request
per folder/secret discovered, per project's server/SaaS/Okta-UD list,
and per user's group membership; expect it to take up to a minute on a
tenant with real data volume — so a refresh shows real step-by-step
progress (which step is running, what's done, what's left), with the
previous scan staying visible and interactive while a compact progress
panel runs at the bottom of the screen. A refused or failed refresh keeps
the previous scan and says what happened, that nothing was changed and what
to do. Removing a user from a group also updates the stored scan, and the
label then says "Edited since the scan". Last-accessed lookups and resource
evidence stay live reads and say so.

- **Resource Groups** — pick one, see its delegated admin group(s),
  its projects (with active/stale resource counts), and every policy
  scoped to it (aggregated principal groups + resource types covered).
- **Projects** — pick a resource group then a project, see every field
  OPA returns for it, and every policy that resolves to that specific
  project.
- **Policies** — the full list (a separate "Team-wide" bucket for
  policies with no resource group at all — these exist; live-confirmed
  on a real tenant). Click one for principals, resource group, and
  every rule (resource type, what it applies to, privileges,
  conditions).
- **Users** / **Groups** — pick one, see everything it has access to
  via policies naming its group(s) as a principal. Since 5.70.0 the Users view
  shows one person's rows with a details panel (a drawer on narrow windows), a
  Policies tab, "Needs a look" toggles, a page for each resource and an export
  of every way in; see [Access Explorer: the Users view](access-explorer-users.md).
- **Relationships** — each relationship opens to its assignments,
  principals, resolved resources and the policies using it.
- **Resources** — the tenant's servers, accounts, clients, devices and
  connections, one kind at a time; open a row for every column and its
  access history. An Active Directory connection opens to its discovery
  rules and matching settings. Since 5.66.0 the OPA scan reads those
  (two calls per connection per scan) and the panel shows the stored copy
  with "From the OPA scan of \<time\>": opening it makes no OPA call. A scan
  made before 5.66.0 says "Not captured yet" until the next scan, and a
  connection the scan's key could not read says "Not available", never
  "no rules".

**Layout (all seven views, since 5.44.0).** At 1100 px of page content or
wider the view is two columns: a sticky left rail (the selector or
identity, a count per resource type that opens as a dropdown of the
resources in it, each jumping to its row, plus Go to section, a Filter
list, Export) and a full-width main pane with a search box and one
collapsible section per resource type. Narrower, it stacks. Each
resource is one calm row (name, what they can do, how they get it, last
used) with alternating light and dark stripes; open one row at a time to
see what it is, what they can do, the conditions, every policy rule and
group behind it (with **Remove from group** in the Users view) and its
last access. Filters are only offered where the data can answer them
(e.g. "No approval or MFA"; usage filters for a user).

**Names instead of rule wording (since 5.44.5; the rules were rewritten in 5.68.0).** A rule that selects servers by label, or database / Active
Directory accounts by name or domain, is shown as the named servers or accounts, taken from OPA's own scan data. One rule decides it: **a selector
is named only when every reading of the open questions gives the same set.** Where the readings differ, the part that differs is one **Not named**
row with a category, a code and a reason ("Not listed: the scan cannot yet tell how this rule's labels combine."). Nothing is offered as a guess,
a candidate or a "possible" match, and an unknown is shown as unknown with its reason.

- **Label rules reach the whole team.** OPA applies a server label rule to every enrolled server in the team that carries the label, whatever the
  policy's resource group (observed with an access report for `system.*` labels; assumed, not yet observed, for custom labels, and every export says
  so). Labels are read from each server's own labels; nothing is derived from a server's other fields. The servers of one rule are stored once per
  distinct set, shared between rules, and shown as one chip ("<n> servers by label, across the team") that opens to their names 500 at a time (display
  only: search, counts and exports use every server). A server that is not active is counted in a Not-named row. A server the scan could not read is
  counted in one row ("<k> servers could not be read in the latest scan."); the servers that were read are still named.
- **Active Directory.** An individual account belongs to the person OPA matched it to (a confirmed match, or a manual one), is shown only for that
  person, and only through a rule whose groups hold them; an account with no matched person is reachable by nobody and is marked, not counted. An
  account whose match is partial or duplicated is one counted row. A shared-by-name rule whose name matches no account today is a **standing** row: it
  still matches a shared account of that name added later. The accounts inside the policy's resource group are named; matching accounts in another
  group are counted in one row until it is settled whether the group limits the rule.
- **Counts.** Every count of resources counts named resources only and shows the other rows beside it: "7 servers (+2 not-named rows, 1 standing grant)". An
  individual account that gives access to nobody stays in the list with a line saying why ("Gives no access: ...") and is left out of the counts.
- **Rules that match nothing** in lists the scan read completely say so ("Matches nothing in the latest scan") instead of showing an empty row.
- **Resource Groups** has a section "Label rules from other resource groups": the policies of another resource group that reach servers in this one.
- **Exports** open with four lines: the naming rules version, what is not yet settled, what is assumed, and the rules that match nothing. The rule
  rows carry "Not-named reason", "Not-named category", "Owner" and "Label scope" columns.
- **Older figures, both ways.** Figures from before 5.68.0 (the Access map on an earlier date, an earlier export, an evidence package for an earlier period,
  an Overview trend) can show less access than OPA gave (the servers a label rule reached in other resource groups were not listed) and showed each individual
  Active Directory account for every member of the granting group, not only its owner. Each of them says so. Re-export access reviews made on 5.67.0 or earlier.

**Last used and its evidence (Users view, since 5.45.0).** "Last used"
means the newest time the user revealed a password or secret, checked an
account out, or was issued gateway or server credentials for it (the
System Log event types it counts are listed in the row's tooltip). Since
5.66.0 the answer is the app's synced System Log archive as of its last
sync (sorted, indexed, and able to look further back than Okta's own 90
days), and opening, switching or refreshing the Users view makes **no
Okta call**: the person's Okta id comes from the stored Okta lookup (the
newest "Okta status of every OPA principal" snapshot), not a live user
lookup. The answer says it includes events read up to the sync's
watermark (the newest event time the sync has read; the footer's "Last
sync" is when it ran); anything newer is not in it. The **Check since last sync**
button next to that sentence reads the live System Log once for that
person, from the last sync onward (never a full 90 days when an archive
exists), once per click, needs the same live-read permission, and is
written to the audit log as `access.live_check` (counts only). Without a
usable archive (never synced, no permission to read it, an ingestion
scope that does not hold a needed event type) or without a stored Okta
lookup for the person (a user added since the last refresh), the rows
say "Unknown: not read" with what is missing; the button then looks the
person up once, or reads the live 90 days, if the connection allows it. A row shows "Last used 3 days ago" with a count chip
("12 uses · 90d"); the opened row adds the latest events in plain words
("Revealed password", "Checked out", "Issued gateway credentials") with
outcome and a copyable request id, and a footer such as "Source: archive
+ live · covers 2026-07-20 to now · last synced 3 hours ago" (a stored answer reads "Source: archive · covers 2026-07-20 to 2026-12-10 · last synced 3 hours ago"). "Never used"
always names the window it is based on; an answer that may be incomplete
reads "Unknown" with the reason. An event is matched to a resource only by
id, or by an exact account name that is unique; a shared name is reported
as ambiguous, never guessed. Server accounts are looked up by server and
account name. Policies that are switched off are listed as "inactive
policy" and never counted as effective access (a filter hides them).
Groups and Projects views still show no last-used column: aggregating
over every member would need one lookup per member.

Every tab (plus the header) has **Export CSV** / **Export MD**
buttons — per-tab exports cover whatever's currently selected; the
header's export covers the whole access model in one file, regardless
of what's on screen.

**What "resolved to a specific project" means, and why some rules show
plain-English text instead:** security policies are scoped to a
*resource group*, never a project — there's no API that answers "what
does this project have access to" directly. Where a policy's rule
selector names one specific resource (a secret/folder, an individual
server, an individual SaaS/Okta account), the project is derived by
checking that resource's own project membership. Where the selector is
a *dynamic pattern match* instead of a specific resource — server
labels, Active Directory accounts (a name/domain condition, or a
specific-shared-account-by-SID shape — see "Confirmed tenant behavior"
in [api-notes.md](api-notes.md), both non-resolvable), Database accounts — there's nothing to
resolve to one project, so the condition itself is shown as readable
text (e.g. "Servers labeled `system.os_type=linux`") at the
resource-group level. (Since 5.44.5 and 5.44.6, database and Active
Directory selectors, shared Active Directory accounts named in a rule, and
server-label selectors are listed by the actual account or server names
whenever the match is certain; otherwise the text above remains.)

### Secrets Access Dashboard

A tab for a single, focused question: pick a resource group and
project, see every secret and secret folder in it — including ones
since deleted — with who created, updated, retrieved (secrets only),
and deleted each one, and when.

Two sources merged into one report: the live folder/secret tree (same
walk Folder Builder's "Load Current Structure" uses) for what exists
right now, plus the project's history from the compliance archive
above (`pam.secret.create/.update/.delete/.reveal` and
`pam.secret_folder.create/.update/.delete` — see "Confirmed tenant
behavior" in [api-notes.md](api-notes.md)) for the full history, including resources that no
longer exist and therefore aren't in the live tree at all. A row
absent from the live tree is only ever marked **deleted** when the
archive actually contains a delete event for it — otherwise it's
**unknown** (most likely just older than however far back the archive
goes for that environment), never guessed.

Once an environment has run its first compliance sync (above), this
report reads from the archive with no 90-day ceiling and no cap on how
many reveal events are shown. Until then, it transparently falls back
to a live, on-demand Okta System Log query scoped to the project
(capped at 90 days and the 5 most recent reveals, same as this tool's
earlier versions) — so nothing regresses for an environment that hasn't
opted into compliance sync yet. Either way, it requires an Okta API
token configured on the active environment, since the audit trail
comes from Okta's System Log (live or archived), not OPA's own API.

Has its own **Export CSV** / **Export MD** buttons, covering both the
Secrets and Folders sections of whatever resource group/project is
currently selected, plus a **Refresh** button to re-pull the report
on demand without changing the resource group/project selection.

**Preserving history past Okta's 90-day retention.** Enable compliance
sync (previous section) — once an environment completes its first sync,
every report for it is sourced from `audit_store.py`'s own SQLite
archive instead of a live, 90-day-bounded Okta System Log query, with no
retention cap beyond that archive's own (configurable)
`retention_days`/`retention_max_size_mb` settings. An earlier,
lighter-weight per-project local cache (`secrets_log_cache.json`,
Fernet-encrypted) existed before compliance sync did, but was retired in
v5.34.0 once the archive became a strict superset of what it ever
captured.

### Service Accounts Dashboard

The SaaS / Okta counterpart of the Secrets Access Dashboard (v5.40.0):
every **SaaS app service account** and **Okta Universal Directory
service account** across the whole tenant — including ones since
deleted — with who created, updated, assigned and deleted each one, who
revealed its password or checked it out, and its password-rotation
history (totals by outcome, first/last, and the most recent rotations),
all from the compliance archive.

Two sources merged, same as Secrets: the roster in the **stored OPA
scan** (the same per-project SaaS / Okta account lists the Access
Explorer's Resources tab shows; since 5.66.0 the report makes no OPA or
Okta call and says "From the OPA scan of \<time\>") for what existed at
the last scan, plus the archive's `pam.service_account.create /
.update / .delete / .assign / .password.reveal /
.password_rotation.end` and `pam.resource.checkout` history — see
[confirmed tenant behavior #17](api-notes.md#confirmed-tenant-behavior-found-via-live-testing-not-docs)
for what was actually verified. The same honesty rule applies: an
account absent from the scan's roster is only ever **deleted** when the
archive holds a successful delete event for it; otherwise it's
**unknown**, never guessed. Every history entry carries the event's real
outcome, because a service-account create or rotation genuinely ends
`DEFERRED` or `FAILURE` on real tenants.

**Why it's tenant-wide rather than per-project.** Secrets events carry
the project as a co-target; service-account events don't. A deleted
account's project is therefore not knowable from the archive, so a
per-project page could never say "deleted" honestly. Instead the
dashboard loads everything and filters client-side by **type** (SaaS
app / Okta), **status**, **resource group** and **project**, with a
fuzzy search over name, username, app, project and resource group —
and tells you how many no-longer-live accounts a resource group /
project filter is hiding. Summary tiles (accounts, SaaS, Okta, active,
deleted, unknown) always agree with the filtered table.

**What's deliberately left out.** Database and Active Directory
accounts share the exact same event types and the same "Service
Account" target type; they are classified out (and counted in a note
under the tiles) rather than mixed in or silently dropped. An account
id with no recognisable family marker is likewise excluded and counted,
never guessed into a type. `sync_status` and the last password change
are shown as **informational** text under the account, not as a
finding — a freshly registered SaaS account can legitimately sit
`NOT_SYNCED` (see [api-notes.md](api-notes.md)).

Clicking an account opens the same per-resource **history panel** the
Resources tab uses — every archived event where that account is a
target, with the date range, fuzzy filters, truncation notice and
export the generic reports have. **Export CSV / MD** covers the
currently filtered rows (with a Type column, so a SaaS-only or Okta-only
file is one filter away), and **Refresh OPA scan** runs a full OPA
scan (the same as in the Access Explorer; it can take a while on a large
tenant, and it reads OPA, not Okta or the System Log) and shows its
progress here. A scan that could not read some projects' account lists
is flagged "Incomplete roster"; exports say which scan they come from. An account created or deleted since the last scan appears after
the next refresh; the data is as old as the scan and the last sync, and
the page says how old.

Requires a completed compliance sync for the active environment — this
report is sourced from the archive (no live, 90-day Okta fallback like
the Secrets report's pre-sync path) — and a stored OPA scan; until then
the tab says so and points at **Sync now** or **Start OPA scan**. It
needs neither the OPA credentials nor an Okta API token to open.

**Cost and freshness.** Loading the tab walks every resource group and
project (one call per project per account type) and then reads the
archive, so a tenant with hundreds of projects will take a while — the
tab says so while loading. The result is kept until you press
**Refresh** or a global sync completes; switching environments loads
that environment's own report. First start after upgrading to v5.40.0
builds two new archive indexes (a one-off few seconds on a large
archive) that keep the per-account rotation reads fast.

### Okta apps and policies

Added in 5.61.0. Like the Okta Admins report, this is read from **stored snapshots** of Okta, never from a live call, so "as of the audit date"
and "now" are the same screen. The **Okta apps & policies** item in the Evidence group of the sidebar, after AD account changes.

Each refresh (or **Read Okta now** on the page) reads, read-only, Okta's policies (`GET /api/v1/policies?type=...` for each type, and each policy's
`/rules` and, for app sign-in policies, `/mappings`), device assurance policies, apps (`/api/v1/apps`, with each app's `/groups` and `/users`),
devices (`/api/v1/devices?expand=user`), and the groups and users those apps and policies name, and stores four sealed snapshots. The page has:

**How often, and what is kept.** The scheduled read is at most once a day (a refresh within 23 hours of the last read skips it), and a part is
stored again only when its content has changed since the last stored copy, so a quiet org adds almost nothing. **Read Okta now** reads at once
(and also stores only what changed). The apps and policies step runs last in the Okta part of a refresh and has its own time (20 minutes, and never more than
what the Okta part has left minus 3 minutes): if it runs out, it stops, keeps what it already stored, and the other Okta captures of that refresh are not affected. (A manual **Read Okta now** holds the environment's capture slot for up to the same 20 minutes; a scheduled refresh that starts meanwhile waits for it, and its earlier captures then get the time that is left. The step also keeps a margin of 3 minutes before the Okta part's own deadline.)
Each part of the page shows when it was captured and when Okta was last read, says so when the parts are far apart, and says plainly when the latest read of a part failed or ran out of time and the part shown is an older good read. Every read that found nothing new is recorded in the Audit Log (`okta_snapshot.verified_unchanged`: the part, the stored copy and its hash). These copies are evidence and are never pruned by retention; on a
very large org a changed capture is tens of megabytes (a new copy of about 43 MB is stored on a day when something changed, which on a large org whose memberships change daily means about one a day, roughly 16 GB a year, and nothing is stored on a day without changes; if that is more than you want, turn the capture off, see below) (measured, for the size of one copy: about 43 MB, about 9,100 Okta calls and about 36 seconds without network delay, for 100,000 users, 800 apps, 3,000 groups and 20,000 devices; the page's model then takes about 245 MB of server memory). **To turn it off:** Settings, the environment's sync settings, untick **Okta apps &
policies capture** (since 5.62.0 **Okta apps, policies and groups capture**; it is on by default). Off means nothing is read and nothing new is stored; what is stored stays and can still be viewed. The setting
is kept in a small file beside the archive (`okta-apps-policies-capture.json`, which also holds when Okta was last read); it needs no database change, and an upgrade, a deploy and a migration to the server layout all carry it over. A missing file means on; a file that exists but cannot be read keeps the capture off until it is fixed.

- **Policies**, by kind: **global session**, **app sign-in**, **Okta account management**, **MFA (authenticator enrollment)**, password,
  profile enrollment and the rest. Each shows its rules (who it names, network, access, factor, re-authentication, session lengths), the
  apps it applies to, and any device condition with the number of devices that meet it. Okta's account management policy is an app
  sign-in-type policy that Okta does not map to an app (it applies to every user's own account actions), and the page says so.
- **Apps** with the sign-in policy each uses, the groups assigned, and the users assigned directly or through groups.
- **Groups**: every group in the org (up to 5,000 are listed, with their name, type and description), marked as named or not named by an app or policy, with the apps they are assigned to and the policies that name them. Members are read for up to 1,000 of the groups an app or policy names (as in earlier 5.61.0 work), and then for up to 500 more of the other groups, by name; Okta's Everyone group is never read, and a group whose members were not read (past those limits, or because the step ran out of time) is listed as "not read", never as empty, and the match of a person to it is "unknown" rather than "no". A group an app or policy names that is not in the list (deleted) shows as "no longer exists".
- **Devices** from Okta's device inventory, with their platform, whether they are registered and managed, and their users.
- **Review**: candidates, not findings (an active app without a sign-in policy, users assigned straight to an app, a rule that allows one
  factor from anywhere, a rule that excludes people, a policy no listed app uses, a group or user that no longer exists).
- **Links**: choose a user, group, app, policy or device and follow what it is connected to, step by step. Users link to groups, apps
  (directly or through a group), those apps' sign-in policies and the rules whose people condition names them, the policies that name their
  groups, and their devices; devices link back to users, groups, apps and the rules whose device condition they satisfy.

The links are the configuration as Okta states it. They are **not** a simulation of Okta's policy evaluation: a rule shown for a user means its
people condition names the user or one of the user's groups; network zones, device state, risk and time are not evaluated, and for a device
assurance policy only the platform is matched. A group or app larger than the capture limit (5,000 members read per group; the first 1,200 assignments read per app, of which up to 1,000
direct ones are kept and only the first 100 of those keep a login, e-mail address and name, the rest an id and a status, and the page says how many are "more not shown by name")
is marked partial and the person-to-rule match then says "unknown" rather than "no". Okta's Everyone group is never read. The Okta admin role the token needs is not
verified: it must be able to view policies, applications, groups, users and devices (a read-only administrator can; a custom role with just those permissions
may). The token needs to read policies, apps, groups, users and devices (OAuth scopes `okta.policies.read`, `okta.apps.read`, `okta.groups.read`, `okta.users.read`,
`okta.devices.read`, `okta.deviceAssurance.read`); a refusal is recorded and shown instead of an empty list.

### Change history (5.65.0, policies and apps)

What an Okta policy or app looked like before, what changed and when. It is read from the **sealed daily snapshots** the tool already keeps, so it adds no Okta calls and no new Okta permissions.

**What it is, and what it is not.** A version is what the tool saw at a read. A change made and undone between two reads leaves no version (the System Log events for the window are listed instead). Each change says "seen between A and B": B is the sealed time of the snapshot that first showed it, and A is the last read that still showed the old state. A comes from the tool's own log of reads when there is one (not sealed) and otherwise from the previous sealed snapshot; the evidence block of a version names which. The page never says who changed a field. It lists the System Log events found for that object in the window and says "No event found in OCW's archive" with the reason when there are none.

**It is an index, not a second copy.** The history store holds which object changed, in which sealed snapshot, and a summary of field names and counts. It stores no values. When you open a diff or export one, the values are read from the two sealed items after each is checked against its sealed hash; an item that does not match shows "This evidence does not match its sealed hash" and no values. The sealed snapshots are the evidence. The index can be deleted and rebuilt at any time (**Rebuild history**).

**What counts as a change.** Policies (with their rules and the apps they apply to), device assurance policies, and apps (with their group and direct-user assignments). Not a change: Okta's own "last updated" time, the order of an id list, the numbering of rule priorities (a rule inserted at position 2 is one change, not a change to every later rule), a direct user's name. A read that failed, was refused, timed out, was cut short or capped never marks anything as removed. A part that could not be read (rules, app mappings, an app's assignment lists when Okta's list for the app was cut short) is "not fully read", never "removed"; when it is read in full again the change shown is the net change since the last full read. An app whose assignment lists are cut short (a very large app) shows its group and direct-user changes as "not fully read" until a full read.

**Page views and counts.** A page view reads only what it shows; the counts of objects and versions are on the Settings card (the status route), not on every page. The status route is not written to the audit log (it returns counts and state only and is polled while history is being built); every feed, object and diff read and every export is.

**Versions kept.** Sync settings, Change history: the number of states kept per object, 2 to 100, default 5. The first-recorded state counts, so at 5 an object lists its last 4 changes and says "older versions pruned: n". Pruning removes index rows only; the sealed snapshots and the evidence chain are untouched. Lowering the number prunes in the background; raising it brings older states back only after **Rebuild history** (the page says so).

**When it runs.** As its own step after a refresh or a manual read, and from the scheduler as a catch-up, never inside the Okta read. A run is limited to two minutes, checked between batches, so one very large batch can run a little past it; it continues next time; a failure is recorded with a retry time and never fails a refresh. After an upgrade the history is built from the snapshots already stored (the page says "History is being built" until it has caught up).

**Events.** The System Log events for changes to policies, rules, apps and the groups assigned to apps are kept in full (sealed, never pruned) even when the archive keeps only the compliance event types. Per-user app assignment events are not (one per assigned user). Events from before an upgrade are marked as kept and sealed at once.

**Which events belong to a change (5.67.0).** A change's window is from the previous read up to, not including, the read that saw it. An event inside the window is counted for that change; the count in the Versions list and in the feed is that count only. Okta's event time and OCW's read time can differ, so the object page also lists events up to 5 minutes before or after the window, labelled "Just before this window" or "Just after this window", and not in the count. An event in that margin that lies inside another change's window of the same object is labelled "Probably belongs to v<n>" and is counted for that change only, so one event is never counted for two changes. In the JSON export, `events` holds a change's own events only (each with `position` `in_window`), and `events_nearby` holds the ones just before or after the window (`margin_before`, `margin_after`) with `belongs_to` when another change's window holds them; per version it also gives `events_total` (window only), `events_margin_total` and `events_elsewhere_total`.

**When the System Log has not been read that far (5.67.0).** OCW records the newest event it has seen and, after each finished System Log pass, the time that pass read up to (a few minutes before it finished); a window is judged against the later of the two. A window that ends after that time shows "Not read yet" with the time in your own zone, and one that starts before it and ends after it shows "Partly read" (with counts marked "so far"). A window the log has not reached that still holds stored events (a pass that stopped early, a re-read, an import) also shows "Partly read", and every count for a window that was not fully read, including one with no record of a read, is marked "so far" on the card, the version list, the feed, the CSV and the JSON; "No event found" appears only for a window the log was read through, and a server with no recorded System Log read says "OCW has no record of reading the System Log for this window." The page offers "Sync the System Log now", which reads the log only (the "Read Okta now" button reads policies and apps). The evidence card and the JSON export carry the same flag per version (`system_log_coverage`: `read`, `partial`, `not_read` or `unknown`, with `read_until`).

**Exports.** CSV of the filtered feed (up to 5,000 rows; times in UTC, ISO 8601) and JSON for one object: for every version the sealed snapshot, item, hashes, snapshot hash, sealed record, both window bounds and the diff computed at export time, with a header line saying the file is an index into the sealed snapshots. Exports and every page read are written to the audit log.

**Rolling back.** Safe: an older version ignores the tables and the next run of this one catches up. Events of the new types that arrive while the older version runs are not archived in "curated" scope, so a change in that period may show "No event found in OCW's archive" without a reason that names the rollback.

**Names for users and groups (5.69.0).** Where a change names an Okta user or group by id (a rule's people condition, a group or direct user of an app), the diff shows the display name and login next to the id, from OCW's own stored snapshots only (no call to Okta, never the e-mail address). A user Okta has deactivated shows "Deactivated in Okta (as of <snapshot date>)". A user or group Okta no longer has shows the details an older snapshot held and "Not in Okta on <first snapshot that shows it gone> (last seen <date>). Details from <date>.": only dates the snapshots show are used. An id no stored snapshot ever held stays an id with "User not in OCW's stored data" (or "Group …") and a pointer to look it up in the Okta Admin Console. The JSON export carries the same names (`people`, and the app `names` it used to leave out) with the date of each; a name can be older than the version it appears in.

### Okta Admins report and cross-checks

Added in 5.50.0. Both are read from **stored snapshots** of Okta (see "Configuration snapshots" below),
never from a live call, so "as of the audit date" and "now" are the same screen.

**Okta Admins** (the **Okta Admins** item in the Evidence group of the sidebar, after Service Accounts) lists who holds an administrator role in Okta, from
`GET /api/v1/iam/assignees/users` and each user's `GET /api/v1/users/{id}/roles`, with:

- the role and, for the scoped standard roles, its group or app targets
  (`/roles/{id}/targets/groups` and `/targets/catalog/apps`); custom roles with their permission names and the
  resource set they are bound to; the custom roles and resource sets defined in the org;
- standing versus **time-bound** access, from Okta's governance grants where the org uses them (an org without
  the feature answers E0000015 and the report says every assignment is standing);
- the `user.account.privilege.grant` and `.revoke` events the archive holds for the person, or "before the
  archive began", or "no privilege event in the archive". Revoke events are archived only with the "all events"
  ingestion scope;
- a status between snapshots: **active** (in this snapshot), **removed** (in the previous one, not in this
  one, with the dates between which it happened) or **unknown** (a privilege event names someone who is in no
  snapshot);
- **separation of duties**: Okta admins who also hold an OPA admin role (`pam_admin`, `resource_admin`,
  `delegated_resource_admin`, any role ending in `admin`, or membership of a resource group's delegated admin
  group), matched by login or e-mail. This needs a stored OPA scan (select **Refresh** on the Overview, or **Sync now** in the footer);
  until then the report says separation of duties is unknown.

It lists users with a **direct** role assignment. Roles held only through a group, and OAuth service apps with
roles, are not listed yet. The **As of** picker lists the dates there is a snapshot for; **Capture now** reads Okta
and stores a new one (a capture is also taken by each scheduled refresh, at most every six hours, and by every manual refresh); the history panel lists
every capture (a refused one is recorded too), compares any two, and exports one as JSON with its hashes. CSV and
Markdown exports carry the snapshot id and sha256 they were built from, and each export is recorded in the audit
log. If the token cannot read role assignments the report shows the refusal message instead of an empty list.

**Cross-checks** (Compliance Reports > Cross-checks), check **C1**: every OPA user, and every Okta service account
by its Okta user id, is looked up in Okta (`GET /api/v1/users/{id|login}`, read-only, bounded to 5,000 principals).
Those whose Okta user is **deprovisioned or suspended**, or **not found**, are listed with their OPA roles as
candidates for review, never as findings. OPA-native service users have no Okta identity and are not looked up.
The Access Explorer Users view marks the same people. The lookup is part of every refresh; it can also be run from the card (it needs a stored OPA scan).

**Configuration snapshots.** Each capture is stored as one row per object and sealed into the archive's
hash chain (one manifest per snapshot; its sealed entries are the objects' hashes). The deep integrity check
re-reads and re-hashes them, so an edited, added or removed object, or a removed snapshot, is detected; deleting
an environment's archive removes its snapshots; retention never prunes them. The same threat model as the archived
log applies (see the integrity check's description).

### Overview

The **Overview** (the first sidebar item, home page for administrators; archive viewers with View archive and Live read see the counts too, never the lists of names). The sources strip shows when each source was read and the **Refresh** split button runs the OPA scan, the Okta scan and the System Log sync as one job, with a progress card that shows each part's state and, for a part that failed, the reason and **Retry this part**. Everything on it is counts read from stored snapshots and the archive, stamped with its time and source; people are behind a click (drawer, audited). `GET /api/overview` returns, per block, either its numbers or its
state (`never_captured`, `refused`, `not_loaded`...): Okta admin role holders, OPA privileged users, separation-of-duties
overlaps, C1 counts, OPA service accounts, archive coverage and chain status, weekly privilege grant and revoke counts,
snapshot dates, the **inventory** (daily counts per series with first-seen date and 7- and 30-day change) and the
weekly **sign-in and MFA** figures. `GET /api/overview/privileged` returns the people behind the privileged figures; it
is admin-only and every read is audited. Neither is reachable through an additional login gate.

**Evidence over time (5.57.0).** Below the three charts, the Overview shows an *audit coverage ring* for the last 90 UTC days (days
with events, days with none and gap days, each as a fraction such as "84 of 90", with a legend table; for people who may run the
evidence coverage check) and a *refresh history* of the last 30 refreshes (bar height is the duration; colour and an icon give the
outcome; arrow keys move through the bars). `GET /api/overview` carries the history as `trends.refresh_history` (oldest first;
`started_at`, `seconds`, `outcome`, `trigger`; no names). A new install with no environment, and an environment whose first steps are not
done, shows a three-step **setup checklist** (connect an environment, run the first refresh, set the refresh schedule); the card can be
closed and that is remembered in the browser.

**Events heat map (5.58.0).** Under "Evidence over time" the Overview draws a 7 by 24 grid of archived evidence events by weekday and hour
for the last 13 weeks, in the viewer's time zone (named on the card; a daylight-saving change lands in the right local hour). The heat map
is built on your server from the events it imports: `heat_rollup.py` keeps one count per environment and UTC hour in two small tables
(`heat_hour_counts`, `heat_rollup_state`) and adds to them in the same transaction that writes new events to the archive (System Log syncs
and CSV imports). After upgrading, the server fills the counts in from the existing archive in the background, using its own capture-job
runner (the scheduler starts it; a refresh also finishes it): chunks of rows, each its own transaction, resumable, one build per
environment at a time, with `heat_map.build_*` entries in the Audit Log; until then the card says "Building history…" with a percentage.
Support: `python heat_rollup.py status | build <environment-id> | rebuild <environment-id>`. `GET /api/overview?tz=<IANA name>` carries
`trends.heat_map` (counts only; same permissions as the rest of the Overview). Only evidence events (the kinds the compliance reports use) are counted: retention and the size cap never prune those, so pruning does not change
the counts. Each count set remembers the evidence-chain head it last saw; a start-up that finds a different head (a rollback to an older
version wrote to the archive) rebuilds it in the background. A failed build shows its reason and retry time on the card and backs off
(5 minutes, doubling, at most 6 hours). Active Directory changes per recording are not built yet.

### Command menu, notifications and saved views (5.57.0)

- **Command menu.** Ctrl+K (Cmd+K on a Mac) or the top-bar search field opens a search over the pages and Settings sections you can
  open, the reports of the active environment, other environments you can switch to, and a few actions (Refresh everything, Record
  now, Build an evidence package, Lock now, Check for updates now). What you type is matched in the browser and never sent or stored.
- **Notifications bell (administrators).** Counts refreshes that finished with a failed part, an available update and a Settings
  unlock by another administrator, read from the newest Audit Log entries once a minute while the tab is visible. "Mark all as read"
  is remembered in the browser.
- **Compliance Reports** has criterion tabs (All, CC6, CC7, CC8, with counts) and the **Users list** has status chips (Privileged, Okta
  inactive, Service accounts). Both pages offer **saved views** of the current filters, kept in this browser only (at most 20 per
  page); the filters are also in the address, for example `#/reports/browse?criterion=CC6` or `#/access/users?status=privileged`.
- **Themes.** Light (default), Dark and **Bold** (a deep blue-black with one brand blue), or Match system (Light or Dark only), in
  the account menu.
- Not built: a heat map of events by weekday and hour and per-recording Active Directory change views; reading that data took several
  seconds on a large organisation.

### Audit Log page

Administrators (and the single operator of a local run) see **Audit Log** in the sidebar: every write action
taken in the app, newest first, from `audit_log.jsonl`. Each entry shows the action, the time, the actor, the
client IP and user agent (shown as a dash on entries written before those were captured) and the action's own
fields. The search box filters the entries loaded so far (action, actor, IP, details); **Load more** reads
older ones; **Refresh** reloads. Upgrade activity appears here too (`upgrade.*` and `deploy.*` entries, written
by the update check, the updater and `deploy.sh`), and a failed upgrade's entry carries a button to download
its redacted support bundle (see [Upgrading](upgrading.md#the-support-bundle)). The log is a plain file with no integrity
protection of its own; keep it in your backups ([Hosting](hosting.md#backups-and-restore)).

### Storage encryption (5.69.0)

System health has a Storage section that says whether the storage under the archive is Encrypted, Not encrypted or Can't tell, with the method or the reason and the path-by-path detail. Settings > Storage records a declaration that the platform encrypts it and sets the optional "Require encrypted storage". The first administrator sign-in after an install or upgrade on storage that is not Encrypted asks for an acknowledgement. Evidence package cover sheets have a "Storage of the archive" section. System health also has a Platform support item that warns about 3 months before the operating system or Python stops getting security fixes. See [Hosting: Storage encryption](hosting.md#storage-encryption-5690) and [Supported platforms](supported-platforms.md).

### Encrypted backups (5.72.0)

OCW makes its own encrypted backups on a schedule, and a restore stages and checks one before anything live is touched. Backups are off after an upgrade until an administrator adds a backup key on the server and turns the schedule on. The first-run steps, the key tools and the lost-key and exposed-key runbooks are in [Hosting: Backups and restore](hosting.md#backups-and-restore); every alert, notice and failure cause is in [Monitoring](monitoring.md); each refusal is in [Troubleshooting](troubleshooting.md#encrypted-backups-5720). Each item below is numbered (B1 to B34) so a later release can be counted against it.

**The backup job**
- **B1.** One encrypted file per backup, `ocw-backup-<UTC time>.tar.gz.age`: the archive (checked by SQLite first), the audit log, the small settings files, the keyring and a filtered settings file, and a manifest with each part's sha256. It is written as `.partial`, read back from disk, and only then renamed.
- **B2.** Encryption goes only to post-quantum hybrid keys (`age1pq1...`) that are in root's key file, valid and checked in the app. Older X25519 and SSH keys are refused with a plain message.
- **B3.** Every finished backup sends a **Backup made** notice (name, size, sha256) to every alert channel, outside the alert caps. The notice is the record of the file; check a file's sha256 against it before opening the file.
- **B4.** A failed scheduled backup is retried up to three more times within 24 hours (1, 3 and 7 hours after the first try), then one alert stays open and becomes Critical after 50 hours without a good backup. It clears itself with "Backups are working again".
- **B5.** Kept backups: "Keep N" counts daily backups (3 to 365). The newest backup of each of the newest N UTC days is kept, and other backups of a day go once they are 24 hours old. A file moved off the server takes no slot and causes no deletion.
- **B6.** Back up now runs from the web up to 3 times per UTC day. The second run warns every channel.
- **B7.** Backups gone from the folder are reported (a Warning when root's delete record names them, Critical when the newest good backup is among them); a folder that cannot be listed is a System health row, never a deletion.

**Settings > Backups** (administrators only, behind the settings unlock)
- **B8.** Backup keys: label, fingerprint, who added it and when, and a state of Waiting for its check, Checked or Not usable.
- **B9.** Add-a-key helper: checks a pasted public key live (post-quantum, not X25519, not SSH, not cut off) and a label of 1 to 60 characters, shows the 8-key limit, and builds the add command and the fingerprint command. It never changes anything on the server.
- **B10.** Possession check of a key: download a check file, open it on your own computer with the private key, type the code (5 tries, 24 hours).
- **B11.** Real-backup check: open a whole recent backup (or a quick check) on your own computer, type the code, and the page records the date. The 180-day reminder counts only whole checks.
- **B12.** Backup folder: shown, with the command that changes it. It is changed on the server only.
- **B13.** Schedule: daily time in UTC, turn on (refused with a reason when no key is checked or backups are paused), turn off (confirmed, every administrator alerted).
- **B14.** Keep N: raise from the page (number above N, at most 365); lowering is a command on the server.
- **B15.** The backups list: time, size, full sha256, how many keys can open it, result and read-back; Delete shows the server command and never deletes from the page.
- **B16.** Back up now, with a busy state and the reason when refused.
- **B17.** Backup made notice: turn on or off per alert channel (turning off asks first and is audited).
- **B18.** Restore-drill record: record the date of a restore drill.
- **B19.** Pause and failure states, each a red note with its cause and one command: key file missing, settings file lost, written by a newer version, folder refused at the last upgrade, upgrade record open to other accounts, folder permission not checked, folder could not be checked, archive part unreadable, encryption library cannot make post-quantum backups, out of space.
- **B20.** Every change on the page asks for a fresh approval (step-up) and writes an audit line.

**Commands on the server** (root, `sudo ocw-updater ...`; each change is typed-confirmed, audited and written to a history file)
- **B21.** `backup-key list` (with `--ack-serial` to acknowledge a rolled-back key file), `backup-key add --file <key.pub> --label <text>` and `backup-key remove <fingerprint>` (with `--stop-backups`).
- **B22.** `backup-destination set <folder>`: names the folder, holds it to the folder rules, and gives the service write access to that one folder (a systemd setting). `backup-key add` does the same for the default folder on a first run.
- **B23.** `backup keep <N>` (lowering asks for `LOWER`) and `backup delete <names>` or `--key <fingerprint>` (asks for `DELETE`).
- **B24.** `check-backup-library`: prints `ok` or why the server cannot make post-quantum backups.
- **B25.** `restore-prepare`: stages a backup into a private folder and checks every file against the manifest before anything live is touched. Forms: `--from-tar - --sha256 <sha256>` (the ssh-pipe one-liner), `<file> --identity-from-tty`, and `--from-pipe`. A mistyped key prints one `refused at identity` line.
- **B26.** `status` shows a "backup state" line (schedule, last ok, last try and its reason, a backup running now).

**Alerts, health and reporting**
- **B27.** System health rows in the Storage section for each backup state, each carrying its own alert, so the page and the alerts agree; a backup folder row in the storage detail.
- **B28.** The bell shows "The last backup failed" until the next good backup.
- **B29.** A restored server raises one Warning on its first start (when the backup was made and its version).
- **B30.** Updater watcher row on System health (readiness older than 49 hours is a Warning, older than 8 days Critical, plus stopped unit and failed last run).
- **B31.** Self-check and alert-loop watchdog, alert queue expiry, and `/healthz?strict=1` (503 while degraded; plain `/healthz` unchanged).
- **B32.** Evidence package cover sheet row "Encrypted backups" and the additive `backup` object in the manifest; never a statement that a backup can be restored.
- **B33.** Settings > Alerting email section is headed "Email".
- **B34.** Backups appear in the command menu search.

**Parity with 5.71.0.** Every item of this file is counted as kept, changed, new, removed or lost, and lost must be 0. For 5.72.0: **kept** is every section of this file above this one (nothing in them was edited); **changed** is System health (backup rows, B27 to B31), Settings > Alerting (B33, the alert redaction order) and the evidence package cover sheet (B32); **new** is B1 to B34; **removed** is four things that are not user features (the test-only switches in the application and the root command line, the direct per-event Warnings that became System health rows, the folder name in one alert and in change rows, the exclusive-box line in the suite recipe); **lost** is 0. The check was a code-and-test comparison (no file deleted, no test deleted, no settings section removed), not a walk of every screen.

### System health, Logs and alerts (5.59.0)

Three pages for administrators, none of which needs the Settings unlock (the unlock is kept in the archive, and these pages have to work
when it cannot be opened). They are described in full in [Monitoring OCW](monitoring.md); finding the cause of a problem is in
[Troubleshooting with the diagnostics bundle](troubleshooting.md).

- **System health** (Admin group). The server's process, archive database, disk, background jobs, Okta and OPA connections, updater,
  clock, runtime, alert channels and last restart, each as OK, Warning, Critical, Unknown or Off with the reading and what to do. Open
  files, memory, connections, disk and database size show a 24-hour trend and, when rising toward a limit, the time left at the current
  rate. "Check now" and "Copy summary" are on the page, and the Overview shows a one-line summary. After an upgrade it shows what changed
  and the result of the 30-minute settle check.
- **Logs** (Monitor group). Filter, search by reference, watch live (2-second checks, stops after 15 minutes) and download a redacted
  copy. Settings > Logging sets the rotation, size, age and level. Viewing and downloading are recorded in the Audit Log.
- **Activity** (Monitor group). A plain-sentence timeline of what the server did and when (starts and stops and why, jobs, upgrades, health
  changes, alerts, settings changes), linked to the Audit Log by reference. It is not evidence. Filter by kind, environment, outcome and
  time; its file keeps 400 days or 20 MB (Settings > Logging).
- **Alerts** (Settings > Alerting). A message to a chat webhook or by e-mail when something is critical, with quiet hours, limits and a
  test button. Off until you save a destination.
- **Error pages and notices.** An error says what happened, whether it is temporary and what to do, with a reference you can search for
  in Logs. A page that is not found, or a server that is having trouble, shows a branded page instead of a bare error. When part of the
  app is failing, a bar under the top bar says so for everyone, and pages that do not need that part keep working.

### Updates page

Administrators see **Updates** in the sidebar. It shows the installed version and the latest stable release the
last check saw (or says the check has not run since this version was installed), the **update check** (off until an
administrator turns it on; **Check now** is limited to once a minute and never installs anything), the upgrade
flow on an install that uses the upgrade layout (**Upgrade now** or **Schedule…**, a confirmation screen, an MFA
approval, live progress, the result, rollback and restore), the upgrade history, the pre-upgrade backups the
updater holds, and **Release signing keys** (the pinned keys, their status and any revocation). All of it is
described in [Upgrading](upgrading.md); key handling is in [SECURITY.md](../SECURITY.md#release-signing-keys).

### Policy assignment (Folder Builder)

Every folder row in the tree editor carries a small access badge
("🔒 2 policies · Admins, DBAs" / "No policy") — greyed out until the
folder has a real OPA ID (from **Load Current Structure**, or from a
completed Preview/Execute; a tree edit clears IDs for safety, since an
edit can shift what a path even refers to). Click a badge to open
**Assign access**:

- **Use existing policy** — pick from every policy scoped to the
  current resource group. Shows the policy's current principals and
  rules, and if your chosen group/role isn't already one of them,
  warns exactly how many *other* rules in that policy would also gain
  access — principals apply to the whole policy in OPA, not per rule,
  so there's no way around this; the warning just makes it visible
  before you commit.
- **Create new policy** — name/description, group and/or workload-role
  picker (multi-select; the `everyone` group is filtered out — OPA
  rejects it as a principal outright), the 8 secret privileges as
  checkboxes (List / Secrets: Create/Update/Delete/Reveal / Folders:
  Create/Update/Delete), and an optional MFA requirement (re-auth
  frequency + ACR values).

Assigning a folder that a policy *already* has a rule for edits that
rule in place rather than adding a duplicate — matched by the rule's
`secret_folder` ID, confirmed live (create → attach-with-different-
privileges → refetch showed one updated rule, not two).

## Data this tool stores locally

The Overview, the Access Explorer, the Okta Admins report and the cross-checks read your OPA team and your Okta org with the
environment's existing credentials (read-only: this download contains no code that writes to either) and store the
result locally, in this app's archive. One **Refresh** (on the Overview, or **Sync now** in the footer) reads the OPA scan, the Okta scan and
the System Log in one job; the daily schedule runs the same job.

| What is stored | Why | How it is removed |
|---|---|---|
| The OPA scan: resource groups, projects, groups and their roles, users (name, e-mail, type, group memberships), security policies with the resources they resolve to, servers, accounts (SaaS, Okta Universal Directory, Active Directory, database), connections, gateways, enrolled clients, Okta-managed devices (display name, platform, manufacturer, model, OS version, serial number, registration date, management state, secure-hardware and disk-encryption flags, authenticator enrolment names and status, and the Okta user ids bound to the device) | the Access Explorer, the Overview and the cross-checks open from the stored scan instead of reading OPA every time, also after a restart | replaced by every successful scan; deleted with the environment |
| Daily OPA access state: one sealed record per user, group and policy (names, e-mails, roles, rule names, privilege types and condition summaries, which resources a policy resolves to), since 5.62.0 also the names of resources, projects and resource groups (in chunks), relationships and assignments, plus counts | evidence of who could reach what on a date, and the Access map | kept until the environment's archive is purged; never pruned |
| Okta group rules (5.62.0): id, name, status, the groups it assigns to, the expression text | the Access map's "a rule assigns to this group" | with the environment's archive |
| Okta group push (5.62.0): the OPA app's push mappings (ids, status, last push, error summary), the names of the Okta groups on both ends, and the id and login of each pushed source group's members (up to 25,000 per group) | the Access map's Okta groups, push status and "in Okta only" | with the environment's archive |
| Okta admins: user id, status, login, e-mail, first and last name, role assignments (role, status, dates, group or app targets, time-bound grants), custom roles and their permission names, resource sets | the Okta Admins report, as of any snapshot date | with the environment's archive (delete the environment with "also delete its archive", or purge an orphaned archive) |
| The Okta status of each OPA user and Okta service account | the lifecycle cross-check | same |
| Okta apps, policies, devices, and the groups and users they name: each app's configuration and assignments (the groups assigned, and for users assigned directly: user id, status and sync state, with login, e-mail and name for the first 100 of an app), each policy with its rules, group names and each member's login, e-mail and name, device display name, platform, model, OS version, registered and managed state and its users (no serial number, UDID, IMEI or MEID) | the Okta apps and policies report, as of any snapshot date | same; sealed in the same chain and never pruned by retention |
| Daily counts (OPA objects, Okta users, groups, apps, policies by type, admin role holders) | the Overview's inventory over time | same; counts only, no names |
| Per person and week: counts of sign-ins and of multi-factor events by factor class | the Overview's sign-in and MFA figures | follows the event retention setting (weeks that ended before the cutoff are deleted at each sync; the all-people totals hold no names and stay), or with the archive |

Never stored: secret values, service-user key secrets, the OPA service key, the Okta token, Okta `credentials` objects, an app's credentials or settings, a user's app profile or app user name, any Okta profile
attribute beyond login, e-mail and name. (The stored scan does include device names and serial numbers, and people's names and e-mails: they
are in the table above.) A scan that contains a credential-shaped value is refused and not stored. The sealed records (the access state, the
Okta admins and the lifecycle status hold names) are part of the same hash chain as the archived log and are never pruned by
retention: they are kept until the environment's archive is purged. A deep integrity check verifies them.

### Where to keep the data

**Keep the data folder on an encrypted disk.** The app does not encrypt the archive (`audit_store.db`, `audit_log.jsonl` and the environment
store): use FileVault, BitLocker or LUKS for the disk the data directory is on. The app sets owner-only permissions on the archive on macOS and
Linux. On Windows the file inherits its folder's permissions, and the app warns (in the log and in About) if the folder is one other users of the
computer can read, such as `C:\Users\Public`, `C:\ProgramData`, the root of a drive or a network share; move it with `OPA_DATA_DIR`.

### Which Okta role the token needs

The Okta Admins report calls Okta's role-assignment APIs, which Okta
only answers for a token whose admin can view roles and admin assignments: **Super Administrator** (a smaller custom role that can read admin roles has not been confirmed). Organization Administrator and Read-only Administrator tokens are refused (Okta
error E0000006). When Okta refuses, the report says: "Your Okta token cannot read admin role assignments;
this report needs a token whose admin can view roles and admin assignments (for example a custom admin role
with that permission, or Super Administrator). If this environment signs in with an OIDC app instead, the app needs the Super Administrator role in
Okta for this report; while the app is granted read scopes only, it still cannot change anything." and every other screen keeps working. The cross-check needs a
token whose admin can read users; the System Log archive needs log read access, as before. The app does not
test the token's permissions up front: each screen says what it could not read.
