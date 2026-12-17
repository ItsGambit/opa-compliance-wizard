# Access Explorer: the Users view and the resource page

Added in 5.70.0. This page explains how to read one person's access in the **Users** view, what the page for a single resource shows, and
what the per-way-in export holds. The other Access Explorer views are described in [features](features.md#access-explorer).

Everything here comes from the stored OPA scan and from the archive. Opening a person, a row or a resource page never calls OPA or Okta. The one
button that reads live data is **Check since last sync**, and it only runs when you press it.

## The Users view

Pick a person in the list on the left. Above the list you see:

- **The person**: name, e-mail, badges (an admin role through a group, a service account, the Okta state) and one line of counts, for example
  "3 groups, 4 policies (3 in effect), 12 named resources". When something could not be read, the line says so in words ("Groups not read",
  "Policies unknown", "Resources unknown"); it never shows 0 for something that was not read. **Groups (n)** opens the list of groups.
- **The scan pill and the activity strip**: the pill at the top of Access Explorer says which environment's scan the access comes from, when it was read
  and whether it is Current or stale. The strip under the person says what last used covers ("Activity read to <time>. From the archive; newer activity
  is not included.") beside the **Check since last sync** button. **Sources and times** holds the detail.
- **Two tabs**: **Access by resource** (with the number of named resources; every resource the person can reach) and **Policies** (every policy that reaches them through their groups, with the
  group, the conditions on its rules and what it gives access to). Policies that are switched off are hidden behind **Show <n> inactive** and are
  marked Not in effect when shown.

### Needs a look

Four toggles above the resource list narrow it to what a reviewer checks first. The count is part of the name.

| Toggle | Shows |
|---|---|
| No MFA or approval | Resources with at least one active way in that lists neither MFA nor an approval |
| Not used up to last sync | Resources with no use found in the archive up to the last sync (this is not the same as never used: newer activity is not in the archive) |
| Not named | Rows the scan could not name, each with the reason |
| Rows not in effect | Resources that only an inactive policy gives |

A toggle with nothing behind it is dimmed and is not a button. While the last-used data loads, or when it could not be read, the last-used toggle
says so ("Loading last-used data…", "Last-used data could not be read") instead of showing a number.

### Reading a row

A row is one resource: its name, the short verbs of what the person can do (List, View, Check out, SSH and so on; the full phrase is the accessible
name), who gives it (the group), when it was last used, and one **conditions** button. The conditions button shows the conditions every active way
in lists, and a warning chip when some active way in has neither MFA nor an approval. When all rows of a section share the same group, last-used
text or verbs, the section says it once in a caption ("All 8 named: Not used up to last sync (163 days)") instead of repeating it.

A row is **selected**, not opened in place:

- At 900 px or wider the details show in a panel beside the list. Focus stays on the list while you move down it; **Go to details** (it appears
  on the selected row when it has focus) moves focus to the panel.
- Narrower than 900 px a row opens a drawer. It holds the same details, with **Back to list**, **Previous row**, **Next row** and **Close**. Esc
  also closes it, and focus returns to the row that opened it.

The details have four parts: **About this access** (what the resource is, the project, the operating system, the owner of an individual account),
**What they can do** with the one-sentence verdict on conditions, **Ways in** (every way the person gets it, as a chain: person, group, policy
with its resource group, rule, and the conditions as that rule lists them), and **Last used**.

### Narrow windows

Below 1120 px the person list collapses to a bar, "<Person> · change person (<n> users)". It opens the full list (search, status chips, saved
views) as a panel. Below 900 px details open in a drawer. The other Access Explorer views keep their own layout.

## Rows that are not a named resource

- **Not named**: a rule or a part of a rule the scan cannot list from OPA's own data. The row says why ("Not listed: …") and what to check. It is
  never a guess: the scan names a selector only when every reading of the questions OPA's documentation leaves open gives the same set.
- **Standing**: a shared-by-name rule whose name matches no account today. It still matches any shared account with that name that is added later.
- **Owner** (individual Active Directory accounts): "Individual account of <person>", "No matched person", "Matched person not in the latest scan",
  "Owner is not in this policy's groups: gives no access", "Owner's groups were not read". An account that gives access to nobody is shown and
  marked, and is left out of counts.

Not-named and standing rows can be selected to read why, but they have no page of their own.

## The page for one resource

Each named resource has an address, `#/access/users/<person id>/resource/<ref>?env=<environment id>`. Open it from **Open in new tab** in the
details, or paste it. The address holds ids only. It never holds a name. A ref is a short code for the kind (`srv`, `sva` for a server account,
`sec`, `fld`, `msa`, `usa`, `okt`, `dba`, `ada`; `r` in front for a resource granted through a relationship) and the resource's id. For a server
account that has a name, and for a shared account without a plain id, the last part is a short code computed from the name.

The page checks, in this order: the environment in the link against your active environment, then your permission, then the person and the
resource. Nothing about the person or the resource is shown, and no model request is made, before the environment matches.

| You see | Because |
|---|---|
| The page: name, kind, project, status, the scan strip, the conditions verdict, every way in side by side, About this access, last used, Previous and Next resource | The link is valid for the active environment and you can read it |
| This link was made in another environment | The link's environment is not your active one. Switch in the environment menu and open it again. The environment is named only if it is in your own list |
| No environment is active | Choose one in the environment menu, then open the link again |
| You do not have access to this page | Your account lacks Access Explorer permission. Nothing from the link is shown and no further request is made |
| There is no stored OPA scan yet | No scan was stored, or the stored one is from an earlier minor release (after an upgrade or a rollback). The page does not start one: open Access Explorer and use **Refresh OPA scan** |
| This person is not in the latest scan | The person is not in the scan of that environment |
| This resource is not in the latest scan | The ref names nothing in the scan. The link holds only an id, so no name is shown |
| <Person> has no access to <resource> in the latest scan | The resource exists, but no policy gives that person a way in |
| This link matches more than one resource | Two resources have the same code. Open the person's list and choose it there |
| Your session has expired | Sign in again; the address stays as it was |

A link without `env`, or with a malformed id, opens the person's list. The footer of the page names the environment, person and resource ids, and
says that opening the link needs your sign-in and Access Explorer permission.

## The per-way-in export

**Export CSV** and **Export Markdown** in the person header export the rows on screen, one row per resource and way in; **Export this resource's
ways in** (in the details and on the page) exports one resource. The file name is `opa-user-access-<person id>-<scan date>`, with `-filtered`
when search or a toggle narrowed the rows and the resource ref added for a single resource. It holds ids, never names. Each export is recorded in the
audit log with the person's id and a row count only.

The file opens with the lines every access export carries (the naming rules version, what is not yet settled, what is assumed, the rules that match
nothing) plus the person, the environment and when the scan was read. Then the **Ways in** table, 12 columns:

| Column | Holds |
|---|---|
| Resource | The resource's name, or the heading of a Not-named row |
| Type | The resource type; "Shared Active Directory account (standing grant)" for a standing row |
| Project | The project, where there is one |
| Status | In effect, Not in effect, Not named, Standing grant or Not found in any project |
| What They Can Do | The actions, in words |
| Via Group | The group or groups that give this way in |
| Policy | The policy |
| Policy Resource Group | The policy's resource group, or "No resource group" |
| Rule | The rule |
| Conditions | The rule's conditions as listed, or "None listed" |
| Label Scope | "Across the team" when the rule matches servers by label in every resource group |
| Notes | The owner of an individual account, why a row is not named, or the standing-row note |

Cells that start with `=`, `+`, `-`, `@` or a tab are written as text, so a spreadsheet never runs them.
