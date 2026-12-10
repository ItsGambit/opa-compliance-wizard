# What to get before you start

> [!IMPORTANT]
> **The tool only reads.** It never creates, changes or deletes anything in Okta or OPA. **For Okta, ask for an API token created by
> a dedicated account with the Read-only Administrator role.** You do not need write access in Okta. Two screens need more; see
> [Notes for the administrators](#notes-for-the-administrators). OPA has no read-only role, so for OPA ask for the role the tool
> was tested with (below).

OPA Compliance Wizard reads from two systems your company already uses: **Okta**, where people sign in, and **Okta Privileged
Access (OPA)**, which guards servers and secrets. To read from them it needs five values. You do not create these yourself: the
administrators of the two systems do. Ask for them first, because waiting for them is the slowest part of the whole install.

Both install guides use the same five values.

| Get this | From | Looks like |
|---|---|---|
| **OPA base domain** | OPA administrator | `yourorg.pam.okta.com` (the address you sign in to OPA at, without `https://`) |
| **OPA team name** | OPA administrator | `yourteam-pam` (the name of your OPA team) |
| **OPA service-user key ID and key secret** | OPA administrator | two long strings of letters and numbers, belonging to a *service user* (an OPA account made for programs); the secret is shown only once |
| **Okta URL** | Okta administrator | `https://yourorg.okta.com` (your normal Okta address: not the one with `-admin` in it) |
| **Okta API token** | Okta administrator | one long string of letters and numbers; shown only once |

## What access the tool needs

The sync and the reports only **read**. The download contains no code that creates, changes or deletes anything in OPA or Okta, and
its connections refuse every request that is not a read. Two requests are not reads, and neither creates anything: the sign-in
step that trades the OPA service key for a short-lived access token, and, on a server, the sign-in gate's OpenID code exchange
with Okta (it trades a sign-in code for tokens).

- **Okta: create the token from a read-only admin.** An Okta API token cannot be limited by itself: it has the permissions of the
  admin who creates it. So create it from a dedicated admin account that holds the Read-only Administrator role. See [the notes for administrators](#notes-for-the-administrators) for
  the two screens that need more.
- **OPA: read-only is not available today.** OPA has no read-only role, so the service user holds a role that could write
  (the tool was tested with `pam_admin`). The tool never uses it to write. Treat its key as a write credential: keep it only in the tool's encrypted store, limit who can reach
  the tool's computer or server, and rotate the key if it is exposed.

Folder Builder, which does create and delete things, is a separate optional add-on. You install it only if you want it, and it uses
a credential of its own. You do not ask for any extra access for it now. See [The Folder Builder add-on](folder-builder-addon.md).

## If you do not know who your administrators are

Ask your IT help desk: "Who administers Okta, and who administers Okta Privileged Access?" In a small company it is often the same
person or team.

## A message you can send

Copy each message, paste it into an email or a chat to the right person, and send it.

To the OPA administrator:

> Please create an OPA **service user** for the OPA Compliance Wizard (Directory → Users → Service Users tab), create an API key for
> it, and send me the key ID and key secret, plus our OPA base domain and team name. It only needs to read our OPA setup (resource
> groups, projects, users, groups, policies) and never changes anything. OPA has no read-only role, so please put the service user
> in a group that holds the `pam_admin` role, which is the role the tool was tested with.

To the Okta administrator:

> Please create an Okta API token (Security → API → Tokens → Create token) for the OPA Compliance Wizard, and send me the token and our
> Okta URL. The tool only reads, so the token should not be able to write. An Okta API token cannot be limited by itself: it has the
> permissions of the admin who creates it. So please create it from a dedicated admin account (not a person, so it keeps working when
> people change jobs) that holds the **Read-only Administrator** role. It needs to read the System Log, users and groups.

> [!WARNING]
> **The key secret and the API token are passwords.** Ask for them to be sent the way your company sends passwords, for example
> through a password manager, and not in a group chat. Do not save them in a document. You will type them into the tool once, and
> it keeps them in an encrypted store.

## When you have them

Check that you have all five, then go to the install guide:

- To try the tool yourself: [Install on your computer](install-computer.md). You type the values into a form in step 3.
- For a team: [Install on a server](install-server.md), which an IT person or server administrator usually does. They need the
  values in its step 6.

## Notes for the administrators

**The OPA service user.** It is an OPA account for programs, made at **Directory → Users → Service Users → Create API Key**. What the
tool can see is limited by what that user may do in OPA. OPA has no read-only or auditor role, and the minimum role has not been
documented by the project. Reports were tested with a group holding `pam_admin`, which can write. The tool only reads with it. Treat
the key as a write credential: keep it only in the tool's encrypted store, limit who can reach the tool's computer or server, and rotate it if it is exposed. Each screen says what it could not read.

**The Okta API token.** An Okta API token cannot be limited by itself. It has the permissions of the admin who creates it, and
it changes if that admin's role changes. It stops working if it is not used for 30 days or if that admin is deactivated. So use a
dedicated account that holds a read-only role. Start with the **Read-only Administrator** role. It can read the System Log, users,
groups, and the policies, apps and devices that the Okta apps & policies report reads. It does not cover two things:

- The **Okta Admins report** needs a Super Administrator token (a smaller custom role that can read admin roles has not been confirmed)
  ([which Okta role the token needs](features.md#which-okta-role-the-token-needs)).
- The **Access map's Okta groups** need group push, which a Read-only Administrator token cannot read. This was tested. The smallest
  role that can read it was not tested.

When the token cannot read something, that screen says what it could not read, and the rest keeps working. If the token cannot read
policies, the refresh shows that line as "refused" and the rest of the refresh is not affected; you can also turn that capture off in the
environment's sync settings. The token's name does not matter. The project has not documented any other role as enough.

**The team name** appears in OPA's API addresses as `/v1/teams/<team>/...`, and the **base domain** is the host of the address
people sign in to OPA at.
