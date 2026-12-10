# What to get before you start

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

**What the tool does with them.** The sync and the reports only **read**: the download contains no code that creates, changes or
deletes anything in OPA or Okta. Give it the narrowest access your administrators can. Folder Builder, which does create and delete
things, is a separate add-on that you install only if you want it; it uses a credential of its own (once you set it up), so you do not ask for write access
now. See [The Folder Builder add-on](folder-builder-addon.md).

## If you do not know who your administrators are

Ask your IT help desk: "Who administers Okta, and who administers Okta Privileged Access?" In a small company it is often the same
person or team.

## A message you can send

Copy each message, paste it into an email or a chat to the right person, and send it.

To the OPA administrator:

> Please create an OPA **service user** for the OPA Compliance Wizard (Directory → Users → Service Users tab), create an API key for
> it, and send me the key ID and key secret, plus our OPA base domain and team name. It only needs to read our OPA setup (resource
> groups, projects, users, groups, policies). It has been tested with a service user in a group that holds the `pam_admin` role.

To the Okta administrator:

> Please create an Okta API token (Security → API → Tokens → Create token) for the OPA Compliance Wizard, and send me the token and our
> Okta URL. It should be created by a dedicated admin account, not a person, so it keeps working when people change jobs. The account
> needs to read the System Log, users and groups.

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
tool can see is limited by what that user may do in OPA. The minimum OPA role has not been documented by the project: reports and
the folder tools were tested with a group holding `pam_admin`; each screen says what it could not read.

**The Okta API token.** The token's name does not matter. It has the permissions of the admin who creates it and stops working if
it is not used for 30 days or if that admin is deactivated, so use a dedicated account. The account must be able to read the System Log,
users and groups. The Okta Admins report also needs a Super Administrator or a custom role with `okta.iam.read`
([which Okta role the token needs](features.md#which-okta-role-the-token-needs)). The Okta apps & policies report also reads policies, apps and devices, so the account
needs to be able to view those too (a read-only administrator can). The project has not documented a minimum built-in role. If the token cannot read
policies, the refresh shows that line as "refused" and the rest of the refresh is not affected; you can also turn that capture off in the
environment's sync settings.

**The team name** appears in OPA's API addresses as `/v1/teams/<team>/...`, and the **base domain** is the host of the address
people sign in to OPA at.
