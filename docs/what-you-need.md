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
| **Okta API token** (the simpler way) or an **Okta OIDC app** (read-only by scope) | Okta administrator | a token is one long string shown only once; the app is a Client ID (see [the OIDC app](#the-okta-oidc-app-read-only-by-scope)) |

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

## The Okta OIDC app (read-only by scope)

The API token stays the simpler way and needs nothing below. If you would rather the tool sign in to Okta with an **OIDC app** (an "API Services" app),
each environment can choose it in Settings, Environments, "How the tool signs in to Okta". An app is limited twice: by the **scopes** it is granted and by
the admin role given to the app itself (not by the role of the person who made it). Granted read scopes only, it can read what its role allows and
cannot change anything.

Do it in this order, because the test needs the app to exist, hold the key and have its scopes. A Super Administrator does the scope step (Okta's documentation says only a Super Administrator can grant scopes to an app; the project did not test that). **Every Admin Console step below is marked *check*: the project's live test of the app used Okta's API, not the Console, so these menu names come from Okta's service-app guide and from the design review's walk-through, were not verified in the Console, and can differ between Okta releases. Follow Okta's own service-app guide if a screen differs.**

**Part 1: in the tool (make the key).**
1. Settings, Environments, open the environment, **How the tool signs in to Okta: OIDC app**. Save the environment (the key belongs to it). You do not have the Client ID yet: save with the Okta URL and come back after Part 2 step 1.
2. **Create a key.** The tool makes the key itself and keeps the private half; you only ever see the public half. Press **Copy public key** and keep it ready.

**Part 2: in the Okta Admin Console.**
1. *Check:* **Applications, Applications, Create App Integration, API Services, Next.** Name it (for example "OPA Compliance Wizard, read only"), **Save**. Copy the app's **Client ID** from its General tab.
2. *Check:* General tab, **Client Credentials, Edit.** Okta's documentation says the only client authentication a service app supports is a private key (`private_key_jwt`); if the Console shows a choice such as Client secret or Public key / Private key, choose **Public key / Private key**. Save. (If there is no place to add a public key, this is the step to look at.)
3. *Check:* in the same place, **Add key** (Public keys) and paste the **whole public key you copied (the JSON, including `"kid"`)**. The project's live test found that Okta picks the key by that `kid` (an assertion with another `kid` was refused). Whether the Console keeps the `kid` when you paste was **not tested**: after saving, check that the key listed in Okta shows the same key id as the tool's panel. Save.
4. *Check:* General Settings, Edit: **Require Demonstrating Proof of Possession (DPoP) header in token requests** must **not** be ticked (the tool does not use DPoP; an app created through the API had it off, the Console's default was not checked). Save if you changed it.
5. *Check:* **Okta API Scopes** tab: **Grant** each of these read scopes (a scope the app lacks is not an error: Okta leaves it out and the feature that needs it says "Missing scope"): `okta.logs.read`, `okta.users.read`, `okta.groups.read`, `okta.apps.read`, `okta.policies.read`, `okta.devices.read`, `okta.deviceAssurance.read`, `okta.roles.read`, `okta.authenticators.read`, and, optionally, `okta.appGrants.read` (so the tool can check the app's own grants).
   **Never grant a scope ending in `.manage`.** The tool never asks for one. It can see the app's grants only when the app holds the Super Administrator role; then it refuses to run while the app holds any scope outside the list above. With Read-only Administrator it cannot see them, so this is yours to check.
6. *Check:* **Admin roles** tab, **Edit assignments**, **Role: Read-only Administrator**, **Save changes.** It reads everything except the group push mappings and the admin role assignments; those two features then say they need the Super Administrator role and the rest keeps working. **Super Administrator** reads everything; the read scopes, not the role, stop any change (tested: one write, a group update, was refused while the app held Super Administrator and read scopes only), but see the trade-off below. An app that has been granted a `.manage` scope and holds a role allowed to make that change could make it.

**Part 3: back in the tool.** Paste the **Client ID** (Settings, Environments, the environment, Client ID), save, then **Test the new key**. When the answer says it is ready, **Use the new key.** (To change the key later, do the same: create, add it in Okta, test, use, then delete the old public key in Okta.)

**Say this plainly to whoever approves it.** The tool never requests a write scope and sends only reads. That is a property of the tool. What the
**key** can do is decided in Okta, by the scopes granted to the app and the role given to it. Anyone who gets the key can use it from any
network, without the tool, until its public key is removed in Okta. The key does not expire.

| The app's role | Scopes granted | What a leaked key can do | How we know |
|---|---|---|---|
| Read-only Administrator | the read scopes above | Read users, groups, applications, policies, devices, authenticators and the System Log. Not group push mappings or admin role assignments. No changes. | Reads: tested. "No changes" was not tested with this role; it follows from the test below and from the role. |
| Super Administrator | the read scopes above | Read all of that, plus admin roles, resource sets and group push mappings. No changes. | Tested: every read worked, and one write (a group update) was refused. Other writes were not tried. |
| Any role that can make changes | a `.manage` scope as well | Make the changes that scope and role allow. With Super Administrator that can mean control of your Okta. | Okta's documented model. Not tested. |

So grant read scopes only, and choose the role by how much a leaked key should be able to read. The tool checks the app's own grants in the
connection test, and at most once a day when it renews its sign-in. That check needs `okta.appGrants.read` and a role that can read app grants:
Okta allowed it for a Super Administrator app and refused it for a Read-only Administrator app (other roles were not tested). When it can read
them, it refuses to run while the app holds any scope outside the list above. When it cannot, the connection test says "Could not check this
app's granted scopes (its role cannot read them). Make sure it has only read scopes." That is a warning, not an error, and nothing checks the
grants for you after that. The check finds a wrong setup. It does not protect a key that has already leaked.

Okta's organisation setting **"Public client app admins"** is documented to give an app the Super Administrator role automatically once scopes
are granted. This was not tested here, so check the app's roles after you grant the scopes. If Okta gave the app Super Administrator and you want
Read-only Administrator, remove it under Admin roles.

**If the key may have leaked.** In Okta, remove the app's public key (or deactivate the app) first. Then create a new key in the tool, add it,
test it and use it. Check the Okta System Log for sign-ins by the app that the tool did not make. A token already issued can last up to an hour;
whether removing the key ends it sooner was not checked.

Good to know:
- **Shared environments.** People an environment is shared with act through the server with the environment's credential, exactly as with a token.
  They never see the key, and only the environment's owner or an administrator can change the sign-in or make a key. Sharing an environment
  shares what its credential can read, through the tool's screens and exports, whatever the person's own role in Okta is.
- **Sign-ins in the Okta System Log.** The tool gets a new token about once an hour while it is in use. Okta is expected to record each one in the
  System Log; the project has not checked this.
- **The key does not expire, and only Okta can revoke it.** An API token stops working after 30 days of no use; a key does not. The panel shows the
  key's age and reminds you after a year. When you change the key, the old one keeps working until you delete its public key in Okta: the tool
  cannot do that for you. Deleting the environment in the tool does not remove the app or its public key in Okta either: remove them there too.
- **Where the key is.** In the tool's credential store (the operating system's keyring on a computer; the keyring file on a server), with no
  passphrase of its own. On a server the keyring file and its unlock password together are the key: back them up separately, and treat anyone
  with root on the server as able to read it. A restore on a new server, or a lost credential store, needs a new key. Older backups still hold
  older keys: delete an old public key in Okta when you stop using it.
- **A stored API token is kept.** While the OIDC app is chosen the tool does not use the token, but it stays in the credential store and stays
  valid in Okta, and a rollback to a version older than 5.64.0 uses it again. If you chose the OIDC app to stop using the token, revoke the token
  in Okta.
- **The app is not in the tool's own Okta admins report.** That report lists people, not service apps, so it will not show this app even when it
  holds Super Administrator. Review the app's role in Okta.
- **Proxies and private addresses.** The OIDC sign-in and "Test the Okta connection" (both ways of signing in) check the Okta host's own address and
  refuse a private or unresolvable one. Behind an outbound proxy they check the Okta host's address and then go through the proxy as usual; they
  cannot also connect only to the address they checked, so protection against DNS rebinding is not offered behind a proxy. An OIDC environment
  cannot use an Okta URL on a private address. An API token is not affected by either limit.
- **If Okta refuses the sign-in** the tool does not fall back to a stored API token. It says what failed, and "Test the Okta connection" shows each
  feature's result.
- **Changes in Okta** (the Folder Builder add-on) still need an API token: the tool uses the OIDC app only for reads.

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
