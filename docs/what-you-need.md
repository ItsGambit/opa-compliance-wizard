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
each environment can choose it in Settings, Environments, "How the tool signs in to Okta". An app is limited by the **scopes** it is granted, not by
the role of the person who made it, so it can read what you want and still be unable to change anything.

Do it in this order, because the test needs the app to exist, hold the key and have its scopes. A Super Administrator does the scope step (Okta's documentation says only a Super Administrator can grant scopes to an app). The Admin Console's menu names below are from the project's own walk-through and Okta's service-app guide; they can differ a little between Okta releases, and the steps marked *check* were not verified by the project in the Console.

**Part 1: in the tool (make the key).**
1. Settings, Environments, open the environment, **How the tool signs in to Okta: OIDC app**. Save the environment (the key belongs to it). You do not have the Client ID yet: save with the Okta URL and come back after Part 2 step 1.
2. **Create a key.** The tool makes the key itself and keeps the private half; you only ever see the public half. Press **Copy public key** and keep it ready.

**Part 2: in the Okta Admin Console.**
1. **Applications, Applications, Create App Integration, API Services, Next.** Name it (for example "OPA Compliance Wizard, read only"), **Save**. Copy the app's **Client ID** from its General tab.
2. General tab, **Client Credentials, Edit.** Set **Client authentication** to **Public key / Private key** (a new app starts with Client secret, and without this change there is no Add key button), **Save.**
3. In the same place, **Add key** (Public keys) and paste the **whole public key you copied (the JSON, including `"kid"`)**: Okta picks the key by that id, and a key without it, or with another id, is refused with "the key in Okta does not match". Save.
4. General Settings, Edit: *check* that **Require Demonstrating Proof of Possession (DPoP) header in token requests** is **not** ticked (the tool does not use DPoP and says so if Okta requires it; whether the Console ticks it by default was not checked). Save if you changed it.
5. **Okta API Scopes** tab: **Grant** each of these read scopes (a scope the app lacks is not an error: Okta leaves it out and the feature that needs it says "Missing scope"): `okta.logs.read`, `okta.users.read`, `okta.groups.read`, `okta.apps.read`, `okta.policies.read`, `okta.devices.read`, `okta.deviceAssurance.read`, `okta.roles.read`, `okta.authenticators.read`, and, optionally, `okta.appGrants.read` (so the tool can check the app's own grants).
   **Never grant a scope ending in `.manage`.** The tool never asks for one, and refuses to run while the app has been granted one.
6. **Admin roles** tab, **Edit assignments**, **Role: Read-only Administrator**, **Save changes.** It reads everything except the group push mappings and the admin role assignments; those two features then say they need the Super Administrator role and the rest keeps working. **Super Administrator** reads everything; the scopes, not the role, still stop any change (tested: a write was refused while the app held Super Administrator and read scopes only), but see the trade-off below. An app that has been granted a `.manage` scope and holds a role allowed to make that change could make it.

**Part 3: back in the tool.** Paste the **Client ID** (Settings, Environments, the environment, Client ID), save, then **Test the new key**. When the answer says it is ready, **Use the new key.** (To change the key later, do the same: create, add it in Okta, test, use, then delete the old public key in Okta.)

**Say this plainly to whoever approves it.** The tool never requests a write scope. Super Administrator lets the tool read everything; if the key ever leaked, it could use any scope granted to the app, so grant read scopes only. Whether the *key* could be used to write depends on what the app
has been granted in Okta: a key that leaks can ask for any scope the app holds. So keep the app to the read scopes above. The tool reads the app's own
grants (needs `okta.appGrants.read`, which Okta let a Super Administrator app read and refused to a Read-only Administrator app; other roles were not tested) in the connection test and once a day, and refuses to run if it
sees a write scope. With Read-only Administrator it cannot read them and says "Could not check this app's granted scopes (its role cannot read them).
Make sure it has only read scopes." That is a warning, not an error. Okta's organisation setting **"Public client app admins"** is documented to assign the Super
Administrator role to an app automatically once scopes are granted; this has not been tested here, so check the app's roles after you grant the scopes: if Okta gave the app Super Administrator automatically and you want Read-only Administrator, remove it under Admin roles.

Good to know:
- **Shared environments.** People an environment is shared with act through the server with the environment's credential, exactly as with a token. They
  never see the key, and only the environment's owner or an administrator can change the sign-in or make a key.
- **Each token is an Okta System Log event.** The tool gets a new token about once an hour while it is in use, so the System Log shows a matching event.
- **The key does not expire.** An API token stops working after 30 days of no use; a key does not. The panel shows the key's age and reminds you after a
  year. A restore on a new server, or a lost credential store, needs a new key. On a server the keyring file and its unlock password are the key: back
  them up separately. Deleting the environment in the tool does not remove the app or its public key in Okta: remove them there too.
- **If Okta refuses the sign-in** the tool does not fall back to a stored API token. It says what failed, and "Test the Okta connection" shows each
  feature's result.
- **Changes in Okta** (the Folder Builder add-on) still need an API token: the OIDC app is read-only.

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
