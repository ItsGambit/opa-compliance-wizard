# The Folder Builder add-on

Folder Builder creates OPA vault folders, resource groups, projects and access policies, can change an existing policy, and can create an
Okta group and push it to OPA. It is the only part of OPA Compliance Wizard that creates, changes or deletes anything in OPA or Okta.
Since 5.62.0 it is **not part of the main download**. It is a separate, signed add-on that you install only if you want it.

- **What the main download can do:** read from OPA and Okta, and keep what it read. Its connections to OPA and Okta refuse every
  request that is not a read. The only two that are not reads create nothing in OPA or Okta: the sign-in step that trades the OPA service
  key for a token, and, on a server, the sign-in gate's OpenID code exchange with Okta. A check in every release checks that the download
  contains no code that creates, changes or deletes anything in OPA or Okta.
- **What the add-on adds:** Folder Builder, with its own credential for new setups (see below), a fresh second factor before changes on a server, and its own entries in the
  Audit Log.

This is separation by design and by review. It is not a sandbox: once you turn the add-on on, its code runs inside the same server
process, with the write credential you gave it.

## Who can do what

| Step | Who | Needs |
|---|---|---|
| Install or remove the add-on | Someone with root on the server (or the person who owns the computer) | The command line, on the machine itself |
| Turn it on or off | An administrator, in **Settings > Add-ons** | The Settings unlock, then a fresh second factor |
| Give it a write credential | The environment's owner, or an administrator, in **Settings > Add-ons** | The Folder Builder unlock (a fresh second factor) |
| Create or change anything | A person the environment is shared with, or the owner | The "Write to the OPA tenant / Okta org" permission, and the Folder Builder unlock |

Nothing in the web application can install code. A stolen administrator session cannot add write capability to a read-only install:
the code has to be put on the machine by someone with root there.

## Install on a server

Run these on the server. The add-on must be the **same version** as the installed release; the installer refuses any other.

1. Check what is installed:

   ```bash
   sudo ocw-updater addon status
   ```

2. Install it. This downloads `ocw-addon-folder-builder-<version>.tar.gz` and its signature from the release for the installed version:

   ```bash
   sudo ocw-updater addon install folder-builder
   ```

   Without internet access, bring the two files (the `.tar.gz` and the `.tar.gz.minisig`) next to each other and run:

   ```bash
   sudo ocw-updater addon install folder-builder --from-file /path/to/ocw-addon-folder-builder-<version>.tar.gz
   ```

3. Read what it says. It checks the signature against the keys this server already trusts **before it opens the package**, and then
   unpacks only what an add-on may contain (its Python package and its built interface files) into
   `/opt/opa-compliance-wizard/addons/folder-builder/<version>/`, a folder only root can write. The Audit Log records `addon.installed`
   with the version and the signing key. If anything is wrong, nothing is installed and the Audit Log records `addon.refused` with the reason.

4. In the app, open **Settings > Add-ons** (an administrator, with the Settings unlock). The card says it is installed and off. Select
   **Turn on** and approve with your second factor. The Build group appears in the menu.

5. In the same card, give Folder Builder a **write credential** for the environment (see below).

### The write credential

Reading and writing use different credentials. Reports keep using the environment's reporting credential, which can be as narrow as the
vendors allow. Folder Builder writes with a credential of its own, kept in the operating system's credential store under a different
name, and read only by the add-on. The one exception is below: an environment that used Folder Builder before 5.62.0 and has not been
given a write credential yet.

- **New setups:** Folder Builder does nothing until you enter a write credential: an OPA service-user key for the roles that creating
  folders, projects and policies needs, and an Okta API token if you create Okta groups.
- **Environments that already used Folder Builder before 5.62.0:** they keep working with the one credential they have. The page says
  "same credential as reporting" and recommends splitting. This is decided once, when the add-on is first turned on, from what the Audit
  Log already shows; an environment you create later always needs its own. Saving a write credential ends the sharing for that
  environment for good.
- Credential values are never shown again and never written to the Audit Log (only which fields were saved).

**The least role.** Which OPA role and which Okta custom admin role are enough for core's reads, and for Folder Builder's writes, has
not been documented yet. OPA has no read-only administrator role in the vendor's documentation, and an Okta API token cannot be narrower than the
administrator who made it. This page will say exactly what was tested once that work is done. Until then, give each credential the
narrowest access your administrators can.

### A second factor before every change

On a server, creating, changing or deleting anything in OPA or Okta needs a fresh second factor, and it stays open for **10 minutes**.
It is its own window: it never opens Settings, and the Settings unlock never opens it. Reading, loading a folder tree and **Preview**
need none. The Audit Log marks each change with the approval it was made under. A computer install has no sign-in gate, so it asks for
none and says so on the page.

## Upgrading with the add-on installed

An upgrade carries the add-on along. Before it switches anything, the updater downloads (or takes from the files you bring) the add-on
package for the new version, verifies it with the same keys and rules, checks that the signed release lists it by name and checksum,
and installs it next to the new release.

- If the package for the new version cannot be had, the upgrade stops **with nothing changed** and says what to do. You can retry, or
  remove the add-on first (`sudo ocw-updater addon uninstall folder-builder`) and install it again after.
- A rollback finds the older version's folder where it was left; nothing has to be fetched.
- For an offline upgrade, put `ocw-addon-folder-builder-<new version>.tar.gz` and its `.minisig` in the same folder as the release file
  you give to `sudo ocw-updater stage`.
- The first upgrade to 5.62.0 needs one extra step because the `ocw-updater` command gained `addon`: run
  `sudo server/install.sh --refresh-updater` from the 5.62.0 download first. See [Upgrading](upgrading.md#upgrading-to-5620-folder-builder-is-an-add-on).

## Turn it off, or remove it

- **Off:** **Settings > Add-ons > Turn off** (an administrator, with a second factor). Its routes answer "not found" at once and the
  menu entry goes. The code stays in memory until the service restarts.
- **Remove:** `sudo ocw-updater addon uninstall folder-builder`, then type the add-on's name. The code is removed. **Everything it
  created stays**: the folders, groups and policies in OPA and Okta, and its Audit Log entries. Remove the write credential in
  **Settings > Add-ons** *before* you uninstall; the credential store belongs to the application's account, which the root command cannot
  reach.

## Rolling back to 5.61.0

Rolling back puts 5.61.0's built-in Folder Builder back: it writes with the reporting credential and without the 10-minute unlock, for anyone with Write to the OPA tenant, until you upgrade again. To stay read-only after a rollback, set Write to the OPA tenant to Deny for everyone under Shared permissions first. See [Upgrading](upgrading.md#upgrading-to-5620-folder-builder-is-an-add-on).

## On a computer

There is no root and no sign-in gate on a computer. The add-on's folder belongs to the same user as the tool, so each change asks you to
type the add-on's name, as an upgrade asks for the version, and the signed manifest is checked every time the dashboard starts.

```bash
python launch.py addon install folder-builder          # downloads and verifies the package for this version
python launch.py addon install folder-builder --from-file ocw-addon-folder-builder-<version>.tar.gz
python launch.py addon enable folder-builder           # then restart the dashboard
python launch.py addon disable folder-builder
python launch.py addon uninstall folder-builder
python launch.py addon status
```

After `python launch.py upgrade`, install the add-on for the new version the same way: an add-on is looked for in one folder, named for
the exact version.

## What is checked, and when

- **At install:** the signature (the same release key as the main download), the signed note that says which add-on and which version it
  is for, the checksum of every file against the signed list, and that every file is one an add-on may contain. Nothing is unpacked
  before the signature passes. A release signature is not accepted as an add-on, and an add-on signature is not accepted as a release.
- **At every start of the server:** the same signature and key check again, then every file on disk against the signed list. A changed,
  missing or extra file, a link, or a revoked key means the add-on is **not loaded**, `addon.refused` is logged, and **Settings >
  Add-ons** shows the reason in plain words.
- **On every request:** core checks who is asking, which environment they act on, their permission, and (on a server) the unlock,
  before the add-on's code runs.

To check the package by hand, see [Verifying releases](verifying-releases.md#the-add-on-package).

## Known limits

- The add-on shares the server's process. Review it as you would any code you run with credentials.
- The write credential is entered in the browser over your normal sign-in. It is kept in the operating system's credential store.
- System health does not yet show a refused add-on; **Settings > Add-ons** and the Audit Log do.
- On a computer, an upgrade does not install the new version's add-on by itself. In local mode the web page turns the add-on on with one click, while the command line asks for the typed name; both are recorded in the Audit Log.
- "Installed only by someone with root" holds for the server layout (`/opt/opa-compliance-wizard/addons`). On a server that does not run from `releases/<version>`, the add-on's folder is in the data folder, which the application's account can write: there, treat installing as an application-account action.
