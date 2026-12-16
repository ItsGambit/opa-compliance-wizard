# Install on a server

This guide puts OPA Compliance Wizard on a Linux server that your team opens in a browser and signs in to with Okta. The server
keeps the archive up to date every day, even when nobody has the page open.

> [!IMPORTANT]
> **This install is usually done by an IT person or a server administrator.** It needs a Linux server, a web address for it, and
> permission to change that server. If that is not you, send this page to the person who looks after your servers: it is written so
> that they can follow it from top to bottom. If you only want to try the tool yourself, use
> [Install on your computer](install-computer.md) instead. It is simpler and needs no server.

> [!WARNING]
> **The installer runs with full control of the server, and nobody outside the project has audited it.** No independent third-party
> audit of the installer or the project has been performed. It shows you a plan of everything it will change and waits for your
> answer before it changes anything. Read the plan. Use a server made for this tool, not one that runs other important things.

- **Time:** about 30 minutes in all: 15 for Okta, 15 for the install. That does not include the first sync (step 6), or the time
  your administrators need to send you the values below.
- **People you need:**
  - someone who can sign in to the server and change it (a server administrator);
  - an Okta administrator, for step 1;
  - an OPA administrator, for the OPA values.

  In a small company one person may be all three.

## What to have ready

Check every line before you start. A missing one is the most common reason an install stops.

1. **A Linux server** running Debian 12 or newer, or Ubuntu 22.04 or newer. A normal virtual machine from any cloud or hosting
   company is fine. "Check the server" below shows how to tell what you have. See [Supported platforms](supported-platforms.md) for how long each release is supported.
2. **A way to sign in to that server** with an account that may use `sudo` (see "Words used on this page").
3. **A name for the server, decided now,** for example `opa.example.com`, with a DNS record that points at the server. The name may
   work only inside your company's network. You need it in step 1, because Okta must be told the exact address.
4. **A TLS certificate for that name (recommended).** Two files from a certificate authority your browsers trust: the certificate
   with its chain (certbot calls it `fullchain.pem`) and the private key. Without them the installer makes a temporary one itself,
   and browsers show a warning until you [replace it](hosting.md#dns-and-tls-for-a-server). That is fine for a trial, not for
   daily use.
5. **An Okta org on Okta Identity Engine** where you, or your Okta administrator, can create an app and a group (a Super
   Administrator, or an admin role that can do both). Orgs created since 2022 are Identity Engine. If you are unsure, ask your Okta
   administrator.
6. **The five OPA and Okta values:** OPA base domain, OPA team name, OPA service-user key ID and key secret, Okta URL and an Okta API
   token. Ask for them now: [What to get before you start](what-you-need.md) has two messages you can copy. You use them in step 6.

## Words used on this page

- **Server:** a computer that is always on and that other people reach over the network.
- **Terminal:** a plain window where you type one line of text, a **command**, and press Enter. On a Mac open the app named
  Terminal. On Windows open Windows PowerShell from the Start menu. On Linux open Terminal.
- **SSH:** the usual way to work on a server from your own computer. You type a command in your terminal, and from then on the
  commands you type run on the server.
- **root** and **`sudo`:** *root* is the account that may change anything on a Linux server. Putting `sudo` in front of a command
  runs that one command as root. It may ask for your password. Nothing appears on the screen while you type a password: that is
  normal.
- **DNS name:** the name people type to reach the server, such as `opa.example.com`. A DNS record connects that name to the server.
- **TLS certificate:** the file that lets a browser show the padlock and use `https://`.
- **Service:** a program that the server starts by itself and keeps running. This tool installs two: the app itself and the login
  gate. Linux manages services with a system named **systemd**, and `systemctl` is the command that talks to it.
- **Settings file:** a text file with one setting on each line. This tool's file is `/etc/opa-compliance-wizard.env`.

More words (environment, archive, login gate, keyring) are in the [glossary](glossary.md).

## How it fits together

```text The path of every request
browser  ->  nginx (HTTPS, port 443)  ->  login gate (checks you with Okta)  ->  backend (the app, 127.0.0.1:8766)
```

**nginx** is a web server program that the installer sets up. It is the only part the network can reach. It asks the **login
gate** whether the visitor is signed in through Okta. Only then does the request reach the **backend**, which holds the archive and
the credentials. Because of this order, the site shows an error page until the login gate is running (step 5).

## How to use the commands on this page

You never need to type a command by hand.

1. Copy it. On the website, use the **Copy** button on the command. On GitHub, use the copy icon in the corner of the box.
2. Click inside the terminal window.
3. Paste it: **Cmd+V** on a Mac, **Ctrl+V** in Windows PowerShell, **Ctrl+Shift+V** in a Linux terminal.
4. Press **Enter**.

A command has finished when the terminal shows its **prompt** again: the short text at the start of the line where you type. On a
server the prompt usually ends with `$`.

## Check the server

### 1. Sign in to the server

1. Open a terminal on your own computer.
2. Copy this command, change `yourname` to your account on the server and `opa.example.com` to the server's name, paste it and press
   Enter.

   ```bash On your own computer
   ssh yourname@opa.example.com
   ```

3. The first time, it asks whether you want to continue connecting. Type `yes` and press Enter.
4. If it asks for a password, type your password for the server and press Enter. Nothing appears while you type.

```console What you should see: the prompt now shows the server's name
yourname@opa-server:~$
```

Every command from here on is typed in this window, on the server.

**If you see something else:** `Could not resolve hostname` means your computer cannot find that name (check the DNS record).
`Connection refused` or `timed out` means the server is not reachable from where you are. `Permission denied` means the account or
password is wrong. Ask the person or company that gave you the server.

### 2. Check that the system is supported

1. Run each command below and compare the answer.

   ```bash Which system is this?
   cat /etc/os-release
   ```

   ```console What you should see (the line that matters)
   PRETTY_NAME="Debian GNU/Linux 13 (trixie)"
   ```

   The name must be **Debian 12 or newer**, or **Ubuntu 22.04 or newer**.

   ```bash Which kind of processor?
   uname -m
   ```

   ```console What you should see
   x86_64
   ```

   `x86_64` and `aarch64` are both fine.

   ```bash Is there room, and is Python there?
   df -h /opt /var/lib
   python3 --version
   ```

   ```console What you should see (your numbers will differ)
   Filesystem      Size  Used Avail Use% Mounted on
   /dev/vda1        12G  599M   11G   6% /
   /dev/vda1        12G  599M   11G   6% /
   Python 3.13.5
   ```

   The **Avail** column must show at least 2G on both lines, and Python must be 3.10 or newer (Python 3.9 no longer gets security fixes and is refused).

   ```bash May you use sudo?
   sudo -v && echo "sudo works"
   ```

   ```console What you should see
   sudo works
   ```

2. If `python3` or `curl` is missing, which can happen on a very small system, install them:

   ```bash On the server
   sudo apt-get update && sudo apt-get install -y python3 curl
   ```

> [!NOTE]
> **When to stop and ask someone.** Ask an IT or server administrator, or use another server, if the system is not Debian or
> Ubuntu (Red Hat, Rocky, Alma, Fedora, Amazon Linux and Alpine are refused by the installer), if it is a container or WSL1, if
> `sudo` answers that you are "not in the sudoers file", or if the server runs other important software. For other systems an
> administrator can follow [Install on a server by hand](install-server-manual.md).

The installer has been tested end to end on a real Debian 13 x86-64 server. Ubuntu and ARM are covered by automated tests with
simulated system commands, not yet by a real-machine install.

### 3. Check the network

- **From the server, outbound HTTPS** must be allowed to: `github.com`, `objects.githubusercontent.com` and
  `release-assets.githubusercontent.com` (the release); `pypi.org` and `files.pythonhosted.org` (the Python packages); your
  system's package mirrors; and your Okta org's address. A normal cloud server allows all of this. No internet? See
  [Without internet access](upgrading.md#without-internet-access-offline).
- **To the server, ports 80 and 443** must be reachable by the people who will sign in
  ([DNS and TLS details](hosting.md#dns-and-tls-for-a-server)).
- **The name must work.** On your own computer (open a second terminal window), run the command below. It should answer with the
  server's address. A bare IP address instead of a name is accepted by the installer, but Okta and certificates work best with a
  name, and IP-only has not been tested against a real Okta org.

  ```bash On your own computer
  nslookup opa.example.com
  ```

## Step 1. Prepare Okta

This step is done in the **Okta Admin Console**, in a browser, by an Okta administrator. Do it first, so the values are ready when
the installer finishes. Below, `opa.example.com` stands for your server's name. Write down four things as you go: the **group
ID**, the **Client ID**, the **Client secret** and the **API token**.

1. **Create the admin group.** Go to **Directory**, then **Groups**, and create or pick a group for the people who will administer
   this tool. Open the group and copy its **group ID** from the browser's address bar: the part that starts with `00g`, such as
   `00g1a2b3c4d5e6f7g8h9`. It must be the ID, not the group's name.
2. **Start a new app.** Go to **Applications**, then **Applications**, then **Create App Integration**. Choose **OIDC - OpenID
   Connect** (the kind of app that signs people in), then **Web Application**.
3. **Set these, and save.** Leave everything that is not listed as it is.
   - **Grant type:** tick only Authorization Code.
   - **Client authentication:** client secret (the default).
   - **Sign-in redirect URI:** `https://opa.example.com/authorization-code/callback`
   - **Sign-out redirect URI:** `https://opa.example.com/login`
   - **Assignments:** the people or groups who may sign in. **Include the admin group from item 1 and yourself**, or you will be
     refused at your first sign-in.

   Both redirect addresses must start with `https://` and match the server's name **exactly**, with no `/` at the end. No extra
   scopes are needed: the tool asks for `openid profile email`. It does not need a groups claim, because it checks group membership
   with the API token from item 6. Refresh Token and PKCE can stay as they are.
4. **Copy the Client ID and the Client secret** shown on the app's page.
5. **Require a second factor.** Open the app's **Sign On** tab, find its **Authentication policy**, and check that a rule requires
   two factors. If none does, add one under **Security**, then **Authentication Policies**. Without it Okta will not ask, and the
   tool then lets a settings change or an upgrade go through with no real second check.
6. **Create an Okta API token.** Go to **Security**, then **API**, then **Tokens**, then **Create token**. The token's name does not
   matter. Create it with a dedicated admin account that can read users and groups ([what to ask for](what-you-need.md)). Copy it
   now: Okta shows it once. The tool uses it only to check, at each sign-in, whether the person is in the admin group.
7. **Check the authorization server.** Go to **Security**, then **API**, then **Authorization Servers**.
   - If you see a server named `default`, you are fine. (If you made your own policies there, one policy and rule must allow this
     app.)
   - If you do not, write that down: in step 3 you will add one extra line, `OKTA_AUTH_SERVER=org`.

> [!NOTE]
> **Two things to know about that Okta token.** Okta stops accepting a token that has not been used for 30 days, and one whose
> admin account was deactivated. The tool uses it at every sign-in, so it stays alive in normal use. And on an older Okta
> Classic Engine org the second-factor check may not appear, so a change or upgrade may go through without it. Sign-in itself still
> works.

## Step 2. Run the installer

1. Sign in to the server ("Check the server", part 1) if you are not signed in already.
2. Copy this command, paste it into that window and press Enter. It is one long line.

   ```bash On the server
   curl -fsSLO https://github.com/ItsGambit/opa-compliance-wizard/releases/latest/download/get-ocw.sh && sudo bash get-ocw.sh
   ```

   This downloads a short script named `get-ocw.sh` and then runs it. To read the script before it runs, or to check its
   signature yourself first, see [Check a download](verifying-releases.md#check-get-ocwsh-before-running-it).

3. Watch the first lines. Each line that starts with `ok` is a check that passed. The installer downloads the newest release and
   **checks its signature before it installs anything**.

   ```console What you should see first (your version, date and numbers will differ)
   get-ocw.sh X.Y.Z  (log: /var/log/ocw-install/20261209T192708Z.log)
   ok  system: Debian GNU/Linux 13 (trixie) (x86_64), systemd, Python 3.13.5, SQLite 3.46.1, 10 GB free
   ok  existing install: none found (a fresh install)
        asking the release server which release is the latest
        downloading release X.Y.Z and its signature
   ok  release X.Y.Z: signature valid (key 88DFB54FC6C0E819, signed ...); sha256 ...; 690 files match the signed manifest; no key revocation published
   ```

4. **It asks for the server's name.** Type the name you decided on, for example `opa.example.com`, and press Enter.

   ```console The first question
   Public name or IP address of this server (for the web address and the certificate):
   ```

5. **It asks about the certificate.** Type one number and press Enter.

   ```console The second question
   TLS certificate for the web site:
     1) I have a certificate and key
     2) make a temporary self-signed one for now (the browser will warn until you install a trusted one)
     3) no nginx here (another proxy or a tunnel fronts the application)
   Choose [2]:
   ```

   - Type `1` if you have the two certificate files. It then asks where each file is on the server.
   - Type `2` for a temporary certificate. Browsers will show a warning until you replace it.
   - Type `3` only if you know that another proxy or a tunnel in front of this server handles HTTPS.

6. **It shows its plan and asks whether to go ahead.** The plan lists every account, folder, file and service it will create. Read
   it. Nothing has been changed yet.

   ```console The plan (shortened here; yours lists every item) and the last question
   Plan: fresh, release X.Y.Z
     packages from your distribution (apt-get install --no-install-recommends): python3-venv nginx gnome-keyring dbus-user-session
     then the verified release's own installer, whose plan follows

   OPA Compliance Wizard X.Y.Z: install the upgrade layout (fresh)
     code          /opt/opa-compliance-wizard   (root-owned)
     data          /var/lib/opa-compliance-wizard   (owned by ocw)
     app account   ocw:ocw    updater account: ocw-updater (created if missing)

   Plan:
     - create the system account ocw-updater (no login, no home)
     ...
     - start the backend and check it: active with 0 restarts, /api/version = X.Y.Z on 127.0.0.1:8766, and /healthz through nginx
     ...

   Dry run: nothing was changed.
   Proceed? [y/N]
   ```

   Type `y` and press Enter to install. Any other answer stops, with nothing changed.

7. **Wait a few minutes.** Hundreds of lines scroll past while the system's own packages are installed (lines that start with
   `Selecting`, `Preparing`, `Unpacking` and `Setting up`). That is normal. Then the installer's own steps appear, each under a line
   that starts with `==>`.

   ```console What you should see at the end
   ==> Starting the backend
       the backend is active and answers /api/version as X.Y.Z

   Done. OPA Compliance Wizard X.Y.Z is installed and the backend is running.
   ```

8. Under "Done" the installer prints a list headed **Not done yet**. Those are steps 3 to 6 of this guide, with your server's name
   filled in. Nothing opens in a browser until they are done.

   ```console The installer's own list of what is left (shortened)
   Not done yet (nothing works in a browser until this is):
   1. Register the Okta OIDC web app ...
   2. As root: sudoedit /etc/opa-compliance-wizard.env and fill OKTA_ORG_URL, OKTA_OIDC_CLIENT_ID, OKTA_ADMIN_GROUP_ID
   3. Put the client secret and the read-only admin-check token in the application's keyring ...
   4. sudo systemctl enable --now opa-auth-gate && sudo systemctl status opa-auth-gate
   5. Open https://opa.example.com, sign in, add your first environment ...
   ```

**If you see something else**

- **A line that starts with `refused:`** The installer stopped before changing anything, and the line says why (for example
  `refused: python3 was not found`, or `refused: this system is ...`). Fix what it names, or use a supported system, and run the
  same command again.
- **The installer stops with an error, or your connection drops:** sign in again and run the **same command again**. It carries
  on where it stopped and never overwrites your data or settings. A record of every run is kept in `/var/log/ocw-install/`.
- **An error from `pip` such as `No matching distribution`, or a timeout:** the server cannot reach `pypi.org` and
  `files.pythonhosted.org`. Ask whoever manages the network to allow them, or see
  [Installer options](hosting.md#installer-options-proxy-and-mirror) for a proxy or a mirror.
- **`The backend did not come up healthy`:** run the command below, read the last lines, fix the cause they name, and run the
  installer again. If the cause is not clear, see "If you get stuck".

  ```bash On the server
  sudo journalctl -u opa-compliance-wizard -n 100 --no-pager
  ```

## Step 3. Fill in the Okta settings

This step puts three values from step 1 into the settings file.

1. Open the settings file in a simple text editor named nano:

   ```bash On the server
   EDITOR=nano sudoedit /etc/opa-compliance-wizard.env
   ```

   The terminal now shows the file. Use the arrow keys to move; the mouse does not work here.

   ```console The part of the file you will change
   # The login gate (opa-auth-gate) will not start until these are filled in (docs/hosting.md, steps 1-4):
   # OKTA_ORG_URL=https://your-org.okta.com
   # OKTA_OIDC_CLIENT_ID=<the Client ID of your Okta OIDC web app>
   # OKTA_ADMIN_GROUP_ID=<the id of the Okta group whose members administer this tool>
   # OKTA_ENV_NAME=default
   ```

2. On each of the first three of those lines, delete the `#` and the space at the start, and replace the example with your value.
   Use no quotes, and no spaces around `=`. For the Okta address use your normal one, not the one with `-admin` in it. When you
   are done the three lines look like this, with your values:

   ```console The three lines when you are done (example values, not to copy)
   OKTA_ORG_URL=https://yourorg.okta.com
   OKTA_OIDC_CLIENT_ID=0oa1b2c3d4e5f6g7h8i9
   OKTA_ADMIN_GROUP_ID=00g1a2b3c4d5e6f7g8h9
   ```

3. Only if step 1 item 7 told you to: add a new line that says `OKTA_AUTH_SERVER=org`.
4. Save and close: hold **Ctrl** and press **O**, press **Enter**, then hold **Ctrl** and press **X**.

> [!WARNING]
> **Change nothing else in this file.** The lines above (`NGINX_PROXY_SECRET`, `KEYRING_UNLOCK_PASSWORD`,
> `INTERNAL_API_SHARED_SECRET`) are secrets the installer generated; the tool stops working if they change. Leave `OKTA_ENV_NAME`
> and `DASHBOARD_ORIGIN` as they are too. And do **not** put the Client secret or the API token in this file: a file is easy to
> copy by accident. They go into the keyring in step 4.

Nothing needs restarting yet, because the login gate is not running. After a later edit, see
[which edit needs which restart](hosting.md#which-edit-needs-which-restart). A full example of the file is in the
[Hosting reference](hosting.md#a-sample-settings-file).

## Step 4. Store the two Okta secrets

The Client secret and the API token from step 1 go into the tool's **keyring**: an encrypted store for secrets, so they never sit
in a plain file. Each command below asks for one secret. **Nothing appears while you type or paste it:** that is on purpose, and
the secret is not saved in the terminal's history.

1. Copy this command, paste it and press Enter. It is one long line: use the Copy button so that you get all of it.

   ```bash On the server: the Client secret
   sudo -u ocw env XDG_RUNTIME_DIR=/run/user/$(id -u ocw) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u ocw)/bus /opt/opa-compliance-wizard/current/.venv/bin/python -c "import getpass, keyring; keyring.set_password('opa-compliance-wizard:default', 'okta_client_secret', getpass.getpass('client secret: '))"
   ```

2. When it shows `client secret:`, paste the Client secret and press Enter. The prompt coming back with no message means it worked.
3. Do the same for the API token:

   ```bash On the server: the API token
   sudo -u ocw env XDG_RUNTIME_DIR=/run/user/$(id -u ocw) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u ocw)/bus /opt/opa-compliance-wizard/current/.venv/bin/python -c "import getpass, keyring; keyring.set_password('opa-compliance-wizard:default', 'okta_admin_check_token', getpass.getpass('API token: '))"
   ```

4. When it shows `API token:`, paste the API token and press Enter.
5. Check that both are stored. This command does not show the secrets:

   ```bash On the server: check
   sudo -u ocw env XDG_RUNTIME_DIR=/run/user/$(id -u ocw) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u ocw)/bus /opt/opa-compliance-wizard/current/.venv/bin/python -c "import keyring; [print(n, 'stored' if keyring.get_password('opa-compliance-wizard:default', n) else 'MISSING') for n in ('okta_client_secret', 'okta_admin_check_token')]"
   ```

   ```console What you should see
   okta_client_secret stored
   okta_admin_check_token stored
   ```

**If you see something else**

- **`MISSING` next to a name:** run the command for that secret again.
- **An error that mentions D-Bus, or says `/run/user/...` is missing:** the app is not running. Start it with the command below,
  wait ten seconds, and run the keyring command again.

  ```bash On the server
  sudo systemctl start opa-compliance-wizard
  ```

**Why the commands are so long.** The server has no desktop, so the installer made a keyring for the tool's own account, named
`ocw`, and set it to keep running when nobody is signed in. The start of each command (`sudo -u ocw env XDG_RUNTIME_DIR=...
DBUS_SESSION_BUS_ADDRESS=...`) is not a secret: it points the command at that keyring, which the running app keeps unlocked. That is
why the commands work only while the app is running. It is running now.

## Step 5. Start the login gate

The installer leaves the login gate switched off on purpose: it cannot start without steps 3 and 4.

1. Switch it on, now and at every restart of the server:

   ```bash On the server
   sudo systemctl enable --now opa-auth-gate
   ```

2. Check it:

   ```bash On the server
   sudo systemctl status opa-auth-gate
   ```

   Look for the words `active (running)` near the top. Press `q` to leave this view.

3. Check that the site now sends visitors to Okta. Change `opa.example.com` to your server's name:

   ```bash On the server
   curl -sk -o /dev/null -w '%{http_code} %{redirect_url}\n' https://opa.example.com/login
   ```

   You should see `302` followed by an address that starts with your Okta org, such as
   `https://yourorg.okta.com/oauth2/default/v1/authorize?...`. (The `-k` in the command skips the certificate check, for a temporary
   certificate.)

**If you see something else**

- **The status says `activating` or `failed`, or the gate keeps restarting:** run the command below and read the last lines.
  `No okta_client_secret in keyring` means [step 4](#step-4-store-the-two-okta-secrets) was not done. A message about a missing
  setting means [step 3](#step-3-fill-in-the-okta-settings).

  ```bash On the server
  sudo journalctl -u opa-auth-gate -n 30 --no-pager
  ```

- **`502` or `504` instead of `302`:** the login gate or the app is not running. Check both with
  `sudo systemctl status opa-compliance-wizard opa-auth-gate`, then repeat item 1.

## Step 6. Sign in and add your first environment

1. On your own computer, open `https://opa.example.com` (your server's name) in a browser.
2. With a temporary certificate the browser warns that the connection is not private. Use the browser's own way to go on (in
   Chrome and Edge: **Advanced**, then the link to proceed). Do this only for your own server's address.
3. You are sent to Okta's sign-in page. Sign in as usual. If Okta asks for a second factor, complete it: that is your policy
   working.
4. You land in the tool. If the menu shows **Audit Log** and **Updates**, and **Settings** has **Access control**, you are signed
   in as an administrator.
5. The tool asks you to connect your first environment. It is the same form, and the same first sync, as on a computer install.
   Follow [Install on your computer, step 3](install-computer.md#step-3-connect-opa-and-okta) and
   [step 4](install-computer.md#step-4-fill-the-archive), and **skip everything there about Python, `launch.py` and terminals**: this
   server already runs the tool. One difference on a server: when you save the connection or the sync settings, you are sent to
   Okta for a second factor and back. That is expected.

   <!-- site:shot g-connect -->

After the first sync the server syncs every day by itself.

**If you see something else**

- **Okta says you are not assigned to the app:** add yourself, or a group you are in, under the app's **Assignments** (step 1).
- **You land in the tool but Audit Log, Updates and Access control are missing:** you signed in, but you are not in the admin
  group. Check the group ID in step 3 and your membership of the group in Okta, then sign out and in again.
- **Okta shows an error page that mentions `redirect_uri`:** the redirect addresses in Okta (step 1 item 3) must match the
  server's address exactly: `https://`, the same name, no `/` at the end.
- **Okta shows `access_denied`, with "policy evaluation failed":** the `default` authorization server has no policy that allows this
  app. See step 1 item 7.
- **A plain page that says `500 Internal Server Error`:** the login gate is not running. Go back to step 5.

Everyone assigned to the app in Okta can sign in and use the tool with their own, private environments. Only the admin group gets
the admin pages. To limit sign-in to particular Okta groups, use **Access control**
([who can sign in, who is admin](hosting.md#who-can-sign-in-who-is-admin)).

## After the install

- **Plan your backups** ([Backups and restore](hosting.md#backups-and-restore)). The archive is the only copy of events older than
  Okta's 90 days.
- **Replace the temporary certificate** with a trusted one when you can
  ([DNS and TLS details](hosting.md#dns-and-tls-for-a-server)).
- **Upgrade later:** see [Upgrading](upgrading.md#upgrade-a-server).
- **If sign-in worked for weeks and then stops:** the Okta API token from step 1 item 6 has expired, or its admin account was
  deactivated. Create a new token, repeat [step 4](#step-4-store-the-two-okta-secrets) for the API token, then run
  `sudo systemctl restart opa-auth-gate`.

## If you get stuck

1. **Find the step you were on** and read its "If you see something else" list.
2. **Run the installer again.** Running the same command from step 2 again is safe: it carries on where it stopped and never
   overwrites your data or settings.
3. **Look at what the two services say:**

   ```bash On the server
   sudo systemctl status opa-compliance-wizard opa-auth-gate
   ```

4. **Ask for help.** Open an issue at <https://github.com/ItsGambit/opa-compliance-wizard/issues> and say:
   - which step you were on, and the exact words of the message you saw;
   - the system (the `PRETTY_NAME` line from "Check the server") and the version of the tool;
   - whether you chose certificate option 1, 2 or 3.

> [!CAUTION]
> **Never paste the settings file, a secret, a token or a password into an issue,** and remove your server's name, your Okta
> address and people's names from anything you paste. Issues are public. To report a security problem, use a private report as
> [SECURITY.md](../SECURITY.md) describes.

## Other things an administrator may need

- **See the plan without installing, or run without questions:** `sudo bash get-ocw.sh --dry-run` shows the plan and changes
  nothing. For scripts: `sudo bash get-ocw.sh --yes --server-name opa.example.com --self-signed`. With your own certificate use
  `--cert FILE --key FILE` instead of `--self-signed`. `--no-nginx` skips the web server (see the
  [Hosting reference](hosting.md#hosting-on-a-server-optional) if another proxy or a tunnel sits in front).
- **If nginx already serves other sites on this server,** they are left alone and this one is added with its own name. If something
  else already listens on port 443, choose certificate option `3`.
- **Another way to install** (another Linux, or to see every step): [Install on a server by hand](install-server-manual.md).
- **Behind a proxy or a mirror:** see [Installer options](hosting.md#installer-options-proxy-and-mirror).
- **Uninstall:** `sudo bash get-ocw.sh --uninstall --keep-data` removes the software and keeps every data file. See
  [Uninstalling](hosting.md#uninstalling).
- **Exit status** of the installer: `0` done, `2` refused and nothing changed, `3` failed and everything put back, `4` failed and
  you must act (the message says what).
- **What the installer trusts and how to check it:** [Check a download](verifying-releases.md).
