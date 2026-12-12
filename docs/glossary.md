# Words used in these guides

## Words about the tool

- **Environment.** One saved connection in the tool: an OPA team plus, optionally, an Okta org, with the credentials for both. You can
  save several (dev, uat, prod) and switch between them. Everything the tool archives belongs to an environment.
- **OPA (Okta Privileged Access).** Okta's product for vaulting secrets and controlling privileged access. The tool reads from it and
  can create folders and policies in it.
- **OPA team.** The name of your OPA tenant, used in OPA's API addresses. The form calls it **Team Name**.
- **Base domain.** The host name of your OPA tenant, for example `yourorg.pam.okta.com`, without `https://`.
- **Service user.** An OPA account for programs. It has an API key (a **key ID** and a **key secret**) instead of a password. An OPA
  administrator creates it. The tool signs in to OPA as this user, so what the tool can see is limited by what the user may do.
- **Okta API token.** A secret that lets the tool call Okta's API with the permissions of the admin who created it. It stops working
  if it is not used for 30 days.
- **Change history.** A per-object list of what changed in an Okta policy or app, built from the sealed daily snapshots. It is an index that points at the sealed snapshots and stores no values; the snapshots are the evidence. A "version" is a state the tool saw at a read.
- **System Log.** Okta's record of what happened (sign-ins, changes, OPA activity). Okta keeps it for only 90 days.
- **Archive.** The tool's own long-term copy of the System Log and of what it reads from OPA, kept in a local database
  (`audit_store.db`). Reports and evidence packages are built from it.
- **Sync now / refresh.** Reads OPA, Okta and the System Log again and updates the archive. A daily schedule does the same.
- **Evidence package.** One zip of the archive for an audit period, with report files and a checking program for the auditor.
- **Login gate.** On a server, a small program (`opa-auth-gate`) that sits in front of the tool and signs people in through Okta. On
  your own computer there is none.
- **Keyring.** The operating system's encrypted store for secrets. The tool keeps the OPA key secret, the Okta token and (on a
  server) the login gate's Okta client secret there, not in files.
- **Settings file.** On a server, `/etc/opa-compliance-wizard.env`: plain-text settings and three generated secrets. Never put the
  Okta client secret or token in it.
- **Release.** A signed download of a version of the tool (`ocw-X.Y.Z.tar.gz`). **Upgrade** means installing a newer release over an
  older one.
- **Folder Builder.** The one part of the tool that writes: it creates OPA vault folders, resource groups, projects and access policies, and can create an Okta group. Everything else reads only.
  Since 5.62.0 it is an **add-on**: a separate signed download that someone with root installs on purpose. The main download contains no
  code that creates, changes or deletes anything in OPA or Okta. See [The Folder Builder add-on](folder-builder-addon.md).
- **Add-on.** A separate signed download that adds something the main tool does not do by itself. It is installed from the server's
  command line by someone with root, and turned on by an administrator in Settings. It must be the same version as the tool.
- **Compliance Reports.** The pages that show archived events as reports (MFA enforcement, provisioning, and so on), each with a table
  of User, Action, Timestamp and Affected Resource.
- **Proposed grouping.** Reports are grouped under SOC 2 criteria as a suggestion by this project. No auditor has reviewed it.
- **Backfill.** The first fill of the archive: it pulls the last 90 days of the System Log, the most Okta still holds.
- **`pam_admin`.** An OPA role that can administer the whole team. The tool was tested with a service user in a group holding it.
- **Okta org.** Your company's Okta account, at an address like `https://yourorg.okta.com`.
- **Okta Identity Engine / Classic Engine.** Two generations of Okta. A server's MFA confirmation relies on Identity Engine.
- **MFA step-up.** Okta asks for a second factor again right before a sensitive change (a setting, an upgrade, a package build).
- **Authorization server.** The part of Okta that issues sign-in tokens. The tool uses the one named `default`, which belongs to
  Okta's API Access Management feature, unless you set `OKTA_AUTH_SERVER=org`.
- **Redirect URI.** The address Okta sends your browser back to after sign-in. It must match your server's address exactly.
- **`DASHBOARD_ORIGIN`.** The settings-file entry holding your server's public address (`https://` plus its name).
- **`OKTA_ENV_NAME`.** The settings-file entry naming the keyring group for the login gate's secrets. It defaults to `default`; leave it.
- **`ocw` account.** On a server, the unprivileged account the application runs as. It owns the data and the keyring.
- **Linger.** A systemd setting that keeps an account's background services (here, its keyring) running when nobody is logged in. The
  installer turns it on for `ocw`.
- **Reference.** A short id such as `3f9a-1c2b-77d0` shown with every error. It is also in every log line that request produced, so an
  administrator can paste it into Logs and see what happened.
- **System health.** The administrator page that shows the server's own state (process, archive, disk, jobs, connections, clock) as OK,
  Warning, Critical, Unknown or Off.
- **Degraded.** The state in which part of the app (the archive, the disk, a vendor connection, the scheduler) is failing. A bar says so
  on every page, and pages that do not need that part keep working.
- **Settle check.** The 30 minutes after an upgrade in which the server compares itself with the old version and says if the new one is
  not healthy.
- **Activity.** A plain-sentence timeline of what the server did and when (5.59.0). It is not evidence; the Audit Log is the record of
  who changed what.

## Words about computers and servers

- **Terminal.** A plain window where you type one line of text and press Enter, and the computer answers in text. On a Mac the app
  is named Terminal; on Windows use Windows PowerShell; on Linux it is usually named Terminal.
- **Command.** One line of text typed in a terminal that tells the computer to do one thing. The guides give every command ready to
  copy and paste.
- **Prompt.** The short text at the start of the line where you type in a terminal, such as `you@laptop ~ %`. When it shows again, the
  last command has finished.
- **Folder.** A place that holds files, also called a directory. Your **home folder** is the one that holds your Documents and
  Downloads. In a command, `~` (Mac and Linux) or `$HOME` (Windows PowerShell) means your home folder.
- **Downloads folder.** The folder where your browser saves the files it downloads.
- **`.tar.gz` file.** One packed file that holds many files, like a zip file. Also called a tarball.
- **Server.** A computer that is always on and that other people reach over the network.
- **SSH.** The usual way to work on a server from your own computer: you type `ssh name@server` in your terminal, and from then on
  the commands you type run on the server.
- **root.** The account that may change anything on a Linux server.
- **`sudo`.** A word put in front of a command to run that one command as root. It may ask for your password; nothing appears while
  you type it.
- **Service.** A program the server starts by itself and keeps running. The tool has two: the app (`opa-compliance-wizard`) and the
  login gate (`opa-auth-gate`).
- **systemd, `systemctl`, the journal.** systemd is the part of Linux that starts and watches services. `systemctl` is the command
  that talks to it (`start`, `stop`, `status`). The journal is where systemd keeps what services print; `journalctl` shows it.
- **DNS name.** The name people type to reach a server, such as `opa.example.com`. A DNS record connects the name to the server.
- **HTTPS and TLS certificate.** HTTPS is the protected form of a web address (`https://`). A TLS certificate is the file that lets a
  browser trust it and show the padlock. A **self-signed** certificate is one the server made for itself: it protects the connection,
  but browsers warn because nobody they trust has vouched for it.
- **nginx, reverse proxy.** nginx is a web server program. Here it is the only part the network can reach: it receives each request,
  asks the login gate whether the visitor is signed in, and only then passes the request to the app. A program that passes requests on
  like that is called a reverse proxy.
- **Environment variable.** A named value that a program reads when it starts, such as `OPA_DATA_DIR`. The settings file is a list of
  them, one per line, which is why it is also called an environment file.
- **Signature, minisign.** A signature is a small file made from a release file and the project's secret signing key. Anyone can
  check it with the matching public key; if the release file was changed after signing, the check fails. minisign is the program
  that does the check.
- **Python.** A free program that the tool needs in order to run. **pip** is Python's own installer for add-on packages; the lines it
  prints (`Collecting ...`, `Installing ...`) are normal.
