# Security Policy

## Reporting a vulnerability

**Please do not open a public GitHub issue for a security vulnerability.**

Report it privately via
[GitHub Security Advisories](https://github.com/ItsGambit/opa-compliance-wizard/security/advisories/new)
for this repository. This creates a private discussion visible only to
the maintainer until a fix is ready, and lets GitHub coordinate a
disclosure timeline with you if one is needed.

Include, if you can:
- What you found and why it's a security issue (not just "this seems
  wrong")
- Steps to reproduce it
- The version/commit you tested against
- Whether it requires a specific deployment mode to be exploitable (see
  [Deployment modes](#deployment-modes) below)

**Never put a secret, a token, a key, or a customer's data in a report.**
If a failed upgrade is part of what you are reporting, attach the
**support bundle** the updater builds (see below), not raw logs or files
from the server.

### The support bundle

When an upgrade fails, the updater builds a redacted bundle
(`ocw-support-<from>-to-<to>-<time>-<id>.tar.gz`, at most 5 MB) before anyone
asks. An administrator can download it from the Audit Log entry of the failed
upgrade, or from a shell with `sudo ocw-updater bundle`
(`--include-hosts` keeps host and environment names, which are otherwise
redacted). Attach it to the private advisory above. **Nothing is ever sent
automatically.** What it holds and what it never holds (the environment
file, the keyring, the session key, the archive, request bodies, cookies) is
listed in [Upgrading](docs/upgrading.md#the-support-bundle). Read it before you attach it.

### The upgrade report (5.60.0)

Every upgrade writes a report (`report.txt` and a machine-readable `report.jsonl`) under the data folder's `upgrade/reports/` folder.
It holds versions, step names and times, check results and the application's own start-up error, quoted. It goes through the same
single redactor as the support bundle, at write time: the values of this server's secrets, tokens, e-mail addresses, Okta ids, IP
addresses and host, team and key names do not reach it. It is capped in size (a cut is recorded in the report, never silent), written
by root without following links, readable by administrators on the Updates page and by root with `ocw-updater status --report`. It is the first
file in the support bundle. Nothing is sent anywhere automatically. Read it before you attach it to a report; redaction by pattern
cannot recognise a name printed without quotes.

The pre-upgrade backup and the damaged copy kept after an automatic restore are archive files: they hold people's names and e-mails.
They are root-owned, never deleted automatically, and never part of the report or the bundle. Treat them like the archive.

### The application log, System health and alerts (5.59.0)

The server keeps its own log (`logs/app.jsonl` in the data folder, mode 0600 in a 0700 folder), shows System health and can send alerts.
What they hold, who can read them and what leaves the server:

- **What the log never holds.** Passwords, API tokens, keys, the session key, the proxy secret, webhook addresses, mail passwords; request
  bodies, query strings, cookies and headers; e-mail addresses, names, logins, Okta subject ids, client IP addresses and user agents (a
  person who triggered something appears only as `actor_ref`, 8 characters of a keyed hash that cannot be turned back into a person
  without the Audit Log and a key kept on the server); Okta and OPA host names, team names and key ids; any archived event, report row
  or person. The same list applies to alerts and to the error pages.
- **How that is enforced.** Three layers. (1) By construction: a log call takes only named fields from a fixed list, messages are fixed
  sentences and an address is logged as a route template, never as itself. (2) At write time, the free-text fields (the error text, and
  the message of calls not yet converted) go through one redactor that removes this server's secret values, `Authorization`, `Cookie`
  and proxy headers, tokens, long token-like strings, e-mail addresses, Okta ids, IP addresses and the host names, team names and key
  ids of every environment; it is the same module the support bundle and the diagnostics file use. (3) On a download, everything is
  scrubbed again and environment names become placeholders unless the administrator ticks "Keep environment names". A test suite seeds
  marker secrets, e-mails, tokens, hosts and ids into every input the server accepts and fails the build if any marker reaches the
  log. Redaction by pattern cannot recognise a name that is printed without quotes: read a file
  before you send it.
- **Who can see what.** Administrators can read System health, the Logs page and the diagnostics file without the Settings unlock,
  because the unlock is kept in the archive, which may be what is broken; the content is scrubbed so that connection details (host, team,
  key id), which stay behind the unlock, are not in it. Other signed-in people see only the notice bar and the references on errors;
  `/api/status` tells any signed-in person ok, degraded or maintenance and the affected part, with no numbers. Changing log or alert
  settings, and sending a test alert, needs the Settings unlock and, on a server, a fresh MFA approval. The files on disk are readable by
  the application account and root only.
- **Diagnostics with the server stopped.** `server/diagnostics_offline.py` builds the diagnostics file from the data folder when the server will
  not start. It runs as the account that runs the command (use the service account), opens the archive **read-only** without copying or
  changing it, never reads a row of it, redacts with the same redactor, and writes its output with mode 0600. Vendor failures are logged
  with the vendor (`okta` or `opa`), the HTTP status, a fixed category and the kind of call as words only: never a host, id, URL or body.
- **Recorded.** Viewing the logs is written to the Audit Log once an hour per administrator, with the filters used; each download with
  its range, size and SHA-256 and whether names were kept; every settings change and test. If the Audit Log cannot be written, the view
  still goes ahead and the fact is written to the log itself.
- **Alerts and outbound connections.** Alerts are off until an administrator saves a destination. A webhook or mail server is the only new
  outbound destination, chosen by the administrator; nothing is ever sent to the maker. A webhook address is a secret (it often is one in
  chat tools) and is kept in the credential store, write-only. The outbound guard accepts HTTPS only, does not follow redirects,
  resolves the address once and connects to that address (so a changed answer cannot redirect it), refuses loopback and link-local
  addresses (including cloud metadata addresses) and the app's own ports, limits a message to 28 KB and never shows or logs the other
  side's reply. Private network addresses are allowed, because self-hosted chat tools live there; this is a choice, so do not give the
  settings screen to anyone who should not be able to point a webhook inside your network. A message holds a severity, a fixed sentence,
  what to do, a time, a reference and an optional link, never names, e-mail addresses, environment names, hosts other than the link,
  tokens, log lines or error text; the optional instance label is free text the administrator types and is sent to the destination.
  Sending is limited to 20 messages an hour and 100 a day.
- **Personal data.** By design the new files hold none. They are not in an evidence package or the pre-upgrade copy, and are removed with the
  data folder.
- **Not covered.** A log file on a server whose disk or account is compromised; the host's own journal, which keeps its own copy of
  warnings and above under the host's settings; a destination's own retention of the alerts it receives. The logs and diagnostics are
  not signed or hash-chained, so they are not evidence.

## What the tool can change in your tenant (5.62.0)

**Nothing, as installed.** The main download contains no code that creates, changes or deletes anything in OPA or Okta. Its connections to
both refuse every request that is not a read. The only two requests that are not reads create nothing in OPA or Okta: the OPA step that trades
the service key for a token (allowed for its own address only, inside the guard), and, on a server, the sign-in gate's OpenID code exchange
with Okta (outside the guard, a POST that signs a person in). A refusal is logged and counted, and a check in every release (a scan of the
files that ship, and a run against a transport that fails on any other method) checks it.

**The Folder Builder add-on** is the part that creates, changes and deletes. It is a separate download, signed with the same release key
(the signed note names the add-on and the version of the tool it is for), checked before it is unpacked and at every start, installed only
by someone with root on the server (or the owner of the computer) and turned on by an administrator with a fresh second factor. For a
new setup it uses a credential of its own. Environments of an install that used Folder Builder before 5.62.0 keep using their reporting
credential for writing, labelled as such, until a write credential is entered. On a server every change needs a second factor at most
10 minutes old. It runs inside
the same server process: this is separation by design and by review, not a sandbox, and the add-on's code is as trusted as the tool's.
The least OPA role and Okta role that are enough have **not been documented yet**; give each credential the narrowest access you can.
See [The Folder Builder add-on](docs/folder-builder-addon.md).

## The updater refreshes its own units and command

After an upgrade, the root-owned updater can replace seven files outside the install folder by itself: its six systemd units (`ocw-stage@.service`,
`ocw-upgrade.service`, `ocw-upgrade.path`, `ocw-upgrade-due.service`, `ocw-upgrade-due.timer`, `ocw-refresh.service`) and the `ocw-updater` command. It is
on by default and can be switched off (`install.sh --no-self-refresh`, `self_refresh` in the updater's `config.json`, root-owned; a request file can never
carry it). What this does and does not mean:

* **It adds no power for someone who steals the release signing key.** A signed release already gets root on the server: at the end of an upgrade the
  updater runs the new release's own updater code, and that code is the root updater from then on. This feature moves some of that earlier and removes the
  last step a person had to perform (running `install.sh --refresh-updater` as root). A server that installed a release from a revoked key must be treated as
  compromised and rebuilt: rolling back or revoking the key does not remove the updater files such a release left.
* **The rules are not a security control.** The updater runs no script from the release. It reads the seven files from the root-owned, hash-checked release
  tree (hashes from the signed manifest, never from the tree), renders them with values from its own configuration, and refuses anything that is not
  "keep or tighten": each unit's command must be exactly the expected one, every sandbox setting of the installed unit must stay as strict or stricter, no
  path, capability, address family or environment setting may be added, the account, the folders a unit uses and its file mode mask stay identical (and a
  deny list must be exactly as installed), and the command must be the fixed trampoline. The rules do not judge other settings: the description, `After=`,
  timeouts, start limits and trigger intervals can change. These checks catch mistakes in a release. They are not a barrier against a signed hostile
  release; the signing key is the root of trust. Anything the rules refuse is the operator's: `install.sh --refresh-updater`.
* **Where it writes.** The long-running `ocw-upgrade.service` (which parses requests and packages as root and runs at every boot) cannot write the unit
  directory or the bin directory. A separate unit, `ocw-refresh.service`, started only by root, with no arguments, writes exactly the plan the upgrade run
  left (final bytes, root-only), to a fixed table of seven files, and nowhere else (its sandbox allows its own refresh folder, the unit directory and the bin
  directory, not the updater's code, trust list or configuration). The sandbox of the upgrade unit itself is a guard against mistakes and path bugs, not against its own code: `/run` and the install
  folder remain writable to it.
* **Undo.** Every refresh keeps a journal of the old bytes; a failure puts every file back at once, and a crash is undone at the next upgrade run or boot
  (or with `sudo ocw-updater refresh-updater --recover`). The undo puts a file back only where it is still what the refresh wrote: a file the installer or
  an operator replaced since is left alone and reported. If the undo itself cannot finish, the record is kept and upgrades stay paused until it does.
  The installer clears a waiting plan or journal when it writes the units. A refresh that fails or is skipped never fails the upgrade and is shown, with the one command that fixes it,
  until a refresh succeeds. An unreadable journal pauses `apply` and `stage` only.
* **The update-check settings.** `ocw-updater check` and the key tools run as the application's account and read their settings (channel, mirror,
  revocation address, certificate file) from that account's own settings file; the application account controls the settings of its own update check, as it
  always has. No root-run command reads them.
* **For sites with change control.** The seven files are named above; file-integrity monitors will see them change during an upgrade. Turn the feature off
  with `install.sh --no-self-refresh` and every change to them is yours to make with the installer.

## The Okta OIDC app (5.64.0)

An environment may sign in to Okta with an OIDC API Services app instead of an API token (the token stays the default). The tool signs a short assertion
with an RSA key it generated itself (`private_key_jwt`), asks the organisation's token endpoint for a token with a fixed list of **read scopes only**, and
sends only reads. What this does and does not guarantee:

* **The tool never requests a write scope, and its connection refuses every request but a read.** The one POST it can send is the token request, to
  exactly `<your Okta URL>/oauth2/v1/token` (form-encoded, a new assertion for every attempt); a check in every release pins this. A token whose
  scopes include anything outside the read list (read from the token's own `scp` claim, then the response; a response with neither is refused) is
  never used.
* **Read-only is a property of the tool, not of the key.** A key that leaks (credential store, backup, memory) can ask Okta for any scope the app has been
  granted. If the app has been granted a write scope (`.manage`) and holds an admin role that is allowed to make that change (Super Administrator,
  and in principle Organization, Group or App Administrator or a custom role with write permissions), whoever holds the key could make that change in
  your Okta. (This follows Okta's documented model; it was not tested here.) The control is in Okta: grant the app read scopes only. The tool reads the app's own grants in the connection test, and at most once a day when it renews its token, and refuses to run while it sees any scope outside its own read list. This finds a wrong setup; it does not protect a key that has already leaked. And it can read them only when the app's role lets it (live-tested: Super Administrator can,
  Read-only Administrator gets 403; no other role was tested), so with a smaller role it can only say it could not check. It says so only in the connection test; a daily read that fails is not reported and is not tried again for a day. Only Read-only
  Administrator and Super Administrator were tested against a real organisation. Okta's documentation says only a Super Administrator can grant scopes to
  an app; that was not tested here, and nothing in the tool depends on it.
* **A leaked key can read.** With read scopes only, whoever holds the key can read what the app's role allows, from any network, until the public
  key is removed in Okta: users, groups, applications, policies, devices, authenticators and the System Log with Read-only Administrator, and
  admin roles and group push mappings as well with Super Administrator (both live-tested). The tool does not use DPoP, so an access token is a
  plain bearer token: whoever captures one can use it until it expires (an hour at most).
* **The private key** is kept only in the tool's credential store (the operating system's keyring on a computer, the keyring file on a server; an
  active key and a pending one), with no passphrase of its own: its protection is the store's, and root on the server, the service account, or a
  backup together with the unlock password can read it. It is never returned by any route, export, evidence package or support bundle, and is
  never logged (the log scrub and the support-bundle redactor remove private key blocks, tokens and assertions). The access token is held in
  memory only, for at most an hour. People an environment is shared with act through the server with its credential and never see the key, but
  they see what it reads through the tool. Only the environment's owner or an administrator can create or promote a key or switch the sign-in
  method; on a server, creating and promoting need a fresh second factor, and all three are audited. A computer install has no sign-in and no
  second factor.
* **A refused sign-in never falls back to a stored API token.**
* **The Okta URL cannot be used to probe your network from the sign-in or the connection test.** For the OIDC token request and for every request
  of "Test the Okta connection" (both sign-in methods), each connection looks the host up, every address it gives must be a public one (loopback,
  private, link-local, shared-address 100.64.0.0/10, multicast and reserved addresses are refused, and so is a host that cannot be looked up),
  and the connection is made to the address just checked (the certificate is still checked against the host name), so a name that later resolves
  somewhere else cannot redirect the request. Behind an outbound proxy the Okta host's own address is checked the same way and the connection
  then goes through the proxy's tunnel as usual: the proxy resolves the name itself, so this protection against DNS rebinding is not offered
  there. What this does not cover: ordinary reads during a sync and a refresh, and the daily read of the
  app's grants, are not checked this way (a saved Okta URL is trusted the way it always was, and the access token is sent on those reads). The
  guard is not a list of Okta's domains: any public HTTPS host is accepted as an Okta URL, and the form warns when it is not an Okta domain.
  Side effect: an environment that uses the OIDC app cannot have an Okta URL on a private address (with an API token a laboratory server on
  a private address still works).
* **Known limitations.** The key does not expire (the panel shows its age). Revoking an Okta app or removing its public key is done in Okta, not by
  deleting the environment or by changing the key in the tool: an old key works until its public key is removed in Okta. DPoP is not supported;
  the message for an app that requires it was not tested against such an app. A stored API token is kept while the OIDC app is chosen, and a
  version older than 5.64.0 uses it again; rolling back to one and then deleting the environment there leaves the key in the credential store.
  Whether Okta records each token request in the System Log, and whether removing a public key ends tokens already issued, were not checked.

## Deployment modes

What a report is about depends on how the tool runs. Four situations exist,
and the first two are the application itself; the last two are code that
runs as `root`:

- **Local only.** `python launch.py` on one computer. The server binds
  `127.0.0.1`, there is no sign-in, and credentials live in the operating
  system's keyring.
- **Hosted.** The backend behind nginx and an Okta login gate
  (`server/auth_gate.py`) on a server, for a team. The gate, the proxy
  secret and the per-user environments are the security-sensitive parts.
- **The root-run updater (5.47.0 and later).** On the upgrade layout, a small
  updater written in the Python standard library runs as `root`, stages a
  signed release as an unprivileged account, switches versions, health-checks
  and rolls back. The web application cannot write its own code; it asks the
  updater through an inbox. Files under `server/updater/root/` and
  `server/nginx_bake.py` are root code.
- **The root installer (5.52.0).** `server/install.sh` and the one-line
  installer `get-ocw.sh` run as `root` on a fresh or an existing server: they
  create the application account, write the settings file with generated
  secrets, the login gate's session key and the nginx site, and install the
  release. `get-ocw.sh` verifies the release's signature before it unpacks
  anything (see "Release signing keys" below).

## What to expect

This is a community-maintained project with one informal maintainer, not
a company with a dedicated security team or an SLA. A genuine effort will
be made to acknowledge a report promptly and fix a confirmed issue — but
there's no guaranteed response time. If you don't hear back within a
reasonable window, a follow-up is completely fair.

## Current security review status

This project has gone through internal review and multiple
AI-assisted security review passes, with findings independently verified
against the real code before being fixed — see
[CHANGELOG.md](CHANGELOG.md) for the specific fixes shipped this way.
**No independent third-party security audit has been performed.** If
you're evaluating this for a production tenant, especially a hosted
multi-user deployment, factor that in — see the main
[README](README.md)'s "Project status" section for the full framing.

Two things deserve the most caution:

- **The installer** (`server/install.sh`, `server/get-ocw.sh.in`) has had no
  independent audit. It runs as root, so read its plan (`--dry-run`) before
  you accept it.
- **The updater's root files** (`server/updater/root/`) run as root. They are
  not reviewed like the rest of the application: a change to them is reviewed
  as code that runs as root (see [docs/releasing.md](docs/releasing.md)), and
  you should do the same before you trust a fork.

## Release signing keys

Every release is signed. The project holds two keys in different places: a
**release** key that signs releases, and a **standby** key (a different kind of
key, in a different cloud) that can only sign a *revocation*. Both are public
information and are pinned in `server/release_keys.json`, which ships inside
every release. The fingerprint below is the SHA-256 of the key as listed in
that file (the raw public key for the release key, the DER public key for the
standby), base64-decoded.

| Role | Algorithm | Key id | Fingerprint (SHA-256) | Since |
|---|---|---|---|---|
| Release | Ed25519 (minisign format) | `88DFB54FC6C0E819` | `19e8c0c64fb5df88b977a6c2e9c90fcf7840803b96fcf5b3ee8c20e5a483d4c9` | 5.46.0 |
| Standby (revocations only) | ECDSA P-256 (ES256) | `76A2D96A6B0FAAAD` | `76a2d96a6b0faaad21196a08e926817fe08070b7ba717fbcd99eaffa624aeccf` | 5.46.0 |

The release key's minisign public key line is
`RWQZ6MDGT7XfiNw30FMcGZ/sL1IZFaHr+f7So4QAvmFg77qt3/Fcr2Ka`. Each key id is derived
from the key itself: it is the first 8 bytes of the fingerprint (shown
byte-reversed for the release key, the way minisign shows ids).

**Check the key against a second source.** The values above are published in
this repository, so on their own they are only as trustworthy as the repository
and the account behind it. The same key ids are published on a page the project
controls outside GitHub: <https://apps.ruchir.pw/keys/opa-compliance-wizard>
(plain text: `/keys/opa-compliance-wizard.txt`). Before a first install, check
that the key id there matches the one here and in the installer's output. If
they differ, stop and report it privately.

### How to verify a release

Download the release file (`ocw-X.Y.Z.tar.gz`) and its signature
(`ocw-X.Y.Z.tar.gz.minisig`), then either:

```bash
# the project's own verifier (Python standard library, works offline)
python -m server.updater.verify ocw-X.Y.Z.tar.gz ocw-X.Y.Z.tar.gz.minisig --installed-version none

# or the reference tool, with the minisign line above (-H: prehashed signatures)
minisign -Vm ocw-X.Y.Z.tar.gz -P RWQZ6MDGT7XfiNw30FMcGZ/sL1IZFaHr+f7So4QAvmFg77qt3/Fcr2Ka -H
```

The project's verifier also checks the version, the file name, the manifest of
every file inside and that the key is a current release key; prefer it. The
same minisign check works for `get-ocw.sh` and `get-ocw.sh.minisig`. The
updater and `get-ocw.sh` run this verification for you before anything is
unpacked or installed. More detail: [Verifying releases](docs/verifying-releases.md#check-a-release-tarball-by-hand).

### If a signing key is compromised

If the release key is lost or stolen, the maintainer signs a `revocation.json`
with the standby key that revokes it and installs a new release key, and
publishes a security advisory. It is published as an asset of a GitHub release
(`revocation`, or `revocation-<serial>` for later ones) and, optionally, at an
owner-controlled static URL (`OPA_REVOCATION_URL`), so one outage or one
compromised account cannot hide it. A server with the update check on applies
it by itself; otherwise apply it by hand ([Verifying releases](docs/verifying-releases.md#if-the-signing-key-is-compromised);
maintainers: [docs/releasing.md](docs/releasing.md), "If the
release key is compromised"). If you think your own copy of the keys is wrong,
compare the key ids with the advisory over a second channel before applying
anything. A stolen standby key is as serious as a stolen release key and has no
automatic recovery: the advisory would tell you to re-pin a new key by hand.

### Documented residual: installed Python packages

The signed manifest covers every file of the release, but **not the Python
packages installed into the release's virtual environment.** They are
installed with `pip --require-hashes` from the signed lock file, the release
tree is owned by root and read-only to the application, and the root-run
updater never runs the application's Python. A re-check of the installed
packages against their pip `RECORD` hashes after installation is planned for
5.54.0.

### The evidence package verifier's sha256

Each release publishes the sha256 of `tools/verify_evidence_package.py` in three places outside any evidence package: the signed
`manifest.json` of the release (field `verifier_sha256`, covered by the release signature), the release notes, and the project's
signing-key page. To check a copy, compute its sha256 (`sha256sum`, `shasum -a 256`, `Get-FileHash`) and compare it with the
signed manifest's value, which you can read after verifying the release as described above, and with the other two. The cover
sheet of a package and the copy inside it are conveniences: they come from the same place as the package. No value is written
in this repository.

## Evidence packages

An evidence package (5.53.0) is one zip of the archived events of an audit period, with report files, the archive's hash
chain as it stood when the package was built, and the data an auditor needs to check it offline
(`docs/evidence-package-format.md`, `docs/evidence-package.md`). What it is, and what it is not:

- **It holds personal data.** Names, email addresses, IP addresses, places and what people did, exactly as the System Log
  recorded them. It is **not encrypted**. Whoever has the file has the data. Send it only to the people who need it, over a
  channel you trust, and delete your copies when the audit is over.
- **It is not signed, and the hashes are unkeyed.** Anyone who can rewrite the whole package, or the archive it was built
  from, and recompute every hash can produce a package that passes the check. Nothing in the package proves who built it. The
  server's build log (the `evidence_package.build`, `.build_finished` and `.downloaded` entries of the Audit Log and the
  journal: who, when, the period, row counts, the package's sha256 and the chain head, never row content) is the only
  independent record: compare the zip's sha256 and the chain head, both printed by the verifier, with it.
- **What the verifier shows.** `tools/verify_evidence_package.py` (one file, Python standard library only) detects
  accidental or partial change to a package, and checks the exported events against the archive's hash chain as it stood at
  build time. It does not show who produced the events, that the archive was never altered by someone who could rewrite it,
  or that `events.ndjson` holds every event of the period (the completeness statement is the builder's own). Events with no
  seal, legacy and snapshot manifests, and report rows with no `event_uuid` are listed as not verified, never counted as
  verified. Get the verifier's sha256 from the signed release, its notes or the signing-key page (see "The evidence package verifier's sha256" under Release signing keys), not from the package.
- **Who can build one.** The environment's owner always can. Other people who see the environment need both *View archived
  reports* and *Build evidence packages* (denied by default; the environment form asks who may). Permission is checked when
  a build starts, on every status read and on every download. On a hosted server a build needs a fresh MFA, as every
  configuration change does; that approval is its own type and never opens or extends the Settings and Updates window, and
  the Settings approval cannot start a build. A package is available only to the person who built it (their sign-in
  session), for 15 minutes after it is finished; then the file is deleted. Packages are written to
  `<data folder>/packages/` (folder 0700, file 0600), deleted when the server starts, and never included in a support bundle.
- **Not covered.** A package that has been downloaded is outside this server's control.
- **Additional login gates.** Building and downloading packages there is intended. The control is the capability: a per-user
  grant for that gate's issuer, or the environment-wide setting. "Owner and people this environment is shared with" allows every
  person who sees the environment, through any gate. To keep packages to the main gate, leave the environment setting at owner
  only and grant per user.

## Supported versions

This project ships one actively-maintained line — only the latest
released version receives fixes. There is no long-term-support branch.
Please update to the latest version before reporting an issue, in case
it's already fixed.

## Supported platforms

OCW supports an operating system or Python version only while its own vendor still issues security fixes for it. Server installs need Debian 12 or newer, or Ubuntu 22.04 or newer, and Python 3.9 has not been supported since OCW 5.69.0. Security fixes go only to supported platforms. From the next release, an upgrade on an unsupported one declines before it changes anything. See [Supported platforms](docs/supported-platforms.md) for the table, the dates and what to do at a cutoff.


## Storage encryption status (5.69.0)

OCW reports whether the storage under its data is encrypted and never says Encrypted without a layer it can name. The detection runs fixed argument lists with no shell (5 seconds each, 15 in total) and reads only what the operating system exposes; the root updater's reading (`upgrade/storage-status.json`, device names, layers and methods, no key material) is trusted only when it is owned by root, no older than 30 hours, not dated in the future and about the same mounts as the application's own reading. A fresh root reading that cannot confirm encryption outweighs the application's, so on a server with a fresh root reading a dm-crypt mapping set up with the null cipher (in either spelling) is never shown as Encrypted. Without a fresh root reading (a root reading older than 30 hours, or none yet) the application's own check cannot see the cipher: it reports Encrypted for a dm-crypt layer it can name, and System health says the root updater has not recorded a reading. The root reading is used only when it covers every path the application checked, on the same mounts. A filesystem the walk cannot follow, a virtual machine, a container and network storage are Can't tell. A declaration is a statement by an administrator (MFA approved, audited, with a review date), shown as a declaration beside the detected reading. "Require encrypted storage" fails closed: an unreadable policy file or an error in the gate counts as on, and `sudo ocw-updater storage require off` is the audited break-glass. Disk encryption protects a disk that is switched off, removed or copied; it does not protect a running system. Pre-upgrade copies of the archive stay unencrypted on the server (the newest 3 are kept). Names shown in Change history come from stored snapshots only and are name and login, never the e-mail address.
