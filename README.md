<p><img src="frontend/public/logo.svg" alt="" height="40"></p>

# OPA Compliance Wizard

*Evidence for OPA audits.*

**OPA Compliance Wizard keeps a long-term archive of your Okta and Okta Privileged Access (OPA) activity and turns it into reports
and an evidence package for your auditor.**

Okta keeps its System Log for only 90 days, and most audits ask for 12 months or more. This tool reads the log (and what OPA holds)
on a schedule, keeps it for as long as you choose, and gives you ready-made reports grouped under SOC 2 criteria. The grouping is
labelled *proposed*; ISO 27001 and SOX are planned, not mapped. It supplies the underlying evidence; it does not produce a finished
SOC 2, SOX or ISO 27001 report. Reports and the archive only **read** from your tenant, so create the Okta API token from a dedicated Read-only Administrator account; OPA has no read-only role today ([What to get before you start](docs/what-you-need.md)). The download contains no code that creates,
changes or deletes anything in OPA or Okta. **Folder Builder** is a separate, signed
[add-on](docs/folder-builder-addon.md) that you install only if you want it: it creates OPA vault folders, resource groups, projects and
access policies (from a CSV file or a visual tree), with a credential of its own (environments that used it before 5.62.0 keep their reporting credential until one is entered) and, on a server, a fresh second factor at most 10 minutes old before any change.

*An independent open-source tool. Not affiliated with or endorsed by Okta, Inc. Okta and Okta Privileged Access are trademarks of
Okta, Inc.*

## Choose how to run it

**Get these before you start** (ask your administrators; [who to ask and a message to copy](docs/what-you-need.md)): your OPA base
domain and team name, an OPA service-user key ID and secret, your Okta URL, and an Okta API token.

On a computer, download the **release file** (`ocw-X.Y.Z.tar.gz`, under **Assets** on the
[latest release](https://github.com/ItsGambit/opa-compliance-wizard/releases/latest)), not the green **Code** button: the release
already contains the finished web pages. On a server you do not download anything yourself; the installer does.

|  | On your computer | On a server |
|---|---|---|
| **Who it is for** | One person who wants to try it, build reports, or prepare evidence for an audit | A team that shares the archive, signs in with Okta, and wants it to fill up every day without anyone present |
| **What you need** | Windows, macOS or Linux; Python 3.9 or newer; a browser; the five values above | A Debian 12+ or Ubuntu 22.04+ server with root access and a web address (DNS name); an Okta org (Identity Engine) where you can create an app and a group; the same five values |
| **Daily sync runs** | Only while the tool is open and the computer is awake | Always |
| **Sign-in** | None (it listens on your computer only) | Okta; settings changes, upgrades and evidence package builds ask for a fresh second factor |
| **Time** | About 10 minutes of your work, plus the first sync | About 30 minutes, plus the first sync |
| **Start here** | [Install on your computer](docs/install-computer.md) | [Install on a server](docs/install-server.md) |

New to the words used here (environment, archive, service user)? See the [glossary](docs/glossary.md).

## Where to go next

| I want to... | Go here |
|---|---|
| Try it on my own computer | [Install on your computer](docs/install-computer.md) |
| Run it for a team, with Okta login | [Install on a server](docs/install-server.md) |
| Know what to ask the OPA and Okta administrators for | [What to get before you start](docs/what-you-need.md) |
| Install on another Linux, or see every step | [Install on a server by hand](docs/install-server-manual.md) |
| Upgrade, roll back, or install without internet | [Upgrading](docs/upgrading.md) |
| Check which operating systems and Python versions are supported, and until when | [Supported platforms](docs/supported-platforms.md) |
| Read the support-bundle rules for a failed upgrade | [The support bundle](docs/upgrading.md#the-support-bundle) |
| Check a download, or handle a signing-key problem | [Verifying releases](docs/verifying-releases.md) |
| Learn what each page does | [Features](docs/features.md) |
| Build an evidence package for an auditor, or check one | [Evidence packages](docs/evidence-package.md), [format and checking](docs/evidence-package-format.md) |
| Operate a server: settings, backups, sign-in rules, second Okta org | [Hosting reference](docs/hosting.md) |
| Watch the server's health, set up alerts, read the logs | [Monitoring OCW](docs/monitoring.md) |
| Find out what went wrong from an error's reference, and what to send | [Troubleshooting with the diagnostics bundle](docs/troubleshooting.md) |
| Install or remove the Folder Builder add-on, and what it can change | [The Folder Builder add-on](docs/folder-builder-addon.md) |
| Use the command line instead of the dashboard | [CLI guide (Folder Builder add-on)](docs/hosting.md#running-it-as-a-cli-instead) |
| Look up an Okta/OPA API quirk | [API notes](docs/api-notes.md) |
| See what changed between versions | [CHANGELOG.md](CHANGELOG.md) |
| Publish a release (maintainers) | [Releasing](docs/releasing.md) |
| Contribute a fix or feature | [CONTRIBUTING.md](CONTRIBUTING.md) |
| Report a security issue privately | [SECURITY.md](SECURITY.md) |

## Supported platforms

OCW supports an operating system or Python version only while its own vendor still issues security fixes for it. About 3 months before each cutoff, the app and the Supported platforms page warn you. At a cutoff, existing servers never break: the in-app upgrade declines, with clear guidance on moving the server to a supported release.

| Platform | Supported until |
|---|---|
| Python 3.9 | 31 October 2025: the Python project's security fixes ended. Support is removed in the next release. |
| Python 3.10 and Ubuntu 22.04 | Standard support ends May 2027. The warning starts in March 2027. |
| Debian 12 | End of Debian LTS, 30 June 2028 |
| Ubuntu 24.04 | Standard support ends May 2029 |
| Debian 13 | End of Debian LTS, 30 June 2030 |
| Ubuntu 26.04 | Standard support ends May 2031 |

We count support that every user gets without a subscription. That is Debian's security support followed by Debian LTS, and Ubuntu's standard support. Ubuntu's paid Expanded Security Maintenance doesn't count.

Server installs need Debian 12 or newer, or Ubuntu 22.04 or newer. Desktop installs run on Windows, macOS on Apple silicon, and Linux. Full details: [Supported platforms](docs/supported-platforms.md).

## Watching the server (5.59.0)

On a server, administrators get a **System health** page (OK, Warning, Critical, with what to do and warnings before a limit is
reached), a **Logs** page for the server's own redacted log, alerts to a chat webhook or an e-mail address (off until you set one), and
errors that say what happened and give a reference to search for. See [Monitoring OCW](docs/monitoring.md) and
[Troubleshooting](docs/troubleshooting.md). A server that is not running cannot alert: add an outside check on `/healthz` too.

## Project status

**Community project, not an official Okta product.** No support commitment, provided as-is under the MIT license (see
[No warranty](#no-warranty)).

Every endpoint, sign-in flow and field name documented here was live-verified against a real OPA/Okta tenant, not just inferred from
Okta's published docs ([API notes](docs/api-notes.md); several entries contradict Okta's own documentation). The security-sensitive code
has had internal review and several AI-assisted security passes, with findings checked and fixed (see [CHANGELOG.md](CHANGELOG.md)).
**No independent third-party security audit has been performed.** If you evaluate this for a production tenant, start with a disposable
or preview org, read the code yourself, and report anything worrying privately ([SECURITY.md](SECURITY.md)).

## No warranty

This tool is provided **as-is, with no warranty of any kind** (see [LICENSE](LICENSE), MIT). It creates and deletes real objects in
your OPA/Okta tenant through real API calls when you use the Folder Builder add-on. **You are responsible for reviewing what it does before you
run it against a production environment**, and you assume all risk of using it. The same notice is shown in the dashboard under
**About** (**Settings** › **About** in the sidebar).

## Security: where credentials are stored

Your OPA key secret and Okta API token are never written to disk in plaintext. They are kept in your operating system's encrypted
credential store (Windows Credential Locker, macOS Keychain, or the Linux Secret Service). **On a server the installer sets up the
application's own keyring**; you do not need a desktop. A server also keeps a settings file (mode 0600) with three generated
secrets: the installer never shows them on screen, but they are in that file, so protect and back it up like a password, a session key and an nginx site that carries a proxy secret: see the
[Hosting reference](docs/hosting.md#backups-and-restore) for what to back up and protect.

This protects secrets **at rest** only. On an unlocked, logged-in computer, any process running as you can read what your keychain
holds, as with any app that uses it. The archive itself (names, e-mail addresses, activity) is **not** encrypted by the tool: keep the
data folder on an encrypted disk ([what is stored](docs/features.md#data-this-tool-stores-locally)). The command-line tool reads
credentials from OS environment variables first, then an optional plaintext `.env` you create yourself, then the dashboard's
encrypted store.

## License

[MIT](LICENSE). See [No warranty](#no-warranty).

## Anchors used by the app

These short sections exist because the application and older messages link to them. The full text is in [Upgrading](docs/upgrading.md) and
[Verifying releases](docs/verifying-releases.md).

### Upgrading

On a server: **Updates** in the app, or `sudo ocw-updater stage <version>` then `sudo ocw-updater apply <version>`. On your computer:
`python3 launch.py upgrade` (Windows: `py -3 launch.py upgrade`). See [Upgrading](docs/upgrading.md), including the one refresh command that servers older than 5.53.1
need first.

### Rollback is code only; restoring data is a separate, typed decision

A rollback puts the previous *code* back and never touches your data; a restore replaces the archive with the pre-upgrade copy and loses
everything archived since. Details: [Rollback and restore](docs/upgrading.md#rollback-is-code-only-restoring-data-is-a-separate-typed-decision).

### If the signing key is compromised

See [Verifying releases](docs/verifying-releases.md#if-the-signing-key-is-compromised).
