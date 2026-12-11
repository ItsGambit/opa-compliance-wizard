# Supported platforms

OCW supports an operating system or Python version only while its own vendor still issues security fixes for it. About 3 months before each cutoff, the app and the Supported platforms page warn you. At a cutoff, existing servers never break: the in-app upgrade declines, with clear guidance on moving the server to a supported release.

## What is supported

Server installs need Debian 12 or newer, or Ubuntu 22.04 or newer. The installer refuses other distributions, and other Linux distributions are not supported, including hand installs. Desktop installs run on Windows, macOS and Linux. Apple still issues security fixes for Intel Macs, so under this policy they stay supported.

We count support that every user gets without a subscription. That is Debian's security support followed by Debian LTS, and Ubuntu's standard support. Ubuntu's paid Expanded Security Maintenance doesn't count.

| Platform | Vendor support ends | What to know |
|---|---|---|
| Python 3.9 | 31 October 2025: the Python project's security fixes ended | OCW drops Python 3.9 in the next release. If `python3 --version` shows 3.9, you are affected: that is the Mac's built-in Python, Debian 11 servers, Red Hat family 9 hand installs and older python.org installs. Install Python 3.11 or newer; for a server, move to Debian 12 or newer or Ubuntu 24.04. |
| Debian 11 | End of Debian LTS, 31 August 2026 | Not supported. Move to Debian 12 or newer. |
| Python 3.10, on Ubuntu 22.04 only | Standard support ends May 2027 | The warning starts in March 2027. Support is removed in the first release after that. From then on the minimums are Python 3.11, Ubuntu 24.04 and Debian 12. Python 3.10 anywhere else, such as a python.org install, is not supported: the Python project's security fixes ended on 1 October 2026. |
| Debian 12 | End of Debian LTS, 30 June 2028 | |
| Ubuntu 24.04 | Standard support ends May 2029 | |
| Debian 13 | End of Debian LTS, 30 June 2030 | |
| Ubuntu 26.04 | Standard support ends May 2031 | |

The dates are the vendors' own: [Python](https://devguide.python.org/versions/), [Ubuntu](https://ubuntu.com/about/release-cycle) and [Debian](https://wiki.debian.org/LTS). Python 3.10 stays supported only on Ubuntu 22.04, which keeps fixing its own copy until then. This page was last checked against them on 10 December 2026.

## What happens at a cutoff

From the next release, OCW warns in the app about 3 months before a cutoff and the upgrade declines with a clear message naming the release. Until then, check this page.

- **Existing servers keep running.** Nothing is switched off and no data is touched.
- **Security fixes go only to supported platforms.** A server on an unsupported release stays on the version it has until it is moved.

## Move a server to a supported release

Move to a new server. Keep the old one until the new one works.

1. Take the full backup set, as [Backups and restore](hosting.md#backups-and-restore) describes. It is more than the data folder: the archive, the audit log, the stored credentials, and the settings file `/etc/opa-compliance-wizard.env`, which holds the password that opens them, plus the session key, the nginx site and the certificate.
2. Prepare a new server on a supported release, for example Ubuntu 24.04 or Debian 12 or 13.
3. Install OCW on it with the [server guide](install-server.md), using the same `--server-name`.
4. Restore the backup onto it with the restore drill in [Backups and restore](hosting.md#backups-and-restore).
5. Keep the old server until the new one passes the restore checks. Then retire it.

Do not upgrade the operating system in place: the app's Python environment is tied to the system Python, and a release upgrade replaces that Python, so the app can fail to start.

## Check your versions

On a server:

```bash
cat /etc/os-release
python3 --version
```

The first command shows `PRETTY_NAME`, for example `Ubuntu 24.04 LTS`. On Debian, `check-support-status` (from the debian-security-support package) lists installed packages that security support does not cover. On a computer, run `python3 --version` (on Windows, `py -3 --version`) in a terminal. See [Install on your computer](install-computer.md#check-that-you-have-python) if the command is not found.
