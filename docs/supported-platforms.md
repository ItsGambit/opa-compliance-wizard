# Supported platforms

OCW supports an operating system or Python version only while its own vendor still issues security fixes for it. Since OCW 5.69.0, the app warns about 3 months before a cutoff, and at a cutoff the upgrade declines before it changes anything; existing servers keep running.

## What is supported

Server installs need Debian 12 or newer, or Ubuntu 22.04 or newer. The installer refuses other distributions. You can still install by hand on another Linux distribution, but that is not tested, and the same rule applies to it: its distribution must be in its vendor's security support that needs no subscription, and the Python minimum applies. Desktop installs run on Windows 11, macOS and Linux.

We count support that every user gets without a subscription. That is Debian's security support followed by Debian LTS, and Ubuntu's standard support. Ubuntu's paid Expanded Security Maintenance doesn't count.

| Platform | Vendor support ends | What to know |
|---|---|---|
| Python 3.9 | 31 October 2025: the Python project's security fixes ended | OCW has not supported Python 3.9 since OCW 5.69.0: the upgrade declines on it, before it changes anything. If `python3 --version` shows 3.9, you are affected: that is the Mac's built-in Python, Debian 11 servers, Red Hat family 9 hand installs and older python.org installs. Install Python 3.11 or newer; for a server, move to Debian 12 or newer or Ubuntu 24.04. |
| Debian 11 | End of Debian LTS, 31 August 2026 | Not supported. Move to Debian 12 or newer. Debian 11 also cannot run OCW 5.68.0 or later for another reason: its SQLite is 3.34 and OCW needs 3.35, so both refuse it. |
| Python 3.10, on Ubuntu 22.04 only | Standard support ends May 2027 | Python 3.10 anywhere else, such as a python.org install, is not supported: the Python project's security fixes ended on 1 October 2026. Install Python 3.11 or newer. On Ubuntu 22.04 the warning starts in March 2027. Support is removed in the first release after that. From then on the minimums are Python 3.11, Ubuntu 24.04 and Debian 12. |
| Debian 12 | End of Debian LTS, 30 June 2028 | |
| Ubuntu 24.04 | Standard support ends May 2029 | |
| Debian 13 | End of Debian LTS, 30 June 2030 | |
| Ubuntu 26.04 | Standard support ends May 2031 | |
| Windows 10 | 14 October 2025 | Not supported. Microsoft's free support ended, and paid Extended Security Updates don't count. Move to Windows 11. |
| Windows 11 | In support | Use a version Microsoft still patches. |
| macOS | Releases Apple still patches | Apple publishes no end dates, so we count a release while Apple's security releases page shows fixes for it. On 9 November 2026 that was macOS 27, 26 and 15; macOS 14 and older are not supported. Intel Macs stay supported while Apple patches a release they can run. |
| Desktop Linux | Same rule as servers | Your distribution must be in its vendor's security support that needs no subscription, and the Python minimum applies. |

The dates are the vendors' own: [Python](https://devguide.python.org/versions/), [Ubuntu](https://ubuntu.com/about/release-cycle) and [Debian](https://wiki.debian.org/LTS). Python 3.10 stays supported only on Ubuntu 22.04, which keeps fixing its own copy until then. This page was last checked against them on 10 December 2026.

## What happens at a cutoff

Since OCW 5.69.0, OCW warns in the app about 3 months before a cutoff (the Platform support item in System health) and the upgrade declines with a clear message naming the release.

- **Existing servers keep running.** Nothing is switched off and no data is touched.
- **Security fixes go only to supported platforms.** A server on an unsupported release stays on the version it has until it is moved.

## Encrypted backups: x86_64 only

Encrypted backups (5.72.0) are tested on x86_64 Linux servers only. They use the `cryptography` library's post-quantum support, which is installed from the same
hashed wheels as the rest of the app, and the tests and checks that make a file and open it with the age and rage programs were run on x86_64. aarch64 (ARM) is not
tested; it is added when someone asks for it. On a server where the library cannot make post-quantum keys, backups stop and System health says so, and nothing is written.
To open a backup you need age 1.3.0 or newer, or rage 0.13.0 or newer, on your own computer.

## Move a server to a supported release

Move to a new server. Keep the old one until the new one works.

1. Take the full backup set, as [Backups and restore](hosting.md#backups-and-restore) describes (an encrypted OCW backup, or the hand-made set). It is more than the data folder: the archive, the audit log, the stored credentials, and the settings file `/etc/opa-compliance-wizard.env`, which holds the password that opens them, plus the session key, the nginx site, the certificate and any additional login gates.
2. Prepare a new server on a supported release, for example Ubuntu 24.04 or Debian 12 or 13.
3. Install OCW on it with the [server guide](install-server.md), using the same `--server-name`.
4. Restore the backup onto it with the restore drill in [Backups and restore](hosting.md#backups-and-restore).
5. Test the new server before you switch, for example with `curl --resolve opa.example.com:443:203.0.113.10 https://opa.example.com/healthz`, using your own server name and the new server's address.
6. Point the DNS name at the new server, and use the same certificate: Okta's redirect addresses and the certificate are tied to that name.
7. Keep the old server until the new one passes the restore checks. Then retire it.

Events written to the old server after the backup are not copied. The new server's first sync fetches them again from Okta (up to 90 days back). Stop the old server's sync, or take the backup last, if you need them exactly.

Do not upgrade the operating system in place: the app's Python environment is tied to the system Python, and a release upgrade replaces that Python, so the app can fail to start.

## Check your versions

On a server:

```bash
cat /etc/os-release
python3 --version
```

The first command shows `PRETTY_NAME`, for example `Ubuntu 24.04 LTS`. On Debian, `check-support-status` (from the debian-security-support package) lists installed packages that security support does not cover. On a computer, run `python3 --version` (on Windows, `py -3 --version`) in a terminal. See [Install on your computer](install-computer.md#check-that-you-have-python) if the command is not found.
