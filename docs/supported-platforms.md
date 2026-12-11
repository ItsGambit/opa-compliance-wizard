# Supported platforms

OCW supports an operating system or Python version only while its own vendor still issues security fixes for it. About 3 months before each cutoff, the app and this page warn you. At a cutoff, existing servers never break: the in-app upgrade declines, with clear guidance on moving the server to a supported release.

## What is supported

Server installs need Debian 12 or newer, or Ubuntu 22.04 or newer. The installer refuses other distributions. Desktop installs run on Windows, macOS on Apple silicon, and Linux.

We count support that every user gets without a subscription. That is Debian's security support followed by Debian LTS, and Ubuntu's standard support. Ubuntu's paid Expanded Security Maintenance doesn't count.

| Platform | Supported until | What to know |
|---|---|---|
| Python 3.9 | 31 October 2025: the Python project's security fixes ended | Support is removed in the next release. It only affects desktop installs that use a Mac's built-in Python. Those users install a current Python from python.org or a package manager. |
| Python 3.10 and Ubuntu 22.04 | Standard support ends May 2027 | The warning starts in March 2027. Support is removed in the first release after that. From then on the minimums are Python 3.11, Ubuntu 24.04 and Debian 12. |
| Debian 12 | End of Debian LTS, 30 June 2028 | |
| Ubuntu 24.04 | Standard support ends May 2029 | |
| Debian 13 | End of Debian LTS, 30 June 2030 | |
| Ubuntu 26.04 | Standard support ends May 2031 | |

The dates are the vendors' own: [Python](https://devguide.python.org/versions/), [Ubuntu](https://ubuntu.com/about/release-cycle) and [Debian](https://wiki.debian.org/LTS). Python 3.10 stays supported only on Ubuntu 22.04, which keeps fixing its own copy until then. This page was last checked against them on 10 December 2026.

## What happens at a cutoff

- **Existing servers keep running.** Nothing is switched off and no data is touched.
- **The in-app upgrade declines.** It checks the system first and stops before it changes anything. Its message says which release the server needs to move to.
- **Security fixes go only to supported platforms.** A server on an unsupported release stays on the version it has until it is moved.

## Move a server to a supported release

1. Back up the server's data folder first (the [upgrade guide](upgrading.md) says how backups work).
2. Prepare a server on a supported release (for example Ubuntu 24.04 or Debian 12 or 13), or upgrade the operating system in place using your distribution's own instructions.
3. Install OCW on it with the [server guide](install-server.md), or, if you upgraded in place, run the upgrade as usual.

## Check your versions

On a server:

```bash
cat /etc/os-release
python3 --version
```

The first command shows `PRETTY_NAME`, for example `Ubuntu 24.04 LTS`. On a computer, run `python3 --version` (on Windows, `py -3 --version`) in a terminal. See [Install on your computer](install-computer.md#check-that-you-have-python) if the command is not found.
