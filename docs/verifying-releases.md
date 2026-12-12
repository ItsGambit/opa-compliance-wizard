# Verifying releases

**You do not have to do anything on this page to use the tool.** The server installer checks the release for you, and so does every
upgrade, on a server and on a computer. This page is for people who want to check a download **by hand**, who want to know exactly
what they are trusting, or who need to handle a signing-key problem.

The one download nothing checks for you is the very first one: the installer script on a server, or the release file on a computer.

## What a signature is, in plain words

The project's maintainer holds a secret **signing key**. Every release file is *signed* with it: a small second file, the
**signature**, is made from the release file and the key. Anyone can check a signature with the matching **public key**, which is not
secret and is printed on this page. If even one character of the release file was changed after it was signed, the check fails.

So a passed check tells you: this file is exactly what the holder of the project's key signed. It does not tell you that the
software is free of faults. No independent third-party audit of this installer or the project has been performed.

The program that does the check is named **minisign**. It is a small, free, widely used tool.

## What is signed, and what you trust

Every release has two files that matter: `ocw-<version>.tar.gz` (the code and the finished web pages) and
`ocw-<version>.tar.gz.minisig` (its signature). Inside the release file a `manifest.json` lists the checksum of every file. Servers
also use `get-ocw.sh` (the installer script) and its own `get-ocw.sh.minisig`.

The signing key is held in a cloud key service, and no GitHub credential can use it. A second, different key held at another cloud
provider can only sign a *revocation*: a notice that the main key must no longer be trusted.

When you run the server installer, you trust two things:

1. **`get-ocw.sh` itself**, which you fetch over HTTPS from the project's GitHub release. Everything after it is checked against the
   signing key. To avoid depending on GitHub's account for this first file, check it before you run it (next section).
2. **Your distribution's packages** (signed by your distribution) and the Python packages, which are installed with
   `pip --require-hashes` from the hash-pinned list inside the signed release.

## Check `get-ocw.sh` before running it

Do this on the server, in the terminal window where you are signed in
([how to sign in](install-server.md#1-sign-in-to-the-server)). Copy each command, paste it and press Enter.

1. Install minisign. This works on recent Debian and Ubuntu. Lines about packages scroll past; that is normal.

   ```bash On the server
   sudo apt-get update && sudo apt-get install -y minisign
   ```

2. Download the script and its signature, check the signature, and open the script for reading. This is one block: copy all three
   lines together.

   ```bash On the server: check, then read
   curl -fsSLO https://github.com/ItsGambit/opa-compliance-wizard/releases/latest/download/get-ocw.sh
   curl -fsSLO https://github.com/ItsGambit/opa-compliance-wizard/releases/latest/download/get-ocw.sh.minisig
   minisign -Vm get-ocw.sh -P RWQZ6MDGT7XfiNw30FMcGZ/sL1IZFaHr+f7So4QAvmFg77qt3/Fcr2Ka -H && less get-ocw.sh
   ```

3. Look at what happens.

   **If the check passed,** the script opens on the screen so that you can read it. Use the arrow keys or the space bar to move, and
   press `q` to close it. After you close it you see these two lines above the prompt:

   ```console What you should see when the check passed (your version and the long number will differ)
   Signature and comment signature verified
   Trusted comment: file=get-ocw.sh version=X.Y.Z sha256=...
   ```

   **If the check failed,** the script does not open, and you see:

   ```console What you see when the check failed
   Signature verification failed
   ```

> [!CAUTION]
> **If you see anything other than `Signature and comment signature verified`, stop.** Do not run the script. Delete the two
> files, and report it privately ([SECURITY.md](../SECURITY.md)).

4. Run the installer **only if the check passed**:

   ```bash On the server: run it
   sudo bash get-ocw.sh
   ```

   Then carry on with [Install on a server, step 2](install-server.md#step-2-run-the-installer), from the item "Watch the first
   lines".

The check and the run are two separate blocks on purpose, so that pasting the first one can never run the installer after a failed
check.

### Check the key itself

The release key's id is `88DFB54FC6C0E819`, and the `-P` value above is its minisign public key. The `-H` flag is needed because the
project signs a prehashed form.

That key line is published in the same repository as the script, so by itself it only shows the file matches what GitHub holds.
To check it independently, compare the key id with the one published on a page the project controls outside GitHub:
<https://apps.ruchir.pw/keys/opa-compliance-wizard> (plain text: `/keys/opa-compliance-wizard.txt`). If they differ, **stop** and
report it privately ([SECURITY.md](../SECURITY.md)). Reach that page by a route that does not start in this repository (a link here came
from the same place as the key), for example from your own notes or an address a colleague gave you earlier.

## Check a release tarball by hand

The release file is the one named `ocw-X.Y.Z.tar.gz` (a "tarball" is a packed file, like a zip file). Its signature is the file with
the same name plus `.minisig`, on the same release page under **Assets**. Download both into the same folder.

### With minisign

Use this for a **first** download on a computer. You need minisign on that computer: on a Mac with Homebrew, `brew install minisign`;
on Debian or Ubuntu, `sudo apt-get install minisign`; for Windows, see minisign's own page at <https://jedisct1.github.io/minisign/>.

1. Open a terminal ([how](install-computer.md#open-a-terminal)).
2. Go to the folder with the two files. If they are in Downloads:

   ```bash Mac or Linux
   cd ~/Downloads
   ```

3. Run the check, with your file's real name:

   ```bash Check the release file
   minisign -Vm ocw-X.Y.Z.tar.gz -P RWQZ6MDGT7XfiNw30FMcGZ/sL1IZFaHr+f7So4QAvmFg77qt3/Fcr2Ka -H
   ```

   ```console What you should see (the long number and the time belong to the release)
   Signature and comment signature verified
   Trusted comment: file=ocw-X.Y.Z.tar.gz version=X.Y.Z sha256=... timestamp=...
   ```

If you see `Signature verification failed`, or anything else, **do not unpack or run the file.** Delete it, download it again from
the release page, and check again. If it fails twice, report it privately ([SECURITY.md](../SECURITY.md)).

### With this project's own verifier

Use this when you already have an install you trust, for example to check a newer release before you carry it to a computer without
internet. It needs no extra software and works offline. Run it from the install folder, using that install's own Python (the one
in its `.venv` folder):

```bash Mac or Linux, in the install folder
.venv/bin/python -m server.updater.verify ocw-X.Y.Z.tar.gz ocw-X.Y.Z.tar.gz.minisig --installed-version none
```

```powershell Windows, in the install folder
.venv\Scripts\python -m server.updater.verify ocw-X.Y.Z.tar.gz ocw-X.Y.Z.tar.gz.minisig --installed-version none
```

```console What you should see (one OK line per fact)
OK  signature valid: key 88DFB54FC6C0E819, signed ...
OK  version X.Y.Z, sha256 ...
```

It prints one `OK` line per fact (signature, version, hashes), or `ERROR:` and what to do. On a server with the upgrade layout,
`sudo ocw-updater stage <file>` does the same check and more.

minisign checks the signature and the signed comment. The project's verifier additionally checks the version, the file name, the
manifest of every file inside, and that the key is a current release key. Prefer the project's verifier when you have a trusted
install to run it from. A verifier that came out of the very download you are checking tells you nothing, which is why a first download
is checked with minisign.
(In the repository, the minisign form of any key in `server/release_keys.json` is printed by `tools/release.py pubkey`.)

An evidence package's checking program has its own checksum, published with each release. See
[Evidence packages](evidence-package.md#what-to-send).

## The add-on package

From 5.62.0 a release has a second signed file, `ocw-addon-folder-builder-X.Y.Z.tar.gz` with its `.minisig` (the Folder Builder
add-on; see [The Folder Builder add-on](folder-builder-addon.md)). It is signed with the **same key** and checked by the same rules,
with these differences: its signed comment names the add-on and the version of the tool it is for
(`file=... version=X.Y.Z sha256=... addon=folder-builder core=X.Y.Z`), so a release signature is not accepted as an add-on and an add-on
signature is not accepted as a release; it must be the same version as the tool it is installed next to; and it may contain only an
add-on's own files. The installers do all of this themselves (`sudo ocw-updater addon install`, `python launch.py addon install`).
By hand, with minisign, as for the release: `minisign -Vm ocw-addon-folder-builder-X.Y.Z.tar.gz -P <the release key's line>`, and read the
trusted comment it prints.

## If the signing key is compromised

The project holds two keys in different places: a **primary** that signs releases and a **standby** that can only sign a *revocation*.
If the primary is ever lost or stolen, the maintainers publish a signed `revocation.json` that revokes it and installs a new release
key (and, if needed, a new standby), with a link to a security advisory. It is published in two places: as an asset of a GitHub
release (`revocation`, or `revocation-<serial>` for later ones) and, optionally, at a static address the owner controls
(`OPA_REVOCATION_URL`), so one outage or one compromised account cannot hide it.

What you would see: a release signed by a key you do not know (*"signed by key ... which is not pinned ... apply the published
revocation"*), or by a key marked revoked (*"was revoked ... Do not install it"*). A revoked key's releases are refused, except the
ones the revocation names by version and file checksum as known good.

What to do:

1. **Online:** with the update check on, the server fetches and applies the revocation by itself (recorded in the Audit Log as
   `upgrade.key_revoked`). `get-ocw.sh`, `deploy.sh --release` and the computer upgrade also apply a published revocation before they
   verify. You do nothing.
2. **Offline:** on a trusted computer download `revocation.json` from the project's `revocation` release, copy it over, and run
   `python -m server.updater keys apply-revocation revocation.json` (on a server: `sudo ocw-updater trust apply revocation.json`), or put
   the file next to the release files for `--from-file` / `--from-dir`. It checks the standby key's signature and that the revocation
   is newer than any applied before. Then install the new release as usual.
3. **If you suspect your copy of the keys itself:** compare the key ids with the project's security advisory over a second channel
   before applying anything. If both keys were lost, the advisory tells you to re-pin a new key by hand: on a computer install replace
   `server/release_keys.json` with the published list after checking its key ids through two independent channels; on a server with the
   upgrade layout run `sudo ocw-updater trust add <key.json>` (it takes only an active release key and asks you to type `TRUST`).

Applying a revocation writes `release_keys.local.json` in the data folder (next to the app on a computer install; under `/var/lib/opa-compliance-wizard` on a
server; kept across upgrades, owner-only). The install remembers every
key, its status and the highest revocation serial, so no later release can bring a revoked key back.

For what "revocation" means to the maintainers, and how it is made, see [Releasing](releasing.md).
