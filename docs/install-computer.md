# Install on your computer

This guide puts OPA Compliance Wizard on your own Windows, Mac or Linux computer. It is the quickest way to try the tool, build
reports and prepare evidence. You do not need to be technical: every step says where to click, what to type and what you should see.
(OPA is short for Okta Privileged Access.)

Apart from Python, if you need it, everything the tool installs goes into one folder, which you can delete later.

- **Time:** about 15 minutes of your own work, plus the first *sync*. A sync is the tool reading the newest records from Okta and
  OPA into its own long-term copy, called the *archive*. It runs by itself.
- **You need help from:** your OPA administrator and your Okta administrator, for five values (see "What to have ready").
- **You do not need:** a server, a web address, or permission to install software for the whole company.

A first report only **reads** from OPA and Okta, so ask your Okta administrator for an API token created by a dedicated Read-only Administrator account (OPA has no read-only role today; see [What to get before you start](what-you-need.md)). The download contains no code that creates, changes or deletes anything there. The one
part of the tool that does (Folder Builder) is a separate add-on that you do not install for this guide.

> [!NOTE]
> **One limit to know first.** On your own computer the daily sync only runs while the tool is open and the computer is awake. If
> it was closed or asleep, nothing is lost: the next time you open it, it fetches everything Okta published since the last sync, as
> long as you open it within Okta's 90 days. For an archive that fills by itself, or for a team, a server is the better choice. That
> install is usually done by an IT person or server administrator: give them [Install on a server](install-server.md).

## What to have ready

1. **Five values from your administrators.** Ask for them now, because waiting for them is the slowest part.
   [What to get before you start](what-you-need.md) says who to ask and has two messages you can copy and send.
   - OPA base domain
   - OPA team name
   - OPA service-user key ID and key secret
   - Okta URL
   - Okta API token
2. **A computer** with Windows 11, macOS, or Linux, and an internet connection.
3. **A web browser,** such as Chrome, Edge, Firefox or Safari.
4. **Python 3.10 or newer.** Python is a free program that this tool needs in order to run. "Check that you have Python" below
   shows how to check whether you have it and how to get it. See [Supported platforms](supported-platforms.md) for which Python versions are supported.

You do **not** need Node.js. If you see that name on the screen later, the guide tells you what to answer.

Words such as environment, archive and service user are explained in the [glossary](glossary.md).

## How to use the commands in this guide

Some steps ask you to type a **command**: a line of text that tells the computer to do one thing. You type commands in a program
called a **terminal**: a plain window, usually with light text on a dark background, where you type a line and press Enter.

You never need to type a command by hand, and the numbered steps in this guide only create and fill that one folder. For each
command:

1. Copy it. On the website, use the **Copy** button on the command. On GitHub, use the copy icon in the corner of the box.
2. Click inside the terminal window.
3. Paste it: **Cmd+V** on a Mac, **Ctrl+V** on Windows, **Ctrl+Shift+V** on Linux.
4. Press **Enter**.

A command has finished when the terminal shows its **prompt** again: the short text at the start of the line where you type. On a
Mac the prompt ends with `%`, on Linux with `$`, and on Windows with `>`.

## Open a terminal

**On a Mac**

1. Hold **Cmd** and press the **Space bar**. A search box opens.
2. Type `Terminal` and press **Enter**.

```console A new Terminal window on a Mac
you@laptop ~ %
```

**On Windows**

1. Click the **Start** button, or press the **Windows** key.
2. Type `PowerShell`.
3. Click **Windows PowerShell** in the list. Do not choose "Run as administrator". That would give the window control of the whole
   computer, and this tool does not need it.

```console A new PowerShell window on Windows
Windows PowerShell
Copyright (C) Microsoft Corporation. All rights reserved.

PS C:\Users\you>
```

**On Linux**

1. Open your list of applications.
2. Search for `Terminal` and open it. On many systems **Ctrl+Alt+T** does the same.

```console A new terminal window on Linux
you@laptop:~$
```

Your window shows your own name where the examples show `you`. Keep this window open for the next steps.

## Check that you have Python

1. Copy this command, paste it into the terminal and press Enter.

   Mac or Linux:

   ```bash Mac or Linux
   python3 --version
   ```

   Windows:

   ```powershell Windows
   py -3 --version
   ```

2. Look at the answer.

   ```console What you should see (your numbers may differ)
   Python 3.12.4
   ```

   If the number is **3.10 or higher**, go on to **Step 1. Download the tool**. Read the part after the dot as a whole number: 3.10, 3.11 and 3.12 are all
   higher than 3.9. Python 3.9 and older are too old and are refused (Python 3.9 stopped getting security fixes on 31 October 2025). A Mac's built-in Python is 3.9: install the current Python from python.org/downloads. If you ran the tool before on Python 3.9, its `.venv` folder was made with that Python: the launcher moves it aside to `.venv-py3.9-old` (your data is not in it; delete it once the dashboard runs) and makes a new one with the Python you have now.

**If you see something else**

- **A message such as `command not found`, `is not recognized`, or a lower number than 3.10:** Python is missing or too old. Open
  <https://www.python.org/downloads/> in your browser, download Python and install it like any other program. **On Windows, tick the
  box "Add python.exe to PATH"** on the first screen of the installer. Then close the terminal, open a new one and run the check
  again.
- **On a Mac, a window offers to install "command line developer tools":** that is macOS offering its own copy of Python. Click
  **Install**, wait for it to finish, and run the check again.
- **On Windows, the Microsoft Store opens:** close it and install Python from the address above instead.

## Step 1. Download the tool

1. Open <https://github.com/ItsGambit/opa-compliance-wizard/releases/latest> in your browser. This is the page of the newest
   release.
2. Scroll down to the heading **Assets**.
3. Click the file named `ocw-X.Y.Z.tar.gz`. The three numbers are the version. Your browser saves the file in your **Downloads**
   folder, the place where your browser keeps the files it downloads.

<!-- site:download -->

> [!WARNING]
> **Download only that file.** Do not use the green **Code** button or the files named "Source code". They look similar but they
> are not the finished tool, and it will not start from them.

Leave the file where it is. Do not double-click it or unzip it yourself: the next part does that.

### Unpack it into its own folder

The download is one packed file, like a zip file. This part makes a new folder named `opa-wizard` in your home folder (the folder
that holds your Documents and Downloads) and unpacks the tool into it.

1. Copy the command for your computer, paste it into the terminal and press Enter. If your file has a different version number,
   change the three numbers in the command to match your file's name first.

   Mac or Linux:

   ```bash Mac or Linux
   mkdir ~/opa-wizard && tar -xzf ~/Downloads/ocw-X.Y.Z.tar.gz -C ~/opa-wizard && cd ~/opa-wizard
   ```

   Windows:

   ```powershell Windows
   $f = "$HOME\Downloads\ocw-X.Y.Z.tar.gz"; $d = "$HOME\opa-wizard"; if (-not (Test-Path $f)) { "Stopped: $f was not found. Nothing was changed." } elseif (Test-Path $d) { "Stopped: the folder $d already exists. Nothing was changed." } else { mkdir $d | Out-Null; tar -xzf $f -C $d; cd $d }
   ```

   On a Mac, a window may ask whether Terminal may access files in your Downloads folder. Click **Allow** (or **OK**).

2. Check that it worked. When it works the command prints nothing, and the prompt now shows the new folder:

   ```console What you should see on a Mac
   you@laptop opa-wizard %
   ```

   ```console What you should see on Windows
   PS C:\Users\you\opa-wizard>
   ```

**If you see something else**

- **`Stopped: ... was not found`** (Windows), or a message from `tar` that the file could not be opened or found (Mac or Linux): the file name in the command is not
  the name of the file you downloaded, or the file is not in Downloads. Open your Downloads folder, read the file's exact name, and
  put that name in the command. On a Mac or Linux, first remove the empty folder the command just made, with the command below, then
  try again.

  ```bash Mac or Linux: remove the empty folder
  rmdir ~/opa-wizard
  ```

- **`Stopped: the folder ... already exists`** (Windows) or **`File exists`** (Mac or Linux): a folder named `opa-wizard` is already
  there. The command never touches an existing folder. If it holds an earlier install of this tool, do not unpack over it: see
  [Upgrading](upgrading.md#upgrade-a-computer-install). Otherwise use another name, such as `opa-wizard-2`, everywhere in the
  command.
- **On Windows, `tar` printed an error and the folder is empty:** the download is probably incomplete. Download the file again, and
  use another folder name, such as `opa-wizard-2`, everywhere in the command.
- **On a Mac, `Operation not permitted`:** Terminal was not allowed to read your Downloads folder. Open **System Settings**, then
  **Privacy & Security**, then **Files and Folders**, and switch on **Downloads Folder** under Terminal. Remove the empty folder
  with the `rmdir` command above, and try again.
- **On a Mac the file in Downloads ends in `.tar` or is a folder:** Safari unpacked it for you. In Safari open **Settings**, then
  **General**, untick **Open "safe" files after downloading**, and download the file again.

Nothing checks this first download for you (later upgrades are checked automatically). That is acceptable for a trial. To check
it, see [Check a download](verifying-releases.md).

## Step 2. Start it

1. Run the start command.

   Mac or Linux: copy this command, paste it into the same terminal and press Enter.

   ```bash Mac or Linux
   python3 launch.py
   ```

   Windows: copy this command, paste it into the same PowerShell window and press Enter.

   ```powershell Windows
   py -3 launch.py
   ```

   On Windows you can instead open the `opa-wizard` folder in File Explorer and double-click **Start OPA Compliance Wizard.bat**.
   If Windows shows "Windows protected your PC", click **More info**, then **Run anyway**.

2. **The first start asks a question about Node.js. Type `n` and press Enter.** The lines above the question say that Node.js is
   missing. That is expected, and nothing is wrong.

   **On some computers there is no question** (most Macs, for example). You see the lines below instead. **Ignore them: do not
   install Node.js, and do not start again.** The tool carries on by itself; wait for the next question.

   ```console What you may see instead of the first question
   Could not find a supported package manager (winget/brew/apt-get/dnf/pacman/zypper) to install Node.js automatically.
   Please install it manually from https://nodejs.org/ (LTS release), then run this launcher again.
   Continuing with the existing frontend build in ...
   ```

   ```console The first question (the lines above it differ by computer)
   Checking prerequisites...
   Node.js is missing (not found; this frontend's build tool needs ^20.19.0 or >=22.12.0).
   ...
   Install/upgrade Node.js now? [y/N]:
   ```

   The tool then prints a warning that "the dashboard likely won't start correctly without it". That warning does not apply to the
   file you downloaded: it already contains everything Node.js would build.

3. **It then asks to install its Python packages. Type `y` and press Enter.**

   ```console The second question
   The Python package 'keyring' (encrypted credential storage) isn't installed yet.
   It will be installed into a virtual environment for this project: /Users/you/opa-wizard/.venv
   Create it and run 'pip install -r requirements.txt' there now? [y/N]:
   ```

   This downloads a few small packages into a folder named `.venv` inside `opa-wizard`. "Virtual environment" is only the name for
   that folder of packages. Nothing is installed anywhere else on your computer. It takes about a minute. Many lines that start with `Collecting` and `Using cached` scroll past: that is normal.

4. **The Node.js question appears a second time. Type `n` and press Enter again.** If you saw the "Please install it manually" lines
   in item 2, you see them again here instead. Ignore them again.

5. Wait for the last lines.

   ```console What you should see at the end
   Frontend build is up to date.
   Starting OPA Compliance Wizard server...
   No credentials required to start -- if none are configured yet, the dashboard
   itself will prompt you to set up an environment on first load.
   Press Ctrl+C to stop.
   ```

   After these, lines that start with `{` keep appearing. They are the tool's own log and are normal, including one that mentions
   the "open-file limit", which matters only on a busy server.

6. Your browser opens the tool at <http://127.0.0.1:8766/>. That address means "this computer": the tool is not on the internet,
   and nobody else can open it. If the browser does not open by itself, type that address into the address bar: the box at the top of the browser that shows web
   addresses.

> [!IMPORTANT]
> **Leave the terminal window open.** The tool runs inside it, and closing the window stops the tool. To stop it on purpose, click in
> the terminal, hold **Ctrl** and press **C**.

The next time, open a terminal and run the two commands below. It may ask the Node.js question once more: type `n` and press
Enter. (Or it shows the "Please install it manually" lines again: ignore them.) Then it starts.

```bash Mac or Linux: start it again
cd ~/opa-wizard
python3 launch.py
```

```powershell Windows: start it again
cd $HOME\opa-wizard
py -3 launch.py
```

## Step 3. Connect OPA and Okta

The browser shows a page titled **Set up OPA Compliance Wizard**, with a form under **Connect an environment**. An *environment*
is one saved connection: your OPA team and your Okta org.

<!-- site:shot g-connect -->

> [!IMPORTANT]
> **Fill in the two Okta fields, even though the form calls them optional.** The heading above them says "optional, only needed
> to create new groups". That label is out of date. Without the Okta URL and the Okta API token the tool reads only OPA, and there
> is no System Log archive and no Okta report.

1. Fill in the form from the five values your administrators gave you.

   | Field | What to type |
   |---|---|
   | **Label** | Any short name for this connection, such as `prod`. |
   | **Base Domain** | Your OPA base domain, for example `yourorg.pam.okta.com`. Leave out `https://`. |
   | **Team Name** | Your OPA team name, for example `yourteam-pam`. |
   | **Key ID** | The key ID of the OPA service user. |
   | **Key Secret** | The key secret of the OPA service user. |
   | **Okta URL** | Your Okta address, for example `https://yourorg.okta.com`. Not the address with `-admin` in it. |
   | **Okta API Token** | The Okta API token. |

2. Leave **Who can build evidence packages** as it is.
3. Click **Save & Connect**. The tool tests the connection straight away. When it works, the **Overview** page opens.

Your key secret and token are kept in your computer's own encrypted store for passwords (Windows Credential Locker, macOS Keychain,
or the Secret Service on Linux). They are not written into a file.

**If you see something else**

- **"Could not connect":** check the base domain (no `https://`), the team name and the key. OPA's own message is shown under the
  form. If all three look right, ask your OPA administrator to check the key.
- **An error that mentions the keyring (Linux only):** the tool needs the desktop's password store, such as GNOME Keyring or
  KWallet. A normal desktop has one. A computer without a desktop does not: use [Install on a server](install-server.md) there.

## Step 4. Fill the archive

Okta keeps only the last 90 days of its System Log, its record of what happened. The tool keeps what it reads, so the sooner you
start, the more history you hold. This step fetches those 90 days and then switches on the daily sync.

The Overview shows a card titled **Finish setting up**.

<!-- site:shot g-finish-setup -->

1. On that card, click **Open sync settings**. (Another way to the same place: **Settings** in the menu, then **Environments**,
   then **Sync settings** on your environment's row.)

2. Tick **Enable scheduled refresh**.

   <!-- site:shot g-sync-settings -->

3. Click **Save**. The first time, the page asks how to start the archive.
4. Choose **Backfill last 90 days (live)**. The other choices are **Import from a CSV export** and **Start fresh**, which keeps no
   history.

   <!-- site:shot g-first-choice -->

5. Click **Continue**. This starts fetching the 90 days. You can keep using the tool while it works.
6. Wait until the line at the bottom of the page says **Last refresh**, followed by a date and time. This can take a few minutes,
   or more than an hour for a very busy organization.

   <!-- site:shot g-footer -->

7. Click **Sync now** on that same line, once. It reads OPA and the rest of Okta as well, and from now on the daily run does the
   same job.

**How long it takes** depends on how busy your organization is. A very busy one can take well over an hour for the 90 days.

**How to tell it worked:** click **Compliance Reports** in the menu. Report cards such as MFA Enforcement and Provisioning show
numbers of events. Click a card to see a table with **User**, **Action**, **Timestamp** and **Affected Resource** columns.

<!-- site:shot reports -->

A card that shows nothing may simply have had no such events in that period. If *every* report is empty, see "If you get stuck"
below. A tour of every page is in [Features](features.md).

## Where your data is kept

Everything the tool keeps is in the `opa-wizard` folder: the archive (`audit_store.db`), its own audit log (`audit_log.jsonl`) and
your settings.

> [!WARNING]
> **Deleting the `opa-wizard` folder deletes your archive,** and Okta no longer has the events older than 90 days. Back the folder
> up. Keep it on an encrypted disk (FileVault on a Mac, BitLocker on Windows, LUKS on Linux): the archive holds people's names
> and email addresses, and the tool does not encrypt it. A company laptop usually has this switched on. If you are not sure, ask
> your IT team.

To keep the data in a different folder, a technical colleague can set `OPA_DATA_DIR` before the tool starts. It is an environment
variable: a named value that a program reads when it starts.

## If you get stuck

Find the message you see in this list first.

- **`No Python 3.10 or newer was found`**, or **`Python ... is below the minimum this dashboard needs`:** install Python (see "Check that you have Python"),
  open a **new** terminal window, and start again.
- **`its bundled SQLite ... is below the 3.35.0`:** your Python is too old inside. Install a current Python (see "Check that you have
  Python").
- **`Port 8766 is in use by PID ...`**, **`Port 8766 is already in use by something we couldn't identify`**, or a line that says
  **`Could not take the port after several attempts`:** something else on your computer is already using the number 8766, often a
  copy of the tool in another terminal window. Find that window and use it, or close it and start again. If another program uses
  that number, start the tool with a different one: `python3 launch.py --port 8800` (Windows: `py -3 launch.py --port 8800`), and
  open `http://127.0.0.1:8800/` in the browser.
- **It says a dashboard from this folder is "still running" and asks to stop it:** that is a leftover from an earlier session. Type
  `y` and press Enter.
- **`Could not create the virtual environment`** (Debian or Ubuntu Linux): run `sudo apt-get install python3-venv`, then start
  again.
- **`ERROR: npm is not available and there is no frontend build`:** you unpacked a "Source code" download. Go back to step 1 and
  download the file whose name starts with `ocw-`.
- **The package download in step 2 fails with a network error:** some company networks only let programs reach the internet
  through a *proxy*. Ask your IT team; they will know whether you need the `https_proxy` setting. With no internet at all, see
  [Without internet access](upgrading.md#without-internet-access-offline).
- **"No Okta URL/API token configured for this environment":** open **Settings**, then **Environments**, click **Edit** on your
  environment, and fill in the Okta URL and the Okta API token (step 3).
- **Every report is empty after the first sync:**
  1. Check that the line at the bottom of the page says **Last refresh** and not that something did not complete.
  2. Check the date range on the report.
  3. Ask your Okta administrator whether the token still works. Okta switches off a token that is not used for 30 days, or whose
     admin account was deactivated.
  4. Click **Sync now** again.

**Still stuck? Ask for help.** Open an issue at <https://github.com/ItsGambit/opa-compliance-wizard/issues> and say:

- which step of this guide you were on;
- your computer's system (Windows, Mac or Linux) and the version of the tool (the three numbers in the file name);
- the exact words of the message you saw.

> [!CAUTION]
> **Never paste a key secret, an API token or a password into an issue,** and leave out names of people, your company's Okta
> address and anything from your archive. Issues are public. To report a security problem, use a private report as
> [SECURITY.md](../SECURITY.md) describes.

## Next

- Learn what each page does: [Features](features.md).
- Build a package for your auditor: [Evidence packages](evidence-package.md).
- Update to a newer release later: [Upgrade a computer install](upgrading.md#upgrade-a-computer-install). An upgrade keeps your
  data.
- Remove the tool: close it and delete the `opa-wizard` folder. Copy `audit_store.db` somewhere safe first if you want to keep the
  archive. To remove the saved key and token as well, delete them from your computer's password store: search for
  `opa-compliance-wizard` in **Keychain Access** on a Mac, in **Credential Manager** on Windows, or in **Passwords and Keys** on
  Linux.
- For technical readers who prefer the command line to the dashboard: [the CLI guide](hosting.md#running-it-as-a-cli-instead).
