"""The add-on wording of the site (5.62.0): which sentences say the download "contains no code that creates, changes or deletes anything".

Those sentences are true only for a release that has Folder Builder as a separate add-on (5.62.0 and later). While website/release.json still
names an older release, the Download button serves code that does write, so the site must not claim otherwise. pages.py carries the new
wording; for a release before ADDON_FROM, apply() swaps each sentence back to the wording the earlier release's site had, and problems()
fails the build if a page still carries the new claim, or if a swap no longer matches (the pages changed and this list did not).
Raising release.json to 5.62.0 (set_release.py v5.62.0) turns the new wording on and these swaps off; they can then be deleted."""

ADDON_FROM = (5, 62, 0)

# (the new wording as pages.py writes it, the wording of 5.61.0 and earlier)
PAIRS = [
    (
        '<p class="note"><b>Reads only.</b> OPA Compliance Wizard reads from OPA and Okta and keeps what it read. Ask for an Okta API token created by a dedicated Read-only Administrator account. OPA has no read-only role today, so its service user holds a role that can write, and the tool never uses it to write. The download contains no code that creates, changes or deletes anything in either. Folder Builder, which does write, is a separate add-on that you install only if you want it: see <a href="/security/#tenant">what it can change</a>.</p>',
        '<p class="note"><b>Reports only read.</b> The sync, the scans and the reports never write to your tenant. One tool in the current release does: see <a href="/security/#tenant">what it does in your tenant</a>.</p>',
    ),
    (
        '<div class="sec-head"><h2 id="i-choose">Which install is right for me?</h2><p>There are two. If you are not sure, start on your own computer. The steps in that guide only read from Okta and OPA (create the Okta token from a Read-only Administrator account), and the download contains no code that changes anything there. Folder Builder, the add-on that does, is not installed.</p></div>',
        '<div class="sec-head"><h2 id="i-choose">Which install is right for me?</h2><p>There are two. If you are not sure, start on your own computer. The steps in that guide only read from Okta and OPA; the one part of the tool that changes anything there, Folder Builder, is not used.</p></div>',
    ),
    (
        '<h3>What the tool does with them</h3><p>The tool only reads, and the download contains no code that creates, changes or deletes anything in OPA or Okta. For Okta, ask for an API token created by a dedicated account with the Read-only Administrator role. For OPA, which has no read-only role today, ask for the role the tool was tested with (<code>pam_admin</code>); the tool never uses it to write. Folder Builder is a separate add-on with a credential of its own, and you do not need it for a first report.</p></div></div>',
        '<h3>What the tool does with them</h3><p>The sync and the reports only read. Folder Builder is the only part that creates, changes or deletes anything in OPA or Okta, and you will not open it for a first report.</p></div></div>',
    ),
    (
        '<div class="item"><h3>What it can change</h3><p>Nothing, as installed. The tool\'s connections to OPA and Okta refuse any request that is not a read. The only two requests that are not reads create nothing: the OPA step that trades the service key for a token, and, on a server, the sign-in gate\'s code exchange with Okta. A check in every release checks that the download holds no write calls. If you install the Folder Builder add-on, that add-on can create and delete real objects: OPA vault folders, resource groups, projects and access policies, an existing policy (adding a group to one widens everything that policy grants), and an Okta group pushed to OPA. It does so with its own credential (an environment that used Folder Builder before 5.62.0 keeps writing with its reporting credential until you enter one), only after a second factor from the last 10 minutes on a server, and it is signed with the same key as the main download. It runs inside the same server process, so this is separation by design and by review, not a sandbox. Preview first.</p></div>',
        '<div class="item"><h3>One tool in the current release writes</h3><p>Folder Builder creates OPA vault folders, resource groups, projects and access policies, and can change an existing policy: adding a group to one widens everything that policy grants. It can also create an Okta group and push it to OPA. These are real API calls that create and delete real objects. Preview first.</p></div>',
    ),
    (
        '<div class="item"><h3>Private by default</h3><p>Each environment is private to the person who created it unless they share it. With the Folder Builder add-on installed, people it is shared with can by default not write to OPA and Okta; administrators can allow it under Shared permissions, and the add-on then writes with the credential entered for writing (an environment that used Folder Builder before 5.62.0 keeps using its reporting credential until a write credential is entered there).</p></div>',
        '<div class="item"><h3>Private by default</h3><p>Each environment is private to the person who created it unless they share it. By default, people it is shared with can also write to OPA and Okta with the owner\'s credentials, for example through Folder Builder. Administrators can turn that off under Shared permissions.</p></div>',
    ),
]

# Fragments that make the new claim; none may appear in a page built for an older release.
CLAIMS = ("contains no code that creates, changes or deletes", "contains no code that changes anything", "Folder Builder, which does write, is a separate add-on",
          "the add-on that does, is not installed", "Folder Builder is a separate add-on with a credential of its own", "Nothing, as installed.")


def version_tuple(version):
    return tuple(int(x) for x in version.split("."))


def has_addon_release(version):
    return version_tuple(version) >= ADDON_FROM


def apply(doc, version, hits=None):
    """The page as it should read for this release: unchanged from 5.62.0, the older sentences before it. `hits` (a set) collects the swaps that matched."""
    if has_addon_release(version):
        return doc
    for index, (new, old) in enumerate(PAIRS):
        if new in doc:
            doc = doc.replace(new, old)
            if hits is not None:
                hits.add(index)
    return doc


def problems(rel, doc, version):
    """Problems for one built page: a new-wording claim left in a page for a release that does not have the add-on."""
    if has_addon_release(version):
        return []
    return [f"{rel}: says '{c}' but release.json names {version}, whose download still contains the code that writes (set_release.py v{'.'.join(map(str, ADDON_FROM))} first)"
            for c in CLAIMS if c in doc]


def unmatched(version, hits):
    """Swaps that matched no page: the pages changed and PAIRS did not, so the older wording would leak the new claim."""
    if has_addon_release(version):
        return []
    return [f"addon_wording.PAIRS[{i}] matched no page; update it to the current text in pages.py" for i in range(len(PAIRS)) if i not in hits]
