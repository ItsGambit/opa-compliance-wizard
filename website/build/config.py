"""Everything the pages need to know that is not page text: the release, the site address, the signing key.
The release is named in ONE file, website/release.json; nothing else in the site states a version, a date or a file name."""
import datetime, json, os, re, subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
WEBSITE = os.path.dirname(HERE)
REPO_ROOT = os.path.dirname(WEBSITE)


def _json(name):
    with open(os.path.join(WEBSITE, name), encoding="utf-8") as f:
        return json.load(f)


RELEASE = _json("release.json")
# OCW_SITE_JSON names another settings file: used only to build a preview (for example the feedback form switched on) into another folder.
if os.environ.get("OCW_SITE_JSON"):
    with open(os.environ["OCW_SITE_JSON"], encoding="utf-8") as _f:
        SITE = json.load(_f)
else:
    SITE = _json("site.json")

VERSION = RELEASE["version"]
TAG = RELEASE["tag"]
ASSET = RELEASE["asset"]
_published = datetime.datetime.strptime(RELEASE["published"], "%Y-%m-%dT%H:%M:%SZ")
RELEASE_DATE = f"{_published.strftime('%B')} {_published.day}, {_published.year}"   # the UTC date GitHub published the release
assert re.fullmatch(r"\d+\.\d+\.\d+", VERSION), "release.json: version must be X.Y.Z"
assert TAG == "v" + VERSION, "release.json: tag must be v<version> (docs/releasing.md)"
assert ASSET == f"ocw-{VERSION}.tar.gz", "release.json: asset must be ocw-<version>.tar.gz"
# The git ref the install guides are read from (build/guides.py): the release's tag, or a later commit that only corrects the guides.
DOCS_REF = RELEASE.get("docs_ref", TAG)
assert DOCS_REF == TAG or re.fullmatch(r"[0-9a-f]{40}", DOCS_REF), "release.json: docs_ref must be the release tag or a full 40-character commit id"

def git(*args, check=True):
    r = subprocess.run(["git", "-C", REPO_ROOT, *args], capture_output=True, text=True)
    if check and r.returncode != 0:
        raise SystemExit(f"git {' '.join(args)} failed: {r.stderr.strip() or r.stdout.strip()}\n"
                         f"The guides are read from the git ref in release.json (docs_ref = {DOCS_REF}). Fetch it (git fetch --tags) or correct it.")
    return r


WORKTREE = bool(os.environ.get("OCW_DOCS_WORKTREE"))   # previews only: read docs/ as it is on disk (build.py refuses this for dist/)
REF_COMMIT = "worktree" if WORKTREE else git("rev-parse", "--verify", DOCS_REF + "^{commit}").stdout.strip()
# Links to GitHub name the tag when the guides are the release's own, otherwise the exact commit: never a moving branch.
LINK_REF = TAG if DOCS_REF == TAG else REF_COMMIT


def source(path):
    """A file of the repository as it is at docs_ref; None if it does not exist there."""
    if WORKTREE:
        full = os.path.join(REPO_ROOT, path)
        return open(full, encoding="utf-8").read() if os.path.isfile(full) else None
    r = git("show", f"{DOCS_REF}:{path}", check=False)
    return r.stdout if r.returncode == 0 else None


BASE_URL = SITE["base_url"].rstrip("/")
REPO = SITE["repo"].rstrip("/")
assert BASE_URL.startswith("https://") and REPO.startswith("https://github.com/")
DOCS = REPO + "/blob/main/docs/"
DOWNLOAD_URL = f"{REPO}/releases/download/{TAG}/{ASSET}"
RELEASE_NOTES = f"{REPO}/releases/tag/{TAG}"
ISSUES = REPO + "/issues"
ADVISORY = REPO + "/security/advisories/new"

FEEDBACK_LIVE = bool(SITE.get("feedback_live"))
FEEDBACK_RETENTION = (SITE.get("feedback_retention") or "").strip()
if FEEDBACK_LIVE and not FEEDBACK_RETENTION:
    raise SystemExit("site.json: feedback_live is true but feedback_retention is empty. Decide how long messages are kept, "
                     "write it as one sentence in feedback_retention, and only then switch the form on.")


def _signing_key():
    """The release public key line and its id are read from docs/verifying-releases.md (at docs_ref), so the site cannot drift from the docs."""
    doc = source("docs/verifying-releases.md") or ""
    keys = set(re.findall(r"minisign -Vm \S+ -P (\S+) -H", doc))
    ids = set(re.findall(r"release key's id is `([0-9A-F]{16})`", doc))
    if len(keys) != 1 or len(ids) != 1:
        raise SystemExit("docs/verifying-releases.md: expected exactly one release public key line and one key id")
    key = keys.pop()
    assert re.fullmatch(r"RW[A-Za-z0-9+/]{54}", key), "the public key line does not look like a minisign key"
    return key, ids.pop()


PUBLIC_KEY, KEY_ID = _signing_key()
