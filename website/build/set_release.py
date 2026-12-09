#!/usr/bin/env python3
"""Points the website at a release: writes website/release.json from GitHub (needs the gh CLI, signed in).

    python3 website/build/set_release.py v5.61.0

It reads the tag's publish time and checks that the release file and its signature are attached, then rebuild and deploy.
docs_ref, the git ref the install guides are read from, is set to the tag, so the guides on the site are the release's own. (To publish
a correction to a guide between releases, set docs_ref by hand to the full id of the commit that holds it; the build prints how
that commit's docs differ from the tag's.) The tag must exist in this checkout: git fetch --tags."""
import json, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(os.path.dirname(HERE), "site.json"), encoding="utf-8") as f:
    REPO = json.load(f)["repo"].split("github.com/")[1].strip("/")


def main():
    if len(sys.argv) != 2 or not re.fullmatch(r"v\d+\.\d+\.\d+", sys.argv[1]):
        raise SystemExit("usage: set_release.py vX.Y.Z")
    tag = sys.argv[1]; version = tag[1:]; asset = f"ocw-{version}.tar.gz"
    out = subprocess.run(["gh", "release", "view", tag, "-R", REPO, "--json", "publishedAt,isDraft,isPrerelease,assets"], check=True, capture_output=True, text=True).stdout
    rel = json.loads(out)
    names = {a["name"] for a in rel["assets"]}
    if rel["isDraft"] or rel["isPrerelease"]: raise SystemExit(f"{tag} is a draft or a pre-release; the site links only published releases.")
    for need in (asset, asset + ".minisig"):
        if need not in names: raise SystemExit(f"{tag} has no asset named {need}")
    if subprocess.run(["git", "-C", HERE, "rev-parse", "--verify", "--quiet", tag + "^{commit}"], capture_output=True).returncode != 0:
        raise SystemExit(f"The tag {tag} is not in this checkout, and the guides are read from it. Run: git fetch --tags")
    data = {"version": version, "tag": tag, "asset": asset, "published": rel["publishedAt"], "docs_ref": tag}
    with open(os.path.join(os.path.dirname(HERE), "release.json"), "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2); f.write("\n")
    print("release.json:", data)


if __name__ == "__main__":
    main()
