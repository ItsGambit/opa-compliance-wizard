#!/usr/bin/env bash
# Path guards for deploy.sh, in their own file so tests/deploy_guards_test.sh can source and exercise them.
# Both paths are relative to the SSH user's home directory and end up inside ssh command strings, so they are whitelisted hard.

# ocw_path_chars <path>: plain relative path of [A-Za-z0-9._/-], no "..", no "//", no leading dot or slash, no trailing slash.
ocw_path_chars() {
  [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._/-]*$ ]] && [[ "$1" != *..* ]] && [[ "$1" != *//* ]] && [[ "$1" != */ ]]
}

# ocw_check_paths <WEB_DIR> <APP_DIR> <SITE_URL>: prints the reason on stderr and returns 1 when a value is unsafe.
#   WEB_DIR   domains/<site>/public_html   the site's document root: the only place rsync --delete runs for the web files
#   APP_DIR   a directory of its own in the home directory, NOT under domains/ and not a web root (PHP code, settings, data, marker)
#   SITE_URL  https://<site>, and <site> must be the same name as in WEB_DIR, so a typo cannot upload one site into another
ocw_check_paths() {
  local web=${1:-} app=${2:-} url=${3:-}
  [ -n "$web" ] || { echo "WEB_DIR is empty" >&2; return 1; }
  [ -n "$app" ] || { echo "APP_DIR is empty" >&2; return 1; }
  ocw_path_chars "$web" || { echo "WEB_DIR must be a plain relative path of [A-Za-z0-9._/-] (no '..', '//', leading '/' or trailing '/')" >&2; return 1; }
  ocw_path_chars "$app" || { echo "APP_DIR must be a plain relative path of [A-Za-z0-9._/-] (no '..', '//', leading '/' or trailing '/')" >&2; return 1; }
  [[ "$web" =~ ^domains/([A-Za-z0-9.-]+)/public_html$ ]] || { echo "WEB_DIR must be domains/<site>/public_html" >&2; return 1; }
  local site=${BASH_REMATCH[1]}
  [[ "$url" =~ ^https://([A-Za-z0-9.-]+)$ ]] || { echo "SITE_URL must be https://<site> with no path or trailing slash" >&2; return 1; }
  [ "${BASH_REMATCH[1]}" = "$site" ] || { echo "SITE_URL ($url) and WEB_DIR ($web) name different sites" >&2; return 1; }
  case "$app" in
    domains|domains/*) echo "APP_DIR must not be under domains/ (the host manages that folder)" >&2; return 1 ;;
    *public_html*) echo "APP_DIR must not be, or be under, a web root" >&2; return 1 ;;
    */*) echo "APP_DIR must be one folder name directly in the home directory" >&2; return 1 ;;
  esac
  [[ "$app" =~ ^[A-Za-z0-9][A-Za-z0-9_-]*$ ]] || { echo "APP_DIR must be one plain folder name: letters, digits, '-' and '_' only (no dot, no slash)" >&2; return 1; }
  [ "$app" != "$web" ] || { echo "APP_DIR and WEB_DIR must differ" >&2; return 1; }
  return 0
}

# ocw_docs_ref_published <repo-dir> <docs_ref> [branch]: the commit the install guides are read from must already be on the
# published branch (default origin/main). Pages link to files on GitHub at that commit, and those links are dead until it is there.
# The caller fetches first. Prints the reason on stderr and returns 1 when the ref is malformed, unknown, or not on the branch.
ocw_docs_ref_published() {
  local repo=${1:-} ref=${2:-} branch=${3:-origin/main}
  [[ "$ref" =~ ^(v[0-9]+\.[0-9]+\.[0-9]+|[0-9a-f]{40})$ ]] || { echo "docs_ref in release.json must be a release tag (vX.Y.Z) or a full 40-character commit id" >&2; return 1; }
  git -C "$repo" rev-parse --verify --quiet "$ref^{commit}" >/dev/null || { echo "docs_ref $ref is not a commit in this checkout (git fetch --tags)" >&2; return 1; }
  git -C "$repo" rev-parse --verify --quiet "$branch^{commit}" >/dev/null || { echo "$branch is not known in this checkout (git fetch origin)" >&2; return 1; }
  git -C "$repo" merge-base --is-ancestor "$ref^{commit}" "$branch" || { echo "docs_ref $ref is not on $branch yet. The guide pages link to GitHub at that commit, and those links would be dead. Push it to main first, then deploy." >&2; return 1; }
  return 0
}

# ocw_asset_cache_ok <on|off> <response headers>: the cache header an asset must carry. Gate off: kept one year, immutable. Gate on: every file is
# private and not stored, and varies by cookie (public/.htaccess, PREVIEW GATE headers).
ocw_asset_cache_ok() {
  local gate=${1:-} h=${2:-}
  if [ "$gate" = on ]; then
    printf '%s\n' "$h" | grep -qi '^cache-control: private, no-store' && printf '%s\n' "$h" | grep -qi '^vary:.*cookie'
  else
    printf '%s\n' "$h" | grep -qi '^cache-control:.*max-age=31536000.*immutable'
  fi
}
