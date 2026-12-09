# shellcheck shell=bash disable=SC2154,SC2034
# Sent to the server in front of every other file in this folder (deploy.sh joins them and pipes them to `bash -s <WEB_DIR> <APP_DIR>`).
# It trusts nothing the caller checked: it checks the two paths again, on the server, before any line that writes or deletes can run.
# After it: W is the web root, A is the site's own folder, both absolute; with OCW_NEED_MARKER=1 the marker file is known to exist.
set -euo pipefail
ocw_die() { echo "  REFUSED on the server: $1. Nothing was changed."; exit 97; }
ocw_remote_guard() {
  local web=${1-} app=${2-} home=${HOME-} hr wr ar
  [ -n "$home" ] && [ -d "$home" ] || ocw_die "no home folder"
  hr=$(cd "$home" && pwd -P)
  [ -n "$hr" ] && [ "$hr" != / ] || ocw_die "the home folder is not usable"
  # WEB_DIR: exactly domains/<one name>/public_html. APP_DIR: exactly one plain name, no slash, no dot.
  [[ "$web" =~ ^domains/[A-Za-z0-9][A-Za-z0-9.-]*/public_html$ ]] && [[ "$web" != *..* ]] || ocw_die "the web root is not domains/<site>/public_html"
  [[ "$app" =~ ^[A-Za-z0-9][A-Za-z0-9_-]*$ ]] || ocw_die "the site folder is not one plain folder name"
  [ "$app" != domains ] && [ "$app" != public_html ] || ocw_die "the site folder has a reserved name"
  [ -d "$hr/$web" ] && [ ! -L "$hr/$web" ] || ocw_die "the web root does not exist or is a link"
  wr=$(cd "$hr/$web" && pwd -P)
  [ "$wr" = "$hr/$web" ] || ocw_die "the web root resolves to another place"
  [ "$(basename "$wr")" = public_html ] && [ "$wr" != "$hr" ] || ocw_die "the web root is not a public_html folder"
  if [ -e "$hr/$app" ] || [ -L "$hr/$app" ]; then
    [ -d "$hr/$app" ] && [ ! -L "$hr/$app" ] || ocw_die "the site folder is a link or not a folder"
    ar=$(cd "$hr/$app" && pwd -P)
    [ "$ar" = "$hr/$app" ] && [ "$ar" != "$hr" ] || ocw_die "the site folder resolves to another place"
  fi
  case "$hr/$web/" in "$hr/$app"/*) ocw_die "the web root is inside the site folder" ;; esac
  case "$hr/$app/" in "$hr/$web"/*) ocw_die "the site folder is inside the web root" ;; esac
  if [ "${OCW_NEED_MARKER:-1}" = 1 ]; then
    [ -f "$hr/$app/.ocw-site" ] && [ ! -L "$hr/$app/.ocw-site" ] || ocw_die "the marker .ocw-site is missing: this is not an initialised site"
  fi
  W="$hr/$web"; A="$hr/$app"
}
