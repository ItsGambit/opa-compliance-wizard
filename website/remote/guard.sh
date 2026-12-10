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

# ── The preview gate ("coming soon" page with a password) ──
# ocw_preview_render <on|off>: writes <web root>/.htaccess from the pristine copy the deploy keeps at <site folder>/htaccess.template.
#   off  the two PREVIEW GATE blocks are removed: the site is open.
#   on   the placeholder in the cookie conditions is replaced by the token in <site folder>/config/preview-token (64 hex characters).
#        With no valid token the placeholder stays, and it matches nothing: the whole site shows the coming-soon page to everyone.
# The result is written to a private temp file in the site folder and renamed into place, so there is never a half-written .htaccess.
# Needs W and A (from ocw_remote_guard). Prints one line saying what it did; returns 1 only when it could not write.
ocw_preview_render() {
  local mode=${1-} tpl="$A/htaccess.template" tokf="$A/config/preview-token" tok tmp
  case "$mode" in on|off) ;; *) echo "  PREVIEW_GATE must be on or off"; return 1 ;; esac
  [ -f "$tpl" ] && [ ! -L "$tpl" ] || { echo "  no htaccess.template in the site folder (the deploy uploads it)"; return 1; }
  grep -q '^  # >>> PREVIEW GATE (rewrite rules)$' "$tpl" || { echo "  the template has no preview gate block"; return 1; }
  tmp=$(mktemp "$A/.htaccess.XXXXXX") || return 1
  if [ "$mode" = off ]; then
    sed '/>>> PREVIEW GATE/,/<<< PREVIEW GATE/d' "$tpl" > "$tmp"
    if grep -q 'PREVIEW GATE\|PREVIEW_TOKEN_NONE' "$tmp"; then rm -f "$tmp"; echo "  the gate could not be removed cleanly"; return 1; fi
    echo "  preview gate OFF: the site is open"
  else
    tok=""
    if [ -f "$tokf" ] && [ ! -L "$tokf" ]; then tok=$(tr -d '\n\r ' < "$tokf"); fi
    case "$tok" in
      *[!0-9a-f]*|"") tok="" ;;
    esac
    [ "${#tok}" = 64 ] || tok=""
    if [ -n "$tok" ]; then
      sed "s/PREVIEW_TOKEN_NONE(?!)/$tok/" "$tpl" > "$tmp"
      if grep -q 'PREVIEW_TOKEN_NONE' "$tmp"; then rm -f "$tmp"; echo "  the token could not be put in place"; return 1; fi
      echo "  preview gate ON: only a visitor with the preview cookie sees the site"
    else
      cp "$tpl" "$tmp"
      echo "  preview gate ON but NO password is set: nobody can open the preview. Run website/bin/set-preview-password."
    fi
  fi
  chmod 644 "$tmp"
  mv -f "$tmp" "$W/.htaccess" || { rm -f "$tmp"; return 1; }
}
