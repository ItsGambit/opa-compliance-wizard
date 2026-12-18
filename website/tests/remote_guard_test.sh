#!/usr/bin/env bash
# Runs the server-side steps (website/remote/*.sh, each behind remote/guard.sh) against a FAKE home folder, exactly as deploy.sh
# sends them, with empty and hostile values. Proves that a refused call deletes and changes nothing, and that a proper call
# touches only the web root and the site folder. Prints ok/FAIL lines; exits 1 on any failure.
set -u
cd "$(dirname "$0")/.." || exit 1
fail=0; n=0
T=$(mktemp -d "${TMPDIR:-/tmp}/ocw-remote-test.XXXXXX") || exit 1
[ -n "$T" ] && [ -d "$T" ] || exit 1
trap 'rm -rf "${T:?}"' EXIT
ok() { n=$((n+1)); echo "ok   $1"; }
bad() { n=$((n+1)); fail=1; echo "FAIL $1"; }
# mode <path>: the octal permissions. GNU stat first: on Linux `stat -f` is the filesystem report and succeeds with the wrong text.
mode() { stat -c "%a" "$1" 2>/dev/null || stat -f "%Lp" "$1"; }
# Everything under the test folder: names, kinds, modes, sizes and checksums.
snapshot() {
  (cd "${T:?}" && find . -mindepth 1 -exec ls -ld {} + 2>/dev/null | awk '{print $1, $5, $NF}' | LC_ALL=C sort
   cd "${T:?}" && find . -type f -exec cksum {} + | LC_ALL=C sort)
}
run() { local step=$1 home=$2; shift 2; cat remote/guard.sh "remote/$step.sh" | HOME="$home" bash -s "$@" >"${T:?}/out.log" 2>&1; }

WEB=domains/www.example.com/public_html; APP=ocw-site
fresh() {
  rm -rf "${T:?}/home" "${T:?}/outside"
  mkdir -p "$T/home/$WEB/assets" "$T/home/$WEB/.well-known/acme-challenge" "$T/home/domains/other.example.com/public_html" \
    "$T/home/ocw-site/app/src" "$T/home/ocw-site/config" "$T/home/ocw-site/data" "$T/home/documents" "$T/home/.ssh" "$T/outside"
  echo page > "$T/home/$WEB/index.html"; echo css > "$T/home/$WEB/assets/site.0000000000.css"
  echo host > "$T/home/$WEB/.well-known/acme-challenge/token"; echo sec > "$T/home/$WEB/.well-known/security.txt"
  echo other > "$T/home/domains/other.example.com/public_html/index.html"; echo mine > "$T/home/documents/keep.txt"; echo key > "$T/home/.ssh/id"
  echo precious > "$T/outside/keep.txt"; echo default > "$T/home/ocw-site/host-default-page"; echo fb > "$T/home/ocw-site/data/feedback-2026-01.jsonl"
  echo cfg > "$T/home/ocw-site/config/feedback.php"; : > "$T/home/ocw-site/.ocw-site"; echo "site.0000000000.css" > "$T/home/ocw-site/assets.new"
  : > "$T/out.log"
}

# ── Refused calls: for every step, nothing at all may change ──
PREP=true
refuse() {   # refuse <label> <step> <home> <args...>
  local label=$1 step=$2 home=$3 before after rc; shift 3
  fresh; "$PREP"
  before=$(snapshot); run "$step" "$home" "$@"; rc=$?; : > "$T/out.log"; after=$(snapshot)
  if [ "$rc" -ne 0 ] && [ "$before" = "$after" ]; then ok "$step refused, nothing changed: $label"
  else bad "$step: $label (exit $rc$([ "$before" = "$after" ] || echo ', FILES CHANGED'))"; fi
}
prep_link_web() { rm -rf "${T:?}/home/$WEB"; ln -s "$T/outside" "$T/home/$WEB"; }
prep_link_site() { mkdir -p "$T/outside/www/public_html"; rm -rf "${T:?}/home/domains/www.example.com"; ln -s "$T/outside/www" "$T/home/domains/www.example.com"; }
prep_link_app() { mv "$T/home/ocw-site" "$T/outside/ocw-site"; ln -s "$T/outside/ocw-site" "$T/home/ocw-site"; }
prep_no_marker() { rm -f "${T:?}/home/ocw-site/.ocw-site"; }
prep_no_app() { rm -rf "${T:?}/home/ocw-site"; }
for step in take-down finish init check lint preview-apply preview-status preview-token preview-set; do
  PREP=true
  refuse "empty web root (it would be the home folder)" "$step" "$T/home" "" "$APP"
  refuse "empty site folder" "$step" "$T/home" "$WEB" ""
  refuse "both empty" "$step" "$T/home" "" ""
  refuse "no arguments at all" "$step" "$T/home"
  refuse "web root '.'" "$step" "$T/home" "." "$APP"
  refuse "web root '/'" "$step" "$T/home" "/" "$APP"
  refuse "web root 'domains'" "$step" "$T/home" "domains" "$APP"
  refuse "web root without public_html" "$step" "$T/home" "domains/www.example.com" "$APP"
  refuse "web root two levels deep" "$step" "$T/home" "domains/www.example.com/sub/public_html" "$APP"
  refuse "web root below public_html" "$step" "$T/home" "$WEB/assets" "$APP"
  refuse "web root with .." "$step" "$T/home" "domains/../public_html" "$APP"
  refuse "web root climbing out" "$step" "$T/home" "domains/../../outside/public_html" "$APP"
  refuse "absolute web root" "$step" "$T/home" "$T/home/$WEB" "$APP"
  refuse "web root with a space and a second path" "$step" "$T/home" "$WEB documents" "$APP"
  refuse "web root with a glob" "$step" "$T/home" "domains/*/public_html" "$APP"
  refuse "web root that does not exist" "$step" "$T/home" "domains/none.example.com/public_html" "$APP"
  refuse "site folder '.'" "$step" "$T/home" "$WEB" "."
  refuse "site folder '..'" "$step" "$T/home" "$WEB" ".."
  refuse "site folder with a slash" "$step" "$T/home" "$WEB" "ocw-site/data"
  refuse "site folder with a dot" "$step" "$T/home" "$WEB" "ocw.site"
  refuse "site folder 'domains'" "$step" "$T/home" "$WEB" "domains"
  refuse "site folder '/'" "$step" "$T/home" "$WEB" "/"
  refuse "site folder = the web root path" "$step" "$T/home" "$WEB" "$WEB"
  refuse "site folder carrying a second command" "$step" "$T/home" "$WEB" "x;touch $T/home/INJECTED"
  refuse "site folder carrying a command substitution" "$step" "$T/home" "$WEB" "\$(touch $T/home/INJECTED)"
  refuse "web root carrying a command substitution" "$step" "$T/home" "domains/\$(touch $T/home/INJECTED)/public_html" "$APP"
  refuse "home folder missing" "$step" "$T/nohome" "$WEB" "$APP"
  refuse "home folder empty" "$step" "" "$WEB" "$APP"
  PREP=prep_link_web; refuse "web root is a link to another place" "$step" "$T/home" "$WEB" "$APP"
  PREP=prep_link_site; refuse "the site's folder under domains is a link" "$step" "$T/home" "$WEB" "$APP"
  PREP=prep_link_app; refuse "site folder is a link" "$step" "$T/home" "$WEB" "$APP"
  if [ "$step" != init ]; then
    PREP=prep_no_marker; refuse "no marker file" "$step" "$T/home" "$WEB" "$APP"
    PREP=prep_no_app; refuse "site folder absent" "$step" "$T/home" "$WEB" "$APP"
    PREP=true; refuse "another site's web root with a site folder that has no marker" "$step" "$T/home" "domains/other.example.com/public_html" "nosuch"
  fi
done
PREP=true

# ── A proper take-down: only this site's web root is emptied ──
fresh; ln -s "$T/outside" "$T/home/$WEB/link-out"
run take-down "$T/home" "$WEB" "$APP"; rc=$?
[ "$rc" -eq 0 ] && ok "take-down runs for the right paths" || bad "take-down failed ($rc): $(cat "$T/out.log")"
[ "$(ls -A "$T/home/$WEB" | LC_ALL=C sort | tr '\n' ' ')" = ".well-known default.php " ] && ok "the web root holds only the default page and .well-known" || bad "web root after take-down: $(ls -A "$T/home/$WEB" | tr '\n' ' ')"
[ "$(cat "$T/home/$WEB/default.php")" = default ] && ok "the saved default page is back" || bad "default page"
[ -f "$T/home/$WEB/.well-known/acme-challenge/token" ] && [ ! -e "$T/home/$WEB/.well-known/security.txt" ] && ok "the host's .well-known entry is kept; the site's security.txt is gone" || bad ".well-known after take-down"
[ "$(cat "$T/outside/keep.txt")" = precious ] && ok "a link in the web root was removed as a link; its target is untouched" || bad "the link target was damaged"
[ -f "$T/home/documents/keep.txt" ] && [ -f "$T/home/.ssh/id" ] && [ -f "$T/home/domains/other.example.com/public_html/index.html" ] && ok "the rest of the home folder and the other site are untouched" || bad "something outside the web root changed"
[ -f "$T/home/ocw-site/.ocw-site" ] && [ -f "$T/home/ocw-site/data/feedback-2026-01.jsonl" ] && [ -f "$T/home/ocw-site/config/feedback.php" ] && ok "the site folder keeps its marker, settings and stored feedback" || bad "site folder after take-down"

# ── A proper finish: only assets not in the current or previous list go ──
fresh; echo old > "$T/home/$WEB/assets/site.1111111111.css"; echo new > "$T/home/$WEB/assets/site.2222222222.css"; mkdir -p "$T/home/$WEB/api"
echo "site.0000000000.css" > "$T/home/ocw-site/assets.current"; echo "site.1111111111.css" > "$T/home/ocw-site/assets.previous"; echo "site.2222222222.css" > "$T/home/ocw-site/assets.new"
outside_sum() { (cd "${T:?}" && find home/documents home/.ssh home/domains/other.example.com outside -type f -exec cksum {} + | LC_ALL=C sort); }
before_out=$(outside_sum)
run finish "$T/home" "$WEB" "$APP"; rc=$?
[ "$rc" -eq 0 ] && ok "finish runs for the right paths" || bad "finish failed ($rc): $(cat "$T/out.log")"
[ "$(ls "$T/home/$WEB/assets" | tr '\n' ' ')" = "site.0000000000.css site.2222222222.css " ] && ok "only the asset older than the previous release was removed" || bad "assets after finish: $(ls "$T/home/$WEB/assets" | tr '\n' ' ')"
[ "$(cat "$T/home/ocw-site/assets.previous")" = "site.0000000000.css" ] && [ "$(cat "$T/home/ocw-site/assets.current")" = "site.2222222222.css" ] && ok "the asset lists rotate" || bad "asset lists"
grep -q "return \"$(cd "$T/home" && pwd -P)/ocw-site\";" "$T/home/$WEB/api/app-dir.php" && ok "the pointer file names the site folder" || bad "pointer file"
[ "$before_out" = "$(outside_sum)" ] && ok "finish changed nothing outside the two folders" || bad "finish changed something outside"
[ "$(mode "$T/home/ocw-site/config")" = 700 ] && ok "config stays private (700)" || bad "config mode"

# ── init ──
fresh; prep_no_app; rm -rf "${T:?}/home/$WEB"; mkdir -p "$T/home/$WEB"; echo default > "$T/home/$WEB/default.php"
before=$(snapshot); run init "$T/home" "$WEB" "$APP" 1; rc=$?; : > "$T/out.log"
[ "$rc" -eq 0 ] && [ "$before" = "$(snapshot)" ] && ok "init preview on a fresh site: passes and writes nothing" || bad "init preview ($rc)"
before=$(snapshot); run init "$T/home" "$WEB" "$APP"; rc=$?; : > "$T/out.log"
[ "$rc" -eq 0 ] && [ "$before" = "$(snapshot)" ] && ok "init with no third argument is a preview (the safe default)" || bad "init default ($rc)"
run init "$T/home" "$WEB" "$APP" 0; rc=$?
[ "$rc" -eq 0 ] && [ -f "$T/home/ocw-site/.ocw-site" ] && [ "$(cat "$T/home/ocw-site/host-default-page")" = default ] && [ -f "$T/home/$WEB/default.php" ] && ok "init creates the site folder, the marker and the saved default page, and leaves the web root alone" || bad "init ($rc): $(cat "$T/out.log")"
echo stray > "$T/home/$WEB/index.php"; prep_no_app; : > "$T/out.log"
before=$(snapshot); run init "$T/home" "$WEB" "$APP" 0; rc=$?; : > "$T/out.log"
[ "$rc" -ne 0 ] && [ "$before" = "$(snapshot)" ] && ok "init refuses a web root that is not fresh, and writes nothing" || bad "init on a used web root ($rc)"
rm -f "${T:?}/home/$WEB/index.php"; mkdir -p "$T/home/$WEB/xwell-known"
before=$(snapshot); run init "$T/home" "$WEB" "$APP" 0; rc=$?; : > "$T/out.log"
[ "$rc" -ne 0 ] && [ "$before" = "$(snapshot)" ] && ok "init treats '.well-known' literally (a look-alike name is not excused)" || bad "init look-alike ($rc)"

# ── The setter before the first 0.5 deploy: no template yet, still a success ──
fresh; HASHT='$2y$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ0123456'
{ printf "PREVIEW_HASH='%s'\nPREVIEW_ORIGIN='https://www.example.com'\n" "$HASHT"; cat remote/guard.sh remote/preview-set.sh; } | HOME="$T/home" bash -s "$WEB" "$APP" on >"$T/out.log" 2>&1; rc=$?
[ "$rc" -eq 0 ] && grep -q 'next deploy applies the gate' "$T/out.log" && [ -f "$T/home/ocw-site/config/preview-token" ] && ok "preview-set with no template yet: exit 0, password stored, says the next deploy applies the gate" || bad "preview-set without template ($rc): $(cat "$T/out.log")"

# ── The preview gate steps ──
HASHV='$2y$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ0123456'
runp() { local step=$1 home=$2 prefix=$3; shift 3; { printf '%s' "$prefix"; cat remote/guard.sh "remote/$step.sh"; } | HOME="$home" bash -s "$@" >"${T:?}/out.log" 2>&1; }
fresh; cp public/.htaccess "$T/home/ocw-site/htaccess.template"; rm -f "$T/home/ocw-site/config/feedback.php"
runp preview-status "$T/home" "" "$WEB" "$APP"; [ "$(cat "$T/out.log")" = "token=no" ] && ok "preview-status: no password yet" || bad "preview-status before: $(cat "$T/out.log")"
for badhash in "plain" "\$2y\$10\$short" ""; do
  runp preview-set "$T/home" "PREVIEW_HASH='$badhash'
PREVIEW_ORIGIN='https://www.example.com'
" "$WEB" "$APP" on; rc=$?
  [ "$rc" -ne 0 ] && [ ! -e "$T/home/ocw-site/config/preview.php" ] && [ ! -e "$T/home/INJECTED" ] && ok "preview-set refuses a hash that is not a password hash" || bad "preview-set accepted a bad hash ($rc)"
done
runp preview-set "$T/home" "PREVIEW_HASH='$HASHV'
PREVIEW_ORIGIN='http://www.example.com'
" "$WEB" "$APP" on; [ $? -ne 0 ] && [ ! -e "$T/home/ocw-site/config/preview.php" ] && ok "preview-set refuses a site address that is not https" || bad "preview-set accepted an http address"
runp preview-set "$T/home" "PREVIEW_HASH='$HASHV'
PREVIEW_ORIGIN='https://www.example.com'
" "$WEB" "$APP" maybe; [ $? -ne 0 ] && [ ! -e "$T/home/ocw-site/config/preview.php" ] && ok "preview-set refuses a gate value other than on or off" || bad "preview-set accepted a bad gate value"
before_out=$(outside_sum)
runp preview-set "$T/home" "PREVIEW_HASH='$HASHV'
PREVIEW_ORIGIN='https://www.example.com'
" "$WEB" "$APP" on; rc=$?
[ "$rc" -eq 0 ] && ok "preview-set runs for the right paths" || bad "preview-set failed ($rc): $(cat "$T/out.log")"
tok1=$(cat "$T/home/ocw-site/config/preview-token")
[[ "$tok1" =~ ^[0-9a-f]{64}$ ]] && ok "preview-set made a 64-hex-character token" || bad "token: $tok1"
modes=$(for f in preview.php preview-token; do mode "$T/home/ocw-site/config/$f"; done | tr '\n' ' ')
[ "$modes" = "600 600 " ] && ok "both settings files are mode 600" || bad "modes: $modes"
php -r '$c = require $argv[1]; exit(is_array($c) && $c["hash"] === $argv[2] && $c["origin"] === "https://www.example.com" && strlen($c["salt"]) === 64 && $c["salt"] !== file_get_contents($argv[3]) ? 0 : 1);' "$T/home/ocw-site/config/preview.php" "$HASHV" "$T/home/ocw-site/config/preview-token" && ok "preview.php is valid PHP with the hash, the address and its own salt" || bad "preview.php content"
grep -q "$tok1" "$T/home/$WEB/.htaccess" && ! grep -q 'PREVIEW_TOKEN_NONE' "$T/home/$WEB/.htaccess" && ok "preview-set (gate on) rendered the .htaccess with the token" || bad "rendered .htaccess"
[ "$(mode "$T/home/$WEB/.htaccess")" = 644 ] && ok "the rendered .htaccess is readable by the web server (644)" || bad ".htaccess mode"
tmpleft=$(find "$T/home/ocw-site" "$T/home/ocw-site/config" -maxdepth 1 \( -name '.htaccess.*' -o -name '*.preview.*' -o -name '.preview.*' \) -print -quit); [ -n "$tmpleft" ] && bad "a temp file was left behind" || ok "no temp file is left behind"
[ "$before_out" = "$(outside_sum)" ] && ok "preview-set changed nothing outside the site folder and the web root" || bad "preview-set changed something outside"
runp preview-status "$T/home" "" "$WEB" "$APP"; [ "$(cat "$T/out.log")" = "token=yes" ] && ok "preview-status: password set" || bad "preview-status after"
runp preview-token "$T/home" "" "$WEB" "$APP"; [ "$(cat "$T/out.log")" = "$tok1" ] && ok "preview-token prints the token and nothing else" || bad "preview-token"
runp preview-set "$T/home" "PREVIEW_HASH='$HASHV'
PREVIEW_ORIGIN='https://www.example.com'
" "$WEB" "$APP" on
tok2=$(cat "$T/home/ocw-site/config/preview-token")
[ "$tok1" != "$tok2" ] && ! grep -q "$tok1" "$T/home/$WEB/.htaccess" && grep -q "$tok2" "$T/home/$WEB/.htaccess" && ok "a new password makes a new token, and the old one leaves the .htaccess" || bad "token rotation"
runp preview-apply "$T/home" "" "$WEB" "$APP" off
! grep -q 'PREVIEW' "$T/home/$WEB/.htaccess" && grep -q 'RewriteEngine On' "$T/home/$WEB/.htaccess" && grep -q 'Content-Security-Policy' "$T/home/$WEB/.htaccess" && ok "preview-apply off removes only the gate lines" || bad "apply off"
cmp -s <(sed '/>>> PREVIEW GATE/,/<<< PREVIEW GATE/d' public/.htaccess) "$T/home/$WEB/.htaccess" && ok "the gate-off .htaccess is the file minus the two gate blocks" || bad "apply off content"
runp preview-apply "$T/home" "" "$WEB" "$APP" on; grep -q "$tok2" "$T/home/$WEB/.htaccess" && ok "preview-apply on puts the gate back" || bad "apply on"
rm -f "$T/home/ocw-site/config/preview-token"
runp preview-apply "$T/home" "" "$WEB" "$APP" on; grep -q 'PREVIEW_TOKEN_NONE' "$T/home/$WEB/.htaccess" && grep -q 'NO password' "$T/out.log" && ok "gate on with no token: the never-matching placeholder stays and the step says so" || bad "apply on without token"
printf 'not-a-token\n' > "$T/home/ocw-site/config/preview-token"
runp preview-apply "$T/home" "" "$WEB" "$APP" on; grep -q 'PREVIEW_TOKEN_NONE' "$T/home/$WEB/.htaccess" && ok "a malformed token file is treated as no token" || bad "apply with a malformed token"
runp preview-apply "$T/home" "" "$WEB" "$APP" maybe; [ $? -ne 0 ] && ok "preview-apply refuses a value other than on or off" || bad "apply maybe"
rm -f "$T/home/ocw-site/htaccess.template"; cp "$T/home/$WEB/.htaccess" "$T/before.htaccess"
runp preview-apply "$T/home" "" "$WEB" "$APP" off; rc=$?
[ "$rc" -ne 0 ] && cmp -s "$T/before.htaccess" "$T/home/$WEB/.htaccess" && ok "no template: apply refuses and leaves the .htaccess alone" || bad "apply without template"
echo "$n checks, $fail failed"
exit $fail
