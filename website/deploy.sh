#!/usr/bin/env bash
# Run on the maintainer's machine: builds the website, runs its tests, copies it to its own site on the host over rsync/ssh,
# then checks the live site (that the pages served ARE this build, status codes, headers, the policy, every asset, the 404 page,
# the feedback endpoint). Needs website/deploy.conf (copy deploy.conf.example; gitignored), which names an SSH alias for the host.
# Two places on the server, both set in deploy.conf:
#   WEB_DIR  domains/<site>/public_html   the document root: exactly website/dist/ goes here
#   APP_DIR  e.g. ocw-site                its own folder in the home directory, outside the web folders:
#                                          app/ (PHP code of the feedback endpoint), config/ (feedback.php, made by hand; absent = form off),
#                                          data/ (stored feedback), the marker .ocw-site, and two small notes the deploy keeps
#                                          (the asset lists of this and the previous release, the host's original default page)
# Nothing is uploaded above the document root. Never uploaded or deleted by this script: APP_DIR/config, APP_DIR/data, the marker,
# and anything the host itself put under .well-known/ in the web root.
# Usage: website/deploy.sh [--init] [--dry-run] | --take-down
#   --init       one time: refuses unless WEB_DIR holds only the host's default page and APP_DIR is absent or empty; then creates
#                APP_DIR, keeps a copy of the default page there and writes the marker APP_DIR/.ocw-site. Without the marker a
#                normal run refuses to copy anything. With --dry-run it only checks and shows what the first upload would do.
#   --dry-run    builds and tests, shows what rsync would change, changes nothing.
#   --take-down  removes the site from the web root and puts the host's default page back. APP_DIR is kept. Asks to type the site name.
# Order of an upload, so a visitor never gets a page whose stylesheet is missing:
#   1. assets/ first, adding only (file names carry a content hash, so a new file never replaces an old one);
#   2. the pages and everything else, each swapped in at the end (--delay-updates), deletions last (--delete-after, at most MAX_DELETE);
#   3. assets of releases older than the previous one are removed. The previous release's assets stay until the next deploy.
set -euo pipefail
cd "$(dirname "$0")"
# shellcheck disable=SC1091
. ./deploy-guards.sh
DRY=0; INIT=0; DOWN=0
for a in "$@"; do
  case "$a" in --dry-run) DRY=1 ;; --init) INIT=1 ;; --take-down) DOWN=1 ;; *) echo "STOP: unknown argument $a"; exit 1 ;; esac
done
[ "$DOWN" = 1 ] && [ $((DRY + INIT)) -gt 0 ] && { echo "STOP: --take-down stands alone."; exit 1; }

CONF=deploy.conf
[ -f "$CONF" ] || { echo "STOP: website/$CONF missing (copy deploy.conf.example)."; exit 1; }
# shellcheck disable=SC1090
. "./$CONF"
: "${WEB_DIR:?WEB_DIR not set in $CONF}"
: "${APP_DIR:?APP_DIR not set in $CONF}"
: "${SITE_URL:?SITE_URL not set in $CONF}"
: "${SSH_HOST:?SSH_HOST not set in $CONF}"
[[ "$SSH_HOST" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || { echo "STOP: SSH_HOST must be a plain SSH alias."; exit 1; }
REMOTE_PHP="${REMOTE_PHP:-php}"
[[ "$REMOTE_PHP" =~ ^[A-Za-z0-9/][A-Za-z0-9._/-]*$ ]] || { echo "STOP: REMOTE_PHP must be a plain command or path."; exit 1; }
MAX_DELETE="${MAX_DELETE:-25}"
[[ "$MAX_DELETE" =~ ^[0-9]{1,4}$ ]] || { echo "STOP: MAX_DELETE must be a number."; exit 1; }
FEEDBACK_EXPECT="${FEEDBACK_EXPECT:-disabled}"
case "$FEEDBACK_EXPECT" in disabled|enabled) ;; *) echo "STOP: FEEDBACK_EXPECT must be disabled or enabled."; exit 1 ;; esac
ocw_check_paths "$WEB_DIR" "$APP_DIR" "$SITE_URL" || { echo "STOP: unsafe deploy.conf (see above). Nothing was touched."; exit 1; }
grep -q "\"base_url\": \"$SITE_URL\"" site.json || { echo "STOP: SITE_URL in deploy.conf and base_url in site.json differ."; exit 1; }
SSH=(ssh -o BatchMode=yes)
MARK="$APP_DIR/.ocw-site"

if [ "$DOWN" = 1 ]; then
  "${SSH[@]}" "$SSH_HOST" "test -f ~/'$MARK'" || { echo "STOP: marker $MARK not found on the server: this is not an initialised OCW site."; exit 1; }
  site=${SITE_URL#https://}
  printf 'This removes every file of %s from its web root and puts the default page back.\nType the site name to go on: ' "$site"
  read -r typed
  [ "$typed" = "$site" ] || { echo "Not the site name. Nothing was changed."; exit 1; }
  "${SSH[@]}" "$SSH_HOST" "bash -s '$WEB_DIR' '$APP_DIR'" <<'DOWNR'
set -euo pipefail
W=~/"$1"; A=~/"$2"
[ -d "$W" ] && [ -f "$A/.ocw-site" ] || { echo "  not an initialised site"; exit 1; }
# Everything in the web root goes, except .well-known (the host's own entries live there); the site's security.txt goes too.
find "$W" -mindepth 1 -maxdepth 1 ! -name .well-known -exec rm -rf {} +
rm -f "$W/.well-known/security.txt"
if [ -f "$A/host-default-page" ]; then cp "$A/host-default-page" "$W/default.php"; chmod 644 "$W/default.php"; echo "  the site is down; the default page is back"
else echo "  the site is down; no saved default page was found, so the web root is empty"; fi
rm -f "$A/assets.current" "$A/assets.previous"
DOWNR
  echo "Taken down. $APP_DIR (settings, stored feedback, marker) is untouched. To bring the site back: website/deploy.sh"
  echo "(the web root now holds default.php; a normal deploy replaces it)."
  exit 0
fi

[ -z "$(git status --porcelain)" ] || { echo "STOP: uncommitted changes. Commit first."; exit 1; }

echo "== Build"
python3 build/build.py
[ -f dist/index.html ] && [ -f dist/.htaccess ] && [ -f dist/404.html ] || { echo "STOP: the build is incomplete."; exit 1; }

echo "== Tests"
PHP="${PHP:-php}" tests/run.sh || { echo "STOP: tests failed. Nothing was deployed."; exit 1; }

echo "== Deploy to $WEB_DIR and $APP_DIR $([ "$DRY" = 1 ] && echo '(dry run)')"
if [ "$INIT" = 1 ]; then
  # Refuse unless the web root is fresh (only the host's default page) and APP_DIR does not exist or is empty.
  "${SSH[@]}" "$SSH_HOST" "bash -s '$WEB_DIR' '$APP_DIR' '$DRY'" <<'INITR' || { echo "STOP: --init refused; nothing was changed."; exit 1; }
set -euo pipefail
W=~/"$1"; A=~/"$2"; DRY=$3
[ -d "$W" ] || { echo "  $W does not exist: create the site in the host's panel first."; exit 1; }
extra=$(ls -A "$W" | grep -vx -e 'default.php' -e '.well-known' || true)
[ -z "$extra" ] || { echo "  the web root is not fresh. Besides the default page it holds: $(echo "$extra" | head -5 | tr '\n' ' ')"; echo "  If the host put those there, move them away by hand first; this script will not delete what it does not know."; exit 1; }
[ ! -e "$A" ] || { [ -d "$A" ] && [ -z "$(ls -A "$A")" ]; } || { echo "  $A exists and is not empty."; exit 1; }
if [ "$DRY" = 1 ]; then echo "  a fresh site: --init would create $A and write its marker"; exit 0; fi
mkdir -p "$A/app" "$A/config" "$A/data"
chmod 700 "$A" "$A/config" "$A/data"
[ ! -f "$W/default.php" ] || cp "$W/default.php" "$A/host-default-page"
: > "$A/.ocw-site"
echo "  initialised (marker .ocw-site written, the default page saved for --take-down)"
INITR
else
  "${SSH[@]}" "$SSH_HOST" "test -f ~/'$MARK'" || { echo "STOP: marker $MARK not found on the server. This is not an initialised OCW site. For a brand-new empty site run with --init once."; exit 1; }
fi

RS=(rsync -rlt -e "ssh -o BatchMode=yes")
[ "$DRY" = 0 ] || RS+=(--dry-run -v)
# 1. Assets first, adding only. Nothing is deleted here, so pages already in visitors' browsers keep working.
"${RS[@]}" --exclude '.DS_Store' dist/assets/ "$SSH_HOST:$WEB_DIR/assets/"
# 2. Pages and the rest. assets/ is left alone here (step 3 tidies it). Kept on the server: the generated pointer api/app-dir.php,
#    and everything under .well-known/ except this site's security.txt (the host writes its own entries there).
"${RS[@]}" --delete-after --delay-updates --max-delete="$MAX_DELETE" \
  --exclude '.DS_Store' --exclude '/assets/' --exclude '/api/app-dir.php' --include '/.well-known/security.txt' --exclude '/.well-known/*' \
  dist/ "$SSH_HOST:$WEB_DIR/"
"${RS[@]}" --delete-after --max-delete="$MAX_DELETE" --exclude '.DS_Store' app/ "$SSH_HOST:$APP_DIR/app/"
[ "$DRY" = 1 ] && { echo "Dry run only. Nothing was changed."; exit 0; }

# 3. Permissions, the pointer file, and old assets. The asset list of this build is sent as a small file next to the marker.
LIST=$(mktemp); (cd dist/assets && find . -type f | sed 's|^\./||' | LC_ALL=C sort) > "$LIST"
rsync -t -e "ssh -o BatchMode=yes" "$LIST" "$SSH_HOST:$APP_DIR/assets.new"; rm -f "$LIST"
"${SSH[@]}" "$SSH_HOST" "bash -s '$WEB_DIR' '$APP_DIR'" <<'PERMS'
set -euo pipefail
W=~/"$1"; A=~/"$2"
new="$A/assets.new"
[ -s "$new" ] || { echo "  no asset list received; leaving assets alone"; exit 1; }
# Directories 755, files 644 in the web root and APP_DIR/app; config/ and data/ stay private.
find "$W" "$A/app" -type d -exec chmod 755 {} +
find "$W" "$A/app" -type f -exec chmod 644 {} +
chmod 700 "$A" "$A/config" "$A/data"
[ ! -f "$A/config/feedback.php" ] || chmod 600 "$A/config/feedback.php"
# Tell the two endpoint files where the code is: a generated file in the web root (a path, no secret; the .htaccess refuses to serve it).
printf '<?php\n// Generated by website/deploy.sh: where the feedback code lives. No secrets.\nreturn "%s";\n' "$A" > "$W/api/app-dir.php"
chmod 644 "$W/api/app-dir.php"
# Keep this release's assets and the previous release's; remove older ones.
if [ -f "$A/assets.current" ] && ! cmp -s "$new" "$A/assets.current"; then mv "$A/assets.current" "$A/assets.previous"; fi
mv "$new" "$A/assets.current"; chmod 600 "$A/assets.current"
keep=$(mktemp); cat "$A/assets.current" > "$keep"; [ ! -f "$A/assets.previous" ] || cat "$A/assets.previous" >> "$keep"
gone=0
while IFS= read -r f; do
  rel=${f#"$W/assets/"}
  if ! grep -qxF -- "$rel" "$keep"; then rm -f -- "$f"; gone=$((gone+1)); fi
done < <(find "$W/assets" -type f)
rm -f "$keep"
echo "  permissions set; $gone asset file(s) from older releases removed"
PERMS

echo "== Server lint and settings check"
"${SSH[@]}" "$SSH_HOST" "bash -s '$WEB_DIR' '$APP_DIR' '$REMOTE_PHP'" <<'REMOTE'
set -euo pipefail
W=~/"$1"; A=~/"$2"; PHP=$3
command -v "$PHP" >/dev/null || { echo "  $PHP not found on the server (set REMOTE_PHP in deploy.conf to the PHP the site runs)"; exit 1; }
"$PHP" -r 'exit(PHP_VERSION_ID >= 80100 ? 0 : 1);' || { echo "  $PHP is older than 8.1; the endpoint needs 8.1 or newer"; exit 1; }
fails=0
for f in "$A"/app/src/*.php "$A"/app/bin/*.php "$W"/api/*.php; do "$PHP" -l "$f" >/dev/null || { echo "  lint failed: $f"; fails=$((fails+1)); }; done
[ "$fails" -eq 0 ] && echo "  all PHP files OK ($("$PHP" -r 'echo PHP_VERSION;'))" || exit 1
if [ -f "$A/config/feedback.php" ]; then echo "  settings file present: the feedback endpoint follows it"; else echo "  no settings file: the feedback form is OFF (503). See website/README.md to switch it on."; fi
REMOTE

echo "== Live checks ($SITE_URL)"
fail=0
say() { if [ "$1" = ok ]; then echo "  ok   $2"; else echo "  FAIL $2"; fail=1; fi; }
get() { curl -s -o /dev/null -m 20 -w '%{http_code}' "$@"; }
sha() { shasum -a 256 | awk '{print $1}'; }
# The pages served are this build, byte for byte (a stale cache, a half upload or a proxy that rewrites pages would show here).
for pair in "/:index.html" "/features/:features/index.html" "/install/:install/index.html" "/security/:security/index.html" "/feedback/:feedback/index.html" "/robots.txt:robots.txt" "/sitemap.xml:sitemap.xml" "/.well-known/security.txt:.well-known/security.txt"; do
  p=${pair%%:*}; f=${pair#*:}
  tmp=$(mktemp); hd=$(curl -s -m 20 -D - -o "$tmp" "$SITE_URL$p" | tr -d '\r')
  code=$(printf '%s' "$hd" | head -1 | awk '{print $2}')
  if [ "$code" = 200 ] && [ "$(sha < "$tmp")" = "$(sha < "dist/$f")" ]; then say ok "$p is this build (200, same bytes)"; else say FAIL "$p: status $code, or not the bytes of dist/$f"; fi
  case "$f" in *.html) printf '%s\n' "$hd" | grep -qi '^content-type: text/html; *charset=utf-8' && say ok "$p is text/html; charset=utf-8" || say FAIL "$p content type" ;; esac
  rm -f "$tmp"
done
tmp=$(mktemp); code=$(curl -s -m 20 -o "$tmp" -w '%{http_code}' "$SITE_URL/no-such-page-$$/")
[ "$code" = 404 ] && [ "$(sha < "$tmp")" = "$(sha < dist/404.html)" ] && say ok "an unknown address gives 404 and this build's own page" || say FAIL "the 404 page: status $code or not this build's page"
rm -f "$tmp"
for p in /favicon.ico /favicon.svg /apple-touch-icon.png /og.png /assets/fonts/Inter-OFL.txt; do
  c=$(get "$SITE_URL$p"); [ "$c" = 200 ] && say ok "$p (200)" || say FAIL "$p: $c"
done
# Every asset any page names: there, with the right type, and kept for a year.
n=0; badassets=0
for a in $(cat dist/index.html dist/*/index.html dist/404.html | grep -oE '/assets/[A-Za-z0-9._/-]+\.(css|js|woff2|webp|png)' | LC_ALL=C sort -u); do
  case "$a" in *.css) want='text/css' ;; *.js) want='(text|application)/javascript' ;; *.woff2) want='font/woff2' ;; *.webp) want='image/webp' ;; *.png) want='image/png' ;; esac
  h=$(curl -s -I -m 20 "$SITE_URL$a" | tr -d '\r'); n=$((n+1))
  if printf '%s' "$h" | head -1 | grep -q ' 200' && printf '%s\n' "$h" | grep -qiE "^content-type: $want" && printf '%s\n' "$h" | grep -qi '^cache-control:.*max-age=31536000.*immutable'; then :; else echo "  FAIL $a: status, type or cache header"; badassets=$((badassets+1)); fi
done
[ "$badassets" = 0 ] && [ "$n" -gt 50 ] && say ok "all $n assets named by the pages: 200, right type, kept one year" || say FAIL "$badassets of $n assets failed"
css=$(grep -oE '/assets/site\.[0-9a-f]{10}\.css' dist/index.html | head -1)
[ "$(curl -s -m 20 "$SITE_URL$css" | sha)" = "$(sha < "dist$css")" ] && say ok "the stylesheet is this build's" || say FAIL "the stylesheet differs from dist"
dl=$(grep -oE 'href="https://github.com/[^"]*/releases/download/[^"]*"' dist/index.html | head -1 | sed 's/^href="//; s/"$//')
c=$(get -L -I "$dl"); [ "$c" = 200 ] && say ok "the download link answers ($c)" || say FAIL "the download link: $c ($dl)"
hdr=$(curl -s -D - -o /dev/null -m 20 "$SITE_URL/" | tr -d '\r')
CSP="default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
n=$(printf '%s\n' "$hdr" | grep -ci '^content-security-policy:' || true)
printf '%s\n' "$hdr" | grep -i '^content-security-policy:' | grep -qF "$CSP" && [ "$n" = 1 ] && say ok "the policy is the site's own, sent once" || say FAIL "Content-Security-Policy missing, different or sent $n times (check the host panel's own header and HTTPS settings)"
for h in "strict-transport-security: max-age=31536000" "x-content-type-options: nosniff" "referrer-policy: no-referrer" "permissions-policy: " "cross-origin-opener-policy: same-origin" "cache-control: public, max-age=300"; do
  printf '%s\n' "$hdr" | grep -qi "^$h" && say ok "header $h" || say FAIL "header missing or different: $h"
done
printf '%s\n' "$hdr" | grep -qi '^strict-transport-security:.*preload' && say FAIL "HSTS must not ask for preload" || say ok "HSTS without preload"
printf '%s\n' "$hdr" | grep -qi '^x-powered-by:' && say FAIL "X-Powered-By is sent" || say ok "no X-Powered-By"
curl -s -D - -o /dev/null -m 20 "$SITE_URL/no-such-page-$$/" | tr -d '\r' | grep -qiF "content-security-policy: $CSP" && say ok "the 404 page carries the policy" || say FAIL "the 404 page lacks the policy"
loc=$(curl -s -o /dev/null -m 20 -w '%{http_code} %{redirect_url}' "http://${SITE_URL#https://}/install/")
case "$loc" in "301 $SITE_URL/install/"|"308 $SITE_URL/install/") say ok "http redirects to https ($loc)" ;; *) say FAIL "http to https redirect: $loc" ;; esac
for p in /.htaccess /api/app-dir.php /api/.user.ini /.ocw-site /deploy.conf /site.json /release.json /README.md /app/src/Handler.php /config/feedback.php /data/ /.git/config /assets/ /api/; do
  c=$(get "$SITE_URL$p"); case "$c" in 403|404) say ok "$p not served ($c)" ;; *) say FAIL "$p answers $c" ;; esac
done
exp=$(sed -n 's/^Expires: \([0-9-]*\)T.*/\1/p' dist/.well-known/security.txt)
python3 -c "import datetime,sys; d=datetime.date.fromisoformat(sys.argv[1]); sys.exit(0 if (d-datetime.date.today()).days>30 else 1)" "${exp:-1970-01-01}" && say ok "security.txt expires $exp" || say FAIL "security.txt is expired or expires within 30 days ($exp)"
tok=$(get "$SITE_URL/api/feedback-token.php")
post=$(curl -s -m 20 -D - -X POST -H 'Content-Type: application/json' -H "Origin: $SITE_URL" --data '{}' "$SITE_URL/api/feedback.php" | tr -d '\r')
pc=$(printf '%s' "$post" | head -1 | awk '{print $2}')
if [ "$FEEDBACK_EXPECT" = disabled ]; then
  [ "$tok" = 503 ] && [ "$pc" = 503 ] && say ok "feedback endpoint is off (503, 503)" || say FAIL "feedback endpoint should be off: token $tok, post $pc"
  grep -q 'Feedback form opens soon' dist/feedback/index.html && say ok "the feedback page says the form opens soon" || say FAIL "the feedback page was built with the form although the endpoint is expected off"
else
  [ "$tok" = 200 ] && [ "$pc" = 400 ] && say ok "feedback endpoint is on (token 200, an empty message refused 400)" || say FAIL "feedback endpoint should be on: token $tok, post $pc"
fi
nc=$(printf '%s\n' "$post" | grep -ci '^cache-control:' || true)
printf '%s\n' "$post" | grep -qi '^cache-control: *no-store$' && [ "$nc" = 1 ] && say ok "endpoint answers are not cached (one Cache-Control: no-store)" || say FAIL "endpoint Cache-Control is not a single no-store ($nc header lines)"
printf '%s\n' "$post" | grep -qiF "content-security-policy: $CSP" && say ok "endpoint answers carry the policy" || say FAIL "endpoint answers lack the policy"
[ "$fail" -eq 0 ] || { echo "STOP: live checks failed. The upload is LIVE. See website/README.md, \"When the live checks fail\"."; exit 1; }
echo "Deployed and checked. Tag it so it can be rolled back to: git tag site-$(date +%Y%m%d-%H%M) && note the tag."
