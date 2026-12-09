#!/usr/bin/env bash
# Run on the maintainer's machine: builds the website, runs its tests, copies it to its own site on the host over rsync/ssh,
# then checks the live site (status codes, headers, the policy, every page, the 404 page, the feedback endpoint).
# Needs an SSH alias for the host (SSH_HOST in deploy.conf) and website/deploy.conf (copy deploy.conf.example; gitignored).
# Two places on the server, both set in deploy.conf:
#   WEB_DIR  domains/<site>/public_html   the document root: exactly website/dist/ goes here (rsync --delete)
#   APP_DIR  e.g. ocw-site                its own folder in the home directory, outside domains/:
#                                          app/ (PHP code of the feedback endpoint), config/ (feedback.php, made by hand; absent = form off),
#                                          data/ (stored feedback) and the marker .ocw-site
# The host manages the site folder above public_html (it holds DO_NOT_UPLOAD_HERE), so nothing is uploaded there.
# Never uploaded or deleted by this script: APP_DIR/config, APP_DIR/data, the marker, and public_html/.well-known/acme-challenge.
# Usage: website/deploy.sh [--init] [--dry-run]
#   --init     one time: refuses unless WEB_DIR holds only the host's default.php and APP_DIR is absent or empty; then creates APP_DIR
#              and writes the marker APP_DIR/.ocw-site. Without the marker a normal run refuses to copy anything.
#   --dry-run  builds and tests, shows what rsync would change, changes nothing.
set -euo pipefail
cd "$(dirname "$0")"
# shellcheck disable=SC1091
. ./deploy-guards.sh
DRY=""; INIT=0
for a in "$@"; do
  case "$a" in --dry-run) DRY="--dry-run" ;; --init) INIT=1 ;; *) echo "STOP: unknown argument $a"; exit 1 ;; esac
done
[ "$INIT" = 1 ] && [ -n "$DRY" ] && { echo "STOP: --init and --dry-run do not combine."; exit 1; }

CONF=deploy.conf
[ -f "$CONF" ] || { echo "STOP: website/$CONF missing (copy deploy.conf.example)."; exit 1; }
# shellcheck disable=SC1090
. "./$CONF"
: "${WEB_DIR:?WEB_DIR not set in $CONF}"
: "${APP_DIR:?APP_DIR not set in $CONF}"
: "${SITE_URL:?SITE_URL not set in $CONF}"
: "${SSH_HOST:?SSH_HOST not set in $CONF}"
[[ "$SSH_HOST" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || { echo "STOP: SSH_HOST must be a plain SSH alias."; exit 1; }
FEEDBACK_EXPECT="${FEEDBACK_EXPECT:-disabled}"
case "$FEEDBACK_EXPECT" in disabled|enabled) ;; *) echo "STOP: FEEDBACK_EXPECT must be disabled or enabled."; exit 1 ;; esac
ocw_check_paths "$WEB_DIR" "$APP_DIR" "$SITE_URL" || { echo "STOP: unsafe deploy.conf (see above). Nothing was touched."; exit 1; }
grep -q "\"base_url\": \"$SITE_URL\"" site.json || { echo "STOP: SITE_URL in deploy.conf and base_url in site.json differ."; exit 1; }

[ -z "$(git status --porcelain)" ] || { echo "STOP: uncommitted changes. Commit first."; exit 1; }

echo "== Build"
python3 build/build.py
[ -f dist/index.html ] && [ -f dist/.htaccess ] && [ -f dist/404.html ] || { echo "STOP: the build is incomplete."; exit 1; }

echo "== Tests"
PHP="${PHP:-php}" tests/run.sh || { echo "STOP: tests failed. Nothing was deployed."; exit 1; }

SSH=(ssh -o BatchMode=yes)
echo "== Deploy to $WEB_DIR and $APP_DIR ${DRY:+(dry run)}"
MARK="$APP_DIR/.ocw-site"
if [ "$INIT" = 1 ]; then
  # Refuse unless the web root is fresh (only the host's default.php) and APP_DIR does not exist or is empty.
  "${SSH[@]}" "$SSH_HOST" "bash -s '$WEB_DIR' '$APP_DIR'" <<'INITR' || { echo "STOP: --init refused; nothing was changed."; exit 1; }
set -euo pipefail
W=~/"$1"; A=~/"$2"
[ -d "$W" ] || { echo "  $W does not exist: create the site in the host's panel first."; exit 1; }
extra=$(ls -A "$W" | grep -vx 'default.php' || true)
[ -z "$extra" ] || { echo "  the web root is not empty ($(echo "$extra" | head -3 | tr '\n' ' ')): this is not a fresh site."; exit 1; }
[ ! -e "$A" ] || { [ -d "$A" ] && [ -z "$(ls -A "$A")" ]; } || { echo "  $A exists and is not empty."; exit 1; }
mkdir -p "$A/app" "$A/config" "$A/data"
chmod 700 "$A" "$A/config" "$A/data"
: > "$A/.ocw-site"
echo "  initialised (marker .ocw-site written)"
INITR
else
  "${SSH[@]}" "$SSH_HOST" "test -f ~/'$MARK'" || { echo "STOP: marker $MARK not found on the server. This is not an initialised OCW site. For a brand-new empty site run with --init once."; exit 1; }
fi
# --delete runs only inside the web root and APP_DIR/app. Excluded, so they survive: the generated pointer api/app-dir.php and the
# certificate-check folder the host may write. APP_DIR/config and APP_DIR/data are outside both targets.
# No --chmod: macOS ships openrsync, which lacks it. Permissions are set on the server right after the copy (below).
RS=(rsync -rlt --delete -e "ssh -o BatchMode=yes")
[ -z "$DRY" ] || RS+=(--dry-run -v)
"${RS[@]}" --exclude 'api/app-dir.php' --exclude '.well-known/acme-challenge' --exclude '.DS_Store' dist/ "$SSH_HOST:$WEB_DIR/"
"${RS[@]}" --exclude '.DS_Store' app/ "$SSH_HOST:$APP_DIR/app/"
[ -n "$DRY" ] && { echo "Dry run only."; exit 0; }
# Permissions after the copy: directories 755, files 644 in the web root and APP_DIR/app (config/ and data/ untouched: they stay 700).
"${SSH[@]}" "$SSH_HOST" "bash -s '$WEB_DIR' '$APP_DIR'" <<'PERMS'
set -euo pipefail
W=~/"$1"; A=~/"$2"
find "$W" "$A/app" -type d -exec chmod 755 {} +
find "$W" "$A/app" -type f -exec chmod 644 {} +
chmod 700 "$A" "$A/config" "$A/data"
[ ! -f "$A/config/feedback.php" ] || chmod 600 "$A/config/feedback.php"
# Tell the two endpoint files where the code is: a generated file in the web root (a path, no secret; the .htaccess refuses to serve it).
printf '<?php\n// Generated by website/deploy.sh: where the feedback code lives. No secrets.\nreturn "%s";\n' "$A" > "$W/api/app-dir.php"
chmod 644 "$W/api/app-dir.php"
PERMS

echo "== Server lint (the site's PHP) and settings check"
"${SSH[@]}" "$SSH_HOST" "bash -s '$WEB_DIR' '$APP_DIR'" <<'REMOTE'
set -euo pipefail
W=~/"$1"; A=~/"$2"
PHP=/opt/alt/php83/usr/bin/php; [ -x "$PHP" ] || PHP=php
fails=0
for f in "$A"/app/src/*.php "$W"/api/*.php; do "$PHP" -l "$f" >/dev/null || { echo "  lint failed: $f"; fails=$((fails+1)); }; done
[ "$fails" -eq 0 ] && echo "  all PHP files OK ($("$PHP" -r 'echo PHP_VERSION;'))" || exit 1
if [ -f "$A/config/feedback.php" ]; then echo "  settings file present: $A/config/feedback.php"; else echo "  no settings file: the feedback form is OFF (503). See website/README.md to switch it on."; fi
REMOTE

echo "== Live checks ($SITE_URL)"
fail=0
say() { if [ "$1" = ok ]; then echo "  ok   $2"; else echo "  FAIL $2"; fail=1; fi; }
get() { curl -s -o /dev/null -m 20 -w '%{http_code}' "$@"; }
for p in / /features/ /install/ /security/ /feedback/ /robots.txt /sitemap.xml /.well-known/security.txt /favicon.ico /favicon.svg /apple-touch-icon.png /og.png /assets/fonts/Inter-OFL.txt; do
  c=$(get "$SITE_URL$p"); [ "$c" = 200 ] && say ok "$p (200)" || say FAIL "$p: $c"
done
home=$(curl -s -m 20 "$SITE_URL/")
VERSION=$(python3 -c "import json; print(json.load(open('release.json'))['version'])")
printf '%s' "$home" | grep -q "Download OCW $VERSION" && say ok "Home offers OCW $VERSION" || say FAIL "Home does not offer OCW $VERSION"
dl=$(printf '%s' "$home" | grep -o 'href="https://github.com/[^"]*/releases/download/[^"]*"' | head -1 | sed 's/^href="//; s/"$//')
c=$(get -L -I "$dl"); [ "$c" = 200 ] && say ok "the download link answers ($c)" || say FAIL "the download link: $c ($dl)"
for a in $(printf '%s' "$home" | grep -oE '/assets/[A-Za-z0-9._/-]*\.(css|js|woff2)' | sort -u); do
  h=$(curl -s -I -m 20 "$SITE_URL$a" | tr -d '\r')
  printf '%s' "$h" | head -1 | grep -q ' 200' && printf '%s' "$h" | grep -qi '^cache-control:.*max-age=31536000.*immutable' && say ok "$a (200, kept one year)" || say FAIL "$a: status or cache header"
done
hdr=$(curl -s -D - -o /dev/null -m 20 "$SITE_URL/" | tr -d '\r')
CSP="default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
n=$(printf '%s\n' "$hdr" | grep -ci '^content-security-policy:' || true)
printf '%s\n' "$hdr" | grep -i '^content-security-policy:' | grep -qF "$CSP" && [ "$n" = 1 ] && say ok "the policy is the site's own, sent once" || say FAIL "Content-Security-Policy missing, different or sent $n times (check the host panel's own header settings)"
for h in "strict-transport-security: max-age=31536000" "x-content-type-options: nosniff" "referrer-policy: no-referrer" "permissions-policy: " "cross-origin-opener-policy: same-origin" "cache-control: public, max-age=300"; do
  printf '%s\n' "$hdr" | grep -qi "^$h" && say ok "header $h" || say FAIL "header missing or different: $h"
done
printf '%s\n' "$hdr" | grep -qi '^strict-transport-security:.*preload' && say FAIL "HSTS must not ask for preload" || say ok "HSTS without preload"
printf '%s\n' "$hdr" | grep -qi '^x-powered-by:' && say FAIL "X-Powered-By is sent" || say ok "no X-Powered-By"
nf=$(curl -s -D - -m 20 "$SITE_URL/no-such-page-$$/" | tr -d '\r')
printf '%s' "$nf" | head -1 | grep -q ' 404' && printf '%s' "$nf" | grep -q '<h1>Page not found</h1>' && printf '%s' "$nf" | grep -qiF "content-security-policy: $CSP" && say ok "the 404 page (404, own page, policy)" || say FAIL "the 404 page: status, body or policy"
loc=$(curl -s -o /dev/null -m 20 -w '%{http_code} %{redirect_url}' "http://${SITE_URL#https://}/install/")
case "$loc" in "301 $SITE_URL/install/"|"308 $SITE_URL/install/") say ok "http redirects to https ($loc)" ;; *) say FAIL "http to https redirect: $loc" ;; esac
for p in /.htaccess /api/app-dir.php /.ocw-site /deploy.conf /site.json /release.json /README.md /app/src/Handler.php /config/feedback.php /data/ /.git/config /assets/ /api/; do
  c=$(get "$SITE_URL$p"); case "$c" in 403|404) say ok "$p not served ($c)" ;; *) say FAIL "$p answers $c" ;; esac
done
sec=$(curl -s -m 20 "$SITE_URL/.well-known/security.txt")
exp=$(printf '%s' "$sec" | sed -n 's/^Expires: \([0-9-]*\)T.*/\1/p')
python3 -c "import datetime,sys; d=datetime.date.fromisoformat(sys.argv[1]); sys.exit(0 if (d-datetime.date.today()).days>30 else 1)" "${exp:-1970-01-01}" && say ok "security.txt expires $exp" || say FAIL "security.txt is expired or expires within 30 days ($exp): rebuild and deploy"
tok=$(curl -s -m 20 -o /dev/null -w '%{http_code}' "$SITE_URL/api/feedback-token.php")
post=$(curl -s -m 20 -D - -X POST -H 'Content-Type: application/json' -H "Origin: $SITE_URL" --data '{}' "$SITE_URL/api/feedback.php" | tr -d '\r')
pc=$(printf '%s' "$post" | head -1 | awk '{print $2}')
if [ "$FEEDBACK_EXPECT" = disabled ]; then
  [ "$tok" = 503 ] && [ "$pc" = 503 ] && say ok "feedback endpoint is off (503, 503)" || say FAIL "feedback endpoint should be off: token $tok, post $pc"
  printf '%s' "$home$(curl -s -m 20 "$SITE_URL/feedback/")" | grep -q 'Feedback form opens soon' && say ok "the feedback page says the form opens soon" || say FAIL "the feedback page does not show the closed note"
else
  [ "$tok" = 200 ] && [ "$pc" = 400 ] && say ok "feedback endpoint is on (token 200, an empty message refused 400)" || say FAIL "feedback endpoint should be on: token $tok, post $pc"
fi
printf '%s' "$post" | grep -qi '^cache-control:.*no-store' && ! printf '%s' "$post" | grep -qi '^cache-control:.*public' && say ok "endpoint answers are not cached" || say FAIL "endpoint Cache-Control is not no-store alone"
printf '%s' "$post" | grep -qiF "content-security-policy: $CSP" && say ok "endpoint answers carry the policy" || say FAIL "endpoint answers lack the policy"
[ "$fail" -eq 0 ] || { echo "STOP: live checks failed; the deploy is live but needs attention."; exit 1; }
echo "Deployed and checked."
