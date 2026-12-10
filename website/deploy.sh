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
# The preview gate (PREVIEW_GATE=on|off in deploy.conf, required): while on, every visitor without the preview cookie sees only the
# "coming soon" page. The web root's .htaccess is NOT uploaded with the pages: dist/.htaccess goes to APP_DIR/htaccess.template, and a
# server step (remote/preview-apply.sh) writes the real .htaccess from it, with the cookie's secret value (APP_DIR/config/preview-token,
# made by website/bin/set-preview-password) put in, or the gate removed when off. The secret is therefore never in git, in dist/ or in
# an upload. The live checks below read the token over ssh and check the site both without and with the cookie.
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
PREVIEW_GATE="${PREVIEW_GATE:-}"
case "$PREVIEW_GATE" in on|off) ;; *) echo "STOP: set PREVIEW_GATE=on (the coming-soon page, site closed) or PREVIEW_GATE=off (site open) in $CONF."; exit 1 ;; esac
FEEDBACK_EXPECT="${FEEDBACK_EXPECT:-disabled}"
case "$FEEDBACK_EXPECT" in disabled|enabled) ;; *) echo "STOP: FEEDBACK_EXPECT must be disabled or enabled."; exit 1 ;; esac
ocw_check_paths "$WEB_DIR" "$APP_DIR" "$SITE_URL" || { echo "STOP: unsafe deploy.conf (see above). Nothing was touched."; exit 1; }
grep -q "\"base_url\": \"$SITE_URL\"" site.json || { echo "STOP: SITE_URL in deploy.conf and base_url in site.json differ."; exit 1; }
SSH=(ssh -o BatchMode=yes)
# Every server-side step is a file in remote/, sent behind remote/guard.sh, which checks the two paths again ON the server
# (and, unless the step is --init, the marker) before anything can be written or deleted. See tests/remote_guard_test.sh.
remote() {
  local step=$1; shift
  cat remote/guard.sh "remote/$step.sh" | "${SSH[@]}" "$SSH_HOST" "bash -s $(printf "'%s' " "$@")"
}

if [ "$DOWN" = 1 ]; then
  remote check "$WEB_DIR" "$APP_DIR" || { echo "STOP: the server refused. Nothing was changed."; exit 1; }
  site=${SITE_URL#https://}
  printf 'This removes every file of %s from its web root and puts the default page back.\nType the site name to go on: ' "$site"
  read -r typed
  [ "$typed" = "$site" ] || { echo "Not the site name. Nothing was changed."; exit 1; }
  remote take-down "$WEB_DIR" "$APP_DIR" || { echo "STOP: the take-down did not finish. Look at the web root before doing anything else."; exit 1; }
  echo "Taken down. $APP_DIR (settings, stored feedback, marker) is untouched. To bring the site back: website/deploy.sh"
  echo "(the web root now holds default.php; a normal deploy replaces it)."
  exit 0
fi

[ -z "$(git status --porcelain)" ] || { echo "STOP: uncommitted changes. Commit first."; exit 1; }
# The guides are read from the commit named in release.json, and their pages link to GitHub at that commit: it must be published first.
DOCS_REF=$(python3 -c 'import json; r = json.load(open("release.json")); print(r.get("docs_ref", r["tag"]))')
git fetch -q --tags origin || { echo "STOP: could not fetch from origin, so it cannot be checked that docs_ref is published. Nothing was touched."; exit 1; }
ocw_docs_ref_published .. "$DOCS_REF" origin/main || { echo "STOP: the guides' commit is not published (see above). Nothing was touched."; exit 1; }

echo "== Build"
python3 build/build.py
[ -f dist/index.html ] && [ -f dist/.htaccess ] && [ -f dist/404.html ] || { echo "STOP: the build is incomplete."; exit 1; }

echo "== Tests"
PHP="${PHP:-php}" tests/run.sh || { echo "STOP: tests failed. Nothing was deployed."; exit 1; }

echo "== Deploy to $WEB_DIR and $APP_DIR $([ "$DRY" = 1 ] && echo '(dry run)')"
if [ "$INIT" = 1 ]; then
  remote init "$WEB_DIR" "$APP_DIR" "$DRY" || { echo "STOP: --init refused; nothing was changed."; exit 1; }
else
  remote check "$WEB_DIR" "$APP_DIR" || { echo "STOP: the server refused (see above). For a brand-new empty site run with --init once."; exit 1; }
  if [ "$PREVIEW_GATE" = on ]; then
    pst=$(remote preview-status "$WEB_DIR" "$APP_DIR" 2>/dev/null || true)
    [ "$pst" = "token=yes" ] || { echo "STOP: PREVIEW_GATE=on but no preview password is set on the server, so nobody could open the site. Run website/bin/set-preview-password first. Nothing was changed."; exit 1; }
  fi
fi

RS=(rsync -rlt -e "ssh -o BatchMode=yes")
[ "$DRY" = 0 ] || RS+=(--dry-run -v)
# 1. Assets first, adding only. Nothing is deleted here, so pages already in visitors' browsers keep working.
"${RS[@]}" --exclude '.DS_Store' dist/assets/ "$SSH_HOST:$WEB_DIR/assets/"
# 1b. The coming-soon page, its robots file and the .htaccess TEMPLATE (kept in APP_DIR, not in the web root), then the server writes the
#     web root's .htaccess from it: gate on (with the token) or gate removed. The gate is in place before the new pages go live.
"${RS[@]}" dist/soon.html dist/robots-preview.txt "$SSH_HOST:$WEB_DIR/"
"${RS[@]}" dist/.htaccess "$SSH_HOST:$APP_DIR/htaccess.template"
[ "$DRY" = 1 ] || remote preview-apply "$WEB_DIR" "$APP_DIR" "$PREVIEW_GATE" || { echo "STOP: the server could not write the .htaccess. The pages were NOT uploaded."; exit 1; }
# 2. Pages and the rest. assets/ is left alone here (step 3 tidies it). Kept on the server: the generated pointer api/app-dir.php,
#    and everything under .well-known/ except this site's security.txt (the host writes its own entries there).
half() {
  echo "STOP: rsync stopped part way ($1). If it said the deletion limit was reached: the NEW PAGES ARE ALREADY LIVE, only the"
  echo "deletions of old files, the permissions, the asset tidy and the live checks did not run. Read what it wanted to delete"
  echo "(website/deploy.sh --dry-run). If that is right, run once with MAX_DELETE=<a higher number> in deploy.conf: the deploy then"
  echo "finishes and checks the live site. If it is not right, roll back (website/README.md, \"Roll back\")."
  exit 1
}
"${RS[@]}" --delete-after --delay-updates --max-delete="$MAX_DELETE" \
  --exclude '.DS_Store' --exclude '/assets/' --exclude '/.htaccess' --exclude '/api/app-dir.php' --include '/.well-known/security.txt' --exclude '/.well-known/*' \
  dist/ "$SSH_HOST:$WEB_DIR/" || half "pages"
"${RS[@]}" --delete-after --max-delete="$MAX_DELETE" --exclude '.DS_Store' app/ "$SSH_HOST:$APP_DIR/app/" || half "endpoint code"
[ "$DRY" = 1 ] && { echo "Dry run only. Nothing was changed."; exit 0; }

# 3. Permissions, the pointer file, and old assets. The asset list of this build is sent as a small file next to the marker.
LIST=$(mktemp); (cd dist/assets && find . -type f | sed 's|^\./||' | LC_ALL=C sort) > "$LIST"
rsync -t -e "ssh -o BatchMode=yes" "$LIST" "$SSH_HOST:$APP_DIR/assets.new"; rm -f "$LIST"
remote finish "$WEB_DIR" "$APP_DIR"

echo "== Server lint and settings check"
remote lint "$WEB_DIR" "$APP_DIR" "$REMOTE_PHP"

echo "== Live checks ($SITE_URL)"
fail=0
# While the gate is on, the checks that look at the real site send the preview cookie (read from the server over ssh) to the site
# itself and to nobody else; the checks of what a visitor WITHOUT it gets use `command curl`. The cookie goes through a private file.
CKF=""
if [ "$PREVIEW_GATE" = on ]; then
  PTOK=$(remote preview-token "$WEB_DIR" "$APP_DIR" 2>/dev/null | tail -1)
  [[ "$PTOK" =~ ^[0-9a-f]{64}$ ]] || { echo "STOP: could not read the preview token from the server. The upload is LIVE and gated."; exit 1; }
  CKF=$(mktemp); chmod 600 "$CKF"; printf 'Cookie: ocw_preview=%s\n' "$PTOK" > "$CKF"
  trap 'rm -f "$CKF"' EXIT
fi
curl() {
  local a
  if [ -n "$CKF" ]; then for a in "$@"; do case "$a" in "$SITE_URL"|"$SITE_URL"/*) command curl -H "@$CKF" "$@"; return ;; esac; done; fi
  command curl "$@"
}
say() { if [ "$1" = ok ]; then echo "  ok   $2"; else echo "  FAIL $2"; fail=1; fi; }
get() { curl -s -o /dev/null -m 20 -w '%{http_code}' "$@"; }
sha() { shasum -a 256 | awk '{print $1}'; }
if [ "$PREVIEW_GATE" = on ]; then
  echo "  -- gate ON: what a visitor without the preview cookie gets"
  CC="private, no-store"; RB=robots-preview.txt
  tmp=$(mktemp); hd=$(command curl -s -m 20 -D - -o "$tmp" "$SITE_URL/" | tr -d '\r')
  [ "$(printf '%s' "$hd" | head -1 | awk '{print $2}')" = 200 ] && [ "$(sha < "$tmp")" = "$(sha < dist/soon.html)" ] && say ok "/ without the cookie is the coming-soon page (200)" || say FAIL "/ without the cookie is not the coming-soon page"
  printf '%s\n' "$hd" | grep -qi '^x-robots-tag: noindex' && say ok "the gate sends X-Robots-Tag: noindex" || say FAIL "no X-Robots-Tag: noindex while gated"
  printf '%s\n' "$hd" | grep -qi '^cache-control: private, no-store' && say ok "the coming-soon page is not cacheable" || say FAIL "the coming-soon page is cacheable"
  rm -f "$tmp"
  pimg=$(cd dist && ls assets/product/* | head -1)
  for p in /features/ /install/ /security/ /feedback/ /sitemap.xml /404.html /index.html /api/feedback-token.php "/$pimg"; do
    r=$(command curl -s -o /dev/null -m 20 -w '%{http_code} %{redirect_url}' "$SITE_URL$p")
    [ "$r" = "302 $SITE_URL/" ] && say ok "$p without the cookie: 302 to /" || say FAIL "$p without the cookie answers: $r"
  done
  for bad in "PREVIEW_TOKEN_NONE(?!)" "0000000000000000000000000000000000000000000000000000000000000000" "$(printf 'a%.0s' {1..300})"; do
    r=$(command curl -s -o /dev/null -m 20 -w '%{http_code}' -H "Cookie: ocw_preview=$bad" "$SITE_URL/features/")
    [ "$r" = 302 ] && say ok "a wrong cookie value does not open the site" || say FAIL "a wrong cookie value answered $r"
  done
  c=$(command curl -s -o /dev/null -m 20 -w '%{http_code}' "$SITE_URL/.well-known/security.txt"); [ "$c" = 200 ] && say ok "/.well-known/security.txt stays reachable" || say FAIL "/.well-known/security.txt: $c"
  [ "$(command curl -s -m 20 "$SITE_URL/robots.txt")" = "$(cat dist/robots-preview.txt)" ] && say ok "robots.txt disallows everything while gated" || say FAIL "robots.txt is not the disallow-all file"
  css=$(grep -oE '/assets/(soon|site)\.[0-9a-f]{10}\.(css|js)' dist/soon.html | sort -u)
  for a in $css; do c=$(command curl -s -o /dev/null -m 20 -w '%{http_code}' "$SITE_URL$a"); [ "$c" = 200 ] && say ok "$a is public (200)" || say FAIL "$a without the cookie: $c"; done
  for a in $css; do ocw_asset_cache_ok on "$(command curl -s -I -m 20 "$SITE_URL$a" | tr -d '\r')" && say ok "$a without the cookie: private, not stored" || say FAIL "$a without the cookie has the wrong cache header"; done
  c=$(command curl -s -o /dev/null -m 20 -w '%{http_code}' "$SITE_URL/api/preview-login.php"); [ "$c" = 405 ] && say ok "the login endpoint is reachable and refuses GET (405)" || say FAIL "the login endpoint answers $c to GET"
  c=$(command curl -s -o /dev/null -m 20 -w '%{http_code}' -X POST -H 'Content-Type: application/x-www-form-urlencoded' --data 'password=x' "$SITE_URL/api/preview-login.php")
  [ "$c" = 403 ] && say ok "a login post with no Origin or Sec-Fetch-Site is refused (403)" || say FAIL "a login post without Origin answers $c"
  # What a browser's login looks like (Sec-Fetch-Site: same-origin, Origin: null): proves the host passes those headers on. A wrong password
  # costs one of the deploying address's 10 tries a day.
  r=$(command curl -s -D - -o /dev/null -m 20 -X POST -H 'Sec-Fetch-Site: same-origin' -H 'Origin: null' -H 'Content-Type: application/x-www-form-urlencoded' --data 'password=deploy-check-not-the-password' "$SITE_URL/api/preview-login.php" | tr -d '\r')
  printf '%s\n' "$r" | head -1 | grep -q ' 303' && printf '%s\n' "$r" | grep -qi '^location: /#preview-\(denied\|wait\)' && say ok "a browser-style login post with a wrong password gets 303 /#preview-denied" || say FAIL "a browser-style login post is not answered as a wrong password (does the host pass Sec-Fetch-Site and Origin on?)"
  echo "  -- gate ON: with the cookie, the whole site as it is"
  ch=$(curl -s -I -m 20 "$SITE_URL/$pimg" | tr -d '\r')
  printf '%s\n' "$ch" | grep -qi '^cache-control: private, no-store' && printf '%s\n' "$ch" | grep -qi '^vary:.*cookie' && say ok "a gated image fetched with the cookie is private, not stored, Vary: Cookie" || say FAIL "a gated image fetched with the cookie may be cached publicly"
else
  RB=robots.txt; CC="public, max-age=300"
  command curl -s -D - -o /dev/null -m 20 "$SITE_URL/" | grep -qi '^x-robots-tag:' && say FAIL "X-Robots-Tag is sent although the gate is off" || say ok "gate OFF: no X-Robots-Tag"
fi
# The pages served are this build, byte for byte (a stale cache, a half upload or a proxy that rewrites pages would show here).
guides=""; for g in dist/install/*/index.html; do [ -f "$g" ] && g=${g#dist/} && guides="$guides /${g%index.html}:$g"; done   # every install guide page of this build
for pair in "/:index.html" "/features/:features/index.html" "/install/:install/index.html" $guides "/security/:security/index.html" "/feedback/:feedback/index.html" "/robots.txt:$RB" "/sitemap.xml:sitemap.xml" "/.well-known/security.txt:.well-known/security.txt"; do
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
  if printf '%s' "$h" | head -1 | grep -q ' 200' && printf '%s\n' "$h" | grep -qiE "^content-type: $want" && printf '%s\n' "$h" | ocw_asset_cache_ok "$PREVIEW_GATE" "$h"; then :; else echo "  FAIL $a: status, type or cache header"; badassets=$((badassets+1)); fi
done
[ "$badassets" = 0 ] && [ "$n" -gt 50 ] && say ok "all $n assets named by the pages: 200, right type, $([ "$PREVIEW_GATE" = on ] && echo "private and not stored (gate on)" || echo "kept one year")" || say FAIL "$badassets of $n assets failed"
css=$(grep -oE '/assets/site\.[0-9a-f]{10}\.css' dist/index.html | head -1)
[ "$(curl -s -m 20 "$SITE_URL$css" | sha)" = "$(sha < "dist$css")" ] && say ok "the stylesheet is this build's" || say FAIL "the stylesheet differs from dist"
dl=$(grep -oE 'href="https://github.com/[^"]*/releases/download/[^"]*"' dist/index.html | head -1 | sed 's/^href="//; s/"$//')
c=$(get -L -I "$dl"); [ "$c" = 200 ] && say ok "the download link answers ($c)" || say FAIL "the download link: $c ($dl)"
hdr=$(curl -s -D - -o /dev/null -m 20 "$SITE_URL/" | tr -d '\r')
CSP="default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
n=$(printf '%s\n' "$hdr" | grep -ci '^content-security-policy:' || true)
printf '%s\n' "$hdr" | grep -i '^content-security-policy:' | grep -qF "$CSP" && [ "$n" = 1 ] && say ok "the policy is the site's own, sent once" || say FAIL "Content-Security-Policy missing, different or sent $n times (check the host panel's own header and HTTPS settings)"
for h in "strict-transport-security: max-age=31536000" "x-content-type-options: nosniff" "referrer-policy: no-referrer" "permissions-policy: " "cross-origin-opener-policy: same-origin" "cache-control: $CC"; do
  printf '%s\n' "$hdr" | grep -qi "^$h" && say ok "header $h" || say FAIL "header missing or different: $h"
done
printf '%s\n' "$hdr" | grep -qi '^strict-transport-security:.*preload' && say FAIL "HSTS must not ask for preload" || say ok "HSTS without preload"
for p in / /feedback/ /api/feedback-token.php; do
  curl -s -D - -o /dev/null -m 20 "$SITE_URL$p" | grep -qi '^set-cookie:' && say FAIL "$p sets a cookie (the site promises none; look for a cache or CDN option in the host panel)" || say ok "$p sets no cookie"
done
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
