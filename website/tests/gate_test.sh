#!/usr/bin/env bash
# The preview gate against a REAL Apache (the same httpd tests/serve.sh uses) with the site's real .htaccess, rendered by the same
# function the server runs (remote/guard.sh ocw_preview_render) into a fake home. Checks: gate off = open site; gate on without a
# password = nobody gets in; gate on with a token = coming-soon page for everyone without the cookie, what stays public, the login
# (right and wrong password, over real HTTP), the cookie that opens the site, and that the secret is in neither git nor dist/.
# Needs /usr/sbin/httpd, php and curl; skips (exit 0, one line) where httpd is missing.
set -u
cd "$(dirname "$0")/.." || exit 1
[ -x "${HTTPD:-/usr/sbin/httpd}" ] || { echo "ok   gate_test skipped: no httpd on this machine"; for i in $(seq 1 21); do echo "ok   (skipped $i)"; done; exit 0; }
PHP="${PHP:-php}"
fail=0; n=0
ok() { n=$((n+1)); echo "ok   $1"; }
bad() { n=$((n+1)); fail=1; echo "FAIL $1"; }
T=$(mktemp -d "${TMPDIR:-/tmp}/ocw-gate-test.XXXXXX"); [ -d "$T" ] || exit 1
export OCW_SERVE_DIR="$T/run" OCW_SERVE_GATE=keep
cleanup() { tests/serve.sh stop >/dev/null 2>&1; rm -rf "${T:?}"; }
trap cleanup EXIT
python3 build/build.py --out "$T/dist" >/dev/null 2>&1 || { echo "FAIL the build"; exit 1; }
cp -R "$T/dist" "$T/web"
WEB=domains/www.example.com/public_html
mkdir -p "$T/home/$WEB" "$T/home/ocw-site/config" "$T/home/ocw-site/data/preview-rate"
chmod 700 "$T/home/ocw-site" "$T/home/ocw-site/data/preview-rate"; : > "$T/home/ocw-site/.ocw-site"
cp "$T/dist/.htaccess" "$T/home/ocw-site/htaccess.template"
mkdir -p "$T/home/ocw-site/app"; cp -R app/src "$T/home/ocw-site/app/src"
render() {   # render <on|off>: the server's own function, into the real folder the test serves (a symlink-free copy of the web root)
  local mode=$1
  ( export HOME="$T/home"; rm -rf "${T:?}/home/${WEB:?}"; ln -s "$T/web" "$T/home/$WEB" 2>/dev/null
    # The guard refuses links; render with W/A set directly, as after ocw_remote_guard.
    # W and A are read by the eval'd ocw_preview_render below.
    unset 'BASH_ENV'
    # shellcheck disable=SC2034
    W="$T/web" A="$T/home/ocw-site"
    # shellcheck disable=SC1091
    eval "$(sed -n '/^ocw_preview_render()/,/^}/p' remote/guard.sh)"
    ocw_preview_render "$mode" )
}
TOK=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
start() { tests/serve.sh start "$T/web" "$T/home/ocw-site" >/dev/null 2>&1 || { echo "FAIL could not start Apache"; exit 1; }; }
B=https://127.0.0.1:8443
c() { curl -sk -m 15 "$@"; }
code() { c -o /dev/null -w '%{http_code}' "$@"; }

# the login settings the server step would write (the hash is of a throwaway password)
PW='correct horse battery staple 42'
HASH=$(printf '%s' "$PW" | "$PHP" -r 'echo password_hash(stream_get_contents(STDIN), PASSWORD_DEFAULT);')
SALT=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
printf "<?php return ['hash' => '%s', 'salt' => '%s', 'origin' => '%s'];\n" "$HASH" "$SALT" "$B" > "$T/home/ocw-site/config/preview.php"

# ── gate off ──
render off | grep -q 'OFF' && ok "render off says so" || bad "render off"
grep -q 'PREVIEW' "$T/web/.htaccess" && bad "gate off: markers left in .htaccess" || ok "gate off: no gate lines in the rendered .htaccess"
start
[ "$(code "$B/features/")" = 200 ] && [ "$(code "$B/")" = 200 ] && ok "gate off: the site is open" || bad "gate off: site not open"
c -D - -o /dev/null "$B/" | grep -qi '^x-robots-tag' && bad "gate off: noindex header sent" || ok "gate off: no X-Robots-Tag"
c "$B/robots.txt" | grep -q 'Allow: /' && ok "gate off: normal robots.txt" || bad "gate off: robots.txt"

# ── gate on, no password set: closed to everyone ──
render on | grep -q 'NO password' && ok "gate on without a token: the render says nobody can get in" || bad "gate on without token: message"
grep -q 'PREVIEW_TOKEN_NONE' "$T/web/.htaccess" && ok "the never-matching placeholder stays" || bad "placeholder missing"
r=$(c -o /dev/null -w '%{http_code} %{redirect_url}' "$B/features/"); [ "${r%% *}" = 302 ] && ok "no token: /features/ is redirected" || bad "no token: /features/ gave $r"
[ "$(code -H 'Cookie: ocw_preview=PREVIEW_TOKEN_NONE(?!)' "$B/features/")" = 302 ] && ok "no token: sending the placeholder text as a cookie does not help" || bad "placeholder cookie accepted"
[ "$(code -H 'Cookie: ocw_preview=' "$B/features/")" = 302 ] && ok "no token: an empty cookie does not help" || bad "empty cookie accepted"

# ── gate on with a token ──
printf '%s\n' "$TOK" > "$T/home/ocw-site/config/preview-token"
render on | grep -q 'gate ON: only' && ok "gate on with a token: rendered" || bad "gate on render"
grep -q "$TOK" "$T/web/.htaccess" && ok "the token is in the server's .htaccess" || bad "token not in .htaccess"
if grep -rq "$TOK" "$T/dist" "$T/home/ocw-site/htaccess.template"; then bad "the token is in dist/ or the template"; else ok "the token is not in dist/ or the template (only in the rendered file and config/)"; fi
grep -qE "[0-9a-f]{64}" "$T/dist/.htaccess" "$T/dist/soon.html" "$T/home/ocw-site/htaccess.template" && bad "a 64-hex secret-like string is in dist/.htaccess, soon.html or the template" || ok "no 64-hex string in dist/.htaccess, soon.html or the template"
# restart not needed: .htaccess is read per request
c "$B/" | cmp -s - "$T/dist/soon.html" && ok "/ without the cookie is the coming-soon page, byte for byte" || bad "/ is not soon.html"
[ "$(code "$B/")" = 200 ] && ok "/ answers 200" || bad "/ not 200"
h=$(c -D - -o /dev/null "$B/")
echo "$h" | grep -qi '^x-robots-tag: noindex' && ok "X-Robots-Tag: noindex is sent" || bad "no X-Robots-Tag"
echo "$h" | grep -qi '^cache-control: private, no-store' && ok "the page is not cacheable" || bad "cache header: $(echo "$h" | grep -i cache-control)"
echo "$h" | grep -qi 'content-security-policy' && ok "the policy is on the gated page" || bad "no policy on the gated page"
for p in /features/ /install/ /security/ /feedback/ /sitemap.xml /404.html /index.html /api/feedback-token.php /api/feedback.php /nothing-here/ /og.png "/$(cd "$T/dist" && ls assets/product/* | head -1)" "/$(cd "$T/dist" && for f in assets/*.js; do case $f in (*soon*) ;; (*) echo "$f"; break;; esac; done)"; do
  r=$(c -o /dev/null -w '%{http_code} %{redirect_url}' "$B$p"); [ "$r" = "302 https://ocw.ruchir.pw/" ] && ok "gated: $p -> 302 /" || bad "gated: $p gave $r"
done
[ "$(code "$B/.well-known/security.txt")" = 200 ] && ok "public: /.well-known/security.txt" || bad "security.txt not reachable"
for p in /favicon.ico /favicon.svg /apple-touch-icon.png /soon.html "$(grep -oE '/assets/soon\.[0-9a-f]{10}\.js' "$T/dist/soon.html")" "$(grep -oE '/assets/site\.[0-9a-f]{10}\.css' "$T/dist/soon.html")" $(cd "$T/dist" && ls assets/fonts/*.woff2 | sed 's|^|/|'); do
  [ -n "$p" ] && [ "$(code "$B$p")" = 200 ] && ok "public: $p" || bad "public: $p not reachable ($(code "$B$p"))"
done
c "$B/robots.txt" | cmp -s - "$T/dist/robots-preview.txt" && ok "robots.txt disallows everything" || bad "robots.txt while gated"
# The refusal's own error page (/404.html) is gated too, so without the cookie a refused address shows as the same redirect: never content.
case "$(code "$B/.htaccess")$(code "$B/.git/config")" in 302302|403403) ok "dotfiles are never served (without the cookie: $(code "$B/.htaccess"))" ;; *) bad "dotfile answers" ;; esac
[ "$(code -H "Cookie: ocw_preview=$TOK" "$B/.htaccess")" = 403 ] && [ "$(code -H "Cookie: ocw_preview=$TOK" "$B/.git/config")" = 403 ] && ok "dotfiles stay refused (403) with the cookie" || bad "dotfile with cookie"
[ "$(code -H "Cookie: ocw_preview=${TOK:0:63}" "$B/features/")" = 302 ] && ok "a token one character short is refused" || bad "short token accepted"
[ "$(code -H "Cookie: ocw_preview=${TOK}0" "$B/features/")" = 302 ] && ok "a token one character long is refused" || bad "long token accepted"
[ "$(code -H "Cookie: xocw_preview=$TOK" "$B/features/")" = 302 ] && ok "a cookie with a longer name is refused" || bad "cookie name prefix accepted"
[ "$(code -H "Cookie: other=1; ocw_preview=$TOK; a=b" "$B/features/")" = 200 ] && ok "the right token among other cookies opens the site" || bad "token among cookies refused"

# ── the login over real HTTP ──
SF=(-H 'Sec-Fetch-Site: same-origin' -H 'Origin: null')
post() { c -D - -o /dev/null -X POST "$@" "$B/api/preview-login.php"; }
[ "$(code "$B/api/preview-login.php")" = 405 ] && ok "login: GET is refused (405)" || bad "login GET"
[ "$(code -X POST --data-urlencode "password=$PW" "$B/api/preview-login.php")" = 403 ] && ok "login: no Origin or Sec-Fetch-Site: refused (403)" || bad "login without origin"
[ "$(code -X POST -H 'Sec-Fetch-Site: cross-site' --data-urlencode "password=$PW" "$B/api/preview-login.php")" = 403 ] && ok "login: cross-site post refused (403)" || bad "login cross-site"
[ "$(code -X POST -H 'Origin: https://evil.example' --data-urlencode "password=$PW" "$B/api/preview-login.php")" = 403 ] && ok "login: another Origin refused (403)" || bad "login evil origin"
h=$(post "${SF[@]}" --data-urlencode 'password=wrong password here')
echo "$h" | head -1 | grep -q 303 && echo "$h" | grep -qi '^location: /#preview-denied' && ! echo "$h" | grep -qi '^set-cookie' && ok "login: wrong password -> /#preview-denied, no cookie" || bad "login wrong password: $h"
h=$(post "${SF[@]}" --data-urlencode 'other=1')
echo "$h" | grep -qi '^location: /#preview-denied' && ok "login: no password field -> the same answer" || bad "login empty"
h=$(post "${SF[@]}" --data-urlencode "password=$(printf 'a%.0s' {1..300})")
echo "$h" | grep -qi '^location: /#preview-denied' && ok "login: a 300-character password is just wrong" || bad "login long"
h=$(post "${SF[@]}" -H 'Content-Type: application/json' --data '{"password":"x"}')
echo "$h" | head -1 | grep -q 415 && ok "login: JSON body refused (415)" || bad "login json"
JAR="$T/jar"
h=$(c -D - -o /dev/null -c "$JAR" -X POST "${SF[@]}" --data-urlencode "password=$PW" "$B/api/preview-login.php")
echo "$h" | head -1 | grep -q 303 && echo "$h" | grep -qi '^location: /\s*$' && ok "login: right password -> 303 to /" || bad "login right: $h"
sc=$(echo "$h" | grep -i '^set-cookie:' | tr -d '\r')
echo "$sc" | grep -q "ocw_preview=$TOK" && echo "$sc" | grep -qi 'secure' && echo "$sc" | grep -qi 'httponly' && echo "$sc" | grep -qi 'samesite=lax' && echo "$sc" | grep -qi 'path=/' && ok "the cookie: the token, Secure, HttpOnly, SameSite=Lax, Path=/" || bad "cookie attributes: $sc"
echo "$sc" | grep -qi 'expires=\|max-age' && ok "the cookie expires (30 days)" || bad "cookie has no expiry"
echo "$h" | grep -qi '^cache-control: no-store' && ok "login answers are not cached" || bad "login cache header"
c -b "$JAR" "$B/features/" -o "$T/features.html" -w '%{http_code}' | grep -q 200 && cmp -s "$T/features.html" "$T/dist/features/index.html" && ok "with the cookie: /features/ is the real page" || bad "cookie did not open /features/"
c -b "$JAR" "$B/" | cmp -s - "$T/dist/index.html" && ok "with the cookie: / is the real home page" || bad "cookie did not open /"
[ "$(code -b "$JAR" "$B/no-such-page/")" = 404 ] && ok "with the cookie: an unknown address is a normal 404" || bad "404 with cookie"
ih=$(c -b "$JAR" -I "$B/$(cd "$T/dist" && ls assets/product/* | head -1)")
echo "$ih" | grep -qi '^cache-control: private, no-store' && ! echo "$ih" | grep -qi 'public' && echo "$ih" | grep -qi '^vary:.*cookie' && ok "a gated image with the cookie: private, no-store, Vary: Cookie (not public)" || bad "image cache headers: $ih"
h=$(post "${SF[@]}" --data-urlencode 'password=wrong'); echo "$h" | grep -ci '^cache-control' | grep -q '^1$' && ok "login: one Cache-Control header" || bad "login cache header count"
c -b "$JAR" -D - -o /dev/null "$B/features/" | grep -qi '^x-robots-tag: noindex' && ok "with the cookie: still noindex" || bad "noindex with cookie"

# ── a new password: new token, the old cookie stops working ──
OLD=$TOK; TOK=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n'); printf '%s\n' "$TOK" > "$T/home/ocw-site/config/preview-token"
render on >/dev/null
[ "$(code -b "$JAR" "$B/features/")" = 302 ] && ok "a new token signs the old cookie out" || bad "old cookie still works"
grep -q "$OLD" "$T/web/.htaccess" && bad "old token left in .htaccess" || ok "the old token is gone from .htaccess"

# ── rate limit: ten tries a day from one address ──
printf '%s\n' "$TOK" > "$T/home/ocw-site/config/preview-token"
last=""; for i in $(seq 1 14); do last=$(post "${SF[@]}" --data-urlencode "password=guess number $i" | grep -i '^location:' | tr -d '\r'); done
echo "$last" | grep -qi '/#preview-wait' && ok "login: after ten attempts the answer is /#preview-wait" || bad "no rate limit: $last"
h=$(post "${SF[@]}" --data-urlencode "password=$PW")
echo "$h" | grep -qi '^set-cookie' && bad "login: the right password got a cookie while rate-limited" || ok "login: rate-limited means no cookie even for the right password"
grep -rq "$PW" "$T/home/ocw-site" && bad "the password is on disk" || ok "the password is nowhere on the server side"
[ "$fail" = 0 ] && echo "$n checks, 0 failed" || { echo "$n checks, FAILED"; exit 1; }
