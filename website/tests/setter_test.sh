#!/usr/bin/env bash
# bin/set-preview-password and bin/preview-gate, with a fake ssh and a php that records its command line: the password must never be in
# any command line, any file or anything sent to the server; only its hash is sent, inside the script text on ssh's standard input.
set -u
cd "$(dirname "$0")/.." || exit 1
REAL_PHP=$(command -v "${PHP:-php}")
fail=0; n=0
ok() { n=$((n+1)); echo "ok   $1"; }
bad() { n=$((n+1)); fail=1; echo "FAIL $1"; }
T=$(mktemp -d "${TMPDIR:-/tmp}/ocw-setter-test.XXXXXX"); [ -d "$T" ] || exit 1
trap 'rm -rf "${T:?}"; [ -z "${SAVED_CONF-}" ] || true' EXIT
mkdir -p "$T/bin" "$T/site"
# a private copy of website/ so the real deploy.conf is never read or changed
cp -R bin remote deploy-guards.sh "$T/site/"
cat > "$T/site/deploy.conf" <<'CONF'
SSH_HOST=testhost
WEB_DIR=domains/www.example.com/public_html
APP_DIR=ocw-site
SITE_URL=https://www.example.com
PREVIEW_GATE=on
CONF
cat > "$T/bin/ssh" <<STUB
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "$T/ssh.argv"
cat > "$T/ssh.stdin"
STUB
cat > "$T/bin/php" <<STUB
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "$T/php.argv"
exec "$REAL_PHP" "\$@"
STUB
chmod +x "$T/bin/ssh" "$T/bin/php"
PW='this is a test password 123'
run() { ( cd "$T/site" && PATH="$T/bin:$PATH" PHP="$T/bin/php" bash bin/set-preview-password ) ; }

out=$(printf '%s\n%s\n' "$PW" "$PW" | run 2>&1); rc=$?
[ "$rc" -eq 0 ] && ok "the setter runs with two matching entries" || bad "setter failed ($rc): $out"
! grep -qF "$PW" "$T/ssh.argv" && ! grep -qF "$PW" "$T/php.argv" && ok "the password is in no command line (ssh, php)" || bad "the password is in a command line"
! grep -qF "$PW" "$T/ssh.stdin" && ok "the password is not in what is sent to the server" || bad "the password was sent"
! printf '%s' "$out" | grep -qF "$PW" && ok "the password is not printed" || bad "the password was printed"
! grep -rqF "$PW" "$T/site" && ok "the password is in no file of the site folder" || bad "the password is in a file"
h=$(sed -n "s/^PREVIEW_HASH='\\(.*\\)'\$/\\1/p" "$T/ssh.stdin")
"$REAL_PHP" -r 'exit(password_verify($argv[1], $argv[2]) ? 0 : 1);' "$PW" "$h" && ok "what is sent is a hash that verifies the password" || bad "the hash does not verify"
grep -q "^PREVIEW_ORIGIN='https://www.example.com'\$" "$T/ssh.stdin" && ok "the site address comes from deploy.conf" || bad "origin line"
grep -q "ocw_preview_render" "$T/ssh.stdin" && grep -q "bash -s 'domains/www.example.com/public_html' 'ocw-site' 'on'" "$T/ssh.argv" && ok "the server step is sent with the two paths and the gate value as its only arguments" || bad "ssh arguments: $(cat "$T/ssh.argv")"
head -c 200 "$T/ssh.argv" | grep -q 'BatchMode=yes' && ok "ssh runs without a password prompt (BatchMode)" || bad "BatchMode"

# what the setter sends, run for real as the server would (fake home): the whole path from password to settings files and .htaccess
H="$T/home"; mkdir -p "$H/domains/www.example.com/public_html" "$H/ocw-site"; : > "$H/ocw-site/.ocw-site"; cp "$(pwd)/public/.htaccess" "$H/ocw-site/htaccess.template"
printf '%s\n%s\n' "$PW" "$PW" | run >/dev/null 2>&1
( cd "$H" && HOME="$H" bash -s 'domains/www.example.com/public_html' 'ocw-site' 'on' < "$T/ssh.stdin" ) >"$T/srv.out" 2>&1; rc=$?
[ "$rc" -eq 0 ] && [ -f "$H/ocw-site/config/preview.php" ] && [ -f "$H/ocw-site/config/preview-token" ] && ok "the text the setter sends, run as the server runs it, writes both settings files" || bad "server run ($rc): $(cat "$T/srv.out")"
"$REAL_PHP" -r '$c = require $argv[1]; exit(password_verify($argv[2], $c["hash"]) && $c["origin"] === "https://www.example.com" ? 0 : 1);' "$H/ocw-site/config/preview.php" "$PW" && ok "the stored hash verifies the password; the origin is the site's" || bad "stored hash"
grep -q "$(cat "$H/ocw-site/config/preview-token")" "$H/domains/www.example.com/public_html/.htaccess" && ok "and the .htaccess now holds that token" || bad "htaccess token"
! grep -rqF "$PW" "$H" && ok "the password is nowhere in the server's folders" || bad "password on the server side"
rm -f "$T/ssh.argv" "$T/ssh.stdin"
out=$(printf 'abc\nabd\n' | run 2>&1); rc=$?
[ "$rc" -ne 0 ] && [ ! -e "$T/ssh.argv" ] && ok "two different entries: stops, nothing is sent" || bad "mismatch accepted"
out=$(printf 'short\nshort\n' | run 2>&1); rc=$?
[ "$rc" -ne 0 ] && [ ! -e "$T/ssh.argv" ] && ok "a password under 14 characters: stops, nothing is sent" || bad "short password accepted"
long=$(printf 'a%.0s' {1..80})
out=$(printf '%s\n%s\n' "$long" "$long" | run 2>&1); rc=$?
[ "$rc" -ne 0 ] && [ ! -e "$T/ssh.argv" ] && ok "a password over 72 characters: stops (bcrypt reads no more)" || bad "long password accepted"
tricky="it's \"quoted\" \$HOME \`id\` ;&| ünï"
out=$(printf '%s\n%s\n' "$tricky" "$tricky" | run 2>&1); rc=$?
h=$(sed -n "s/^PREVIEW_HASH='\\(.*\\)'\$/\\1/p" "$T/ssh.stdin")
[ "$rc" -eq 0 ] && "$REAL_PHP" -r 'exit(password_verify($argv[1], $argv[2]) ? 0 : 1);' "$tricky" "$h" && ok "a password with quotes, \$, backticks and non-ASCII letters is hashed intact" || bad "tricky password ($rc)"
! grep -qF 'ünï' "$T/ssh.stdin" "$T/ssh.argv" && ok "(and still not sent)" || bad "tricky password sent"

# gate script
cat > "$T/site/gate-run.sh" <<'EOS'
#!/usr/bin/env bash
cd "$(dirname "$0")" && exec bash bin/preview-gate "$@"
EOS
rm -f "$T/ssh.argv" "$T/ssh.stdin"
( cd "$T/site" && PATH="$T/bin:$PATH" bash bin/preview-gate off ) >/dev/null 2>&1
grep -q '^PREVIEW_GATE=off$' "$T/site/deploy.conf" && [ "$(grep -c '^PREVIEW_GATE=' "$T/site/deploy.conf")" = 1 ] && ok "preview-gate off writes PREVIEW_GATE=off to deploy.conf (once)" || bad "deploy.conf: $(cat "$T/site/deploy.conf")"
grep -q "bash -s 'domains/www.example.com/public_html' 'ocw-site' 'off'" "$T/ssh.argv" && ok "preview-gate off asks the server to remove the gate" || bad "gate off ssh"
( cd "$T/site" && PATH="$T/bin:$PATH" bash bin/preview-gate maybe ) >/dev/null 2>&1; [ $? -ne 0 ] && ok "preview-gate refuses another word" || bad "gate maybe"
printf 'SSH_HOST=testhost\nWEB_DIR=domains/www.example.com/public_html\nAPP_DIR=ocw-site\nSITE_URL=https://www.example.com\n' > "$T/site/deploy.conf"
( cd "$T/site" && PATH="$T/bin:$PATH" bash bin/preview-gate off ) >/dev/null 2>&1; [ $? -ne 0 ] && ok "no PREVIEW_GATE in deploy.conf: the scripts stop" || bad "unset gate accepted"
printf 'SSH_HOST=-oProxyCommand=x\nWEB_DIR=domains/www.example.com/public_html\nAPP_DIR=ocw-site\nSITE_URL=https://www.example.com\nPREVIEW_GATE=on\n' > "$T/site/deploy.conf"
rm -f "$T/ssh.argv"; printf '%s\n%s\n' "$PW" "$PW" | run >/dev/null 2>&1; [ $? -ne 0 ] && [ ! -e "$T/ssh.argv" ] && ok "an SSH_HOST that is not a plain alias is refused" || bad "bad SSH_HOST accepted"

# the files themselves
grep -n 'read -rsp' bin/set-preview-password >/dev/null && ok "the setter reads with read -s (nothing echoed)" || bad "read -s missing"
grep -nE 'echo[^|]*\$p[12]|printf[^|]*\$p[12][^|]*(>|ssh)|\$p1.*argv' bin/set-preview-password | grep -v "printf '%s' \"\$p1\" |" >/dev/null && bad "the setter may print the password" || ok "the setter never echoes or prints the password variables"
[ "$fail" = 0 ] && echo "$n checks, 0 failed" || { echo "$n checks, FAILED"; exit 1; }
