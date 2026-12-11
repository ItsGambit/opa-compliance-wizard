#!/usr/bin/env bash
# Exercises the deploy path guards (website/deploy-guards.sh). Prints ok/FAIL lines; exits 1 on any failure.
set -u
cd "$(dirname "$0")/.." || exit 1
. ./deploy-guards.sh
fail=0; n=0
yes() { n=$((n+1)); if ocw_check_paths "$@" 2>/dev/null; then echo "ok   accepted: $*"; else echo "FAIL should be accepted: $*"; fail=1; fi; }
no() { n=$((n+1)); if ocw_check_paths "$@" 2>/dev/null; then echo "FAIL should be refused: $*"; fail=1; else echo "ok   refused: $*"; fi; }
yes domains/www.example.com/public_html ocw-site https://www.example.com
yes domains/site.example.org/public_html ocw_site-2 https://site.example.org
no  domains/site.example.org/public_html ocw.site https://site.example.org
no  domains/site.example.org/public_html . https://site.example.org
no  domains/site.example.org/public_html .. https://site.example.org
no  "" ocw-site https://www.example.com
no  domains/www.example.com/public_html "" https://www.example.com
no  domains/www.example.com/public_html ocw-site ""
no  domains/www.example.com/public_html ocw-site http://www.example.com
no  domains/www.example.com/public_html ocw-site https://other.example.com
no  domains/www.example.com/public_html ocw-site https://www.example.com/
no  domains/www.example.com/public_html ocw-site https://www.example.com/path
no  domains/www.example.com ocw-site https://www.example.com
no  domains/www.example.com/public_html/sub ocw-site https://www.example.com
no  public_html ocw-site https://www.example.com
no  /home/user/domains/www.example.com/public_html ocw-site https://www.example.com
no  domains/../public_html ocw-site https://www.example.com
no  domains/www.example.com/public_html ../ocw-site https://www.example.com
no  domains/www.example.com/public_html /ocw-site https://www.example.com
no  domains/www.example.com/public_html .ocw-site https://www.example.com
no  domains/www.example.com/public_html ocw-site/ https://www.example.com
no  domains/www.example.com/public_html a/b https://www.example.com
no  domains/www.example.com/public_html domains https://www.example.com
no  domains/www.example.com/public_html domains/www.example.com https://www.example.com
no  domains/www.example.com/public_html public_html https://www.example.com
no  domains/www.example.com/public_html "ocw site" https://www.example.com
no  domains/www.example.com/public_html 'ocw;rm' https://www.example.com
no  domains/www.example.com/public_html 'ocw$(id)' https://www.example.com
no  domains/www.example.com/public_html "ocw'site" https://www.example.com
no  'domains/www.example.com;x/public_html' ocw-site https://www.example.com
no  'domains/*/public_html' ocw-site 'https://*'

# ocw_docs_ref_published: the guides' commit must be on the published branch. A scratch repository stands in for the real one.
T=$(mktemp -d); G=(git -C "$T" -c user.name=test -c user.email=test@example.com -c commit.gpgsign=false -c tag.gpgsign=false)
"${G[@]}" init -q; "${G[@]}" commit -q --allow-empty -m one; ONE=$("${G[@]}" rev-parse HEAD); "${G[@]}" tag v1.2.3
"${G[@]}" update-ref refs/remotes/origin/main "$ONE"
"${G[@]}" commit -q --allow-empty -m two; TWO=$("${G[@]}" rev-parse HEAD); "${G[@]}" tag v1.2.4
pub() { n=$((n+1)); if ocw_docs_ref_published "$T" "$2" ${3:+"$3"} 2>/dev/null; then r=yes; else r=no; fi; if [ "$r" = "$1" ]; then echo "ok   docs_ref $1: $2 ${3:-}"; else echo "FAIL docs_ref expected $1: $2 ${3:-}"; fail=1; fi; }
pub yes "$ONE"                     # a commit that is on origin/main
pub yes v1.2.3                     # a tag that is on origin/main
pub no  "$TWO"                     # a local commit that was never pushed
pub no  v1.2.4                     # a local tag that was never pushed
pub no  "${ONE:0:12}"              # a short id is not accepted
pub no  main                       # a branch name is not accepted (it moves)
pub no  origin/main
pub no  ""                         # empty
pub no  "0000000000000000000000000000000000000000"   # well formed, but no such commit
pub no  'v1.2.3;id'
pub no  '--upload-pack=id'
pub no  "$ONE" origin/nope         # the published branch is unknown
n=$((n+1)); msg=$(ocw_docs_ref_published "$T" "$TWO" 2>&1 >/dev/null); case "$msg" in *"is not on origin/main yet"*"Push it to main first"*) echo "ok   the refusal says what to do" ;; *) echo "FAIL refusal message: $msg"; fail=1 ;; esac
"${G[@]}" update-ref refs/remotes/origin/main "$TWO"
pub yes "$TWO"                     # after the push it is accepted
pub yes "$ONE"                     # and an older commit on the branch still is
ok() { n=$((n+1)); echo "ok   $1"; }
bad() { n=$((n+1)); fail=1; echo "FAIL $1"; }
# the cache header the asset check expects, with the gate on and off
PUB=$'cache-control: public, max-age=31536000, immutable\nvary: Accept-Encoding'
PRIV=$'Cache-Control: private, no-store\nVary: Cookie'
ocw_asset_cache_ok off "$PUB" && ok "gate off: a year, immutable is accepted" || bad "gate off public"
ocw_asset_cache_ok off "$PRIV" && bad "gate off: private accepted" || ok "gate off: private, no-store is not accepted"
ocw_asset_cache_ok on "$PRIV" && ok "gate on: private, no-store with Vary: Cookie is accepted" || bad "gate on private"
ocw_asset_cache_ok on "$PUB" && bad "gate on: public accepted" || ok "gate on: public, immutable is refused"
ocw_asset_cache_ok on "Cache-Control: private, no-store" && bad "gate on: no Vary accepted" || ok "gate on: missing Vary: Cookie is refused"
rm -rf -- "$T"
echo "$n checks, $fail failed"
exit $fail
