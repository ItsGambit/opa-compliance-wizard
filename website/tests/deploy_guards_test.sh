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
echo "$n checks, $fail failed"
exit $fail
