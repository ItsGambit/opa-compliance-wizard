#!/usr/bin/env bash
# All tests that need no browser: the PHP tests of the feedback endpoint, the deploy guards, the guide renderer, a lint of every PHP file,
# and the endpoint over real HTTP. Run from anywhere: website/tests/run.sh. Exit 0 only if everything passed.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
PHP="${PHP:-php}"
total=0; bad=0
for f in app/src/*.php app/bin/*.php app/config.example.php public/api/*.php tests/*.php; do
  "$PHP" -l "$f" >/dev/null 2>&1 || { echo "FAIL lint $f"; bad=1; }
done
for t in tests/*_test.php; do
  rc=0
  out=$("$PHP" -d error_reporting=-1 -d display_errors=stderr "$t" 2>&1) || rc=$?
  n=$(printf '%s\n' "$out" | grep -c '^ok ' || true)
  junk=$(printf '%s\n' "$out" | grep -v -e '^ok ' -e '^$' -e '^[0-9]* checks, 0 failed$' || true)
  total=$((total + n))
  if [ "$rc" -ne 0 ] || [ -n "$junk" ] || [ "$n" -lt 5 ]; then printf '%s\n' "$junk" | head -20; echo "FAIL $t (exit $rc, $n ok)"; bad=1; else echo "ok   $t ($n checks)"; fi
done
for t in tests/deploy_guards_test.sh tests/remote_guard_test.sh tests/setter_test.sh tests/gate_test.sh; do
  rc=0; out=$(bash "$t" 2>&1) || rc=$?
  n=$(printf '%s\n' "$out" | grep -c '^ok ' || true); total=$((total + n))
  if [ "$rc" -ne 0 ] || [ "$n" -lt 20 ]; then printf '%s\n' "$out" | grep -v '^ok '; echo "FAIL $t"; bad=1; else echo "ok   $t ($n checks)"; fi
done
rc=0; out=$(python3 tests/markdown_test.py 2>&1) || rc=$?
n=$(printf '%s\n' "$out" | grep -c '^ok ' || true); total=$((total + n))
if [ "$rc" -ne 0 ] || [ "$n" -lt 60 ]; then printf '%s\n' "$out" | grep -v '^ok '; echo "FAIL tests/markdown_test.py"; bad=1; else echo "ok   tests/markdown_test.py ($n checks)"; fi
rc=0; out=$(python3 tests/viewer_test.py 2>&1) || rc=$?
n=$(printf '%s\n' "$out" | grep -c '^ok ' || true); total=$((total + n))
if [ "$rc" -ne 0 ] || [ "$n" -lt 10 ]; then printf '%s\n' "$out" | grep -v '^ok '; echo "FAIL tests/viewer_test.py"; bad=1; else echo "ok   tests/viewer_test.py ($n checks)"; fi
rc=0; out=$(python3 tests/viewer_test.py 2>&1) || rc=$?
n=$(printf '%s\n' "$out" | grep -c '^ok ' || true); total=$((total + n))
if [ "$rc" -ne 0 ] || [ "$n" -lt 10 ]; then printf '%s\n' "$out" | grep -v '^ok '; echo "FAIL tests/viewer_test.py"; bad=1; else echo "ok   tests/viewer_test.py ($n checks)"; fi
for f in remote/*.sh bin/*; do bash -n "$f" || { echo "FAIL syntax $f"; bad=1; }; done
python3 build/contrast.py >/dev/null && echo "ok   contrast (every pair, three themes)" || { echo "FAIL contrast"; bad=1; }
[ "$bad" -eq 0 ] && echo "ALL PASSED: $total checks" || { echo "FAILED"; exit 1; }
