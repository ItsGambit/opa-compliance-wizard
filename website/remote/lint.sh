# shellcheck shell=bash disable=SC2154,SC2034
# After the upload: lint the PHP with the PHP the site runs (third argument), and say whether a settings file exists.
ocw_remote_guard "${1-}" "${2-}"
PHP=${3:-php}
command -v "$PHP" >/dev/null || { echo "  $PHP not found on the server (set REMOTE_PHP in deploy.conf to the PHP the site runs)"; exit 1; }
"$PHP" -r 'exit(PHP_VERSION_ID >= 80100 ? 0 : 1);' || { echo "  $PHP is older than 8.1; the endpoint needs 8.1 or newer"; exit 1; }
fails=0
for f in "$A"/app/src/*.php "$A"/app/bin/*.php "$W"/api/*.php; do "$PHP" -l "$f" >/dev/null || { echo "  lint failed: $f"; fails=$((fails+1)); }; done
[ "$fails" -eq 0 ] || exit 1
echo "  all PHP files OK ($("$PHP" -r 'echo PHP_VERSION;'))"
if [ -f "$A/config/feedback.php" ]; then echo "  settings file present: the feedback endpoint follows it"; else echo "  no settings file: the feedback form is OFF (503). See website/README.md to switch it on."; fi
if [ -f "$A/config/preview.php" ] && [ -f "$A/config/preview-token" ]; then echo "  preview password is set"; else echo "  no preview password set (website/bin/set-preview-password); only matters while PREVIEW_GATE=on"; fi
