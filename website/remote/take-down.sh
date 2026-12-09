# shellcheck shell=bash disable=SC2154,SC2034
# --take-down: removes the site's files from the web root and puts the host's default page back. The site folder is kept.
ocw_remote_guard "${1-}" "${2-}"
# Belt and braces, right before the only recursive delete in the deploy tooling.
[ -n "$W" ] && [ "$(basename "$W")" = public_html ] && [ "$W" != "$HOME" ] && [ "$W" != / ] || ocw_die "the web root is not usable"
# Everything directly in the web root goes, except .well-known (the host's own entries live there); the site's security.txt goes too.
find "$W" -mindepth 1 -maxdepth 1 ! -name .well-known -exec rm -rf -- {} +
rm -f -- "$W/.well-known/security.txt"
if [ -f "$A/host-default-page" ]; then cp "$A/host-default-page" "$W/default.php"; chmod 644 "$W/default.php"; echo "  the site is down; the default page is back"
else echo "  the site is down; no saved default page was found, so the web root is empty"; fi
rm -f -- "$A/assets.current" "$A/assets.previous"
