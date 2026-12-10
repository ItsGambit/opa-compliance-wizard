# shellcheck shell=bash disable=SC2154,SC2034
# Prints one line, "token=yes" or "token=no": is a preview password set on the server (both settings files present and sound).
ocw_remote_guard "${1-}" "${2-}"
t=""
[ ! -f "$A/config/preview-token" ] || [ -L "$A/config/preview-token" ] || t=$(tr -d '\n\r ' < "$A/config/preview-token")
if [ "${#t}" = 64 ] && [[ "$t" =~ ^[0-9a-f]+$ ]] && [ -f "$A/config/preview.php" ]; then echo "token=yes"; else echo "token=no"; fi
