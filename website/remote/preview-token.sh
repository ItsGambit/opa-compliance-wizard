# shellcheck shell=bash disable=SC2154,SC2034
# Prints the preview cookie's value (and nothing else) for deploy.sh's live checks, which run as the owner over the owner's own SSH login.
ocw_remote_guard "${1-}" "${2-}"
t=$(tr -d '\n\r ' < "$A/config/preview-token" 2>/dev/null || true)
[[ "$t" =~ ^[0-9a-f]{64}$ ]] || exit 1
printf '%s\n' "$t"
