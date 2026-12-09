# shellcheck shell=bash disable=SC2154,SC2034
# Used before an upload: the guard alone. Prints one line when the server agrees the two paths are this site's.
ocw_remote_guard "${1-}" "${2-}"
echo "  server check passed"
