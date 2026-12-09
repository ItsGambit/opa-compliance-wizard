# shellcheck shell=bash disable=SC2154,SC2034
# --init: refuses unless the web root is fresh (only the host's default page, and its own .well-known if any) and the site folder
# does not exist or is empty. Third argument 1 = preview only.
OCW_NEED_MARKER=0
ocw_remote_guard "${1-}" "${2-}"
DRY=${3-1}
extra=$(find "$W" -mindepth 1 -maxdepth 1 ! -name 'default.php' ! -name '.well-known' -exec basename {} \;)
[ -z "$extra" ] || { echo "  the web root is not fresh. Besides the default page it holds: $(echo "$extra" | head -5 | tr '\n' ' ')"; echo "  If the host put those there, move them away by hand first; this script will not delete what it does not know."; exit 1; }
[ ! -e "$A" ] || [ -z "$(ls -A "$A")" ] || { echo "  $A exists and is not empty."; exit 1; }
if [ "$DRY" != 0 ]; then echo "  a fresh site: --init would create $A and write its marker"; exit 0; fi
mkdir -p "$A/app" "$A/config" "$A/data"
chmod 700 "$A" "$A/config" "$A/data"
[ ! -f "$W/default.php" ] || cp "$W/default.php" "$A/host-default-page"
: > "$A/.ocw-site"
echo "  initialised (marker .ocw-site written, the default page saved for --take-down)"
