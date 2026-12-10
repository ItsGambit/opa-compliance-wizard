# shellcheck shell=bash disable=SC2154,SC2034
# Third argument: on or off (PREVIEW_GATE in deploy.conf). Renders the web root's .htaccess from the template kept in the site folder.
ocw_remote_guard "${1-}" "${2-}"
ocw_preview_render "${3-}"
