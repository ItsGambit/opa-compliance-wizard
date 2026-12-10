# shellcheck shell=bash
# Shared by set-preview-password and preview-gate: reads deploy.conf (same checks as deploy.sh) and defines remote().
# Sourced, never run. Needs the caller to have cd'd to website/.
. ./deploy-guards.sh
CONF=deploy.conf
[ -f "$CONF" ] || { echo "STOP: website/$CONF missing (copy deploy.conf.example)."; exit 1; }
# shellcheck disable=SC1090
. "./$CONF"
: "${WEB_DIR:?WEB_DIR not set in $CONF}" "${APP_DIR:?APP_DIR not set in $CONF}" "${SITE_URL:?SITE_URL not set in $CONF}" "${SSH_HOST:?SSH_HOST not set in $CONF}"
[[ "$SSH_HOST" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || { echo "STOP: SSH_HOST must be a plain SSH alias."; exit 1; }
ocw_check_paths "$WEB_DIR" "$APP_DIR" "$SITE_URL" || { echo "STOP: unsafe deploy.conf (see above). Nothing was touched."; exit 1; }
PREVIEW_GATE="${PREVIEW_GATE:-}"
case "$PREVIEW_GATE" in on|off) ;; *) echo "STOP: set PREVIEW_GATE=on or PREVIEW_GATE=off in $CONF."; exit 1 ;; esac
# remote <step> <args...>: runs remote/<step>.sh on the server behind remote/guard.sh, exactly as deploy.sh does. OCW_PREFIX (optional,
# lines of shell assignments) is put in front inside the script text, so a value never appears in a command line.
remote() {
  local step=$1; shift
  { [ -z "${OCW_PREFIX-}" ] || printf '%s\n' "$OCW_PREFIX"; cat remote/guard.sh "remote/$step.sh"; } | ssh -o BatchMode=yes "$SSH_HOST" "bash -s $(printf "'%s' " "$@")"
}
