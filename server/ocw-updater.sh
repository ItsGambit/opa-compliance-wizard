#!/bin/bash -p
# ocw-updater: the operator's command line for upgrades.
#
# server/install.sh renders this file (the double-underscore words below are filled in) into /usr/local/bin/ocw-updater.
#
# This is a TRAMPOLINE and nothing else: five assignments and one `exec`. Every command, the usage text (`ocw-updater help`) and the
# choice of account (the update check and the key tools run as the application's account) live in the root-owned updater's own Python
# (<opt>/updater/ocw_cli.py), which the updater keeps current. A new command therefore never needs this file replaced, and the updater can
# check this file against a fixed grammar and run it before it puts it in place (server/updater/root/ocw_wrapper.py).
#
# (`-p` makes bash ignore BASH_ENV, ENV and imported shell functions before `env -i` runs.)
# The caller's environment never reaches the root-run updater: `env -i` starts it clean. Only the proxy settings the update check may need
# pass through, by name, and ocw_cli drops them again for every command that changes the installation. This wrapper is the only supported
# sudo target. Run `ocw-updater help` for the commands. See docs/upgrading.md.
set -euo pipefail

OPT="__OPT_DIR__"
DATA="__DATA_DIR__"
PY3="__PYTHON3__"
ARTIFACTS="__ARTIFACTS_DIR__"
ENV_FILE="__ENV_FILE__"

exec env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 SUDO_USER="${SUDO_USER:-}" \
  ${https_proxy:+"https_proxy=$https_proxy"} ${HTTPS_PROXY:+"HTTPS_PROXY=$HTTPS_PROXY"} \
  ${http_proxy:+"http_proxy=$http_proxy"} ${HTTP_PROXY:+"HTTP_PROXY=$HTTP_PROXY"} \
  ${no_proxy:+"no_proxy=$no_proxy"} ${NO_PROXY:+"NO_PROXY=$NO_PROXY"} \
  OCW_OPT_DIR="$OPT" OCW_DATA_DIR="$DATA" OCW_ARTIFACTS_DIR="$ARTIFACTS" OCW_ENV_FILE="$ENV_FILE" \
  "$PY3" -I -B "$OPT/updater/ocw_activate.py" cli "$@"
