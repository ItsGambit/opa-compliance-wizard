# shellcheck shell=bash disable=SC2154,SC2034
# Sets the preview password. Run by website/bin/set-preview-password, which puts two lines in front of this file (inside the script text
# sent over ssh, never in a command line): PREVIEW_HASH='<password_hash output>' and PREVIEW_ORIGIN='https://<site>'.
# The password itself never reaches the server; only its hash does. Makes a NEW token (this signs every earlier visitor out), writes
# <site folder>/config/preview.php and config/preview-token (mode 600), and renders the .htaccess if the gate is on (third argument).
ocw_remote_guard "${1-}" "${2-}"
GATE=${3-}
case "$GATE" in on|off) ;; *) echo "  PREVIEW_GATE must be on or off"; exit 1 ;; esac
[[ "${PREVIEW_HASH-}" =~ ^\$(2y|argon2id|argon2i)\$[A-Za-z0-9\$./+=,-]{20,200}$ ]] || { echo "  the password hash is not in a form this step accepts"; exit 1; }
[[ "${PREVIEW_ORIGIN-}" =~ ^https://[a-z0-9.-]+$ ]] || { echo "  the site address is not usable"; exit 1; }
umask 077
mkdir -p "$A/config" "$A/data/preview-rate"
chmod 700 "$A/config" "$A/data" "$A/data/preview-rate"
tok=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
salt=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
[ "${#tok}" = 64 ] && [ "${#salt}" = 64 ] || { echo "  could not make a random token"; exit 1; }
t1=$(mktemp "$A/config/.preview.XXXXXX"); t2=$(mktemp "$A/config/.preview.XXXXXX")
printf '%s\n' "$tok" > "$t1"
# The hash holds only [A-Za-z0-9$./+=,-]: safe inside single quotes.
printf "<?php\n// Written by website/bin/set-preview-password. Never uploaded, never committed.\nreturn ['hash' => '%s', 'salt' => '%s', 'origin' => '%s'];\n" "$PREVIEW_HASH" "$salt" "$PREVIEW_ORIGIN" > "$t2"
chmod 600 "$t1" "$t2"
mv -f "$t2" "$A/config/preview.php"
mv -f "$t1" "$A/config/preview-token"
echo "  password set; everyone who was let in before is signed out"
if [ "$GATE" = on ] && [ ! -f "$A/htaccess.template" ]; then echo "  password set; the next deploy applies the gate (no .htaccess template on the server yet)"
elif [ "$GATE" = on ]; then ocw_preview_render on || exit 1; else echo "  (the gate is OFF in deploy.conf: the password is stored and takes effect when the gate is turned on)"; fi
