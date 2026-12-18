#!/bin/bash
# Fill in @HOME@ and @REPO@ in tools/launchd/ocw.flaky-nightly.plist and write it to ~/Library/LaunchAgents. Prints the launchctl line to load it
# and does NOT load it: loading is a separate, deliberate step.
#   tools/install-flaky-nightly.sh [checkout]      (default: the checkout this script is in)
set -eu
repo=${1:-$(cd "$(dirname "$0")/.." && pwd -P)}
[ -f "$repo/tools/flaky-nightly.sh" ] && [ -f "$repo/tools/launchd/ocw.flaky-nightly.plist" ] || { echo "install-flaky-nightly: $repo is not a checkout with tools/flaky-nightly.sh" >&2; exit 2; }
repo=$(cd "$repo" && pwd -P)
case "$repo$HOME" in *[\&\|\\]*|*'
'*) echo "install-flaky-nightly: the paths must not contain & | \\ or a newline" >&2; exit 2 ;; esac
dest="$HOME/Library/LaunchAgents/ocw.flaky-nightly.plist"
mkdir -p "$HOME/Library/LaunchAgents" "$HOME/.local/state/ocw-flaky"
tmp="$dest.new.$$"
sed -e "s|@HOME@|$HOME|g" -e "s|@REPO@|$repo|g" "$repo/tools/launchd/ocw.flaky-nightly.plist" > "$tmp"
if grep -q '@[A-Z]*@' "$tmp"; then rm -f "$tmp"; echo "install-flaky-nightly: a placeholder was left unfilled" >&2; exit 2; fi
if command -v plutil >/dev/null 2>&1; then plutil -lint "$tmp" >/dev/null || { rm -f "$tmp"; echo "install-flaky-nightly: the result is not a valid plist" >&2; exit 2; }; fi
mv -f "$tmp" "$dest"
echo "written: $dest (not loaded)"
echo "to load it:   launchctl bootstrap gui/$(id -u) $dest"
echo "to stop it:   launchctl bootout gui/$(id -u)/ocw.flaky-nightly"
