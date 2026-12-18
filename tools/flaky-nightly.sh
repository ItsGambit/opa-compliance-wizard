#!/bin/bash
# Nightly: run the timing-marked tests ten times on a build box (`bt run flaky`) against the newest main. Started by the launchd agent
# tools/launchd/ocw.flaky-nightly.plist. A failing run is a failed job: bt's job-end event is a warn/critical alert for the manager.
#   tools/flaky-nightly.sh [checkout]      (default: the checkout this script is in)
set -u
repo=${1:-$(cd "$(dirname "$0")/.." && pwd -P)}
cd "$repo" || exit 2
git fetch -q origin || { echo "flaky-nightly: git fetch failed" >&2; exit 2; }
sha=$(git rev-parse --verify -q origin/main) || { echo "flaky-nightly: no origin/main" >&2; exit 2; }
exec "${BT:-$HOME/bin/bt}" run flaky "$sha" --out "${FLAKY_OUT:-$HOME/.local/state/ocw-flaky}/$(date +%F)"
