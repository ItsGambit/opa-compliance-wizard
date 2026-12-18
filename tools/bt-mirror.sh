#!/bin/bash
# bt-mirror.sh: run every job of .github/workflows/ci.yml on this machine, for the commit checked out here, and write
# ~/bt-results/ocw/<sha>.json. Started by the `mirror` recipe (tools/bt-recipes/mirror.toml) under bt-run on a build box;
# can also be run by hand from a checkout of the commit with its tags (the release-classification test reads them).
#
#   tools/bt-mirror.sh                 all jobs (the result counts as complete)
#   tools/bt-mirror.sh --only a,b      only those jobs (the result is marked incomplete, so a push is not allowed on it)
#   tools/bt-mirror.sh --plan          print each job and what it needs; run nothing, check nothing
#   tools/bt-mirror.sh --check-tools   check every interpreter, Node version and tool the jobs need; run nothing
#
# Every interpreter, Node version and tool is checked up front and the run stops, naming each missing one, before any job
# starts. Each job runs in its own clone of this checkout, with its own venv and temp folder, side by side with the others,
# each pytest with 4 workers (a hosted runner has 4 cores), so timing-sensitive tests see CI-like load. Exit 0 only if every
# job passed. Environment: BT_RESULTS (default ~/bt-results), BT_WORK (default a new folder under $TMPDIR),
# UV_PYTHON_INSTALL_DIR (default ~/.local/share/uv/python), BT_BOX (default: the box name in ~/.config/bt/box-name).
set -u -o pipefail

SRC=$(cd "$(dirname "$0")/.." && pwd -P)
RECIPE="$SRC/tools/bt-recipes/mirror.toml"
UVPY="${UV_PYTHON_INSTALL_DIR:-$HOME/.local/share/uv/python}"
RESULTS="${BT_RESULTS:-$HOME/bt-results}/ocw"
export OPA_REQUIRE_NGINX_TESTS=1
export PIP_CACHE_DIR="${PIP_CACHE_DIR:-$HOME/bt-cache/pip}"   # one download cache for every run on the box
# nginx lives in /usr/sbin, which a non-login shell may not have. BT_EXTRA_PATH replaces that folder (empty: add nothing; tests use it).
if [ -n "${BT_EXTRA_PATH-/usr/sbin}" ]; then PATH="${BT_EXTRA_PATH-/usr/sbin}:$PATH"; fi

# toml_list <key>: the quoted strings of a one-per-line array in the recipe. toml_table <name>: "key<TAB>value" lines.
toml_list() { awk -v k="$1" '$0 ~ "^"k" = \\[" {on=1; next} on && /^\]/ {exit} on {if (match($0, /"[^"]*"/)) print substr($0, RSTART+1, RLENGTH-2)}' "$RECIPE"; }
toml_table() { awk -v t="[$1]" '$0==t {on=1; next} /^\[/ {on=0} on && /^"/ {i=index($0, "\" = \""); k=substr($0, 2, i-2); v=substr($0, i+5); sub(/"$/, "", v); print k "\t" v}' "$RECIPE"; }

# job_needs <job>: what the job needs, one word per need: py:<minor>, node:<version>, tool:<name>
job_needs() {
  case "$1" in
    backend-random-order) echo "py:3.12 tool:git tool:nginx" ;;
    backend-*) echo "py:${1#backend-} tool:git tool:nginx" ;;
    shell) echo "tool:git tool:shellcheck tool:python3" ;;
    frontend|npm-audit) echo "node:24 tool:git tool:python3" ;;
    pip-audit-*) echo "py:${1#pip-audit-} tool:git" ;;
    verifier-py39) echo "py:3.9 tool:git" ;;
    frontend-build-min-node-*) echo "node:${1#frontend-build-min-node-} tool:git" ;;
    website) echo "tool:git tool:python3 tool:php tool:curl tool:bash" ;;
    *) return 1 ;;
  esac
}

pydir() {   # the newest uv-managed CPython of a minor version, or nothing
  local a=() d
  shopt -s nullglob
  a=("$UVPY"/cpython-"$1".*-linux-x86_64-gnu)
  shopt -u nullglob
  [ ${#a[@]} -gt 0 ] || return 1
  d=$(printf '%s\n' "${a[@]}" | sort -V | tail -n 1)
  [ -x "$d/bin/python$1" ] || return 1
  printf '%s\n' "$d"
}
nodedir() {   # the Node install of an exact version (24 is the default Node), or nothing
  if [ "$1" = 24 ]; then printf '%s\n' "$HOME/.local/node"; else printf '%s\n' "$HOME/.local/nodes/node-v$1-linux-x64"; fi
}

check_need() {   # prints a problem, or nothing
  local kind=${1%%:*} v=${1#*:} d got
  case "$kind" in
    py)
      d=$(pydir "$v") || { echo "python $v: no uv-managed CPython $v.* under $UVPY"; return; }
      got=$("$d/bin/python$v" --version 2>&1)
      case "$got" in "Python $v."*) ;; *) echo "python $v: $d/bin/python$v reports '$got'" ;; esac ;;
    node)
      d=$(nodedir "$v")
      [ -x "$d/bin/node" ] || { echo "node $v: no $d/bin/node"; return; }
      got=$("$d/bin/node" --version 2>&1)
      case "$got" in "v$v"|"v$v."*) ;; *) echo "node $v: $d/bin/node reports '$got'" ;; esac
      [ -x "$d/bin/npm" ] || echo "node $v: no $d/bin/npm" ;;
    tool)
      command -v "$v" >/dev/null || { echo "tool $v: not on PATH"; return; }
      if [ "$v" = php ]; then
        php -r 'exit(version_compare(PHP_VERSION, "8.2", ">=") ? 0 : 1);' || echo "tool php: $(command -v php) is older than 8.2, which the website tests need"
      fi ;;
  esac
}

jobs_selected() {
  local only=${1:-} j
  { toml_list jobs; toml_list mirror_only; } | while read -r j; do
    [ -n "$j" ] || continue
    if [ -n "$only" ]; then case ",$only," in *",$j,"*) ;; *) continue ;; esac; fi
    echo "$j"
  done
}

MODE=run; ONLY=""
while [ $# -gt 0 ]; do
  case "$1" in
    --only) ONLY=${2:-}; shift 2 || { echo "bt-mirror: --only needs a job list" >&2; exit 2; } ;;
    --plan) MODE=plan; shift ;;
    --check-tools) MODE=check; shift ;;
    -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
    *) echo "bt-mirror: unknown argument '$1'" >&2; exit 2 ;;
  esac
done
[ -r "$RECIPE" ] || { echo "bt-mirror: no recipe at $RECIPE" >&2; exit 2; }
JOBS=$(jobs_selected "$ONLY")
[ -n "$JOBS" ] || { echo "bt-mirror: no jobs selected (--only '$ONLY')" >&2; exit 2; }
if [ -n "$ONLY" ]; then
  for j in $(printf '%s' "$ONLY" | tr ',' ' '); do
    printf '%s\n' "$JOBS" | grep -qx -- "$j" || { echo "bt-mirror: --only names '$j', which is not a job of the recipe" >&2; exit 2; }
  done
fi

if [ "$MODE" = plan ]; then
  for j in $JOBS; do
    n=$(job_needs "$j") || { echo "bt-mirror: the recipe lists '$j' but this script has no job for it" >&2; exit 2; }
    echo "$j: $n"
  done
  toml_table github_only | while IFS=$'\t' read -r k v; do echo "$k: GitHub only ($v)"; done
  exit 0
fi

# ---- every interpreter, Node version and tool, before anything starts ----
NEEDS=""
for j in $JOBS; do
  n=$(job_needs "$j") || { echo "bt-mirror: the recipe lists '$j' but this script has no job for it" >&2; exit 2; }
  NEEDS="$NEEDS $n"
done
PROBLEMS=""
for need in $(printf '%s\n' $NEEDS | sort -u); do
  p=$(check_need "$need")
  [ -z "$p" ] || PROBLEMS="$PROBLEMS$p"$'\n'
done
if [ -n "$PROBLEMS" ]; then
  printf 'bt-mirror: cannot start, missing:\n%s' "$PROBLEMS" >&2
  exit 2
fi
if [ "$MODE" = check ]; then echo "bt-mirror: every interpreter, Node version and tool the jobs need is present"; exit 0; fi

# ---- the commit under test ----
git -C "$SRC" rev-parse --git-dir >/dev/null || { echo "bt-mirror: $SRC is not a git checkout" >&2; exit 2; }
SHA=$(git -C "$SRC" rev-parse HEAD) || exit 2
if [ -n "$(git -C "$SRC" status --porcelain --untracked-files=no)" ]; then
  echo "bt-mirror: the checkout has uncommitted changes; a result belongs to one exact commit" >&2
  exit 2
fi
[ -n "$(git -C "$SRC" tag --list | head -n 1)" ] || echo "bt-mirror: warning: the checkout has no tags; the release-classification test will fail" >&2

W=${BT_WORK:-$(mktemp -d "${TMPDIR:-/tmp}/bt-mirror.XXXXXX")}
mkdir -p "$W/logs" "$W/rc" "$W/tmp" "$RESULTS" "$PIP_CACHE_DIR" || exit 2
BOX=${BT_BOX:-}
if [ -z "$BOX" ] && [ -r "$HOME/.config/bt/box-name" ]; then BOX=$(head -c 40 "$HOME/.config/bt/box-name"); fi
[ -n "$BOX" ] || BOX=unknown

# ---- the jobs: each one is the CI job's steps, in a clone of this checkout ----
co() {   # co <job>: a clone of the commit under test, with its tags, in $W/<job>
  git clone -q "$SRC" "$W/$1" && git -C "$W/$1" -c advice.detachedHead=false checkout -q "$SHA" && cd "$W/$1" || return 1
}
mkvenv() {   # mkvenv <minor> <dir>
  "$(pydir "$1")/bin/python$1" -m venv "$2"
}
pipi() {   # pipi <python> <pip install args>: downloads are flaky by nature, so retry inside pip and then once more, saying so
  local py=$1; shift
  "$py" -m pip install -q --retries 5 --timeout 60 "$@" && return 0
  echo "bt-mirror: pip install failed (network?); retrying once: $*"
  "$py" -m pip install -q --retries 5 --timeout 60 "$@"
}
withnode() {   # withnode <version>: PATH for that Node
  PATH="$(nodedir "$1")/bin:$PATH"; export PATH
}
pytest_run() {   # pytest_run <venv> <tmp> [extra pytest args]: 4 workers, the way a hosted runner has 4 cores
  local v=$1 t=$2; shift 2
  mkdir -p "$t"
  TMPDIR=$t "$v/bin/python" -m pytest -q -n 4 -p no:cacheprovider --basetemp "$t/bt" "$@"
}

job_backend() {   # backend-<minor>
  local v=$1 t="$W/tmp/backend-$1"
  co "backend-$v" && mkvenv "$v" "$W/venv-backend-$v" && pipi "$W/venv-backend-$v/bin/python" -r requirements-dev.txt \
    && pytest_run "$W/venv-backend-$v" "$t" \
    && "$W/venv-backend-$v/bin/python" -c "
import ast, glob
failures = []
for path in glob.glob('**/*.py', recursive=True):
    if '.venv' in path or 'node_modules' in path:
        continue
    try:
        ast.parse(open(path, encoding='utf-8').read())
    except SyntaxError as exc:
        failures.append(f'{path}: {exc}')
if failures:
    raise SystemExit('\n'.join(failures))
"
}
job_random() {
  co backend-random-order && mkvenv 3.12 "$W/venv-random" && pipi "$W/venv-random/bin/python" -r requirements-random.txt || return 1
  local seed
  seed=$("$W/venv-random/bin/python" -c 'import random; print(random.randrange(1, 2**32))') || return 1
  echo "random-order seed: $seed"
  pytest_run "$W/venv-random" "$W/tmp/random" -p randomly --randomly-seed="$seed"
}
job_shell() {
  co shell || return 1
  git ls-files -z '*.sh' | xargs -0 -n1 bash -n || return 1
  git ls-files -z '*.sh' | xargs -0 shellcheck --severity=warning || return 1
  bash -n server/get-ocw.sh.in && shellcheck --severity=warning server/get-ocw.sh.in || return 1
  local out="$W/tmp/get-ocw.sh"
  python3 tools/render_bootstrap.py 0.0.0 "$out" && bash -n "$out" && shellcheck --severity=warning "$out"
}
job_frontend() {
  co frontend && cd frontend && withnode 24 && npm ci --ignore-scripts && npx tsc -b && npm run lint && npm test && npx vite build
}
job_npm_audit() {
  co npm-audit && cd frontend && withnode 24 && npm ci --ignore-scripts || return 1
  npm audit --omit=dev --json > "$W/tmp/npm-prod.json" || true     # the gate below judges the report, as in CI
  npm audit --json > "$W/tmp/npm-all.json" || true
  python3 ../tools/audit_gate.py npm --prod "$W/tmp/npm-prod.json" --all "$W/tmp/npm-all.json" --allowlist ../tools/audit-allowlist.json
}
job_pip_audit() {   # pip-audit-<minor>
  local v=$1 venv="$W/venv-pip-audit-$1"
  co "pip-audit-$v" && mkvenv "$v" "$venv" && pipi "$venv/bin/python" --require-hashes -r tools/requirements-pip-audit.txt || return 1
  "$venv/bin/pip-audit" -r requirements.lock --require-hashes --disable-pip --no-deps -f json -o "$W/tmp/pip-$v.json" \
    || echo "pip-audit exited $? (the gate below judges the report)"
  "$venv/bin/python" tools/audit_gate.py pip --prod "$W/tmp/pip-$v.json" --allowlist tools/audit-allowlist.json --lock requirements.lock
}
job_verifier_py39() {   # the auditors' checking program runs on an auditor's Python 3.9: its tests on 3.9 (see ci.yml)
  co verifier-py39 && mkvenv 3.9 "$W/venv-verifier" && pipi "$W/venv-verifier/bin/python" keyring "pyjwt[crypto]" pytest pytest-xdist requests \
    && "$W/venv-verifier/bin/python" -m pytest tests/test_verify_evidence_package.py -q -n 4 -p no:cacheprovider
}
job_min_node() {   # frontend-build-min-node-<version>
  co "frontend-build-min-node-$1" && cd frontend && withnode "$1" && npm ci --ignore-scripts && npx vite build
}
job_website() {
  co website || return 1
  python3 website/build/build.py --out "$W/tmp/website-dist" && bash website/tests/run.sh
}

dispatch() {   # dispatch <job>
  case "$1" in
    backend-random-order) job_random ;;
    backend-*) job_backend "${1#backend-}" ;;
    shell) job_shell ;;
    frontend) job_frontend ;;
    npm-audit) job_npm_audit ;;
    pip-audit-*) job_pip_audit "${1#pip-audit-}" ;;
    verifier-py39) job_verifier_py39 ;;
    frontend-build-min-node-*) job_min_node "${1#frontend-build-min-node-}" ;;
    website) job_website ;;
    *) echo "bt-mirror: no job '$1'" >&2; return 2 ;;
  esac
}

run_job() {   # run_job <job>: log, exit code and seconds in $W
  local j=$1 t0 rc
  t0=$(date +%s)
  dispatch "$j" > "$W/logs/$j.log" 2>&1
  rc=$?
  printf '%s %s\n' "$rc" "$(( $(date +%s) - t0 ))" > "$W/rc/$j"
}

START=$(date +%s)
echo "bt-mirror: $(echo "$JOBS" | wc -l | tr -d ' ') jobs for $SHA on $BOX, work folder $W"
LAST=$(toml_list run_last)
for j in $JOBS; do printf '%s\n' "$LAST" | grep -qx -- "$j" || run_job "$j" & done
wait
for j in $JOBS; do printf '%s\n' "$LAST" | grep -qx -- "$j" && run_job "$j" & done
wait
DUR=$(( $(date +%s) - START ))

# ---- the result file, one per commit, written whole and renamed into place ----
FP="$HOME/.config/bt/fingerprint.json"
COMPLETE=true; [ -z "$ONLY" ] || COMPLETE=false
JOBS_LIST=$JOBS python3 - "$W" "$SHA" "$BOX" "$DUR" "$COMPLETE" "$FP" "$RESULTS" "$RECIPE" <<'PY'
import json, os, sys, time
w, sha, box, dur, complete, fp_path, results, recipe = sys.argv[1:]
mirror_only = set()
github_only = []
section = None
for line in open(recipe, encoding="utf-8"):
    line = line.rstrip("\n")
    if line.startswith("["):
        section = line.strip("[]")
    elif section == "github_only" and line.startswith('"') and '" = "' in line:
        k, v = line[1:].split('" = "', 1)
        github_only.append({"name": k, "reason": v.rstrip('"')})
in_mo = False
for line in open(recipe, encoding="utf-8"):
    if line.startswith("mirror_only = ["):
        in_mo = True
    elif in_mo and line.startswith("]"):
        in_mo = False
    elif in_mo and '"' in line:
        mirror_only.add(line.split('"')[1])
fp = None
try:
    fp = json.load(open(fp_path)).get("manifest_fingerprint")
except (OSError, ValueError, AttributeError):
    pass                                     # no record on this box: the field stays null, and the pre-push check can see that
jobs = []
for name in os.environ["JOBS_LIST"].split():
    rc, secs = 1, 0
    try:
        rc, secs = (int(x) for x in open(os.path.join(w, "rc", name)).read().split())
    except (OSError, ValueError):
        pass                                 # the job never wrote its code: counts as a failure
    entry = {"name": name, "kind": "mirror-only" if name in mirror_only else "ci", "status": "pass" if rc == 0 else "fail",
             "rc": rc, "seconds": secs}
    if rc != 0:
        try:
            entry["log_tail"] = open(os.path.join(w, "logs", name + ".log"), errors="replace").read().splitlines()[-40:]
        except OSError:
            entry["log_tail"] = ["(no log)"]
    jobs.append(entry)
passed = all(j["status"] == "pass" for j in jobs)
doc = {"format": "bt-mirror/1", "project": "ocw", "sha": sha, "complete": complete == "true", "passed": passed, "box": box,
       "manifest_fingerprint": fp, "finished": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "duration_s": int(dur),
       "jobs": jobs, "github_only": github_only}
dest = os.path.join(results, sha + ".json")
tmp = dest + ".new"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=1)
    f.write("\n")
os.replace(tmp, dest)
for j in jobs:
    print("%s %-36s %4d s" % ("PASS" if j["status"] == "pass" else "FAIL", j["name"], j["seconds"]))
    for l in j.get("log_tail", [])[-15:]:
        print("    | " + l)
for g in github_only:
    print("SKIP %s (GitHub only: %s)" % (g["name"], g["reason"]))
print("bt-mirror: %s in %d s; result %s" % ("ALL PASSED" if passed else "FAILED", int(dur), dest))
sys.exit(0 if passed else 1)
PY
rc=$?
# the work folder holds clones and venvs; bt-run deletes it at exit. Left alone when run by hand: its logs are in $W/logs.
exit $rc
