#!/usr/bin/env python3
"""Writes the CI mirror's result file. Called by tools/bt-mirror.sh when every job has finished:

    bt-mirror-result.py <work> <sha> <box> <seconds> <complete true|false> <fingerprint file> <results dir> <recipe>  (jobs: $JOBS_LIST)

Reads <work>/rc/<job> ("<exit code> <seconds>") and <work>/rc/<job>.seed (the random-order seed), writes <results>/<sha>.json
(a partial run, complete=false, goes to <sha>.partial.json so it can never stand in for the full one), through a unique temporary
file in the same folder and a rename. Exit 0 only if every job passed."""
import json
import os
import sys
import tempfile
import time


def recipe_tables(recipe):
    mirror_only, github_only, section, cur = set(), [], None, None
    for line in open(recipe, encoding="utf-8").read().splitlines():
        if line.startswith("["):
            section, cur = line.strip("[]"), None
        elif section == "mirror" and line.startswith("mirror_only = ["):
            cur = "mirror_only"
        elif cur and line.startswith("]"):
            cur = None
        elif cur == "mirror_only" and '"' in line:
            mirror_only.add(line.split('"')[1])
        elif section == "mirror.github_only" and line.startswith('"') and '" = "' in line:
            k, v = line[1:].split('" = "', 1)
            github_only.append({"name": k, "reason": v.rstrip('"')})
    return mirror_only, github_only


def build(w, sha, box, dur, complete, fp_path, recipe, job_names):
    mirror_only, github_only = recipe_tables(recipe)
    fp = None
    try:
        fp = json.load(open(fp_path)).get("manifest_fingerprint")
    except (OSError, ValueError, AttributeError):
        pass                                     # no record on this box: the field stays null, and a reader can see that
    jobs = []
    for name in job_names:
        rc, secs = 1, 0
        try:
            rc, secs = (int(x) for x in open(os.path.join(w, "rc", name)).read().split())
        except (OSError, ValueError):
            pass                                 # the job never wrote its code: counts as a failure
        entry = {"name": name, "kind": "mirror-only" if name in mirror_only else "ci", "status": "pass" if rc == 0 else "fail",
                 "rc": rc, "seconds": secs}
        try:
            entry["seed"] = open(os.path.join(w, "rc", name + ".seed")).read().strip()
        except OSError:
            pass
        if rc != 0:
            try:
                entry["log_tail"] = open(os.path.join(w, "logs", name + ".log"), errors="replace").read().splitlines()[-40:]
            except OSError:
                entry["log_tail"] = ["(no log)"]
        jobs.append(entry)
    return {"format": "bt-mirror/1", "project": "ocw", "sha": sha, "complete": complete == "true",
            "passed": all(j["status"] == "pass" for j in jobs), "box": box, "manifest_fingerprint": fp,
            "finished": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "duration_s": int(dur), "jobs": jobs,
            "github_only": github_only}


def write(doc, results):
    name = doc["sha"] + (".json" if doc["complete"] else ".partial.json")
    dest = os.path.join(results, name)
    fd, tmp = tempfile.mkstemp(prefix="." + name + ".", dir=results)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=1)
            f.write("\n")
        os.replace(tmp, dest)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return dest


def main(argv):
    w, sha, box, dur, complete, fp_path, results, recipe = argv
    doc = build(w, sha, box, dur, complete, fp_path, recipe, os.environ["JOBS_LIST"].split())
    dest = write(doc, results)
    for j in doc["jobs"]:
        print("%s %-36s %4d s%s" % ("PASS" if j["status"] == "pass" else "FAIL", j["name"], j["seconds"],
                                    "  seed " + j["seed"] if j.get("seed") else ""))
        for l in j.get("log_tail", [])[-15:]:
            print("    | " + l)
    for g in doc["github_only"]:
        print("SKIP %s (GitHub only: %s)" % (g["name"], g["reason"]))
    print("bt-mirror: %s in %d s; result %s" % ("ALL PASSED" if doc["passed"] else "FAILED", doc["duration_s"], dest))
    return 0 if doc["passed"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
