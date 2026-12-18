#!/usr/bin/env python3
"""Summarise repeated pytest runs: which tests failed in some runs but not in all (flaky), and which failed in every run.

  flaky-summary.py OUTPUT.txt RUN1.xml RUN2.xml ...      (junit files, one per repetition)

Writes the summary to OUTPUT.txt and prints it. Exit 0 when every test passed in every run, 1 when any test failed in any run
(the nightly recipe then fails and the failure reaches the manager through the build-box alerts), 2 on bad input."""
import sys
import xml.etree.ElementTree as ET


def main(argv):
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    out, files = argv[1], argv[2:]
    failed, seen, runs = {}, {}, 0
    for f in files:
        try:
            root = ET.parse(f).getroot()
        except (OSError, ET.ParseError) as e:
            print("flaky-summary: cannot read %s: %s" % (f, e), file=sys.stderr)
            return 2
        runs += 1
        for tc in root.iter("testcase"):
            name = "%s::%s" % (tc.get("classname", ""), tc.get("name", ""))
            seen[name] = seen.get(name, 0) + 1
            if tc.find("failure") is not None or tc.find("error") is not None:
                failed[name] = failed.get(name, 0) + 1
    lines = ["%d run(s), %d distinct tests" % (runs, len(seen))]
    always = sorted(n for n, c in failed.items() if c == runs)
    some = sorted(n for n, c in failed.items() if c < runs)
    if not failed:
        lines.append("no test failed in any run")
    if some:
        lines.append("FLAKY (failed in some runs, passed in others):")
        lines += ["  %d of %d  %s" % (failed[n], runs, n) for n in some]
    if always:
        lines.append("FAILED IN EVERY RUN (not flaky, broken):")
        lines += ["  %s" % n for n in always]
    text = "\n".join(lines) + "\n"
    with open(out, "w") as fh:
        fh.write(text)
    print(text, end="")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
