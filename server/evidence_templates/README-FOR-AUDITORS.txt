READ THIS FIRST - EVIDENCE PACKAGE FOR AUDITORS

This file is plain text. It explains what is in this package, how to check it
and what the check does and does not show. Nothing in this package asks you to
run a program that came with it: the checking program is a separate file, and
you decide where you trust it from (see "How to check this package").

1. WHAT THIS IS

This package was made by the OPA Compliance Wizard, a tool that copies audit
events from an Okta organization's System Log (which also carries the events of
Okta Privileged Access) into a local archive and reports on them.

@@DISCLAIMER_TEXT@@

The package holds the events of one audit period, grouped into report files,
together with the data needed to check that those events match the archive's
own hash chain as it stood when the package was built.

2. THE FACTS OF THIS PACKAGE

  Environment label ......... @@ENVIRONMENT@@
  Period (UTC dates) ........ @@PERIOD_START@@ to @@PERIOD_END@@, both days included
  Built at (UTC) ............ @@BUILT_AT@@
  Built by .................. @@BUILDER@@
  Application version ....... @@APP_VERSION@@
  Grouping .................. @@FRAMEWORK_NAME@@ (proposed, not reviewed by an auditor)
  Control catalogue version . @@CATALOGUE_VERSION@@
  Data as of (UTC) .......... @@DATA_AS_OF@@
  Archive starts (UTC date) . @@ARCHIVE_START@@
  Events in the period ...... @@EVENT_COUNT@@
  Chain head ................ @@CHAIN_HEAD@@

"Data as of" is the time of the last successful sync of this environment.
Events after that time are not in the package; that is not a gap.

3. COVERAGE: GAP, ZERO-EVENT AND PRUNED DAYS

@@COVERAGE_TEXT@@

The day-by-day list is in completeness.json (coverage, days). It is the
builder's own statement, made by the tool when the package was built. The
checking program prints it and does not check it.

4. WHAT "PROPOSED" MEANS

@@PROPOSED_LABEL@@.

control-matrix.csv, framework-groupings.csv and the files under controls/ group
the reports under @@FRAMEWORK_NAME@@. Every such grouping is labelled "proposed":
it is a suggestion made by the project that wrote the tool, it has not been
reviewed by an auditor, and you should treat it as a starting point for your
own mapping, not as a conclusion. Each row of the two CSV files says so in its
mapping_status column.

@@FRAMEWORK_NOTE_TEXT@@

@@NOT_MAPPED_HEADING@@

@@NOT_MAPPED_TEXT@@

HOW EACH REPORT WAS PRODUCED. The methodology/ folder has one plain-text sheet
per report (how-produced.json holds all of them in one file): the exact event
types and the period, the counts per event type and per outcome, how many rows
were read through the API and how many were imported, since when each type has
been kept, the coverage, the seals, the report's known limits, what each column
comes from, the System Log query that repeats the count at the source, and the
size and SHA-256 of each report file. The sort order of every report file is
oldest first, ties by event id. The sheets state how a listing was selected and
what the archive read. They do not state that the listing is complete.

CHANGE HISTORY. The change-history/ folder lists the changes OCW saw to Okta
policies, device assurance policies and apps in this period, and the System Log
events that name them. It is an index built from sealed configuration
snapshots that are not in this package; its README.txt gives its six limits.
The checking program checks that these files are the files the manifest lists
and that the events they name inside the period are in events.ndjson. It does
not check the changes against the snapshots.

A row in a report file shows that an event was recorded by the source system
and archived. It does not show that a control operated effectively.

5. WHAT IS IN THE PACKAGE

  README-FOR-AUDITORS.txt     this file
  cover-sheet.html            a one-page summary (static page, no scripts)
  control-matrix.csv          items, reports, relations, row counts and status
  framework-groupings.csv     every item of the grouping, with the archive,
                              Change history and the items OCW has no report for
  controls/<id>/<report>.csv  the report rows, one file per item and report
  events.ndjson               every archived event of the period, one per line,
                              exactly as stored; the authoritative copy
  chain/manifests.ndjson      the archive's chain of manifest records
  chain/seals.ndjson          the sealed hashes of the events of the period
  completeness.json           the builder's statement of rows, scope, coverage,
                              pruned days and event types with no events
  what-this-tool-reads.txt    what the tool reads from the source systems
  methodology/<report>.txt    how each report was produced, one sheet per report
  how-produced.json           the same sheets in one file
  change-history/             README.txt, changes.csv, events.csv, summary.json
  tools/verify_evidence_package.py   a convenience copy of the checking program
  package-manifest.json       the list of every file with its sha256 and size

Some cells in the report files begin with an apostrophe ('). It is added on
purpose when a value begins with =, +, - or @ so that a spreadsheet program
cannot run the value as a formula. The value in events.ndjson has no
apostrophe; events.ndjson is the authoritative copy.

6. HOW TO CHECK THIS PACKAGE

You need Python 3 (3.9 or newer) from your own operating system. No other
software and no network access is needed. The program needs about 650 MB of
memory per million events in the package.

  Step 1. Get the checking program from a source you trust.
          Most trusted first: (a) the authoritative sha256 value, which is in
          the signed release (manifest.json, field verifier_sha256) and its
          release notes, and on the project's signing-key page, all outside
          this package; (b) the signed release of the tool, which holds the
          program; (c) conveniences: the copy inside this package
          (tools/verify_evidence_package.py) and the value on the cover sheet.
          The copy and the cover-sheet value came from the same place as
          this package, so they show nothing about themselves. Compute the
          sha256 of the file you will run and compare it with value (a):
            Linux:    sha256sum verify_evidence_package.py
            macOS:    shasum -a 256 verify_evidence_package.py
            Windows:  Get-FileHash verify_evidence_package.py
          If the values differ, do not use that copy.
  Step 2. Run it on the zip file, without unpacking the zip:
            python3 -I verify_evidence_package.py <package file name>.zip
          On Windows: py -I verify_evidence_package.py <package file name>.zip
          Use a Python installation you already trust. Running it from an empty
          folder is a further precaution. The program reads the zip in memory,
          never unpacks a file and never follows a path named inside the zip.
  Step 3. Read the report. It ends with one of:
            RESULT: PASS          exit status 0
            RESULT: FAIL (...)    exit status 1, with the reasons
          Exit status 2 means the file could not be used (not a zip, missing).
          Read the "Not verified" lines of a PASS too: they say how many rows
          the check could not cover.
  Step 4. The program prints the sha256 of the zip file and the chain head.
          Ask the operator of the server for the server-side build log of this
          package and compare both values with it. That log is the only
          independent record of who built the package, when, and with what
          result.

If the result is FAIL, do not rely on the package. Tell the operator and ask
for a new package.

7. WHAT A SUCCESSFUL CHECK DOES NOT SHOW

The check detects accidental or partial change to this package and checks the
exported events against the archive's hash chain as it stood when the package
was built. It does not show:

  - who produced the events, or that the archive was never altered by someone
    who could rewrite it;
  - that events.ndjson holds every event of the period: the completeness
    statement is the builder's own;
  - anything about events that are not sealed in the archive (for example
    events outside the curated set, and rows removed by retention), the rows of
    older-format or snapshot records, and report rows that name no event. The
    program lists their counts by name.

The hashes are unkeyed and the package is not signed. Anyone who can rewrite the
whole package, or the archive it was built from, and recompute every hash can
produce a package that passes the check. The package holds personal data
(people's names, email addresses, IP addresses and what they did) and is not
encrypted: handle it accordingly.

8. FEEDBACK

If something in this package is unclear or wrong, open an issue on the
project's public issue page (the person who sent you the package can give you
the address). Describe the problem in words. Never attach or paste the package
or any of the data in it.
