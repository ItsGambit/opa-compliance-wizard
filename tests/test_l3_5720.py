"""5.72.0 phase P2, lane L3: guards on the tests themselves (fake key identities, the port lease, the docs table)."""
import os
import re

TESTS = os.path.dirname(os.path.abspath(__file__))
# The prefix of a post-quantum backup identity, built from parts so this file does not hold it whole either.
IDENTITY_PREFIX = "AGE-" + "SECRET-" + "KEY-" + "PQ-"
# Files owned by another lane in this release; they are listed so the exception is visible and ends when that lane builds its fakes from parts.
OTHER_LANE = set()


def test_no_test_file_holds_the_backup_identity_prefix_whole():
    """P-K: a fake identity is built from parts, so the leak scan and the push check can treat the whole prefix as a real key."""
    holders = []
    for name in sorted(os.listdir(TESTS)):
        if name.endswith(".py") and name not in OTHER_LANE:
            with open(os.path.join(TESTS, name), encoding="utf-8") as f:
                if IDENTITY_PREFIX in f.read():
                    holders.append(name)
    assert holders == [], f"build the fake identity from parts in: {holders}"


def test_the_exception_list_is_not_stale():
    """An exempt file that no longer holds the prefix leaves the list, so the exception cannot outlive its reason."""
    for name in OTHER_LANE:
        with open(os.path.join(TESTS, name), encoding="utf-8") as f:
            assert IDENTITY_PREFIX in f.read(), f"{name} is clean now: remove it from OTHER_LANE"


# ---- docs/monitoring.md, Backups: the page and the docs cannot disagree (design 13: test_monitoring_doc_lists_every_backup_row_and_alert) ----
import sys  # noqa: E402

import pytest  # noqa: E402

sys.path.insert(0, os.path.dirname(TESTS))
from server import backup, backup_alerts as ba  # noqa: E402  (read-only: the catalogue is imported, nothing is run)

DOC = os.path.join(os.path.dirname(TESTS), "docs", "monitoring.md")
NONE = "(none)"


def _doc():
    with open(DOC, encoding="utf-8") as f:
        return f.read()


def _table(heading):
    """The rows (lists of cells) of the first table under the `### heading` of the Backups part of monitoring.md; header and rule row dropped."""
    text = _doc()
    start = text.index("\n## Backups\n")
    end = text.find("\n## ", start + 5)
    part = text[start:end if end > 0 else len(text)]
    head = "\n### %s\n" % heading
    assert head in part, "docs/monitoring.md: no '### %s' under '## Backups'" % heading
    body = part[part.index(head) + len(head):]
    rows = []
    for line in body.splitlines():
        if rows and not line.startswith("|"):
            break
        if line.startswith("|"):
            rows.append([c.strip() for c in re.split(r"(?<!\\)\|", line.strip())[1:-1]])
    return rows[2:]


def _angle(text):
    """The catalogue writes a value as {time}; the docs write <time>."""
    return re.sub(r"\{(\w+)\}", r"<\1>", text) if text else NONE


def test_monitoring_doc_lists_every_backup_alert_text_one_for_one():
    expected = sorted((_angle(r), _angle(t), _angle(c)) for r, t, c in ba.STATES.values())
    rows = _table("Backup alerts")
    assert sorted((r[1], r[2], r[3]) for r in rows) == expected
    names = [r[0] for r in rows]
    assert all(names) and len(set(names)) == len(names), "every alert row has its own name"


def test_monitoring_doc_lists_every_backup_notice_one_for_one():
    rows = _table("Backup notices")
    assert sorted(r[1] for r in rows) == sorted(_angle(t) for t in ba.EVENTS.values())
    names = [r[0] for r in rows]
    assert all(names) and len(set(names)) == len(names)


def test_monitoring_doc_explains_every_value_in_the_texts():
    used = set()
    for r, t, c in ba.STATES.values():
        for s in (r, t, c):
            used.update(re.findall(r"\{(\w+)\}", s or ""))
    for t in ba.EVENTS.values():
        used.update(re.findall(r"\{(\w+)\}", t))
    rows = _table("Values in the texts")
    documented = {r[0].strip("`<>") for r in rows}
    assert used <= documented, sorted(used - documented)
    assert documented <= used, "documented but no text uses it: %s" % sorted(documented - used)
    assert all(r[1] for r in rows)


def test_monitoring_doc_lists_every_failure_cause_and_its_next_step():
    rows = _table("Why a backup fails")
    expected = sorted((cause, ba.FAIL_TODO_SHORT.get(code, ba.FAIL_TODO_SHORT_DEFAULT)) for code, cause in backup.REASONS.items())
    assert sorted((r[0], r[1]) for r in rows) == expected


def test_monitoring_doc_lists_the_fixed_words_for_refusals():
    rows = _table("Fixed words in the pause alerts")
    expected = sorted(list(ba.GRANT_REASON_WORDS.values()) + list(ba.STATE_LOST_WORDS.values()))
    assert sorted(r[0] for r in rows) == expected


_TAIL_ROWS = (["result", "schedule_off", "no_notice.<channel>", "prune_failed", "staging", "health_failed"] + list(ba._PAUSED) + list(ba._FOLDER) + list(ba._OPS) + ["records_undelivered.<channel>"])


def test_monitoring_doc_lists_every_backup_row_with_its_alert():
    rows = _table("Backup rows in System health")
    docs = {r[0].strip("`"): r for r in rows}
    assert len(docs) == len(rows), "a row key appears twice"
    page_only = ["changed.<kind>.<time>", "keep_lowered.<time>", "restored_no_channel"]
    generic = ["waiting.<key>", "one_key", "no_channel", "real_check", "restore_test", "schedule_never"]
    assert sorted(docs) == sorted(_TAIL_ROWS + page_only + generic), "the docs rows and the rows the code builds differ"
    for tail in _TAIL_ROWS:
        ident = ba.identity(tail.replace("<channel>", "webhook"), "x")
        assert ident, tail
        cond, _key, mode, caps = ident
        cells = docs[tail]
        assert cells[1] == "`%s`" % cond, (tail, cells)
        assert cells[2] == ("at once" if mode == "now" else "after 15 minutes"), (tail, cells)
        assert cells[3] == ("kept within the hourly and daily caps" if caps else "always sent, outside quiet hours and caps"), (tail, cells)
    for tail in page_only:
        assert docs[tail][1] == "none (page only)"
        assert ba.identity(tail.split(".")[0] + "." if "." in tail else tail) is None
    for tail in generic:
        assert docs[tail][1] == "`health_warning`"
        assert ba.identity(tail.split(".")[0]) is None
    assert all(c in "".join(r[1] for r in rows) for c in ba.BACKUP_CONDITIONS)


def test_monitoring_doc_says_the_newest_n_daily_backups():
    """SW-M7: the kept number counts daily backups, never days."""
    text = _doc()
    start = text.index("\n## Backups\n")
    part = text[start:text.index("\n## ", start + 5)]
    assert "the newest N daily backups" in part
    assert not re.search(r"(?i)\b(keeps?|kept|keeping)\b[^.\n|]{0,40}\b(N|\d+) days\b", part)


def test_no_doc_describes_the_kept_number_as_days_of_backups():
    docs = os.path.join(os.path.dirname(TESTS), "docs")
    for name in sorted(os.listdir(docs)):
        if name.endswith(".md"):
            with open(os.path.join(docs, name), encoding="utf-8") as f:
                assert not re.search(r"(?i)newest (N|\d+) days of backups", f.read()), name
