"""5.59.0: "what changed after an upgrade" (spec 8.2), read from the CHANGELOG.md that ships with the release.

Nothing is fetched from the network. The file's entry format is:

    5.58.1 — **Headline.**
    One summary paragraph.
    - **Added.** **Title.** Detail...
    - **Changed (API, additive).** ...
    - **Security and privacy.** ...

`whats_new` returns the entries after `from_version` up to and including `to_version`, as plain text (no Markdown),
each line cut short, grouped into the six groups the card shows. Standard library only; Python 3.9 compatible.
"""
import re

# "5.58.1 — **Headline.**", or with a date or "unreleased" between (entries from 5.65.0 on): "5.72.0 — 2026-12-18 — **Headline.**"
ENTRY_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+) — (?:(?:\d{4}-\d{2}-\d{2}|unreleased) — )?\*\*(.+?)\*\*\s*$")
BULLET_RE = re.compile(r"^- \*\*([A-Za-z][^*]*?)\.\*\*\s*(.*)$")
MAX_LINE = 300
MAX_ENTRIES = 12

GROUPS = (("added", "added"), ("changed", "changed"), ("fixed", "fixed"), ("removed", "removed"),
          ("security", "security_and_privacy"), ("known", "known_limitations"))


def parse_version(text):
    m = re.match(r"^\s*(\d+)\.(\d+)\.(\d+)", text or "")
    return tuple(int(x) for x in m.groups()) if m else None


def _plain(text):
    text = re.sub(r"\*\*(.+?)\*\*", r"\1", text)
    text = re.sub(r"`([^`]*)`", r"\1", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= MAX_LINE else text[:MAX_LINE - 1].rstrip() + "…"


def _group_of(label):
    low = label.lower()
    if low.startswith("added"):
        return "added"
    if low.startswith("fixed"):
        return "fixed"
    if low.startswith("removed"):
        return "removed"
    if low.startswith("security"):
        return "security_and_privacy"
    if low.startswith("known limit"):
        return "known_limitations"
    if low.startswith("changed"):
        return "changed"
    return None


def parse_changelog(text):
    """[(version_tuple, headline, {group: [lines]})] newest first, as the file lists them."""
    entries = []
    cur = None
    for raw in text.splitlines():
        m = ENTRY_RE.match(raw)
        if m:
            cur = ((int(m.group(1)), int(m.group(2)), int(m.group(3))), _plain(m.group(4)),
                   {g: [] for _, g in GROUPS})
            entries.append(cur)
            continue
        if cur is None:
            continue
        b = BULLET_RE.match(raw)
        if b:
            group = _group_of(b.group(1))
            if group:
                cur[2][group].append(_plain(b.group(2)))
    return entries


def _title(line):
    """The bold title a bullet starts with is gone after _plain(); the first sentence serves as the short line."""
    m = re.match(r"^(.{1,160}?[.!?])(\s|$)", line)
    return m.group(1) if m else line[:160]


def whats_new(changelog_text, from_version, to_version, installed_at=None, settle_passed=None):
    """The `WhatsNew` answer (obs_api.WhatsNew) as a dict."""
    frm, to = parse_version(from_version), parse_version(to_version)
    entries = parse_changelog(changelog_text or "")
    picked = []
    for ver, headline, groups in entries:
        if to is not None and ver > to:
            continue
        if frm is not None and ver <= frm:
            continue
        picked.append((ver, headline, groups))
    if frm is None and picked:
        picked = picked[:1]                       # first install: just the version that is running
    picked = picked[:MAX_ENTRIES]
    out_entries = []
    for ver, headline, groups in picked:
        out_entries.append({"version": "%d.%d.%d" % ver, "headline": headline,
                            "sections": {g: list(v) for g, v in groups.items()}})
    highlights = []
    for groups in (("added", "fixed"), ("changed",)):          # what people see first, then the rest
        for e in out_entries:
            for g in groups:
                for line in e["sections"][g]:
                    if len(highlights) < 3:
                        highlights.append(_title(line))
    return {"from_version": from_version, "to_version": to_version, "installed_at": installed_at,
            "entries": out_entries, "highlights": highlights, "settle_passed": settle_passed}
