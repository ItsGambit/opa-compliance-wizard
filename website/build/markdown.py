"""A small Markdown renderer for the project's guides (docs/*.md). Python 3 standard library only.

It renders exactly the subset the guides use and REFUSES everything else (MarkdownError), so a construct it does not know can never
be shown wrongly without anyone noticing. Everything is escaped; raw HTML is never passed through.

Supported blocks:  # to #### headings (ids are GitHub's slugs), paragraphs, bullet and numbered lists (nested, with paragraphs,
                   code and tables inside an item), fenced code with a language, tables, block quotes, GitHub alerts
                   (> [!NOTE] / [!TIP] / [!IMPORTANT] / [!WARNING] / [!CAUTION]), and the one comment <!-- site:NAME ARG -->,
                   which is invisible on GitHub and lets the site place a picture or a button at that spot.
Supported inline:  `code`, **bold**, *italic*, [text](target), <https://autolink>, backslash escapes.
Refused:           raw HTML, images, reference links and footnotes, setext headings, indented code, rules, underscore emphasis,
                   character references, a fence without a language, ~~~ fences, 1) lists, headings below ####, a table row of
                   the wrong width.

A fence's first word is its language; the rest of the line is the block's label:  ```bash On the server
  bash, sh, powershell   a command to copy
  text, json, ini        text to copy or read (a copy button too)
  console                what a terminal shows: drawn as a terminal window, no copy button
"""
import html, re

COMMANDS = {"bash": "Command", "sh": "Command", "powershell": "PowerShell (Windows)"}
TEXTS = {"text": "Text", "json": "JSON", "ini": "Settings"}
ALERTS = {"NOTE": "note", "TIP": "tip", "IMPORTANT": "important", "WARNING": "warning", "CAUTION": "caution"}
_PUNCT = r"""!"#$%&'()*+,-./:;<=>?@[\]^_`{|}~"""


class MarkdownError(Exception):
    pass


def slugify(text):
    """GitHub's heading anchor: lower case, drop everything but letters, digits, spaces, hyphens and underscores, spaces to hyphens."""
    return re.sub(r"[^\w\- ]", "", text.strip().lower()).replace(" ", "-")


class Renderer:
    """One document. link(target, text_html) returns the HTML of a link (or of its replacement); site(name, arg) returns the HTML
    for a <!-- site:name arg --> comment; code(lang, label, body) returns the HTML of a fenced block."""

    def __init__(self, link, site, code, name="document"):
        self.link, self.site, self.code, self.name = link, site, code, name
        self.headings = []      # (level, id, plain text) in document order
        self.title = None       # the plain text of the one # heading
        self._slugs = {}

    def fail(self, why, line=""):
        raise MarkdownError(f"{self.name}: {why}" + (f": {line.strip()[:90]!r}" if line else ""))

    # ───────────────────────────────────────────────── inline

    def plain(self, text):
        """The text of an inline run without its markup: what a heading's anchor is made from."""
        return html.unescape(re.sub(r"<[^>]+>", "", self.inline(text, links=False)))

    def inline(self, s, links=True):
        out, i, n = [], 0, len(s)
        while i < n:
            c = s[i]
            if c == "\\" and i + 1 < n and s[i + 1] in _PUNCT:
                out.append(html.escape(s[i + 1])); i += 2
            elif c == "`":
                run = len(s) - len(s[i:].lstrip("`")) - i
                end = s.find("`" * run, i + run)
                while end != -1 and s[end + run:end + run + 1] == "`":   # a longer run is not the closer
                    end = s.find("`" * run, end + len(s[end:]) - len(s[end:].lstrip("`")))
                if end == -1: self.fail("a code span is not closed", s[i:])
                body = s[i + run:end]
                if body.startswith(" ") and body.endswith(" ") and body.strip(): body = body[1:-1]
                out.append(f"<code>{html.escape(body)}</code>"); i = end + run
            elif c == "<":
                m = re.match(r"<(https?://[^\s<>]+)>", s[i:])
                if m:
                    out.append(self.link(m.group(1), None) if links else html.escape(m.group(1))); i += m.end()
                elif re.match(r"<[A-Za-z/!?]", s[i:]):
                    self.fail("raw HTML, or an angle bracket outside a code span (write it inside `backticks`)", s[i:])
                else:
                    out.append("&lt;"); i += 1
            elif c == "!" and s[i + 1:i + 2] == "[":
                self.fail("images are not supported (use a <!-- site:shot name --> comment)", s[i:])
            elif c == "[":
                close = self._bracket(s, i)
                m = re.match(r"\(([^()\s]+)\)", s[close + 1:]) if close != -1 else None
                if not m: self.fail("a square bracket that is not a [text](target) link (reference links are not supported; write literal brackets inside `backticks`)", s[i:])
                text = self.inline(s[i + 1:close], links=False)
                out.append(self.link(m.group(1), text) if links else text); i = close + 1 + m.end()
            elif c == "*":
                mark = "**" if s[i + 1:i + 2] == "*" else "*"
                if s[i + len(mark):i + len(mark) + 1] in ("", " ", "*"): self.fail("an asterisk that does not open bold or italic text (write it inside `backticks`)", s[i:])
                end = self._closer(s, i + len(mark), mark)
                if end == -1: self.fail(f"{mark} is not closed", s[i:])
                tag = "strong" if mark == "**" else "em"
                out.append(f"<{tag}>{self.inline(s[i + len(mark):end], links)}</{tag}>"); i = end + len(mark)
            elif c == "_" and (i == 0 or not s[i - 1].isalnum()) and re.match(r"_[^\s_][^_]*_(?!\w)", s[i:]):
                self.fail("underscore emphasis is not supported (use *asterisks*, or `backticks` for a name)", s[i:])
            elif c == "&" and re.match(r"&(#\d+|#x[0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]*);", s[i:]):
                self.fail("a character reference (write the character itself)", s[i:])
            else:
                out.append(html.escape(c, quote=True)); i += 1
        return "".join(out)

    @staticmethod
    def _skip_code(s, i):
        run = len(s) - len(s[i:].lstrip("`")) - i
        end = s.find("`" * run, i + run)
        return len(s) if end == -1 else end + run

    def _bracket(self, s, i):
        depth, j = 0, i
        while j < len(s):
            if s[j] == "\\": j += 2; continue
            if s[j] == "`": j = self._skip_code(s, j); continue
            if s[j] == "[": depth += 1
            elif s[j] == "]":
                depth -= 1
                if depth == 0: return j
            j += 1
        return -1

    def _closer(self, s, i, mark):
        j = i
        while j < len(s):
            if s[j] == "\\": j += 2; continue
            if s[j] == "`": j = self._skip_code(s, j); continue
            if s.startswith(mark, j) and s[j - 1] != " ":
                if mark == "*" and (s[j + 1:j + 2] == "*" or s[j - 1] == "*"):   # that is a ** inside italic text: step over it
                    j += 2 if s[j + 1:j + 2] == "*" else 1; continue
                return j
            j += 1
        return -1

    # ───────────────────────────────────────────────── blocks

    _FENCE = re.compile(r"^(`{3,})(.*)$")
    _ITEM = re.compile(r"^(?:([-*+])|(\d{1,3})\.)( +)(.*)$")
    _SITE = re.compile(r"^<!--\s*site:([a-z-]+)(?:\s+([A-Za-z0-9._ -]+?))?\s*-->$")

    def _starts_block(self, line):
        t = line.strip()
        return (not t or t.startswith(("#", ">", "|", "```", "<!--")) or self._ITEM.match(t) is not None)

    def render(self, text):
        if "\t" in text: self.fail("a tab character (indent with spaces)")
        body = self.blocks(text.replace("\r\n", "\n").split("\n"), top=True)
        if self.title is None: self.fail("no # title")
        return body

    def blocks(self, lines, top=False, tight=False):
        out, i, n = [], 0, len(lines)
        while i < n:
            line = lines[i]
            if not line.strip(): i += 1; continue
            if line.startswith(" "):
                self.fail("an indented line where no list item is open (indented code blocks are not supported; use a fence)", line)
            m = self._FENCE.match(line)
            if m:
                fence, info = m.group(1), m.group(2).strip()
                j = i + 1
                while j < n and lines[j].strip() != fence: j += 1
                if j == n: self.fail("a code fence is not closed", line)
                lang, _, label = info.partition(" ")
                if lang not in COMMANDS and lang not in TEXTS and lang != "console":
                    self.fail("a code fence needs a language this site knows (bash, sh, powershell, text, json, ini, console)", line)
                out.append(self.code(lang, label.strip(), "\n".join(lines[i + 1:j]))); i = j + 1; continue
            if line.startswith("~~~"): self.fail("~~~ fences are not supported (use ```)", line)
            if re.match(r"^\d{1,9}\) ", line): self.fail("numbered lists written 1) are not supported (use 1.)", line)
            if re.match(r"^#{1,6}[^#\s]", line): self.fail("a heading needs a space after its # marks", line)
            m = re.match(r"^(#{1,6})\s+(.*?)(?:\s+#+)?\s*$", line)   # a closing run of # needs a space before it, so "C#" keeps its #
            if m:
                level, raw = len(m.group(1)), m.group(2)
                if not top: self.fail("a heading inside a list or a quote", line)
                if level > 4: self.fail("headings below #### are not supported", line)
                text = self.plain(raw)
                if level == 1:
                    if self.title is not None or self.headings: self.fail("the one # title must be the first heading", line)
                    self.title = text; i += 1; continue
                if self.title is None: self.fail("the page must start with its # title", line)
                slug = slugify(text)
                if not slug: self.fail("a heading with no anchor text", line)
                k = self._slugs.get(slug, 0); self._slugs[slug] = k + 1
                hid = slug if k == 0 else f"{slug}-{k}"
                self.headings.append((level, hid, text))
                out.append(f'<h{level} id="{html.escape(hid)}">{self.inline(raw)}</h{level}>'); i += 1; continue
            if line.startswith("<!--"):
                m = self._SITE.match(line.strip())
                if not m: self.fail("an HTML comment that is not <!-- site:name argument -->", line)
                out.append(self.site(m.group(1), m.group(2) or "")); i += 1; continue
            if line.startswith(">"):
                j, inner = i, []
                while j < n and lines[j].startswith(">"):
                    inner.append(re.sub(r"^> ?", "", lines[j])); j += 1
                out.append(self._quote(inner)); i = j; continue
            if line.startswith("|"):
                j = i
                while j < n and lines[j].startswith("|"): j += 1
                out.append(self._table(lines[i:j])); i = j; continue
            if self._ITEM.match(line):
                html_, i = self._list(lines, i); out.append(html_); continue
            if re.match(r"^(-{3,}|\*{3,}|_{3,}|={3,})\s*$", line):
                self.fail("rules and underlined headings are not supported", line)
            if line.startswith("<"):
                if not re.match(r"<https?://", line): self.fail("raw HTML is not supported", line)
            j, para = i, []
            while j < n and lines[j].strip() and not (j > i and self._starts_block(lines[j])):
                if j > i and lines[j].startswith("    "): self.fail("a deeply indented line inside a paragraph", lines[j])
                if j > i and re.match(r"^\s*(=+|-+)\s*$", lines[j]): self.fail("underlined headings are not supported", lines[j])
                para.append(lines[j].strip()); j += 1
            text = self.inline(" ".join(para))
            out.append(text if tight and not out else f"<p>{text}</p>"); i = j
        return "\n".join(out)

    def _quote(self, inner):
        m = re.match(r"^\[!([A-Z]+)\]\s*$", inner[0]) if inner else None
        if m:
            kind = ALERTS.get(m.group(1))
            if not kind: self.fail("an alert this site does not know", inner[0])
            return self.site("alert-" + kind, self.blocks(inner[1:]))
        if inner and inner[0].lstrip().startswith("[!"): self.fail("an alert marker must be alone on its line", inner[0])
        return f"<blockquote>{self.blocks(inner)}</blockquote>"

    def _cells(self, row):
        cells, cur, j, s = [], [], 0, row.strip()
        if not s.endswith("|"): self.fail("a table row must start and end with |", row)
        s = s[1:-1]
        while j < len(s):
            if s[j] == "\\" and s[j + 1:j + 2] == "|": cur.append("|"); j += 2; continue
            if s[j] == "`":
                end = self._skip_code(s, j); cur.append(s[j:end]); j = end; continue
            if s[j] == "|": cells.append("".join(cur).strip()); cur = []; j += 1; continue
            cur.append(s[j]); j += 1
        cells.append("".join(cur).strip())
        return cells

    def _table(self, rows):
        if len(rows) < 2 or not re.match(r"^\|(\s*:?-{3,}:?\s*\|)+\s*$", rows[1]): self.fail("a table needs a header row and a |---| row", rows[0])
        head = self._cells(rows[0])
        if not all(head): self.fail("a table header cell is empty", rows[0])
        out = ['<div class="table-wrap" tabindex="0" role="group" aria-label="Table: ' + html.escape(", ".join(self.plain(h) for h in head)) + '"><table>',
               "<thead><tr>" + "".join(f'<th scope="col">{self.inline(h)}</th>' for h in head) + "</tr></thead>", "<tbody>"]
        for row in rows[2:]:
            cells = self._cells(row)
            if len(cells) != len(head): self.fail(f"a table row has {len(cells)} cells, the header has {len(head)} (escape a literal | as \\|)", row)
            out.append("<tr>" + "".join(f"<td>{self.inline(c)}</td>" for c in cells) + "</tr>")
        out.append("</tbody></table></div>")
        return "\n".join(out)

    def _list(self, lines, i):
        n = len(lines)
        first = self._ITEM.match(lines[i])
        ordered = first.group(2) is not None
        items, start = [], int(first.group(2)) if ordered else None
        while i < n:
            m = self._ITEM.match(lines[i])
            if not m or (m.group(2) is not None) != ordered: break
            if not ordered and m.group(1) != first.group(1): self.fail("one list mixes bullet characters", lines[i])
            if ordered and int(m.group(2)) != start + len(items): self.fail(f"a numbered list is out of order (expected {start + len(items)})", lines[i])
            width = len(lines[i]) - len(m.group(4))
            if not m.group(4).strip(): self.fail("an empty list item", lines[i])
            body, i, loose_gap = [m.group(4)], i + 1, False
            while i < n:
                nxt = lines[i]
                if not nxt.strip():
                    # a blank line stays in the item only if indented content follows it
                    k = i
                    while k < n and not lines[k].strip(): k += 1
                    if k < n and lines[k].startswith(" " * width): body.extend([""] * (k - i)); i = k; loose_gap = True; continue
                    break
                if nxt.startswith(" " * width): body.append(nxt[width:]); i += 1; continue
                if nxt.startswith(" "):
                    if len(nxt) - len(nxt.lstrip()) < width and not self._starts_block(nxt): body.append(nxt.strip()); i += 1; continue   # a lazily indented paragraph line
                    self.fail(f"a line indented less than its list item's text ({width} spaces)", nxt)
                if self._starts_block(nxt): break
                if body and body[-1].strip() and not self._in_fence(body): body.append(nxt); i += 1; continue   # a paragraph line with no indent (lazy continuation)
                break
            items.append((body, loose_gap))
            # blank lines between items are fine; the list ends at anything else
            k = i
            while k < n and not lines[k].strip(): k += 1
            if k < n and self._ITEM.match(lines[k]) and (self._ITEM.match(lines[k]).group(2) is not None) == ordered: i = k
        loose = any(g for _, g in items)
        tag = "ol" if ordered else "ul"
        attr = f' start="{start}"' if ordered and start != 1 else ""
        rendered = "".join(f"<li>{self.blocks(body, tight=not loose)}</li>\n" for body, _ in items)
        return f"<{tag}{attr}>\n{rendered}</{tag}>", i

    @staticmethod
    def _in_fence(body):
        return sum(1 for b in body if b.startswith("```")) % 2 == 1
