#!/usr/bin/env python3
"""Hashes phrases for tests/test_iso_licensing.py (5.71.0). Reads phrases from standard input, one per line, and prints the hash file's
content: a `max_words: N` line (the word count of the longest phrase), a `word_counts:` line (the distinct word counts), then one SHA-256 hex
digest per phrase and one `first <digest>` line per distinct first word, all sorted. It writes nothing else and keeps nothing: the phrases
never reach a file, a log or the shell history when they are piped in (for example `pbpaste | python3 tools/hash_phrases.py > tests/data/iso_title_hashes.txt`).

The normal form is shared with the test: Unicode NFKC, lower case, every run of characters that are not letters or digits becomes one space."""
import hashlib
import re
import sys
import unicodedata

_RUN = re.compile(r"[\W_]+", re.UNICODE)


def normalise_words(text):
    """The words of `text` in the normal form."""
    return [w for w in _RUN.sub(" ", unicodedata.normalize("NFKC", text).lower()).split(" ") if w]


def digest(words):
    return hashlib.sha256(" ".join(words).encode("utf-8")).hexdigest()


def build(lines):
    """The hash file text for these phrases (a blank or number-only line is ignored)."""
    phrases = [normalise_words(line) for line in lines]
    phrases = [p for p in phrases if p]
    if not phrases:
        return ""
    digests = sorted({digest(p) for p in phrases})
    firsts = sorted({digest(p[:1]) for p in phrases})
    counts = sorted({len(p) for p in phrases})
    return "\n".join([f"max_words: {max(counts)}", "word_counts: " + ",".join(str(c) for c in counts)] + digests + [f"first {d}" for d in firsts]) + "\n"


def main():
    sys.stdout.write(build(sys.stdin.read().splitlines()))


if __name__ == "__main__":
    main()
