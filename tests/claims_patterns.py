"""5.71.0: the wording guards, in one place. The same patterns are mirrored in frontend/src/test/claimsPatterns.ts (a test compares the two) and
used by tests/test_claims_wording.py, tests/test_frameworks_wording_5710.py, the site build (website/build/build.py) and the screen tests.

CLAIM_WORDS: words that claim a standard is met or the product certifies something. Refused in every shipped text.
NEW_PHRASES (5.71.0): phrases that read as a rating or a statement of completeness. Refused in user-facing text (say "listing", not "population").
GUESS_WORDS: hedges the screens never use (5.70.0 rule)."""
import re

CLAIM_WORDS = re.compile(
    r"audit[- ]ready|\bcompliant\b|\bcertified\b|\bmeets\b|\bsatisf(?:y|ies|ied)\b|\bensur(?:es?|ing)\b|\bachiev(?:es?|ed|ing)\b|\bguarantee(?:s|d|ing)?\b"
    r"|\bprov(?:es?|en)\b|\b(?:is|as|the|a|of)\s+proof\b|compliance score|\bpass(?:es|ed)?\s+(?:an?\s+|the\s+|your\s+)?(?:audit|SOC|control|review)"
    r"|tamper[- ]?proof|tamper[- ]?evident|auditor[- ]accepted|quantum[- ](?:safe|proof|resistant|secure)|future[- ]proof|\bunbreakable\b", re.I)

NEW_PHRASES = re.compile(
    r"\bdemonstrat(?:es?|ing)\b(?:\W+\w+){0,5}?\W+controls?\b"
    r"|\bcomplete\s+(?:list|listing|record)\b|(?<!not state that the )\b(?:listing|list|record)s?\s+(?:is|are)\s+complete\b"
    r"|control coverage|mapped controls|\bpopulations?\b", re.I)

GUESS_WORDS = re.compile(r"\b(may|might|probably|possibly|dormant)\b", re.I)

# The narrow set the whole-repository wording scan (tests/test_claims_wording.py) refuses in docs, templates and app text.
NARROW_CLAIMS = re.compile(r"tamper[- ]?proof|tamper[- ]?evident|audit[- ]?ready|certified|auditor[- ]accepted|\bcompliant\b", re.IGNORECASE)
