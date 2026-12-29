/** 5.71.0: the wording guards, mirrored from tests/claims_patterns.py (a Python test reads this file and compares the two sources). */
export const CLAIM_WORDS = /audit[- ]ready|\bcompliant\b|\bcertified\b|\bmeets\b|\bsatisf(?:y|ies|ied)\b|\bensur(?:es?|ing)\b|\bachiev(?:es?|ed|ing)\b|\bguarantee(?:s|d|ing)?\b|\bprov(?:es?|en)\b|\b(?:is|as|the|a|of)\s+proof\b|compliance score|\bpass(?:es|ed)?\s+(?:an?\s+|the\s+|your\s+)?(?:audit|SOC|control|review)|tamper[- ]?proof|tamper[- ]?evident|auditor[- ]accepted|quantum[- ](?:safe|proof|resistant|secure)|future[- ]proof|\bunbreakable\b/i

export const NEW_PHRASES = /\bdemonstrat(?:es?|ing)\b(?:\W+\w+){0,5}?\W+controls?\b|\bcomplete\s+(?:list|listing|record)\b|(?<!not state that the )\b(?:listing|list|record)s?\s+(?:is|are)\s+complete\b|control coverage|mapped controls|\bpopulations?\b/i

export const GUESS_WORDS = /\b(may|might|probably|possibly|dormant)\b/i
