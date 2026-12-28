"""The fixtures that stand for earlier releases run real released code: each is that release's audit_store.py with only a few docstring lines
changed (real host names were replaced by example ones). This holds them to that: every other line must be byte for byte what the tag shipped, and the
changed lines must read exactly as listed. So the upgrade and rollback tests that load them still exercise the released code."""
import hashlib
from pathlib import Path

import pytest

FIXTURES = Path(__file__).resolve().parent / "fixtures"

# fixture folder: (release tag, sha256 of the shipped file without the replaced lines, {line number: the line as it reads now})
RELEASED = {
    "previous_release": ("v5.66.1", "593ff4412aa2ef5c181416e6f7d5e20217fc7ba121de7f4223a16fe24c8f8048", {
        1646: '    Server target (e.g. server-01) can coexist on an event alongside a',
        4713: '    (e.g. server-01) can coexist on an event alongside a Server Account target',
    }),
    "release_5640": ("v5.64.0", "1a8619e7816f0aeeccd5735978819476d26af62b4aea63ee363eac5ea0d67689", {
        1480: '    Server target (e.g. server-01) can coexist on an event alongside a',
        4524: '    (e.g. server-01) can coexist on an event alongside a Server Account target',
    }),
    "release_5700": ("v5.70.0", "ecbe12c77ad76e12fe2b6a46f0e2d43709d021c91c6e94092a8b38b1c68ac83b", {
        1655: '    Server target (e.g. server-01) can coexist on an event alongside a',
        4743: '    (e.g. server-01) can coexist on an event alongside a Server Account target',
    }),
}


@pytest.mark.parametrize("name", sorted(RELEASED))
def test_the_fixture_is_the_released_file_apart_from_the_listed_docstring_lines(name):
    tag, digest, replaced = RELEASED[name]
    lines = (FIXTURES / name / "audit_store.py").read_bytes().split(b"\n")
    rest = b"\n".join(line for number, line in enumerate(lines, 1) if number not in replaced)
    assert hashlib.sha256(rest).hexdigest() == digest, f"{name} is no longer the {tag} file outside the listed lines"
    assert {number: lines[number - 1].decode() for number in replaced} == replaced
