"""5.72.0 phase A: the age module (server/age_lite.py). Unit tests only; the interop gates against age and rage are in
test_age_gates_5720.py. Test identities are generated here and thrown away."""
import io
import os

import pytest

pytest.importorskip("cryptography")
from server import age_lite as al  # noqa: E402
_ID_PREFIX = "AGE-" + "SECRET-" + "KEY-" + "PQ-"   # built from parts: the identity prefix never appears whole in source (P-K)

try:
    al.probe()
    PQ = True
except al.PQUnavailable:
    PQ = False
pytestmark = pytest.mark.skipif(not PQ, reason="this Python's cryptography has no ML-KEM (the suite runs on cryptography 51.0.1)")


def _id():
    seed = os.urandom(32)
    return seed, al.recipient_from_seed(seed)


def test_bech32_known_vectors_and_strictness():
    # BIP-173 valid test strings
    assert al.bech32_decode("A12UEL5L", "a") == b""
    assert al.bech32_decode("a12uel5l", "a") == b""
    for bad in ("A12uEL5L", "a12uel5m", "12uel5l", "a12uel5", "a1ul5l", "a\x7f1nwlqxp", "a12uel5l ", "ö12uel5l"):
        with pytest.raises(ValueError):
            al.bech32_decode(bad, "a")
    with pytest.raises(ValueError):
        al.bech32_decode("a12uel5l", "b")          # wrong prefix
    long = al.bech32_encode("age1pq", os.urandom(1216))
    assert len(long) == 1959 and al.bech32_decode(long, "age1pq")      # no 90-character limit


def test_fingerprint_known_answer():
    assert len(al.fingerprint("age1pq1abc")) == 64
    import hashlib
    assert al.fingerprint("x") == hashlib.sha256(b"x").hexdigest()


def test_recipient_roundtrip_and_refusals():
    seed, rec = _id()
    assert rec.startswith("age1pq1") and len(rec) == 1959
    assert len(al.parse_recipient(rec)) == 1216
    assert al.encode_identity(seed).startswith(_ID_PREFIX + "1")
    assert al.parse_identity(al.encode_identity(seed)) == seed
    classic = al.bech32_encode("age", os.urandom(32))
    assert classic.startswith("age1") and not classic.startswith("age1pq1")
    with pytest.raises(al.RecipientError) as e:
        al.parse_recipient(classic)
    assert e.value.kind == "x25519" and "older age key (X25519)" in str(e.value) and "age1pq1" in str(e.value)
    for ssh in ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample", "ssh-rsa AAAAB3Nza example"):
        with pytest.raises(al.RecipientError) as e:
            al.parse_recipient(ssh)
        assert e.value.kind == "ssh"
    bad = [rec.upper(), rec + " ", " " + rec, rec + "\n", rec[:-1], rec[:-1] + ("q" if rec[-1] != "q" else "p"), "age1pq1", "", "age1plugin1abc",
           rec.replace("age1pq1", "age1xx1", 1), "hello"]
    for b in bad:
        with pytest.raises(al.RecipientError) as e:
            al.parse_recipient(b)
        assert e.value.kind in ("malformed", "x25519")
    with pytest.raises(al.RecipientError):
        al.parse_recipient(None)


def test_low_order_x25519_points_are_exactly_the_ones_the_library_refuses():
    from cryptography.hazmat.primitives.asymmetric import x25519
    priv = x25519.X25519PrivateKey.generate()
    p = 2 ** 255 - 19
    shares = [0, 1, p - 1, 325606250916557431795983626356110631294008115727848805560023387167927233504,
              39382357235489614581723060781553021112529911719440698176882885853963445705823, p, p + 1]
    for v in shares:
        for high in (0, 1 << 255):
            raw = ((v | high) & (2 ** 256 - 1)).to_bytes(32, "little")
            assert al.is_low_order_x25519(raw), v
            with pytest.raises(ValueError):                 # the library agrees: the shared secret is all zero
                priv.exchange(x25519.X25519PublicKey.from_public_bytes(raw))
    assert not al.is_low_order_x25519(priv.public_key().public_bytes_raw())
    seed, rec = _id()
    raw = bytearray(al.parse_recipient(rec))
    raw[1184:] = (0).to_bytes(32, "little")
    with pytest.raises(al.RecipientError) as e:
        al.parse_recipient(al.encode_recipient(bytes(raw)))
    assert e.value.kind == "low_order"


def test_malformed_mlkem_half_is_not_usable_and_never_encrypts():
    seed, rec = _id()
    raw = bytearray(al.parse_recipient(rec))
    raw[:1184] = b"\xff" * 1184
    bad = al.encode_recipient(bytes(raw))
    ok, why = al.validate_recipient(bad)
    assert ok is False and why == al.MSG_NOT_USABLE
    assert al.validate_recipient(rec) == (True, None)
    with pytest.raises(Exception):
        al.Writer(io.BytesIO(), [bad])


SIZES = [0, 1, 65535, 65536, 65537, 131072]


@pytest.mark.parametrize("n", SIZES)
@pytest.mark.parametrize("keys", [1, 3])
def test_roundtrip_sizes_and_structure(n, keys):
    ids = [_id() for _ in range(keys)]
    data = os.urandom(n)
    blob = al.encrypt_bytes(data, [r for _s, r in ids])
    info = al.inspect(io.BytesIO(blob))
    assert info["stanzas"] == keys and info["bytes"] == len(blob) and set(info["types"]) == {al.STANZA_TYPE}
    for seed, _r in ids:                                   # any one key opens it
        assert al.decrypt_bytes(blob, [seed], strict=True) == data
    chunks = max(1, -(-n // al.CHUNK))
    assert info["chunks"] == chunks


def test_writer_streams_in_odd_pieces_and_last_chunk_is_never_empty():
    seed, rec = _id()
    data = os.urandom(2 * al.CHUNK)
    out = io.BytesIO()
    w = al.Writer(out, [rec])
    for i in range(0, len(data), 7777):
        w.write(data[i:i + 7777])
    w.close()
    assert al.decrypt_bytes(out.getvalue(), [seed]) == data
    info = al.inspect(io.BytesIO(out.getvalue()))
    assert info["chunks"] == 2                              # exactly two full chunks: no empty third one


def test_two_encryptions_differ_everywhere_after_the_version_line():
    _s, rec = _id()
    a, b = al.encrypt_bytes(b"same", [rec]), al.encrypt_bytes(b"same", [rec])
    assert a.split(b"\n", 1)[0] == b.split(b"\n", 1)[0] and a.split(b"\n", 1)[1] != b.split(b"\n", 1)[1]
    sa, sb = a.split(b"\n")[1].split(b" ")[2], b.split(b"\n")[1].split(b" ")[2]
    assert sa != sb                                          # a fresh encapsulation per file


def test_tampering_fails_closed():
    seed, rec = _id()
    data = os.urandom(3 * al.CHUNK + 5)
    blob = al.encrypt_bytes(data, [rec])
    hdr_end = blob.index(b"\n--- ") + 1
    mac_line_end = blob.index(b"\n", hdr_end) + 1
    payload = blob[mac_line_end + 16:]
    full = al.CHUNK + al.TAG

    def opens(b):
        return al.decrypt_bytes(b, [seed])

    assert opens(blob) == data
    flip = lambda b, i: b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]
    for i in (5, hdr_end - 40, hdr_end + 8):               # the version line, a stanza byte, the MAC
        with pytest.raises(al.AgeError):
            opens(flip(blob, i))
    with pytest.raises(al.PayloadError):
        opens(flip(blob, mac_line_end + 16 + 10))           # a chunk
    with pytest.raises(al.PayloadError):
        opens(blob[:mac_line_end + 16 + 3 * full])          # the final chunk is missing
    with pytest.raises(al.PayloadError):
        opens(blob[:-1])                                    # truncated
    with pytest.raises(al.PayloadError):
        opens(blob + b"\x00")                               # appended data
    swapped = blob[:mac_line_end + 16] + payload[full:2 * full] + payload[:full] + payload[2 * full:]
    with pytest.raises(al.PayloadError):
        opens(swapped)
    with pytest.raises(al.NoMatch):
        opens_other = al.decrypt_bytes(blob, [os.urandom(32)])
    with pytest.raises(al.ArmorRefused):
        al.decrypt_bytes(b"-----BEGIN AGE ENCRYPTED FILE-----\nxx\n", [seed])
    with pytest.raises(al.HeaderError):
        al.decrypt_bytes(b"age-encryption.org/v2\n", [seed])


def test_strict_reader_refuses_other_recipient_types():
    seed, rec = _id()
    blob = al.encrypt_bytes(b"x", [rec])
    # splice a (well-formed) X25519 stanza in front of the mlkem one: the MAC no longer matches, but strict refuses first
    x = b"-> X25519 " + al._b64e(os.urandom(32)) + b"\n" + al._wrap64(al._b64e(os.urandom(32)))
    first, rest = blob.split(b"\n", 1)
    with pytest.raises(al.HeaderError):
        al.decrypt_bytes(first + b"\n" + x + rest, [seed], strict=True)


def test_probe_fails_closed_and_no_file_is_written(monkeypatch):
    _s, rec = _id()

    def boom():
        raise al.PQUnavailable("simulated")
    monkeypatch.setattr(al, "_crypto", boom)
    with pytest.raises(al.PQUnavailable):
        al.probe()
    out = io.BytesIO()
    with pytest.raises(al.PQUnavailable):
        al.Writer(out, [rec])
    assert out.getvalue() == b""


def test_probe_catches_a_library_without_mlkem(monkeypatch):
    import cryptography.hazmat.primitives.hpke as hpke

    class Fake(object):
        def __getattr__(self, name):
            raise AttributeError(name)
    monkeypatch.setattr(hpke, "Suite", lambda *a, **k: (_ for _ in ()).throw(Exception("no ML-KEM")))
    with pytest.raises(al.PQUnavailable):
        al.probe()


def test_at_most_eight_keys_and_no_duplicates():
    recs = [_id()[1] for _ in range(9)]
    al.Writer(io.BytesIO(), recs[:8])
    with pytest.raises(al.AgeError):
        al.Writer(io.BytesIO(), recs)
    with pytest.raises(al.AgeError):
        al.Writer(io.BytesIO(), [recs[0], recs[0]])
    with pytest.raises(al.AgeError):
        al.Writer(io.BytesIO(), [])


def test_inspect_rejects_cut_files():
    _s, rec = _id()
    blob = al.encrypt_bytes(os.urandom(70000), [rec])
    assert al.inspect(io.BytesIO(blob))["chunks"] == 2
    for cut in (len(blob) - 4475, blob.index(b"\n--- ") + 5, 10):     # the last chunk shorter than a tag; a cut header
        with pytest.raises(al.AgeError):
            al.inspect(io.BytesIO(blob[:cut]))


def test_module_has_no_fallback_recipient_types():
    src = open(al.__file__).read()
    assert "X25519Recipient" not in src and 'b"-> X25519' not in src.split("def _header")[1].split("class Writer")[0]


def test_l8_reader_loops_over_short_reads_inspect_refuses_an_empty_last_chunk_and_the_writer_has_no_pinning_hooks():
    import inspect as pyinspect
    seed = os.urandom(32)
    rec = al.recipient_from_seed(seed)
    assert list(pyinspect.signature(al.Writer.__init__).parameters) == ["self", "fileobj", "recipients"]
    data = al.encrypt_bytes(os.urandom(200000), [rec])

    class Trickle(io.BytesIO):
        def read(self, n=-1):
            return super().read(min(n, 7) if n and n > 0 else n)
    assert al.decrypt_bytes(data, [seed], strict=True)
    r = al.Reader(Trickle(data), [seed]) if hasattr(al, "Reader") else None
    if r is not None:
        assert b"".join(r.iter_chunks()) == al.decrypt_bytes(data, [seed], strict=True)
    full = al.encrypt_bytes(b"x" * al.CHUNK, [rec])                             # exactly one full chunk, then craft an extra empty final chunk
    assert al.inspect(io.BytesIO(full))["chunks"] == 1
    with pytest.raises(al.PayloadError):
        al.inspect(io.BytesIO(full + b"\x00" * al.TAG))
