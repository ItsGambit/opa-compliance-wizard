"""age v1 files for OCW backups: hybrid post-quantum recipients only (5.72.0, ADR-004).

What this module does
  * Writes age v1 files encrypted ONLY to `mlkem768x25519` recipients (`age1pq1...`), on `cryptography`'s HPKE suite
    `MLKEM768_X25519 + HKDF-SHA256 + ChaCha20-Poly1305` (info "age-encryption.org/mlkem768x25519"). No ML-KEM code is written here.
  * Reads such files back with an identity (`AGE-SECRET-KEY-PQ-1...`): used by the tests, the interop gates and the second-choice
    restore path. The reader is strict (canonical base64, exact lengths, header MAC before any payload, low-order X25519 shares
    refused) and follows the C2SP age spec for stanzas it does not know (they are ignored).
  * Inspects a finished file without decrypting it (header, stanza count, STREAM structure) for the backup job's read-back.
  * Makes the identity -> recipient derivation that `age-keygen` uses (SHAKE256 over the 32-byte seed), for tests only.

What it never does: X25519, scrypt, SSH or plugin recipients; armor; any fallback when ML-KEM is missing (`probe()` fails closed
with PQUnavailable and the caller stops).

Memory: the writer and reader hold one 64 KiB chunk (plus one chunk of lookahead), so a multi-gigabyte file streams in constant memory.
"""
import base64
import hashlib
import hmac
import os

AGE_VERSION_LINE = b"age-encryption.org/v1"
STANZA_TYPE = "mlkem768x25519"
HPKE_INFO = b"age-encryption.org/mlkem768x25519"
RECIPIENT_HRP = "age1pq"
IDENTITY_HRP = "AGE-SECRET-KEY-PQ-"
RECIPIENT_BYTES = 1216            # 1184 (ML-KEM-768 encapsulation key) + 32 (X25519 public key)
ENC_BYTES = 1120                  # 1088 (ML-KEM-768 ciphertext) + 32 (X25519 ephemeral share)
BODY_BYTES = 32                   # the 16-byte file key sealed by HPKE (16 + 16 tag)
FILE_KEY_BYTES = 16
CHUNK = 64 * 1024
TAG = 16
MAX_KEYS = 8                      # Fable C10: at most 8 backup keys
MAX_HEADER_BYTES = 256 * 1024
MAX_LINE_BYTES = 16 * 1024

# What a person is told (ADR-004 section 4.2). `{verb}` is "add" on the server and "paste" on the page.
MSG_X25519 = ("This is an older age key (X25519). OCW backups use post-quantum keys only. Make a new key with age 1.4 or newer, "
              "or with age 1.3 and the -pq option, and {verb} its public half (it starts with age1pq1).")
MSG_SSH = "This is an SSH key. OCW backups use age post-quantum keys only (they start with age1pq1)."
MSG_MALFORMED = "This doesn't look like a complete age post-quantum public key. Copy the whole line that age-keygen -y prints."
MSG_NOT_USABLE = "Not usable: not a valid post-quantum key"
MSG_TOO_MANY = "The server holds the most backup keys it allows ({n}). Remove one on the server first."


class AgeError(Exception):
    """Base class. `.kind` is a short stable word for logs and audit lines."""
    kind = "age_error"


class PQUnavailable(AgeError):
    kind = "pq_unavailable"


class RecipientError(AgeError):
    """A recipient string was refused. `.kind` is x25519 | ssh | malformed | not_usable | low_order."""
    def __init__(self, kind, message):
        super().__init__(message)
        self.kind = kind


class HeaderError(AgeError):
    kind = "header_failure"


class MacError(AgeError):
    kind = "hmac_failure"


class NoMatch(AgeError):
    kind = "no_match"


class PayloadError(AgeError):
    kind = "payload_failure"


class ArmorRefused(AgeError):
    kind = "armor_failure"


# -- Bech32 (BIP-173 checksum, as age uses it; no 90-character limit) --------------------------------------------------------------
_B32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_B32_REV = {c: i for i, c in enumerate(_B32)}
_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)


def _polymod(values):
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= _GEN[i]
    return chk


def _hrp_expand(hrp):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _convertbits(data, frombits, tobits, pad):
    acc = bits = 0
    out = []
    maxv = (1 << tobits) - 1
    for v in data:
        if v < 0 or v >> frombits:
            raise ValueError("bad value")
        acc = (acc << frombits) | v
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & maxv)
    if pad:
        if bits:
            out.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise ValueError("non-zero padding")
    return out


def bech32_encode(hrp, data):
    """`hrp` as given (lower-case for recipients; the caller upper-cases an identity). Returns the string."""
    five = _convertbits(data, 8, 5, True)
    chk = _polymod(_hrp_expand(hrp.lower()) + five + [0] * 6) ^ 1
    check = [(chk >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_B32[d] for d in five + check)


def bech32_decode(text, hrp_expected):
    """Strict: all lower case or all upper case (never mixed), the expected HRP, a valid checksum, canonical padding.
    Returns the data bytes. Raises ValueError otherwise."""
    if not isinstance(text, str) or not text.isascii():
        raise ValueError("not ascii")
    if text != text.lower() and text != text.upper():
        raise ValueError("mixed case")
    low = text.lower()
    pos = low.rfind("1")
    if pos < 1 or pos + 7 > len(low):
        raise ValueError("no separator or too short")
    hrp, rest = low[:pos], low[pos + 1:]
    if hrp != hrp_expected.lower():
        raise ValueError("wrong prefix")
    if any(ord(c) < 33 or ord(c) > 126 for c in hrp):
        raise ValueError("bad prefix characters")
    try:
        values = [_B32_REV[c] for c in rest]
    except KeyError:
        raise ValueError("bad character")
    if _polymod(_hrp_expand(hrp) + values) != 1:
        raise ValueError("bad checksum")
    return bytes(_convertbits(values[:-6], 5, 8, False))


# -- X25519 low-order points (Fable C10): a fixed list, no curve arithmetic -----------------------------------------------------------
_P = 2 ** 255 - 19
_LOW_ORDER = frozenset({
    0, 1, _P - 1,
    325606250916557431795983626356110631294008115727848805560023387167927233504,
    39382357235489614581723060781553021112529911719440698176882885853963445705823,
})


def is_low_order_x25519(share):
    """True for the points of small order (0, 1, p-1 and the two points of order 8), in any of the encodings a reader reduces to
    them: the top bit is ignored and values from p up wrap around."""
    if len(share) != 32:
        raise ValueError("an X25519 share is 32 bytes")
    return (int.from_bytes(share, "little") & (2 ** 255 - 1)) % _P in _LOW_ORDER


# -- recipients and identities -------------------------------------------------------------------------------------------------------
def parse_recipient(text, verb="add"):
    """Return the 1,216 raw key bytes of an `age1pq1...` recipient, or raise RecipientError with the message to show.
    Refuses X25519 (`age1...`), SSH, plugin, upper case, wrong length, bad checksum and a low-order X25519 half."""
    if not isinstance(text, str):
        raise RecipientError("malformed", MSG_MALFORMED)
    t = text.strip() if text[:1] != " " and text[-1:] != " " else text   # surrounding whitespace is refused below
    if t != text or "\n" in text or "\r" in text or "\t" in text:
        raise RecipientError("malformed", MSG_MALFORMED)
    if text.startswith(("ssh-", "ecdsa-", "sk-ssh", "sk-ecdsa")):
        raise RecipientError("ssh", MSG_SSH)
    if text.startswith("age1") and not text.startswith("age1pq1"):
        low = text.startswith("age1") and text == text.lower()
        if low and 55 <= len(text) <= 70:            # a classic X25519 recipient is 62 characters
            raise RecipientError("x25519", MSG_X25519.format(verb=verb))
        raise RecipientError("malformed", MSG_MALFORMED)
    if not text.startswith("age1pq1") or len(text) != 1959:
        raise RecipientError("malformed", MSG_MALFORMED)
    try:
        raw = bech32_decode(text, RECIPIENT_HRP)
    except ValueError:
        raise RecipientError("malformed", MSG_MALFORMED)
    if text != text.lower() or len(raw) != RECIPIENT_BYTES:
        raise RecipientError("malformed", MSG_MALFORMED)
    if is_low_order_x25519(raw[1184:]):
        raise RecipientError("low_order", MSG_MALFORMED)
    return raw


def fingerprint(recipient):
    """Lower-case hex SHA-256 of the recipient string's ASCII bytes (ADR-004 5.7)."""
    return hashlib.sha256(recipient.encode("ascii")).hexdigest()


def encode_recipient(raw):
    if len(raw) != RECIPIENT_BYTES:
        raise ValueError("a recipient is 1216 bytes")
    return bech32_encode(RECIPIENT_HRP, raw)


def encode_identity(seed):
    if len(seed) != 32:
        raise ValueError("an identity seed is 32 bytes")
    return bech32_encode(IDENTITY_HRP, seed).upper()


def parse_identity(text):
    """The 32-byte seed of an `AGE-SECRET-KEY-PQ-1...` key. Raises RecipientError("malformed") for anything else, with a message that never
    holds the key's characters (a mistyped key is one refusal, not a crash)."""
    refused = RecipientError("malformed", "not an age post-quantum identity")
    try:
        seed = bech32_decode(text, IDENTITY_HRP)
    except ValueError:
        raise refused from None
    if len(seed) != 32 or text != text.upper():
        raise refused
    return seed


def _crypto():
    try:
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives import hpke
        from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
        suite = hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.CHACHA20_POLY1305)
        return hpke, mlkem, x25519, suite, UnsupportedAlgorithm
    except Exception as exc:        # missing module, old library, no ML-KEM in the backend
        raise PQUnavailable("The cryptography library on this server has no post-quantum support: %s" % type(exc).__name__)


def _keys_from_seed(seed):
    hpke, mlkem, x25519, _suite, _u = _crypto()
    x = hashlib.shake_256(seed).digest(96)
    mk = mlkem.MLKEM768PrivateKey.from_seed_bytes(x[:64])
    xk = x25519.X25519PrivateKey.from_private_bytes(x[64:])
    return hpke.MLKEM768X25519PrivateKey(mk, xk), mk.public_key().public_bytes_raw() + xk.public_key().public_bytes_raw()


def recipient_from_seed(seed):
    """What `age-keygen -y` prints for the identity made from this seed (tests and the interop gates)."""
    return encode_recipient(_keys_from_seed(seed)[1])


def _public_key(raw):
    hpke, mlkem, x25519, _s, _u = _crypto()
    return hpke.MLKEM768X25519PublicKey(mlkem.MLKEM768PublicKey.from_public_bytes(raw[:1184]),
                                        x25519.X25519PublicKey.from_public_bytes(raw[1184:]))


def validate_recipient(text):
    """The app's full check of a key in root's file (Fable C10): the form, then that the ML-KEM half is a valid encapsulation key.
    Returns (True, None) or (False, plain reason). Never raises for a bad key; PQUnavailable propagates (the caller pauses backups)."""
    try:
        raw = parse_recipient(text)
    except RecipientError as exc:
        return False, str(exc)
    try:
        _public_key(raw)
    except PQUnavailable:
        raise
    except Exception:
        return False, MSG_NOT_USABLE
    return True, None


def probe():
    """Capability probe, fail closed: one throw-away HPKE seal and open. Raises PQUnavailable on any problem."""
    try:
        hpke, _m, _x, suite, _u = _crypto()
        sk, raw = _keys_from_seed(os.urandom(32))
        ct = suite.encrypt(b"\x01" * FILE_KEY_BYTES, _public_key(raw), info=HPKE_INFO)
        if len(ct) != ENC_BYTES + BODY_BYTES or suite.decrypt(ct, sk, info=HPKE_INFO) != b"\x01" * FILE_KEY_BYTES:
            raise PQUnavailable("The post-quantum self-test gave a wrong answer.")
    except PQUnavailable:
        raise
    except Exception as exc:
        raise PQUnavailable("The post-quantum self-test failed: %s" % type(exc).__name__)
    return True


# -- helpers --------------------------------------------------------------------------------------------------------------------------
def _b64e(data):
    return base64.b64encode(data).rstrip(b"=")


def _b64d(text):
    """Canonical unpadded standard base64: re-encoding must give back the same text."""
    if not isinstance(text, (bytes, bytearray)):
        raise ValueError("bytes expected")
    if len(text) % 4 == 1 or b"=" in text or any(c not in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" for c in text):
        raise ValueError("bad base64")
    raw = base64.b64decode(bytes(text) + b"=" * (-len(text) % 4))
    if _b64e(raw) != bytes(text):
        raise ValueError("not canonical")
    return raw


def _hkdf(ikm, salt, info, n=32):
    # RFC 5869 with SHA-256 from the standard library (one output block is enough for 32 bytes)
    prk = hmac.new(salt if salt else b"\x00" * 32, ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()[:n]


def _chacha(key):
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    return ChaCha20Poly1305(key)


def _chunk_nonce(counter, last):
    return counter.to_bytes(11, "big") + (b"\x01" if last else b"\x00")


def _wrap64(b64):
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    if not lines or len(lines[-1]) == 64:
        lines.append(b"")
    return b"\n".join(lines) + b"\n"


# -- writer ----------------------------------------------------------------------------------------------------------------------------
def _header(file_key, recipients):
    suite_ = _crypto()[3]
    out = [AGE_VERSION_LINE + b"\n"]
    for raw in recipients:
        ct = suite_.encrypt(file_key, _public_key(raw), info=HPKE_INFO)
        if len(ct) != ENC_BYTES + BODY_BYTES:
            raise AgeError("unexpected HPKE output length")
        out.append(b"-> " + STANZA_TYPE.encode() + b" " + _b64e(ct[:ENC_BYTES]) + b"\n" + _wrap64(_b64e(ct[ENC_BYTES:])))
    head = b"".join(out) + b"---"
    mac = hmac.new(_hkdf(file_key, b"", b"header"), head, hashlib.sha256).digest()
    return head + b" " + _b64e(mac) + b"\n"


class Writer(object):
    """`w = Writer(fileobj, [recipient_text, ...]); w.write(b"..."); w.close()`. Writes the header at once, then 64 KiB STREAM chunks
    with one chunk of lookahead (the last chunk is never empty unless the whole payload is). `close()` does not close `fileobj`.
    The file key and the nonce always come from the operating system's CSPRNG (there is no way to pin them)."""

    def __init__(self, fileobj, recipients):
        recipients = list(recipients)
        if not 1 <= len(recipients) <= MAX_KEYS:
            raise AgeError("between 1 and %d recipients are needed" % MAX_KEYS)
        raws = [parse_recipient(r) for r in recipients]
        if len(set(raws)) != len(raws):
            raise AgeError("a recipient is listed twice")
        probe()
        self._fp = fileobj
        self._key = os.urandom(FILE_KEY_BYTES)
        nonce = os.urandom(16)
        self.stanzas = len(raws)
        self._fp.write(_header(self._key, raws))
        self._fp.write(nonce)
        self._aead = _chacha(_hkdf(self._key, nonce, b"payload"))
        self._buf = bytearray()
        self._n = 0
        self._closed = False
        self.plain_bytes = 0

    def _emit(self, data, last):
        self._fp.write(self._aead.encrypt(_chunk_nonce(self._n, last), bytes(data), b""))
        self._n += 1

    def write(self, data):
        if self._closed:
            raise ValueError("closed")
        self.plain_bytes += len(data)
        self._buf += data
        while len(self._buf) > CHUNK:
            self._emit(self._buf[:CHUNK], False)
            del self._buf[:CHUNK]
        return len(data)

    def close(self):
        if not self._closed:
            self._closed = True
            self._emit(self._buf, True)
            self._buf = bytearray()


def encrypt_bytes(data, recipients, **kw):
    import io
    out = io.BytesIO()
    w = Writer(out, recipients, **kw)
    w.write(data)
    w.close()
    return out.getvalue()


# -- reader ----------------------------------------------------------------------------------------------------------------------------
def _readline(fp, budget):
    line = fp.readline(MAX_LINE_BYTES + 1)
    if not line or not line.endswith(b"\n") or len(line) > MAX_LINE_BYTES:
        raise HeaderError("The header is cut off or a line is too long.")
    budget[0] -= len(line)
    if budget[0] < 0:
        raise HeaderError("The header is too large.")
    return line


def parse_header(fp):
    """Reads the header from a binary file object positioned at the start. Returns (stanzas, header_bytes_through_dashes, mac_bytes).
    Each stanza is (type, [args], body_bytes). Leaves `fp` just after the MAC line (at the payload nonce). Raises HeaderError
    (ArmorRefused for armored input)."""
    budget = [MAX_HEADER_BYTES]
    line = _readline(fp, budget)
    if line.startswith(b"-----BEGIN AGE"):
        raise ArmorRefused("Armored files are not accepted.")
    if line != AGE_VERSION_LINE + b"\n":
        raise HeaderError("This is not an age version 1 file.")
    consumed = bytearray(line)
    stanzas = []
    line = _readline(fp, budget)
    while True:
        if line.startswith(b"--- "):
            try:
                mac = _b64d(line[4:-1])
            except ValueError:
                raise HeaderError("The header MAC is not canonical base64.")
            if len(mac) != 32:
                raise HeaderError("The header MAC has the wrong length.")
            return stanzas, bytes(consumed) + b"---", mac
        if not line.startswith(b"-> "):
            raise HeaderError("A header line is not a stanza.")
        consumed += line
        parts = line[3:-1].split(b" ")
        if any(not p or any(c < 33 or c > 126 for c in p) for p in parts):
            raise HeaderError("A stanza line is malformed.")
        body = bytearray()
        while True:
            body_line = _readline(fp, budget)
            consumed += body_line
            text = body_line[:-1]
            if len(text) > 64:
                raise HeaderError("A stanza body line is longer than 64 characters.")
            try:
                body += _b64d(text) if text else b""
            except ValueError:
                raise HeaderError("A stanza body is not canonical base64.")
            if len(text) < 64:
                break
        stanzas.append((parts[0].decode("ascii"), [p.decode("ascii") for p in parts[1:]], bytes(body)))
        line = _readline(fp, budget)


def _check_known_shape(stype, args, body):
    """Stanza types this module understands are checked even when they cannot be opened here (CCTV hybrid_x25519_arg)."""
    if stype == STANZA_TYPE:
        if len(args) != 1:
            raise HeaderError("The post-quantum stanza has the wrong number of arguments.")
        try:
            enc = _b64d(args[0].encode("ascii"))
        except ValueError:
            raise HeaderError("The post-quantum stanza argument is not canonical base64.")
        if len(enc) != ENC_BYTES:
            raise HeaderError("The post-quantum stanza argument has the wrong length.")
        if len(body) != BODY_BYTES:
            raise HeaderError("The post-quantum stanza body has the wrong length.")
        if is_low_order_x25519(enc[1088:]):
            raise HeaderError("The post-quantum stanza carries a low-order X25519 share.")
        return enc
    if stype == "X25519":
        if len(args) != 1:
            raise HeaderError("An X25519 stanza has the wrong number of arguments.")
        try:
            share = _b64d(args[0].encode("ascii"))
        except ValueError:
            raise HeaderError("An X25519 stanza argument is not canonical base64.")
        if len(share) != 32 or len(body) != 32:
            raise HeaderError("An X25519 stanza has the wrong length.")
    return None


class Reader(object):
    """`Reader(fileobj, seeds_or_identities)`; `.read()` returns the whole plaintext, `.iter_chunks()` yields it. Raises before
    releasing any payload when the header does not parse, no identity opens a stanza, or the header MAC fails.
    `strict=True` also refuses a file that carries any recipient type other than `mlkem768x25519` (challenge files, restore)."""

    def __init__(self, fileobj, identities, strict=False):
        self._fp = fileobj
        seeds = [parse_identity(i) if isinstance(i, str) else i for i in identities]
        stanzas, head, mac = parse_header(fileobj)
        self.stanza_types = [s[0] for s in stanzas]
        if strict and any(t != STANZA_TYPE for t in self.stanza_types):
            raise HeaderError("This file is not encrypted to post-quantum keys only.")
        shaped = [(_check_known_shape(t, a, b), t, a, b) for t, a, b in stanzas]
        self._key = self._unwrap([s for s in shaped if s[1] == STANZA_TYPE], seeds)
        want = hmac.new(_hkdf(self._key, b"", b"header"), head, hashlib.sha256).digest()
        if not hmac.compare_digest(want, mac):
            raise MacError("The header MAC does not match.")
        nonce = _read_full(fileobj, 16)
        if len(nonce) != 16:
            raise PayloadError("The payload is cut off before its nonce.")
        self._aead = _chacha(_hkdf(self._key, nonce, b"payload"))

    @staticmethod
    def _unwrap(candidates, seeds):
        suite_ = _crypto()[3]
        for seed in seeds:
            sk = _keys_from_seed(seed)[0]
            for enc, _t, _a, body in candidates:
                try:
                    key = suite_.decrypt(enc + body, sk, info=HPKE_INFO)
                except Exception:
                    continue
                if len(key) != FILE_KEY_BYTES:
                    raise HeaderError("The file key has the wrong length.")
                return key
        raise NoMatch("No identity opens this file.")

    def iter_chunks(self):
        fp, n = self._fp, 0
        read = lambda size: _read_full(fp, size)       # a pipe can return short reads; a chunk is only short at the end of the file
        cur = read(CHUNK + TAG)
        if len(cur) < TAG:
            raise PayloadError("The payload has no final chunk.")
        while True:
            nxt = read(CHUNK + TAG) if len(cur) == CHUNK + TAG else b""
            last = not nxt
            try:
                plain = self._aead.decrypt(_chunk_nonce(n, last), cur, b"")
            except Exception:
                raise PayloadError("A payload chunk failed its check.")
            if last and not plain and n > 0:
                raise PayloadError("The final chunk is empty.")
            yield plain
            if last:
                if fp.read(1):
                    raise PayloadError("There is data after the final chunk.")
                return
            cur, n = nxt, n + 1

    def read(self):
        return b"".join(self.iter_chunks())


def decrypt_bytes(data, identities, strict=False):
    import io
    return Reader(io.BytesIO(data), identities, strict=strict).read()


# -- inspection without decrypting (the job's read-back) -------------------------------------------------------------------------------
def _read_full(fp, size):
    buf = b""
    while len(buf) < size:
        part = fp.read(size - len(buf))
        if not part:
            break
        buf += part
    return buf


def inspect(fileobj):
    """Checks a finished file's structure without any key: the header parses, the stanza list, and that the STREAM sizes are those of a
    complete file (a nonce, whole chunks, a last chunk of 16 to 65,552 bytes). Returns {"stanzas": n, "types": [...], "bytes": total,
    "chunks": k}. It cannot tell a damaged chunk from a good one: only a key can."""
    start = fileobj.tell()
    stanzas, head, mac = parse_header(fileobj)
    for t, a, b in stanzas:
        _check_known_shape(t, a, b)
    payload_start = fileobj.tell()
    fileobj.seek(0, 2)
    total = fileobj.tell()
    fileobj.seek(start)
    size = total - payload_start - 16
    if size < TAG:
        raise PayloadError("The payload is cut off.")
    full, rest = divmod(size, CHUNK + TAG)
    if rest and rest < TAG:
        raise PayloadError("The last chunk is cut off.")
    if rest == TAG and full > 0:
        raise PayloadError("The final chunk is empty.")             # the writer never makes one and the reader refuses it (R1 L8)
    chunks = full + (1 if rest else 0)
    return {"stanzas": len(stanzas), "types": [s[0] for s in stanzas], "bytes": total, "chunks": chunks}
