"""Reference model of libhydrogen v2.

The tag length, and so the suite, comes from the HYDRO_TAGBYTES environment variable: 32 by default, or 8, 16 or 24.

It was written without looking at the C code, so that each can be used to check the other.
It is slow, it is not constant-time, and it never wipes anything: don't use it to protect real data.

Functions have the names of the C API.
They return their outputs, raise HydroError instead of returning -1, and take a Drbg first if they need randomness.
"""

import copy
import functools
import os
import struct
from collections import namedtuple

TAG_LEN = int(os.environ.get("HYDRO_TAGBYTES", "32"))
SUITE_ID = {32: 0x01, 24: 0x02, 16: 0x03, 8: 0x04}[TAG_LEN]
KEY_ID_ANONYMOUS = 0
UINT64_MAX = (1 << 64) - 1

ROLE_INITIATOR = 0
ROLE_RESPONDER = 1


class HydroError(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise HydroError(reason)


def le64(n):
    return n.to_bytes(8, "little")


def xor_bytes(a, b):
    assert len(a) == len(b)
    return bytes(x ^ y for x, y in zip(a, b))


ROUND_CONSTANTS = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)


def _rho_pi_table():
    """For each lane written by pi: its source lane, source column, and rotation."""
    table = [None] * 25
    table[0] = (0, 0, 0)
    x, y = 1, 0
    for t in range(24):
        rotation = ((t + 1) * (t + 2) // 2) % 64
        new_x, new_y = y, (2 * x + 3 * y) % 5
        table[new_x + 5 * new_y] = (x + 5 * y, x, rotation)
        x, y = new_x, new_y
    return tuple(table)


RHO_PI = _rho_pi_table()
CHI = tuple(
    (x + y, (x + 1) % 5 + y, (x + 2) % 5 + y) for y in range(0, 25, 5) for x in range(5)
)


def keccak_p(lanes, rounds=12):
    """The last `rounds` rounds of Keccak-f[1600]."""
    a = lanes
    for rc in ROUND_CONSTANTS[24 - rounds:]:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[x - 1] ^ ((c[x - 4] << 1) & UINT64_MAX | c[x - 4] >> 63) for x in range(5)]
        b = []
        for source, column, rotation in RHO_PI:
            lane = a[source] ^ d[column]
            b.append((lane << rotation) & UINT64_MAX | lane >> (64 - rotation))
        a = [b[i] ^ (~b[j] & b[k]) for i, j, k in CHI]
        a[0] ^= rc
    return a


BLOCK_LEN = 128
CHUNK_LEN = 8192
CV_LEN = 64

DUPLEX_EMPTY = 0b1
DUPLEX_COUNTER = 0b10
DUPLEX_CHAINING_VALUE = 0b100

TRAILER_EMPTY = 0b1
TRAILER_INIT = 0b10
TRAILER_RATCHET = 0b11
TRAILER_AD_ONLY = 0b100
TRAILER_AD = 0b101
TRAILER_AT = 0b110
TRAILER_FINAL = 0b111
TRAILER_TAG = 0b1101
TRAILER_MESSAGE = 0b1110
TRAILER_SPLIT = 0b1111
TRAILER_MLKEM_XOF = 0x10
TRAILER_MLKEM_PRF = 0x11
TRAILER_MLKEM_H = 0x12
TRAILER_MLKEM_G = 0x13
TRAILER_MLKEM_J = 0x14


def append_bit(e, bit):
    highest_one = 1 << (e.bit_length() - 1)
    return e + (highest_one << (1 if bit else 0))


class OverwriteDuplex:
    """A block replaces the first 16 lanes of the state, and the trailer goes to lane 16."""

    def __init__(self, key=b""):
        assert len(key) <= BLOCK_LEN
        self.st = [0] * 25
        self.absorb(key, DUPLEX_EMPTY)

    @classmethod
    def from_inner(cls, inner):
        self = cls.__new__(cls)
        self.st = [0] * 16 + list(inner)
        return self

    def inner(self):
        return self.st[16:25]

    def absorb(self, block, d):
        full = len(block) == BLOCK_LEN
        if not full:
            block = block + b"\x01" + bytes(BLOCK_LEN - len(block) - 1)
        lanes = list(struct.unpack("<16Q", block)) + self.st[16:25]
        lanes[16] ^= append_bit(d, full) | (0x80 << 56)
        self.st = keccak_p(lanes)

    def output_block(self, index):
        """Block 0 is the state itself, and the next ones come from a copy that absorbs a counter."""
        if index == 0:
            return struct.pack("<16Q", *self.st[:16])
        lanes = [index] + [0] * 15 + self.st[16:25]
        lanes[16] ^= append_bit(DUPLEX_COUNTER, True) | (0x80 << 56)
        return struct.pack("<16Q", *keccak_p(lanes)[:16])


def absorb_blocks(duplex, data, d_final):
    last = max(0, (len(data) - 1) // BLOCK_LEN) * BLOCK_LEN
    for pos in range(0, last, BLOCK_LEN):
        duplex.absorb(data[pos:pos + BLOCK_LEN], DUPLEX_EMPTY)
    duplex.absorb(data[last:], d_final)


class FlightDeck:
    """An OverwriteDuplex that hashes long inputs as a tree of 8 KiB chunks."""

    def __init__(self, key=b""):
        self.core = OverwriteDuplex(key)
        self.offset = None

    @classmethod
    def compact_clone(cls, other):
        self = cls.__new__(cls)
        self.core = OverwriteDuplex.from_inner(other.core.inner())
        self.offset = None
        return self

    def duplex(self, data, trailer, out_len=0):
        data = bytes(data)
        d_final = append_bit(trailer, 1)
        if len(data) <= CHUNK_LEN:
            absorb_blocks(self.core, data, d_final)
        else:
            start_inner = self.core.inner()
            for pos in range(0, CHUNK_LEN, BLOCK_LEN):
                self.core.absorb(data[pos:pos + BLOCK_LEN], DUPLEX_EMPTY)
            cvs = b""
            for pos in range(CHUNK_LEN, len(data), CHUNK_LEN):
                leaf = OverwriteDuplex.from_inner(start_inner)
                absorb_blocks(leaf, data[pos:pos + CHUNK_LEN], DUPLEX_CHAINING_VALUE)
                cvs += leaf.output_block(0)[:CV_LEN]
            absorb_blocks(self.core, cvs, d_final)
        self.offset = 0
        return self.squeeze(out_len)

    def squeeze(self, n):
        out = b""
        while len(out) < n:
            index, skip = divmod(self.offset + len(out), BLOCK_LEN)
            out += self.core.output_block(index)[skip:skip + n - len(out)]
        self.offset += n
        return out


def flightdeck(key, data, trailer, out_len):
    return FlightDeck(key).duplex(data, trailer, out_len)


def deck_bo_encrypt(deck, m, ad):
    if len(m) == 0:
        return deck.duplex(ad, TRAILER_AD_ONLY, TAG_LEN)
    if len(ad) > 0:
        deck.duplex(ad, TRAILER_AD)
    keystream = FlightDeck.compact_clone(deck)
    tag = deck.duplex(m, TRAILER_MESSAGE, TAG_LEN)
    keystream.duplex(tag, TRAILER_TAG)
    return xor_bytes(m, keystream.squeeze(len(m))) + tag


def deck_bo_decrypt(deck, c, ad):
    """`deck` changes even if the tag is wrong, so use a copy."""
    require(len(c) >= TAG_LEN, "short frame")
    c, tag = c[:-TAG_LEN], c[-TAG_LEN:]
    if len(c) == 0:
        require(deck.duplex(ad, TRAILER_AD_ONLY, TAG_LEN) == tag, "bad tag")
        return b""
    if len(ad) > 0:
        deck.duplex(ad, TRAILER_AD)
    keystream = FlightDeck.compact_clone(deck)
    keystream.duplex(tag, TRAILER_TAG)
    m = xor_bytes(c, keystream.squeeze(len(c)))
    require(deck.duplex(m, TRAILER_MESSAGE, TAG_LEN) == tag, "bad tag")
    return m


def header(key_id):
    return bytes([SUITE_ID]) + key_id.to_bytes(4, "little")


def hydro_header_key_id(hdr):
    return int.from_bytes(hdr[1:5], "little")


def nonzero_key_id(raw_id):
    return int.from_bytes(raw_id, "little") or 1


def check_ctx(ctx):
    assert len(ctx) == 8
    return bytes(ctx)


def check_suite(key):
    require(key[0] == SUITE_ID, "wrong suite_id")


def try_keys(keys, attempt):
    """Several keys can have the same key_id, so the first one that works is the right one."""
    for key in keys:
        try:
            return attempt(key)
        except HydroError:
            pass
    raise HydroError("no key works")


def _expand_seed(seed, label, id_label, secret_len):
    assert len(seed) == 32
    deck = FlightDeck(seed)
    secret = deck.duplex(bytes([SUITE_ID]) + label, TRAILER_INIT, secret_len)
    raw_id = deck.duplex(id_label, TRAILER_AD_ONLY, 4)
    return header(nonzero_key_id(raw_id)) + secret


def hydro_keygen_deterministic(seed):
    return _expand_seed(seed, b"sym_kgen", b"sym_kid_", 32)


def hydro_keygen(rng):
    return hydro_keygen_deterministic(rng.buf(32))


MODE_DETERMINISTIC = 0x01
MODE_KEY_ONLY = 0x02
MODE_AUTO_NONCE = 0x03
MODE_EXPLICIT_NONCE = 0x04
MODE_SPLIT_I2R = 0x05
MODE_SPLIT_R2I = 0x06
MODE_KEM = 0x07
MODE_KX = 0x08
MODE_SECRETBOX = 0x09
MODE_HASH_UNKEYED = 0x0A
MODE_HASH_KEYED = 0x0B
MODE_KDF = 0x0C


class Session:
    def __init__(self, key, init_block, is_keyed):
        self.deck = FlightDeck(key)
        self.deck.duplex(init_block, TRAILER_INIT)
        self.is_keyed = is_keyed


SessionPair = namedtuple("SessionPair", "tx rx binding")


def hydro_session_init_deterministic(ctx):
    return Session(b"", bytes([SUITE_ID, MODE_DETERMINISTIC]) + check_ctx(ctx), False)


def hydro_session_init_key(ctx, key):
    check_suite(key)
    return Session(key[5:], key[:5] + bytes([MODE_KEY_ONLY]) + check_ctx(ctx), True)


def _auto_nonce_session(ctx, key, nonce):
    check_suite(key)
    block = key[:5] + bytes([MODE_AUTO_NONCE]) + check_ctx(ctx) + nonce
    return Session(key[5:], block, True)


def hydro_session_init(rng, ctx, key):
    nonce = rng.buf(24)
    session = _auto_nonce_session(ctx, key, nonce)
    return session, key[:5] + nonce + hydro_session_encrypt(session, b"", b"")


def hydro_session_open(header_in, ctx, key):
    require(len(header_in) == 29 + TAG_LEN, "header length")
    require(header_in[:5] == key[:5], "key header mismatch")
    session = _auto_nonce_session(ctx, key, header_in[5:29])
    hydro_session_decrypt(session, header_in[29:], b"")
    return session


def hydro_session_open_keyring(header_in, ctx, keys):
    return try_keys(keys, lambda key: hydro_session_open(header_in, ctx, key))


def hydro_session_init_with_nonce(ctx, key, nonce):
    check_suite(key)
    session = Session(key[5:], key[:5] + bytes([MODE_EXPLICIT_NONCE]) + check_ctx(ctx), True)
    session.deck.duplex(nonce, TRAILER_INIT)
    return session


def hydro_session_encrypt(session, m, ad):
    require(session.is_keyed, "unkeyed session")
    return deck_bo_encrypt(session.deck, m, ad)


def hydro_session_decrypt(session, c, ad):
    require(session.is_keyed, "unkeyed session")
    candidate = copy.deepcopy(session.deck)
    m = deck_bo_decrypt(candidate, c, ad)
    session.deck = candidate
    return m


def _marked_deck(session, block, trailer):
    require(session.is_keyed, "unkeyed session")
    deck = FlightDeck.compact_clone(session.deck)
    deck.duplex(block, trailer)
    return deck


def hydro_session_encrypt_final(session, m, ad):
    session.deck = _marked_deck(session, b"", TRAILER_FINAL)
    return hydro_session_encrypt(session, m, ad)


def hydro_session_decrypt_final(session, c, ad):
    candidate = _marked_deck(session, b"", TRAILER_FINAL)
    m = deck_bo_decrypt(candidate, c, ad)
    session.deck = candidate
    return m


def hydro_session_encrypt_at(session, m, msg_id, ad):
    return deck_bo_encrypt(_marked_deck(session, le64(msg_id), TRAILER_AT), m, ad)


def hydro_session_decrypt_at(session, c, msg_id, ad):
    return deck_bo_decrypt(_marked_deck(session, le64(msg_id), TRAILER_AT), c, ad)


def hydro_session_absorb(session, data):
    """The first TAG_LEN bytes of output are the tag of an empty message, so they are never given out."""
    session.deck.duplex(data, TRAILER_AD_ONLY, TAG_LEN)


def hydro_session_squeeze(session, n):
    return session.deck.squeeze(n)


def hydro_session_ratchet(session):
    k_next = session.deck.duplex(b"", TRAILER_RATCHET, 32)
    session.deck = Session(k_next, b"", session.is_keyed).deck


def hydro_session_split(session, role):
    require(session.is_keyed, "unkeyed session")
    require(role in (ROLE_INITIATOR, ROLE_RESPONDER), "role")
    material = session.deck.duplex(b"", TRAILER_SPLIT, 128)
    session.deck = Session(material[96:], b"", True).deck
    i2r = Session(material[32:64], bytes([SUITE_ID, MODE_SPLIT_I2R]), True)
    r2i = Session(material[64:96], bytes([SUITE_ID, MODE_SPLIT_R2I]), True)
    tx, rx = (i2r, r2i) if role == ROLE_INITIATOR else (r2i, i2r)
    return SessionPair(tx, rx, material[:32])


SessionPending = namedtuple("SessionPending", "pair peer_found peer_index")


def hydro_session_split_pending(session, role):
    """A peer_index of None is SIZE_MAX in C."""
    return SessionPending(hydro_session_split(session, role), True, None)


def hydro_session_admit(pending, c, ad):
    require(pending.peer_found, "unknown peer")
    m = hydro_session_decrypt(pending.pair.rx, c, ad)
    return pending.pair, m, pending.peer_index


def hydro_session_admit_at(pending, c, msg_id, ad):
    require(pending.peer_found, "unknown peer")
    m = hydro_session_decrypt_at(pending.pair.rx, c, msg_id, ad)
    return pending.pair, m, pending.peer_index


def _secretbox_deck(prefix, msg_id, ctx, key):
    block = prefix[:5] + bytes([MODE_SECRETBOX]) + check_ctx(ctx) + prefix[5:29]
    deck = FlightDeck(key[5:])
    deck.duplex(block, TRAILER_INIT)
    deck.duplex(le64(msg_id), TRAILER_AT)
    return deck


def hydro_secretbox_encrypt(rng, m, msg_id, ctx, key):
    check_suite(key)
    prefix = key[:5] + rng.buf(24)
    return prefix + deck_bo_encrypt(_secretbox_deck(prefix, msg_id, ctx, key), m, b"")


def hydro_secretbox_decrypt(c, msg_id, ctx, key):
    require(len(c) >= 29 + TAG_LEN, "short box")
    check_suite(key)
    require(c[:5] == key[:5], "key header mismatch")
    return deck_bo_decrypt(_secretbox_deck(c[:29], msg_id, ctx, key), c[29:], b"")


def hydro_secretbox_decrypt_keyring(c, msg_id, ctx, keys):
    return try_keys(keys, lambda key: hydro_secretbox_decrypt(c, msg_id, ctx, key))


def hydro_hash_hash(data, ctx, key=None, out_len=32):
    require(out_len >= 16, "out_len")
    if key is None:
        deck = FlightDeck()
        deck.duplex(bytes([SUITE_ID, MODE_HASH_UNKEYED]) + check_ctx(ctx), TRAILER_INIT)
    else:
        check_suite(key)
        deck = FlightDeck(key[5:])
        deck.duplex(key[:5] + bytes([MODE_HASH_KEYED]) + check_ctx(ctx), TRAILER_INIT)
    return deck.duplex(data, TRAILER_EMPTY, out_len)


def _kdf_session(ctx, master_key):
    check_suite(master_key)
    block = master_key[:5] + bytes([MODE_KDF]) + check_ctx(ctx)
    return Session(master_key[5:], block, True)


def hydro_kdf_derive(subkey_id, ctx, master_key):
    st = _kdf_session(ctx, master_key)
    hydro_session_absorb(st, b"kdf_key_" + le64(subkey_id))
    secret = hydro_session_squeeze(st, 32)
    if hydro_header_key_id(master_key) == KEY_ID_ANONYMOUS:
        return header(KEY_ID_ANONYMOUS) + secret
    hydro_session_absorb(st, b"kdf_kid_")
    return header(nonzero_key_id(hydro_session_squeeze(st, 4))) + secret


def hydro_kdf_derive_bytes(out_len, subkey_id, ctx, master_key):
    st = _kdf_session(ctx, master_key)
    hydro_session_absorb(st, b"kdf_raw_" + le64(subkey_id))
    return hydro_session_squeeze(st, out_len)


class Drbg:
    """hydro_random_* in a -DHYDRO_NO_PLATFORM_TRNG build."""

    def __init__(self, seed):
        assert len(seed) >= 32
        self.session = Session(seed[:32], bytes([SUITE_ID]) + b"hydrorng", True)
        self.counter = 0
        if len(seed) > 32:
            hydro_session_absorb(self.session, seed[32:])
        self.ratchet()

    def inject_entropy(self, entropy):
        if len(entropy) > 0:
            hydro_session_absorb(self.session, entropy)
            self.ratchet()

    def ratchet(self):
        hydro_session_ratchet(self.session)

    def buf(self, n):
        if n == 0:
            return b""
        hydro_session_absorb(self.session, le64(self.counter))
        out = hydro_session_squeeze(self.session, n)
        self.ratchet()
        self.counter += 1
        return out

    def u32(self):
        return int.from_bytes(self.buf(4), "little")

    def uniform(self, upper_bound):
        if upper_bound < 2:
            return 0
        min_threshold = (1 << 32) % upper_bound
        while True:
            r = self.u32()
            if r >= min_threshold:
                return r % upper_bound


def hydro_random_buf_deterministic(out_len, seed):
    assert len(seed) == 32
    st = Session(seed, bytes([SUITE_ID]) + b"hydrdet_", True)
    return hydro_session_squeeze(st, out_len)


Q = 3329
MLKEM_K = 3
MLKEM_DU = 10
MLKEM_DV = 4


def _bit_reverse7(n):
    return int(format(n, "07b")[::-1], 2)


ZETAS = tuple(pow(17, _bit_reverse7(i), Q) for i in range(128))
GAMMAS = tuple(pow(17, 2 * _bit_reverse7(i) + 1, Q) for i in range(128))


def ntt(f):
    f = list(f)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, 256, 2 * length):
            zeta = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def ntt_inverse(f):
    f = list(f)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, 256, 2 * length):
            zeta = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = zeta * (f[j + length] - t) % Q
        length *= 2
    return [x * 3303 % Q for x in f]


def multiply_ntts(f, g):
    out = []
    for i in range(128):
        a0, a1 = f[2 * i], f[2 * i + 1]
        b0, b1 = g[2 * i], g[2 * i + 1]
        out.append((a0 * b0 + a1 * b1 % Q * GAMMAS[i]) % Q)
        out.append((a0 * b1 + a1 * b0) % Q)
    return out


def poly_add(f, g):
    return [(a + b) % Q for a, b in zip(f, g)]


def inner_product(u, v):
    total = [0] * 256
    for f, g in zip(u, v):
        total = poly_add(total, multiply_ntts(f, g))
    return total


def byte_encode(d, f):
    packed = 0
    for i, x in enumerate(f):
        packed |= x << (d * i)
    return packed.to_bytes(32 * d, "little")


def byte_decode(d, data):
    assert len(data) == 32 * d
    packed = int.from_bytes(data, "little")
    modulus = Q if d == 12 else 1 << d
    return [(packed >> (d * i) & ((1 << d) - 1)) % modulus for i in range(256)]


def compress(d, f):
    return [((x << d) + Q // 2) // Q % (1 << d) for x in f]


def decompress(d, f):
    return [(y * Q + (1 << (d - 1))) >> d for y in f]


def sample_ntt(rho, j, i):
    deck = FlightDeck()
    deck.duplex(rho + bytes([j, i]), TRAILER_MLKEM_XOF)
    out = []
    while len(out) < 256:
        c0, c1, c2 = deck.squeeze(3)
        d1 = c0 + 256 * (c1 % 16)
        d2 = c1 // 16 + 16 * c2
        if d1 < Q:
            out.append(d1)
        if d2 < Q and len(out) < 256:
            out.append(d2)
    return out


def sample_poly_cbd2(data):
    bits = int.from_bytes(data, "little")
    out = []
    for i in range(256):
        nibble = bits >> (4 * i)
        x = (nibble & 1) + (nibble >> 1 & 1)
        y = (nibble >> 2 & 1) + (nibble >> 3 & 1)
        out.append((x - y) % Q)
    return out


def _sample_matrix(rho):
    """In FIPS 203, the column comes before the row in the input of the XOF."""
    return [[sample_ntt(rho, j, i) for j in range(MLKEM_K)] for i in range(MLKEM_K)]


def mlkem_prf(sigma, n):
    return flightdeck(sigma, bytes([n]), TRAILER_MLKEM_PRF, 128)


def mlkem_h(data):
    return flightdeck(b"", data, TRAILER_MLKEM_H, 32)


def mlkem_g(data):
    return flightdeck(b"", data, TRAILER_MLKEM_G, 64)


def mlkem_keygen_internal(d):
    """Returns ek and the encoded K-PKE decryption key."""
    seed = mlkem_g(d + bytes([MLKEM_K]))
    rho, sigma = seed[:32], seed[32:]
    a = _sample_matrix(rho)
    s = [ntt(sample_poly_cbd2(mlkem_prf(sigma, n))) for n in range(MLKEM_K)]
    e = [ntt(sample_poly_cbd2(mlkem_prf(sigma, MLKEM_K + n))) for n in range(MLKEM_K)]
    t = [poly_add(inner_product(a[i], s), e[i]) for i in range(MLKEM_K)]
    ek = b"".join(byte_encode(12, f) for f in t) + rho
    return ek, b"".join(byte_encode(12, f) for f in s)


def kpke_encrypt(ek, m, r):
    t = [byte_decode(12, ek[384 * i:384 * (i + 1)]) for i in range(MLKEM_K)]
    a = _sample_matrix(ek[384 * MLKEM_K:])
    y = [ntt(sample_poly_cbd2(mlkem_prf(r, n))) for n in range(MLKEM_K)]
    e1 = [sample_poly_cbd2(mlkem_prf(r, MLKEM_K + n)) for n in range(MLKEM_K)]
    e2 = sample_poly_cbd2(mlkem_prf(r, 2 * MLKEM_K))
    ct = b""
    for i in range(MLKEM_K):
        column = [a[j][i] for j in range(MLKEM_K)]
        u = poly_add(ntt_inverse(inner_product(column, y)), e1[i])
        ct += byte_encode(MLKEM_DU, compress(MLKEM_DU, u))
    mu = decompress(1, byte_decode(1, m))
    v = poly_add(poly_add(ntt_inverse(inner_product(t, y)), e2), mu)
    return ct + byte_encode(MLKEM_DV, compress(MLKEM_DV, v))


def kpke_decrypt(dk_pke, ct):
    size = 32 * MLKEM_DU
    u = [
        decompress(MLKEM_DU, byte_decode(MLKEM_DU, ct[size * i:size * (i + 1)]))
        for i in range(MLKEM_K)
    ]
    v = decompress(MLKEM_DV, byte_decode(MLKEM_DV, ct[size * MLKEM_K:]))
    s = [byte_decode(12, dk_pke[384 * i:384 * (i + 1)]) for i in range(MLKEM_K)]
    su = ntt_inverse(inner_product(s, [ntt(f) for f in u]))
    return byte_encode(1, compress(1, [(a - b) % Q for a, b in zip(v, su)]))


def mlkem_encaps_internal(ek, m):
    kr = mlkem_g(m + mlkem_h(ek))
    return kpke_encrypt(ek, m, kr[32:]), kr[:32]


def mlkem_decaps_internal(ek, dk_pke, z, ct):
    m = kpke_decrypt(dk_pke, ct)
    kr = mlkem_g(m + mlkem_h(ek))
    if kpke_encrypt(ek, m, kr[32:]) == ct:
        return kr[:32]
    return flightdeck(z, ct, TRAILER_MLKEM_J, 32)


def mlkem_modulus_ok(ek):
    parts = [ek[384 * i:384 * (i + 1)] for i in range(MLKEM_K)]
    return all(byte_encode(12, byte_decode(12, part)) == part for part in parts)


KxKeypair = namedtuple("KxKeypair", "pk sk")
KX_PUBLICKEYBYTES = 1189


def hydro_kx_sk_to_keypair(sk):
    check_suite(sk)
    ek, _ = mlkem_keygen_internal(sk[5:37])
    return KxKeypair(sk[:5] + ek, sk)


def hydro_kx_keygen_deterministic(seed):
    return hydro_kx_sk_to_keypair(_expand_seed(seed, b"kx_kgen_", b"kx_kid__", 64))


def hydro_kx_keygen(rng):
    return hydro_kx_keygen_deterministic(rng.buf(32))


def hydro_kx_set_key_id(kp, key_id):
    return KxKeypair(header(key_id) + kp.pk[5:], header(key_id) + kp.sk[5:])


def hydro_kx_pk_validate(pk):
    require(len(pk) == KX_PUBLICKEYBYTES, "public key length")
    check_suite(pk)
    require(mlkem_modulus_ok(pk[5:]), "modulus check")


def check_keypair(kp):
    require(kp.pk[:5] == kp.sk[:5], "keypair headers differ")
    hydro_kx_pk_validate(kp.pk)


def encaps(rng, ek):
    return mlkem_encaps_internal(ek, rng.buf(32))


def decaps(sk, ct):
    ek, dk_pke = mlkem_keygen_internal(sk[5:37])
    return mlkem_decaps_internal(ek, dk_pke, sk[37:69], ct)


def _kem_session(ss, pk, ctx, ct):
    block = pk[:5] + bytes([MODE_KEM]) + check_ctx(ctx) + mlkem_h(pk) + ct
    return Session(ss, block, True)


def hydro_kem_encaps(rng, ctx, peer_pk):
    hydro_kx_pk_validate(peer_pk)
    ct, ss = encaps(rng, peer_pk[5:])
    return _kem_session(ss, peer_pk, ctx, ct), peer_pk[:5] + ct


def hydro_kem_decaps(packet, ctx, kp):
    require(len(packet) == 1093, "packet length")
    check_keypair(kp)
    require(packet[:5] == kp.pk[:5], "key header mismatch")
    ct = packet[5:]
    return _kem_session(decaps(kp.sk, ct), kp.pk, ctx, ct)


PATTERN_N = 0x01
PATTERN_NK = 0x02
PATTERN_KK = 0x03
PATTERN_XX = 0x04
PATTERN_NN = 0x05


class KxState:
    def __init__(self, hs, eph_sk, step):
        self.hs = hs
        self.eph_sk = eph_sk
        self.step = step
        self.peer_pk_hash = None

    def expect(self, step):
        require(self.step == step, "handshake step out of order")


def _handshake(pattern, ctx, responder_pk=None):
    block = bytes([SUITE_ID, MODE_KX, pattern]) + check_ctx(ctx)
    hs = Session(b"", block, False)
    if responder_pk is not None:
        hydro_session_absorb(hs, mlkem_h(responder_pk))
    return hs


def _rekey(hs, is_keyed):
    okm = hydro_session_squeeze(hs, 64)
    hs.deck = Session(okm[:32], okm[32:], is_keyed).deck
    hs.is_keyed = is_keyed


def mix_psk(hs, psk):
    if psk is None:
        hydro_session_absorb(hs, bytes(38))
    else:
        check_suite(psk)
        hydro_session_absorb(hs, b"\x01" + psk)
    _rekey(hs, psk is not None)


def mix_kem(hs, pk_digest, ct, ss):
    hydro_session_absorb(hs, pk_digest)
    hydro_session_absorb(hs, ct)
    hydro_session_absorb(hs, ss)
    _rekey(hs, True)


def emit_tag(hs):
    return hs.deck.duplex(b"", TRAILER_AD_ONLY, TAG_LEN)


def check_tag(hs, tag):
    require(emit_tag(hs) == tag, "handshake tag")


def hydro_kx_n_1(rng, ctx, psk, peer_static_pk):
    hydro_kx_pk_validate(peer_static_pk)
    hs = _handshake(PATTERN_N, ctx, peer_static_pk)
    hydro_session_absorb(hs, peer_static_pk[:5])
    mix_psk(hs, psk)
    ct, ss = encaps(rng, peer_static_pk[5:])
    mix_kem(hs, mlkem_h(peer_static_pk), ct, ss)
    packet1 = peer_static_pk[:5] + ct + emit_tag(hs)
    return hydro_session_split(hs, ROLE_INITIATOR).tx, packet1


def hydro_kx_n_2(packet1, ctx, psk, static_kp):
    require(len(packet1) == 1093 + TAG_LEN, "packet length")
    check_keypair(static_kp)
    require(packet1[:5] == static_kp.pk[:5], "key header mismatch")
    hs = _handshake(PATTERN_N, ctx, static_kp.pk)
    hydro_session_absorb(hs, packet1[:5])
    mix_psk(hs, psk)
    ct = packet1[5:1093]
    mix_kem(hs, mlkem_h(static_kp.pk), ct, decaps(static_kp.sk, ct))
    check_tag(hs, packet1[1093:])
    return hydro_session_split(hs, ROLE_RESPONDER).rx


def hydro_kx_nk_1(rng, ctx, psk, peer_static_pk):
    hydro_kx_pk_validate(peer_static_pk)
    hs = _handshake(PATTERN_NK, ctx, peer_static_pk)
    hydro_session_absorb(hs, peer_static_pk[:5])
    mix_psk(hs, psk)
    ct, ss = encaps(rng, peer_static_pk[5:])
    mix_kem(hs, mlkem_h(peer_static_pk), ct, ss)
    e_i = hydro_kx_keygen(rng)
    packet1 = peer_static_pk[:5] + ct + hydro_session_encrypt(hs, e_i.pk[5:], b"")
    return KxState(hs, e_i.sk, 0x11), packet1


def hydro_kx_nk_2(rng, packet1, ctx, psk, static_kp):
    require(len(packet1) == 2277 + TAG_LEN, "packet length")
    check_keypair(static_kp)
    require(packet1[:5] == static_kp.pk[:5], "key header mismatch")
    hs = _handshake(PATTERN_NK, ctx, static_kp.pk)
    hydro_session_absorb(hs, packet1[:5])
    mix_psk(hs, psk)
    ct = packet1[5:1093]
    mix_kem(hs, mlkem_h(static_kp.pk), ct, decaps(static_kp.sk, ct))
    e_i_ek = hydro_session_decrypt(hs, packet1[1093:], b"")
    require(mlkem_modulus_ok(e_i_ek), "modulus check")
    ct_ei, ss_ei = encaps(rng, e_i_ek)
    mix_kem(hs, mlkem_h(e_i_ek), ct_ei, ss_ei)
    packet2 = ct_ei + emit_tag(hs)
    return hydro_session_split_pending(hs, ROLE_RESPONDER), packet2


def _receive_ct_ei(state, ct_ei):
    """Works on a copy, because a rejected Packet 2 must not change the state."""
    e_i = hydro_kx_sk_to_keypair(state.eph_sk)
    hs = copy.deepcopy(state.hs)
    mix_kem(hs, mlkem_h(e_i.pk[5:]), ct_ei, decaps(e_i.sk, ct_ei))
    return hs


def _nk_3(state, packet2, step):
    """NK and NN end with the same Packet 2."""
    state.expect(step)
    require(len(packet2) == 1088 + TAG_LEN, "packet length")
    hs = _receive_ct_ei(state, packet2[:1088])
    check_tag(hs, packet2[1088:])
    state.step = 0
    return hydro_session_split(hs, ROLE_INITIATOR)


def hydro_kx_nk_3(state, packet2):
    return _nk_3(state, packet2, 0x11)


def hydro_kx_kk_1(rng, ctx, peer_static_pk, static_kp):
    hydro_kx_pk_validate(peer_static_pk)
    check_keypair(static_kp)
    hs = _handshake(PATTERN_KK, ctx, peer_static_pk)
    hydro_session_absorb(hs, peer_static_pk[:5])
    ct, ss = encaps(rng, peer_static_pk[5:])
    mix_kem(hs, mlkem_h(peer_static_pk), ct, ss)
    e_i = hydro_kx_keygen(rng)
    payload = static_kp.pk[1:5] + e_i.pk[5:]
    packet1 = peer_static_pk[:5] + ct + hydro_session_encrypt(hs, payload, b"")
    hydro_session_absorb(hs, mlkem_h(static_kp.pk))
    return KxState(hs, e_i.sk, 0x21), packet1


def _kk_2(rng, packet1, ctx, static_kp, resolve):
    require(len(packet1) == 2281 + TAG_LEN, "packet length")
    check_keypair(static_kp)
    require(packet1[:5] == static_kp.pk[:5], "key header mismatch")
    hs = _handshake(PATTERN_KK, ctx, static_kp.pk)
    hydro_session_absorb(hs, packet1[:5])
    ct = packet1[5:1093]
    mix_kem(hs, mlkem_h(static_kp.pk), ct, decaps(static_kp.sk, ct))
    payload = hydro_session_decrypt(hs, packet1[1093:], b"")
    s_i_key_id, e_i_ek = int.from_bytes(payload[:4], "little"), payload[4:]
    require(mlkem_modulus_ok(e_i_ek), "modulus check")
    target_pk, peer_found, peer_index = resolve(s_i_key_id)
    hydro_session_absorb(hs, mlkem_h(target_pk))
    ct_ei, ss_ei = encaps(rng, e_i_ek)
    mix_kem(hs, mlkem_h(e_i_ek), ct_ei, ss_ei)
    ct_si, ss_si = encaps(rng, target_pk[5:])
    mix_kem(hs, mlkem_h(target_pk), ct_si, ss_si)
    packet2 = ct_ei + ct_si + emit_tag(hs)
    pair = hydro_session_split(hs, ROLE_RESPONDER)
    return SessionPending(pair, peer_found, peer_index), packet2


def hydro_kx_kk_2(rng, packet1, ctx, peer_static_pk, static_kp):
    def resolve(s_i_key_id):
        hydro_kx_pk_validate(peer_static_pk)
        require(hydro_header_key_id(peer_static_pk) == s_i_key_id, "unexpected peer")
        return peer_static_pk, True, 0

    return _kk_2(rng, packet1, ctx, static_kp, resolve)


def hydro_kx_kk_2_keyring(rng, packet1, ctx, peer_pks, static_kp):
    """An unknown peer gets an answer too, made with a key that nobody has."""

    def resolve(s_i_key_id):
        dummy_kp = hydro_kx_set_key_id(hydro_kx_keygen(rng), s_i_key_id)
        for index, pk in enumerate(peer_pks):
            if s_i_key_id != 0 and pk[:5] == header(s_i_key_id):
                if mlkem_modulus_ok(pk[5:]):
                    return pk, True, index
                break
        return dummy_kp.pk, False, 0

    return _kk_2(rng, packet1, ctx, static_kp, resolve)


def hydro_kx_kk_3(state, packet2, static_kp):
    state.expect(0x21)
    require(len(packet2) == 2176 + TAG_LEN, "packet length")
    check_keypair(static_kp)
    hs = _receive_ct_ei(state, packet2[:1088])
    ct_si = packet2[1088:2176]
    mix_kem(hs, mlkem_h(static_kp.pk), ct_si, decaps(static_kp.sk, ct_si))
    check_tag(hs, packet2[2176:])
    state.step = 0
    return hydro_session_split(hs, ROLE_INITIATOR)


def hydro_kx_xx_1(rng, ctx, psk):
    hs = _handshake(PATTERN_XX, ctx)
    packet_header = header(KEY_ID_ANONYMOUS) if psk is None else psk[:5]
    hydro_session_absorb(hs, packet_header)
    mix_psk(hs, psk)
    e_i = hydro_kx_keygen(rng)
    hydro_session_absorb(hs, e_i.pk[5:])
    packet1 = packet_header + e_i.pk[5:] + emit_tag(hs)
    return KxState(hs, e_i.sk, 0x31), packet1


def hydro_kx_xx_2(rng, packet1, ctx, psk, static_kp):
    require(len(packet1) == 1189 + TAG_LEN, "packet length")
    check_keypair(static_kp)
    require(packet1[:5] == (header(KEY_ID_ANONYMOUS) if psk is None else psk[:5]), "PSK header")
    e_i_ek = packet1[5:1189]
    require(mlkem_modulus_ok(e_i_ek), "modulus check")
    hs = _handshake(PATTERN_XX, ctx)
    hydro_session_absorb(hs, packet1[:5])
    mix_psk(hs, psk)
    hydro_session_absorb(hs, e_i_ek)
    check_tag(hs, packet1[1189:])
    ct_ei, ss_ei = encaps(rng, e_i_ek)
    mix_kem(hs, mlkem_h(e_i_ek), ct_ei, ss_ei)
    packet2 = ct_ei + hydro_session_encrypt(hs, static_kp.pk, b"")
    return KxState(hs, None, 0x34), packet2


def hydro_kx_xx_3a(state, packet2):
    state.expect(0x31)
    require(len(packet2) == 2277 + TAG_LEN, "packet length")
    hs = _receive_ct_ei(state, packet2[:1088])
    peer_pk = hydro_session_decrypt(hs, packet2[1088:], b"")
    hydro_kx_pk_validate(peer_pk)
    state.hs = hs
    state.peer_pk_hash = mlkem_h(peer_pk)
    state.step = 0x32
    return peer_pk


def hydro_kx_xx_3b(rng, state, peer_pk, static_kp):
    state.expect(0x32)
    require(mlkem_h(peer_pk) == state.peer_pk_hash, "peer key changed")
    check_keypair(static_kp)
    ct_sr, ss_sr = encaps(rng, peer_pk[5:])
    mix_kem(state.hs, mlkem_h(peer_pk), ct_sr, ss_sr)
    packet3 = ct_sr + hydro_session_encrypt(state.hs, static_kp.pk, b"")
    state.step = 0x33
    return packet3


def hydro_kx_xx_4(rng, state, packet3, static_kp):
    state.expect(0x34)
    require(len(packet3) == 2277 + TAG_LEN, "packet length")
    check_keypair(static_kp)
    hs, ct_sr = state.hs, packet3[:1088]
    mix_kem(hs, mlkem_h(static_kp.pk), ct_sr, decaps(static_kp.sk, ct_sr))
    peer_pk = hydro_session_decrypt(hs, packet3[1088:], b"")
    hydro_kx_pk_validate(peer_pk)
    ct_si, ss_si = encaps(rng, peer_pk[5:])
    mix_kem(hs, mlkem_h(peer_pk), ct_si, ss_si)
    packet4 = ct_si + emit_tag(hs)
    state.step = 0
    return hydro_session_split_pending(hs, ROLE_RESPONDER), packet4, peer_pk


def hydro_kx_xx_5(state, packet4, static_kp):
    state.expect(0x33)
    require(len(packet4) == 1088 + TAG_LEN, "packet length")
    check_keypair(static_kp)
    hs, ct_si = state.hs, packet4[:1088]
    mix_kem(hs, mlkem_h(static_kp.pk), ct_si, decaps(static_kp.sk, ct_si))
    check_tag(hs, packet4[1088:])
    state.step = 0
    return hydro_session_split(hs, ROLE_INITIATOR)


def hydro_kx_nn_1(rng, ctx, psk):
    """Packet 1 has the layout of the one of XX, and Packet 2 of the one of NK."""
    require(psk is not None, "NN needs a psk")
    hs = _handshake(PATTERN_NN, ctx)
    hydro_session_absorb(hs, psk[:5])
    mix_psk(hs, psk)
    e_i = hydro_kx_keygen(rng)
    hydro_session_absorb(hs, e_i.pk[5:])
    packet1 = psk[:5] + e_i.pk[5:] + emit_tag(hs)
    return KxState(hs, e_i.sk, 0x41), packet1


def hydro_kx_nn_2(rng, packet1, ctx, psk):
    require(len(packet1) == 1189 + TAG_LEN, "packet length")
    require(psk is not None, "NN needs a psk")
    require(packet1[:5] == psk[:5], "PSK header")
    e_i_ek = packet1[5:1189]
    require(mlkem_modulus_ok(e_i_ek), "modulus check")
    hs = _handshake(PATTERN_NN, ctx)
    hydro_session_absorb(hs, packet1[:5])
    mix_psk(hs, psk)
    hydro_session_absorb(hs, e_i_ek)
    check_tag(hs, packet1[1189:])
    ct_ei, ss_ei = encaps(rng, e_i_ek)
    mix_kem(hs, mlkem_h(e_i_ek), ct_ei, ss_ei)
    packet2 = ct_ei + emit_tag(hs)
    return hydro_session_split_pending(hs, ROLE_RESPONDER), packet2


def hydro_kx_nn_3(state, packet2):
    return _nk_3(state, packet2, 0x41)


UOV_V = 96
UOV_O = 64
UOV_BLOCK = 32
UOV_BLOCK_BITS = 8 * UOV_BLOCK
UOV_P1_BYTES = UOV_V * (UOV_V + 1) // 2 * UOV_BLOCK
UOV_P2_BYTES = UOV_V * UOV_O * UOV_BLOCK
UOV_O_BYTES = UOV_V // 2 * UOV_O


@functools.lru_cache(maxsize=None)
def _nibble_ones(nbytes):
    return int.from_bytes(b"\x11" * nbytes, "little")


def gf16_double(x, ones):
    """Multiplies every nibble by 2, in the field where x^4 = x + 1."""
    carry = x >> 3 & ones
    return (x & 7 * ones) << 1 ^ carry ^ carry << 1


def gf16_scale(x, a, ones):
    out = 0
    while a:
        if a & 1:
            out ^= x
        x = gf16_double(x, ones)
        a >>= 1
    return out


BLOCK_ONES = _nibble_ones(UOV_BLOCK)
ROW_ONES = _nibble_ones(UOV_BLOCK * UOV_O)


def unpack_nibbles(data):
    return [n for byte in data for n in (byte & 15, byte >> 4)]


def pack_nibbles(elements):
    return bytes(elements[i] | elements[i + 1] << 4 for i in range(0, len(elements), 2))


def _blocks(data):
    return [
        int.from_bytes(data[i:i + UOV_BLOCK], "little")
        for i in range(0, len(data), UOV_BLOCK)
    ]


def _triangular(data, n):
    """The rows of an upper triangle: the block at row r and column c is rows[r][c - r]."""
    blocks = _blocks(data)
    rows = []
    pos = 0
    for r in range(n):
        rows.append(blocks[pos:pos + n - r])
        pos += n - r
    return rows


def _rectangular(data):
    """Each row of 64 blocks becomes one integer, with block 0 in the low bits."""
    size = UOV_BLOCK * UOV_O
    return [int.from_bytes(data[i:i + size], "little") for i in range(0, len(data), size)]


def _row_blocks(row):
    return _blocks(row.to_bytes(UOV_BLOCK * UOV_O, "little"))


def _row_selectors(o):
    """Block j of selectors[r][b] is bit b of O[r][j].

    Multiplying a block by a selector copies it to every column where that bit is set.
    This way, one product of integers handles a whole row of O.
    """
    columns = [unpack_nibbles(o[48 * j:48 * (j + 1)]) for j in range(UOV_O)]
    return [
        [
            sum((columns[j][r] >> b & 1) << (UOV_BLOCK_BITS * j) for j in range(UOV_O))
            for b in range(4)
        ]
        for r in range(UOV_V)
    ]


def _times_o(terms, selectors):
    """The sum of block * O[c] for all the (c, block) pairs."""
    acc = [0, 0, 0, 0]
    for c, block in terms:
        for b in range(4):
            acc[b] ^= block * selectors[c][b]
    out = 0
    for part in reversed(acc):
        out = gf16_double(out, ROW_ONES) ^ part
    return out


def uov_compute_p3(o, p1, p2):
    """P3 = UT(O^T (P1 O + P2))"""
    selectors = _row_selectors(o)
    m_rows = [0] * UOV_O
    for r in range(UOV_V):
        t = p2[r] ^ _times_o(((r + k, block) for k, block in enumerate(p1[r])), selectors)
        for i in range(UOV_O):
            m_rows[i] ^= gf16_scale(t, o[48 * i + r // 2] >> 4 * (r % 2) & 15, ROW_ONES)
    m = [_row_blocks(row) for row in m_rows]
    out = []
    for r in range(UOV_O):
        out.append(m[r][r])
        out.extend(m[r][c] ^ m[c][r] for c in range(r + 1, UOV_O))
    return b"".join(block.to_bytes(UOV_BLOCK, "little") for block in out)


def uov_compute_s(o, p1, p2):
    """S = (P1 + P1^T) O + P2, where the diagonal of P1 cancels out."""
    selectors = _row_selectors(o)
    rows = []
    for r in range(UOV_V):
        terms = [(c, p1[c][r - c]) for c in range(r)]
        terms += [(r + k, block) for k, block in enumerate(p1[r]) if k > 0]
        rows.append(p2[r] ^ _times_o(terms, selectors))
    return rows


def _combine(blocks, scalars):
    out = 0
    for block, scalar in zip(blocks, scalars):
        out ^= gf16_scale(block, scalar, BLOCK_ONES)
    return out


def _quadratic(triangle, x):
    """x^T P x, for a triangular P"""
    out = 0
    for r, row in enumerate(triangle):
        out ^= gf16_scale(_combine(row, x[r:]), x[r], BLOCK_ONES)
    return out


def uov_public_map(p1, p2, p3, w):
    wv, wo = w[:UOV_V], w[UOV_V:]
    out = _quadratic(p1, wv) ^ _quadratic(p3, wo)
    for r in range(UOV_V):
        out ^= gf16_scale(_combine(_row_blocks(p2[r]), wo), wv[r], BLOCK_ONES)
    return out.to_bytes(UOV_BLOCK, "little")


def _solve(columns, rhs):
    """Solves L x = rhs, where `columns` are the columns of L."""
    n = UOV_O
    ones = _nibble_ones((n + 2) // 2)
    column_elements = [unpack_nibbles(c.to_bytes(UOV_BLOCK, "little")) for c in columns]
    column_elements.append(unpack_nibbles(rhs.to_bytes(UOV_BLOCK, "little")))
    rows = [sum(column_elements[j][i] << 4 * j for j in range(n + 1)) for i in range(n)]
    for j in range(n):
        pivot = next((i for i in range(j, n) if rows[i] >> 4 * j & 15), None)
        if pivot is None:
            return None
        rows[j], rows[pivot] = rows[pivot], rows[j]
        diagonal = rows[j] >> 4 * j & 15
        inverse = next(a for a in range(1, 16) if gf16_scale(diagonal, a, 1) == 1)
        rows[j] = gf16_scale(rows[j], inverse, ones)
        for i in range(n):
            if i != j:
                rows[i] ^= gf16_scale(rows[j], rows[i] >> 4 * j & 15, ones)
    return [row >> 4 * n & 15 for row in rows]


def uov_solve(o, p1, s, v, y):
    """Finds w such that P(w) = y with these vinegars, or returns None if they don't work."""
    row = 0
    for r in range(UOV_V):
        row ^= gf16_scale(s[r], v[r], ROW_ONES)
    rhs = int.from_bytes(y, "little") ^ _quadratic(p1, v)
    x = _solve(_row_blocks(row), rhs)
    if x is None:
        return None
    ox = 0
    for j in range(UOV_O):
        column = int.from_bytes(o[48 * j:48 * (j + 1)], "little")
        ox ^= gf16_scale(column, x[j], _nibble_ones(48))
    wv = xor_bytes(ox.to_bytes(48, "little"), pack_nibbles(v))
    return wv + pack_nibbles(x)


SignKeypair = namedtuple("SignKeypair", "pk sk")
SignPkExpanded = namedtuple("SignPkExpanded", "header pk_digest p123")
SignSkExpanded = namedtuple("SignSkExpanded", "header sk_seed pk_digest o_p1_s")


def uov_expand_sk_seed(sk_seed):
    """Returns pk_seed and O."""
    out = flightdeck(
        sk_seed, bytes([SUITE_ID]) + b"uov_skex", TRAILER_EMPTY, 32 + UOV_O_BYTES
    )
    return out[:32], out[32:]


@functools.lru_cache(maxsize=4)
def uov_expand_p12(pk_seed):
    return flightdeck(
        pk_seed, bytes([SUITE_ID]) + b"uov_p12_", TRAILER_EMPTY, UOV_P1_BYTES + UOV_P2_BYTES
    )


@functools.lru_cache(maxsize=4)
def _parsed_p12(p12):
    return _triangular(p12[:UOV_P1_BYTES], UOV_V), _rectangular(p12[UOV_P1_BYTES:])


def uov_pk_digest(pk):
    """Without the key_id, so that the secret key is still valid after a change of key_id."""
    deck = FlightDeck()
    deck.duplex(b"uov_pkd_", TRAILER_EMPTY)
    return deck.duplex(pk[:1] + pk[5:], TRAILER_EMPTY, 32)


@functools.lru_cache(maxsize=4)
def _uov_public_key(sk_seed):
    pk_seed, o = uov_expand_sk_seed(sk_seed)
    p1, p2 = _parsed_p12(uov_expand_p12(pk_seed))
    return pk_seed + uov_compute_p3(o, p1, p2)


def hydro_sign_keygen_deterministic(seed):
    sk = _expand_seed(seed, b"sig_kgen", b"sig_kid_", 32)
    pk = sk[:5] + _uov_public_key(sk[5:])
    return SignKeypair(pk, sk + uov_pk_digest(pk))


def hydro_sign_set_key_id(kp, key_id):
    return SignKeypair(header(key_id) + kp.pk[5:], header(key_id) + kp.sk[5:])


def hydro_sign_expand_pk(pk):
    check_suite(pk)
    return SignPkExpanded(pk[:5], uov_pk_digest(pk), uov_expand_p12(pk[5:37]) + pk[37:])


@functools.lru_cache(maxsize=4)
def hydro_sign_expand_sk(sk):
    check_suite(sk)
    pk = sk[:5] + _uov_public_key(sk[5:37])
    require(uov_pk_digest(pk) == sk[37:69], "pk_digest mismatch")
    pk_seed, o = uov_expand_sk_seed(sk[5:37])
    p12 = uov_expand_p12(pk_seed)
    s = uov_compute_s(o, *_parsed_p12(p12))
    s_bytes = b"".join(row.to_bytes(UOV_BLOCK * UOV_O, "little") for row in s)
    return SignSkExpanded(sk[:5], sk[5:37], sk[37:69], o + p12[:UOV_P1_BYTES] + s_bytes)


def uov_target(hdr, pk_digest, msg_digest, salt):
    data = hdr + b"uov_y___" + pk_digest + msg_digest + salt
    return flightdeck(b"", data, TRAILER_EMPTY, 32)


def hydro_sign_create(rng, m, ctx, sk):
    """Also returns the counter of the vinegars that worked."""
    hdr, sk_seed, pk_digest, o_p1_s = hydro_sign_expand_sk(sk)
    o = o_p1_s[:UOV_O_BYTES]
    p1 = _triangular(o_p1_s[UOV_O_BYTES:UOV_O_BYTES + UOV_P1_BYTES], UOV_V)
    s = _rectangular(o_p1_s[UOV_O_BYTES + UOV_P1_BYTES:])
    msg_digest = hydro_hash_hash(m, ctx, None, 64)
    rnd = rng.buf(16)
    salt = flightdeck(
        sk_seed, hdr + b"uov_salt" + rnd + pk_digest + msg_digest, TRAILER_EMPTY, 16
    )
    y = uov_target(hdr, pk_digest, msg_digest, salt)
    for ctr_byte in range(256):
        data = hdr + b"uov_vin_" + pk_digest + msg_digest + salt + bytes([ctr_byte])
        v = unpack_nibbles(flightdeck(sk_seed, data, TRAILER_EMPTY, 48))
        w = uov_solve(o, p1, s, v, y)
        if w is not None:
            return hdr + w + salt, ctr_byte
    raise HydroError("no invertible system in 256 attempts")


def hydro_sign_verify(csig, m, ctx, pk):
    require(len(csig) == 101, "signature length")
    exp_pk = hydro_sign_expand_pk(pk)
    require(csig[:5] == exp_pk.header, "key header mismatch")
    p12_bytes = UOV_P1_BYTES + UOV_P2_BYTES
    p1, p2 = _parsed_p12(exp_pk.p123[:p12_bytes])
    p3 = _triangular(exp_pk.p123[p12_bytes:], UOV_O)
    msg_digest = hydro_hash_hash(m, ctx, None, 64)
    y = uov_target(csig[:5], exp_pk.pk_digest, msg_digest, csig[85:])
    require(uov_public_map(p1, p2, p3, unpack_nibbles(csig[5:85])) == y, "bad signature")


PWHASH_CTX = b"hydro_pw"


def pwhash_chain(c, salt, domain, start, end):
    for i in range(start, end):
        data = le64(i) + salt + domain + bytes(104) + c
        c = struct.pack("<8Q", *keccak_p(struct.unpack("<25Q", data))[17:25])
    return c


def prf_k(key, label, out_len):
    return flightdeck(key, label, TRAILER_EMPTY, out_len)


def _pwhash_start(init_block, passwd):
    deck = FlightDeck()
    deck.duplex(init_block, TRAILER_EMPTY)
    return deck.duplex(passwd, TRAILER_EMPTY, 64)


def _pwhash_deterministic_chain(passwd, ctx, master_key, salt, opslimit):
    require(opslimit >= 1, "opslimit")
    if master_key is None:
        mk_block = bytes(38)
    else:
        check_suite(master_key)
        mk_block = b"\x01" + master_key
    init_block = bytes([SUITE_ID]) + b"pwh_det_" + mk_block + check_ctx(ctx) + salt
    return pwhash_chain(_pwhash_start(init_block, passwd), salt, b"pwh_detc", 0, opslimit)


def hydro_pwhash_deterministic(passwd, ctx, master_key, salt, opslimit):
    c = _pwhash_deterministic_chain(passwd, ctx, master_key, salt, opslimit)
    secret = prf_k(c, b"pwh_dkey", 32)
    return header(nonzero_key_id(prf_k(c, b"pwh_dkid", 4))) + secret


def hydro_pwhash_deterministic_bytes(out_len, passwd, ctx, master_key, salt, opslimit):
    c = _pwhash_deterministic_chain(passwd, ctx, master_key, salt, opslimit)
    return prf_k(c, b"pwh_draw", out_len)


PwhashParams = namedtuple("PwhashParams", "opslimit_base opslimit_curr salt proof wrapped")


def _pwhash_base(passwd, salt, opslimit_base):
    c = _pwhash_start(bytes([SUITE_ID]) + b"pwh_init" + salt, passwd)
    return pwhash_chain(c, salt, b"pwh_base", 0, opslimit_base)


def _pwhash_wrap(proof, mask):
    return xor_bytes(mask, prf_k(proof, b"pwh_wrap", 32))


def _pwhash_seal(rng, p, master_key):
    params = bytes(3) + le64(p.opslimit_base) + le64(p.opslimit_curr)
    params += p.salt + p.proof + p.wrapped
    return hydro_secretbox_encrypt(rng, params, 0, PWHASH_CTX, master_key)


def _pwhash_open(stored, master_key):
    require(len(stored) == 160 + TAG_LEN, "stored length")
    params = hydro_secretbox_decrypt(stored, 0, PWHASH_CTX, master_key)
    base = int.from_bytes(params[3:11], "little")
    curr = int.from_bytes(params[11:19], "little")
    require(params[:3] == bytes(3) and 1 <= base <= curr, "malformed record")
    return PwhashParams(base, curr, params[19:35], params[35:99], params[99:131])


def _pwhash_static_key(h_base, random_mask, ctx):
    final_root = xor_bytes(prf_k(h_base, b"pwh_skey", 32), random_mask)
    secret = prf_k(final_root, b"pwh_ssec" + check_ctx(ctx), 32)
    return header(nonzero_key_id(prf_k(final_root, b"pwh_skid" + ctx, 4))) + secret


def hydro_pwhash_create(rng, passwd, ctx, master_key, opslimit):
    require(opslimit >= 1, "opslimit")
    check_suite(master_key)
    salt = rng.buf(16)
    random_mask = rng.buf(32)
    h_base = _pwhash_base(passwd, salt, opslimit)
    proof = prf_k(h_base, b"pwh_vrfy", 64)
    wrapped = _pwhash_wrap(proof, random_mask)
    stored = _pwhash_seal(
        rng, PwhashParams(opslimit, opslimit, salt, proof, wrapped), master_key
    )
    return stored, None if ctx is None else _pwhash_static_key(h_base, random_mask, ctx)


def hydro_pwhash_verify(stored, passwd, master_key, opslimit_max):
    """Returns what hydro_pwhash_derive_static_key needs."""
    require(opslimit_max >= 1, "opslimit_max")
    p = _pwhash_open(stored, master_key)
    require(p.opslimit_curr <= opslimit_max, "record above opslimit_max")
    h_base = _pwhash_base(passwd, p.salt, p.opslimit_base)
    proof = prf_k(h_base, b"pwh_vrfy", 64)
    proof = pwhash_chain(proof, p.salt, b"pwh_upgr", p.opslimit_base, p.opslimit_curr)
    require(proof == p.proof, "wrong password")
    return p, h_base


def hydro_pwhash_derive_static_key(stored, passwd, ctx, master_key, opslimit_max):
    p, h_base = hydro_pwhash_verify(stored, passwd, master_key, opslimit_max)
    return _pwhash_static_key(h_base, _pwhash_wrap(p.proof, p.wrapped), ctx)


def hydro_pwhash_reencrypt(rng, stored, master_key, new_master_key):
    p = _pwhash_open(stored, master_key)
    return _pwhash_seal(rng, p, new_master_key)


def hydro_pwhash_upgrade(rng, stored, master_key, opslimit_new):
    require(opslimit_new >= 1, "opslimit_new")
    p = _pwhash_open(stored, master_key)
    require(p.opslimit_curr <= opslimit_new, "downgrade")
    random_mask = _pwhash_wrap(p.proof, p.wrapped)
    proof = pwhash_chain(p.proof, p.salt, b"pwh_upgr", p.opslimit_curr, opslimit_new)
    p = PwhashParams(
        p.opslimit_base, opslimit_new, p.salt, proof, _pwhash_wrap(proof, random_mask)
    )
    return _pwhash_seal(rng, p, master_key)


PwhashInfo = namedtuple(
    "PwhashInfo",
    "opslimit_base opslimit_curr effective_opslimit master_key_index needs_rebase",
)


def hydro_pwhash_inspect(stored, master_keys, target_opslimit):
    require(target_opslimit >= 1, "target_opslimit")

    def attempt(index):
        return index, _pwhash_open(stored, master_keys[index])

    index, p = try_keys(range(len(master_keys)), attempt)
    effective = max(p.opslimit_curr, target_opslimit)
    return PwhashInfo(
        p.opslimit_base, p.opslimit_curr, effective, index, p.opslimit_base < effective
    )
