"""Reference model of libhydrogen v2.

The tag length, and so the suite, comes from the HYDRO_TAGBYTES environment variable: 32 by default, or 8, 16 or 24.

It was written without looking at the C code, so that each can be used to check the other.
It is slow, it is not constant-time, and it never wipes anything: don't use it to protect real data.

Functions have the names of the C API.
They return their outputs, raise HydroError instead of returning -1, and take a Drbg first if they need randomness.
"""

import copy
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
    c = deck_bo_encrypt(_marked_deck(session, b"", TRAILER_FINAL), m, ad)
    session.deck = None
    return c


def hydro_session_decrypt_final(session, c, ad):
    m = deck_bo_decrypt(_marked_deck(session, b"", TRAILER_FINAL), c, ad)
    session.deck = None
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
    material = session.deck.duplex(b"", TRAILER_SPLIT, 96)
    session.deck = None
    i2r = Session(material[32:64], bytes([SUITE_ID, MODE_SPLIT_I2R]), True)
    r2i = Session(material[64:], bytes([SUITE_ID, MODE_SPLIT_R2I]), True)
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
