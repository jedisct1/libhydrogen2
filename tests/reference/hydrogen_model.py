"""Reference model of libhydrogen v2.

The tag length, and so the suite, comes from the HYDRO_TAGBYTES environment variable: 32 by default, or 8, 16 or 24.

It was written without looking at the C code, so that each can be used to check the other.
It is slow, it is not constant-time, and it never wipes anything: don't use it to protect real data.

Functions have the names of the C API.
They return their outputs, raise HydroError instead of returning -1, and take a Drbg first if they need randomness.
"""

import os
import struct

TAG_LEN = int(os.environ.get("HYDRO_TAGBYTES", "32"))
SUITE_ID = {32: 0x01, 24: 0x02, 16: 0x03, 8: 0x04}[TAG_LEN]
UINT64_MAX = (1 << 64) - 1


class HydroError(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise HydroError(reason)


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

TRAILER_AD_ONLY = 0b100
TRAILER_AD = 0b101
TRAILER_TAG = 0b1101
TRAILER_MESSAGE = 0b1110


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
