"""Writes tests/vectors/suiteNN.h from the reference model, for the suite of HYDRO_TAGBYTES."""

import copy
import functools
import hashlib
import pathlib
import struct

import hydrogen_model as h
from hydrogen_model import ROLE_INITIATOR, ROLE_RESPONDER, UINT64_MAX

DIGEST_CTX = b"vectors_"
T = h.TAG_LEN
SUITE = "suite%02x" % h.SUITE_ID
MAX_INLINE_BYTES = 4096


def pattern(n):
    return bytes((i * 7 + (i >> 8)) & 0xFF for i in range(n))


def adpat(n):
    return bytes((i * 13 + 5 + (i >> 8)) & 0xFF for i in range(n))


def seed32(first):
    return bytes((first + i) & 0xFF for i in range(32))


def flip(data, index):
    return data[:index] + bytes([data[index] ^ 1]) + data[index + 1:]


def rejected(function, *args):
    try:
        function(*args)
    except h.HydroError:
        return True
    return False


class Scenario:
    def __init__(self, name):
        self.name = name
        self.fields = []

    def _add(self, name, value):
        assert name not in dict(self.fields), name
        self.fields.append((name, value))

    def num(self, name, value):
        self._add(name, int(value))

    def hex(self, name, value):
        assert 0 < len(value) <= MAX_INLINE_BYTES, (name, len(value))
        self._add(name, bytes(value))
        return value

    def out(self, name, value):
        if len(value) > MAX_INLINE_BYTES:
            self.hex(name + "_digest", h.hydro_hash_hash(value, DIGEST_CTX))
        else:
            self.hex(name, value)
        return value

    def frame(self, name, value):
        """The tag of a large frame is listed too, to tell if a mismatch comes from there."""
        self.out(name, value)
        if len(value) > MAX_INLINE_BYTES:
            self.hex(name + "_tag", value[-T:])
        return value

    def drbg(self, first):
        return h.Drbg(self.hex("drbg_seed", seed32(first)))


SCENARIOS = {}


def scenario(function):
    SCENARIOS[function.__name__] = function
    return function


def scenario_with_psk(function):
    """Runs the scenario without a PSK, and then with one."""
    SCENARIOS[function.__name__] = functools.partial(function, with_psk=False)
    SCENARIOS[function.__name__ + "_psk"] = functools.partial(function, with_psk=True)
    return function


@scenario
def keygen_deterministic(s):
    for name, seed in (("a", seed32(0)), ("b", b"\xff" * 32)):
        s.hex("seed_" + name, seed)
        s.hex("key_" + name, h.hydro_keygen_deterministic(seed))


@scenario
def keygen_random(s):
    rng = s.drbg(0x10)
    s.hex("key", h.hydro_keygen(rng))


@scenario
def session_deterministic(s):
    st = h.hydro_session_init_deterministic(b"det_sess")
    s.hex("out0", h.hydro_session_squeeze(st, 200))
    h.hydro_session_absorb(st, pattern(10))
    s.hex("out1", h.hydro_session_squeeze(st, 40))
    h.hydro_session_ratchet(st)
    s.hex("out2", h.hydro_session_squeeze(st, 40))
    assert rejected(h.hydro_session_encrypt, st, b"x", b"")


@scenario
def session_key_only(s):
    key = s.hex("key", h.hydro_keygen_deterministic(seed32(0x20)))
    st = h.hydro_session_init_key(b"key_only", key)
    s.hex("out0", h.hydro_session_squeeze(st, 32))
    s.hex("c", h.hydro_session_encrypt(st, pattern(33), adpat(7)))
    s.hex("out1", h.hydro_session_squeeze(st, 32))


@scenario
def session_auto_nonce(s):
    rng = s.drbg(0x30)
    key = s.hex("key", h.hydro_keygen_deterministic(seed32(0x31)))
    other_key = s.hex("other_key", key[:5] + h.hydro_keygen_deterministic(seed32(0x32))[5:])
    tx, hdr = h.hydro_session_init(rng, b"auto_non", key)
    s.hex("header", hdr)
    s.hex("out0", h.hydro_session_squeeze(tx, 32))
    c = s.hex("c", h.hydro_session_encrypt(tx, pattern(33), adpat(7)))
    for rx in (
        h.hydro_session_open(hdr, b"auto_non", key),
        h.hydro_session_open_keyring(hdr, b"auto_non", [other_key, key]),
    ):
        assert h.hydro_session_decrypt(rx, c, adpat(7)) == pattern(33)
    assert rejected(h.hydro_session_open, flip(hdr, 28 + T), b"auto_non", key)


@scenario
def session_explicit_nonce(s):
    key = s.hex("key", h.hydro_keygen_deterministic(seed32(0x40)))
    for n in (0, 8, 24, 8193):
        st = h.hydro_session_init_with_nonce(b"with_non", key, pattern(n))
        s.hex("out_%d" % n, h.hydro_session_squeeze(st, 32))
        s.hex("c_%d" % n, h.hydro_session_encrypt(st, pattern(33), adpat(7)))


@scenario
def session_ordered(s):
    records = (
        (0, 0), (1, 0), (0, 1), (127, 1), (128, 127), (129, 128), (0, 129), (8192, 0),
        (8193, 0), (24576, 129), (25000, 8192), (1, 8193), (0, 25000), (127, 24576),
    )
    key = s.hex("key", h.hydro_keygen_deterministic(seed32(0x50)))
    tx = h.hydro_session_init_key(b"ordered_", key)
    rx = h.hydro_session_init_key(b"ordered_", key)
    for i, (m_len, ad_len) in enumerate(records):
        s.num("m%d_len" % i, m_len)
        s.num("ad%d_len" % i, ad_len)
        c = s.frame("c%d" % i, h.hydro_session_encrypt(tx, pattern(m_len), adpat(ad_len)))
        assert rejected(h.hydro_session_decrypt, rx, flip(c, len(c) - 1), adpat(ad_len))
        assert h.hydro_session_decrypt(rx, c, adpat(ad_len)) == pattern(m_len)
    s.hex("exporter", h.hydro_session_squeeze(tx, 48))


@scenario
def session_final(s):
    records = ((0, 0), (0, 0), (0, 7), (33, 0), (33, 7))
    key = s.hex("key", h.hydro_keygen_deterministic(seed32(0x58)))
    tx = h.hydro_session_init_key(b"final___", key)
    rx = h.hydro_session_init_key(b"final___", key)
    for i, (m_len, ad_len) in enumerate(records):
        if i == 1:
            c = s.hex("ordered", h.hydro_session_encrypt(tx, pattern(33), adpat(7)))
            assert h.hydro_session_decrypt(rx, c, adpat(7)) == pattern(33)
        s.num("m%d_len" % i, m_len)
        s.num("ad%d_len" % i, ad_len)
        c = s.hex("c%d" % i, h.hydro_session_encrypt_final(tx, pattern(m_len), adpat(ad_len)))
        assert rejected(h.hydro_session_decrypt, rx, c, adpat(ad_len))
        assert rejected(h.hydro_session_decrypt_final, rx, flip(c, len(c) - 1), adpat(ad_len))
        assert h.hydro_session_decrypt_final(rx, c, adpat(ad_len)) == pattern(m_len)


@scenario
def session_indexed(s):
    records = (
        (0, 0, 0), (1, 5, 3), (1 << 32, 129, 0), (UINT64_MAX, 8193, 129), (UINT64_MAX, 0, 1),
        (258, 128, 8193),
    )
    key = s.hex("key", h.hydro_keygen_deterministic(seed32(0x60)))
    st = h.hydro_session_init_key(b"indexed_", key)
    for i, (msg_id, m_len, ad_len) in enumerate(records):
        s.num("msg%d_id" % i, msg_id)
        s.num("m%d_len" % i, m_len)
        s.num("ad%d_len" % i, ad_len)
        c = h.hydro_session_encrypt_at(st, pattern(m_len), msg_id, adpat(ad_len))
        s.frame("c%d" % i, c)
        assert h.hydro_session_decrypt_at(st, c, msg_id, adpat(ad_len)) == pattern(m_len)
        assert rejected(h.hydro_session_decrypt_at, st, c, msg_id ^ 1, adpat(ad_len))
    s.hex("ordered", h.hydro_session_encrypt(st, pattern(3), b""))
    s.hex("after", h.hydro_session_encrypt_at(st, pattern(5), 1, adpat(3)))  # not c1, because the session changed


@scenario
def session_absorb_squeeze(s):
    splits = (1, 15, 111 - T, 1, 16, 128, 200, 300)  # inside a block, up to its end, and over several blocks
    st = h.hydro_session_init_deterministic(b"absorb__")
    for n in (0, 1, 127, 128, 129, 8192, 8193, 25000):
        h.hydro_session_absorb(st, pattern(n))
        whole = h.hydro_session_squeeze(copy.deepcopy(st), sum(splits))
        pieces = b"".join(h.hydro_session_squeeze(st, split) for split in splits)
        assert whole == pieces
        s.hex("out_%d" % n, pieces)


@scenario
def session_ratchet(s):
    key = s.hex("key", h.hydro_keygen_deterministic(seed32(0x70)))
    st = h.hydro_session_init_key(b"ratchet_", key)
    s.hex("c0", h.hydro_session_encrypt(st, pattern(20), b""))
    h.hydro_session_ratchet(st)
    s.hex("out", h.hydro_session_squeeze(st, 40))
    s.hex("c1", h.hydro_session_encrypt(st, pattern(20), b""))
    h.hydro_session_ratchet(st)
    h.hydro_session_ratchet(st)
    s.hex("c2", h.hydro_session_encrypt(st, pattern(20), b""))


@scenario
def session_split(s):
    key = s.hex("key", h.hydro_keygen_deterministic(seed32(0x80)))
    a = h.hydro_session_init_key(b"split___", key)
    b = h.hydro_session_init_key(b"split___", key)
    ini = h.hydro_session_split(a, ROLE_INITIATOR)
    res = h.hydro_session_split(b, ROLE_RESPONDER)
    assert ini.binding == res.binding
    s.hex("binding", ini.binding)
    s.hex("tx_out", h.hydro_session_squeeze(ini.tx, 32))
    s.hex("rx_out", h.hydro_session_squeeze(ini.rx, 32))
    for name, tx, rx, m, ad in (
        ("i2r_0", ini.tx, res.rx, pattern(11), adpat(3)),
        ("r2i_0", res.tx, ini.rx, pattern(12), adpat(4)),
        ("i2r_1", ini.tx, res.rx, b"", b""),
        ("r2i_1", res.tx, ini.rx, b"", b""),
        ("next", a, b, pattern(13), adpat(5)),
    ):
        c = s.hex(name, h.hydro_session_encrypt(tx, m, ad))
        assert h.hydro_session_decrypt(rx, c, ad) == m


@scenario
def session_split_pending(s):
    key = s.hex("key", h.hydro_keygen_deterministic(seed32(0x80)))

    def setup():
        ini = h.hydro_session_split(h.hydro_session_init_key(b"split___", key), ROLE_INITIATOR)
        b = h.hydro_session_init_key(b"split___", key)
        return ini, h.hydro_session_split_pending(b, ROLE_RESPONDER)

    ini, pending = setup()
    i2r_0 = s.hex("i2r_0", h.hydro_session_encrypt(ini.tx, pattern(11), adpat(3)))
    assert rejected(h.hydro_session_admit, pending, flip(i2r_0, 0), adpat(3))
    res, m, peer_index = h.hydro_session_admit(pending, i2r_0, adpat(3))
    assert m == pattern(11) and peer_index is None and res.binding == ini.binding
    s.hex("binding", res.binding)
    s.hex("r2i_0", h.hydro_session_encrypt(res.tx, pattern(12), adpat(4)))
    i2r_1 = s.hex("i2r_1", h.hydro_session_encrypt(ini.tx, b"", b""))
    assert h.hydro_session_decrypt(res.rx, i2r_1, b"") == b""

    ini, pending = setup()
    i2r_at = s.hex("i2r_at", h.hydro_session_encrypt_at(ini.tx, pattern(11), 5, adpat(3)))
    res, m, _ = h.hydro_session_admit_at(pending, i2r_at, 5, adpat(3))
    assert m == pattern(11) and res.binding == ini.binding
    s.hex("r2i_at", h.hydro_session_encrypt_at(res.tx, pattern(12), 0, adpat(4)))


@scenario
def secretbox(s):
    rng = s.drbg(0x90)
    key = s.hex("key", h.hydro_keygen_deterministic(seed32(0x91)))
    other_key = s.hex("other_key", key[:5] + h.hydro_keygen_deterministic(seed32(0x92))[5:])
    boxes = ((0, 0), (1, 1), (37, 1 << 40), (128, 2), (129, UINT64_MAX), (8193, 3))
    for i, (m_len, msg_id) in enumerate(boxes):
        s.num("m%d_len" % i, m_len)
        s.num("msg%d_id" % i, msg_id)
        c = h.hydro_secretbox_encrypt(rng, pattern(m_len), msg_id, b"secretbx", key)
        s.frame("c%d" % i, c)
        for keys in ([key], [other_key, key]):
            opened = h.hydro_secretbox_decrypt_keyring(c, msg_id, b"secretbx", keys)
            assert opened == pattern(m_len)
        assert rejected(h.hydro_secretbox_decrypt, c, msg_id ^ 1, b"secretbx", key)


def _hash_scenario(s, key):
    lengths = (0, 1, 127, 128, 129, 8191, 8192, 8193, 16384, 16385, 24576, 24577, 25000, 73729)
    for n in lengths:
        s.hex("out_%d" % n, h.hydro_hash_hash(pattern(n), b"hashtest", key, 300))


@scenario
def hash_unkeyed(s):
    _hash_scenario(s, None)


@scenario
def hash_keyed(s):
    _hash_scenario(s, s.hex("key", h.hydro_keygen_deterministic(seed32(0xA0))))


@scenario
def kdf(s):
    master_key = s.hex("master_key", h.hydro_keygen_deterministic(seed32(0xB0)))
    anon = s.hex("anon_master_key", h.header(0) + master_key[5:])
    for i, subkey_id in enumerate((0, 1, UINT64_MAX)):
        s.num("subkey%d_id" % i, subkey_id)
        s.hex("subkey%d" % i, h.hydro_kdf_derive(subkey_id, b"kdf_test", master_key))
        s.hex("anon_subkey%d" % i, h.hydro_kdf_derive(subkey_id, b"kdf_test", anon))
        s.hex("bytes%d" % i, h.hydro_kdf_derive_bytes(200, subkey_id, b"kdf_test", master_key))
        s.hex("anon_bytes%d" % i, h.hydro_kdf_derive_bytes(16, subkey_id, b"kdf_test", anon))


PASSWD = b"correct horse battery staple"


@scenario
def pwhash_deterministic(s):
    s.hex("passwd", PASSWD)
    salt = s.hex("salt", bytes(range(16)))
    mk = s.hex("master_key", h.hydro_keygen_deterministic(seed32(0xC0)))
    ctx = b"pwh_test"
    for i, ops in enumerate((1, 2, 1000)):
        s.num("run%d_opslimit" % i, ops)
        s.hex("key%d" % i, h.hydro_pwhash_deterministic(PASSWD, ctx, None, salt, ops))
        s.hex("mk_key%d" % i, h.hydro_pwhash_deterministic(PASSWD, ctx, mk, salt, ops))
        raw = h.hydro_pwhash_deterministic_bytes(150, PASSWD, ctx, mk, salt, ops)
        s.hex("mk_bytes%d" % i, raw)
    s.hex("empty_key", h.hydro_pwhash_deterministic(b"", ctx, None, salt, 1))


@scenario
def pwhash_create(s):
    rng = s.drbg(0xC1)
    s.hex("passwd", PASSWD)
    mk = s.hex("master_key", h.hydro_keygen_deterministic(seed32(0xC2)))
    stored, static_key = h.hydro_pwhash_create(rng, PASSWD, b"userfile", mk, 10)
    s.hex("stored", stored)
    s.hex("static_key", static_key)
    s.hex("stored2", h.hydro_pwhash_create(rng, PASSWD, None, mk, 1)[0])
    assert rejected(h.hydro_pwhash_verify, stored, PASSWD, mk, 9)
    assert rejected(h.hydro_pwhash_verify, stored, PASSWD + b"r", mk, 10)
    derive = h.hydro_pwhash_derive_static_key
    assert derive(stored, PASSWD, b"userfile", mk, 10) == static_key
    s.hex("other_static_key", derive(stored, PASSWD, b"otherctx", mk, 10))
    again = h.Drbg(seed32(0xC1))
    assert h.hydro_pwhash_create(again, PASSWD, None, mk, 10) == (stored, None)  # a static key draws nothing


@scenario
def pwhash_upgrade_reencrypt(s):
    rng = s.drbg(0xC3)
    s.hex("passwd", PASSWD)
    mk = s.hex("master_key", h.hydro_keygen_deterministic(seed32(0xC4)))
    new_mk = s.hex("new_master_key", h.hydro_keygen_deterministic(seed32(0xC5)))
    stored, static_key = h.hydro_pwhash_create(rng, PASSWD, b"userfile", mk, 5)
    s.hex("static_key", static_key)
    s.hex("created", stored)
    stored = s.hex("upgraded", h.hydro_pwhash_upgrade(rng, stored, mk, 12))
    h.hydro_pwhash_verify(stored, PASSWD, mk, 12)
    assert rejected(h.hydro_pwhash_upgrade, rng, stored, mk, 11)
    stored = s.hex("upgraded_same", h.hydro_pwhash_upgrade(rng, stored, mk, 12))  # same content, new nonce
    stored = s.hex("reencrypted", h.hydro_pwhash_reencrypt(rng, stored, mk, new_mk))
    derived = h.hydro_pwhash_derive_static_key(stored, PASSWD, b"userfile", new_mk, 12)
    assert derived == static_key
    info = h.hydro_pwhash_inspect(stored, [mk, new_mk], 8)
    s.num("base_opslimit", info.opslimit_base)
    s.num("curr_opslimit", info.opslimit_curr)
    s.num("effective_opslimit", info.effective_opslimit)
    s.num("master_key_index", info.master_key_index)
    s.num("needs_rebase_flag", info.needs_rebase)
    s.hex("next_draw", rng.buf(16))


@scenario
def random_sequence(s):
    rng = s.drbg(0xD0)
    s.hex("buf0", rng.buf(16))
    s.num("first_u32", rng.u32())
    assert rng.uniform(1) == 0 and rng.buf(0) == b""
    for i in range(4):
        s.num("dice%d_u32" % i, rng.uniform(6))
    s.num("big_bound", (1 << 31) + 1)  # rejects about half of the draws
    draws = rng.counter
    for i in range(8):
        s.num("big%d_u32" % i, rng.uniform((1 << 31) + 1))
    assert rng.counter > draws + 8
    s.hex("buf1", rng.buf(300))
    rng.ratchet()
    s.hex("buf2", rng.buf(32))
    rng.inject_entropy(pattern(5))
    s.hex("buf3", rng.buf(32))
    rng.inject_entropy(b"")
    rng.inject_entropy(pattern(40))
    s.hex("buf4", rng.buf(32))
    s.out("buf5", rng.buf(9000))
    s.num("last_u32", rng.u32())


@scenario
def random_long_first_seed(s):
    s.hex("entropy", seed32(0xD1) + pattern(16))
    s.hex("out", h.Drbg(seed32(0xD1) + pattern(16)).buf(32))


@scenario
def random_deterministic(s):
    seed = s.hex("seed", seed32(0xD2))
    s.hex("out", h.hydro_random_buf_deterministic(300, seed))
    s.out("long_out", h.hydro_random_buf_deterministic(9000, seed))


@scenario
def kx_keygen(s):
    kp = h.hydro_kx_keygen_deterministic(s.hex("seed", seed32(0xE0)))
    s.hex("pk", kp.pk)
    s.hex("sk", kp.sk)


@scenario
def kem(s):
    rng = s.drbg(0xE1)
    kp = h.hydro_kx_keygen_deterministic(s.hex("kp_seed", seed32(0xE2)))
    a, packet = h.hydro_kem_encaps(rng, b"kem_test", kp.pk)
    s.hex("packet", packet)
    b = h.hydro_kem_decaps(packet, b"kem_test", kp)
    out = s.hex("out", h.hydro_session_squeeze(a, 32))
    assert h.hydro_session_squeeze(b, 32) == out
    c = s.hex("c", h.hydro_session_encrypt(a, pattern(33), adpat(7)))
    assert h.hydro_session_decrypt(b, c, adpat(7)) == pattern(33)
    r = h.hydro_kem_decaps(flip(packet, 5), b"kem_test", kp)
    s.hex("reject_out", h.hydro_session_squeeze(r, 32))


def _finish(s, ini, pending, peer_index=None):
    i2r = s.hex("i2r", h.hydro_session_encrypt(ini.tx, pattern(13), adpat(3)))
    assert rejected(h.hydro_session_admit, pending, flip(i2r, 3), adpat(3))
    res, m, index = h.hydro_session_admit(pending, i2r, adpat(3))
    assert index == peer_index
    assert m == pattern(13)
    r2i = s.hex("r2i", h.hydro_session_encrypt(res.tx, pattern(14), b""))
    assert h.hydro_session_decrypt(ini.rx, r2i, b"") == pattern(14)
    assert ini.binding == res.binding
    s.hex("binding", ini.binding)


def _psk(s, with_psk):
    return s.hex("psk", h.hydro_keygen_deterministic(seed32(0xF0))) if with_psk else None


@scenario_with_psk
def kx_n(s, with_psk):
    rng = s.drbg(0x11 + with_psk)
    r = h.hydro_kx_keygen_deterministic(s.hex("r_seed", seed32(0xF1)))
    psk = _psk(s, with_psk)
    tx, packet1 = h.hydro_kx_n_1(rng, b"kx_n_ctx", psk, r.pk)
    s.hex("packet1", packet1)
    assert rejected(h.hydro_kx_n_2, flip(packet1, 9), b"kx_n_ctx", psk, r)
    rx = h.hydro_kx_n_2(packet1, b"kx_n_ctx", psk, r)
    i2r = s.hex("i2r", h.hydro_session_encrypt(tx, pattern(13), adpat(3)))
    assert h.hydro_session_decrypt(rx, i2r, adpat(3)) == pattern(13)


@scenario_with_psk
def kx_nk(s, with_psk):
    rng = s.drbg(0x13 + with_psk)
    r = h.hydro_kx_keygen_deterministic(s.hex("r_seed", seed32(0xF1)))
    psk = _psk(s, with_psk)
    st, packet1 = h.hydro_kx_nk_1(rng, b"kx_nkctx", psk, r.pk)
    s.hex("packet1", packet1)
    pending, packet2 = h.hydro_kx_nk_2(rng, packet1, b"kx_nkctx", psk, r)
    s.hex("packet2", packet2)
    assert rejected(h.hydro_kx_nk_3, st, flip(packet2, 0))
    _finish(s, h.hydro_kx_nk_3(st, packet2), pending)


@scenario
def kx_kk(s):
    rng = s.drbg(0x15)
    i = h.hydro_kx_keygen_deterministic(s.hex("i_seed", seed32(0xF2)))
    r = h.hydro_kx_keygen_deterministic(s.hex("r_seed", seed32(0xF1)))
    st, packet1 = h.hydro_kx_kk_1(rng, b"kx_kkctx", r.pk, i)
    s.hex("packet1", packet1)
    pending, packet2 = h.hydro_kx_kk_2(rng, packet1, b"kx_kkctx", i.pk, r)
    s.hex("packet2", packet2)
    assert rejected(h.hydro_kx_kk_3, st, flip(packet2, 1088), i)
    _finish(s, h.hydro_kx_kk_3(st, packet2, i), pending, 0)


@scenario
def kx_kk_keyring_match(s):
    rng = s.drbg(0x16)
    i = h.hydro_kx_keygen_deterministic(s.hex("i_seed", seed32(0xF2)))
    r = h.hydro_kx_keygen_deterministic(s.hex("r_seed", seed32(0xF1)))
    p0 = h.hydro_kx_keygen_deterministic(s.hex("p0_seed", seed32(0xF3)))
    p2 = h.hydro_kx_keygen_deterministic(s.hex("p2_seed", seed32(0xF4)))
    st, packet1 = h.hydro_kx_kk_1(rng, b"kx_kkctx", r.pk, i)
    s.hex("packet1", packet1)
    peer_pks = [p0.pk, i.pk, p2.pk]
    pending, packet2 = h.hydro_kx_kk_2_keyring(rng, packet1, b"kx_kkctx", peer_pks, r)
    s.hex("packet2", packet2)
    _finish(s, h.hydro_kx_kk_3(st, packet2, i), pending, 1)


@scenario
def kx_kk_keyring_miss(s):
    rng = s.drbg(0x17)
    i = h.hydro_kx_keygen_deterministic(s.hex("i_seed", seed32(0xF2)))
    r = h.hydro_kx_keygen_deterministic(s.hex("r_seed", seed32(0xF1)))
    p0 = h.hydro_kx_keygen_deterministic(s.hex("p0_seed", seed32(0xF3)))
    p2 = h.hydro_kx_keygen_deterministic(s.hex("p2_seed", seed32(0xF4)))
    st, packet1 = h.hydro_kx_kk_1(rng, b"kx_kkctx", r.pk, i)
    s.hex("packet1", packet1)
    pending, packet2 = h.hydro_kx_kk_2_keyring(rng, packet1, b"kx_kkctx", [p0.pk, p2.pk], r)
    s.hex("packet2", packet2)
    assert not pending.peer_found
    assert rejected(h.hydro_kx_kk_3, st, packet2, i)
    s.hex("next_draw", rng.buf(16))  # shows how much a miss draws


@scenario_with_psk
def kx_xx(s, with_psk):
    rng = s.drbg(0x18 + with_psk)
    i = h.hydro_kx_keygen_deterministic(s.hex("i_seed", seed32(0xF2)))
    r = h.hydro_kx_keygen_deterministic(s.hex("r_seed", seed32(0xF1)))
    psk = _psk(s, with_psk)
    si, packet1 = h.hydro_kx_xx_1(rng, b"kx_xxctx", psk)
    s.hex("packet1", packet1)
    sr, packet2 = h.hydro_kx_xx_2(rng, packet1, b"kx_xxctx", psk, r)
    s.hex("packet2", packet2)
    assert rejected(h.hydro_kx_xx_3a, si, flip(packet2, 2276 + T))
    peer_pk = h.hydro_kx_xx_3a(si, packet2)
    assert peer_pk == r.pk
    packet3 = s.hex("packet3", h.hydro_kx_xx_3b(rng, si, peer_pk, i))
    pending, packet4, peer_pk2 = h.hydro_kx_xx_4(rng, sr, packet3, r)
    assert peer_pk2 == i.pk
    s.hex("packet4", packet4)
    _finish(s, h.hydro_kx_xx_5(si, packet4, i), pending)


@scenario
def kx_nn(s):
    rng = s.drbg(0x24)
    psk = _psk(s, True)
    st, packet1 = h.hydro_kx_nn_1(rng, b"kx_nnctx", psk)
    s.hex("packet1", packet1)
    pending, packet2 = h.hydro_kx_nn_2(rng, packet1, b"kx_nnctx", psk)
    s.hex("packet2", packet2)
    assert rejected(h.hydro_kx_nn_2, rng, flip(packet1, 9), b"kx_nnctx", psk)
    assert rejected(h.hydro_kx_nn_3, st, flip(packet2, 0))
    _finish(s, h.hydro_kx_nn_3(st, packet2), pending)


SIGN_SEED = seed32(0x21)


@scenario
def sign_keygen(s):
    kp = h.hydro_sign_keygen_deterministic(s.hex("seed", SIGN_SEED))
    s.hex("sk", kp.sk)
    s.hex("pk_start", kp.pk[:69])  # the header, the seed and the first block of P_3
    s.out("pk", kp.pk)


def _check_signature(csig, m, ctx, pk):
    h.hydro_sign_verify(csig, m, ctx, pk)
    for index in (5, 84, 100):
        assert rejected(h.hydro_sign_verify, flip(csig, index), m, ctx, pk)
    assert rejected(h.hydro_sign_verify, csig, m + b"\x00", ctx, pk)


@scenario
def sign_create(s):
    rng = s.drbg(0x22)
    kp = h.hydro_sign_keygen_deterministic(s.hex("seed", SIGN_SEED))
    for n in (0, 100, 8193):
        csig, _ = h.hydro_sign_create(rng, pattern(n), b"signtest", kp.sk)
        s.hex("sig_%d" % n, csig)
        _check_signature(csig, pattern(n), b"signtest", kp.pk)
    kp = h.hydro_sign_set_key_id(kp, 7)
    csig, _ = h.hydro_sign_create(rng, pattern(100), b"signtest", kp.sk)
    s.hex("sig_key_7", csig)
    _check_signature(csig, pattern(100), b"signtest", kp.pk)


@scenario
def sign_retry(s):
    rng = s.drbg(0x23)
    kp = h.hydro_sign_keygen_deterministic(s.hex("seed", SIGN_SEED))
    for msg_len in range(1, 4096):
        csig, ctr_byte = h.hydro_sign_create(copy.deepcopy(rng), pattern(msg_len), b"signtest", kp.sk)
        if ctr_byte > 0:
            break
    else:
        raise RuntimeError("no message length needs a second try")
    s.num("msg_len", msg_len)
    s.num("tries_count", ctr_byte + 1)
    s.hex("sig", csig)
    _check_signature(csig, pattern(msg_len), b"signtest", kp.pk)


@scenario
def sign_expanded(s):
    kp = h.hydro_sign_keygen_deterministic(s.hex("seed", SIGN_SEED))
    exp_pk = h.hydro_sign_expand_pk(kp.pk)
    exp_sk = h.hydro_sign_expand_sk(kp.sk)
    assert len(exp_pk.p123) == 412160 and len(exp_sk.o_p1_s) == 348672
    s.hex("header", exp_pk.header)
    s.hex("uov_digest", exp_pk.pk_digest)
    s.hex("sk_seed", exp_sk.sk_seed)
    s.out("p123", exp_pk.p123)
    s.out("o_p1_s", exp_sk.o_p1_s)
    s.out("p1", exp_pk.p123[:148992])
    s.out("p2", exp_pk.p123[148992:345600])
    s.out("p3", exp_pk.p123[345600:])
    s.out("o", exp_sk.o_p1_s[:3072])
    s.out("s", exp_sk.o_p1_s[152064:])


def check_permutation():
    """With 24 rounds, the permutation is the one of SHA3-256."""
    for n in (0, 135, 136, 300):
        padded = bytearray(pattern(n) + b"\x06" + bytes(135 - n % 136))
        padded[-1] ^= 0x80
        st = [0] * 25
        for pos in range(0, len(padded), 136):
            block = struct.unpack("<25Q", padded[pos:pos + 136] + bytes(64))
            st = h.keccak_p([a ^ b for a, b in zip(st, block)], 24)
        assert struct.pack("<4Q", *st[:4]) == hashlib.sha3_256(pattern(n)).digest()


def as_header(scenarios):
    lines = [
        "/* Generated by tests/reference/gen_vectors.py, do not edit by hand. */",
        "#ifndef HYDRO_VECTORS_%s_H" % SUITE.upper(),
        "#define HYDRO_VECTORS_%s_H" % SUITE.upper(),
        "",
        "#include <stdint.h>",
    ]
    for s in scenarios:
        lines += ["", "/* [%s] */" % s.name]
        for name, value in s.fields:
            symbol = "vec_%s_%s" % (s.name, name)
            if isinstance(value, bytes):
                lines.append("static const uint8_t %s[] = {" % symbol)
                for pos in range(0, len(value), 12):
                    row = ", ".join("0x%02x" % b for b in value[pos:pos + 12])
                    lines.append("    %s," % row)
                lines.append("};")
            else:
                lines.append("#define %s UINT64_C(%d)" % (symbol.upper(), value))
    lines += ["", "#endif"]
    return "\n".join(lines) + "\n"


def main():
    check_permutation()
    scenarios = []
    for name, function in SCENARIOS.items():
        s = Scenario(name)
        function(s)
        scenarios.append(s)
    out_dir = pathlib.Path(__file__).resolve().parent.parent / "vectors"
    out_dir.mkdir(exist_ok=True)
    (out_dir / (SUITE + ".h")).write_text(as_header(scenarios), encoding="ascii")


if __name__ == "__main__":
    main()
