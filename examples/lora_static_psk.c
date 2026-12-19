/*
 * Static-PSK LoRa sensor link: the node firmware and the gateway's matching send and receive paths.
 *
 * The node sends a sensor reading every few minutes and, LoRaWAN class A style, listens for one downlink from the gateway in a short receive window after each uplink.
 * Each node shares its own 37-byte PSK with the gateway, provisioned at manufacture, and there is no handshake: every node boot derives a fresh session from the PSK and a durable boot counter, then splits it so each direction has its own key.
 *
 * Frames, little-endian, all within the 51-byte payload of EU868 DR0:
 *
 *   uplink    boot16 || seq16 || ciphertext || tag    4 bytes + the tag
 *   resync    boot64 || seq16 || ciphertext || tag    10 bytes + the tag
 *   downlink           seq16 || ciphertext || tag    2 bytes + the tag
 *
 * With the default 32-byte tags, an uplink with its 8-byte reading takes 44 bytes, and 50 when it's a resync.
 *
 * seq16 is the whole message ID, not a truncation: a boot never uses more than 65,536 IDs in either direction, and the node starts a new boot before it runs out.
 * The gateway reconstructs the boot from its current boot for that node, which only reaches 65,535 boots ahead, and a node stuck in a brownout loop can burn more than that without being heard.
 * So after each new boot the node sends the full boot (the resync form) until an authenticated downlink proves the gateway follows it, and the gateway tries to answer every resync frame it accepts, with an empty downlink if it has no command queued.
 * Readings have a fixed size, so the frame length tells the two uplink forms apart, and the ad binds the form along with the node's address, the full boot and the message ID.
 * Downlinks carry no boot because the gateway only answers right after an uplink, so it always speaks in the node's current boot.
 *
 * Persistence: the node commits only its boot counter, once per power-up, once a day, and early if it runs out of IDs or the gateway asks for it.
 * The gateway commits, per node, the node's boot, a write-ahead uplink cutoff (covering 16 consecutive uplink IDs) and the next unused downlink ID (before each downlink).
 * Records go to two alternating Flash slots with a checksum, so a power loss during a write leaves the previous record readable.
 *
 * Platform assumptions: the radio driver adds and strips link addresses, and only hands over frames addressed to this device.
 * Sleep keeps RAM (a sleep that loses RAM would cost a boot and a Flash write per wake-up).
 * A Flash write returns 0 only once the record is durable.
 * A committed record does not silently rot.
 * Nothing can put an older Flash image back.
 * A node slot's checkpoint region is erased whenever the slot gets a new node or PSK.
 * One thread runs everything.
 * Each device runs only its own entry point, node_main or gw_main.
 * Nothing here draws randomness (init_with_nonce, split and the *_at calls are deterministic), so neither side calls hydro_init(), and a failing TRNG cannot take the node down.
 *
 * Application memory on the Cortex-M4, measured from this file built with -Os -fstack-usage (library code, the library's DRBG state and the stack of library calls excluded):
 *   node     984 B static RAM, at most 350 B of stack, 1.6 KiB of code,
 *            2 x 48 B of checkpoint Flash
 *   gateway  8,676 B static RAM for 8 nodes (976 B per node plus one spare
 *            864-byte session pair), at most 480 B of stack, 2.3 KiB of
 *            code, 2 x 48 B of checkpoint Flash per node
 * The two checkpoint slots of a region belong in separate erase pages.
 */

#include "hydrogen.h"

#define RADIO_MTU          51
#define GATEWAY_ADDR       0x00000001UL
#define READING_BYTES      8
#define UP_HDRBYTES        4  /* boot16 || seq16 */
#define UP_LONG_HDRBYTES   10 /* boot64 || seq16 */
#define DN_HDRBYTES        2  /* seq16 */
#define UP_FRAMEBYTES      (UP_HDRBYTES + READING_BYTES + HYDRO_TAGBYTES)
#define UP_LONG_FRAMEBYTES (UP_LONG_HDRBYTES + READING_BYTES + HYDRO_TAGBYTES)
#define DN_MAXPAYLOAD      (RADIO_MTU - DN_HDRBYTES - HYDRO_TAGBYTES)
#define SEQ_MAX            0xFFFFU /* last message ID of a boot, in each direction */
#define AD_BYTES           25
#define WINDOW_WORDS       2 /* 64-frame reordering window */
#define GW_MAX_NODES       8
#define RX_WINDOW_MS       3000

#define FORM_UP        0x00
#define FORM_UP_RESYNC 0x01
#define FORM_DOWN      0x02

/*
 * Uplink write-ahead step on the gateway.
 * A gateway restart can cost up to UP_CUTOFF_STEP of the next readings of each node, about an hour and a quarter at the default period.
 * The reading that triggered the last write, and older ones still in flight, can be lost too.
 * In exchange, with consecutive uplinks, the cutoff only moves once every 16 IDs.
 */
#define UP_CUTOFF_STEP 15

/*
 * One uplink at SF12/125 kHz is about 2 s of airtime, so the 1% duty cycle allows one every 200 s or so; commands cannot push the node below that.
 */
#define PERIOD_DEFAULT_S 300
#define PERIOD_MIN_S     240

/*
 * Sessions that live for a long time should be ratcheted.
 * Over a lossy link, a ratchet on indexed traffic needs key phases, but on a static-PSK link a new boot gives the same protection (a later dump of session RAM exposes only the current boot's traffic) for one Flash write.
 */
#define BOOT_MAX_AGE_S 86400

#define CMD_SET_PERIOD 0x01 /* followed by the period in seconds, 16 bits */
#define CMD_NEW_BOOT   0x02 /* start a new boot before the next uplink */

/* Sends one frame to `dst`; 0 once transmitted, -1 if the duty-cycle budget or a missed receive window (gateway) forbids it. */
int  radio_send(uint32_t dst, const uint8_t *buf, size_t len);
/* Waits up to `timeout_ms` for a frame addressed to us; 0 with its sender and length (at most `cap`), -1 on timeout. */
int  radio_recv(uint32_t *src, uint8_t *buf, size_t cap, size_t *len, uint32_t timeout_ms);
/* Reads `len` bytes of checkpoint slot `slot`; 0 with whatever the slot holds (erased or torn included), -1 if the read itself failed. */
int  flash_read(unsigned slot, uint8_t *buf, size_t len);
/* Erases and programs checkpoint slot `slot`; 0 only once the bytes are durable and read back. */
int  flash_write(unsigned slot, const uint8_t *buf, size_t len);
/* Low-power sleep that keeps RAM. */
void sleep_s(uint32_t seconds);
/* Samples the sensors into one encoded reading; 0 or -1. */
int  sensor_read(uint8_t reading[READING_BYTES]);

/* Node provisioning, in a read-only Flash page written at manufacture. */
extern const uint32_t node_addr;
extern const uint8_t  node_psk[HYDRO_KEYBYTES];

/* Link address of gateway node slot `index`, or 0 if the slot is unused. */
uint32_t gw_node_addr(size_t index);
/* Copies the PSK of node slot `index` out of the key store; 0 or -1. */
int      gw_psk_load(size_t index, uint8_t psk[HYDRO_KEYBYTES]);
/* Hands an authenticated reading to the backend. */
void     backend_deliver(size_t index, const uint8_t reading[READING_BYTES]);
/* Copies the oldest command queued for node slot `index` without removing it;
 * 0 if there is one. */
int      backend_peek_command(size_t index, uint8_t *cmd, size_t cap, size_t *len);
/* Removes that command once it went out.
 * Delivery is best effort, like an unconfirmed LoRaWAN downlink. */
void     backend_pop_command(size_t index);

void node_main(void);
void gw_main(void);

#if defined(HYDRO_CUSTOM_ABORT)
/* Resets the MCU; never returns. */
void platform_reset(void);

void hydro_custom_abort(void)
{
    platform_reset();
    for (;;) {
    }
}
#endif

#if defined(HYDRO_CUSTOM_RANDOM)
/* Fills `buf` from the hardware TRNG; 0, or -1 if its health tests fail. */
int trng_read(uint8_t *buf, size_t len);

/* Never reached by this program, but the strict profile requires the hook. */
int hydro_random_custom_fill(uint8_t seed[HYDRO_SEEDBYTES])
{
    return trng_read(seed, HYDRO_SEEDBYTES) == 0 ? 0 : -1;
}
#endif

/* Context bytes as hex so they do not depend on the execution character set. */
static const char ctx_link[HYDRO_CONTEXTBYTES] = {
    0x6c, 0x6f, 0x72, 0x61, 0x5f, 0x70, 0x73, 0x6b /* "lora_psk" */
};
static const char ctx_ckpt[HYDRO_CONTEXTBYTES] = {
    0x6c, 0x6f, 0x72, 0x61, 0x63, 0x6b, 0x70, 0x74 /* "lorackpt" */
};

static void store16_le(uint8_t b[2], uint16_t v)
{
    b[0] = (uint8_t) v;
    b[1] = (uint8_t) (v >> 8);
}

static uint16_t load16_le(const uint8_t b[2])
{
    return (uint16_t) (b[0] | ((unsigned) b[1] << 8));
}

static void store64_le(uint8_t b[8], uint64_t v)
{
    int i;

    for (i = 0; i < 8; i++) {
        b[i] = (uint8_t) (v >> (8 * i));
    }
}

static uint64_t load64_le(const uint8_t b[8])
{
    uint64_t v = 0;
    int      i;

    for (i = 7; i >= 0; i--) {
        v = (v << 8) | b[i];
    }
    return v;
}

/* Both directions bind the node's address, the boot, the message ID and the frame form.
 * The gateway answers resync frames, so without the form, an uplink could be re-encoded in the other form on its way and still authenticate. */
static void make_ad(uint8_t ad[AD_BYTES], uint32_t addr, uint64_t boot, uint64_t msg_id,
                    uint8_t form)
{
    store64_le(&ad[0], addr);
    store64_le(&ad[8], boot);
    store64_le(&ad[16], msg_id);
    ad[24] = form;
}

/* The node is the initiator: its tx is the uplink and its rx the downlink.
 * The setup session is built in pair->tx and split in place, which saves a 416-byte session on the stack. */
static int derive_pair(hydro_session_pair *pair, const uint8_t psk[HYDRO_KEYBYTES],
                       uint64_t boot, hydro_role role)
{
    uint8_t nonce[8];
    int     rc;

    store64_le(nonce, boot);
    rc = hydro_session_init_with_nonce(&pair->tx, ctx_link, psk, nonce, sizeof nonce);
    if (rc == 0) {
        rc = hydro_session_split(&pair->tx, pair, role);
    }
    if (rc != 0) {
        hydro_session_pair_wipe(pair);
    }
    return rc;
}

/*
 * A checkpoint record is gen || boot || up_cutoff || dn_limit || check, with a 16-byte hash as the check.
 * Region r owns slots 2r and 2r + 1; a new record always goes to the slot that does not hold the current one, and the valid record with the highest gen wins on load.
 * A slot that fails its check is ignored, whether it is erased or a write didn't complete, so a torn write costs at most the update in flight, never the previous record.
 * A record that landed completely although its write never returned is safe to adopt as well: every record only moves counters forward, so it can make us skip IDs or reject a few frames, never reuse an ID or accept a replay.
 */
#define CKPT_DATABYTES  32
#define CKPT_CHECKBYTES 16
#define CKPT_BYTES      (CKPT_DATABYTES + CKPT_CHECKBYTES)

typedef struct ckpt {
    uint64_t gen;
    uint64_t boot;      /* node: its own boot; gateway: the node's latest boot */
    uint64_t up_cutoff; /* gateway: uplink IDs up to this may have been delivered */
    uint64_t dn_limit;  /* gateway: downlink IDs from this one up were never used */
    unsigned slot;      /* where this record lives, not serialized */
} ckpt;

static int ckpt_encode(uint8_t buf[CKPT_BYTES], const ckpt *c)
{
    store64_le(&buf[0], c->gen);
    store64_le(&buf[8], c->boot);
    store64_le(&buf[16], c->up_cutoff);
    store64_le(&buf[24], c->dn_limit);
    return hydro_hash_hash(&buf[CKPT_DATABYTES], CKPT_CHECKBYTES, buf, CKPT_DATABYTES,
                           ctx_ckpt, NULL);
}

static int ckpt_decode(ckpt *c, const uint8_t buf[CKPT_BYTES])
{
    uint8_t check[CKPT_CHECKBYTES];

    if (hydro_hash_hash(check, sizeof check, buf, CKPT_DATABYTES, ctx_ckpt, NULL) != 0 ||
        !hydro_equal(check, &buf[CKPT_DATABYTES], sizeof check)) {
        return -1;
    }
    c->gen       = load64_le(&buf[0]);
    c->boot      = load64_le(&buf[8]);
    c->up_cutoff = load64_le(&buf[16]);
    c->dn_limit  = load64_le(&buf[24]);
    return 0;
}

/* Provisioning writes a first record (gen 1, everything else 0), so finding no valid record means the counters are lost, never "start at 0".
 * A slot that cannot be read at all might hold the newest record, so that fails too rather than falling back to the other slot. */
static int ckpt_load(unsigned region, ckpt *out)
{
    uint8_t  buf[CKPT_BYTES];
    ckpt     c;
    ckpt     best = { 0 };
    unsigned i;
    int      found = 0;

    for (i = 0; i < 2; i++) {
        if (flash_read(2 * region + i, buf, sizeof buf) != 0) {
            return -1;
        }
        if (ckpt_decode(&c, buf) != 0) {
            continue;
        }
        c.slot = i;
        if (!found || c.gen > best.gen) {
            best  = c;
            found = 1;
        }
    }
    if (!found) {
        return -1;
    }
    *out = best;
    return 0;
}

/* Updates `*cur` only once `next` is durable. */
static int ckpt_store(unsigned region, ckpt *cur, const ckpt *next)
{
    uint8_t buf[CKPT_BYTES];
    ckpt    rec = *next;

    if (cur->gen == UINT64_MAX) {
        return -1;
    }
    rec.gen  = cur->gen + 1;
    rec.slot = cur->slot ^ 1U;
    if (ckpt_encode(buf, &rec) != 0 || flash_write(2 * region + rec.slot, buf, sizeof buf) != 0) {
        return -1;
    }
    *cur = rec;
    return 0;
}

typedef struct node_state {
    hydro_session_pair  pair; /* sessions of rec.boot */
    hydro_replay_window dl_win;
    uint64_t            dl_words[WINDOW_WORDS];
    ckpt                rec;
    uint64_t            up_next;
    uint32_t            period_s;
    int                 live;   /* pair and dl_win belong to rec.boot */
    int                 synced; /* a downlink proved the gateway follows rec.boot */
    int                 new_boot_requested;
    uint32_t            boot_age_s; /* time slept since the boot started */
} node_state;

static node_state node;

/*
 * The boot counter is the only thing the node persists.
 * It is committed before the session that uses it exists, so after a power loss at any instant the stored counter is at least the last boot that sealed anything, and (boot, msg_id) never repeats under one key.
 * The same derivation protects the downlink: frames recorded in an earlier boot fail authentication under the new keys, so the downlink replay window can live in RAM only.
 */
static int node_new_boot(void)
{
    ckpt next = node.rec;

    if (next.boot == UINT64_MAX) {
        return -1;
    }
    next.boot++;
    if (ckpt_store(0, &node.rec, &next) != 0) {
        return -1; /* nothing changed; the current boot stays usable */
    }
    node.live = 0;
    hydro_session_pair_wipe(&node.pair);
    if (derive_pair(&node.pair, node_psk, node.rec.boot, HYDRO_ROLE_INITIATOR) != 0 ||
        hydro_replay_init(&node.dl_win, node.dl_words, WINDOW_WORDS) != 0) {
        hydro_session_pair_wipe(&node.pair);
        return -1; /* a boot number is burned, which is harmless */
    }
    node.up_next            = 0;
    node.synced             = 0;
    node.new_boot_requested = 0;
    node.boot_age_s         = 0;
    node.live               = 1;
    return 0;
}

static int node_send_reading(void)
{
    uint8_t  reading[READING_BYTES];
    uint8_t  frame[UP_LONG_FRAMEBYTES];
    uint8_t  ad[AD_BYTES];
    uint64_t msg_id;
    size_t   hdr;
    uint8_t  form;
    int      rc;

    if (!node.live || node.up_next > SEQ_MAX) {
        return -1;
    }
    if (sensor_read(reading) != 0) {
        hydro_memzero(reading, sizeof reading);
        return -1;
    }
    /* Spent before sealing: an ID that may have reached the air is never reused. */
    msg_id = node.up_next++;
    if (node.synced) {
        hdr  = UP_HDRBYTES;
        form = FORM_UP;
        store16_le(&frame[0], (uint16_t) node.rec.boot);
    } else {
        hdr  = UP_LONG_HDRBYTES;
        form = FORM_UP_RESYNC;
        store64_le(&frame[0], node.rec.boot);
    }
    store16_le(&frame[hdr - 2], (uint16_t) msg_id);
    make_ad(ad, node_addr, node.rec.boot, msg_id, form);
    rc = hydro_session_encrypt_at(&node.pair.tx, &frame[hdr], sizeof frame - hdr, reading,
                                  sizeof reading, msg_id, ad, sizeof ad);
    hydro_memzero(reading, sizeof reading);
    if (rc != 0) {
        return -1;
    }
    return radio_send(GATEWAY_ADDR, frame, hdr + READING_BYTES + HYDRO_TAGBYTES);
}

static void node_apply_command(const uint8_t *cmd, size_t len)
{
    uint32_t period;

    if (len == 3 && cmd[0] == CMD_SET_PERIOD) {
        period = load16_le(&cmd[1]);
        if (period >= PERIOD_MIN_S) {
            node.period_s = period;
        }
    } else if (len == 1 && cmd[0] == CMD_NEW_BOOT) {
        node.new_boot_requested = 1;
    }
}

static void node_poll_downlink(void)
{
    uint8_t  frame[RADIO_MTU];
    uint8_t  cmd[DN_MAXPAYLOAD];
    uint8_t  ad[AD_BYTES];
    uint32_t src;
    size_t   len;
    uint64_t msg_id;

    if (radio_recv(&src, frame, sizeof frame, &len, RX_WINDOW_MS) != 0 || src != GATEWAY_ADDR ||
        len < DN_HDRBYTES + HYDRO_TAGBYTES || len > sizeof frame) {
        return;
    }
    msg_id = load16_le(&frame[0]);
    make_ad(ad, node_addr, node.rec.boot, msg_id, FORM_DOWN);
    if (hydro_session_decrypt_at_window(&node.pair.rx, &node.dl_win, cmd, sizeof cmd,
                                        &frame[DN_HDRBYTES], len - DN_HDRBYTES, msg_id, ad,
                                        sizeof ad) == 0) {
        node.synced = 1;
        node_apply_command(cmd, len - DN_HDRBYTES - HYDRO_TAGBYTES);
    }
    hydro_memzero(cmd, sizeof cmd);
}

void node_main(void)
{
    node.period_s = PERIOD_DEFAULT_S;
    while (ckpt_load(0, &node.rec) != 0) {
        /* Guessing a boot counter could repeat an old session, so stay quiet until the Flash reads back or someone re-provisions the node. */
        sleep_s(PERIOD_DEFAULT_S);
    }
    for (;;) {
        if (!node.live || node.new_boot_requested || node.up_next > SEQ_MAX ||
            node.boot_age_s >= BOOT_MAX_AGE_S) {
            /* If this fails, the current boot is still safe to use while it has IDs left; node_send_reading checks that. */
            (void) node_new_boot();
        }
        if (node_send_reading() == 0) {
            node_poll_downlink();
        }
        sleep_s(node.period_s);
        node.boot_age_s += node.period_s;
    }
}

typedef struct gw_peer {
    uint32_t            addr; /* 0 for an unused slot */
    unsigned            pair_idx;
    int                 loaded; /* rec holds the node's checkpoint */
    int                 live;   /* gw_pairs[pair_idx] and win belong to rec.boot */
    ckpt                rec;
    uint64_t            dn_next;
    hydro_replay_window win;
    uint64_t            win_words[WINDOW_WORDS];
} gw_peer;

/* One session pair per node plus a spare that authenticates frames claiming a new boot; promoting the spare swaps indices, so no session is ever copied. */
static hydro_session_pair gw_pairs[GW_MAX_NODES + 1];
static unsigned           gw_spare = GW_MAX_NODES;
static gw_peer            gw_peers[GW_MAX_NODES];

static int gw_derive(size_t index, hydro_session_pair *pair, uint64_t boot)
{
    uint8_t psk[HYDRO_KEYBYTES];
    int     rc = -1;

    if (gw_psk_load(index, psk) == 0) {
        rc = derive_pair(pair, psk, boot, HYDRO_ROLE_RESPONDER);
    }
    hydro_memzero(psk, sizeof psk);
    return rc;
}

/* Rebuilds a node's live state from its checkpoint after a restart: every uplink up to the cutoff may already have been delivered, and every downlink ID below dn_limit may already have been sent. */
static int gw_restore(size_t index)
{
    gw_peer *p = &gw_peers[index];

    p->dn_next = p->rec.dn_limit;
    p->live    = gw_derive(index, &gw_pairs[p->pair_idx], p->rec.boot) == 0 &&
                 hydro_replay_init_floor(&p->win, p->win_words, WINDOW_WORDS,
                                         p->rec.up_cutoff) == 0;
    if (!p->live) {
        hydro_session_pair_wipe(&gw_pairs[p->pair_idx]);
        return -1;
    }
    return 0;
}

/* Until this succeeds the node's frames are dropped: guessed counters could accept a replay or reuse a downlink ID. */
static int gw_load(size_t index)
{
    gw_peer *p = &gw_peers[index];

    if (ckpt_load((unsigned) index, &p->rec) != 0) {
        return -1;
    }
    p->loaded = 1;
    if (p->rec.boot != 0) {
        (void) gw_restore(index); /* retried on the node's next frame */
    }
    return 0;
}

static void gw_start(void)
{
    size_t i;

    for (i = 0; i < GW_MAX_NODES; i++) {
        gw_peers[i].addr     = gw_node_addr(i);
        gw_peers[i].pair_idx = (unsigned) i;
        if (gw_peers[i].addr != 0) {
            (void) gw_load(i); /* retried on the node's next frame */
        }
    }
}

static int gw_find(uint32_t addr, size_t *index)
{
    size_t i;

    for (i = 0; i < GW_MAX_NODES; i++) {
        if (addr != 0 && gw_peers[i].addr == addr) {
            *index = i;
            return 0;
        }
    }
    return -1;
}

/* Authenticates one uplink from node slot `index`.
 * Returns 0 with the reading in `out` and `*resync` set for a resync frame, or -1 to drop the frame. */
static int gw_receive(size_t index, const uint8_t *frame, size_t len,
                      uint8_t out[READING_BYTES], int *resync)
{
    gw_peer            *p = &gw_peers[index];
    hydro_session_pair *cand;
    const uint8_t      *c;
    ckpt                next;
    uint8_t             ad[AD_BYTES];
    uint64_t            delta;
    uint64_t            boot;
    uint64_t            msg_id;
    size_t              hdr;
    uint8_t             form;
    unsigned            old;

    if (!p->loaded && gw_load(index) != 0) {
        return -1;
    }
    if (len == UP_FRAMEBYTES) {
        hdr   = UP_HDRBYTES;
        form  = FORM_UP;
        delta = (uint16_t) (load16_le(&frame[0]) - (uint16_t) p->rec.boot);
        if (delta > UINT64_MAX - p->rec.boot) {
            return -1;
        }
        boot = p->rec.boot + delta;
    } else if (len == UP_LONG_FRAMEBYTES) {
        hdr  = UP_LONG_HDRBYTES;
        form = FORM_UP_RESYNC;
        boot = load64_le(&frame[0]);
        if (boot < p->rec.boot) {
            return -1;
        }
    } else {
        return -1;
    }
    if (boot == 0) {
        return -1;
    }
    msg_id = load16_le(&frame[hdr - 2]);
    c      = &frame[hdr];
    make_ad(ad, p->addr, boot, msg_id, form);
    next = p->rec;

    if (boot == p->rec.boot) {
        if ((!p->live && gw_restore(index) != 0) ||
            hydro_session_decrypt_at_window(&gw_pairs[p->pair_idx].rx, &p->win, out,
                                            READING_BYTES, c, len - hdr, msg_id, ad,
                                            sizeof ad) != 0) {
            return -1;
        }
        /* The window has already marked msg_id.
         * If the write fails, the frame is dropped, so nothing is ever delivered twice. */
        if (msg_id > p->rec.up_cutoff) {
            next.up_cutoff = msg_id + UP_CUTOFF_STEP;
            if (ckpt_store((unsigned) index, &p->rec, &next) != 0) {
                goto drop;
            }
        }
    } else {
        /* A higher boot is believed only once a frame authenticates under it, and becomes live only once it is durable. */
        cand = &gw_pairs[gw_spare];
        if (gw_derive(index, cand, boot) != 0 ||
            hydro_session_decrypt_at(&cand->rx, out, READING_BYTES, c, len - hdr, msg_id, ad,
                                     sizeof ad) != 0) {
            hydro_session_pair_wipe(cand);
            return -1;
        }
        next.boot      = boot;
        next.up_cutoff = msg_id + UP_CUTOFF_STEP;
        next.dn_limit  = 1; /* reserves downlink ID 0 for the reply to this frame */
        if (ckpt_store((unsigned) index, &p->rec, &next) != 0) {
            hydro_session_pair_wipe(cand);
            goto drop;
        }
        old         = p->pair_idx;
        p->pair_idx = gw_spare;
        gw_spare    = old;
        hydro_session_pair_wipe(&gw_pairs[gw_spare]);
        p->dn_next = 0;
        p->live    = hydro_replay_init(&p->win, p->win_words, WINDOW_WORDS) == 0 &&
                     hydro_replay_accept(&p->win, msg_id) == 0;
        if (!p->live) {
            hydro_session_pair_wipe(&gw_pairs[p->pair_idx]);
            goto drop;
        }
    }
    *resync = form == FORM_UP_RESYNC;
    return 0;

drop:
    hydro_memzero(out, READING_BYTES);
    return -1;
}

/* Seals one downlink for node slot `index`; `cmd_len` may be 0. */
static int gw_seal_command(size_t index, const uint8_t *cmd, size_t cmd_len,
                           uint8_t frame[RADIO_MTU], size_t *frame_len)
{
    gw_peer *p = &gw_peers[index];
    ckpt     next;
    uint8_t  ad[AD_BYTES];
    uint64_t msg_id;

    if (!p->live || cmd_len > DN_MAXPAYLOAD || p->dn_next > SEQ_MAX) {
        return -1;
    }
    /* Downlinks are sealed under the node's boot, which a gateway restart does not change, so each ID is reserved in Flash before it is used.
     * Reserving one at a time means a restart wastes at most the ID of a reply it interrupted, so with at most one downlink per accepted uplink the node always runs out of uplink IDs (and starts a new boot) first. */
    if (p->dn_next >= p->rec.dn_limit) {
        next          = p->rec;
        next.dn_limit = p->dn_next + 1;
        if (ckpt_store((unsigned) index, &p->rec, &next) != 0) {
            return -1;
        }
    }
    msg_id = p->dn_next++;
    store16_le(&frame[0], (uint16_t) msg_id);
    make_ad(ad, p->addr, p->rec.boot, msg_id, FORM_DOWN);
    if (hydro_session_encrypt_at(&gw_pairs[p->pair_idx].tx, &frame[DN_HDRBYTES],
                                 RADIO_MTU - DN_HDRBYTES, cmd, cmd_len, msg_id, ad,
                                 sizeof ad) != 0) {
        return -1;
    }
    *frame_len = DN_HDRBYTES + cmd_len + HYDRO_TAGBYTES;
    return 0;
}

/* Class A: the window right after an uplink is the only way to reach the node, so there is at most one downlink per accepted uplink.
 * The gateway tries to answer a resync frame even with no command queued, since any authenticated downlink is the node's proof. */
static void gw_reply(size_t index, uint32_t dst, int resync)
{
    uint8_t frame[RADIO_MTU];
    uint8_t cmd[DN_MAXPAYLOAD];
    size_t  cmd_len = 0;
    size_t  len;
    int     queued;

    queued = backend_peek_command(index, cmd, sizeof cmd, &cmd_len) == 0;
    if (!queued) {
        cmd_len = 0;
    }
    if ((queued || resync) && gw_seal_command(index, cmd, cmd_len, frame, &len) == 0 &&
        radio_send(dst, frame, len) == 0 && queued) {
        backend_pop_command(index);
    }
    hydro_memzero(cmd, sizeof cmd);
}

void gw_main(void)
{
    uint8_t  frame[RADIO_MTU];
    uint8_t  reading[READING_BYTES];
    uint32_t src;
    size_t   len;
    size_t   index;
    int      resync;

    gw_start();
    for (;;) {
        if (radio_recv(&src, frame, sizeof frame, &len, UINT32_MAX) != 0 ||
            gw_find(src, &index) != 0 ||
            gw_receive(index, frame, len, reading, &resync) != 0) {
            continue;
        }
        backend_deliver(index, reading);
        hydro_memzero(reading, sizeof reading);
        gw_reply(index, src, resync);
    }
}
