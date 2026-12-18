/*
 * quic_key_update.c: key updates like the ones of QUIC, with several threads that send and receive packets.
 *
 * A session that lives for a long time has to ratchet its keys, so that someone who reads its memory later can't decrypt old traffic.
 * Packets can be lost or reordered, so the two sides can't do it at the same time.
 * Instead, every packet has a bit, the key phase, that flips after each ratchet.
 *
 * The receiver has the keys of the previous, current and next phases.
 * It only moves to the next phase after having received an authentic packet from it.
 *
 * Packets, with little-endian integers:
 *
 *   flags:1 | number:2 | ciphertext | tag:HYDRO_TAGBYTES
 *
 * flags is 0x41, plus 0x04 if the key phase is odd, like in QUIC.
 * number is the low 16 bits of the message ID, and the receiver guesses the other ones.
 * Message IDs never start over, not even after a key update.
 *
 * The plaintext starts with an acknowledgment: the newest message ID that was accepted, plus one, or 0 if there is none.
 * Older messages may still be missing.
 *
 * Unlike QUIC (RFC 9001, section 6), each direction updates its keys on its own, and the header is authenticated, but not encrypted.
 * So, anyone can see the key phase and the packet numbers.
 *
 * A key update can lose a few packets: after the first packet accepted with the new keys, the ones sent before it with the same keys are dropped.
 * As usual with datagrams, the application has to send again what was lost.
 *
 * Before copying this code:
 *
 * - Get the session pairs from hydro_kx, and not from a shared key like the demo does.
 *   Someone who records the traffic and gets the shared key later can decrypt everything, no matter how often the keys were ratcheted.
 * - Do a new handshake from time to time: someone who got the current keys can compute the next ones.
 * - Use a clock that never goes back.
 * - Call endpoint_tick() at least every PTO_MS.
 * - Send an empty packet from time to time if there is nothing to say, or if endpoint_seal() doesn't accept more data.
 *   Without acknowledgments, the peer has to stop sending, and can't update its keys.
 *
 * main() connects two endpoints with a simulated network that loses, repeats, delays, reorders and forges packets.
 * It returns 0 if every message that had to be delivered was, exactly once.
 */
#define _POSIX_C_SOURCE 200809L

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hydrogen.h"

#define FLAGS_FIXED     0x41
#define FLAGS_KEY_PHASE 0x04
#define HDRBYTES        3 /* flags, number */
#define ACKBYTES        8
#define OVERHEADBYTES   (HDRBYTES + ACKBYTES + HYDRO_TAGBYTES)
#define MAX_PAYLOAD     1200
#define REPLAY_WORDS    128 /* 8,128 packets */

#define MSG_ID_MAX ((UINT64_C(1) << 62) - 1) /* the limit of QUIC */

/* With 16 bits, the receiver can only guess message IDs that are less than 32,768 away from the one it expects.
 * So, the sender stops when the peer is that far behind.
 *
 * Data stops at half of that, to leave room for acknowledgments.
 * Without this, both sides could reach the limit at the same time, and wait for each other forever.
 * If they still reach it, nothing went through for a long time, and they need a new handshake. */
#define MAX_UNACKED      UINT64_C(0x8000)
#define MAX_UNACKED_DATA (MAX_UNACKED / 2)

/* How late a packet can be: a real endpoint computes this from the round-trip time (RFC 9002). */
#define PTO_MS        100
#define PREV_GRACE_MS (3 * PTO_MS) /* how long the previous keys can still receive packets */
/* An update removes the previous keys of the peer, so the sender waits until late packets don't need them any more. */
#define UPDATE_MIN_MS PREV_GRACE_MS
/* This is low, so that the demo has several updates.
 * In a real endpoint, an update every few minutes is better: if keys leak, what was sent since the last update can be decrypted. */
#define UPDATE_AFTER_MSGS 20000

static const char ctx_link[HYDRO_CONTEXTBYTES] = {
    0x71, 0x6b, 0x65, 0x79, 0x5f, 0x75, 0x70, 0x64 /* "qkey_upd" */
};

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

/* `then` can be after `now`, because threads read the clock before they wait for the lock. */
static uint64_t since(uint64_t now, uint64_t then)
{
    return now > then ? now - then : 0;
}

/* The keys of one phase, in one direction.
 * The session never changes once other threads can see it, so they can use it without a lock.
 * The window and the reference counter need the lock of the sender or of the receiver.
 *
 * Never copy this structure, only pointers to it, because the window has a pointer to win_words. */
typedef struct phase {
    hydro_session       session;
    hydro_replay_window win;  /* only for receivers */
    uint64_t            win_words[REPLAY_WORDS];
    unsigned            refs; /* one for the endpoint, and one for each thread that uses it */
} phase;

typedef struct sender {
    pthread_mutex_t lock;
    phase          *curr;
    uint64_t        phase_no;   /* number of updates: the low bit is the key phase */
    uint64_t        curr_first; /* first message ID of the current phase */
    uint64_t        next_id;
    uint64_t        acked;
    int             confirmed;  /* the peer accepted a packet of the current phase */
    uint64_t        confirmed_ms;
} sender;

typedef struct receiver {
    pthread_mutex_t lock;
    phase          *prev;       /* NULL before the first update, and after PREV_GRACE_MS */
    phase          *curr;
    phase          *next;
    uint64_t        phase_no;
    uint64_t        curr_first; /* lowest message ID that the current phase accepts */
    uint64_t        promoted_ms;
} receiver;

/* A thread never takes both locks at the same time, so there are no deadlocks. */
typedef struct endpoint {
    sender   tx;
    receiver rx;
} endpoint;

static phase *phase_new(const hydro_session *session)
{
    phase *p = malloc(sizeof *p);

    if (p == NULL) {
        return NULL;
    }
    if (hydro_replay_init(&p->win, p->win_words, REPLAY_WORDS) != 0) {
        free(p);
        return NULL;
    }
    hydro_session_clone(&p->session, session);
    p->refs = 1;
    return p;
}

/* This ratchets a copy, because other threads may be using p. */
static phase *phase_successor(const phase *p)
{
    phase *succ = phase_new(&p->session);

    if (succ != NULL) {
        hydro_session_ratchet(&succ->session);
    }
    return succ;
}

/* Needs the lock, unless no other threads use the endpoint.
 * The last thread to use a phase wipes it. */
static void phase_unref(phase *p)
{
    if (p != NULL && --p->refs == 0) {
        hydro_session_wipe(&p->session);
        free(p);
    }
}

/* Switches to new keys if it's time to. Needs the lock.
 *
 * The peer must have accepted a packet of the current phase first (RFC 9001, section 6.1).
 * If it missed two updates in a row, the bit would be the same as before, and it wouldn't notice anything.
 *
 * Without enough memory, the current keys remain, and the next packet tries again. */
static void sender_update(sender *tx, uint64_t now_ms)
{
    phase *succ;

    if (!tx->confirmed || since(now_ms, tx->confirmed_ms) < UPDATE_MIN_MS ||
        tx->next_id - tx->curr_first < UPDATE_AFTER_MSGS) {
        return;
    }
    succ = phase_successor(tx->curr);
    if (succ == NULL) {
        return;
    }
    phase_unref(tx->curr);
    tx->curr       = succ;
    tx->curr_first = tx->next_id;
    tx->confirmed  = 0;
    tx->phase_no++;
}

/* Returns the keys for the next packet and its message ID, or NULL if the peer is too far behind.
 *
 * The ID and the keys have to be chosen together, with the lock.
 * With an atomic counter, a thread could use the old keys with an ID that comes after one that was already used with the new keys.
 * The receiver would drop that packet. */
static phase *sender_reserve(sender *tx, uint64_t max_unacked, uint64_t now_ms,
                             uint64_t *msg_id, uint64_t *phase_no)
{
    phase *p = NULL;

    pthread_mutex_lock(&tx->lock);
    if (tx->next_id <= MSG_ID_MAX && tx->next_id - tx->acked < max_unacked) {
        sender_update(tx, now_ms);
        p = tx->curr;
        p->refs++;
        *msg_id   = tx->next_id++;
        *phase_no = tx->phase_no;
    }
    pthread_mutex_unlock(&tx->lock);
    return p;
}

static void sender_release(sender *tx, phase *p)
{
    pthread_mutex_lock(&tx->lock);
    phase_unref(p);
    pthread_mutex_unlock(&tx->lock);
}

/* Only call this for a packet that was accepted, or anyone could fake acknowledgments. */
static void sender_on_ack(sender *tx, uint64_t acked, uint64_t now_ms)
{
    pthread_mutex_lock(&tx->lock);
    if (acked > tx->acked && acked <= tx->next_id) {
        tx->acked = acked;
        if (!tx->confirmed && acked > tx->curr_first) {
            tx->confirmed    = 1;
            tx->confirmed_ms = now_ms;
        }
    }
    pthread_mutex_unlock(&tx->lock);
}

/* Returns the closest ID to the expected one that ends with these 16 bits (RFC 9000, appendix A.3).
 * If that's not the right one, the packet is dropped because it doesn't authenticate. */
static uint64_t expand_number(uint64_t expected, uint16_t number)
{
    uint64_t id = (expected & ~UINT64_C(0xffff)) | number;

    if (id + 0x8000 <= expected) {
        id += 0x10000;
    } else if (id > expected + 0x8000 && id >= 0x10000) {
        id -= 0x10000;
    }
    return id;
}

/* The newest message ID that was accepted, plus one, or 0 if there is none. Needs the lock.
 * A phase always starts with an ID that is newer than the ones before it, so looking at the current window is enough. */
static uint64_t receiver_expected(const receiver *rx)
{
    return rx->curr->win.has_max ? rx->curr->win.max_msg_id + 1 : 0;
}

/* Returns the keys to try, or NULL if the packet has to be dropped.
 * The key phase bit is the same for the previous and for the next phase, so the message ID tells which one it is. */
static phase *receiver_select(receiver *rx, unsigned key_phase, uint16_t number,
                              uint64_t *msg_id)
{
    phase   *p = NULL;
    uint64_t expected;

    pthread_mutex_lock(&rx->lock);
    expected = receiver_expected(rx);
    *msg_id  = expand_number(expected, number);
    if (key_phase == (rx->phase_no & 1)) {
        if (*msg_id >= rx->curr_first) {
            p = rx->curr;
        }
    } else if (*msg_id < rx->curr_first) {
        p = rx->prev;
    } else if (expected > 0 && *msg_id >= expected) {
        p = rx->next;
    }
    if (p != NULL) {
        p->refs++;
    }
    pthread_mutex_unlock(&rx->lock);
    return p;
}

/* Moves to the next phase, after an authentic packet from it. Needs the lock. */
static int receiver_promote(receiver *rx, uint64_t msg_id, uint64_t now_ms)
{
    phase *succ = phase_successor(rx->next);

    if (succ == NULL || hydro_replay_accept(&rx->next->win, msg_id) != 0) {
        phase_unref(succ);
        return -1;
    }
    phase_unref(rx->prev);
    rx->prev        = rx->curr;
    rx->curr        = rx->next;
    rx->next        = succ;
    rx->curr_first  = msg_id;
    rx->promoted_ms = now_ms;
    rx->phase_no++;
    return 0;
}

/* Accepts or rejects an authentic packet. Needs the lock.
 *
 * Another thread may have moved to the next phase since receiver_select().
 * So, look at what p is now: maybe it was the next phase, and it's already the current one.
 * Our reference prevents that address from being reused, so comparing pointers is safe. */
static int receiver_commit(receiver *rx, phase *p, uint64_t msg_id, uint64_t now_ms)
{
    const uint64_t expected = receiver_expected(rx);

    if (p == rx->next) {
        return expected > 0 && msg_id >= expected ? receiver_promote(rx, msg_id, now_ms) : -1;
    }
    if ((p == rx->curr && msg_id >= rx->curr_first) ||
        (p == rx->prev && msg_id < rx->curr_first)) {
        return hydro_replay_accept(&p->win, msg_id);
    }
    return -1;
}

/* Threads must not use the endpoint any more. */
static void endpoint_free(endpoint *ep)
{
    phase_unref(ep->tx.curr);
    phase_unref(ep->rx.prev);
    phase_unref(ep->rx.curr);
    phase_unref(ep->rx.next);
    pthread_mutex_destroy(&ep->tx.lock);
    pthread_mutex_destroy(&ep->rx.lock);
    memset(ep, 0, sizeof *ep);
}

/* The pair is always wiped, even after an error. */
static int endpoint_init(endpoint *ep, hydro_session_pair *pair)
{
    memset(ep, 0, sizeof *ep);
    if (pthread_mutex_init(&ep->tx.lock, NULL) != 0) {
        hydro_session_pair_wipe(pair);
        return -1;
    }
    if (pthread_mutex_init(&ep->rx.lock, NULL) != 0) {
        pthread_mutex_destroy(&ep->tx.lock);
        hydro_session_pair_wipe(pair);
        return -1;
    }
    ep->tx.curr = phase_new(&pair->tx);
    ep->rx.curr = phase_new(&pair->rx);
    if (ep->rx.curr != NULL) {
        ep->rx.next = phase_successor(ep->rx.curr);
    }
    hydro_session_pair_wipe(pair);
    if (ep->tx.curr == NULL || ep->rx.next == NULL) {
        endpoint_free(ep);
        return -1;
    }
    return 0;
}

/* Makes a packet of mlen + OVERHEADBYTES bytes.
 * Several threads can call this at the same time.
 * msg_id and phase_no are only there for the demo. */
static int endpoint_seal(endpoint *ep, uint8_t *dgram, size_t dgram_maxlen, size_t *dgram_len,
                         const void *m, size_t mlen, uint64_t now_ms, uint64_t *msg_id,
                         uint64_t *phase_no)
{
    uint8_t *body;
    uint64_t ack;
    phase   *p;
    int      rc;

    if (mlen > MAX_PAYLOAD || dgram_maxlen < mlen + OVERHEADBYTES) {
        return -1;
    }
    body = &dgram[HDRBYTES];
    pthread_mutex_lock(&ep->rx.lock);
    ack = receiver_expected(&ep->rx);
    pthread_mutex_unlock(&ep->rx.lock);

    p = sender_reserve(&ep->tx, mlen > 0 ? MAX_UNACKED_DATA : MAX_UNACKED, now_ms, msg_id,
                       phase_no);
    if (p == NULL) {
        return -1;
    }
    dgram[0] = (uint8_t) (FLAGS_FIXED | ((*phase_no & 1) != 0 ? FLAGS_KEY_PHASE : 0));
    dgram[1] = (uint8_t) *msg_id;
    dgram[2] = (uint8_t) (*msg_id >> 8);
    store64_le(body, ack);
    if (mlen > 0) {
        memcpy(&body[ACKBYTES], m, mlen);
    }
    rc = hydro_session_encrypt_at(&p->session, body, dgram_maxlen - HDRBYTES, body, ACKBYTES + mlen,
                                  *msg_id, dgram, HDRBYTES);
    sender_release(&ep->tx, p);
    if (rc != 0) {
        hydro_memzero(dgram, mlen + OVERHEADBYTES);
        return -1;
    }
    *dgram_len = mlen + OVERHEADBYTES;
    return 0;
}

/* Returns 0 if the packet is authentic and was not accepted before, or -1 if it has to be dropped.
 * m needs room for MAX_PAYLOAD bytes.
 * Several threads can call this at the same time. */
static int endpoint_open(endpoint *ep, uint8_t *m, size_t *mlen, const uint8_t *dgram,
                         size_t dgram_len, uint64_t now_ms)
{
    uint8_t  plain[ACKBYTES + MAX_PAYLOAD];
    uint64_t msg_id;
    phase   *p;
    size_t   plain_len;
    uint16_t number;
    int      rc;

    if (dgram_len < OVERHEADBYTES || dgram_len > OVERHEADBYTES + MAX_PAYLOAD ||
        (dgram[0] & ~FLAGS_KEY_PHASE) != FLAGS_FIXED) {
        return -1;
    }
    plain_len = dgram_len - HDRBYTES - HYDRO_TAGBYTES;
    number    = (uint16_t) (dgram[1] | (unsigned) dgram[2] << 8);
    p = receiver_select(&ep->rx, (dgram[0] & FLAGS_KEY_PHASE) != 0, number, &msg_id);
    if (p == NULL) {
        return -1;
    }
    rc = hydro_session_decrypt_at(&p->session, plain, sizeof plain, &dgram[HDRBYTES],
                                  dgram_len - HDRBYTES, msg_id, dgram, HDRBYTES);

    pthread_mutex_lock(&ep->rx.lock);
    if (rc == 0) {
        rc = receiver_commit(&ep->rx, p, msg_id, now_ms);
    }
    phase_unref(p);
    pthread_mutex_unlock(&ep->rx.lock);

    if (rc == 0) {
        sender_on_ack(&ep->tx, load64_le(plain), now_ms);
        *mlen = plain_len - ACKBYTES;
        memcpy(m, &plain[ACKBYTES], *mlen);
    }
    hydro_memzero(plain, plain_len);
    return rc;
}

/* Removes the previous keys on time, even if nothing is received. */
static void endpoint_tick(endpoint *ep, uint64_t now_ms)
{
    receiver *rx = &ep->rx;

    pthread_mutex_lock(&rx->lock);
    if (rx->prev != NULL && since(now_ms, rx->promoted_ms) >= PREV_GRACE_MS) {
        phase_unref(rx->prev);
        rx->prev = NULL;
    }
    pthread_mutex_unlock(&rx->lock);
}

/* The demo runs in rounds.
 * In every round, threads send a batch of messages in both directions, while others receive what is left of the previous batch.
 *
 * The network always does the same thing, but the threads don't, so a key update doesn't always lose the same packets. */
#define TX_THREADS      3
#define RX_THREADS      4
#define MSGS_PER_THREAD 800
#define BATCH           (TX_THREADS * MSGS_PER_THREAD)
#define ROUNDS          30
#define ROUND_MS        100
#define MESSAGES        (ROUNDS * BATCH) /* more than 65,536, so that packet numbers wrap */
#define MIN_UPDATES     2
#define MAX_PHASES      (MESSAGES / UPDATE_AFTER_MSGS + 1)
#define REORDER_SPAN    32
#define PACKETBYTES     (OVERHEADBYTES + 8)
#define MAX_UPDATE_GAP  128 /* way more than what a key update should lose */

typedef struct packet {
    size_t  len;
    uint8_t bytes[PACKETBYTES];
} packet;

typedef struct message {
    uint64_t msg_id;
    uint64_t phase_no;
    unsigned delivered;
    int      arrived; /* the network didn't lose it */
} message;

/* One direction. The content of message n is n. */
typedef struct path {
    const char     *name;
    endpoint       *from;
    endpoint       *to;
    message         messages[MESSAGES];
    packet          sent[BATCH]; /* sorted by message ID */
    size_t          sent_numbers[BATCH];
    packet          delayed[BATCH];
    size_t          delayed_len;
    packet          inbox[3 * BATCH];
    size_t          inbox_len;
    size_t          forged;
    uint64_t        tx_first[MAX_PHASES]; /* first ID of each phase, for the sender */
    uint64_t        rx_first[MAX_PHASES]; /* same thing, for the receiver */
    pthread_mutex_t lock; /* for what follows, and for messages[].delivered */
    size_t          inbox_pos;
    size_t          rejected;
    int             garbage; /* something that is not a message was accepted */
} path;

typedef struct job {
    pthread_t thread;
    path     *net;
    unsigned  round;
    unsigned  index;
    uint64_t  now_ms;
    int       failed;
} job;

static endpoint endpoints[2];
static path     paths[2];

/* The message IDs of a batch are consecutive, so every thread writes to its own entries of sent[], without a lock. */
static void *demo_sender(void *arg)
{
    job     *j   = arg;
    path    *net = j->net;
    uint8_t  payload[8];
    uint8_t  dgram[PACKETBYTES];
    uint64_t msg_id;
    uint64_t phase_no;
    size_t   first = (size_t) j->round * BATCH;
    size_t   len;
    size_t   n;
    size_t   i;

    for (i = 0; i < MSGS_PER_THREAD; i++) {
        n = first + (size_t) j->index * MSGS_PER_THREAD + i;
        store64_le(payload, n);
        if (endpoint_seal(net->from, dgram, sizeof dgram, &len, payload, sizeof payload,
                          j->now_ms, &msg_id, &phase_no) != 0 ||
            msg_id < first || msg_id - first >= BATCH) {
            j->failed = 1;
            break;
        }
        net->messages[n].msg_id           = msg_id;
        net->messages[n].phase_no         = phase_no;
        net->sent_numbers[msg_id - first] = n;
        net->sent[msg_id - first].len     = len;
        memcpy(net->sent[msg_id - first].bytes, dgram, len);
    }
    return NULL;
}

static void *demo_receiver(void *arg)
{
    job          *j   = arg;
    path         *net = j->net;
    const packet *pkt;
    uint8_t       m[MAX_PAYLOAD];
    uint64_t      n;
    size_t        mlen;
    int           rc;

    for (;;) {
        pthread_mutex_lock(&net->lock);
        pkt = net->inbox_pos < net->inbox_len ? &net->inbox[net->inbox_pos++] : NULL;
        pthread_mutex_unlock(&net->lock);
        if (pkt == NULL) {
            return NULL;
        }
        rc = endpoint_open(net->to, m, &mlen, pkt->bytes, pkt->len, j->now_ms);
        pthread_mutex_lock(&net->lock);
        if (rc != 0) {
            net->rejected++;
        } else if (mlen == 8 && (n = load64_le(m)) < MESSAGES) {
            net->messages[n].delivered++;
        } else {
            net->garbage = 1;
        }
        pthread_mutex_unlock(&net->lock);
    }
}

static int run_threads(unsigned round, uint64_t now_ms)
{
    job    jobs[2 * (TX_THREADS + RX_THREADS)];
    size_t count  = 0;
    size_t i;
    int    failed = 0;

    for (i = 0; i < sizeof jobs / sizeof jobs[0] && !failed; i++) {
        const unsigned index   = (unsigned) (i / 2);
        const int      sending = index < TX_THREADS;
        job           *j       = &jobs[count];

        if (sending && round >= ROUNDS) {
            continue;
        }
        j->net    = &paths[i % 2];
        j->round  = round;
        j->index  = index;
        j->now_ms = now_ms;
        j->failed = 0;
        if (pthread_create(&j->thread, NULL, sending ? demo_sender : demo_receiver, j) != 0) {
            fprintf(stderr, "quic_key_update: cannot start a thread\n");
            failed = 1;
        } else {
            count++;
        }
    }
    for (i = 0; i < count; i++) {
        (void) pthread_join(jobs[i].thread, NULL);
        if (jobs[i].failed) {
            fprintf(stderr, "quic_key_update: cannot send on path %s\n", jobs[i].net->name);
            failed = 1;
        }
    }
    return failed ? -1 : 0;
}

static void path_push(path *net, const packet *pkt)
{
    net->inbox[net->inbox_len++] = *pkt;
}

/* Fills the inbox for the next round, when no threads are running. */
static void path_transfer(path *net, unsigned round)
{
    uint8_t seed[HYDRO_SEEDBYTES] = { 0 };
    uint8_t fate[BATCH];
    uint8_t dice[3 * BATCH];
    packet  tmp;
    size_t  sent = round < ROUNDS ? BATCH : 0;
    size_t  i;
    size_t  j;

    seed[0] = (uint8_t) round;
    seed[1] = net == &paths[1];
    hydro_random_buf_deterministic(fate, sizeof fate, seed);
    seed[2] = 1;
    hydro_random_buf_deterministic(dice, sizeof dice, seed);

    net->inbox_len = 0;
    net->inbox_pos = 0;
    for (i = 0; i < net->delayed_len; i++) {
        path_push(net, &net->delayed[i]);
    }
    net->delayed_len = 0;

    for (i = 0; i < sent; i++) {
        const packet *pkt = &net->sent[i];

        if (fate[i] < 8) {
            continue; /* lost */
        }
        net->messages[net->sent_numbers[i]].arrived = 1;
        if (fate[i] < 24) { /* late, or repeated in the next round */
            net->delayed[net->delayed_len++] = *pkt;
            if (fate[i] < 16) {
                continue;
            }
        } else if (fate[i] < 32) {
            path_push(net, pkt);
        } else if (fate[i] < 40) {
            tmp = *pkt;
            tmp.bytes[0] ^= FLAGS_KEY_PHASE;
            path_push(net, &tmp);
            net->forged++;
        }
        path_push(net, pkt);
    }
    /* This shuffles small blocks, so that packets don't move too far. */
    for (i = 0; i < net->inbox_len; i++) {
        j   = i - dice[i] % (i % REORDER_SPAN + 1);
        tmp = net->inbox[i];
        net->inbox[i] = net->inbox[j];
        net->inbox[j] = tmp;
    }
}

/* There are several rounds between two updates, so checking after each round is enough. */
static void path_note_phases(path *net)
{
    const sender   *tx = &net->from->tx;
    const receiver *rx = &net->to->rx;

    if (tx->phase_no < MAX_PHASES) {
        net->tx_first[tx->phase_no] = tx->curr_first;
    }
    if (rx->phase_no < MAX_PHASES) {
        net->rx_first[rx->phase_no] = rx->curr_first;
    }
}

/* Anyone can flip the key phase bit of the newest packet, to make it look like the first one of the next phase.
 * That must not start the next phase, and the original packet must still be accepted, only once. */
static int check_flipped_bit(path *net, uint64_t now_ms)
{
    static const uint8_t payload[4] = { 0x70, 0x69, 0x6e, 0x67 };
    const uint64_t       phase_no   = net->to->rx.phase_no;
    uint8_t              m[MAX_PAYLOAD];
    uint8_t              dgram[OVERHEADBYTES + sizeof payload];
    uint64_t             msg_id;
    uint64_t             sent_phase;
    size_t               len;
    size_t               mlen;

    if (endpoint_seal(net->from, dgram, sizeof dgram, &len, payload, sizeof payload, now_ms,
                      &msg_id, &sent_phase) != 0) {
        return -1;
    }
    dgram[0] ^= FLAGS_KEY_PHASE;
    if (endpoint_open(net->to, m, &mlen, dgram, len, now_ms) == 0 ||
        net->to->rx.phase_no != phase_no) {
        fprintf(stderr, "quic_key_update: %s: a forged key phase was believed\n", net->name);
        return -1;
    }
    dgram[0] ^= FLAGS_KEY_PHASE;
    if (endpoint_open(net->to, m, &mlen, dgram, len, now_ms) != 0 || mlen != sizeof payload ||
        memcmp(m, payload, sizeof payload) != 0 ||
        endpoint_open(net->to, m, &mlen, dgram, len, now_ms) == 0) {
        fprintf(stderr, "quic_key_update: %s: the original of a forged packet was not "
                        "accepted exactly once\n",
                net->name);
        return -1;
    }
    return 0;
}

/* Messages that arrived must have been delivered once, except the ones that a key update dropped. */
static int path_check(const path *net)
{
    const uint64_t updates   = net->from->tx.phase_no;
    size_t         delivered = 0;
    size_t         lost      = 0;
    size_t         skipped   = 0;
    size_t         wrong     = 0;
    size_t         i;

    for (i = 0; i < MESSAGES; i++) {
        const message *msg      = &net->messages[i];
        const int      too_late = msg->msg_id < net->rx_first[msg->phase_no];

        wrong += msg->delivered != (unsigned) (msg->arrived && !too_late);
        delivered += msg->delivered;
        lost += !msg->arrived;
        skipped += msg->arrived && too_late;
    }
    printf("%s: %lu messages, %lu lost, %lu delivered, %lu skipped by %lu key updates; "
           "%lu packets rejected, %lu of them forged\n",
           net->name, (unsigned long) MESSAGES, (unsigned long) lost, (unsigned long) delivered,
           (unsigned long) skipped, (unsigned long) updates, (unsigned long) net->rejected,
           (unsigned long) net->forged);
    if (wrong > 0 || net->garbage) {
        fprintf(stderr, "quic_key_update: %s: %lu messages were not delivered as expected\n",
                net->name, (unsigned long) wrong);
        return -1;
    }
    if (updates < MIN_UPDATES || updates >= MAX_PHASES || net->to->rx.phase_no != updates) {
        fprintf(stderr, "quic_key_update: %s: the sender updated its keys %lu times and the "
                        "receiver %lu times\n",
                net->name, (unsigned long) updates, (unsigned long) net->to->rx.phase_no);
        return -1;
    }
    for (i = 1; i <= updates; i++) {
        if (net->rx_first[i] < net->tx_first[i] ||
            net->rx_first[i] - net->tx_first[i] >= MAX_UPDATE_GAP) {
            fprintf(stderr, "quic_key_update: %s: key update %lu skipped too many packets\n",
                    net->name, (unsigned long) i);
            return -1;
        }
    }
    return 0;
}

/* Don't copy this: a real endpoint needs hydro_kx, as explained at the top. */
static int make_pairs(hydro_session_pair *a, hydro_session_pair *b)
{
    hydro_session setup_a = { 0 };
    hydro_session setup_b = { 0 };
    uint8_t       psk[HYDRO_KEYBYTES];
    uint8_t       header[HYDRO_SESSION_HEADERBYTES];
    int           ok;

    hydro_keygen(psk);
    ok = hydro_session_init(&setup_a, header, ctx_link, psk) == 0 &&
         hydro_session_split(&setup_a, a, HYDRO_ROLE_INITIATOR) == 0 &&
         hydro_session_open(&setup_b, header, sizeof header, ctx_link, psk) == 0 &&
         hydro_session_split(&setup_b, b, HYDRO_ROLE_RESPONDER) == 0;
    hydro_memzero(psk, sizeof psk);
    hydro_session_wipe(&setup_a);
    hydro_session_wipe(&setup_b);
    return ok ? 0 : -1;
}

static int run_demo(void)
{
    uint64_t now_ms = 0;
    unsigned round;
    size_t   i;
    int      ok = 1;

    /* The last batch and its delayed packets need two more rounds. */
    for (round = 0; round < ROUNDS + 2; round++) {
        if (run_threads(round, now_ms) != 0) {
            return -1;
        }
        now_ms += ROUND_MS;
        for (i = 0; i < 2; i++) {
            endpoint_tick(&endpoints[i], now_ms);
            path_note_phases(&paths[i]);
            path_transfer(&paths[i], round);
        }
    }
    for (i = 0; i < 2; i++) {
        ok &= check_flipped_bit(&paths[i], now_ms) == 0;
        ok &= path_check(&paths[i]) == 0;
    }
    return ok ? 0 : -1;
}

int main(void)
{
    hydro_session_pair pair_a = { 0 };
    hydro_session_pair pair_b = { 0 };
    size_t             i;
    int                ready;
    int                rc = -1;

    if (hydro_init() != 0) {
        fprintf(stderr, "quic_key_update: the system random generator is unavailable\n");
        return 1;
    }
    ready = make_pairs(&pair_a, &pair_b) == 0 && endpoint_init(&endpoints[0], &pair_a) == 0;
    if (ready && endpoint_init(&endpoints[1], &pair_b) != 0) {
        endpoint_free(&endpoints[0]);
        ready = 0;
    }
    hydro_session_pair_wipe(&pair_a);
    hydro_session_pair_wipe(&pair_b);
    for (i = 0; i < 2; i++) {
        paths[i].name = i == 0 ? "A to B" : "B to A";
        paths[i].from = &endpoints[i];
        paths[i].to   = &endpoints[1 - i];
    }
    if (!ready) {
        fprintf(stderr, "quic_key_update: cannot set up the endpoints\n");
        return 1;
    }
    if (pthread_mutex_init(&paths[0].lock, NULL) == 0) {
        if (pthread_mutex_init(&paths[1].lock, NULL) == 0) {
            rc = run_demo();
            pthread_mutex_destroy(&paths[1].lock);
        }
        pthread_mutex_destroy(&paths[0].lock);
    }
    endpoint_free(&endpoints[0]);
    endpoint_free(&endpoints[1]);
    return rc == 0 ? 0 : 1;
}
