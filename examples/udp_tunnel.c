/*
 * udp_tunnel.c: a multi-client IP tunnel over UDP, built on libhydrogen v2.
 *
 * The server carries IP packets for enrolled client devices.
 * Every client has a static hydro_kx keypair whose public key the operator enrolled on the server, and pins the server's static public key.
 * Sessions come from KK handshakes that the client starts: the server finds the client in its keyring with hydro_kx_kk_2_keyring, holds a pending session, and treats the client as authenticated only once a frame from it admits that pending session.
 * Clients re-handshake every two minutes, like WireGuard.
 * The old and new sessions overlap for a few seconds, which works because every datagram names the session it belongs to.
 *
 * Wire format (integers little-endian):
 *
 *   Packet 1 slice   01 | attempt_id:4 | frag:1 | nfrags:1 | bytes
 *   Packet 2 slice   02 | attempt_id:4 | session_id:4 | frag:1 | nfrags:1 | bytes
 *   data             03 | session_id:4 | msg_id:8 | ciphertext | tag:HYDRO_TAGBYTES
 *
 * The session ID is the first four bytes of the session's binding, so both sides already know it.
 * If one of them already has a session with that ID, it drops the new one, and the client tries again.
 * The ID only selects a session or a pending session, and the AEAD decides.
 * attempt_id is a random number that the client picks for every handshake.
 * The IDs next to the slices aren't authenticated, so they only tell which slices go together.
 * The source address is never trusted for security: the server replies to wherever the newest authentic frame of a session came from, so clients can roam, and a forged address costs at most a reply sent to the wrong place.
 * Data frames are sealed with hydro_session_encrypt_at under msg_id, with the first five bytes as associated data.
 * An empty data frame is a keepalive, and the server echoes the ones it gets on a client's live session.
 * With the default 32-byte tags, KK packets are 2,313 and 2,208 bytes, so each travels as two slices that fit a 1,280-byte IPv6 path without IP fragmentation.
 * Data frames are up to 1,445 bytes with the 1,400-byte tunnel MTU, so the path MTU must be at least 1,493 bytes over IPv6, an ordinary 1,500-byte path.
 *
 * Assumptions: client key IDs are unique and nonzero (kk_2_keyring requires it, and enrollment checks it), clock_ms is monotonic, and the platform provides the extern functions declared below.
 * A server exposed to floods of Packet 1 would also want a return-routability cookie before running kk_2_keyring; this one only caps and recycles its pending sessions.
 */
#define _POSIX_C_SOURCE 200809L

#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "hydrogen.h"

#ifdef HYDRO_NO_PQ
#error "udp_tunnel needs the post-quantum suite for its KK handshakes"
#endif

typedef enum control_op { CMD_ENROLL, CMD_REVOKE, CMD_SHUTDOWN } control_op;

typedef struct control_cmd {
    control_op op;
    uint32_t   key_id;                      /* CMD_REVOKE */
    size_t     pk_len;                      /* CMD_ENROLL: length the operator supplied */
    uint8_t    pk[HYDRO_KX_PUBLICKEYBYTES]; /* CMD_ENROLL */
} control_cmd;

/* Monotonic milliseconds from an arbitrary origin. */
extern uint64_t clock_ms(void);
/* A descriptor that polls readable whenever tun_read has a packet queued. */
extern int tun_fd(void);
/* Takes one queued IP packet without blocking: 1 with *len set, 0 if none, -1 on error. */
extern int tun_read(uint8_t *buf, size_t cap, size_t *len);
/* Hands one IP packet to the system; safe to call from several threads at once. */
extern int tun_write(const uint8_t *pkt, size_t len);
/* Loads this host's own hydro_kx secret key from protected storage: 0 or -1. */
extern int load_secret_key(hydro_kx_secret_key *sk);
/* Client: loads the server's pinned public key: 0 or -1. */
extern int load_server_pk(uint8_t pk[HYDRO_KX_PUBLICKEYBYTES]);
/* Client: opens a UDP socket and resolves the server's address: the socket, or -1. */
extern int client_socket(struct sockaddr_storage *server, socklen_t *server_len);
/* Client: 1 once the user asked the tunnel to go down, else 0. */
extern int client_stop_requested(void);
/* Server: a new UDP socket bound to the tunnel port with SO_REUSEPORT set, or -1. */
extern int server_socket(void);
/* Server: the enrolled client an outbound IP packet is routed to: 0 with *key_id set, or -1. */
extern int route_lookup(const uint8_t *pkt, size_t len, uint32_t *key_id);
/* Server: 1 if the source address of an inbound IP packet belongs to client key_id, else 0. */
extern int route_source_ok(uint32_t key_id, const uint8_t *pkt, size_t len);
/* Server: waits up to timeout_ms for an operator command: 1 with *cmd set, 0 on timeout, -1 once the channel is closed. */
extern int control_next(control_cmd *cmd, int timeout_ms);

int udp_tunnel_server(void);
int udp_tunnel_client(void);

#define TYPE_HS_INIT 0x01
#define TYPE_HS_RESP 0x02
#define TYPE_DATA    0x03

#define INIT_HDRBYTES  7  /* type, attempt_id, frag, nfrags */
#define RESP_HDRBYTES  11 /* type, attempt_id, session_id, frag, nfrags */
#define DATA_HDRBYTES  13 /* type, session_id, msg_id */
#define DATA_ADBYTES   5  /* type, session_id */
#define SLICE_BYTES    ((HYDRO_KX_KK_PACKET1BYTES + 1) / 2) /* the longest packet, in two */
#define TUN_MTU        1400
#define MAX_DGRAMBYTES (DATA_HDRBYTES + TUN_MTU + HYDRO_TAGBYTES)
#define RX_BUFBYTES    2048
#define REPLAY_WORDS   128 /* 8,128-packet window, like WireGuard */

#define TICK_MS            100
#define TUN_BATCH          64
#define HS_RETX_MS         1000
#define HS_ATTEMPT_MS      10000
#define PENDING_TIMEOUT_MS 10000
/* The client runs kk_3 after the server registered its pending session, so by the time the client gives up on an unconfirmed session, the server can no longer admit it. */
#define CONFIRM_TIMEOUT_MS PENDING_TIMEOUT_MS
/* The client keeps sending on the old session until the new one is confirmed, so the server keeps receiving on it for longer than that. */
#define PREV_GRACE_MS     (CONFIRM_TIMEOUT_MS + 5000)
#define KEEPALIVE_MS      25000
#define DEAD_AFTER_MS     (3 * KEEPALIVE_MS)
#define REKEY_AFTER_MS    120000
#define REJECT_AFTER_MS   180000
#define REKEY_AFTER_MSGS  (UINT64_C(1) << 60)
#define REJECT_AFTER_MSGS (UINT64_C(1) << 62)

#define WORKERS         4 /* receive threads, one per core */
#define MAX_PENDING     256
#define MAX_REASM       64
#define SESSION_BUCKETS 1024
#define CLIENT_BUCKETS  1024

static const char ctx_kx[HYDRO_CONTEXTBYTES] = {
    0x75, 0x64, 0x70, 0x74, 0x75, 0x6e, 0x6b, 0x6b /* "udptunkk" */
};
static const char ctx_pkt1[HYDRO_CONTEXTBYTES] = {
    0x75, 0x64, 0x70, 0x74, 0x70, 0x6b, 0x74, 0x31 /* "udptpkt1" */
};

static void store32_le(uint8_t b[4], uint32_t v)
{
    int i;

    for (i = 0; i < 4; i++) {
        b[i] = (uint8_t) (v >> (8 * i));
    }
}

static uint32_t load32_le(const uint8_t b[4])
{
    return (uint32_t) b[0] | (uint32_t) b[1] << 8 | (uint32_t) b[2] << 16 |
           (uint32_t) b[3] << 24;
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

typedef struct reasm {
    uint8_t  buf[HYDRO_KX_KK_PACKET1BYTES];
    size_t   len;
    unsigned have;
} reasm;

static unsigned slice_count(size_t total)
{
    return (unsigned) ((total + SLICE_BYTES - 1) / SLICE_BYTES);
}

static size_t slice_len(size_t total, unsigned idx)
{
    size_t off = (size_t) idx * SLICE_BYTES;

    return total - off < SLICE_BYTES ? total - off : SLICE_BYTES;
}

/* Every slice of a total-byte message has a fixed length, so a complete reassembly always holds exactly total bytes. */
static int slice_ok(size_t total, unsigned idx, unsigned cnt, size_t len)
{
    return cnt == slice_count(total) && idx < cnt && len == slice_len(total, idx);
}

/* Adds a slice that passed slice_ok; returns 1 once the message is complete. */
static int reasm_add(reasm *r, size_t total, unsigned idx, const uint8_t *slice, size_t len)
{
    if ((r->have & (1U << idx)) == 0) {
        memcpy(&r->buf[(size_t) idx * SLICE_BYTES], slice, len);
        r->have |= 1U << idx;
        r->len += len;
    }
    return r->have == (1U << slice_count(total)) - 1;
}

static void send_slices(int sock, const struct sockaddr *to, socklen_t to_len,
                        const uint8_t *prefix, size_t prefix_len,
                        const uint8_t *msg, size_t msg_len)
{
    uint8_t  dgram[RESP_HDRBYTES + SLICE_BYTES];
    unsigned cnt = slice_count(msg_len);
    unsigned i;

    for (i = 0; i < cnt; i++) {
        size_t len = slice_len(msg_len, i);

        memcpy(dgram, prefix, prefix_len);
        dgram[prefix_len]     = (uint8_t) i;
        dgram[prefix_len + 1] = (uint8_t) cnt;
        memcpy(&dgram[prefix_len + 2], &msg[(size_t) i * SLICE_BYTES], len);
        (void) sendto(sock, dgram, prefix_len + 2 + len, 0, to, to_len);
    }
}

static int seal_data(uint8_t dgram[RX_BUFBYTES], size_t *dgram_len, const hydro_session *tx,
                     uint32_t session_id, uint64_t msg_id, const void *m, size_t mlen)
{
    dgram[0] = TYPE_DATA;
    store32_le(&dgram[1], session_id);
    store64_le(&dgram[5], msg_id);
    if (hydro_session_encrypt_at(tx, &dgram[DATA_HDRBYTES], RX_BUFBYTES - DATA_HDRBYTES, m,
                                 mlen, msg_id, dgram, DATA_ADBYTES) != 0) {
        return -1;
    }
    *dgram_len = DATA_HDRBYTES + mlen + HYDRO_TAGBYTES;
    return 0;
}

/*
 * Server.
 *
 * Locks, always taken in this order:
 *   admit_lock  pending sessions, the published keyring, and every
 *               admit_at call; this is the serialization the 5.7 rotation
 *               rule asks for
 *   reg_lock    the session ID table (pending and live sessions) and the
 *               client records
 *   s->lock     one session's replay window, send counter, endpoint, and
 *               reference count
 * frag_lock only guards Packet 1 reassembly and is never held with another.
 *
 * Receive threads decrypt with hydro_session_decrypt_at on published sessions without any lock, and take s->lock to accept the message ID and move the endpoint.
 * A published session's pair is never modified: retiring it unpublishes it, and the last thread to drop its reference wipes it.
 */

typedef struct tsession {
    struct tsession        *next;    /* ID table chain, under reg_lock */
    hydro_session_pending   pending; /* until admission, under admit_lock */
    hydro_session_pair      pair;    /* written by admission, then read-only */
    hydro_replay_window     win;     /* admit_at's fresh window, then the live one */
    uint64_t                win_words[REPLAY_WORDS];
    pthread_mutex_t         lock;
    uint64_t                next_tx_id;
    uint64_t                rx_max;
    struct sockaddr_storage peer_addr;
    socklen_t               peer_addr_len;
    unsigned                refs;
    int                     retired;
    int                     is_live;
    int                     is_pending; /* under reg_lock */
    uint32_t                id;         /* fixed before the session can be found */
    uint32_t                attempt_id;
    uint32_t                key_id;
    uint64_t                hs_seq;
    uint64_t                born_ms;
    uint64_t                demoted_ms; /* under reg_lock */
    uint8_t                 pkt1_hash[32];
    uint8_t                 pkt2[HYDRO_KX_KK_PACKET2BYTES];
} tsession;

/* The enrolled-client keyring as kk_2_keyring reads it, plus the key ID at each index.
 * A published keyring is never modified; rotation publishes a new one. */
typedef struct keyring {
    uint64_t  gen;
    size_t    count;
    unsigned  refs; /* under admit_lock: one while published, one per running lookup */
    uint8_t  *pks;
    uint32_t *key_ids;
} keyring;

typedef struct client {
    struct client *next;
    uint32_t       key_id;
    uint64_t       installed_seq; /* hs_seq of the last session installed, 0 before any */
    tsession      *live;          /* sends and receives */
    tsession      *prev;          /* receives for PREV_GRACE_MS after a rekey */
} client;

typedef struct worker {
    pthread_t thread;
    int       sock;
    uint8_t   rx[RX_BUFBYTES];
    uint8_t   tx[RX_BUFBYTES];
    uint8_t   plain[RX_BUFBYTES];
    uint8_t   pkt1[HYDRO_KX_KK_PACKET1BYTES];
    uint8_t   pkt2[HYDRO_KX_KK_PACKET2BYTES];
} worker;

typedef struct srv_reasm {
    reasm                   r;
    uint32_t                attempt_id;
    struct sockaddr_storage from;
    socklen_t               from_len;
    uint64_t                started_ms;
    int                     used;
} srv_reasm;

static pthread_mutex_t admit_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t reg_lock   = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t frag_lock  = PTHREAD_MUTEX_INITIALIZER;

static hydro_kx_keypair srv_kp;
static keyring         *published; /* NULL while nobody is enrolled */
/* Both only count up, and 64 bits outlast any server, so neither wraps. */
static uint64_t         last_gen;
static uint64_t         last_hs_seq;
static tsession        *pending[MAX_PENDING];
static tsession        *sessions[SESSION_BUCKETS];
static client          *clients[CLIENT_BUCKETS];
static int              srv_stopping;
static srv_reasm        srv_reasms[MAX_REASM];
static worker           workers[WORKERS];

/* Threads stamp times under locks they take after reading the clock, so a stamp can be a little newer than the reader's now. */
static uint64_t since(uint64_t now, uint64_t then)
{
    return now > then ? now - then : 0;
}

static int server_stopping(void)
{
    int stop;

    pthread_mutex_lock(&reg_lock);
    stop = srv_stopping;
    pthread_mutex_unlock(&reg_lock);
    return stop;
}

static void tsession_destroy(tsession *s)
{
    hydro_session_pending_wipe(&s->pending);
    hydro_session_pair_wipe(&s->pair);
    pthread_mutex_destroy(&s->lock);
    hydro_memzero(s, sizeof *s);
    free(s);
}

static tsession *tsession_new(void)
{
    tsession *s = calloc(1, sizeof *s);

    if (s == NULL) {
        return NULL;
    }
    if (pthread_mutex_init(&s->lock, NULL) != 0) {
        free(s);
        return NULL;
    }
    /* admit_at needs a window of its own, with its own bitmap, that is still unused; it becomes the live window, so it is set up where it stays. */
    if (hydro_replay_init(&s->win, s->win_words, REPLAY_WORDS) != 0) {
        tsession_destroy(s);
        return NULL;
    }
    return s;
}

/* With reg_lock held, while s can still be found. */
static void tsession_get(tsession *s)
{
    pthread_mutex_lock(&s->lock);
    s->refs++;
    pthread_mutex_unlock(&s->lock);
}

static void tsession_put(tsession *s)
{
    int dead;

    pthread_mutex_lock(&s->lock);
    dead = --s->refs == 0 && s->retired;
    pthread_mutex_unlock(&s->lock);
    if (dead) {
        tsession_destroy(s);
    }
}

static tsession **session_bucket(uint32_t id)
{
    return &sessions[id % SESSION_BUCKETS];
}

static tsession *session_find(uint32_t id)
{
    tsession *s = *session_bucket(id);

    while (s != NULL && s->id != id) {
        s = s->next;
    }
    return s;
}

/* A live session with a reference, or NULL with *pending_id telling whether the ID belongs to a pending session.
 * Pending IDs share the table so that frames for unknown IDs are dropped without touching admit_lock. */
static tsession *session_get(uint32_t id, int *pending_id)
{
    tsession *s;

    pthread_mutex_lock(&reg_lock);
    s           = session_find(id);
    *pending_id = s != NULL && s->is_pending;
    if (*pending_id) {
        s = NULL;
    } else if (s != NULL) {
        tsession_get(s);
    }
    pthread_mutex_unlock(&reg_lock);
    return s;
}

/* Makes a pending session visible, or returns -1 if another one has its ID.
 * admit_lock held. */
static int session_link(tsession *s)
{
    int ret = -1;

    s->id         = load32_le(s->pending.binding);
    s->is_pending = 1;
    pthread_mutex_lock(&reg_lock);
    if (session_find(s->id) == NULL) {
        s->next                = *session_bucket(s->id);
        *session_bucket(s->id) = s;
        ret                    = 0;
    }
    pthread_mutex_unlock(&reg_lock);
    return ret;
}

/* reg_lock held. */
static void session_unlink(tsession *s)
{
    tsession **p = session_bucket(s->id);

    while (*p != s) {
        p = &(*p)->next;
    }
    *p = s->next;
}

/* Unpublishes s; it is wiped as soon as no thread holds a reference.
 * reg_lock held. */
static void tsession_retire(tsession *s)
{
    int dead;

    session_unlink(s);
    pthread_mutex_lock(&s->lock);
    s->retired = 1;
    s->is_live = 0;
    dead       = s->refs == 0;
    pthread_mutex_unlock(&s->lock);
    if (dead) {
        tsession_destroy(s);
    }
}

static client **client_bucket(uint32_t key_id)
{
    return &clients[key_id % CLIENT_BUCKETS];
}

static client *client_find(uint32_t key_id)
{
    client *c = *client_bucket(key_id);

    while (c != NULL && c->key_id != key_id) {
        c = c->next;
    }
    return c;
}

/* admit_lock held. */
static tsession *pending_by_id(uint32_t id, size_t *slot)
{
    size_t i;

    for (i = 0; i < MAX_PENDING; i++) {
        if (pending[i] != NULL && pending[i]->id == id) {
            *slot = i;
            return pending[i];
        }
    }
    return NULL;
}

/* admit_lock held. */
static void pending_drop(size_t slot)
{
    pthread_mutex_lock(&reg_lock);
    session_unlink(pending[slot]);
    pthread_mutex_unlock(&reg_lock);
    tsession_destroy(pending[slot]);
    pending[slot] = NULL;
}

/* A free pending slot, recycling the oldest pending session when all are taken: anyone who knows the server's public key can make Packet 1s that kk_2_keyring accepts, so refusing new ones would let them lock everybody out.
 * admit_lock held. */
static size_t pending_slot(void)
{
    size_t i;
    size_t oldest = 0;

    for (i = 0; i < MAX_PENDING; i++) {
        if (pending[i] == NULL) {
            return i;
        }
        if (pending[i]->born_ms < pending[oldest]->born_ms) {
            oldest = i;
        }
    }
    pending_drop(oldest);
    return oldest;
}

static void keyring_free(keyring *kr)
{
    if (kr != NULL) {
        free(kr->pks);
        free(kr->key_ids);
        free(kr);
    }
}

static void keyring_put(keyring *kr)
{
    if (kr != NULL && --kr->refs == 0) {
        keyring_free(kr);
    }
}

static keyring *keyring_alloc(size_t count)
{
    keyring *kr;

    if (count == 0 || count > SIZE_MAX / HYDRO_KX_PUBLICKEYBYTES ||
        (kr = calloc(1, sizeof *kr)) == NULL) {
        return NULL;
    }
    kr->count   = count;
    kr->pks     = malloc(count * HYDRO_KX_PUBLICKEYBYTES);
    kr->key_ids = malloc(count * sizeof *kr->key_ids);
    if (kr->pks == NULL || kr->key_ids == NULL) {
        keyring_free(kr);
        return NULL;
    }
    return kr;
}

/* Index of key_id in the published keyring, or *count if it is not enrolled.
 * admit_lock held. */
static size_t keyring_find(uint32_t key_id, size_t *count)
{
    size_t i;

    *count = published != NULL ? published->count : 0;
    for (i = 0; i < *count && published->key_ids[i] != key_id; i++) {
    }
    return i;
}

/* The 5.7 rotation rule: a kk_2_keyring index only means something against the array it came from, so unless `next` keeps every published entry at its index, every pending session made from the old array is wiped first.
 * Lookups still running on the old array fail the generation check either way.
 * admit_lock held. */
static void keyring_publish(keyring *next)
{
    const int keeps_indexes =
        published == NULL ||
        (next != NULL && next->count >= published->count &&
         memcmp(next->pks, published->pks, published->count * HYDRO_KX_PUBLICKEYBYTES) == 0 &&
         memcmp(next->key_ids, published->key_ids,
                published->count * sizeof *next->key_ids) == 0);
    size_t i;

    for (i = 0; i < MAX_PENDING && !keeps_indexes; i++) {
        if (pending[i] != NULL) {
            pending_drop(i);
        }
    }
    if (next != NULL) {
        next->gen  = ++last_gen;
        next->refs = 1;
    }
    keyring_put(published);
    published = next;
}

static void server_enroll(const control_cmd *cmd)
{
    keyring *next;
    client  *c;
    uint32_t key_id;
    size_t   count;
    size_t   i;

    /* kk_2_keyring would treat a malformed entry as a lookup miss, which the operator would never hear about. */
    if (hydro_kx_pk_validate(cmd->pk, cmd->pk_len) != 0) {
        fprintf(stderr, "udp_tunnel: not enrolling the client: its public key is malformed\n");
        return;
    }
    key_id = hydro_header_key_id(cmd->pk);
    if (key_id == HYDRO_KEY_ID_ANONYMOUS) {
        fprintf(stderr, "udp_tunnel: not enrolling the client: its key ID is 0, and the "
                        "server finds clients by key ID; give the device a nonzero one\n");
        return;
    }

    pthread_mutex_lock(&admit_lock);
    i = keyring_find(key_id, &count);
    if (i < count) {
        pthread_mutex_unlock(&admit_lock);
        fprintf(stderr, "udp_tunnel: not enrolling the client: key ID %08lx is already "
                        "enrolled; give the new device another key ID\n",
                (unsigned long) key_id);
        return;
    }
    next = keyring_alloc(count + 1);
    c    = calloc(1, sizeof *c);
    if (next == NULL || c == NULL) {
        pthread_mutex_unlock(&admit_lock);
        keyring_free(next);
        free(c);
        fprintf(stderr, "udp_tunnel: not enrolling the client: out of memory\n");
        return;
    }
    if (count > 0) {
        memcpy(next->pks, published->pks, count * HYDRO_KX_PUBLICKEYBYTES);
        memcpy(next->key_ids, published->key_ids, count * sizeof *next->key_ids);
    }
    memcpy(&next->pks[count * HYDRO_KX_PUBLICKEYBYTES], cmd->pk, HYDRO_KX_PUBLICKEYBYTES);
    next->key_ids[count] = key_id;
    c->key_id            = key_id;

    keyring_publish(next);
    pthread_mutex_lock(&reg_lock);
    c->next                = *client_bucket(key_id);
    *client_bucket(key_id) = c;
    pthread_mutex_unlock(&reg_lock);
    pthread_mutex_unlock(&admit_lock);
}

static void server_revoke(uint32_t key_id)
{
    keyring *next = NULL;
    client **p;
    client  *c;
    size_t   count;
    size_t   i;

    pthread_mutex_lock(&admit_lock);
    i = keyring_find(key_id, &count);
    if (i == count) {
        pthread_mutex_unlock(&admit_lock);
        fprintf(stderr, "udp_tunnel: key ID %08lx is not enrolled; nothing to revoke\n",
                (unsigned long) key_id);
        return;
    }
    if (count > 1) {
        if ((next = keyring_alloc(count - 1)) == NULL) {
            pthread_mutex_unlock(&admit_lock);
            fprintf(stderr, "udp_tunnel: out of memory; key ID %08lx is still enrolled\n",
                    (unsigned long) key_id);
            return;
        }
        memcpy(next->pks, published->pks, i * HYDRO_KX_PUBLICKEYBYTES);
        memcpy(&next->pks[i * HYDRO_KX_PUBLICKEYBYTES],
               &published->pks[(i + 1) * HYDRO_KX_PUBLICKEYBYTES],
               (count - 1 - i) * HYDRO_KX_PUBLICKEYBYTES);
        memcpy(next->key_ids, published->key_ids, i * sizeof *next->key_ids);
        memcpy(&next->key_ids[i], &published->key_ids[i + 1],
               (count - 1 - i) * sizeof *next->key_ids);
    }

    keyring_publish(next);
    pthread_mutex_lock(&reg_lock);
    for (p = client_bucket(key_id); (c = *p) != NULL && c->key_id != key_id; p = &c->next) {
    }
    if (c != NULL) {
        *p = c->next;
        if (c->prev != NULL) {
            tsession_retire(c->prev);
        }
        if (c->live != NULL) {
            tsession_retire(c->live);
        }
        free(c);
    }
    pthread_mutex_unlock(&reg_lock);
    pthread_mutex_unlock(&admit_lock);
}

/* The caller holds a reference to s. */
static void server_send(int sock, uint8_t dgram[RX_BUFBYTES], tsession *s, const void *m,
                        size_t mlen)
{
    struct sockaddr_storage to;
    socklen_t               to_len;
    uint64_t                msg_id = 0;
    size_t                  dgram_len;
    int                     ok;

    pthread_mutex_lock(&s->lock);
    ok = !s->retired && s->next_tx_id < REJECT_AFTER_MSGS;
    if (ok) {
        msg_id = s->next_tx_id++;
        to     = s->peer_addr;
        to_len = s->peer_addr_len;
    }
    pthread_mutex_unlock(&s->lock);
    if (ok && seal_data(dgram, &dgram_len, &s->pair.tx, s->id, msg_id, m, mlen) == 0) {
        (void) sendto(sock, dgram, dgram_len, 0, (const struct sockaddr *) &to, to_len);
    }
}

/* Matches the attempt ID as well as the packet: it isn't authenticated, and a copy with another ID must not decide which ID the genuine client's replies carry.
 * admit_lock held. */
static tsession *pending_by_hash(const uint8_t h[32], uint32_t attempt_id)
{
    uint64_t now = clock_ms();
    size_t   i;

    for (i = 0; i < MAX_PENDING; i++) {
        if (pending[i] != NULL && pending[i]->attempt_id == attempt_id &&
            since(now, pending[i]->born_ms) < PENDING_TIMEOUT_MS &&
            memcmp(pending[i]->pkt1_hash, h, 32) == 0) {
            return pending[i];
        }
    }
    return NULL;
}

/* While its pending session exists and hasn't expired, a copy of Packet 1 with the same attempt ID gets the cached Packet 2, so the client alone drives retransmission. */
static void server_handshake(worker *w, uint32_t attempt_id, size_t pkt1_len,
                             const struct sockaddr *from, socklen_t from_len)
{
    uint8_t   prefix[RESP_HDRBYTES - 2];
    uint8_t   h[32];
    keyring  *kr = NULL;
    tsession *s  = NULL;
    tsession *reply;
    int       have_reply;

    if (hydro_hash_hash(h, sizeof h, w->pkt1, pkt1_len, ctx_pkt1, NULL) != 0) {
        return;
    }

    pthread_mutex_lock(&admit_lock);
    if ((reply = pending_by_hash(h, attempt_id)) == NULL && (kr = published) != NULL) {
        kr->refs++;
        pthread_mutex_unlock(&admit_lock);

        /* The lookup scans the whole keyring, so it runs outside admit_lock, on a keyring that our reference keeps alive and unchanged. */
        s = tsession_new();
        if (s != NULL &&
            hydro_kx_kk_2_keyring(&s->pending, s->pkt2, w->pkt1, pkt1_len, ctx_kx, kr->pks,
                                  kr->count, &srv_kp, 1) != 0) {
            tsession_destroy(s);
            s = NULL;
        }

        pthread_mutex_lock(&admit_lock);
        /* Another thread may have registered a copy of this Packet 1 meanwhile.
         * If the ID is already used, there is no reply, and the client sends Packet 1 again. */
        if (s != NULL && (published == NULL || published->gen != kr->gen ||
                          (reply = pending_by_hash(h, attempt_id)) != NULL ||
                          session_link(s) != 0)) {
            tsession_destroy(s);
            s = NULL;
        }
        keyring_put(kr);
        if (s != NULL) {
            size_t slot = pending_slot();

            s->attempt_id = attempt_id;
            s->hs_seq     = ++last_hs_seq;
            s->born_ms    = clock_ms();
            memcpy(s->pkt1_hash, h, sizeof h);
            pending[slot] = s;
            reply         = s;
        }
    }
    if ((have_reply = reply != NULL)) {
        prefix[0] = TYPE_HS_RESP;
        store32_le(&prefix[1], reply->attempt_id);
        store32_le(&prefix[5], reply->id);
        memcpy(w->pkt2, reply->pkt2, sizeof w->pkt2);
    }
    pthread_mutex_unlock(&admit_lock);
    if (have_reply) {
        send_slices(w->sock, from, from_len, prefix, sizeof prefix, w->pkt2, sizeof w->pkt2);
    }
}

static int same_addr(const struct sockaddr_storage *a, socklen_t a_len,
                     const struct sockaddr *b, socklen_t b_len)
{
    return a_len == b_len && memcmp(a, b, b_len) == 0;
}

/* Reassembly is keyed by the client's attempt ID and address.
 * Neither is authenticated, but a wrong match only makes kk_2_keyring reject the result, and the client's next retransmission starts over. */
static void server_hs_init(worker *w, const uint8_t *d, size_t len,
                           const struct sockaddr *from, socklen_t from_len)
{
    srv_reasm *e = NULL;
    uint32_t   attempt_id;
    size_t     pkt1_len = 0;
    size_t     i;
    uint64_t   now = clock_ms();

    if (len < INIT_HDRBYTES ||
        !slice_ok(HYDRO_KX_KK_PACKET1BYTES, d[5], d[6], len - INIT_HDRBYTES)) {
        return;
    }
    attempt_id = load32_le(&d[1]);

    pthread_mutex_lock(&frag_lock);
    for (i = 0; i < MAX_REASM; i++) {
        srv_reasm *cand = &srv_reasms[i];

        if (cand->used && cand->attempt_id == attempt_id &&
            same_addr(&cand->from, cand->from_len, from, from_len)) {
            e = cand;
            break;
        }
        if (e == NULL || !cand->used || (e->used && cand->started_ms < e->started_ms)) {
            e = cand;
        }
    }
    if (!e->used || e->attempt_id != attempt_id ||
        !same_addr(&e->from, e->from_len, from, from_len)) {
        hydro_memzero(e, sizeof *e);
        e->used       = 1;
        e->attempt_id = attempt_id;
        e->started_ms = now;
        memcpy(&e->from, from, from_len);
        e->from_len = from_len;
    }
    if (reasm_add(&e->r, HYDRO_KX_KK_PACKET1BYTES, d[5], &d[INIT_HDRBYTES],
                  len - INIT_HDRBYTES)) {
        pkt1_len = e->r.len;
        memcpy(w->pkt1, e->r.buf, pkt1_len);
        hydro_memzero(e, sizeof *e);
    }
    pthread_mutex_unlock(&frag_lock);

    if (pkt1_len > 0) {
        server_handshake(w, attempt_id, pkt1_len, from, from_len);
    }
}

/* Returns 1 if no pending session has this ID (another thread may have just admitted it, so the caller looks at the live table again), else 0. */
static int server_admit(worker *w, uint32_t id, uint64_t msg_id, const uint8_t *d, size_t len,
                        const struct sockaddr *from, socklen_t from_len)
{
    const size_t clen      = len - DATA_HDRBYTES;
    const size_t mlen      = clen - HYDRO_TAGBYTES;
    tsession    *s;
    client      *c;
    size_t       slot;
    size_t       idx;
    uint32_t     key_id;
    int          installed = 0;
    uint64_t     now;

    pthread_mutex_lock(&admit_lock);
    now = clock_ms();
    if ((s = pending_by_id(id, &slot)) == NULL) {
        pthread_mutex_unlock(&admit_lock);
        return 1;
    }
    if (since(now, s->born_ms) >= PENDING_TIMEOUT_MS ||
        hydro_session_admit_at(&s->pending, &s->pair, &idx, &s->win, w->plain, sizeof w->plain,
                               &d[DATA_HDRBYTES], clen, msg_id, d, DATA_ADBYTES) != 0) {
        pthread_mutex_unlock(&admit_lock);
        return 0;
    }
    pending[slot] = NULL;

    /* keyring_publish wipes every pending session unless the new keyring keeps every index, so idx names the same client in the published keyring as in the one this session was made from. */
    key_id = published->key_ids[idx];

    /* kk_2_keyring only names the client at admission, so its older pending sessions cannot be wiped up front.
     * 5.7's registration-order rule does the job instead: a handshake registered before the client's last installed session is stale and never installed, and it expires. */
    pthread_mutex_lock(&reg_lock);
    c = client_find(key_id);
    if (c != NULL && s->hs_seq > c->installed_seq) {
        if (c->prev != NULL) {
            tsession_retire(c->prev);
        }
        if ((c->prev = c->live) != NULL) {
            c->prev->demoted_ms = now;
            pthread_mutex_lock(&c->prev->lock);
            c->prev->is_live = 0;
            pthread_mutex_unlock(&c->prev->lock);
        }
        s->key_id        = key_id;
        s->born_ms       = now;
        s->rx_max        = msg_id;
        s->is_live       = 1;
        s->refs          = 1;
        s->peer_addr_len = from_len;
        memcpy(&s->peer_addr, from, from_len);
        s->is_pending    = 0;
        c->live          = s;
        c->installed_seq = s->hs_seq;
        installed        = 1;
    } else {
        session_unlink(s);
    }
    pthread_mutex_unlock(&reg_lock);
    pthread_mutex_unlock(&admit_lock);

    if (!installed) {
        hydro_memzero(w->plain, mlen);
        tsession_destroy(s);
        return 0;
    }
    /* Tells the client its new session is live, even if the server has nothing to send yet. */
    server_send(w->sock, w->tx, s, NULL, 0);
    if (mlen > 0 && route_source_ok(key_id, w->plain, mlen)) {
        (void) tun_write(w->plain, mlen);
    }
    hydro_memzero(w->plain, mlen);
    tsession_put(s);
    return 0;
}

static void server_data(worker *w, const uint8_t *d, size_t len,
                        const struct sockaddr *from, socklen_t from_len)
{
    tsession *s;
    uint32_t  id;
    uint64_t  msg_id;
    size_t    clen;
    size_t    mlen;
    int       ok;
    int       echo;
    int       pending_id;

    if (len < DATA_HDRBYTES + HYDRO_TAGBYTES || len > MAX_DGRAMBYTES) {
        return;
    }
    id     = load32_le(&d[1]);
    msg_id = load64_le(&d[5]);
    clen   = len - DATA_HDRBYTES;
    mlen   = clen - HYDRO_TAGBYTES;

    if ((s = session_get(id, &pending_id)) == NULL &&
        (!pending_id || server_admit(w, id, msg_id, d, len, from, from_len) == 0 ||
         (s = session_get(id, &pending_id)) == NULL)) {
        return;
    }
    if (hydro_session_decrypt_at(&s->pair.rx, w->plain, sizeof w->plain, &d[DATA_HDRBYTES],
                                 clen, msg_id, d, DATA_ADBYTES) != 0) {
        tsession_put(s);
        return;
    }
    pthread_mutex_lock(&s->lock);
    ok = !s->retired && hydro_replay_accept(&s->win, msg_id) == 0;
    if (ok && msg_id > s->rx_max) {
        /* Only the newest authentic frame moves the endpoint, so reordered frames from an address the client left do not drag it back. */
        s->rx_max = msg_id;
        memcpy(&s->peer_addr, from, from_len);
        s->peer_addr_len = from_len;
    }
    echo = ok && mlen == 0 && s->is_live;
    pthread_mutex_unlock(&s->lock);

    if (ok && mlen > 0 && route_source_ok(s->key_id, w->plain, mlen)) {
        (void) tun_write(w->plain, mlen);
    } else if (echo) {
        server_send(w->sock, w->tx, s, NULL, 0);
    }
    hydro_memzero(w->plain, mlen);
    tsession_put(s);
}

static void *server_worker(void *arg)
{
    worker                 *w = arg;
    struct pollfd           pfd;
    struct sockaddr_storage from;
    socklen_t               from_len;
    ssize_t                 n;

    while (!server_stopping()) {
        pfd.fd     = w->sock;
        pfd.events = POLLIN;
        if (poll(&pfd, 1, 500) <= 0) {
            continue;
        }
        from_len = sizeof from;
        n = recvfrom(w->sock, w->rx, sizeof w->rx, 0, (struct sockaddr *) &from, &from_len);
        if (n <= 0 || from_len > sizeof from) {
            continue;
        }
        if (w->rx[0] == TYPE_DATA) {
            server_data(w, w->rx, (size_t) n, (const struct sockaddr *) &from, from_len);
        } else if (w->rx[0] == TYPE_HS_INIT) {
            server_hs_init(w, w->rx, (size_t) n, (const struct sockaddr *) &from, from_len);
        }
    }
    hydro_memzero(w->plain, sizeof w->plain);
    return NULL;
}

static void *server_tun_reader(void *arg)
{
    uint8_t       pkt[TUN_MTU];
    uint8_t       dgram[RX_BUFBYTES];
    struct pollfd pfd;
    tsession     *s;
    client       *c;
    uint32_t      key_id;
    size_t        len;
    size_t        n;

    (void) arg;
    while (!server_stopping()) {
        pfd.fd     = tun_fd();
        pfd.events = POLLIN;
        if (poll(&pfd, 1, 500) <= 0) {
            continue;
        }
        for (n = 0; n < TUN_BATCH && tun_read(pkt, sizeof pkt, &len) == 1; n++) {
            if (route_lookup(pkt, len, &key_id) != 0) {
                continue;
            }
            pthread_mutex_lock(&reg_lock);
            c = client_find(key_id);
            if ((s = c != NULL ? c->live : NULL) != NULL) {
                tsession_get(s);
            }
            pthread_mutex_unlock(&reg_lock);
            if (s != NULL) {
                server_send(workers[0].sock, dgram, s, pkt, len);
                tsession_put(s);
            }
        }
        hydro_memzero(pkt, sizeof pkt);
    }
    return NULL;
}

static void *server_timer(void *arg)
{
    const struct timespec tick = { 1, 0 };
    uint64_t              now;
    client               *c;
    size_t                i;

    (void) arg;
    while (!server_stopping()) {
        (void) nanosleep(&tick, NULL);
        now = clock_ms();

        /* libhydrogen has no clock: expiring pending sessions is our job. */
        pthread_mutex_lock(&admit_lock);
        for (i = 0; i < MAX_PENDING; i++) {
            if (pending[i] != NULL && since(now, pending[i]->born_ms) >= PENDING_TIMEOUT_MS) {
                pending_drop(i);
            }
        }
        pthread_mutex_unlock(&admit_lock);

        pthread_mutex_lock(&reg_lock);
        for (i = 0; i < CLIENT_BUCKETS; i++) {
            for (c = clients[i]; c != NULL; c = c->next) {
                if (c->prev != NULL && (since(now, c->prev->demoted_ms) >= PREV_GRACE_MS ||
                                        since(now, c->prev->born_ms) >= REJECT_AFTER_MS)) {
                    tsession_retire(c->prev);
                    c->prev = NULL;
                }
                if (c->live != NULL && since(now, c->live->born_ms) >= REJECT_AFTER_MS) {
                    tsession_retire(c->live);
                    c->live = NULL;
                }
            }
        }
        pthread_mutex_unlock(&reg_lock);

        pthread_mutex_lock(&frag_lock);
        for (i = 0; i < MAX_REASM; i++) {
            if (srv_reasms[i].used && since(now, srv_reasms[i].started_ms) >= HS_RETX_MS) {
                hydro_memzero(&srv_reasms[i], sizeof srv_reasms[i]);
            }
        }
        pthread_mutex_unlock(&frag_lock);
    }
    return NULL;
}

/* Runs after every thread has been joined, so no session has references. */
static void server_cleanup(void)
{
    client *c;
    size_t  i;

    pthread_mutex_lock(&admit_lock);
    keyring_publish(NULL);
    pthread_mutex_unlock(&admit_lock);

    pthread_mutex_lock(&reg_lock);
    for (i = 0; i < CLIENT_BUCKETS; i++) {
        while ((c = clients[i]) != NULL) {
            clients[i] = c->next;
            if (c->prev != NULL) {
                tsession_retire(c->prev);
            }
            if (c->live != NULL) {
                tsession_retire(c->live);
            }
            free(c);
        }
    }
    pthread_mutex_unlock(&reg_lock);

    pthread_mutex_lock(&frag_lock);
    hydro_memzero(srv_reasms, sizeof srv_reasms);
    pthread_mutex_unlock(&frag_lock);

    for (i = 0; i < WORKERS; i++) {
        if (workers[i].sock >= 0) {
            (void) close(workers[i].sock);
        }
    }
    hydro_memzero(&srv_kp, sizeof srv_kp);
}

int udp_tunnel_server(void)
{
    hydro_kx_secret_key sk;
    control_cmd         cmd;
    pthread_t           tun_thread;
    pthread_t           timer_thread;
    size_t              started = 0;
    size_t              i;
    int                 have_tun   = 0;
    int                 have_timer = 0;
    int                 rc;

    for (i = 0; i < WORKERS; i++) {
        workers[i].sock = -1;
    }
    if (hydro_init() != 0) {
        fprintf(stderr, "udp_tunnel: the system random generator is unavailable\n");
        return 1;
    }
    if (load_secret_key(&sk) != 0) {
        hydro_memzero(&sk, sizeof sk);
        fprintf(stderr, "udp_tunnel: cannot load the server's secret key\n");
        return 1;
    }
    rc = hydro_kx_sk_to_keypair(&srv_kp, &sk);
    hydro_memzero(&sk, sizeof sk);
    if (rc != 0) {
        fprintf(stderr, "udp_tunnel: the stored server secret key is damaged or not a KX key\n");
        return 1;
    }

    for (i = 0; i < WORKERS; i++) {
        if ((workers[i].sock = server_socket()) < 0 ||
            pthread_create(&workers[i].thread, NULL, server_worker, &workers[i]) != 0) {
            fprintf(stderr, "udp_tunnel: cannot open the tunnel port or start a receive thread\n");
            break;
        }
        started++;
    }
    if (started == WORKERS) {
        have_tun   = pthread_create(&tun_thread, NULL, server_tun_reader, NULL) == 0;
        have_timer = have_tun && pthread_create(&timer_thread, NULL, server_timer, NULL) == 0;
        if (!have_timer) {
            fprintf(stderr, "udp_tunnel: cannot start the server's threads\n");
        }
    }
    while (have_timer && (rc = control_next(&cmd, 1000)) >= 0) {
        if (rc == 0) {
            continue;
        }
        if (cmd.op == CMD_SHUTDOWN) {
            break;
        }
        if (cmd.op == CMD_ENROLL) {
            server_enroll(&cmd);
        } else if (cmd.op == CMD_REVOKE) {
            server_revoke(cmd.key_id);
        }
    }

    pthread_mutex_lock(&reg_lock);
    srv_stopping = 1;
    pthread_mutex_unlock(&reg_lock);
    for (i = 0; i < started; i++) {
        (void) pthread_join(workers[i].thread, NULL);
    }
    if (have_tun) {
        (void) pthread_join(tun_thread, NULL);
    }
    if (have_timer) {
        (void) pthread_join(timer_thread, NULL);
    }
    server_cleanup();
    return have_timer ? 0 : 1;
}

/*
 * Client: one thread, one poll loop.
 *
 * A new session goes into curr as soon as kk_3 accepts Packet 2, and the client sends an empty frame on it at once, because the server holds only a pending session until such a frame arrives.
 * Data keeps flowing on prev until the server confirms curr by sending on it, so a rekey never stalls traffic, while empty probes on curr keep offering the server a frame to admit.
 * A first session has no prev and carries data right away, which admits it just as well.
 */

typedef struct csession {
    hydro_session_pair  pair;
    hydro_replay_window win;
    uint64_t            win_words[REPLAY_WORDS];
    uint64_t            next_tx_id;
    uint64_t            born_ms;
    uint64_t            confirmed_ms;
    uint64_t            last_rx_ms;
    uint64_t            last_probe_ms;
    uint32_t            id;
    int                 confirmed;
} csession;

/* Three slots, so that kk_3 can write a candidate pair into a spare one without touching the two sessions in use, and windows never move. */
static struct {
    int                     sock;
    struct sockaddr_storage server;
    socklen_t               server_len;
    hydro_kx_keypair        kp;
    uint8_t                 server_pk[HYDRO_KX_PUBLICKEYBYTES];
    hydro_kx_state          hs;
    int                     hs_active;
    int                     hs_wanted;
    uint32_t                attempt_id;
    uint64_t                hs_deadline_ms;
    uint64_t                hs_retx_ms;
    uint8_t                 pkt1[HYDRO_KX_KK_PACKET1BYTES];
    reasm                   pkt2;
    uint32_t                pkt2_group;
    csession                slots[3];
    csession               *curr;
    csession               *prev;
    uint64_t                last_keepalive_ms;
    uint8_t                 rx[RX_BUFBYTES];
    uint8_t                 tx[RX_BUFBYTES];
    uint8_t                 plain[RX_BUFBYTES];
} cl;

static void client_release(csession *s)
{
    hydro_session_pair_wipe(&s->pair);
    hydro_memzero(s, sizeof *s);
}

static void client_drop_curr(void)
{
    client_release(cl.curr);
    cl.curr = cl.prev;
    cl.prev = NULL;
}

static csession *client_spare(void)
{
    size_t i;

    for (i = 0; &cl.slots[i] == cl.curr || &cl.slots[i] == cl.prev; i++) {
    }
    return &cl.slots[i];
}

static csession *client_session(uint32_t id)
{
    if (cl.curr != NULL && cl.curr->id == id) {
        return cl.curr;
    }
    return cl.prev != NULL && cl.prev->id == id ? cl.prev : NULL;
}

static csession *client_tx_session(void)
{
    if (cl.curr != NULL && (cl.curr->confirmed || cl.prev == NULL)) {
        return cl.curr;
    }
    return cl.prev;
}

static void client_send(csession *s, const void *m, size_t mlen)
{
    size_t len;

    if (s->next_tx_id >= REJECT_AFTER_MSGS ||
        seal_data(cl.tx, &len, &s->pair.tx, s->id, s->next_tx_id, m, mlen) != 0) {
        return;
    }
    s->next_tx_id++;
    (void) sendto(cl.sock, cl.tx, len, 0, (const struct sockaddr *) &cl.server, cl.server_len);
}

static int client_start_handshake(uint64_t now)
{
    hydro_kx_state_wipe(&cl.hs);
    if (hydro_kx_kk_1(&cl.hs, cl.pkt1, ctx_kx, cl.server_pk, &cl.kp) != 0) {
        fprintf(stderr, "udp_tunnel: cannot start a handshake; check this device's key "
                        "and the pinned server key\n");
        return -1;
    }
    hydro_memzero(&cl.pkt2, sizeof cl.pkt2);
    cl.attempt_id     = hydro_random_u32();
    cl.hs_active      = 1;
    cl.hs_deadline_ms = now + HS_ATTEMPT_MS;
    cl.hs_retx_ms     = now;
    return 0;
}

static void client_hs_resp(const uint8_t *d, size_t len, uint64_t now)
{
    csession *s;
    uint32_t  group;
    int       rc;

    if (cl.hs_active && now >= cl.hs_deadline_ms) {
        hydro_kx_state_wipe(&cl.hs);
        cl.hs_active = 0;
    }
    if (!cl.hs_active || len < RESP_HDRBYTES || load32_le(&d[1]) != cl.attempt_id ||
        !slice_ok(HYDRO_KX_KK_PACKET2BYTES, d[9], d[10], len - RESP_HDRBYTES)) {
        return;
    }
    /* Several pending sessions can answer one attempt (a rotation wiped the first, say), so slices are only combined if they have the same ID. */
    group = load32_le(&d[5]);
    if (group != cl.pkt2_group) {
        hydro_memzero(&cl.pkt2, sizeof cl.pkt2);
        cl.pkt2_group = group;
    }
    if (!reasm_add(&cl.pkt2, HYDRO_KX_KK_PACKET2BYTES, d[9], &d[RESP_HDRBYTES],
                   len - RESP_HDRBYTES)) {
        return;
    }
    s  = client_spare();
    rc = hydro_kx_kk_3(&cl.hs, &s->pair, cl.pkt2.buf, cl.pkt2.len, &cl.kp);
    hydro_memzero(&cl.pkt2, sizeof cl.pkt2);
    if (rc != 0) {
        /* Rejected: the state is unchanged and keeps its original deadline. */
        return;
    }
    cl.hs_active = 0;
    s->id        = load32_le(s->pair.binding);
    if (client_session(s->id) != NULL ||
        hydro_replay_init(&s->win, s->win_words, REPLAY_WORDS) != 0) {
        client_release(s); /* the ID is already used */
        return;
    }
    cl.hs_wanted     = 0;
    s->born_ms       = now;
    s->last_rx_ms    = now;
    s->last_probe_ms = now;
    if (cl.prev != NULL) {
        client_release(cl.prev);
    }
    cl.prev = cl.curr;
    cl.curr = s;
    client_send(s, NULL, 0);
}

static void client_data(const uint8_t *d, size_t len, uint64_t now)
{
    csession *s;
    size_t    clen;

    if (len < DATA_HDRBYTES + HYDRO_TAGBYTES || len > MAX_DGRAMBYTES ||
        (s = client_session(load32_le(&d[1]))) == NULL) {
        return;
    }
    clen = len - DATA_HDRBYTES;
    if (hydro_session_decrypt_at_window(&s->pair.rx, &s->win, cl.plain, sizeof cl.plain,
                                        &d[DATA_HDRBYTES], clen, load64_le(&d[5]), d,
                                        DATA_ADBYTES) != 0) {
        return;
    }
    s->last_rx_ms = now;
    if (!s->confirmed) {
        s->confirmed    = 1;
        s->confirmed_ms = now;
    }
    if (clen > HYDRO_TAGBYTES) {
        (void) tun_write(cl.plain, clen - HYDRO_TAGBYTES);
        hydro_memzero(cl.plain, clen - HYDRO_TAGBYTES);
    }
}

static int client_tick(uint64_t now)
{
    uint8_t   prefix[INIT_HDRBYTES - 2];
    csession *tx;

    if (cl.hs_active && now >= cl.hs_deadline_ms) {
        hydro_kx_state_wipe(&cl.hs);
        cl.hs_active = 0;
    }
    if (cl.prev != NULL && now - cl.prev->born_ms >= REJECT_AFTER_MS) {
        client_release(cl.prev);
        cl.prev = NULL;
    }
    if (cl.curr != NULL && now - cl.curr->born_ms >= REJECT_AFTER_MS) {
        client_drop_curr();
    }
    if (cl.curr != NULL && !cl.curr->confirmed && now - cl.curr->born_ms >= CONFIRM_TIMEOUT_MS) {
        /* Either the server never admitted it, or it did and every frame it sent on it was lost.
         * Fall back to the previous session for now, but keep handshaking until a new one completes, since in the second case the server is already sending on the session we just dropped. */
        client_drop_curr();
        cl.hs_wanted = 1;
    }
    if (cl.prev != NULL && cl.curr != NULL && cl.curr->confirmed &&
        now - cl.curr->confirmed_ms >= PREV_GRACE_MS) {
        client_release(cl.prev);
        cl.prev = NULL;
    }

    if (!cl.hs_active &&
        (cl.curr == NULL || cl.hs_wanted ||
         (cl.curr->confirmed &&
          (now - cl.curr->born_ms >= REKEY_AFTER_MS || cl.curr->next_tx_id >= REKEY_AFTER_MSGS ||
           now - cl.curr->last_rx_ms >= DEAD_AFTER_MS))) &&
        client_start_handshake(now) != 0) {
        return -1;
    }
    /* The same Packet 1 bytes go out until the attempt's deadline, and while its pending session lives, the server answers a copy with the Packet 2 it already sent. */
    if (cl.hs_active && now >= cl.hs_retx_ms) {
        prefix[0] = TYPE_HS_INIT;
        store32_le(&prefix[1], cl.attempt_id);
        send_slices(cl.sock, (const struct sockaddr *) &cl.server, cl.server_len, prefix,
                    sizeof prefix, cl.pkt1, sizeof cl.pkt1);
        cl.hs_retx_ms = now + HS_RETX_MS;
    }
    if (cl.curr != NULL && !cl.curr->confirmed && now - cl.curr->last_probe_ms >= HS_RETX_MS) {
        client_send(cl.curr, NULL, 0);
        cl.curr->last_probe_ms = now;
    }
    /* The server echoes keepalives, which keeps NAT bindings open and lets DEAD_AFTER_MS notice a server that lost the session. */
    if ((tx = client_tx_session()) != NULL && now - cl.last_keepalive_ms >= KEEPALIVE_MS) {
        client_send(tx, NULL, 0);
        cl.last_keepalive_ms = now;
    }
    return 0;
}

int udp_tunnel_client(void)
{
    hydro_kx_secret_key     sk;
    struct pollfd           pfd[2];
    struct sockaddr_storage from;
    socklen_t               from_len;
    ssize_t                 n;
    size_t                  len;
    size_t                  i;
    uint64_t                now;
    csession               *tx;
    int                     rc;
    int                     status = 1;

    cl.sock = -1;
    if (hydro_init() != 0) {
        fprintf(stderr, "udp_tunnel: the system random generator is unavailable\n");
        return 1;
    }
    if (load_secret_key(&sk) != 0) {
        hydro_memzero(&sk, sizeof sk);
        fprintf(stderr, "udp_tunnel: cannot load this device's secret key\n");
        return 1;
    }
    rc = hydro_kx_sk_to_keypair(&cl.kp, &sk);
    hydro_memzero(&sk, sizeof sk);
    if (rc != 0) {
        fprintf(stderr, "udp_tunnel: this device's stored secret key is damaged or not a KX key\n");
        goto done;
    }
    if (load_server_pk(cl.server_pk) != 0) {
        fprintf(stderr, "udp_tunnel: cannot load the pinned server public key\n");
        goto done;
    }
    if ((cl.sock = client_socket(&cl.server, &cl.server_len)) < 0) {
        fprintf(stderr, "udp_tunnel: cannot open a socket to the server\n");
        goto done;
    }

    while (!client_stop_requested()) {
        if (client_tick(clock_ms()) != 0) {
            goto done;
        }
        pfd[0].fd     = cl.sock;
        pfd[0].events = POLLIN;
        pfd[1].fd     = tun_fd();
        pfd[1].events = POLLIN;
        if (poll(pfd, 2, TICK_MS) <= 0) {
            continue;
        }
        now = clock_ms();
        if (pfd[0].revents & POLLIN) {
            from_len = sizeof from;
            n = recvfrom(cl.sock, cl.rx, sizeof cl.rx, 0, (struct sockaddr *) &from, &from_len);
            if (n > 0 && cl.rx[0] == TYPE_DATA) {
                client_data(cl.rx, (size_t) n, now);
            } else if (n > 0 && cl.rx[0] == TYPE_HS_RESP) {
                client_hs_resp(cl.rx, (size_t) n, now);
            }
        }
        if (pfd[1].revents & POLLIN) {
            for (i = 0; i < TUN_BATCH && tun_read(cl.plain, TUN_MTU, &len) == 1; i++) {
                if ((tx = client_tx_session()) != NULL) {
                    client_send(tx, cl.plain, len);
                }
            }
            hydro_memzero(cl.plain, TUN_MTU);
        }
    }
    status = 0;

done:
    hydro_kx_state_wipe(&cl.hs);
    cl.hs_active = 0;
    for (i = 0; i < 3; i++) {
        client_release(&cl.slots[i]);
    }
    cl.curr = cl.prev = NULL;
    hydro_memzero(&cl.kp, sizeof cl.kp);
    hydro_memzero(&cl.pkt2, sizeof cl.pkt2);
    hydro_memzero(cl.plain, sizeof cl.plain);
    if (cl.sock >= 0) {
        (void) close(cl.sock);
        cl.sock = -1;
    }
    return status;
}
