/*
 * Runs the server and the client of examples/udp_tunnel.c.
 * The test is the network between them, what sends and receives their IP packets, and the clock.
 */

#define _POSIX_C_SOURCE 200809L

#include "hydrogen.h"

enum { SERVER, CLIENT };

static int choose_id(int from, int ret, uint8_t binding[HYDRO_SESSION_BINDINGBYTES]);
#define hydro_kx_kk_2_keyring(pending, ...) \
    choose_id(SERVER, hydro_kx_kk_2_keyring(pending, __VA_ARGS__), (pending)->binding)
#define hydro_kx_kk_3(state, pair, ...) \
    choose_id(CLIENT, hydro_kx_kk_3(state, pair, __VA_ARGS__), (pair)->binding)
#include "../examples/udp_tunnel.c"

#include <fcntl.h>
#include <netinet/in.h>
#include <stdbool.h>

#include "check.h"

#define CLIENT_ADDR 1 /* the first byte of a packet is the address of a client */
#define OTHER_ADDR  2
#define MAX_PACKETS 10000

static hydro_kx_keypair   keypairs[2];
static struct sockaddr_in client_addr, server_addrs[WORKERS];
static struct sockaddr_in network_addrs[2]; /* what the server and the client send to */
static int                server_sockets[WORKERS];
static int                network[2];
static int                tun[2][2]; /* the test uses the first end */
static int                control[2];
static int                exit_status[2];
static __thread int       side; /* SERVER if a thread doesn't change it */

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t        now_ms;
static int             client_stopped;
static int             same_ids[2]; /* how many new sessions get the ID of the last one */
static uint8_t         last_id[2][4];

static int
choose_id(int from, int ret, uint8_t binding[HYDRO_SESSION_BINDINGBYTES])
{
    if (ret != 0) {
        return ret;
    }
    pthread_mutex_lock(&lock);
    if (same_ids[from] > 0) {
        same_ids[from]--;
        memcpy(binding, last_id[from], sizeof last_id[from]);
    } else {
        memcpy(last_id[from], binding, sizeof last_id[from]);
    }
    pthread_mutex_unlock(&lock);

    return 0;
}

uint64_t
clock_ms(void)
{
    uint64_t now;

    pthread_mutex_lock(&lock);
    now = now_ms;
    pthread_mutex_unlock(&lock);

    return now;
}

static void
advance_clock(uint64_t ms)
{
    pthread_mutex_lock(&lock);
    now_ms += ms;
    pthread_mutex_unlock(&lock);
}

int
client_stop_requested(void)
{
    int stopped;

    pthread_mutex_lock(&lock);
    stopped = client_stopped;
    pthread_mutex_unlock(&lock);

    return stopped;
}

int
tun_fd(void)
{
    return tun[side][1];
}

int
tun_read(uint8_t *buf, size_t cap, size_t *len)
{
    const ssize_t n = recv(tun_fd(), buf, cap, 0);

    *len = n > 0 ? (size_t) n : 0;

    return n > 0;
}

int
tun_write(const uint8_t *pkt, size_t len)
{
    return send(tun_fd(), pkt, len, 0) == (ssize_t) len ? 0 : -1;
}

int
load_secret_key(hydro_kx_secret_key *sk)
{
    *sk = keypairs[side].sk;
    return 0;
}

int
load_server_pk(uint8_t pk[HYDRO_KX_PUBLICKEYBYTES])
{
    memcpy(pk, keypairs[SERVER].pk, HYDRO_KX_PUBLICKEYBYTES);
    return 0;
}

static int
udp_socket(struct sockaddr_in *addr)
{
    const int fd  = socket(AF_INET, SOCK_DGRAM, 0);
    socklen_t len = sizeof *addr;

    memset(addr, 0, sizeof *addr);
    addr->sin_family      = AF_INET;
    addr->sin_addr.s_addr = htonl(0x7f000001); /* 127.0.0.1 */
    if (fd < 0 || bind(fd, (struct sockaddr *) addr, sizeof *addr) != 0 ||
        getsockname(fd, (struct sockaddr *) addr, &len) != 0) {
        perror("socket");
        exit(1);
    }
    return fd;
}

int
client_socket(struct sockaddr_storage *server, socklen_t *server_len)
{
    struct sockaddr_in addr;

    memcpy(server, &network_addrs[CLIENT], sizeof addr);
    *server_len = sizeof addr;

    return udp_socket(&addr);
}

/* Each worker has its own port, and the network picks one, like the system with SO_REUSEPORT. */
int
server_socket(void)
{
    static int count;

    return server_sockets[count++];
}

int
route_lookup(const uint8_t *pkt, size_t len, uint32_t *key_id)
{
    (void) len;
    *key_id = hydro_header_key_id(keypairs[CLIENT].pk);

    return pkt[0] == CLIENT_ADDR ? 0 : -1;
}

int
route_source_ok(uint32_t key_id, const uint8_t *pkt, size_t len)
{
    (void) len;
    return key_id == hydro_header_key_id(keypairs[CLIENT].pk) && pkt[0] == CLIENT_ADDR;
}

int
control_next(control_cmd *cmd, int timeout_ms)
{
    static bool   received;
    struct pollfd pfd = { control[0], POLLIN, 0 };

    if (received) {
        (void) send(control[0], "", 1, 0); /* it's done */
    }
    received = poll(&pfd, 1, timeout_ms) > 0 &&
               recv(control[0], cmd, sizeof *cmd, 0) == (ssize_t) sizeof *cmd;
    return received;
}

static void
send_command(control_op op, const uint8_t pk[HYDRO_KX_PUBLICKEYBYTES])
{
    control_cmd cmd = { op, hydro_header_key_id(pk), HYDRO_KX_PUBLICKEYBYTES, { 0 } };

    memcpy(cmd.pk, pk, sizeof cmd.pk);
    CHECK(send(control[1], &cmd, sizeof cmd, 0) == (ssize_t) sizeof cmd);
    if (op != CMD_SHUTDOWN) {
        CHECK(recv(control[1], &cmd, sizeof cmd, 0) == 1);
    }
}

typedef struct datagram {
    size_t  len;
    uint8_t bytes[RX_BUFBYTES];
} datagram;

static struct packet {
    size_t  len;
    uint8_t bytes[TUN_MTU];
    int     to;
    bool    allowed;
    bool    arrived;
} packets[MAX_PACKETS];

static unsigned packet_count, arrivals;
static bool     enrolled;
static bool     bad_network; /* it loses, repeats and damages packets */
static bool     bad_ids;     /* it changes the IDs of handshakes, always in the same way */
static uint32_t session_id;  /* of the last IP packet from the client */

static void
send_to(int to, const datagram *d)
{
    const struct sockaddr_in *addr = to == CLIENT ? &client_addr : &server_addrs[rand() % WORKERS];

    (void) sendto(network[to], d->bytes, d->len, 0, (const struct sockaddr *) addr, sizeof *addr);
}

static void
forward(int from)
{
    static datagram    old[2][32];
    datagram          *copy = &old[from][rand() % 32];
    datagram           d;
    struct sockaddr_in addr;
    socklen_t          addr_len = sizeof addr;
    const ssize_t      n        = recvfrom(network[from], d.bytes, sizeof d.bytes, 0,
                                           (struct sockaddr *) &addr, &addr_len);

    if (n <= 0) {
        return;
    }
    d.len = (size_t) n;
    if (from == CLIENT) {
        client_addr = addr;
        if (d.bytes[0] == TYPE_DATA && d.len > DATA_HDRBYTES + HYDRO_TAGBYTES) {
            session_id = load32_le(&d.bytes[1]);
        }
    }
    if (bad_ids && d.bytes[0] == TYPE_HS_RESP) {
        d.bytes[5] ^= 1;
    }
    if (!bad_network || rand() % 10 != 0) {
        send_to(!from, &d);
    }
    if (bad_network) {
        send_to(!from, copy);
        *copy = d;
        d.bytes[(size_t) rand() % d.len] ^= 1;
        send_to(!from, &d);
    }
}

/* Sends a packet, and gives up when nothing has happened for `timeout_ms`. */
static bool
arrives(int from, uint8_t addr, size_t len, int timeout_ms)
{
    struct pollfd  fds[4];
    struct packet *p = &packets[packet_count];
    uint8_t        bytes[TUN_MTU];
    int            i;

    hydro_random_buf(p->bytes, len);
    p->bytes[0] = addr;
    store32_le(&p->bytes[1], packet_count++);
    p->len     = len;
    p->to      = !from;
    p->allowed = enrolled;
    (void) send(tun[from][0], p->bytes, len, 0);

    for (i = 0; i < 2; i++) {
        fds[i]     = (struct pollfd) { network[i], POLLIN, 0 };
        fds[i + 2] = (struct pollfd) { tun[i][0], POLLIN, 0 };
    }
    while (!p->arrived && poll(fds, 4, timeout_ms) > 0) {
        for (i = 0; i < 2; i++) {
            const ssize_t n = recv(tun[i][0], bytes, sizeof bytes, 0);

            if (n > 0) {
                struct packet *received = &packets[load32_le(&bytes[1]) % MAX_PACKETS];

                CHECK(bytes[0] == CLIENT_ADDR && (received->allowed || enrolled));
                CHECK(received->to == i && !received->arrived);
                CHECK(received->len == (size_t) n &&
                      memcmp(received->bytes, bytes, received->len) == 0);
                received->arrived = true;
                arrivals++;
            }
            if (fds[i].revents & (POLLERR | POLLHUP | POLLNVAL)) {
                CHECK(!"error on a network socket");
                return false;
            }
            if (fds[i].revents & POLLIN) {
                forward(i);
            }
        }
    }
    return p->arrived;
}

static bool
connects(int from, int attempts)
{
    while (attempts-- > 0) {
        if (arrives(from, CLIENT_ADDR, 100, 100)) {
            return true;
        }
        advance_clock(HS_RETX_MS);
    }
    return false;
}

static void
test_tunnel(void)
{
    hydro_kx_keypair other;
    uint32_t         old_id;
    int              from;
    int              i;

    CHECK(!connects(CLIENT, 3));
    hydro_kx_keygen(&other);
    send_command(CMD_ENROLL, other.pk);
    send_command(CMD_ENROLL, keypairs[CLIENT].pk);
    enrolled = true;
    CHECK(connects(CLIENT, 50));
    CHECK(arrives(CLIENT, CLIENT_ADDR, TUN_MTU, 5000));
    CHECK(arrives(SERVER, CLIENT_ADDR, TUN_MTU, 5000));
    CHECK(!arrives(CLIENT, OTHER_ADDR, 100, 100));

    /* The client has a new address. */
    i               = network[SERVER];
    network[SERVER] = udp_socket(&network_addrs[SERVER]);
    close(i);
    CHECK(arrives(CLIENT, CLIENT_ADDR, 100, 5000));
    CHECK(arrives(SERVER, CLIENT_ADDR, 100, 5000));

    send_command(CMD_REVOKE, other.pk);

    /* Nothing is lost during a rekey, even if the new sessions get the ID of the current one twice. */
    for (from = 0; from < 2; from++) {
        pthread_mutex_lock(&lock);
        same_ids[from] = 2;
        pthread_mutex_unlock(&lock);
        old_id = session_id;
        for (i = 0; i < 140 && session_id == old_id && failures == 0; i++) {
            CHECK_AT(arrives(CLIENT, CLIENT_ADDR, 100, 5000), i);
            CHECK_AT(arrives(SERVER, CLIENT_ADDR, 100, 5000), i);
            advance_clock(REKEY_AFTER_MS / 100);
        }
        CHECK_AT(session_id != old_id && same_ids[from] == 0, from);
    }

    send_command(CMD_REVOKE, keypairs[CLIENT].pk);
    enrolled = false;
    CHECK(!connects(CLIENT, 3) && !connects(SERVER, 3));
    advance_clock(DEAD_AFTER_MS);
    CHECK(!connects(CLIENT, 3)); /* now with a new handshake */
    send_command(CMD_ENROLL, keypairs[CLIENT].pk);
    enrolled = true;
    bad_ids  = true;
    CHECK(connects(CLIENT, 20));
    bad_ids = false;

    old_id      = session_id;
    arrivals    = 0;
    bad_network = true;
    for (i = 0; i < 2000; i++) {
        (void) arrives(i % 2, CLIENT_ADDR, 100, 1);
        advance_clock(REKEY_AFTER_MS / 500);
    }
    bad_network = false;
    CHECK(arrivals > 500);
    CHECK(connects(CLIENT, 50) && connects(SERVER, 50));
    CHECK(session_id != old_id);
}

static void *
run(void *arg)
{
    int *status = arg;

    side    = status == &exit_status[CLIENT] ? CLIENT : SERVER;
    *status = side == CLIENT ? udp_tunnel_client() : udp_tunnel_server();

    return NULL;
}

int
main(void)
{
    pthread_t threads[2];
    int       i;

    alarm(60); /* if a thread doesn't stop */
    if (hydro_init() != 0 || socketpair(AF_UNIX, SOCK_DGRAM, 0, control) != 0) {
        return 1;
    }
    for (i = 0; i < WORKERS; i++) {
        server_sockets[i] = udp_socket(&server_addrs[i]);
    }
    for (i = 0; i < 2; i++) {
        hydro_kx_keygen(&keypairs[i]);
        network[i] = udp_socket(&network_addrs[i]);
        /* Non-blocking, since macOS and FreeBSD hide MSG_DONTWAIT. */
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, tun[i]) != 0 || fcntl(tun[i][0], F_SETFL, O_NONBLOCK) != 0 ||
            fcntl(tun[i][1], F_SETFL, O_NONBLOCK) != 0) {
            return 1;
        }
    }
    for (i = 0; i < 2; i++) {
        if (pthread_create(&threads[i], NULL, run, &exit_status[i]) != 0) {
            return 1;
        }
    }

    test_tunnel();

    send_command(CMD_SHUTDOWN, keypairs[CLIENT].pk);
    pthread_mutex_lock(&lock);
    client_stopped = 1;
    pthread_mutex_unlock(&lock);
    for (i = 0; i < 2; i++) {
        pthread_join(threads[i], NULL);
        CHECK(exit_status[i] == 0);
    }
    return report("test_udp_tunnel");
}
