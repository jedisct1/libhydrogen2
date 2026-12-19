/*
 * Runs the node and the gateway of examples/lora_static_psk.c, with a simulated radio and Flash memory.
 * Only one of them runs at a time, so everything is the same every time.
 */

#include "../examples/lora_static_psk.c"

#include <pthread.h>
#include <setjmp.h>
#include <stdbool.h>
#include <stdlib.h>

#include "check.h"

enum { NODE, GATEWAY };

#define NODE_INDEX   3 /* on the gateway */
#define OTHER_INDEX  5 /* another node, with its own key */
#define OTHER_ADDR   77
#define MAX_READINGS 30000

const uint32_t node_addr                = 1234;
const uint8_t  node_psk[HYDRO_KEYBYTES] = { HYDRO_SUITE_ID, 1 };

static pthread_mutex_t lock    = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  changed = PTHREAD_COND_INITIALIZER;
static int             running = NODE;

static void
wait_for_turn(int who)
{
    pthread_mutex_lock(&lock);
    while (running != who) {
        pthread_cond_wait(&changed, &lock);
    }
    pthread_mutex_unlock(&lock);
}

static void
let_run(int who)
{
    pthread_mutex_lock(&lock);
    running = who;
    pthread_cond_signal(&changed);
    pthread_mutex_unlock(&lock);
    wait_for_turn(!who);
}

static jmp_buf  node_exit, gateway_restart;
static bool     bad_conditions;
static unsigned periods; /* before the node stops */
static unsigned readings, deliveries;
static bool     delivered[MAX_READINGS];

static bool
one_in(int n)
{
    return bad_conditions && rand() % n == 0;
}

static void
cut_power(void)
{
    if (running == NODE) {
        memset(&node, 0, sizeof node);
        longjmp(node_exit, 1);
    }
    memset(gw_pairs, 0, sizeof gw_pairs);
    memset(gw_peers, 0, sizeof gw_peers);
    gw_spare = GW_MAX_NODES;
    longjmp(gateway_restart, 1);
}

typedef struct radio_frame {
    uint32_t src;
    size_t   len;
    uint8_t  bytes[RADIO_MTU];
} radio_frame;

static radio_frame uplinks[8], downlink, old_uplinks[64];
static size_t      uplink_count;
static unsigned    sent_uplinks;

static void
queue_uplink(const radio_frame *f)
{
    if (uplink_count < sizeof uplinks / sizeof uplinks[0]) {
        uplinks[uplink_count++] = *f;
    }
}

int
radio_send(uint32_t dst, const uint8_t *buf, size_t len)
{
    static uint64_t last_boot[2], last_id[2]; /* a key can't be used twice with the same ID */
    const int       from = running;
    const uint64_t  boot = from == NODE ? node.rec.boot : gw_peers[NODE_INDEX].rec.boot;
    const size_t    hdr  = from == GATEWAY        ? DN_HDRBYTES
                           : len == UP_FRAMEBYTES ? UP_HDRBYTES
                                                  : UP_LONG_HDRBYTES;
    const uint64_t  id   = load16_le(&buf[hdr - 2]);
    radio_frame     f    = { from == NODE ? node_addr : GATEWAY_ADDR, len, { 0 } };
    radio_frame     old  = old_uplinks[rand() % 64];

    CHECK(dst == (from == NODE ? GATEWAY_ADDR : node_addr) && len <= RADIO_MTU);
    CHECK(boot > last_boot[from] || (boot == last_boot[from] && id > last_id[from]));
    last_boot[from] = boot;
    last_id[from]   = id;

    memcpy(f.bytes, buf, len);
    if (from == GATEWAY) {
        f.bytes[0] ^= one_in(10);
        downlink = f;
        return 0;
    }
    if (!one_in(10)) {
        queue_uplink(&f);
    }
    if (one_in(4)) {
        queue_uplink(&old);
    }
    if (one_in(8)) {
        old.src = OTHER_ADDR;
        queue_uplink(&old);
    }
    old_uplinks[sent_uplinks++ % 64] = f;
    if (one_in(4)) {
        f.bytes[(size_t) rand() % len] ^= 1;
        queue_uplink(&f);
    }
    if (one_in(8)) {
        f.len = (size_t) rand() % (RADIO_MTU + 1);
        queue_uplink(&f);
    }
    if (one_in(60)) {
        cut_power();
    }
    return 0;
}

int
radio_recv(uint32_t *src, uint8_t *buf, size_t cap, size_t *len, uint32_t timeout_ms)
{
    radio_frame f;

    (void) timeout_ms;
    if (running == NODE) {
        downlink.len = 0;
        let_run(GATEWAY);
        f = downlink;
        if (f.len == 0) {
            return -1;
        }
    } else {
        if (one_in(100)) {
            cut_power();
        }
        while (uplink_count == 0) {
            let_run(NODE);
        }
        f = uplinks[--uplink_count];
    }
    CHECK(f.len <= cap);
    memcpy(buf, f.bytes, f.len);
    *len = f.len;
    *src = f.src;

    return 0;
}

static uint8_t flash[2][2 * GW_MAX_NODES][CKPT_BYTES];

int
flash_read(unsigned slot, uint8_t *buf, size_t len)
{
    memcpy(buf, flash[running][slot], len);
    return 0;
}

int
flash_write(unsigned slot, const uint8_t *buf, size_t len)
{
    if (one_in(40)) {
        return -1;
    }
    if (one_in(40)) {
        memset(flash[running][slot], 0xff, len);
        memcpy(flash[running][slot], buf, (size_t) rand() % (len + 1));
        cut_power();
    }
    memcpy(flash[running][slot], buf, len);

    return 0;
}

void
sleep_s(uint32_t seconds)
{
    (void) seconds;
    if (one_in(200)) {
        cut_power();
    }
    if (--periods == 0) {
        longjmp(node_exit, 2);
    }
}

int
sensor_read(uint8_t reading[READING_BYTES])
{
    if (one_in(50)) {
        return -1;
    }
    store64_le(reading, readings++);

    return 0;
}

void
backend_deliver(size_t index, const uint8_t reading[READING_BYTES])
{
    const uint64_t n = load64_le(reading);

    CHECK(index == NODE_INDEX);
    CHECK_AT(n < readings && !delivered[n % MAX_READINGS], n);
    delivered[n % MAX_READINGS] = true;
    deliveries++;
}

uint32_t
gw_node_addr(size_t index)
{
    return index == NODE_INDEX ? node_addr : index == OTHER_INDEX ? OTHER_ADDR : 0;
}

int
gw_psk_load(size_t index, uint8_t psk[HYDRO_KEYBYTES])
{
    memcpy(psk, node_psk, HYDRO_KEYBYTES);
    if (index == OTHER_INDEX) {
        psk[HYDRO_KEYBYTES - 1] ^= 1;
    }
    return 0;
}

static uint8_t command[3];
static size_t  command_len; /* 0 if there's no command */

int
backend_peek_command(size_t index, uint8_t *cmd, size_t cap, size_t *len)
{
    if (bad_conditions) {
        command_len = 3; /* always the same command */
    }
    CHECK(index == NODE_INDEX && command_len <= cap);
    memcpy(cmd, command, command_len);
    *len = command_len;

    return command_len > 0 ? 0 : -1;
}

void
backend_pop_command(size_t index)
{
    CHECK(index == NODE_INDEX);
    command_len = 0;
}

static void *
run_gateway(void *arg)
{
    (void) arg;
    wait_for_turn(GATEWAY);
    (void) setjmp(gateway_restart);
    gw_main();

    return NULL;
}

/* Returns how many readings were delivered. */
static unsigned
run_node(unsigned count)
{
    const unsigned before = deliveries;

    periods = count;
    while (setjmp(node_exit) != 2) {
        node_main();
    }
    return deliveries - before;
}

static void
test_good_conditions(void)
{
    CHECK(run_node(1000) == 1000);
    CHECK(node.synced && node.rec.boot == 4); /* one per day */

    command[0]  = CMD_NEW_BOOT;
    command_len = 1;
    CHECK(run_node(2) == 2 && node.rec.boot == 5);
    node.up_next = SEQ_MAX;
    CHECK(run_node(2) == 2 && node.rec.boot == 6);

    command[0] = CMD_SET_PERIOD;
    store16_le(&command[1], PERIOD_MIN_S);
    command_len = 3;
    CHECK(run_node(2) == 2 && node.period_s == PERIOD_MIN_S);
}

static void
test_bad_conditions(void)
{
    bad_conditions = true;
    CHECK(run_node(20000) > 10000);
    bad_conditions = false;

    (void) run_node(UP_CUTOFF_STEP + 1); /* what the gateway can ignore after a restart */
    CHECK(run_node(1000) == 1000);
}

int
main(void)
{
    ckpt      first = { 1, 0, 0, 0, 0 };
    pthread_t gateway;

    CHECK(ckpt_encode(flash[NODE][0], &first) == 0);
    CHECK(ckpt_encode(flash[GATEWAY][2 * NODE_INDEX], &first) == 0);
    CHECK(ckpt_encode(flash[GATEWAY][2 * OTHER_INDEX], &first) == 0);
    if (pthread_create(&gateway, NULL, run_gateway, NULL) != 0) {
        return 1;
    }

    test_good_conditions();
    test_bad_conditions();

    return report("test_lora_static_psk");
}
