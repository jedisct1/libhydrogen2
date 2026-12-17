/*
 * pair.c: pairs a phone with a door lock, and then they can reconnect without asking anything.
 *
 * Every device makes a key the first time it starts, and shows a label: a hash of its public key, for example as a QR code.
 * To pair two devices, the user scans the label of each one with the other one.
 *
 * Pairing uses XX, because the devices don't know each other yet.
 * Each device checks the label of the key it received, and saves that key.
 * After that they use KK, which only works with the saved keys.
 *
 * There is no network here: both devices are in this program, and every packet arrives.
 * On a network, the messages have to arrive in the same order.
 * If they may not, use the *_at() functions.
 * With TCP, send the size of each packet too, because it doesn't keep them separate.
 * Anyone can send packets, so don't always give up when one is rejected: hydrogen.h tells when to wait for another one.
 * But don't wait forever.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "hydrogen.h"

#define MAX_MESSAGEBYTES 32

static const char LABEL[HYDRO_CONTEXTBYTES + 1]   = "label";
static const char PAIRING[HYDRO_CONTEXTBYTES + 1] = "pairing";
static const char DOOR[HYDRO_CONTEXTBYTES + 1]    = "door";

/* What a device keeps when it's turned off.
 * Nobody else must be able to read its secret key, or to change the key of the other device. */
typedef struct storage {
    hydro_kx_secret_key sk;
    uint8_t             peer_pk[HYDRO_KX_PUBLICKEYBYTES];
    bool                has_key;
    bool                paired;
} storage;

typedef struct device {
    storage              *saved;
    uint8_t               label[HYDRO_HASH_BYTES];
    hydro_kx_keypair      kp;
    hydro_kx_state        handshake;
    hydro_session_pending pending;
    hydro_session_pair    session;
} device;

static int
make_label(uint8_t label[HYDRO_HASH_BYTES], const uint8_t pk[HYDRO_KX_PUBLICKEYBYTES])
{
    return hydro_hash_hash(label, HYDRO_HASH_BYTES, pk, HYDRO_KX_PUBLICKEYBYTES, LABEL, NULL);
}

static int
turn_on(device *dev, storage *saved)
{
    memset(dev, 0, sizeof *dev);
    dev->saved = saved;
    if (!saved->has_key) {
        hydro_kx_keygen(&dev->kp);
        saved->sk      = dev->kp.sk;
        saved->has_key = true;
    } else if (hydro_kx_sk_to_keypair(&dev->kp, &saved->sk) != 0) {
        return -1;
    }
    return make_label(dev->label, dev->kp.pk);
}

static void
disconnect(device *dev)
{
    hydro_kx_state_wipe(&dev->handshake);
    hydro_session_pending_wipe(&dev->pending);
    hydro_session_pair_wipe(&dev->session);
}

static bool
has_label(const uint8_t pk[HYDRO_KX_PUBLICKEYBYTES], const uint8_t scanned[HYDRO_HASH_BYTES])
{
    uint8_t label[HYDRO_HASH_BYTES];

    return make_label(label, pk) == 0 && hydro_equal(label, scanned, sizeof label);
}

static void
save_peer(device *dev, const uint8_t pk[HYDRO_KX_PUBLICKEYBYTES])
{
    memcpy(dev->saved->peer_pk, pk, HYDRO_KX_PUBLICKEYBYTES);
    dev->saved->paired = true;
}

static int
send_message(device *from, device *to, const char *text)
{
    const size_t len = strlen(text);
    uint8_t      packet[MAX_MESSAGEBYTES + HYDRO_TAGBYTES];
    char         message[MAX_MESSAGEBYTES];

    if (hydro_session_encrypt(&from->session.tx, packet, sizeof packet, text, len, NULL, 0) != 0 ||
        hydro_session_decrypt(&to->session.rx, message, sizeof message, packet,
                              len + HYDRO_TAGBYTES, NULL, 0) != 0) {
        return -1;
    }
    printf("  received: %.*s\n", (int) len, message);

    return 0;
}

/* The first message proves that the phone has its secret key. Before that, the lock can't send anything.
 * It's empty here, but it could already be a useful one. */
static int
send_first_message(device *phone, device *lock)
{
    uint8_t packet[HYDRO_TAGBYTES];

    if (hydro_session_encrypt(&phone->session.tx, packet, sizeof packet, NULL, 0, NULL, 0) != 0) {
        return -1;
    }
    return hydro_session_admit(&lock->pending, &lock->session, NULL, NULL, 0, packet, sizeof packet,
                               NULL, 0);
}

/* `lock_label` was scanned with the phone, and `phone_label` with the lock.
 * If this fails, call disconnect() for both. */
static int
pair(device *phone, const uint8_t lock_label[HYDRO_HASH_BYTES], device *lock,
     const uint8_t phone_label[HYDRO_HASH_BYTES])
{
    uint8_t packet1[HYDRO_KX_XX_PACKET1BYTES];
    uint8_t packet2[HYDRO_KX_XX_PACKET2BYTES];
    uint8_t packet3[HYDRO_KX_XX_PACKET3BYTES];
    uint8_t packet4[HYDRO_KX_XX_PACKET4BYTES];
    uint8_t lock_pk[HYDRO_KX_PUBLICKEYBYTES];
    uint8_t phone_pk[HYDRO_KX_PUBLICKEYBYTES];

    if (hydro_kx_xx_1(&phone->handshake, packet1, PAIRING, NULL) != 0 ||
        hydro_kx_xx_2(&lock->handshake, packet2, packet1, sizeof packet1, PAIRING, NULL,
                      &lock->kp) != 0) {
        return -1;
    }

    /* The phone checks the lock before sending its own public key. */
    if (hydro_kx_xx_3a(&phone->handshake, lock_pk, packet2, sizeof packet2) != 0 ||
        !has_label(lock_pk, lock_label) ||
        hydro_kx_xx_3b(&phone->handshake, packet3, lock_pk, &phone->kp) != 0) {
        return -1;
    }

    /* The lock checks the phone before sending packet 4. */
    if (hydro_kx_xx_4(&lock->handshake, &lock->pending, packet4, phone_pk, packet3, sizeof packet3,
                      &lock->kp) != 0 ||
        !has_label(phone_pk, phone_label)) {
        return -1;
    }

    /* Anyone can send a public key. Each device saves the other one's after a proof that it has the secret key.
     * For the phone, this is packet 4. For the lock, this is the first message. */
    if (hydro_kx_xx_5(&phone->handshake, &phone->session, packet4, sizeof packet4, &phone->kp) != 0) {
        return -1;
    }
    save_peer(phone, lock_pk);

    /* If the lock doesn't get this message, only the phone is paired, and the user has to pair them again. */
    if (send_first_message(phone, lock) != 0) {
        return -1;
    }
    save_peer(lock, phone_pk);

    return 0;
}

/* This also fails if the other device has a new key.
 * Don't save that key without asking the user, and scanning the labels again. */
static int
reconnect(device *phone, device *lock)
{
    uint8_t packet1[HYDRO_KX_KK_PACKET1BYTES];
    uint8_t packet2[HYDRO_KX_KK_PACKET2BYTES];

    if (!phone->saved->paired || !lock->saved->paired ||
        hydro_kx_kk_1(&phone->handshake, packet1, DOOR, phone->saved->peer_pk, &phone->kp) != 0 ||
        hydro_kx_kk_2(&lock->pending, packet2, packet1, sizeof packet1, DOOR, lock->saved->peer_pk,
                      &lock->kp) != 0 ||
        hydro_kx_kk_3(&phone->handshake, &phone->session, packet2, sizeof packet2, &phone->kp) != 0) {
        return -1;
    }
    return send_first_message(phone, lock);
}

static int
fail(const char *step)
{
    fprintf(stderr, "pair: %s\n", step);

    return 1;
}

int
main(void)
{
    static storage phone_storage, lock_storage, fake_storage;
    static device  phone, lock, fake;

    if (hydro_init() != 0 || turn_on(&phone, &phone_storage) != 0 ||
        turn_on(&lock, &lock_storage) != 0 || turn_on(&fake, &fake_storage) != 0) {
        return fail("the devices don't start");
    }

    /* Someone else tries to be the lock, and then the phone. */
    if (pair(&phone, lock.label, &fake, phone.label) == 0 ||
        pair(&fake, lock.label, &lock, phone.label) == 0 || phone_storage.paired ||
        lock_storage.paired) {
        return fail("paired with a device that has another label");
    }
    disconnect(&phone);
    disconnect(&lock);
    disconnect(&fake);

    puts("Pairing");
    if (pair(&phone, lock.label, &lock, phone.label) != 0 ||
        send_message(&phone, &lock, "hello") != 0 || send_message(&lock, &phone, "hello") != 0) {
        return fail("the devices can't be paired");
    }

    puts("Restarting and reconnecting");
    disconnect(&phone);
    disconnect(&lock);
    if (turn_on(&phone, &phone_storage) != 0 || turn_on(&lock, &lock_storage) != 0 ||
        reconnect(&phone, &lock) != 0 || send_message(&phone, &lock, "open the door") != 0 ||
        send_message(&lock, &phone, "it's open") != 0) {
        return fail("the devices can't reconnect");
    }

    /* The other device knows both public keys, and uses the same key IDs. */
    puts("Reconnecting to a device that has another key");
    save_peer(&fake, phone.kp.pk);
    hydro_kx_set_key_id(&fake.kp, hydro_header_key_id(lock.kp.pk));
    if (reconnect(&phone, &fake) == 0) {
        return fail("the phone accepted another lock");
    }
    save_peer(&fake, lock.kp.pk);
    hydro_kx_set_key_id(&fake.kp, hydro_header_key_id(phone.kp.pk));
    if (reconnect(&fake, &lock) == 0) {
        return fail("the lock accepted another phone");
    }
    puts("  rejected");

    hydro_memzero(&phone, sizeof phone);
    hydro_memzero(&lock, sizeof lock);

    return 0;
}
