/*
 * Encrypted account store for a multi-threaded server: password records, plus private user data that only a successful login can decrypt.
 *
 * Each account gets a random data encryption key (DEK) at enrollment.
 * The user's data is a secretbox under the DEK, and the DEK itself is wrapped under the static key of the account's password record.
 * The DEK never changes for the life of the account: password changes and rebases only rewrap it, so the data column is written once, at enrollment.
 *
 * One row per account (user IDs are nonzero and never reused, so the data column read after unlocking always belongs to the same account):
 *
 *   revision      uint64     moved on by every committed write, never reused
 *   stored        192 B      hydro_pwhash record, sealed under a master key
 *   wrapped_dek    98 B      secretbox(dek), msg_id = user_id, under the static key
 *   data          61..4157 B secretbox(user data), msg_id = user_id, under the DEK
 *
 * These sizes are for the default 32-byte tags.
 *
 * Every write replaces stored and wrapped_dek together, as one compare-and-swap on the revision the writer read.
 * A crash or a lost race at any point therefore leaves either the old pair or the new one, and each opens with the password it was created for.
 * That includes the library aborting the process when the OS RNG fails, which only loses the requests in flight.
 * The background job only moves stored to the current master key and keeps wrapped_dek as it was, which is safe because a master-key move does not change the static key that wrapped_dek depends on.
 * Because the DEK survives password changes, a copy of the row taken before a change still opens the data with the old password; rotating the DEK would mean re-encrypting the data, which this store deliberately avoids.
 *
 * Master keys live in the server's secret store as a small keyring with one current key.
 * New records are sealed under the current key, older ones keep opening under theirs, and the maintenance job moves them over.
 * To rotate, letting every operation in flight (requests and maintenance calls alike) finish between two steps, including any database write that ended in an error and might still land:
 *   1. add the new key to every server's keyring;
 *   2. make it current on every server;
 *   3. run maintenance passes until one leaves no account behind;
 *   4. remove the old key.
 * The waits are needed because each operation works from the keyring it loaded when it started: one that loaded the old keyring before step 2 can still seal a record under the old key after the pass in step 3 went by.
 * Operations load the keyring before they read the row, so a row sealed under a key that was removed while they ran cannot reach them.
 * Removing a key early locks out every account still sealed under it.
 *
 * CPU cost per call, in pwhash iterations, with desktop estimates (1,000,000 iterations is about 160 ms on one core).
 * curr is the record's current work factor, TARGET and MAX are TARGET_OPSLIMIT and MAX_OPSLIMIT below:
 *
 *   enroll               TARGET                                 ~160 ms
 *   login                curr                                   ~160 ms usually
 *   login with rebase    curr + max(curr, TARGET), <= 2 MAX     <= ~1280 ms
 *   login, unknown user  TARGET, spent on purpose               ~160 ms
 *   change password      curr + max(curr, TARGET), <= 2 MAX     <= ~1280 ms
 *   maintain one record  0, it only moves the record to the current key
 *
 * Checking a wrong password costs the full curr, just like a right one, so the caller rate-limits attempts per account and per client.
 *
 * Threads: once account_store_init() returned 0, every entry point may run concurrently from any thread.
 * This file keeps no shared state, and the library's only shared state is its DRBG, which a hosted POSIX build outside the strict profile protects with its own mutex.
 * The process must not fork() after starting threads.
 */

#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "hydrogen.h"

#if !__STDC_HOSTED__ || \
    (defined(HYDRO_STRICT_C99) && !defined(HYDRO_CUSTOM_RANDOM_LOCK) && !defined(HYDRO_RANDOM_LOCK))
#error "This server draws randomness from many threads: build hosted, or supply a DRBG lock"
#endif

/*
 * New records get TARGET_OPSLIMIT.
 * Raising it makes the next login of every account whose base work factor is below it rebase, to max(curr, TARGET_OPSLIMIT).
 * Nothing raises it offline: the wrapped DEK sits next to the record, so an offline upgrade would harden only the verifier.
 */
#define TARGET_OPSLIMIT   HYDRO_PWHASH_OPSLIMIT_DEFAULT
/*
 * The most a single password check may cost, which also bounds every rebase.
 * Before any server runs with a TARGET_OPSLIMIT above the MAX_OPSLIMIT of another, every server must get the larger MAX_OPSLIMIT: a record rebased past a server's maximum is an error on that server.
 */
#define MAX_OPSLIMIT      UINT64_C(4000000)
#define PASSWD_MAX        1024
#define ACCOUNT_DATA_MAX  4096
#define DATA_BLOB_MAX     (HYDRO_SECRETBOX_HEADERBYTES + ACCOUNT_DATA_MAX)
#define WRAPPED_DEK_BYTES (HYDRO_SECRETBOX_HEADERBYTES + HYDRO_KEYBYTES)
#define MAX_MASTER_KEYS   4
#define MAINTAIN_ATTEMPTS 3

#if TARGET_OPSLIMIT > MAX_OPSLIMIT
#error "TARGET_OPSLIMIT must not exceed MAX_OPSLIMIT, or new records could not be opened"
#endif

typedef enum account_status {
    ACCOUNT_OK = 0,
    ACCOUNT_BAD_PASSWORD,  /* the password does not match */
    ACCOUNT_NOT_FOUND,
    ACCOUNT_EXISTS,        /* enrollment for a user ID that is taken */
    ACCOUNT_CONFLICT,      /* the row changed while we worked on it; retry */
    ACCOUNT_INVALID,       /* bad arguments from the caller */
    ACCOUNT_RECORD_ERROR,  /* the row does not open or does not fit together */
    ACCOUNT_STORAGE_ERROR, /* the database failed; a write may or may not have landed */
    ACCOUNT_INTERNAL_ERROR /* secret store or library failure */
} account_status;

/* Credential columns as the database returns them, with the lengths it reported. */
struct account_row {
    uint8_t stored[HYDRO_PWHASH_STOREDBYTES];
    size_t  stored_len;
    uint8_t wrapped_dek[WRAPPED_DEK_BYTES];
    size_t  wrapped_dek_len;
};

struct master_keyring {
    uint8_t keys[MAX_MASTER_KEYS * HYDRO_KEYBYTES];
    size_t  count;
    size_t  current; /* index of the key new records are sealed under */
};

/* Reads an account's credential columns and revision from one consistent snapshot of the row: 0, 1 if there is no such account, or -1 on error, including a column longer than its field. */
int db_load(uint64_t user_id, struct account_row *row, uint64_t *revision);
/* Reads an account's data column: 0, or -1 on error, if it is missing, or if it is longer than cap. */
int db_load_data(uint64_t user_id, uint8_t *buf, size_t cap, size_t *len);
/* Atomically and durably creates the account with all its columns: 0, 1 if the user ID is taken, or -1 on error. */
int db_insert(uint64_t user_id, const struct account_row *row,
              const uint8_t *data, size_t data_len);
/* Durably replaces stored and wrapped_dek together and moves the revision on, only if it is still expected_revision: 0, 1 if the row changed or is gone, or -1 on error, in which case the write may or may not have landed.
 * Revisions of a user ID never repeat. */
int db_commit_if(uint64_t user_id, uint64_t expected_revision, const struct account_row *row);
/* Finds the smallest user ID above `after`; 0, 1 when there is none, or -1 on error. */
int db_next_user(uint64_t after, uint64_t *user_id);
/* Copies the master keyring out of the server's secret store; 0 or -1. */
int secrets_load_master_keys(struct master_keyring *ring);
/* printf-style line in the operator log. */
void log_warn(const char *fmt, ...);

int            account_store_init(void);
account_status account_enroll(uint64_t user_id, const char *passwd, size_t passwd_len,
                              const uint8_t *data, size_t data_len);
/* passwd, data and data_len must not overlap: a rebase reads passwd after data is written. */
account_status account_login(uint64_t user_id, const char *passwd, size_t passwd_len,
                             uint8_t data[ACCOUNT_DATA_MAX], size_t *data_len);
account_status account_change_password(uint64_t user_id,
                                       const char *old_passwd, size_t old_passwd_len,
                                       const char *new_passwd, size_t new_passwd_len);
account_status account_maintain(uint64_t user_id);
int            maintenance_pass(size_t *left_behind, size_t *unopenable);

/* Context bytes as hex so they do not depend on the execution character set. */
static const char ctx_kek[HYDRO_CONTEXTBYTES] = {
    0x61, 0x63, 0x63, 0x74, 0x5f, 0x6b, 0x65, 0x6b /* "acct_kek" */
};
static const char ctx_wrap[HYDRO_CONTEXTBYTES] = {
    0x64, 0x65, 0x6b, 0x5f, 0x77, 0x72, 0x61, 0x70 /* "dek_wrap" */
};
static const char ctx_data[HYDRO_CONTEXTBYTES] = {
    0x75, 0x73, 0x65, 0x72, 0x64, 0x61, 0x74, 0x61 /* "userdata" */
};

static const uint8_t *keyring_key(const struct master_keyring *ring, size_t i)
{
    return ring->keys + i * HYDRO_KEYBYTES;
}

static int load_keyring(struct master_keyring *ring)
{
    if (secrets_load_master_keys(ring) != 0) {
        log_warn("secret store unavailable");
        return -1;
    }
    if (ring->count == 0 || ring->count > MAX_MASTER_KEYS || ring->current >= ring->count) {
        log_warn("master keyring from the secret store is malformed");
        return -1;
    }
    return 0;
}

static bool passwd_ok(const char *passwd, size_t passwd_len)
{
    return passwd != NULL && passwd_len > 0 && passwd_len <= PASSWD_MAX;
}

/* The length tells a truncated record from one sealed under a key we lack. */
static void log_unopenable(uint64_t user_id, const struct account_row *row)
{
    uint32_t key_id = 0;

    if (row->stored_len >= HYDRO_HEADERBYTES) {
        key_id = hydro_header_key_id(row->stored);
    }
    log_warn("user %" PRIu64 ": password record (%zu bytes, key id %08" PRIx32 ")"
             " opens under no master key", user_id, row->stored_len, key_id);
}

/* Builds a fresh (stored, wrapped_dek) pair for `passwd` that wraps the same DEK. */
static int seal_credentials(struct account_row *row, uint64_t user_id,
                            const uint8_t dek[HYDRO_KEYBYTES],
                            const char *passwd, size_t passwd_len,
                            const uint8_t master_key[HYDRO_KEYBYTES],
                            uint64_t opslimit)
{
    uint8_t static_key[HYDRO_KEYBYTES];
    int     rc;

    rc = hydro_pwhash_create(row->stored, static_key, passwd, passwd_len, ctx_kek,
                             master_key, opslimit);
    if (rc == 0) {
        rc = hydro_secretbox_encrypt(row->wrapped_dek, sizeof row->wrapped_dek, dek,
                                     HYDRO_KEYBYTES, user_id, ctx_wrap, static_key);
    }
    hydro_memzero(static_key, sizeof static_key);
    row->stored_len      = sizeof row->stored;
    row->wrapped_dek_len = sizeof row->wrapped_dek;
    return rc;
}

/* Everything an operation learns while opening an account. */
struct unlocked {
    struct account_row    row;
    uint64_t              revision;
    struct master_keyring ring;
    hydro_pwhash_info     info; /* effective_opslimit is also the new password's */
    uint8_t               dek[HYDRO_KEYBYTES]; /* filled by unlock_account only */
};

static account_status commit_status(int rc)
{
    return rc == 0 ? ACCOUNT_OK : rc == 1 ? ACCOUNT_CONFLICT : ACCOUNT_STORAGE_ERROR;
}

/* Loads the keyring and then the account, and finds the master key that opens its record without running the chain.
 * The caller wipes *u. */
static account_status open_account(struct unlocked *u, uint64_t user_id)
{
    int rc;

    if (load_keyring(&u->ring) != 0) {
        return ACCOUNT_INTERNAL_ERROR;
    }
    rc = db_load(user_id, &u->row, &u->revision);
    if (rc == 1) {
        return ACCOUNT_NOT_FOUND;
    }
    if (rc != 0) {
        return ACCOUNT_STORAGE_ERROR;
    }
    if (hydro_pwhash_inspect(&u->info, u->row.stored, u->row.stored_len, u->ring.keys,
                             u->ring.count, TARGET_OPSLIMIT) != 0) {
        log_unopenable(user_id, &u->row);
        return ACCOUNT_RECORD_ERROR;
    }
    return ACCOUNT_OK;
}

/* Opens the account and recovers its DEK with the password.
 * The caller wipes *u. */
static account_status unlock_account(struct unlocked *u, uint64_t user_id,
                                     const char *passwd, size_t passwd_len)
{
    uint8_t        static_key[HYDRO_KEYBYTES];
    account_status status;
    int            rc;

    status = open_account(u, user_id);
    if (status != ACCOUNT_OK) {
        return status;
    }
    /*
     * Only a wrong password may make the derivation below fail, and a wrapped DEK of the wrong size would only show up after it, so both of these are rejected first as record errors.
     */
    if (u->info.opslimit_curr > MAX_OPSLIMIT) {
        log_warn("user %" PRIu64 ": password record needs %" PRIu64 " iterations,"
                 " above MAX_OPSLIMIT", user_id, u->info.opslimit_curr);
        return ACCOUNT_RECORD_ERROR;
    }
    if (u->row.wrapped_dek_len != WRAPPED_DEK_BYTES) {
        log_warn("user %" PRIu64 ": wrapped DEK is %zu bytes, not %d", user_id,
                 u->row.wrapped_dek_len, (int) WRAPPED_DEK_BYTES);
        return ACCOUNT_RECORD_ERROR;
    }

    /*
     * Inspection has just opened this record under this key, so a failure here means the password does not match it.
     * Counting that against the user assumes only this server writes the account table: a record swapped in from another account fails the same way, and only the wrapped DEK below could reveal it.
     */
    if (hydro_pwhash_derive_static_key(static_key, u->row.stored, u->row.stored_len,
                                       passwd, passwd_len, ctx_kek,
                                       keyring_key(&u->ring, u->info.master_key_index),
                                       MAX_OPSLIMIT) != 0) {
        hydro_memzero(static_key, sizeof static_key);
        return ACCOUNT_BAD_PASSWORD;
    }
    rc = hydro_secretbox_decrypt(u->dek, sizeof u->dek, u->row.wrapped_dek,
                                 u->row.wrapped_dek_len, user_id, ctx_wrap, static_key);
    hydro_memzero(static_key, sizeof static_key);
    if (rc != 0) {
        /* The password was right, so this wrapped_dek does not belong with this record: corruption, tampering, or a row copied from another account. */
        log_warn("user %" PRIu64 ": wrapped DEK does not open under a verified password",
                 user_id);
        return ACCOUNT_RECORD_ERROR;
    }
    return ACCOUNT_OK;
}

/*
 * Spends about what checking a wrong password on a typical record costs, to narrow the timing gap between unknown user IDs and wrong passwords.
 * It is not exact: each record costs its own curr, which an older target may have set, and a successful login may add a rebase.
 * Callers that keep account existence private also answer ACCOUNT_NOT_FOUND and ACCOUNT_BAD_PASSWORD the same way.
 */
static int burn_password_check(const char *passwd, size_t passwd_len)
{
    static const uint8_t salt[HYDRO_PWHASH_SALTBYTES];
    uint8_t              out[32];
    int                  rc;

    rc = hydro_pwhash_deterministic_bytes(out, sizeof out, passwd, passwd_len, ctx_kek,
                                          NULL, salt, TARGET_OPSLIMIT);
    hydro_memzero(out, sizeof out);
    return rc;
}

/*
 * Seals the same DEK under `passwd` at the effective work factor and the current master key, then commits only if the row is still the revision that was unlocked, so it never overwrites a password change, a rebase or a maintenance write.
 */
static account_status reseal_account(const struct unlocked *u, uint64_t user_id,
                                     const char *passwd, size_t passwd_len)
{
    struct account_row next;

    if (seal_credentials(&next, user_id, u->dek, passwd, passwd_len,
                         keyring_key(&u->ring, u->ring.current),
                         u->info.effective_opslimit) != 0) {
        return ACCOUNT_INTERNAL_ERROR;
    }
    return commit_status(db_commit_if(user_id, u->revision, &next));
}

int account_store_init(void)
{
    return hydro_init();
}

account_status account_enroll(uint64_t user_id, const char *passwd, size_t passwd_len,
                              const uint8_t *data, size_t data_len)
{
    struct master_keyring ring;
    struct account_row    row;
    uint8_t               dek[HYDRO_KEYBYTES];
    uint8_t               blob[DATA_BLOB_MAX];
    account_status        status = ACCOUNT_INTERNAL_ERROR;
    int                   rc;

    if (user_id == 0 || !passwd_ok(passwd, passwd_len) || data_len > ACCOUNT_DATA_MAX ||
        (data == NULL && data_len != 0)) {
        return ACCOUNT_INVALID;
    }
    if (load_keyring(&ring) != 0) {
        goto out;
    }
    hydro_keygen(dek);
    if (seal_credentials(&row, user_id, dek, passwd, passwd_len,
                         keyring_key(&ring, ring.current), TARGET_OPSLIMIT) != 0 ||
        hydro_secretbox_encrypt(blob, sizeof blob, data, data_len, user_id, ctx_data,
                                dek) != 0) {
        goto out;
    }
    rc = db_insert(user_id, &row, blob, HYDRO_SECRETBOX_HEADERBYTES + data_len);
    if (rc == 0) {
        status = ACCOUNT_OK;
    } else if (rc == 1) {
        status = ACCOUNT_EXISTS;
    } else {
        status = ACCOUNT_STORAGE_ERROR;
    }
out:
    hydro_memzero(dek, sizeof dek);
    hydro_memzero(&ring, sizeof ring);
    return status;
}

account_status account_login(uint64_t user_id, const char *passwd, size_t passwd_len,
                             uint8_t data[ACCOUNT_DATA_MAX], size_t *data_len)
{
    struct unlocked u;
    uint8_t         blob[DATA_BLOB_MAX];
    size_t          blob_len = 0;
    account_status  status;

    if (!passwd_ok(passwd, passwd_len) || data == NULL || data_len == NULL) {
        return ACCOUNT_INVALID;
    }
    *data_len = 0;

    status = unlock_account(&u, user_id, passwd, passwd_len);
    if (status == ACCOUNT_NOT_FOUND && burn_password_check(passwd, passwd_len) != 0) {
        status = ACCOUNT_INTERNAL_ERROR;
    }
    if (status != ACCOUNT_OK) {
        goto out;
    }

    /* The DEK is fixed for the life of the account, so the data column can be read outside the revision we unlocked. */
    if (db_load_data(user_id, blob, sizeof blob, &blob_len) != 0) {
        status = ACCOUNT_STORAGE_ERROR;
        goto out;
    }
    if (blob_len < HYDRO_SECRETBOX_HEADERBYTES ||
        hydro_secretbox_decrypt(data, ACCOUNT_DATA_MAX, blob, blob_len, user_id, ctx_data,
                                u.dek) != 0) {
        log_warn("user %" PRIu64 ": data does not open under the account's DEK", user_id);
        status = ACCOUNT_RECORD_ERROR;
        goto out;
    }
    *data_len = blob_len - HYDRO_SECRETBOX_HEADERBYTES;

    /*
     * The login has already succeeded, so a failed rebase is only logged.
     * Losing the race is harmless: the row stays consistent, and if the winning write did not rebase it, a later login will.
     */
    if (u.info.needs_rebase) {
        account_status rebase = reseal_account(&u, user_id, passwd, passwd_len);

        if (rebase != ACCOUNT_OK && rebase != ACCOUNT_CONFLICT) {
            log_warn("user %" PRIu64 ": rebase did not complete (status %d); whichever"
                     " pair the row holds still opens", user_id, (int) rebase);
        }
    }
out:
    hydro_memzero(&u, sizeof u);
    return status;
}

account_status account_change_password(uint64_t user_id,
                                       const char *old_passwd, size_t old_passwd_len,
                                       const char *new_passwd, size_t new_passwd_len)
{
    struct unlocked u;
    account_status  status;

    if (!passwd_ok(old_passwd, old_passwd_len) || !passwd_ok(new_passwd, new_passwd_len)) {
        return ACCOUNT_INVALID;
    }
    /*
     * A new record starts a new base chain, so this settles any pending rebase too.
     * A lost race may be another password change, which we must not undo, so we never retry here: the caller asks again and the old password is then checked against whatever the row holds now.
     */
    status = unlock_account(&u, user_id, old_passwd, old_passwd_len);
    if (status == ACCOUNT_OK) {
        status = reseal_account(&u, user_id, new_passwd, new_passwd_len);
    }
    hydro_memzero(&u, sizeof u);
    return status;
}

/*
 * Moves one record to the current master key without its password, then commits the row, wrapped_dek unchanged, if it has not changed since we read it.
 * The work factor is left alone: raising TARGET_OPSLIMIT makes the next login rebase, while an offline upgrade would harden only the verifier and leave the wrapped DEK next to it at its base work factor.
 */
account_status account_maintain(uint64_t user_id)
{
    struct unlocked u;
    account_status  status;

    status = open_account(&u, user_id);
    if (status == ACCOUNT_OK && u.info.master_key_index != u.ring.current) {
        if (hydro_pwhash_reencrypt(u.row.stored, u.row.stored_len,
                                   keyring_key(&u.ring, u.info.master_key_index),
                                   keyring_key(&u.ring, u.ring.current)) != 0) {
            status = ACCOUNT_INTERNAL_ERROR;
        } else {
            status = commit_status(db_commit_if(user_id, u.revision, &u.row));
        }
    }
    hydro_memzero(&u, sizeof u);
    return status;
}

/*
 * One pass of the background job over every account.
 * A conflict means a login, a password change or another maintenance job rewrote the row in the meantime, and such a write usually leaves the record under the current key, so trying again right away is cheap.
 * Returns 0, or -1 if walking the table failed.
 * *left_behind counts accounts that hit a transient failure and need another pass.
 * *unopenable counts records that open under no key of the ring: nobody can log into those under any key, so they do not hold back removing an old key, but each one is logged and needs a look.
 */
int maintenance_pass(size_t *left_behind, size_t *unopenable)
{
    uint64_t       user_id = 0;
    account_status status;
    int            attempt;
    int            rc;

    *left_behind = 0;
    *unopenable  = 0;
    for (;;) {
        rc = db_next_user(user_id, &user_id);
        if (rc == 1) {
            return 0;
        }
        if (rc != 0) {
            return -1;
        }
        status = ACCOUNT_CONFLICT;
        for (attempt = 0; attempt < MAINTAIN_ATTEMPTS && status == ACCOUNT_CONFLICT;
             attempt++) {
            status = account_maintain(user_id);
        }
        if (status == ACCOUNT_RECORD_ERROR) {
            (*unopenable)++;
        } else if (status != ACCOUNT_OK && status != ACCOUNT_NOT_FOUND) {
            log_warn("user %" PRIu64 ": maintenance did not complete (status %d)",
                     user_id, (int) status);
            (*left_behind)++;
        }
    }
}
