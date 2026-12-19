/* Runs examples/account_store.c with a database in memory. */

#include <stdbool.h>

#include "hydrogen.h"

/* Passwords are fast to check, and the tests can make them slower. */
#undef HYDRO_PWHASH_OPSLIMIT_DEFAULT
#define HYDRO_PWHASH_OPSLIMIT_DEFAULT opslimit
static uint64_t opslimit = 100;

#include "../examples/account_store.c"

#include "check.h"

#define USERS 4 /* IDs start at 1 */

static struct account {
    uint64_t           revision; /* 0 if there's no account */
    struct account_row row;
    uint8_t            data[DATA_BLOB_MAX];
    size_t             data_len;
} accounts[USERS + 1];

static struct master_keyring master_keys;

static int  writes_after_load; /* by somebody else */
static bool read_only;

int
db_load(uint64_t user_id, struct account_row *row, uint64_t *revision)
{
    struct account *account = &accounts[user_id];

    if (account->revision == 0) {
        return 1;
    }
    *row      = account->row;
    *revision = account->revision;
    if (writes_after_load > 0) {
        writes_after_load--;
        account->revision++;
    }
    return 0;
}

int
db_load_data(uint64_t user_id, uint8_t *buf, size_t cap, size_t *len)
{
    *len = accounts[user_id].data_len;
    if (*len > cap) {
        return -1;
    }
    memcpy(buf, accounts[user_id].data, *len);

    return 0;
}

int
db_insert(uint64_t user_id, const struct account_row *row, const uint8_t *data, size_t data_len)
{
    struct account *account = &accounts[user_id];

    if (account->revision != 0) {
        return 1;
    }
    account->revision = 1;
    account->row      = *row;
    account->data_len = data_len;
    memcpy(account->data, data, data_len);

    return 0;
}

int
db_commit_if(uint64_t user_id, uint64_t expected_revision, const struct account_row *row)
{
    if (read_only) {
        return -1;
    }
    if (accounts[user_id].revision != expected_revision) {
        return 1;
    }
    accounts[user_id].revision++;
    accounts[user_id].row = *row;

    return 0;
}

int
db_next_user(uint64_t after, uint64_t *user_id)
{
    while (++after <= USERS) {
        if (accounts[after].revision != 0) {
            *user_id = after;
            return 0;
        }
    }
    return 1;
}

int
secrets_load_master_keys(struct master_keyring *ring)
{
    *ring = master_keys;
    return 0;
}

void
log_warn(const char *fmt, ...)
{
    (void) fmt;
}

static uint8_t      user_data[ACCOUNT_DATA_MAX + 1];
static const size_t data_lens[USERS + 1] = { 0, 0, 10, ACCOUNT_DATA_MAX, ACCOUNT_DATA_MAX + 1 };

static account_status
enroll(uint64_t user_id, const char *passwd)
{
    return account_enroll(user_id, passwd, strlen(passwd), user_data, data_lens[user_id]);
}

static account_status
login(uint64_t user_id, const char *passwd)
{
    uint8_t        data[ACCOUNT_DATA_MAX];
    size_t         len;
    account_status status = account_login(user_id, passwd, strlen(passwd), data, &len);

    CHECK(len == (status == ACCOUNT_OK ? data_lens[user_id] : 0));
    CHECK(memcmp(data, user_data, len) == 0);

    return status;
}

static account_status
change(uint64_t user_id, const char *old_passwd, const char *new_passwd)
{
    return account_change_password(user_id, old_passwd, strlen(old_passwd), new_passwd,
                                   strlen(new_passwd));
}

static hydro_pwhash_info
inspect(uint64_t user_id)
{
    const struct account_row *row = &accounts[user_id].row;
    hydro_pwhash_info         info;

    CHECK(hydro_pwhash_inspect(&info, row->stored, row->stored_len, master_keys.keys,
                               master_keys.count, opslimit) == 0);
    return info;
}

static void
test_accounts(void)
{
    CHECK(enroll(1, "") == ACCOUNT_INVALID);
    CHECK(enroll(1, "one") == ACCOUNT_OK);
    CHECK(enroll(2, "two") == ACCOUNT_OK);
    CHECK(enroll(3, "three") == ACCOUNT_OK);
    CHECK(enroll(3, "three") == ACCOUNT_EXISTS);
    CHECK(enroll(4, "four") == ACCOUNT_INVALID);
    CHECK(enroll(0, "zero") == ACCOUNT_INVALID);

    CHECK(login(3, "two") == ACCOUNT_BAD_PASSWORD);
    CHECK(login(4, "four") == ACCOUNT_NOT_FOUND);
}

static void
test_new_password(void)
{
    CHECK(change(1, "two", "new") == ACCOUNT_BAD_PASSWORD);
    writes_after_load = 1;
    CHECK(change(1, "one", "new") == ACCOUNT_CONFLICT);
    CHECK(login(1, "one") == ACCOUNT_OK);

    CHECK(change(1, "one", "new") == ACCOUNT_OK);
    CHECK(login(1, "one") == ACCOUNT_BAD_PASSWORD);
}

/* The next login makes a new record, but it still works if that record can't be saved. */
static void
test_higher_opslimit(void)
{
    opslimit  = 250;
    read_only = true;
    CHECK(login(1, "new") == ACCOUNT_OK);
    CHECK(inspect(1).needs_rebase);

    read_only = false;
    CHECK(login(1, "new") == ACCOUNT_OK);
    CHECK(!inspect(1).needs_rebase && inspect(1).opslimit_curr == 250);
}

static void
test_new_master_key(void)
{
    size_t left_behind, unopenable;

    hydro_keygen(&master_keys.keys[HYDRO_KEYBYTES]);
    master_keys.count   = 2;
    master_keys.current = 1;
    CHECK(change(3, "three", "new") == ACCOUNT_OK && inspect(3).master_key_index == 1);

    writes_after_load = MAINTAIN_ATTEMPTS; /* enough to skip the first account */
    CHECK(maintenance_pass(&left_behind, &unopenable) == 0);
    CHECK(left_behind == 1 && unopenable == 0);
    CHECK(inspect(1).master_key_index == 0 && inspect(2).master_key_index == 1);
    CHECK(maintenance_pass(&left_behind, &unopenable) == 0);
    CHECK(left_behind == 0 && unopenable == 0);

    memcpy(master_keys.keys, &master_keys.keys[HYDRO_KEYBYTES], HYDRO_KEYBYTES);
    master_keys.count   = 1;
    master_keys.current = 0;
    CHECK(login(1, "new") == ACCOUNT_OK);
    CHECK(login(2, "two") == ACCOUNT_OK);
    CHECK(login(3, "new") == ACCOUNT_OK);
}

static void
test_damaged_column(uint8_t *column, size_t *len)
{
    size_t i;

    for (i = 0; i < *len; i++) {
        column[i] ^= 1;
        CHECK_AT(login(2, "two") == ACCOUNT_RECORD_ERROR, i);
        column[i] ^= 1;
    }
    --*len;
    CHECK(login(2, "two") == ACCOUNT_RECORD_ERROR);
    ++*len;
}

static void
test_damaged_accounts(void)
{
    struct account *account = &accounts[2];
    size_t          left_behind, unopenable;

    test_damaged_column(account->row.stored, &account->row.stored_len);
    test_damaged_column(account->row.wrapped_dek, &account->row.wrapped_dek_len);
    test_damaged_column(account->data, &account->data_len);
    CHECK(login(2, "two") == ACCOUNT_OK);

    accounts[4] = *account;
    CHECK(login(4, "two") == ACCOUNT_RECORD_ERROR);

    account->row.stored_len = 0;
    CHECK(maintenance_pass(&left_behind, &unopenable) == 0);
    CHECK(left_behind == 0 && unopenable == 1);
}

int
main(void)
{
    if (account_store_init() != 0) {
        return 1;
    }
    hydro_random_buf(user_data, sizeof user_data);
    hydro_keygen(master_keys.keys);
    master_keys.count = 1;

    test_accounts();
    test_new_password();
    test_higher_opslimit();
    test_new_master_key();
    test_damaged_accounts();

    return report("test_account_store");
}
