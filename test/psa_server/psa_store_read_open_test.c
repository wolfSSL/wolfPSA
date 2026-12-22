/* psa_store_read_open_test.c
 *
 * Regression test: the POSIX store mapped every failed read-open to
 * WOLFPSA_STORE_NOT_AVAILABLE ("key not available") regardless of errno.
 * An existing record that cannot be opened (permissions, I/O failure)
 * therefore surfaced as PSA_ERROR_INVALID_HANDLE instead of
 * PSA_ERROR_STORAGE_FAILURE, and callers treated the key as absent.
 * Only ENOENT means the record is absent; any other open failure is a
 * storage fault.
 *
 * Must run as a non-root user: chmod 000 is the denial mechanism.
 *
 * Copyright (C) 2026 wolfSSL Inc.
 *
 * This file is part of wolfPSA.
 *
 * wolfPSA is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfPSA is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#include <psa/crypto.h>

#define WOLFPSA_TEST_STORE_NAME "psa_key_%016lx_0000000000000000"

static int test_read_open_error(const char *store_dir, psa_key_id_t key_id)
{
    char record[512];
    psa_key_attributes_t got = psa_key_attributes_init();
    psa_status_t st;
    int ok = 0;

    if (snprintf(record, sizeof(record), "%s/" WOLFPSA_TEST_STORE_NAME,
                 store_dir, (unsigned long)key_id) >= (int)sizeof(record)) {
        printf("FAIL read-open: record path too long\n");
        return 1;
    }

    /* The key must be readable while the record is intact. */
    st = psa_get_key_attributes(key_id, &got);
    if (st != PSA_SUCCESS) {
        printf("FAIL read-open: pre-chmod attributes status=%d\n", (int)st);
        return 1;
    }

    if (chmod(record, S_IRUSR | S_IWUSR) != 0) {
        printf("FAIL read-open: chmod 0600 setup failed\n");
        return 1;
    }
    if (chmod(record, 0) != 0) {
        printf("FAIL read-open: chmod 000 failed (run as non-root?)\n");
        return 1;
    }

    /* Record exists but cannot be opened: a storage fault, not a
     * missing key. */
    st = psa_get_key_attributes(key_id, &got);
    if (st != PSA_ERROR_STORAGE_FAILURE) {
        printf("FAIL read-open: blocked record status=%d expected=%d\n",
               (int)st, (int)PSA_ERROR_STORAGE_FAILURE);
        (void)chmod(record, S_IRUSR | S_IWUSR);
        return 1;
    }

    /* The failed read must not have damaged the record: restoring
     * access restores the key. */
    if (chmod(record, S_IRUSR | S_IWUSR) != 0) {
        printf("FAIL read-open: chmod restore failed\n");
        return 1;
    }
    st = psa_get_key_attributes(key_id, &got);
    if (st != PSA_SUCCESS) {
        printf("FAIL read-open: post-restore attributes status=%d\n",
               (int)st);
        return 1;
    }

    /* A genuinely absent record still maps to "not available". */
    st = psa_get_key_attributes(0x10000001, &got);
    if (st != PSA_ERROR_INVALID_HANDLE) {
        printf("FAIL read-open: absent key status=%d expected=%d\n", (int)st,
               (int)PSA_ERROR_INVALID_HANDLE);
        return 1;
    }

    ok = 1;

    return ok ? 0 : 1;
}

/* Older releases stored persistent keys under any id: two records at the first
 * volatile ids must stay reachable after a volatile import. */
static int test_vendor_id_records(const char *store_dir,
                                  const psa_key_attributes_t *attrs)
{
    static const uint8_t old_key[16] = { 1 };
    static const uint8_t new_key[16] = { 2 };
    static const psa_key_id_t ids[] = {
        PSA_KEY_ID_VENDOR_MIN + 0x01000000u, PSA_KEY_ID_VENDOR_MIN + 0x01000001u
    };
    char from[512];
    char to[512];
    uint8_t got[16];
    psa_key_attributes_t volatile_attrs = *attrs;
    psa_key_id_t key_id = PSA_KEY_ID_NULL;
    psa_key_id_t volatile_id = PSA_KEY_ID_NULL;
    size_t len = 0;
    size_t i;
    int ret = 0;

    (void)snprintf(from, sizeof(from), "%s/" WOLFPSA_TEST_STORE_NAME,
                   store_dir, (unsigned long)psa_get_key_id(attrs));
    for (i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
        (void)snprintf(to, sizeof(to), "%s/" WOLFPSA_TEST_STORE_NAME,
                       store_dir, (unsigned long)ids[i]);
        if (psa_import_key(attrs, old_key, sizeof(old_key), &key_id) !=
                PSA_SUCCESS || rename(from, to) != 0) {
            printf("FAIL vendor id: record setup failed\n");
            (void)psa_destroy_key(key_id);
            ret = 1;
        }
    }

    psa_set_key_lifetime(&volatile_attrs, PSA_KEY_LIFETIME_VOLATILE);
    if (psa_import_key(&volatile_attrs, new_key, sizeof(new_key),
                       &volatile_id) != PSA_SUCCESS) {
        printf("FAIL vendor id: volatile import failed\n");
        ret = 1;
    }

    for (i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
        if (psa_export_key(ids[i], got, sizeof(got), &len) != PSA_SUCCESS ||
            len != sizeof(old_key) ||
            memcmp(got, old_key, sizeof(old_key)) != 0) {
            printf("FAIL vendor id: stored key %u not returned\n", (unsigned)i);
            ret = 1;
        }
        (void)snprintf(to, sizeof(to), "%s/" WOLFPSA_TEST_STORE_NAME,
                       store_dir, (unsigned long)ids[i]);
        if (psa_destroy_key(ids[i]) != PSA_SUCCESS || access(to, F_OK) == 0) {
            printf("FAIL vendor id: stored key %u not destroyed\n",
                   (unsigned)i);
            ret = 1;
        }
        (void)unlink(to);
    }
    (void)psa_destroy_key(volatile_id);
    return ret;
}

/* Every lookup fails in a store path below a file, which must not stop a
 * volatile import. */
static int test_volatile_without_store(const char *store_dir,
                                       const psa_key_attributes_t *attrs)
{
    static const uint8_t key[16] = { 1 };
    psa_key_attributes_t volatile_attrs = *attrs;
    psa_key_attributes_t got = psa_key_attributes_init();
    psa_key_id_t key_id = PSA_KEY_ID_NULL;
    int ret = 0;

    if (setenv("WOLFPSA_TOKEN_PATH", "/dev/null/store", 1) != 0 ||
        psa_get_key_attributes(PSA_KEY_ID_USER_MIN, &got) !=
            PSA_ERROR_STORAGE_FAILURE) {
        printf("FAIL no store: setup\n");
        ret = 1;
    }
    psa_set_key_lifetime(&volatile_attrs, PSA_KEY_LIFETIME_VOLATILE);
    if (psa_import_key(&volatile_attrs, key, sizeof(key), &key_id) !=
            PSA_SUCCESS) {
        printf("FAIL no store: volatile import\n");
        ret = 1;
    }
    (void)psa_destroy_key(key_id);
    (void)setenv("WOLFPSA_TOKEN_PATH", store_dir, 1);
    return ret;
}

int main(void)
{
    char store_dir[] = "/tmp/wolfpsa_store_read_open_XXXXXX";
    psa_key_attributes_t attrs = psa_key_attributes_init();
    static uint8_t key_data[16];
    psa_key_id_t key_id = PSA_KEY_ID_NULL;
    psa_status_t st;
    int ret = 1;

    if (mkdtemp(store_dir) == NULL) {
        printf("psa_store_read_open_test: mkdtemp failed\n");
        return 1;
    }
    if (setenv("WOLFPSA_TOKEN_PATH", store_dir, 1) != 0) {
        printf("psa_store_read_open_test: setenv failed\n");
        return 1;
    }
    if (psa_crypto_init() != PSA_SUCCESS) {
        printf("psa_store_read_open_test: psa_crypto_init failed\n");
        return 1;
    }

    memset(key_data, 0x42, sizeof(key_data));
    psa_set_key_type(&attrs, PSA_KEY_TYPE_RAW_DATA);
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_EXPORT);
    psa_set_key_lifetime(&attrs, PSA_KEY_LIFETIME_PERSISTENT);
    psa_set_key_id(&attrs, PSA_KEY_ID_USER_MIN);

    st = psa_import_key(&attrs, key_data, sizeof(key_data), &key_id);
    if (st != PSA_SUCCESS || key_id == PSA_KEY_ID_NULL) {
        printf("psa_store_read_open_test: import failed status=%d\n",
               (int)st);
        goto out;
    }

    /* chmod 000 is the denial mechanism, and it denies nothing to root:
     * skip rather than report a failure the fix cannot cause. */
    if (geteuid() == 0) {
        printf("PSA store read-open error: SKIP (running as root)\n");
        ret = 0;
    }
    else {
        ret = test_read_open_error(store_dir, key_id);
    }

    (void)psa_destroy_key(key_id);

    if (test_vendor_id_records(store_dir, &attrs) != 0) {
        ret = 1;
    }
    if (test_volatile_without_store(store_dir, &attrs) != 0) {
        ret = 1;
    }

out:
    (void)rmdir(store_dir); /* best effort; record removed by destroy */

    if (ret != 0) {
        printf("PSA store read-open test: FAIL\n");
        return 1;
    }

    printf("PSA store read-open test: OK\n");
    return 0;
}
