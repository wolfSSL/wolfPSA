/* psa_key_read_once_test.c
 *
 * psa_copy_key() and psa_export_public_key() take a persistent key's
 * attributes and data from one read of its record. The mock store below can
 * replace a record after its first open, as a destroy and import of the same
 * key id between two reads would.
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

#include <wolfpsa/psa/crypto.h>
#include <psa_store.h>

#include <stdio.h>
#include <string.h>

#define KEY_A   1
#define KEY_B   2
#define KEY_DST 3

#define MOCK_RECORDS 4

typedef struct {
    unsigned long id;
    int used;
    size_t len;
    size_t pos;
    unsigned char data[512];
} mock_record;

static mock_record g_records[MOCK_RECORDS];
static unsigned long g_swap_id;
static unsigned long g_swap_with;
static int g_swap_opens;

static int failures;

static void mock_reset(void)
{
    memset(g_records, 0, sizeof(g_records));
    g_swap_id = 0;
    g_swap_with = 0;
    g_swap_opens = 0;
}

static mock_record* mock_find(unsigned long id)
{
    size_t i;

    for (i = 0; i < MOCK_RECORDS; i++) {
        if (g_records[i].used && g_records[i].id == id) {
            return &g_records[i];
        }
    }
    return NULL;
}

static mock_record* mock_new(unsigned long id)
{
    mock_record* rec = mock_find(id);
    size_t i;

    for (i = 0; rec == NULL && i < MOCK_RECORDS; i++) {
        if (!g_records[i].used) {
            rec = &g_records[i];
        }
    }
    if (rec != NULL) {
        memset(rec, 0, sizeof(*rec));
        rec->id = id;
        rec->used = 1;
    }
    return rec;
}

/* From its second open on, key id reads as the record of key with_id. */
static void mock_replace_after_open(unsigned long id, unsigned long with_id)
{
    g_swap_id = id;
    g_swap_with = with_id;
    g_swap_opens = 0;
}

int wolfPSA_Store_Open(int type, unsigned long id1, unsigned long id2, int read,
                       void** store)
{
    mock_record* rec;
    const mock_record* with;

    (void)type;
    (void)id2;
    if (!read) {
        rec = mock_new(id1);
        if (rec == NULL) {
            return WOLFPSA_STORE_IO_ERROR;
        }
    }
    else {
        rec = mock_find(id1);
        if (rec == NULL) {
            return WOLFPSA_STORE_NOT_AVAILABLE;
        }
        with = mock_find(g_swap_with);
        if (id1 == g_swap_id && ++g_swap_opens == 2 && with != NULL) {
            memcpy(rec->data, with->data, with->len);
            rec->len = with->len;
        }
    }
    rec->pos = 0;
    *store = rec;
    return WOLFPSA_STORE_OK;
}

int wolfPSA_Store_OpenSz(int type, unsigned long id1, unsigned long id2,
                         int read, int variableSz, void** store)
{
    (void)variableSz;
    return wolfPSA_Store_Open(type, id1, id2, read, store);
}

int wolfPSA_Store_Read(void* store, unsigned char* buffer, int len)
{
    mock_record* rec = (mock_record*)store;

    if (len < 0 || (size_t)len > rec->len - rec->pos) {
        return WOLFPSA_STORE_IO_ERROR;
    }
    memcpy(buffer, rec->data + rec->pos, (size_t)len);
    rec->pos += (size_t)len;
    return len;
}

int wolfPSA_Store_Write(void* store, unsigned char* buffer, int len)
{
    mock_record* rec = (mock_record*)store;

    if (len < 0 || (size_t)len > sizeof(rec->data) - rec->len) {
        return WOLFPSA_STORE_IO_ERROR;
    }
    memcpy(rec->data + rec->len, buffer, (size_t)len);
    rec->len += (size_t)len;
    return len;
}

int wolfPSA_Store_Close(void* store)
{
    (void)store;
    return WOLFPSA_STORE_OK;
}

int wolfPSA_Store_Remove(int type, unsigned long id1, unsigned long id2)
{
    mock_record* rec = mock_find(id1);

    (void)type;
    (void)id2;
    if (rec == NULL) {
        return WOLFPSA_STORE_NOT_AVAILABLE;
    }
    memset(rec, 0, sizeof(*rec));
    return WOLFPSA_STORE_OK;
}

/* Key A permits the copy, key B does not: the copy has key A's data. */
static void test_copy_key(void)
{
    psa_key_attributes_t attr = psa_key_attributes_init();
    psa_key_id_t id = PSA_KEY_ID_NULL;
    uint8_t key_a[16];
    uint8_t key_b[16];
    uint8_t out[16];
    size_t out_len = 0;
    psa_status_t status;

    mock_reset();
    memset(key_a, 0xAA, sizeof(key_a));
    memset(key_b, 0xBB, sizeof(key_b));
    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    psa_set_key_algorithm(&attr, PSA_ALG_CTR);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_COPY | PSA_KEY_USAGE_EXPORT);
    psa_set_key_id(&attr, KEY_A);
    status = psa_import_key(&attr, key_a, sizeof(key_a), &id);
    if (status == PSA_SUCCESS) {
        psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_EXPORT);
        psa_set_key_id(&attr, KEY_B);
        status = psa_import_key(&attr, key_b, sizeof(key_b), &id);
    }
    if (status == PSA_SUCCESS) {
        mock_replace_after_open(KEY_A, KEY_B);
        psa_set_key_id(&attr, KEY_DST);
        status = psa_copy_key(KEY_A, &attr, &id);
    }
    if (status == PSA_SUCCESS) {
        status = psa_export_key(KEY_DST, out, sizeof(out), &out_len);
    }
    if (status != PSA_SUCCESS || out_len != sizeof(key_a) ||
        memcmp(out, key_a, sizeof(key_a)) != 0) {
        printf("FAIL: psa_copy_key: status %d, or copy is not key A\n",
               (int)status);
        failures++;
    }
}

/* Key A is key pair B's public key: export never returns B's private key */
static void test_export_public_key(void)
{
    psa_key_attributes_t attr = psa_key_attributes_init();
    psa_key_id_t id = PSA_KEY_ID_NULL;
    uint8_t pub[PSA_EXPORT_PUBLIC_KEY_OUTPUT_SIZE(
        PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), 256)];
    uint8_t out[sizeof(pub)];
    size_t pub_len = 0;
    size_t out_len = 0;
    psa_status_t status;

    mock_reset();
    psa_set_key_type(&attr,
                     PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_HASH);
    psa_set_key_id(&attr, KEY_B);
    status = psa_generate_key(&attr, &id);
    if (status == PSA_SUCCESS) {
        status = psa_export_public_key(KEY_B, pub, sizeof(pub), &pub_len);
    }
    if (status == PSA_SUCCESS) {
        psa_set_key_type(&attr,
                         PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
        psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_VERIFY_HASH);
        psa_set_key_id(&attr, KEY_A);
        status = psa_import_key(&attr, pub, pub_len, &id);
    }
    if (status == PSA_SUCCESS) {
        mock_replace_after_open(KEY_A, KEY_B);
        status = psa_export_public_key(KEY_A, out, sizeof(out), &out_len);
    }
    if (status != PSA_SUCCESS || out_len != pub_len ||
        memcmp(out, pub, pub_len) != 0) {
        printf("FAIL: psa_export_public_key: status %d, length %u of %u\n",
               (int)status, (unsigned)out_len, (unsigned)pub_len);
        failures++;
    }
}

int main(void)
{
    psa_status_t status;

    status = psa_crypto_init();
    if (status != PSA_SUCCESS) {
        printf("FAIL: psa_crypto_init: %d\n", (int)status);
        return 1;
    }

    test_copy_key();
    test_export_public_key();

    if (failures != 0) {
        printf("psa_key_read_once_test: %d failure(s)\n", failures);
        return 1;
    }
    printf("psa_key_read_once_test: all tests passed\n");
    return 0;
}
