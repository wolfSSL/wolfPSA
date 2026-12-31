/* psa_cipher_split_test.c
 *
 * Block cipher output must not depend on how the input is split across
 * psa_cipher_update() calls. Also checks the output sizes that
 * psa_cipher_finish() accepts when it removes padding.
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
#include <string.h>

#include <psa/crypto.h>

#define MAX_BLOCK 16
#define MAX_MSG (4 * MAX_BLOCK + 3)
#define MAX_OUT (MAX_MSG + 2 * MAX_BLOCK)
#define GUARD 0xa5

typedef struct split_case {
    const char* name;
    psa_key_type_t type;
    size_t key_len;
    psa_algorithm_t alg;
} split_case_t;

static const split_case_t cases[] = {
    { "aes-cbc", PSA_KEY_TYPE_AES, 16, PSA_ALG_CBC_NO_PADDING },
    { "aes-pkcs7", PSA_KEY_TYPE_AES, 16, PSA_ALG_CBC_PKCS7 },
    { "aes-ecb", PSA_KEY_TYPE_AES, 16, PSA_ALG_ECB_NO_PADDING },
    { "des3-cbc", PSA_KEY_TYPE_DES, 24, PSA_ALG_CBC_NO_PADDING },
    { "des3-pkcs7", PSA_KEY_TYPE_DES, 24, PSA_ALG_CBC_PKCS7 },
    { "des3-ecb", PSA_KEY_TYPE_DES, 24, PSA_ALG_ECB_NO_PADDING }
};

typedef struct split_run {
    const split_case_t* c;
    psa_key_id_t key;
    int encrypt;
    const uint8_t* iv;
    const uint8_t* in;
    size_t in_len;
    const uint8_t* expected;
    size_t expected_len;
} split_run_t;

static psa_status_t import_key(const split_case_t* c, psa_key_id_t* key)
{
    psa_key_attributes_t attrs = psa_key_attributes_init();
    uint8_t data[24];
    size_t i;

    for (i = 0; i < sizeof(data); i++) {
        data[i] = (uint8_t)(i * 5 + 3);
    }
    psa_set_key_type(&attrs, c->type);
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_ENCRYPT |
                            PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attrs, c->alg);
    return psa_import_key(&attrs, data, c->key_len, key);
}

static psa_status_t start(psa_cipher_operation_t* op, const split_run_t* r)
{
    const size_t iv_len = PSA_CIPHER_IV_LENGTH(r->c->type, r->c->alg);
    psa_status_t st;

    if (r->encrypt) {
        st = psa_cipher_encrypt_setup(op, r->key, r->c->alg);
    }
    else {
        st = psa_cipher_decrypt_setup(op, r->key, r->c->alg);
    }
    if (st == PSA_SUCCESS && iv_len != 0) {
        st = psa_cipher_set_iv(op, r->iv, iv_len);
    }
    return st;
}

/* Total output due once "fed" bytes of input are in */
static size_t output_due(const split_run_t* r, size_t fed)
{
    const size_t block = PSA_BLOCK_CIPHER_BLOCK_LENGTH(r->c->type);

    /* Unpadding keeps the last block until finish */
    if (!r->encrypt && r->c->alg == PSA_ALG_CBC_PKCS7 && fed > 0) {
        fed--;
    }
    return fed / block * block;
}

/* Chunks end at cut1 and cut2, then every "step" bytes */
static int run_split(const split_run_t* r, size_t cut1, size_t cut2,
                     size_t step)
{
    psa_cipher_operation_t op = psa_cipher_operation_init();
    uint8_t out[MAX_OUT];
    size_t fed = 0;
    size_t out_len = 0;
    size_t len = 0;
    size_t end;
    size_t due;
    int chunk;
    int ret = 0;
    psa_status_t st = start(&op, r);

    for (chunk = 0; st == PSA_SUCCESS && ret == 0 &&
         (chunk < 2 || fed < r->in_len); chunk++) {
        end = chunk == 0 ? cut1 : chunk == 1 ? cut2 : fed + step;
        if (end > r->in_len) {
            end = r->in_len;
        }
        due = output_due(r, end);
        st = psa_cipher_update(&op, r->in + fed, end - fed, out + out_len,
                               due - out_len, &len);
        out_len += len;
        fed = end;
        if (st == PSA_SUCCESS && out_len != due) {
            ret = 1;
        }
    }
    if (st == PSA_SUCCESS && ret == 0) {
        st = psa_cipher_finish(&op, out + out_len, r->expected_len - out_len,
                               &len);
        out_len += len;
    }
    (void)psa_cipher_abort(&op);

    if (st != PSA_SUCCESS || ret != 0 || out_len != r->expected_len ||
        memcmp(out, r->expected, out_len) != 0) {
        printf("FAIL %s %s len=%u cuts=%u,%u step=%u status=%d out=%u\n",
               r->c->name, r->encrypt ? "encrypt" : "decrypt",
               (unsigned)r->in_len, (unsigned)cut1, (unsigned)cut2,
               (unsigned)step, (int)st, (unsigned)out_len);
        ret = 1;
    }
    return ret;
}

/* Equal chunks of every size and, if "cuts" is set, every pair of cuts */
static int run_all_splits(const split_run_t* r, int cuts)
{
    size_t i;
    size_t j;
    int ret = 0;

    for (i = 0; cuts && ret == 0 && i <= r->in_len; i++) {
        for (j = i; ret == 0 && j <= r->in_len; j++) {
            ret = run_split(r, i, j, r->in_len);
        }
    }
    for (i = 1; ret == 0 && i <= r->in_len; i++) {
        ret = run_split(r, i, 2 * i, i);
    }
    return ret;
}

/* One-shot encrypt to IV and ciphertext, checking the length */
static int encrypt_msg(const split_case_t* c, psa_key_id_t key,
                       const uint8_t* msg, size_t len, uint8_t* ct,
                       size_t ct_size, size_t* ct_len)
{
    const size_t block = PSA_BLOCK_CIPHER_BLOCK_LENGTH(c->type);
    size_t expected = PSA_CIPHER_IV_LENGTH(c->type, c->alg) + len;
    psa_status_t st;

    if (c->alg == PSA_ALG_CBC_PKCS7) {
        expected += block - len % block;
    }
    st = psa_cipher_encrypt(key, c->alg, msg, len, ct, ct_size, ct_len);
    if (st != PSA_SUCCESS || *ct_len != expected) {
        printf("FAIL %s one-shot len=%u status=%d out=%u\n", c->name,
               (unsigned)len, (int)st, (unsigned)*ct_len);
        return 1;
    }
    return 0;
}

static int test_splits(const split_case_t* c, psa_key_id_t key,
                       const uint8_t* msg)
{
    const size_t block = PSA_BLOCK_CIPHER_BLOCK_LENGTH(c->type);
    const size_t iv_len = PSA_CIPHER_IV_LENGTH(c->type, c->alg);
    const size_t len_step = c->alg == PSA_ALG_CBC_PKCS7 ? 1 : block;
    uint8_t ct[MAX_OUT];
    split_run_t enc = { c, key, 1, ct, msg, 0, ct + iv_len, 0 };
    split_run_t dec = { c, key, 0, ct, ct + iv_len, 0, msg, 0 };
    size_t ct_len = 0;
    size_t len;
    int longest;
    int ret = 0;

    for (len = 0; ret == 0 && len <= 4 * block + 3; len += len_step) {
        longest = len + len_step > 4 * block + 3;
        if (encrypt_msg(c, key, msg, len, ct, sizeof(ct), &ct_len) != 0) {
            return 1;
        }
        enc.in_len = dec.expected_len = len;
        enc.expected_len = dec.in_len = ct_len - iv_len;
        ret = run_all_splits(&enc, longest);
        if (ret == 0) {
            ret = run_all_splits(&dec, longest);
        }
    }
    return ret;
}

/* Every pad length against every output size, up to one past a block */
static int test_finish_sizes(const split_case_t* c, psa_key_id_t key,
                             const uint8_t* msg)
{
    const size_t block = PSA_BLOCK_CIPHER_BLOCK_LENGTH(c->type);
    const size_t iv_len = PSA_CIPHER_IV_LENGTH(c->type, c->alg);
    uint8_t ct[2 * MAX_BLOCK];
    uint8_t out[MAX_BLOCK + 2];
    const split_run_t dec = { c, key, 0, ct, ct + iv_len, block, msg, 0 };
    size_t ct_len = 0;
    size_t out_len;
    size_t len;
    size_t size;
    size_t i;
    psa_status_t st;
    psa_status_t expected;
    int ok;

    for (len = 0; len < block; len++) {
        if (encrypt_msg(c, key, msg, len, ct, sizeof(ct), &ct_len) != 0) {
            return 1;
        }
        for (size = 0; size <= block + 1; size++) {
            psa_cipher_operation_t op = psa_cipher_operation_init();

            expected = size < len ? PSA_ERROR_BUFFER_TOO_SMALL : PSA_SUCCESS;
            memset(out, GUARD, sizeof(out));
            out_len = 0;
            st = start(&op, &dec);
            if (st == PSA_SUCCESS) {
                st = psa_cipher_update(&op, dec.in, dec.in_len, out, 0,
                                       &out_len);
            }
            if (st != PSA_SUCCESS || out_len != 0) {
                printf("FAIL %s update len=%u status=%d out=%u\n", c->name,
                       (unsigned)len, (int)st, (unsigned)out_len);
                (void)psa_cipher_abort(&op);
                return 1;
            }
            out_len = sizeof(out);
            st = psa_cipher_finish(&op, size == 0 ? NULL : out, size,
                                   &out_len);
            (void)psa_cipher_abort(&op);

            ok = st == expected &&
                 out_len == (st == PSA_SUCCESS ? len : 0) &&
                 memcmp(out, msg, out_len) == 0;
            for (i = out_len; i < sizeof(out); i++) {
                ok &= out[i] == (i < size && i < block ? 0 : GUARD);
            }
            if (!ok) {
                printf("FAIL %s finish len=%u size=%u status=%d out=%u\n",
                       c->name, (unsigned)len, (unsigned)size, (int)st,
                       (unsigned)out_len);
                return 1;
            }
        }
    }
    return 0;
}

int main(void)
{
    uint8_t msg[MAX_MSG];
    psa_key_id_t key;
    psa_status_t st;
    size_t i;
    int ret = 0;

    for (i = 0; i < sizeof(msg); i++) {
        msg[i] = (uint8_t)(i * 7 + 1);
    }
    if (psa_crypto_init() != PSA_SUCCESS) {
        printf("FAIL psa_crypto_init\n");
        return 1;
    }

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        psa_cipher_operation_t op = psa_cipher_operation_init();

        key = PSA_KEY_ID_NULL;
        st = import_key(&cases[i], &key);
        if (st == PSA_SUCCESS) {
            st = psa_cipher_encrypt_setup(&op, key, cases[i].alg);
            (void)psa_cipher_abort(&op);
        }
        if (st == PSA_ERROR_NOT_SUPPORTED) {
            printf("SKIP %s\n", cases[i].name);
        }
        else if (st != PSA_SUCCESS) {
            printf("FAIL %s setup status=%d\n", cases[i].name, (int)st);
            ret = 1;
        }
        else {
            ret |= test_splits(&cases[i], key, msg);
            if (cases[i].alg == PSA_ALG_CBC_PKCS7) {
                ret |= test_finish_sizes(&cases[i], key, msg);
            }
        }
        (void)psa_destroy_key(key);
    }

    printf("PSA cipher split test: %s\n", ret == 0 ? "OK" : "FAIL");
    return ret;
}
