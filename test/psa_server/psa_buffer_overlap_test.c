/* psa_buffer_overlap_test.c
 *
 * Output buffers that overlap an input must give the same result as disjoint
 * buffers (PSA Crypto API 1.4, 5.4.4) in signing, RSA encryption and AEAD.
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

#define BASE    128
#define MSG_LEN 100
#define SIG_MAX 17088
#define AD_LEN  20
#define TAG_LEN 16
#define HEAD    5

static uint8_t arena[BASE + SIG_MAX + BASE];
static uint8_t ref[SIG_MAX];
static uint8_t msg[MSG_LEN];

typedef struct {
    const uint8_t *ptr;
    size_t len;
} buffer_t;

static const int shifts[] = { -128, -64, -8, -1, 0, 1, 8, 16, 64 };
#define NUM_SHIFTS ((int)(sizeof(shifts) / sizeof(shifts[0])))

static int check(int ok, const char *name, const char *where, int shift,
                 psa_status_t st)
{
    if (!ok) {
        printf("FAIL %s over %s, shift %d: status %d\n", name, where, shift,
               (int)st);
        return 1;
    }
    return 0;
}

static psa_status_t gen_key(psa_key_type_t type, size_t bits,
                            psa_key_usage_t usage, psa_algorithm_t alg,
                            psa_key_id_t *key)
{
    psa_key_attributes_t attrs = psa_key_attributes_init();

    psa_set_key_type(&attrs, type);
    psa_set_key_bits(&attrs, bits);
    psa_set_key_usage_flags(&attrs, usage);
    psa_set_key_algorithm(&attrs, alg);
    return psa_generate_key(&attrs, key);
}

static psa_status_t sign(psa_key_id_t key, psa_algorithm_t alg, int hash,
                         const uint8_t *in, size_t len, const uint8_t *ctx,
                         size_t ctx_len, uint8_t *sig, size_t *sig_len)
{
    if (ctx_len == 0) {
        return hash ?
            psa_sign_hash(key, alg, in, len, sig, SIG_MAX, sig_len) :
            psa_sign_message(key, alg, in, len, sig, SIG_MAX, sig_len);
    }
    if (hash) {
        return psa_sign_hash_with_context(key, alg, in, len, ctx, ctx_len, sig,
                                          SIG_MAX, sig_len);
    }
    return psa_sign_message_with_context(key, alg, in, len, ctx, ctx_len, sig,
                                         SIG_MAX, sig_len);
}

/* The signature overlaps the input, then the context. A deterministic one must
 * equal the disjoint signature in ref. */
static int test_sign(psa_key_type_t type, size_t bits, psa_algorithm_t alg,
                     int hash, size_t len, size_t ctx_len, int deterministic,
                     const char *name)
{
    static const uint8_t context[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    psa_key_id_t key = PSA_KEY_ID_NULL;
    psa_status_t st;
    uint8_t *in = arena + BASE;
    uint8_t *sig;
    size_t ref_len = 0;
    size_t sig_len;
    int on_ctx;
    int i;
    int rc = 0;

    st = gen_key(type, bits, PSA_KEY_USAGE_SIGN_MESSAGE |
                 PSA_KEY_USAGE_VERIFY_MESSAGE | PSA_KEY_USAGE_SIGN_HASH |
                 PSA_KEY_USAGE_VERIFY_HASH, alg, &key);
    if (st == PSA_SUCCESS) {
        st = sign(key, alg, hash, msg, len, context, ctx_len, ref, &ref_len);
    }
    if (check(st == PSA_SUCCESS, name, "nothing", 0, st) != 0) {
        return 1;
    }

    for (on_ctx = 0; on_ctx <= (ctx_len > 0); on_ctx++) {
        for (i = 0; i < NUM_SHIFTS; i++) {
            sig = in + shifts[i];
            sig_len = 0;
            memset(arena, 0, sizeof(arena));
            if (on_ctx) {
                memcpy(in, context, ctx_len);
                st = sign(key, alg, hash, msg, len, in, ctx_len, sig, &sig_len);
            }
            else {
                memcpy(in, msg, len);
                st = sign(key, alg, hash, in, len, context, ctx_len, sig,
                          &sig_len);
            }
            if (st == PSA_SUCCESS && hash) {
                st = psa_verify_hash_with_context(key, alg, msg, len, context,
                                                  ctx_len, sig, sig_len);
            }
            else if (st == PSA_SUCCESS) {
                st = psa_verify_message_with_context(key, alg, msg, len,
                                                     context, ctx_len, sig,
                                                     sig_len);
            }
            rc |= check(st == PSA_SUCCESS && (!deterministic ||
                        (sig_len == ref_len && memcmp(sig, ref, ref_len) == 0)),
                        name, on_ctx ? "context" : "input", shifts[i], st);
        }
    }

    (void)psa_destroy_key(key);
    return rc;
}

/* The ciphertext overlaps the plaintext, then the OAEP label. */
static int test_rsa_encrypt(psa_algorithm_t alg, size_t salt_len,
                            const char *name)
{
    static const uint8_t salt[8] = { 9, 8, 7, 6, 5, 4, 3, 2 };
    psa_key_id_t key = PSA_KEY_ID_NULL;
    uint8_t plain[256];
    uint8_t *in = arena + BASE;
    uint8_t *out;
    size_t out_len = 0;
    size_t plain_len;
    psa_status_t st;
    int on_salt;
    int i;
    int rc = 0;

    st = gen_key(PSA_KEY_TYPE_RSA_KEY_PAIR, 2048, PSA_KEY_USAGE_ENCRYPT |
                 PSA_KEY_USAGE_DECRYPT, alg, &key);
    if (check(st == PSA_SUCCESS, name, "nothing", 0, st) != 0) {
        return 1;
    }

    for (on_salt = 0; on_salt <= (salt_len > 0); on_salt++) {
        for (i = 0; i < NUM_SHIFTS; i++) {
            out = in + shifts[i];
            plain_len = 0;
            memset(arena, 0, sizeof(arena));
            if (on_salt) {
                memcpy(in, salt, salt_len);
                st = psa_asymmetric_encrypt(key, alg, msg, MSG_LEN, in,
                                            salt_len, out, 256, &out_len);
            }
            else {
                memcpy(in, msg, MSG_LEN);
                st = psa_asymmetric_encrypt(key, alg, in, MSG_LEN, salt,
                                            salt_len, out, 256, &out_len);
            }
            if (st == PSA_SUCCESS) {
                st = psa_asymmetric_decrypt(key, alg, out, out_len, salt,
                                            salt_len, plain, sizeof(plain),
                                            &plain_len);
            }
            rc |= check(st == PSA_SUCCESS && plain_len == MSG_LEN &&
                        memcmp(plain, msg, MSG_LEN) == 0, name,
                        on_salt ? "label" : "input", shifts[i], st);
        }
    }

    (void)psa_destroy_key(key);
    return rc;
}

/* HEAD bytes go through a disjoint update first, so the overlapping one starts
 * inside a block. in and out point at the bytes after HEAD. */
static psa_status_t aead_multipart(psa_key_id_t key, psa_algorithm_t alg,
                                   int encrypt, const uint8_t *nonce,
                                   const uint8_t *ad, const uint8_t *head,
                                   const uint8_t *in, uint8_t *out,
                                   uint8_t *tag)
{
    psa_aead_operation_t op = PSA_AEAD_OPERATION_INIT;
    uint8_t head_out[HEAD];
    size_t len = 0;
    size_t tag_len = 0;
    psa_status_t st;

    st = encrypt ? psa_aead_encrypt_setup(&op, key, alg) :
                   psa_aead_decrypt_setup(&op, key, alg);
    if (st == PSA_SUCCESS) {
        st = psa_aead_set_lengths(&op, AD_LEN, MSG_LEN);
    }
    if (st == PSA_SUCCESS) {
        st = psa_aead_set_nonce(&op, nonce, 12);
    }
    if (st == PSA_SUCCESS) {
        st = psa_aead_update_ad(&op, ad, AD_LEN);
    }
    if (st == PSA_SUCCESS) {
        st = psa_aead_update(&op, head, HEAD, head_out, HEAD, &len);
        if (st == PSA_SUCCESS && len != HEAD) {
            st = PSA_ERROR_GENERIC_ERROR;
        }
    }
    if (st == PSA_SUCCESS) {
        st = psa_aead_update(&op, in, MSG_LEN - HEAD, out, MSG_LEN - HEAD,
                             &len);
        if (st == PSA_SUCCESS && len != MSG_LEN - HEAD) {
            st = PSA_ERROR_GENERIC_ERROR;
        }
    }
    if (st == PSA_SUCCESS && encrypt) {
        st = psa_aead_finish(&op, NULL, 0, &len, tag, TAG_LEN, &tag_len);
        if (st == PSA_SUCCESS && (len != 0 || tag_len != TAG_LEN)) {
            st = PSA_ERROR_GENERIC_ERROR;
        }
    }
    else if (st == PSA_SUCCESS) {
        st = psa_aead_verify(&op, NULL, 0, &len, tag, TAG_LEN);
    }
    (void)psa_aead_abort(&op);
    return st;
}

static int test_aead_multipart(psa_key_type_t type, size_t bits,
                               psa_algorithm_t alg, const char *name)
{
    psa_aead_operation_t op = PSA_AEAD_OPERATION_INIT;
    psa_key_id_t key = PSA_KEY_ID_NULL;
    uint8_t nonce[12];
    uint8_t ad[AD_LEN];
    uint8_t tag[TAG_LEN];
    uint8_t *in = arena + BASE;
    size_t len = 0;
    psa_status_t st;
    int i;
    int rc = 0;

    memset(nonce, 0x5a, sizeof(nonce));
    memset(ad, 0xa5, sizeof(ad));
    st = gen_key(type, bits, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
                 alg, &key);
    if (st == PSA_SUCCESS) {
        st = psa_aead_encrypt(key, alg, nonce, sizeof(nonce), ad, AD_LEN, msg,
                              MSG_LEN, ref, sizeof(ref), &len);
    }
    if (check(st == PSA_SUCCESS, name, "nothing", 0, st) != 0) {
        return 1;
    }

    for (i = 0; i < NUM_SHIFTS; i++) {
        memcpy(in, msg + HEAD, MSG_LEN - HEAD);
        st = aead_multipart(key, alg, 1, nonce, ad, msg, in, in + shifts[i],
                            tag);
        rc |= check(st == PSA_SUCCESS &&
                    memcmp(in + shifts[i], ref + HEAD, MSG_LEN - HEAD) == 0 &&
                    memcmp(tag, ref + MSG_LEN, TAG_LEN) == 0,
                    name, "multipart plaintext", shifts[i], st);

        memcpy(in, ref + HEAD, MSG_LEN - HEAD);
        st = aead_multipart(key, alg, 0, nonce, ad, ref, in, in + shifts[i],
                            ref + MSG_LEN);
        rc |= check(st == PSA_SUCCESS &&
                    memcmp(in + shifts[i], msg + HEAD, MSG_LEN - HEAD) == 0,
                    name, "multipart ciphertext", shifts[i], st);
    }

    /* One byte of output too few: the update fails and moves nothing. */
    memset(in, 0x77, MSG_LEN + 8);
    memcpy(in, msg, MSG_LEN);
    len = 1;
    st = psa_aead_encrypt_setup(&op, key, alg);
    if (st == PSA_SUCCESS) {
        st = psa_aead_set_lengths(&op, 0, MSG_LEN);
    }
    if (st == PSA_SUCCESS) {
        st = psa_aead_set_nonce(&op, nonce, sizeof(nonce));
    }
    if (st == PSA_SUCCESS) {
        st = psa_aead_update(&op, in, MSG_LEN, in + 8, MSG_LEN - 1, &len);
    }
    (void)psa_aead_abort(&op);
    rc |= check(st == PSA_ERROR_BUFFER_TOO_SMALL && len == 0 &&
                memcmp(in, msg, MSG_LEN) == 0 && in[MSG_LEN + 7] == 0x77, name,
                "multipart, short output", 8, st);

    /* A NULL output buffers the input, so verify() writes all the plaintext. */
    st = psa_aead_encrypt(key, alg, nonce, sizeof(nonce), NULL, 0, msg, MSG_LEN,
                          ref, sizeof(ref), &len);
    rc |= check(st == PSA_SUCCESS, name, "nothing", 0, st);
    for (i = 0; i < NUM_SHIFTS; i++) {
        memcpy(in, ref + MSG_LEN, TAG_LEN);
        st = psa_aead_decrypt_setup(&op, key, alg);
        if (st == PSA_SUCCESS) {
            st = psa_aead_set_lengths(&op, 0, MSG_LEN);
        }
        if (st == PSA_SUCCESS) {
            st = psa_aead_set_nonce(&op, nonce, sizeof(nonce));
        }
        if (st == PSA_SUCCESS) {
            st = psa_aead_update(&op, ref, MSG_LEN, NULL, 0, &len);
        }
        if (st == PSA_SUCCESS) {
            st = psa_aead_verify(&op, in + shifts[i], MSG_LEN, &len, in,
                                 TAG_LEN);
        }
        (void)psa_aead_abort(&op);
        rc |= check(st == PSA_SUCCESS && len == MSG_LEN &&
                    memcmp(in + shifts[i], msg, MSG_LEN) == 0, name, "tag",
                    shifts[i], st);
    }

    (void)psa_destroy_key(key);
    return rc;
}

/* inputs[] holds the message or ciphertext, the additional data and the nonce.
 * Input w is moved to the arena, where the output overlaps it. */
static psa_status_t aead_overlap(int encrypt, psa_key_id_t key,
                                 psa_algorithm_t alg, const buffer_t *inputs,
                                 int w, uint8_t *out, size_t *len)
{
    buffer_t arg[3];

    memcpy(arg, inputs, sizeof(arg));
    arg[w].ptr = arena + BASE;
    memcpy(arena + BASE, inputs[w].ptr, inputs[w].len);
    if (encrypt) {
        return psa_aead_encrypt(key, alg, arg[2].ptr, arg[2].len, arg[1].ptr,
                                arg[1].len, arg[0].ptr, arg[0].len, out,
                                MSG_LEN + TAG_LEN, len);
    }
    return psa_aead_decrypt(key, alg, arg[2].ptr, arg[2].len, arg[1].ptr,
                            arg[1].len, arg[0].ptr, arg[0].len, out, MSG_LEN,
                            len);
}

/* The output overlaps the message, the additional data or the nonce. */
static int test_aead_oneshot(psa_key_type_t type, size_t bits,
                             psa_algorithm_t alg, size_t nonce_len,
                             const char *name)
{
    static const char *const where[] = { "message", "ad", "nonce" };
    psa_key_id_t key = PSA_KEY_ID_NULL;
    uint8_t nonce[24];
    uint8_t ad[AD_LEN];
    buffer_t enc[3];
    buffer_t dec[3];
    uint8_t *out;
    size_t len = 0;
    psa_status_t st;
    int w;
    int i;
    int rc = 0;

    memset(nonce, 0x5a, sizeof(nonce));
    memset(ad, 0xa5, sizeof(ad));
    st = gen_key(type, bits, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
                 alg, &key);
    if (st == PSA_SUCCESS) {
        st = psa_aead_encrypt(key, alg, nonce, nonce_len, ad, AD_LEN, msg,
                              MSG_LEN, ref, sizeof(ref), &len);
    }
    if (check(st == PSA_SUCCESS, name, "nothing", 0, st) != 0) {
        return 1;
    }

    enc[0].ptr = msg;
    enc[0].len = MSG_LEN;
    enc[1].ptr = ad;
    enc[1].len = AD_LEN;
    enc[2].ptr = nonce;
    enc[2].len = nonce_len;
    memcpy(dec, enc, sizeof(dec));
    dec[0].ptr = ref;
    dec[0].len = MSG_LEN + TAG_LEN;

    for (w = 0; w < 3; w++) {
        for (i = 0; i < NUM_SHIFTS; i++) {
            out = arena + BASE + shifts[i];
            st = aead_overlap(1, key, alg, enc, w, out, &len);
            rc |= check(st == PSA_SUCCESS && len == MSG_LEN + TAG_LEN &&
                        memcmp(out, ref, len) == 0, name, where[w], shifts[i],
                        st);

            st = aead_overlap(0, key, alg, dec, w, out, &len);
            rc |= check(st == PSA_SUCCESS && len == MSG_LEN &&
                        memcmp(out, msg, len) == 0, name, where[w], shifts[i],
                        st);
        }
    }

    (void)psa_destroy_key(key);
    return rc;
}

/* In place with 63 bytes for a 64-byte signature: the call fails and leaves
 * the byte after the buffer alone. */
static int test_sign_capacity(psa_key_type_t type)
{
    psa_key_id_t key = PSA_KEY_ID_NULL;
    size_t len = 1;
    psa_status_t st;
    int rc;

    st = gen_key(type, 255, PSA_KEY_USAGE_SIGN_MESSAGE, PSA_ALG_PURE_EDDSA,
                 &key);
    if (check(st == PSA_SUCCESS, "Ed25519", "nothing", 0, st) != 0) {
        return 1;
    }
    memcpy(arena, msg, MSG_LEN);
    st = psa_sign_message(key, PSA_ALG_PURE_EDDSA, arena, MSG_LEN, arena, 63,
                          &len);
    rc = check(st == PSA_ERROR_BUFFER_TOO_SMALL && len == 0 &&
               arena[63] == msg[63], "Ed25519", "input, 63 bytes", 0, st);
    (void)psa_destroy_key(key);
    return rc;
}

/* In place with one byte too few (fails) and with twice the modulus size. */
static int test_rsa_capacity(void)
{
    const psa_algorithm_t alg = PSA_ALG_RSA_PKCS1V15_CRYPT;
    const char *name = "RSA PKCS#1 v1.5";
    psa_key_id_t key = PSA_KEY_ID_NULL;
    uint8_t plain[256];
    size_t len = 1;
    size_t plain_len = 0;
    psa_status_t st;
    int rc;

    st = gen_key(PSA_KEY_TYPE_RSA_KEY_PAIR, 2048, PSA_KEY_USAGE_ENCRYPT |
                 PSA_KEY_USAGE_DECRYPT, alg, &key);
    if (check(st == PSA_SUCCESS, name, "nothing", 0, st) != 0) {
        return 1;
    }
    memcpy(arena, msg, MSG_LEN);
    arena[255] = 0x77;
    st = psa_asymmetric_encrypt(key, alg, arena, MSG_LEN, NULL, 0, arena, 255,
                                &len);
    rc = check(st == PSA_ERROR_BUFFER_TOO_SMALL && len == 0 &&
               arena[255] == 0x77, name, "input, 255 bytes", 0, st);

    memcpy(arena, msg, MSG_LEN);
    st = psa_asymmetric_encrypt(key, alg, arena, MSG_LEN, NULL, 0, arena, 512,
                                &len);
    if (st == PSA_SUCCESS) {
        st = psa_asymmetric_decrypt(key, alg, arena, len, NULL, 0, plain,
                                    sizeof(plain), &plain_len);
    }
    rc |= check(st == PSA_SUCCESS && len == 256 && plain_len == MSG_LEN &&
                memcmp(plain, msg, MSG_LEN) == 0, name, "input, 512 bytes", 0,
                st);
    (void)psa_destroy_key(key);
    return rc;
}

/* Overlap with a large output, a short one and a bad tag; failures leave the
 * buffer unchanged. Encryption is shifted, as in place needs no temporary. */
static int test_aead_capacity(psa_key_type_t type, size_t bits,
                              psa_algorithm_t alg, size_t nonce_len,
                              const char *name)
{
    psa_key_id_t key = PSA_KEY_ID_NULL;
    uint8_t nonce[24];
    size_t len = 0;
    psa_status_t st;
    int rc;

    memset(nonce, 0x5a, sizeof(nonce));
    st = gen_key(type, bits, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
                 alg, &key);
    if (st == PSA_SUCCESS) {
        st = psa_aead_encrypt(key, alg, nonce, nonce_len, NULL, 0, msg,
                              MSG_LEN, ref, sizeof(ref), &len);
    }
    if (check(st == PSA_SUCCESS, name, "nothing", 0, st) != 0) {
        return 1;
    }

    memcpy(arena + 1, msg, MSG_LEN);
    st = psa_aead_encrypt(key, alg, nonce, nonce_len, NULL, 0, arena + 1,
                          MSG_LEN, arena, sizeof(arena), &len);
    rc = check(st == PSA_SUCCESS && len == MSG_LEN + TAG_LEN &&
               memcmp(arena, ref, len) == 0, name, "message, large output", 0,
               st);

    memcpy(arena + 1, msg, MSG_LEN);
    arena[MSG_LEN + TAG_LEN - 1] = 0x77;
    st = psa_aead_encrypt(key, alg, nonce, nonce_len, NULL, 0, arena + 1,
                          MSG_LEN, arena, MSG_LEN + TAG_LEN - 1, &len);
    rc |= check(st == PSA_ERROR_BUFFER_TOO_SMALL && len == 0 &&
                memcmp(arena + 1, msg, MSG_LEN) == 0 &&
                arena[MSG_LEN + TAG_LEN - 1] == 0x77, name,
                "message, short output", 0, st);

    memcpy(arena, ref, MSG_LEN + TAG_LEN);
    st = psa_aead_decrypt(key, alg, nonce, nonce_len, NULL, 0, arena,
                          MSG_LEN + TAG_LEN, arena, MSG_LEN - 1, &len);
    rc |= check(st == PSA_ERROR_BUFFER_TOO_SMALL && len == 0 &&
                memcmp(arena, ref, MSG_LEN + TAG_LEN) == 0, name,
                "ciphertext, short output", 0, st);

    ref[MSG_LEN] ^= 1;
    arena[MSG_LEN] ^= 1;
    st = psa_aead_decrypt(key, alg, nonce, nonce_len, NULL, 0, arena,
                          MSG_LEN + TAG_LEN, arena, MSG_LEN, &len);
    rc |= check(st == PSA_ERROR_INVALID_SIGNATURE && len == 0 &&
                memcmp(arena, ref, MSG_LEN + TAG_LEN) == 0, name,
                "ciphertext, bad tag", 0, st);
    (void)psa_destroy_key(key);
    return rc;
}

/* A tag one byte longer than any AEAD tag, starting with the right one, is
 * refused. */
static int test_long_tag(void)
{
    psa_aead_operation_t op = PSA_AEAD_OPERATION_INIT;
    psa_key_id_t key = PSA_KEY_ID_NULL;
    uint8_t nonce[12];
    uint8_t out[MSG_LEN];
    size_t len = 0;
    psa_status_t st;
    int rc;

    memset(nonce, 0x5a, sizeof(nonce));
    st = gen_key(PSA_KEY_TYPE_AES, 128, PSA_KEY_USAGE_ENCRYPT |
                 PSA_KEY_USAGE_DECRYPT, PSA_ALG_GCM, &key);
    if (st == PSA_SUCCESS) {
        st = psa_aead_encrypt(key, PSA_ALG_GCM, nonce, sizeof(nonce), NULL, 0,
                              msg, MSG_LEN, ref, sizeof(ref), &len);
    }
    if (st == PSA_SUCCESS) {
        st = psa_aead_decrypt_setup(&op, key, PSA_ALG_GCM);
    }
    if (st == PSA_SUCCESS) {
        st = psa_aead_set_nonce(&op, nonce, sizeof(nonce));
    }
    if (st == PSA_SUCCESS) {
        st = psa_aead_update(&op, ref, MSG_LEN, out, sizeof(out), &len);
    }
    if (st == PSA_SUCCESS) {
        st = psa_aead_verify(&op, NULL, 0, &len, ref + MSG_LEN, TAG_LEN + 1);
    }
    (void)psa_aead_abort(&op);
    rc = check(st == PSA_ERROR_INVALID_SIGNATURE, "GCM", "long tag", 0, st);
    (void)psa_destroy_key(key);
    return rc;
}

int main(void)
{
    const psa_key_type_t ed =
        PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_TWISTED_EDWARDS);
    const psa_key_type_t p256 =
        PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1);
    int i;
    int rc = 0;

    if (psa_crypto_init() != PSA_SUCCESS) {
        printf("FAIL psa_crypto_init\n");
        return 1;
    }
    for (i = 0; i < MSG_LEN; i++) {
        msg[i] = (uint8_t)(i * 7 + 1);
    }

    rc |= test_sign(ed, 255, PSA_ALG_PURE_EDDSA, 0, MSG_LEN, 0, 1, "Ed25519");
    rc |= test_sign(ed, 255, PSA_ALG_EDDSA_CTX, 0, MSG_LEN, 8, 1, "Ed25519ctx");
    rc |= test_sign(ed, 255, PSA_ALG_ED25519PH, 1, 64, 8, 1, "Ed25519ph");
    rc |= test_sign(ed, 448, PSA_ALG_PURE_EDDSA, 0, MSG_LEN, 0, 1, "Ed448");
    rc |= test_sign(ed, 448, PSA_ALG_EDDSA_CTX, 0, MSG_LEN, 8, 1, "Ed448 ctx");
    rc |= test_sign(ed, 448, PSA_ALG_ED448PH, 1, 64, 8, 1, "Ed448ph");
    rc |= test_sign(PSA_KEY_TYPE_RSA_KEY_PAIR, 2048,
                    PSA_ALG_RSA_PKCS1V15_SIGN_RAW, 1, 51, 0, 1, "RSA raw");
    rc |= test_sign(p256, 256, PSA_ALG_ECDSA(PSA_ALG_SHA_256), 1, 32, 0, 0,
                    "ECDSA");
    rc |= test_sign(PSA_KEY_TYPE_ML_DSA_KEY_PAIR, 128,
                    PSA_ALG_DETERMINISTIC_ML_DSA, 0, MSG_LEN, 8, 1, "ML-DSA");
    rc |= test_sign(PSA_KEY_TYPE_SLH_DSA_KEY_PAIR(PSA_SLH_DSA_FAMILY_SHA2_F),
                    128, PSA_ALG_DETERMINISTIC_SLH_DSA, 0, MSG_LEN, 8, 1,
                    "SLH-DSA");

    rc |= test_rsa_encrypt(PSA_ALG_RSA_PKCS1V15_CRYPT, 0, "RSA PKCS#1 v1.5");
    rc |= test_rsa_encrypt(PSA_ALG_RSA_OAEP(PSA_ALG_SHA_256), 8, "RSA OAEP");

    rc |= test_aead_multipart(PSA_KEY_TYPE_AES, 128, PSA_ALG_GCM, "GCM");
    rc |= test_aead_multipart(PSA_KEY_TYPE_AES, 128, PSA_ALG_CCM, "CCM");
    rc |= test_aead_multipart(PSA_KEY_TYPE_CHACHA20, 256,
                              PSA_ALG_CHACHA20_POLY1305, "ChaCha20-Poly1305");

    rc |= test_aead_oneshot(PSA_KEY_TYPE_AES, 128, PSA_ALG_GCM, 12, "GCM");
    rc |= test_aead_oneshot(PSA_KEY_TYPE_AES, 128, PSA_ALG_CCM, 12, "CCM");
    rc |= test_aead_oneshot(PSA_KEY_TYPE_CHACHA20, 256,
                            PSA_ALG_CHACHA20_POLY1305, 12, "ChaCha20-Poly1305");
    rc |= test_aead_oneshot(PSA_KEY_TYPE_XCHACHA20, 256,
                            PSA_ALG_XCHACHA20_POLY1305, 24,
                            "XChaCha20-Poly1305");
    rc |= test_aead_oneshot(PSA_KEY_TYPE_ASCON, 128, PSA_ALG_ASCON_AEAD128, 16,
                            "Ascon-AEAD128");

    rc |= test_sign_capacity(ed);
    rc |= test_rsa_capacity();
    rc |= test_aead_capacity(PSA_KEY_TYPE_XCHACHA20, 256,
                             PSA_ALG_XCHACHA20_POLY1305, 24,
                             "XChaCha20-Poly1305");
    rc |= test_aead_capacity(PSA_KEY_TYPE_ASCON, 128, PSA_ALG_ASCON_AEAD128,
                             16, "Ascon-AEAD128");
    rc |= test_long_tag();

    printf("PSA buffer overlap test: %s\n", (rc != 0) ? "FAIL" : "OK");
    return rc;
}
