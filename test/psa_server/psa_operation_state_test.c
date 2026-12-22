/* psa_operation_state_test.c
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

/* An error ends a multipart operation, so its remaining calls fail. */

#include <stdio.h>
#include <string.h>

#include <psa/crypto.h>

#define CCM_STAR_MAX (65535u * 16u)

static int failures = 0;
static uint8_t big_in[CCM_STAR_MAX + 1u];
static uint8_t big_out[CCM_STAR_MAX + 1u];

static void expect(const char *name, psa_status_t got, psa_status_t want)
{
    if (got != want) {
        printf("FAIL %s: expected %d got %d\n", name, (int)want, (int)got);
        failures++;
    }
}

/* Returns PSA_KEY_ID_NULL when the build lacks the key type. */
static psa_key_id_t make_key(psa_key_type_t type, psa_algorithm_t alg)
{
    static const uint8_t data[32] = { 1, 2, 3, 4 };
    psa_key_attributes_t attrs = psa_key_attributes_init();
    psa_key_id_t key = PSA_KEY_ID_NULL;
    size_t len = (type == PSA_KEY_TYPE_AES) ? 16 : 32;
    psa_status_t st;

    psa_set_key_type(&attrs, type);
    psa_set_key_algorithm(&attrs, alg);
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_ENCRYPT |
                            PSA_KEY_USAGE_DECRYPT | PSA_KEY_USAGE_SIGN_MESSAGE |
                            PSA_KEY_USAGE_VERIFY_MESSAGE);
    st = psa_import_key(&attrs, data, len, &key);
    if (st != PSA_ERROR_NOT_SUPPORTED) {
        expect("import key", st, PSA_SUCCESS);
    }
    return key;
}

static void test_mac(void)
{
    psa_algorithm_t alg = PSA_ALG_HMAC(PSA_ALG_SHA_256);
    psa_key_id_t key = make_key(PSA_KEY_TYPE_HMAC, alg);
    psa_mac_operation_t op = psa_mac_operation_init();
    uint8_t mac[32] = { 0 };
    size_t len;

    if (key == PSA_KEY_ID_NULL) {
        return;
    }

    expect("mac setup", psa_mac_sign_setup(&op, key, alg), PSA_SUCCESS);
    expect("mac setup while active", psa_mac_sign_setup(&op, key, alg),
           PSA_ERROR_BAD_STATE);
    expect("mac update after failed setup", psa_mac_update(&op, mac, 1),
           PSA_ERROR_BAD_STATE);
    (void)psa_mac_abort(&op);

    expect("mac verify setup", psa_mac_verify_setup(&op, key, alg),
           PSA_SUCCESS);
    expect("mac sign finish of a verify operation",
           psa_mac_sign_finish(&op, mac, sizeof(mac), &len),
           PSA_ERROR_BAD_STATE);
    expect("mac update after sign finish", psa_mac_update(&op, mac, 1),
           PSA_ERROR_BAD_STATE);
    (void)psa_mac_abort(&op);

    /* The tag is correct, so only the direction check can refuse it. */
    expect("mac compute", psa_mac_compute(key, alg, mac, 0, mac, sizeof(mac),
                                          &len), PSA_SUCCESS);
    expect("mac sign setup", psa_mac_sign_setup(&op, key, alg), PSA_SUCCESS);
    expect("mac verify finish of a sign operation",
           psa_mac_verify_finish(&op, mac, len), PSA_ERROR_BAD_STATE);
    expect("mac update after verify finish", psa_mac_update(&op, mac, 1),
           PSA_ERROR_BAD_STATE);
    (void)psa_mac_abort(&op);

    expect("mac verify setup", psa_mac_verify_setup(&op, key, alg),
           PSA_SUCCESS);
    expect("mac verify finish, NULL mac",
           psa_mac_verify_finish(&op, NULL, sizeof(mac)),
           PSA_ERROR_INVALID_ARGUMENT);
    expect("mac update after NULL mac", psa_mac_update(&op, mac, 1),
           PSA_ERROR_BAD_STATE);
    (void)psa_mac_abort(&op);
    (void)psa_destroy_key(key);
}

static void test_hash(void)
{
    static const psa_algorithm_t algs[] = {
        PSA_ALG_SHA_256, PSA_ALG_HMAC(PSA_ALG_SHA_256)
    };
    psa_hash_operation_t op = psa_hash_operation_init();
    uint8_t in[1] = { 0 };
    size_t i;

    /* Also with an algorithm that setup would refuse on its own. */
    for (i = 0; i < sizeof(algs) / sizeof(algs[0]); i++) {
        expect("hash setup", psa_hash_setup(&op, PSA_ALG_SHA_256),
               PSA_SUCCESS);
        expect("hash setup while active", psa_hash_setup(&op, algs[i]),
               PSA_ERROR_BAD_STATE);
        expect("hash update after failed setup", psa_hash_update(&op, in, 1),
               PSA_ERROR_BAD_STATE);
        (void)psa_hash_abort(&op);
    }

    expect("hash setup", psa_hash_setup(&op, PSA_ALG_SHA_256), PSA_SUCCESS);
    expect("hash verify, NULL hash", psa_hash_verify(&op, NULL, 32),
           PSA_ERROR_INVALID_ARGUMENT);
    expect("hash update after NULL hash", psa_hash_update(&op, in, 1),
           PSA_ERROR_BAD_STATE);
    (void)psa_hash_abort(&op);
}

static void test_xof(void)
{
    static const psa_algorithm_t algs[] = { PSA_ALG_SHAKE128, PSA_ALG_SHA_256 };
    psa_xof_operation_t op = psa_xof_operation_init();
    uint8_t in[1] = { 0 };
    size_t i;

    for (i = 0; i < sizeof(algs) / sizeof(algs[0]); i++) {
        psa_status_t st = psa_xof_setup(&op, PSA_ALG_SHAKE128);

        if (st == PSA_ERROR_NOT_SUPPORTED) {
            return;
        }
        expect("xof setup", st, PSA_SUCCESS);
        expect("xof setup while active", psa_xof_setup(&op, algs[i]),
               PSA_ERROR_BAD_STATE);
        expect("xof update after failed setup", psa_xof_update(&op, in, 1),
               PSA_ERROR_BAD_STATE);
        (void)psa_xof_abort(&op);
    }
}

static void test_cipher(void)
{
    static const psa_algorithm_t algs[] = {
        PSA_ALG_CTR, PSA_ALG_CBC_NO_PADDING, PSA_ALG_CBC_PKCS7, PSA_ALG_CFB,
        PSA_ALG_OFB, PSA_ALG_CCM_STAR_NO_TAG, PSA_ALG_STREAM_CIPHER,
        PSA_ALG_ECB_NO_PADDING
    };
    psa_cipher_operation_t op = psa_cipher_operation_init();
    psa_key_type_t type;
    psa_key_id_t key;
    psa_status_t st;
    uint8_t iv[16] = { 0 };
    uint8_t out[16];
    size_t len;
    size_t i;

    for (i = 0; i < sizeof(algs) / sizeof(algs[0]); i++) {
        type = (algs[i] == PSA_ALG_STREAM_CIPHER) ? PSA_KEY_TYPE_CHACHA20 :
               PSA_KEY_TYPE_AES;
        key = make_key(type, algs[i]);
        if (key == PSA_KEY_ID_NULL) {
            continue;
        }
        st = psa_cipher_encrypt_setup(&op, key, algs[i]);
        if (st != PSA_ERROR_NOT_SUPPORTED) {
            expect("cipher setup", st, PSA_SUCCESS);
            /* ECB takes no IV, so finishing without one is allowed. */
            expect("finish without IV",
                   psa_cipher_finish(&op, out, sizeof(out), &len),
                   (algs[i] == PSA_ALG_ECB_NO_PADDING) ? PSA_SUCCESS :
                   PSA_ERROR_BAD_STATE);
            expect("cipher set_iv after finish",
                   psa_cipher_set_iv(&op, iv, sizeof(iv)),
                   PSA_ERROR_BAD_STATE);
        }
        (void)psa_cipher_abort(&op);
        (void)psa_destroy_key(key);
    }

    key = make_key(PSA_KEY_TYPE_AES, PSA_ALG_CTR);
    if (key == PSA_KEY_ID_NULL) {
        return;
    }
    st = psa_cipher_encrypt_setup(&op, key, PSA_ALG_CTR);
    if (st != PSA_ERROR_NOT_SUPPORTED) {
        expect("cipher setup", st, PSA_SUCCESS);
        expect("cipher setup while active",
               psa_cipher_decrypt_setup(&op, key, PSA_ALG_CTR),
               PSA_ERROR_BAD_STATE);
        expect("cipher set_iv after failed setup",
               psa_cipher_set_iv(&op, iv, sizeof(iv)), PSA_ERROR_BAD_STATE);
    }
    (void)psa_cipher_abort(&op);
    (void)psa_destroy_key(key);
}

/* The 2-byte CCM* counter covers 65535 blocks: that much is accepted in one or
 * two updates, one more byte is refused. */
static void test_ccm_star_limit(void)
{
    static const size_t first[] = { CCM_STAR_MAX, 16 };
    psa_cipher_operation_t op = psa_cipher_operation_init();
    psa_key_id_t key = make_key(PSA_KEY_TYPE_AES, PSA_ALG_CCM_STAR_NO_TAG);
    uint8_t iv[13] = { 0 };
    psa_status_t st;
    size_t len;
    size_t i;

    if (key == PSA_KEY_ID_NULL) {
        return;
    }

    for (i = 0; i < sizeof(first) / sizeof(first[0]); i++) {
        st = psa_cipher_encrypt_setup(&op, key, PSA_ALG_CCM_STAR_NO_TAG);
        if (st == PSA_ERROR_NOT_SUPPORTED) {
            break;
        }
        expect("ccm* setup", st, PSA_SUCCESS);
        expect("ccm* iv", psa_cipher_set_iv(&op, iv, sizeof(iv)), PSA_SUCCESS);
        expect("ccm* first update",
               psa_cipher_update(&op, big_in, first[i], big_out,
                                 sizeof(big_out), &len), PSA_SUCCESS);
        expect("ccm* up to the limit",
               psa_cipher_update(&op, big_in, CCM_STAR_MAX - first[i], big_out,
                                 sizeof(big_out), &len), PSA_SUCCESS);
        expect("ccm* past the limit",
               psa_cipher_update(&op, big_in, 1, big_out, sizeof(big_out),
                                 &len), PSA_ERROR_INVALID_ARGUMENT);
        expect("ccm* finish past the limit",
               psa_cipher_finish(&op, big_out, sizeof(big_out), &len),
               PSA_ERROR_BAD_STATE);
        (void)psa_cipher_abort(&op);
    }

    /* An update that starts below the limit and ends one byte past it. */
    st = psa_cipher_encrypt_setup(&op, key, PSA_ALG_CCM_STAR_NO_TAG);
    if (st != PSA_ERROR_NOT_SUPPORTED) {
        expect("ccm* setup", st, PSA_SUCCESS);
        expect("ccm* iv", psa_cipher_set_iv(&op, iv, sizeof(iv)), PSA_SUCCESS);
        expect("ccm* first update",
               psa_cipher_update(&op, big_in, 16, big_out, sizeof(big_out),
                                 &len), PSA_SUCCESS);
        expect("ccm* update across the limit",
               psa_cipher_update(&op, big_in, CCM_STAR_MAX - 15u, big_out,
                                 sizeof(big_out), &len),
               PSA_ERROR_INVALID_ARGUMENT);
    }
    (void)psa_cipher_abort(&op);
    (void)psa_destroy_key(key);
}

/* CTR has a 16-byte counter, so the CCM* limit does not apply to it. */
static void test_ctr_no_limit(void)
{
    psa_cipher_operation_t op = psa_cipher_operation_init();
    psa_key_id_t key = make_key(PSA_KEY_TYPE_AES, PSA_ALG_CTR);
    uint8_t iv[16] = { 0 };
    psa_status_t st;
    size_t len;

    if (key == PSA_KEY_ID_NULL) {
        return;
    }

    st = psa_cipher_encrypt_setup(&op, key, PSA_ALG_CTR);
    if (st != PSA_ERROR_NOT_SUPPORTED) {
        expect("ctr setup", st, PSA_SUCCESS);
        expect("ctr iv", psa_cipher_set_iv(&op, iv, sizeof(iv)), PSA_SUCCESS);
        expect("ctr past the ccm* limit",
               psa_cipher_update(&op, big_in, sizeof(big_in), big_out,
                                 sizeof(big_out), &len), PSA_SUCCESS);
    }
    (void)psa_cipher_abort(&op);
    (void)psa_destroy_key(key);
}

enum {
    AEAD_SETUP, AEAD_NONCE_NULL, AEAD_NONCE_EMPTY, AEAD_NONCE_GCM,
    AEAD_NONCE_CCM, AEAD_NONCE_CHACHA, AEAD_NONCE_TWICE, AEAD_NONCE_LENGTHS,
    AEAD_GENERATE_NULL, AEAD_GENERATE_DECRYPT,
    AEAD_GENERATE_TWICE, AEAD_GENERATE_SHORT, AEAD_AD_EARLY,
    AEAD_UPDATE_EARLY, AEAD_UPDATE_NO_LENGTHS, AEAD_UPDATE_NULL,
    AEAD_FINISH_DECRYPT, AEAD_VERIFY_ENCRYPT, AEAD_STEPS
};

/* Each step fails on an active operation and ends it. Without the error,
 * setting the lengths would be valid after most of them. */
static void test_aead(void)
{
    static const struct {
        const char *name;
        psa_algorithm_t alg;
        int decrypt;
        int nonce;
        psa_status_t expected;
    } steps[AEAD_STEPS] = {
        { "setup while active", PSA_ALG_GCM, 0, 0, PSA_ERROR_BAD_STATE },
        { "NULL nonce", PSA_ALG_GCM, 0, 0, PSA_ERROR_INVALID_ARGUMENT },
        { "empty nonce", PSA_ALG_GCM, 0, 0, PSA_ERROR_INVALID_ARGUMENT },
        { "unsupported GCM nonce", PSA_ALG_GCM, 0, 0, PSA_ERROR_NOT_SUPPORTED },
        { "short CCM nonce", PSA_ALG_CCM, 0, 0, PSA_ERROR_INVALID_ARGUMENT },
        { "short ChaCha20 nonce", PSA_ALG_CHACHA20_POLY1305, 0, 0,
          PSA_ERROR_INVALID_ARGUMENT },
        { "second nonce", PSA_ALG_GCM, 0, 1, PSA_ERROR_BAD_STATE },
        { "nonce too long for the lengths", PSA_ALG_CCM, 0, 0,
          PSA_ERROR_INVALID_ARGUMENT },
        { "generate, NULL length", PSA_ALG_GCM, 0, 0,
          PSA_ERROR_INVALID_ARGUMENT },
        { "generate when decrypting", PSA_ALG_GCM, 1, 0, PSA_ERROR_BAD_STATE },
        { "generate a second nonce", PSA_ALG_GCM, 0, 1, PSA_ERROR_BAD_STATE },
        { "generate, short buffer", PSA_ALG_GCM, 0, 0,
          PSA_ERROR_BUFFER_TOO_SMALL },
        { "update_ad without nonce", PSA_ALG_GCM, 0, 0, PSA_ERROR_BAD_STATE },
        { "update without nonce", PSA_ALG_GCM, 0, 0, PSA_ERROR_BAD_STATE },
        { "update without CCM lengths", PSA_ALG_CCM, 0, 1,
          PSA_ERROR_BAD_STATE },
        { "update, NULL length", PSA_ALG_GCM, 0, 1,
          PSA_ERROR_INVALID_ARGUMENT },
        { "finish when decrypting", PSA_ALG_GCM, 1, 1, PSA_ERROR_BAD_STATE },
        { "verify when encrypting", PSA_ALG_GCM, 0, 1, PSA_ERROR_BAD_STATE }
    };
    psa_aead_operation_t op = psa_aead_operation_init();
    uint8_t nonce[16] = { 0 };
    uint8_t buf[16] = { 0 };
    psa_key_id_t key;
    psa_status_t st;
    size_t len;
    size_t len2;
    int i;

    for (i = 0; i < AEAD_STEPS; i++) {
        key = make_key((steps[i].alg == PSA_ALG_CHACHA20_POLY1305) ?
                       PSA_KEY_TYPE_CHACHA20 : PSA_KEY_TYPE_AES, steps[i].alg);
        if (key == PSA_KEY_ID_NULL) {
            continue;
        }
        st = steps[i].decrypt ?
             psa_aead_decrypt_setup(&op, key, steps[i].alg) :
             psa_aead_encrypt_setup(&op, key, steps[i].alg);
        if (st == PSA_ERROR_NOT_SUPPORTED) {
            (void)psa_destroy_key(key);
            continue;
        }
        expect("aead setup", st, PSA_SUCCESS);
        if (steps[i].nonce) {
            expect("aead nonce", psa_aead_set_nonce(&op, nonce, 12),
                   PSA_SUCCESS);
        }

        switch (i) {
            case AEAD_SETUP:
                st = psa_aead_encrypt_setup(&op, key, steps[i].alg);
                break;
            case AEAD_NONCE_NULL:
                st = psa_aead_set_nonce(&op, NULL, 12);
                break;
            case AEAD_NONCE_EMPTY:
                st = psa_aead_set_nonce(&op, nonce, 0);
                break;
            case AEAD_NONCE_GCM:
            case AEAD_NONCE_CCM:
            case AEAD_NONCE_CHACHA:
                st = psa_aead_set_nonce(&op, nonce, 1);
                break;
            case AEAD_NONCE_TWICE:
                st = psa_aead_set_nonce(&op, nonce, 12);
                break;
            case AEAD_NONCE_LENGTHS:
                /* A 13-byte CCM nonce leaves two bytes for the length. */
                expect("aead lengths", psa_aead_set_lengths(&op, 0, 65536),
                       PSA_SUCCESS);
                st = psa_aead_set_nonce(&op, nonce, 13);
                break;
            case AEAD_GENERATE_NULL:
                st = psa_aead_generate_nonce(&op, nonce, sizeof(nonce), NULL);
                break;
            case AEAD_GENERATE_DECRYPT:
            case AEAD_GENERATE_TWICE:
                st = psa_aead_generate_nonce(&op, nonce, sizeof(nonce), &len);
                break;
            case AEAD_GENERATE_SHORT:
                st = psa_aead_generate_nonce(&op, nonce, 1, &len);
                break;
            case AEAD_AD_EARLY:
                st = psa_aead_update_ad(&op, buf, 1);
                break;
            case AEAD_UPDATE_EARLY:
            case AEAD_UPDATE_NO_LENGTHS:
                st = psa_aead_update(&op, buf, 1, buf, sizeof(buf), &len);
                break;
            case AEAD_UPDATE_NULL:
                st = psa_aead_update(&op, buf, 1, buf, sizeof(buf), NULL);
                break;
            case AEAD_FINISH_DECRYPT:
                st = psa_aead_finish(&op, NULL, 0, &len, buf, sizeof(buf),
                                     &len2);
                break;
            default:
                st = psa_aead_verify(&op, NULL, 0, &len, buf, sizeof(buf));
                break;
        }
        expect(steps[i].name, st, steps[i].expected);
        if (op.opaque != (uintptr_t)NULL) {
            printf("FAIL aead %s: operation still active\n", steps[i].name);
            failures++;
        }
        expect("aead set_lengths after an error",
               psa_aead_set_lengths(&op, 0, 0), PSA_ERROR_BAD_STATE);
        (void)psa_aead_abort(&op);
        (void)psa_destroy_key(key);
    }
}

static void test_kdf(void)
{
    psa_key_derivation_operation_t op = psa_key_derivation_operation_init();
    psa_algorithm_t alg = PSA_ALG_HKDF(PSA_ALG_SHA_256);
    psa_status_t st = psa_key_derivation_setup(&op, alg);
    uint8_t in[1] = { 0 };

    if (st == PSA_ERROR_NOT_SUPPORTED) {
        return;
    }
    expect("kdf setup", st, PSA_SUCCESS);
    expect("kdf setup while active", psa_key_derivation_setup(&op, alg),
           PSA_ERROR_BAD_STATE);
    expect("kdf setup again without abort", psa_key_derivation_setup(&op, alg),
           PSA_ERROR_BAD_STATE);
    expect("kdf input after failed setup",
           psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SALT,
                                          in, 1), PSA_ERROR_BAD_STATE);
    (void)psa_key_derivation_abort(&op);
}

int main(void)
{
    if (psa_crypto_init() != PSA_SUCCESS) {
        printf("FAIL: psa_crypto_init\n");
        return 1;
    }

    test_mac();
    test_hash();
    test_xof();
    test_cipher();
    test_ccm_star_limit();
    test_ctr_no_limit();
    test_aead();
    test_kdf();

    if (failures != 0) {
        printf("PSA operation state test: %d failures\n", failures);
        return 1;
    }
    printf("PSA operation state test: OK\n");
    return 0;
}
