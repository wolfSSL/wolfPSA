/* psa_aead_backend_status_test.c
 *
 * One-shot ChaCha20-Poly1305 returns the status of its backend. The test
 * provides the backend itself, so it links the static library.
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

#include <stdint.h>
#include <stdio.h>

#include <psa/crypto.h>
#include <wolfpsa/psa_chacha20_poly1305.h>
#include <psa_want_gate.h>

#ifndef WOLFPSA_CHACHAPOLY
int main(void)
{
    printf("AEAD backend status: skipped, no ChaCha20-Poly1305\n");
    return 0;
}
#else
static psa_status_t backend_status;
static int backend_calls;

psa_status_t psa_chacha20_poly1305_encrypt(
    const uint8_t *key, size_t key_length,
    psa_algorithm_t alg,
    const uint8_t *nonce, size_t nonce_length,
    const uint8_t *additional_data, size_t additional_data_length,
    const uint8_t *plaintext, size_t plaintext_length,
    uint8_t *ciphertext, size_t ciphertext_size, size_t *ciphertext_length)
{
    (void)key; (void)key_length; (void)alg; (void)nonce; (void)nonce_length;
    (void)additional_data; (void)additional_data_length; (void)plaintext;
    (void)plaintext_length; (void)ciphertext; (void)ciphertext_size;
    (void)ciphertext_length;
    backend_calls++;
    return backend_status;
}

psa_status_t psa_chacha20_poly1305_decrypt(
    const uint8_t *key, size_t key_length,
    psa_algorithm_t alg,
    const uint8_t *nonce, size_t nonce_length,
    const uint8_t *additional_data, size_t additional_data_length,
    const uint8_t *ciphertext, size_t ciphertext_length,
    uint8_t *plaintext, size_t plaintext_size, size_t *plaintext_length)
{
    (void)key; (void)key_length; (void)alg; (void)nonce; (void)nonce_length;
    (void)additional_data; (void)additional_data_length; (void)ciphertext;
    (void)ciphertext_length; (void)plaintext; (void)plaintext_size;
    (void)plaintext_length;
    backend_calls++;
    return backend_status;
}

int main(void)
{
    static const psa_status_t statuses[] = {
        PSA_ERROR_INVALID_SIGNATURE,
        PSA_ERROR_INSUFFICIENT_MEMORY,
        PSA_ERROR_HARDWARE_FAILURE,
        PSA_ERROR_GENERIC_ERROR
    };
    static const uint8_t key_data[32] = { 0 };
    static const uint8_t nonce[12] = { 0 };
    static const uint8_t in[32] = { 0 };
    psa_key_attributes_t attr = psa_key_attributes_init();
    psa_key_id_t key = PSA_KEY_ID_NULL;
    uint8_t out[sizeof(in) + 16];
    psa_status_t enc;
    psa_status_t dec;
    size_t len;
    size_t i;
    int failures = 0;

    psa_set_key_type(&attr, PSA_KEY_TYPE_CHACHA20);
    psa_set_key_usage_flags(&attr,
                            PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_CHACHA20_POLY1305);
    if (psa_crypto_init() != PSA_SUCCESS ||
        psa_import_key(&attr, key_data, sizeof(key_data), &key) !=
        PSA_SUCCESS) {
        printf("FAIL: setup\n");
        return 1;
    }

    for (i = 0; i < sizeof(statuses) / sizeof(statuses[0]); i++) {
        backend_status = statuses[i];
        backend_calls = 0;
        enc = psa_aead_encrypt(key, PSA_ALG_CHACHA20_POLY1305, nonce,
                               sizeof(nonce), NULL, 0, in, sizeof(in), out,
                               sizeof(out), &len);
        dec = psa_aead_decrypt(key, PSA_ALG_CHACHA20_POLY1305, nonce,
                               sizeof(nonce), NULL, 0, in, sizeof(in), out,
                               sizeof(out), &len);
        if (backend_calls != 2 || enc != statuses[i] || dec != statuses[i]) {
            printf("FAIL: backend status %d: encrypt %d decrypt %d\n",
                   (int)statuses[i], (int)enc, (int)dec);
            failures++;
        }
    }
    (void)psa_destroy_key(key);
    printf("%s: AEAD backend status\n", failures ? "FAIL" : "PASS");
    return failures ? 1 : 0;
}
#endif /* !WOLFPSA_CHACHAPOLY */
