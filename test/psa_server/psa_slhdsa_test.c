/* psa_slhdsa_test.c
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

#include <psa/crypto.h>
#include <stdio.h>
#include <string.h>

#define CHECK(condition) do {                                           \
    if (!(condition)) {                                                 \
        fprintf(stderr, "SLH-DSA check failed at line %d: %s\n",         \
                __LINE__, #condition);                                  \
        return 1;                                                       \
    }                                                                   \
} while (0)

#ifdef PSA_WANT_KEY_TYPE_SLH_DSA_PUBLIC_KEY
static uint8_t signature[PSA_SIGNATURE_MAX_SIZE];
#endif

#ifdef PSA_WANT_KEY_TYPE_SLH_DSA_KEY_PAIR
static uint8_t repeat[PSA_SIGNATURE_MAX_SIZE];
static const uint8_t message[] = "PSA SLH-DSA";
static const uint8_t context[] = { 0, 'P', 'S', 'A' };

static int test_parameter_set(psa_slh_dsa_family_t family, size_t bits,
                              psa_algorithm_t hash_alg, size_t expected_sig)
{
    psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_attributes_t readback = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_type_t pair_type = PSA_KEY_TYPE_SLH_DSA_KEY_PAIR(family);
    psa_algorithm_t alg = hash_alg == PSA_ALG_NONE ?
        PSA_ALG_DETERMINISTIC_SLH_DSA :
        PSA_ALG_DETERMINISTIC_HASH_SLH_DSA(hash_alg);
    psa_algorithm_t hedged = hash_alg == PSA_ALG_NONE ? PSA_ALG_SLH_DSA :
        PSA_ALG_HASH_SLH_DSA(hash_alg);
    psa_key_id_t key = PSA_KEY_ID_NULL, pub = PSA_KEY_ID_NULL;
    psa_key_id_t imported = PSA_KEY_ID_NULL;
    uint8_t raw[128], raw_public[64], digest[64];
    size_t raw_len, public_len, sig_len, repeat_len, digest_len;
    psa_status_t status;

    psa_set_key_type(&a, pair_type);
    psa_set_key_algorithm(&a, alg);
    psa_set_key_bits(&a, bits);
    psa_set_key_usage_flags(&a, PSA_KEY_USAGE_EXPORT |
        PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH);
    status = psa_generate_key(&a, &key);
    if (status == PSA_ERROR_NOT_SUPPORTED) {
        return 2;
    }
    CHECK(status == PSA_SUCCESS);
    CHECK(PSA_SIGN_OUTPUT_SIZE(pair_type, bits, alg) == expected_sig);
    CHECK(PSA_SIGNATURE_MAX_SIZE >= expected_sig);
    CHECK(psa_export_key(key, raw, sizeof(raw), &raw_len) == PSA_SUCCESS);
    CHECK(raw_len == bits / 2);
    CHECK(psa_export_public_key(key, NULL, 0, &public_len) ==
          PSA_ERROR_BUFFER_TOO_SMALL);
    CHECK(public_len == 0);
    CHECK(psa_export_public_key(key, raw_public, sizeof(raw_public),
                                &public_len) == PSA_SUCCESS);
    CHECK(public_len == bits / 4);
    CHECK(memcmp(raw + public_len, raw_public, public_len) == 0);

    psa_set_key_bits(&a, 0);
    CHECK(psa_import_key(&a, raw, raw_len - 1, &imported) ==
          PSA_ERROR_INVALID_ARGUMENT);
    raw[raw_len - 1] ^= 1;
    CHECK(psa_import_key(&a, raw, raw_len, &imported) ==
          PSA_ERROR_INVALID_ARGUMENT);
    raw[raw_len - 1] ^= 1;
    CHECK(psa_import_key(&a, raw, raw_len, &imported) == PSA_SUCCESS);
    CHECK(psa_get_key_attributes(imported, &readback) == PSA_SUCCESS);
    CHECK(psa_get_key_bits(&readback) == bits);
    psa_set_key_type(&a, PSA_KEY_TYPE_SLH_DSA_PUBLIC_KEY(family));
    psa_set_key_usage_flags(&a, PSA_KEY_USAGE_VERIFY_HASH);
    psa_set_key_algorithm(&a, hash_alg == PSA_ALG_NONE ? hedged :
                          PSA_ALG_HASH_SLH_DSA(PSA_ALG_ANY_HASH));
    CHECK(psa_import_key(&a, raw_public, public_len, &pub) == PSA_SUCCESS);

    CHECK(psa_sign_message_with_context(key, alg, message, sizeof(message),
          context, sizeof(context), NULL, 0, &sig_len) ==
          PSA_ERROR_BUFFER_TOO_SMALL);
    CHECK(sig_len == 0);
    CHECK(psa_sign_message(key, hedged, message, sizeof(message),
          signature, sizeof(signature), &sig_len) == PSA_ERROR_NOT_PERMITTED);
    CHECK(psa_sign_message_with_context(key, alg, message, sizeof(message),
          context, sizeof(context), signature, sizeof(signature), &sig_len) ==
          PSA_SUCCESS);
    CHECK(sig_len == expected_sig);
    CHECK(psa_check_key_usage(pub, alg, PSA_KEY_USAGE_VERIFY_MESSAGE) ==
          PSA_SUCCESS);
    CHECK(psa_check_key_usage(key, hedged, PSA_KEY_USAGE_SIGN_MESSAGE |
                             PSA_KEY_USAGE_VERIFY_MESSAGE) ==
          PSA_ERROR_NOT_PERMITTED);
    if (hash_alg == PSA_ALG_NONE) {
        CHECK(psa_check_key_usage(key, alg, PSA_KEY_USAGE_VERIFY_HASH) ==
              PSA_ERROR_INVALID_ARGUMENT);
    }
    else if (bits > 128) {
        CHECK(psa_check_key_usage(pub,
              PSA_ALG_DETERMINISTIC_HASH_SLH_DSA(PSA_ALG_SHA_256),
              PSA_KEY_USAGE_VERIFY_HASH) == PSA_ERROR_INVALID_ARGUMENT);
    }
    CHECK(psa_check_key_usage(key, hedged, PSA_KEY_USAGE_SIGN_MESSAGE) ==
          PSA_ERROR_NOT_PERMITTED);
    CHECK(psa_verify_message_with_context(pub, alg, message, sizeof(message),
          context, sizeof(context), signature, sig_len) == PSA_SUCCESS);
    CHECK(psa_verify_message(pub, hedged, message, sizeof(message),
          signature, sig_len) == PSA_ERROR_INVALID_SIGNATURE);
    CHECK(psa_verify_message_with_context(pub, alg, message, sizeof(message),
          context, sizeof(context), signature, sig_len - 1) ==
          PSA_ERROR_INVALID_SIGNATURE);
    signature[0] ^= 1;
    CHECK(psa_verify_message_with_context(key, hedged, message, sizeof(message),
          context, sizeof(context), signature, sig_len) ==
          PSA_ERROR_INVALID_SIGNATURE);
    signature[0] ^= 1;
    if (hash_alg != PSA_ALG_NONE) {
        CHECK(psa_hash_compute(hash_alg, message, sizeof(message), digest,
                              sizeof(digest), &digest_len) == PSA_SUCCESS);
        CHECK(psa_sign_hash_with_context(imported, alg, digest, digest_len,
              context, sizeof(context), repeat, sizeof(repeat), &repeat_len) ==
              PSA_SUCCESS);
        CHECK(repeat_len == sig_len && memcmp(signature, repeat, sig_len) == 0);
        CHECK(psa_verify_hash_with_context(pub, hedged, digest, digest_len,
              context, sizeof(context), signature, sig_len) == PSA_SUCCESS);
        CHECK(psa_verify_hash(pub, hedged, digest, digest_len - 1,
              signature, sig_len) == PSA_ERROR_INVALID_ARGUMENT);
    }
    else {
        CHECK(psa_sign_hash(key, alg, message, sizeof(message), repeat,
              sizeof(repeat), &repeat_len) == PSA_ERROR_INVALID_ARGUMENT);
        CHECK(!PSA_ALG_IS_SIGN_HASH(alg));
    }

    CHECK(psa_destroy_key(imported) == PSA_SUCCESS);
    psa_set_key_type(&a, pair_type);
    psa_set_key_algorithm(&a, hedged);
    psa_set_key_usage_flags(&a, PSA_KEY_USAGE_SIGN_HASH);
    raw[raw_len - 1] ^= 1;
    CHECK(psa_import_key(&a, raw, raw_len, &imported) ==
          PSA_ERROR_INVALID_ARGUMENT);
    raw[raw_len - 1] ^= 1;
    CHECK(psa_import_key(&a, raw, raw_len, &imported) == PSA_SUCCESS);
    CHECK(psa_sign_message_with_context(imported, hedged, message,
          sizeof(message), context, sizeof(context), repeat, sizeof(repeat),
          &repeat_len) == PSA_SUCCESS);
    CHECK(repeat_len == sig_len && memcmp(signature, repeat, sig_len) != 0);
    CHECK(psa_verify_message_with_context(pub, alg, message, sizeof(message),
          context, sizeof(context), repeat, repeat_len) == PSA_SUCCESS);
    CHECK(psa_destroy_key(imported) == PSA_SUCCESS);
    CHECK(psa_destroy_key(pub) == PSA_SUCCESS);
    CHECK(psa_destroy_key(key) == PSA_SUCCESS);
    return 0;
}

#ifdef PSA_WANT_ALG_HKDF
static int test_derive(void)
{
    static const uint8_t secret[32] = { 1 };
    const psa_algorithm_t kdf = PSA_ALG_HKDF(PSA_ALG_SHA_256);
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t source, derived;
    uint8_t raw[64], expected[48];
    size_t length;

    psa_set_key_type(&a, PSA_KEY_TYPE_DERIVE);
    psa_set_key_algorithm(&a, kdf);
    psa_set_key_usage_flags(&a, PSA_KEY_USAGE_DERIVE);
    CHECK(psa_import_key(&a, secret, sizeof(secret), &source) == PSA_SUCCESS);

    CHECK(psa_key_derivation_setup(&op, kdf) == PSA_SUCCESS);
    CHECK(psa_key_derivation_input_key(&op, PSA_KEY_DERIVATION_INPUT_SECRET,
                                       source) == PSA_SUCCESS);
    CHECK(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_INFO,
          context, sizeof(context)) == PSA_SUCCESS);
    CHECK(psa_key_derivation_output_bytes(&op, expected, sizeof(expected)) ==
          PSA_SUCCESS);
    CHECK(psa_key_derivation_abort(&op) == PSA_SUCCESS);

    CHECK(psa_key_derivation_setup(&op, kdf) == PSA_SUCCESS);
    CHECK(psa_key_derivation_input_key(&op, PSA_KEY_DERIVATION_INPUT_SECRET,
                                       source) == PSA_SUCCESS);
    CHECK(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_INFO,
          context, sizeof(context)) == PSA_SUCCESS);
    CHECK(psa_key_derivation_set_capacity(&op, sizeof(expected)) == PSA_SUCCESS);

    psa_set_key_type(&a, PSA_KEY_TYPE_SLH_DSA_KEY_PAIR(PSA_SLH_DSA_FAMILY_SHA2_S));
    psa_set_key_algorithm(&a, PSA_ALG_DETERMINISTIC_SLH_DSA);
    psa_set_key_bits(&a, 128);
    psa_set_key_usage_flags(&a, PSA_KEY_USAGE_EXPORT);
    CHECK(psa_key_derivation_output_key(&a, &op, &derived) == PSA_SUCCESS);
    CHECK(psa_export_key(derived, raw, sizeof(raw), &length) == PSA_SUCCESS);
    CHECK(length == sizeof(raw));
    CHECK(memcmp(raw, expected, sizeof(expected)) == 0);

    CHECK(psa_key_derivation_abort(&op) == PSA_SUCCESS);
    CHECK(psa_destroy_key(source) == PSA_SUCCESS);
    CHECK(psa_destroy_key(derived) == PSA_SUCCESS);
    return 0;
}
#endif
#endif

#if defined(PSA_WANT_KEY_TYPE_SLH_DSA_PUBLIC_KEY) && \
    defined(PSA_WANT_SLH_DSA_SHAKE_128S)
/* Raw public key followed by a deterministic SHAKE-128s signature.
 * Generated with wolfCrypt using SK.seed = 01 00...00 and zero SK.prf and
 * PK.seed, over message below with an empty context. */
static int test_verify_fixture(const char *path)
{
    static const uint8_t input[] = "wolfPSA SLH-DSA verify-only fixture";
    psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key;
    uint8_t public_key[32];
    FILE *fixture = fopen(path, "rb");

    CHECK(fixture != NULL);
    CHECK(fread(public_key, 1, sizeof(public_key), fixture) == sizeof(public_key));
    CHECK(fread(signature, 1, 7856, fixture) == 7856);
    CHECK(fgetc(fixture) == EOF);
    CHECK(fclose(fixture) == 0);

    psa_set_key_type(&a, PSA_KEY_TYPE_SLH_DSA_PUBLIC_KEY(PSA_SLH_DSA_FAMILY_SHAKE_S));
    psa_set_key_algorithm(&a, PSA_ALG_DETERMINISTIC_SLH_DSA);
    psa_set_key_usage_flags(&a, PSA_KEY_USAGE_VERIFY_MESSAGE);
    CHECK(psa_import_key(&a, public_key, sizeof(public_key), &key) == PSA_SUCCESS);
    CHECK(psa_check_key_usage(key, PSA_ALG_SLH_DSA,
                             PSA_KEY_USAGE_VERIFY_MESSAGE) == PSA_SUCCESS);
    CHECK(psa_verify_message(key, PSA_ALG_SLH_DSA, input, sizeof(input) - 1,
                             signature, 7856) == PSA_SUCCESS);
    signature[0] ^= 1;
    CHECK(psa_verify_message(key, PSA_ALG_SLH_DSA, input, sizeof(input) - 1,
                             signature, 7856) == PSA_ERROR_INVALID_SIGNATURE);
    CHECK(psa_destroy_key(key) == PSA_SUCCESS);
    puts("SLH-DSA verification fixture passed");
    return 0;
}
#endif

int main(int argc, char **argv)
{
#if defined(PSA_WANT_KEY_TYPE_SLH_DSA_PUBLIC_KEY) && \
    defined(PSA_WANT_SLH_DSA_SHAKE_128S)
    if (argc == 2) {
        CHECK(psa_crypto_init() == PSA_SUCCESS);
        return test_verify_fixture(argv[1]);
    }
#endif
    (void)argv;
    CHECK(argc == 1);
#ifdef PSA_WANT_KEY_TYPE_SLH_DSA_KEY_PAIR
    static const struct {
        psa_slh_dsa_family_t family;
        size_t bits;
        psa_algorithm_t hash;
        size_t size;
    } cases[] = {
        { PSA_SLH_DSA_FAMILY_SHA2_S, 128, PSA_ALG_NONE, 7856 },
        { PSA_SLH_DSA_FAMILY_SHA2_S, 192, PSA_ALG_NONE, 16224 },
        { PSA_SLH_DSA_FAMILY_SHA2_S, 256, PSA_ALG_NONE, 29792 },
        { PSA_SLH_DSA_FAMILY_SHA2_F, 128, PSA_ALG_SHA_256, 17088 },
        { PSA_SLH_DSA_FAMILY_SHA2_F, 192, PSA_ALG_SHA_384, 35664 },
        { PSA_SLH_DSA_FAMILY_SHA2_F, 256, PSA_ALG_SHA_512, 49856 },
        { PSA_SLH_DSA_FAMILY_SHAKE_S, 128, PSA_ALG_SHAKE128_256, 7856 },
        { PSA_SLH_DSA_FAMILY_SHAKE_S, 192, PSA_ALG_NONE, 16224 },
        { PSA_SLH_DSA_FAMILY_SHAKE_S, 256, PSA_ALG_NONE, 29792 },
        { PSA_SLH_DSA_FAMILY_SHAKE_F, 128, PSA_ALG_NONE, 17088 },
        { PSA_SLH_DSA_FAMILY_SHAKE_F, 192, PSA_ALG_NONE, 35664 },
        { PSA_SLH_DSA_FAMILY_SHAKE_F, 256, PSA_ALG_SHAKE256_512, 49856 }
    };
    size_t i;
    size_t tested = 0;

    CHECK(psa_crypto_init() == PSA_SUCCESS);
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        psa_algorithm_t hash = cases[i].hash;
        int result;

        if (hash != PSA_ALG_NONE) {
            uint8_t digest[64];
            size_t length;
            psa_status_t status = psa_hash_compute(hash, message, sizeof(message),
                                                   digest, sizeof(digest), &length);
            if (status == PSA_ERROR_NOT_SUPPORTED) {
                hash = PSA_ALG_NONE;
            }
            else {
                CHECK(status == PSA_SUCCESS);
            }
        }
        result = test_parameter_set(cases[i].family, cases[i].bits,
                                    hash, cases[i].size);
        CHECK(result != 1);
#ifdef PSA_WANT_ALG_HKDF
        if (i == 0 && result == 0) {
            CHECK(test_derive() == 0);
        }
#endif
        tested += result == 0;
    }
#ifdef PSA_WANT_SLH_DSA_ALL_PARAMETER_SETS
    CHECK(tested == sizeof(cases) / sizeof(cases[0]));
#endif
    printf("SLH-DSA tested %zu parameter sets\n", tested);
#else
    puts("SKIP: SLH-DSA signing is disabled");
#endif
    return 0;
}
