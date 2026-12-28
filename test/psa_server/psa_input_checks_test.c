/* psa_input_checks_test.c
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

/* Algorithm, length and policy checks of the single-call functions. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#include <psa/crypto.h>

#define ALL_USAGE (PSA_KEY_USAGE_EXPORT | PSA_KEY_USAGE_ENCRYPT | \
                   PSA_KEY_USAGE_DECRYPT | PSA_KEY_USAGE_SIGN_MESSAGE | \
                   PSA_KEY_USAGE_VERIFY_MESSAGE | PSA_KEY_USAGE_SIGN_HASH | \
                   PSA_KEY_USAGE_VERIFY_HASH | PSA_KEY_USAGE_DERIVE)

#define P256 PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1)
#define ED PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_TWISTED_EDWARDS)
#define MONT PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY)
#define SHA256_LEN 32

static int failures = 0;
static uint8_t sig[20000];
static uint8_t big[200000];

static void expect(const char *name, psa_status_t got, psa_status_t want)
{
    if (got != want) {
        printf("FAIL %s: expected %d got %d\n", name, (int)want, (int)got);
        failures++;
    }
}

static void check(const char *name, int ok)
{
    if (!ok) {
        printf("FAIL %s\n", name);
        failures++;
    }
}

/* Returns PSA_KEY_ID_NULL when the build lacks the key type. */
static psa_key_id_t gen_key(psa_key_type_t type, size_t bits,
                            psa_algorithm_t alg, psa_key_usage_t usage)
{
    psa_key_attributes_t attrs = psa_key_attributes_init();
    psa_key_id_t key = PSA_KEY_ID_NULL;
    psa_status_t st;

    psa_set_key_type(&attrs, type);
    psa_set_key_bits(&attrs, bits);
    psa_set_key_algorithm(&attrs, alg);
    psa_set_key_usage_flags(&attrs, usage);
    st = psa_generate_key(&attrs, &key);
    if (st != PSA_ERROR_NOT_SUPPORTED) {
        expect("generate key", st, PSA_SUCCESS);
    }
    return key;
}

static psa_status_t import_key(psa_key_type_t type, psa_algorithm_t alg,
                               psa_key_usage_t usage, const uint8_t *data,
                               size_t len, psa_key_id_t *key)
{
    psa_key_attributes_t attrs = psa_key_attributes_init();

    psa_set_key_type(&attrs, type);
    psa_set_key_algorithm(&attrs, alg);
    psa_set_key_usage_flags(&attrs, usage);
    return psa_import_key(&attrs, data, len, key);
}

static void test_random(void)
{
    static const uint8_t zero[32] = { 0 };

    expect("random, 65537 bytes", psa_generate_random(big, 65537),
           PSA_SUCCESS);
    memset(big, 0, sizeof(big));
    expect("random, 200000 bytes", psa_generate_random(big, sizeof(big)),
           PSA_SUCCESS);
    check("random fills the end of the buffer",
          memcmp(big + sizeof(big) - sizeof(zero), zero, sizeof(zero)) != 0);
}

/* (NULL, 0) signs and verifies as the empty message, (NULL, 1) is refused. */
static void test_null_message(const char *name, psa_key_type_t type,
                              size_t bits, psa_algorithm_t alg)
{
    static const uint8_t msg[3] = { 'a', 'b', 'c' };
    psa_key_id_t key = gen_key(type, bits, alg, ALL_USAGE);
    size_t len = 0;

    if (key == PSA_KEY_ID_NULL) {
        return;
    }
    printf("%s\n", name);
    expect("sign (NULL, 0)",
           psa_sign_message(key, alg, NULL, 0, sig, sizeof(sig) - 1, &len),
           PSA_SUCCESS);
    expect("verify (NULL, 0)", psa_verify_message(key, alg, NULL, 0, sig, len),
           PSA_SUCCESS);
    expect("verify the empty message",
           psa_verify_message(key, alg, msg, 0, sig, len), PSA_SUCCESS);
    expect("verify (NULL, 0), other message",
           psa_verify_message(key, alg, msg, sizeof(msg), sig, len),
           PSA_ERROR_INVALID_SIGNATURE);
    expect("sign (NULL, 1)",
           psa_sign_message(key, alg, NULL, 1, sig, sizeof(sig) - 1, &len),
           PSA_ERROR_INVALID_ARGUMENT);
    (void)psa_destroy_key(key);
}

/* A signature one byte short or long: INVALID_SIGNATURE */
static void test_signature_length(const char *name, psa_key_type_t type,
                                  size_t bits, psa_algorithm_t alg)
{
    static const uint8_t msg[3] = { 'a', 'b', 'c' };
    psa_key_id_t key = gen_key(type, bits, alg, ALL_USAGE);
    size_t len = 0;

    if (key == PSA_KEY_ID_NULL) {
        return;
    }
    printf("%s\n", name);
    expect("sign", psa_sign_message(key, alg, msg, sizeof(msg), sig,
                                    sizeof(sig) - 1, &len), PSA_SUCCESS);
    expect("verify, signature one byte short",
           psa_verify_message(key, alg, msg, sizeof(msg), sig, len - 1),
           PSA_ERROR_INVALID_SIGNATURE);
    expect("verify, signature one byte long",
           psa_verify_message(key, alg, msg, sizeof(msg), sig, len + 1),
           PSA_ERROR_INVALID_SIGNATURE);
    (void)psa_destroy_key(key);
}

/* S, at the end in little-endian, above the group order: INVALID_SIGNATURE */
static void test_eddsa_s_range(size_t bits, psa_algorithm_t alg, int is_hash,
                               size_t s_top)
{
    static const uint8_t in[64] = { 1 };
    psa_key_id_t key = gen_key(ED, bits, alg, ALL_USAGE);
    size_t len = 0;

    if (key == PSA_KEY_ID_NULL) {
        return;
    }
    if (is_hash) {
        expect("eddsa sign hash", psa_sign_hash(key, alg, in, sizeof(in), sig,
                                                sizeof(sig), &len),
               PSA_SUCCESS);
        sig[s_top] = 0xff;
        expect("eddsa verify hash, S out of range",
               psa_verify_hash(key, alg, in, sizeof(in), sig, len),
               PSA_ERROR_INVALID_SIGNATURE);
    }
    else {
        expect("eddsa sign", psa_sign_message(key, alg, in, sizeof(in), sig,
                                              sizeof(sig), &len), PSA_SUCCESS);
        sig[s_top] = 0xff;
        expect("eddsa verify, S out of range",
               psa_verify_message(key, alg, in, sizeof(in), sig, len),
               PSA_ERROR_INVALID_SIGNATURE);
    }
    (void)psa_destroy_key(key);
}

/* A digest one byte short or long: INVALID_ARGUMENT */
static void test_hash_length(const char *name, psa_key_type_t type, size_t bits,
                             psa_algorithm_t alg, size_t hash_len)
{
    static const uint8_t hash[65] = { 1, 2, 3 };
    static const int delta[] = { -1, 1 };
    psa_key_id_t key = gen_key(type, bits, alg, ALL_USAGE);
    size_t len = 0;
    size_t i;

    if (key == PSA_KEY_ID_NULL) {
        return;
    }
    printf("%s\n", name);
    expect("sign hash", psa_sign_hash(key, alg, hash, hash_len, sig,
                                      sizeof(sig), &len), PSA_SUCCESS);
    for (i = 0; i < sizeof(delta) / sizeof(delta[0]); i++) {
        size_t bad = hash_len + (size_t)delta[i];
        size_t out;

        expect("verify hash, wrong digest length",
               psa_verify_hash(key, alg, hash, bad, sig, len),
               PSA_ERROR_INVALID_ARGUMENT);
        expect("sign hash, wrong digest length",
               psa_sign_hash(key, alg, hash, bad, big, sizeof(big), &out),
               PSA_ERROR_INVALID_ARGUMENT);
    }
    (void)psa_destroy_key(key);
}

/* ECDSA_ANY names no hash, so signing a message returns INVALID_ARGUMENT. */
static void test_ecdsa_any(void)
{
    static const uint8_t msg[20] = { 1 };
    psa_key_id_t key = gen_key(P256, 256, PSA_ALG_ECDSA_ANY, ALL_USAGE);
    size_t len = 0;

    if (key == PSA_KEY_ID_NULL) {
        return;
    }
    expect("usage: ECDSA_ANY for a message",
           psa_check_key_usage(key, PSA_ALG_ECDSA_ANY,
                               PSA_KEY_USAGE_SIGN_MESSAGE),
           PSA_ERROR_INVALID_ARGUMENT);
    expect("usage: ECDSA_ANY for a hash",
           psa_check_key_usage(key, PSA_ALG_ECDSA_ANY, PSA_KEY_USAGE_SIGN_HASH),
           PSA_SUCCESS);
    expect("usage: ECDSA_ANY to verify a message",
           psa_check_key_usage(key, PSA_ALG_ECDSA_ANY,
                               PSA_KEY_USAGE_VERIFY_MESSAGE),
           PSA_ERROR_INVALID_ARGUMENT);
    expect("ECDSA_ANY sign message",
           psa_sign_message(key, PSA_ALG_ECDSA_ANY, msg, sizeof(msg), sig,
                            sizeof(sig), &len), PSA_ERROR_INVALID_ARGUMENT);
    expect("ECDSA_ANY verify message",
           psa_verify_message(key, PSA_ALG_ECDSA_ANY, msg, sizeof(msg), sig,
                              64), PSA_ERROR_INVALID_ARGUMENT);
    (void)psa_destroy_key(key);
}

/* An ANY_HASH policy covers raw RSA (PSA_SUCCESS) but not ECDSA_ANY, which
 * returns NOT_PERMITTED. */
static void test_any_hash_policy(void)
{
    static const uint8_t digest[32] = { 1 };
    psa_key_id_t key = gen_key(P256, 256, PSA_ALG_ECDSA(PSA_ALG_ANY_HASH),
                               ALL_USAGE);
    size_t len = 0;

    if (key != PSA_KEY_ID_NULL) {
        expect("ANY_HASH policy: sign with SHA-256",
               psa_sign_hash(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), digest,
                             sizeof(digest), sig, sizeof(sig), &len),
               PSA_SUCCESS);
        expect("ANY_HASH policy: verify with ECDSA_ANY",
               psa_verify_hash(key, PSA_ALG_ECDSA_ANY, digest, sizeof(digest),
                               sig, len), PSA_ERROR_NOT_PERMITTED);
        expect("ANY_HASH policy: sign with ECDSA_ANY",
               psa_sign_hash(key, PSA_ALG_ECDSA_ANY, digest, sizeof(digest),
                             sig, sizeof(sig), &len), PSA_ERROR_NOT_PERMITTED);
        expect("usage: ECDSA_ANY with an ANY_HASH policy",
               psa_check_key_usage(key, PSA_ALG_ECDSA_ANY,
                                   PSA_KEY_USAGE_SIGN_HASH),
               PSA_ERROR_NOT_PERMITTED);
        (void)psa_destroy_key(key);
    }

    key = gen_key(PSA_KEY_TYPE_RSA_KEY_PAIR, 2048,
                  PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_ANY_HASH), ALL_USAGE);
    if (key != PSA_KEY_ID_NULL) {
        expect("ANY_HASH policy: sign with raw RSA",
               psa_sign_hash(key, PSA_ALG_RSA_PKCS1V15_SIGN_RAW, digest,
                             sizeof(digest), sig, sizeof(sig), &len),
               PSA_SUCCESS);
        expect("usage: raw RSA with an ANY_HASH policy",
               psa_check_key_usage(key, PSA_ALG_RSA_PKCS1V15_SIGN_RAW,
                                   PSA_KEY_USAGE_SIGN_HASH |
                                   PSA_KEY_USAGE_VERIFY_HASH), PSA_SUCCESS);
        (void)psa_destroy_key(key);
    }
}

/* A message-only algorithm with a hash usage flag returns INVALID_ARGUMENT,
 * as psa_sign_hash() does. */
static void test_message_only_usage(const char *name, psa_key_type_t type,
                                    size_t bits, psa_algorithm_t alg)
{
    static const uint8_t digest[64] = { 1 };
    psa_key_id_t key = gen_key(type, bits, alg, ALL_USAGE);
    size_t len = 0;

    if (key == PSA_KEY_ID_NULL) {
        return;
    }
    expect(name, psa_sign_hash(key, alg, digest, sizeof(digest), sig,
                               sizeof(sig), &len), PSA_ERROR_INVALID_ARGUMENT);
    expect(name, psa_check_key_usage(key, alg, PSA_KEY_USAGE_SIGN_HASH),
           PSA_ERROR_INVALID_ARGUMENT);
    expect(name, psa_check_key_usage(key, alg, PSA_KEY_USAGE_VERIFY_HASH),
           PSA_ERROR_INVALID_ARGUMENT);
    expect(name, psa_check_key_usage(key, alg, PSA_KEY_USAGE_SIGN_MESSAGE),
           PSA_SUCCESS);
    (void)psa_destroy_key(key);
}

static void test_rsa_alg(void)
{
    static const uint8_t msg[8] = { 1 };
    psa_algorithm_t alg = PSA_ALG_RSA_PKCS1V15_SIGN_RAW;
    psa_key_id_t key = gen_key(PSA_KEY_TYPE_RSA_KEY_PAIR, 2048, alg, ALL_USAGE);
    size_t len = 0;

    if (key == PSA_KEY_ID_NULL) {
        return;
    }
    expect("RSA raw sign hash", psa_sign_hash(key, alg, msg, sizeof(msg), sig,
                                              sizeof(sig), &len), PSA_SUCCESS);
    expect("RSA raw verify message",
           psa_verify_message(key, alg, msg, sizeof(msg), sig, len),
           PSA_ERROR_INVALID_ARGUMENT);
    expect("RSA raw sign message",
           psa_sign_message(key, alg, msg, sizeof(msg), sig, sizeof(sig),
                            &len), PSA_ERROR_INVALID_ARGUMENT);
    expect("RSA encrypt with a signature algorithm",
           psa_asymmetric_encrypt(key, alg, msg, sizeof(msg), NULL, 0, sig,
                                  sizeof(sig), &len),
           PSA_ERROR_INVALID_ARGUMENT);
    expect("RSA decrypt with a signature algorithm",
           psa_asymmetric_decrypt(key, alg, sig, 256, NULL, 0, big, sizeof(big),
                                  &len), PSA_ERROR_INVALID_ARGUMENT);
    (void)psa_destroy_key(key);
}

/* Without the EXPORT usage a public key can be exported, a key pair not. */
static void test_export_public(psa_key_lifetime_t lifetime)
{
    psa_key_attributes_t attrs = psa_key_attributes_init();
    uint8_t pub[65];
    uint8_t out[65];
    size_t len = 0;
    size_t out_len = 0;
    psa_algorithm_t alg = PSA_ALG_ECDSA(PSA_ALG_SHA_256);
    psa_key_id_t pair = PSA_KEY_ID_NULL;
    psa_key_id_t key = PSA_KEY_ID_NULL;
    psa_status_t st;

    psa_set_key_type(&attrs, P256);
    psa_set_key_bits(&attrs, 256);
    psa_set_key_algorithm(&attrs, alg);
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_SIGN_HASH);
    psa_set_key_lifetime(&attrs, lifetime);
    if (!PSA_KEY_LIFETIME_IS_VOLATILE(lifetime)) {
        psa_set_key_id(&attrs, 0x1236);
    }
    st = psa_generate_key(&attrs, &pair);
    if (st == PSA_ERROR_NOT_SUPPORTED) {
        return;
    }
    expect("generate key", st, PSA_SUCCESS);
    expect("export public key",
           psa_export_public_key(pair, pub, sizeof(pub), &len), PSA_SUCCESS);
    expect("export a key pair without EXPORT",
           psa_export_key(pair, out, sizeof(out), &out_len),
           PSA_ERROR_NOT_PERMITTED);
    psa_set_key_type(&attrs,
                     PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_VERIFY_HASH);
    if (!PSA_KEY_LIFETIME_IS_VOLATILE(lifetime)) {
        psa_set_key_id(&attrs, 0x1237);
    }
    expect("import public key", psa_import_key(&attrs, pub, len, &key),
           PSA_SUCCESS);
    expect("export a public key without EXPORT",
           psa_export_key(key, out, sizeof(out), &out_len), PSA_SUCCESS);
    check("exported public key", out_len == len && memcmp(out, pub, len) == 0);
    expect("usage: export a public key without EXPORT",
           psa_check_key_usage(key, PSA_ALG_NONE, PSA_KEY_USAGE_EXPORT),
           PSA_SUCCESS);
    expect("usage: export a key pair without EXPORT",
           psa_check_key_usage(pair, PSA_ALG_NONE, PSA_KEY_USAGE_EXPORT),
           PSA_ERROR_NOT_PERMITTED);
    (void)psa_destroy_key(key);
    (void)psa_destroy_key(pair);

    psa_set_key_type(&attrs, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attrs, 128);
    psa_set_key_algorithm(&attrs, PSA_ALG_CTR);
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_ENCRYPT);
    if (!PSA_KEY_LIFETIME_IS_VOLATILE(lifetime)) {
        psa_set_key_id(&attrs, 0x123a);
    }
    expect("generate AES key", psa_generate_key(&attrs, &key), PSA_SUCCESS);
    expect("export public key of an AES key",
           psa_export_public_key(key, out, sizeof(out), &out_len),
           PSA_ERROR_INVALID_ARGUMENT);
    (void)psa_destroy_key(key);
}

/* Ed25519ctx with context (NULL, 5): INVALID_ARGUMENT */
static void test_null_context(void)
{
    static const uint8_t msg[3] = { 1 };
    psa_algorithm_t alg = PSA_ALG_EDDSA_CTX;
    psa_key_id_t key = gen_key(ED, 255, alg, ALL_USAGE);
    size_t len = 0;

    if (key == PSA_KEY_ID_NULL) {
        return;
    }
    expect("sign with a NULL context",
           psa_sign_message_with_context(key, alg, msg, sizeof(msg), NULL, 5,
                                         sig, sizeof(sig), &len),
           PSA_ERROR_INVALID_ARGUMENT);
    expect("verify with a NULL context",
           psa_verify_message_with_context(key, alg, msg, sizeof(msg), NULL, 5,
                                           sig, 64),
           PSA_ERROR_INVALID_ARGUMENT);
    (void)psa_destroy_key(key);
}

static void test_usage_query(void)
{
    static const uint8_t data[32] = { 1 };
    psa_key_usage_t mac_usage = PSA_KEY_USAGE_SIGN_MESSAGE;
    psa_algorithm_t hmac = PSA_ALG_HMAC(PSA_ALG_SHA_256);
    psa_key_id_t key = PSA_KEY_ID_NULL;

    expect("import HMAC key",
           import_key(PSA_KEY_TYPE_HMAC,
                      PSA_ALG_AT_LEAST_THIS_LENGTH_MAC(hmac, 16), mac_usage,
                      data, sizeof(data), &key), PSA_SUCCESS);
    expect("usage: longer MAC than the minimum",
           psa_check_key_usage(key, PSA_ALG_TRUNCATED_MAC(hmac, 20),
                               mac_usage), PSA_SUCCESS);
    expect("usage: full length MAC", psa_check_key_usage(key, hmac, mac_usage),
           PSA_SUCCESS);
    expect("usage: shorter MAC than the minimum",
           psa_check_key_usage(key, PSA_ALG_TRUNCATED_MAC(hmac, 12),
                               mac_usage), PSA_ERROR_NOT_PERMITTED);
    expect("usage: MAC longer than the hash",
           psa_check_key_usage(key, PSA_ALG_TRUNCATED_MAC(hmac, 33),
                               mac_usage), PSA_ERROR_INVALID_ARGUMENT);
    expect("usage: wildcard MAC",
           psa_check_key_usage(key, PSA_ALG_AT_LEAST_THIS_LENGTH_MAC(hmac, 20),
                               mac_usage), PSA_ERROR_INVALID_ARGUMENT);
    (void)psa_destroy_key(key);

    expect("import KDF key",
           import_key(PSA_KEY_TYPE_DERIVE, PSA_ALG_HKDF(PSA_ALG_SHA_256),
                      PSA_KEY_USAGE_DERIVE, data, sizeof(data), &key),
           PSA_SUCCESS);
    expect("usage: other KDF",
           psa_check_key_usage(key, PSA_ALG_HKDF(PSA_ALG_SHA_512),
                               PSA_KEY_USAGE_DERIVE), PSA_ERROR_NOT_PERMITTED);
    (void)psa_destroy_key(key);

    if (import_key(PSA_KEY_TYPE_AES,
                   PSA_ALG_AEAD_WITH_AT_LEAST_THIS_LENGTH_TAG(PSA_ALG_GCM, 8),
                   PSA_KEY_USAGE_ENCRYPT, data, 16, &key) == PSA_SUCCESS) {
        expect("usage: longer tag than the minimum",
               psa_check_key_usage(key, PSA_ALG_GCM, PSA_KEY_USAGE_ENCRYPT),
               PSA_SUCCESS);
        expect("usage: shorter tag than the minimum",
               psa_check_key_usage(key,
                                   PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM,
                                                                   4),
                                   PSA_KEY_USAGE_ENCRYPT),
               PSA_ERROR_NOT_PERMITTED);
        expect("usage: tag length GCM does not have",
               psa_check_key_usage(key,
                                   PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM,
                                                                   9),
                                   PSA_KEY_USAGE_ENCRYPT),
               PSA_ERROR_INVALID_ARGUMENT);
        expect("usage: wildcard tag length",
               psa_check_key_usage(
                   key, PSA_ALG_AEAD_WITH_AT_LEAST_THIS_LENGTH_TAG(PSA_ALG_GCM,
                                                                   12),
                   PSA_KEY_USAGE_ENCRYPT), PSA_ERROR_INVALID_ARGUMENT);
        (void)psa_destroy_key(key);
    }

    key = gen_key(P256, 256, PSA_ALG_ECDSA(PSA_ALG_SHA_256), ALL_USAGE);
    if (key != PSA_KEY_ID_NULL) {
        psa_algorithm_t det = PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_SHA_256);

        expect("usage: verify deterministic ECDSA",
               psa_check_key_usage(key, det, PSA_KEY_USAGE_VERIFY_HASH),
               PSA_SUCCESS);
        expect("usage: sign deterministic ECDSA",
               psa_check_key_usage(key, det, PSA_KEY_USAGE_SIGN_HASH),
               PSA_ERROR_NOT_PERMITTED);
        expect("usage: pure EdDSA that the policy lacks",
               psa_check_key_usage(key, PSA_ALG_PURE_EDDSA,
                                   PSA_KEY_USAGE_SIGN_HASH),
               PSA_ERROR_NOT_PERMITTED);
        (void)psa_destroy_key(key);
    }

    key = gen_key(P256, 256, PSA_ALG_ECDH, PSA_KEY_USAGE_DERIVE);
    if (key != PSA_KEY_ID_NULL) {
        expect("usage: ECDH with a KDF",
               psa_check_key_usage(key, PSA_ALG_KEY_AGREEMENT(PSA_ALG_ECDH,
                                       PSA_ALG_HKDF(PSA_ALG_SHA_256)),
                                   PSA_KEY_USAGE_DERIVE), PSA_SUCCESS);
        (void)psa_destroy_key(key);
    }
}

static void record_path(char *path, size_t size, const char *store,
                        psa_key_id_t id)
{
    (void)snprintf(path, size, "%s/psa_key_%016lx_%016lx", store,
                   (unsigned long)id, 0ul);
}

/* Overwrites part of the stored record of a persistent key. */
static int patch_record(const char *store, psa_key_id_t id, long off,
                        const void *data, size_t len)
{
    char path[256];
    FILE *f;
    int ok;

    record_path(path, sizeof(path), store, id);
    f = fopen(path, "r+b");
    if (f == NULL) {
        return 0;
    }
    ok = fseek(f, off, SEEK_SET) == 0 &&
         fwrite(data, len, 1, f) == 1;
    return (fclose(f) == 0) && ok;
}

static int make_read_only(const char *store, psa_key_id_t id)
{
    psa_key_lifetime_t lifetime = PSA_KEY_PERSISTENCE_READ_ONLY;
    long off = (long)(sizeof(psa_key_type_t) + sizeof(psa_key_bits_t) +
                      sizeof(psa_key_usage_t) + sizeof(psa_algorithm_t));

    return patch_record(store, id, off, &lifetime, sizeof(lifetime));
}

static void test_read_only(const char *store)
{
    static const uint8_t data[16] = { 1 };
    psa_key_attributes_t attrs = psa_key_attributes_init();
    psa_key_id_t key = PSA_KEY_ID_NULL;

    psa_set_key_type(&attrs, PSA_KEY_TYPE_RAW_DATA);
    psa_set_key_bits(&attrs, 128);
    psa_set_key_id(&attrs, 0x1234);
    psa_set_key_lifetime(&attrs, PSA_KEY_LIFETIME_FROM_PERSISTENCE_AND_LOCATION(
                             PSA_KEY_PERSISTENCE_READ_ONLY,
                             PSA_KEY_LOCATION_LOCAL_STORAGE));
    expect("import a read-only key",
           psa_import_key(&attrs, data, sizeof(data), &key),
           PSA_ERROR_INVALID_ARGUMENT);
    expect("generate a read-only key", psa_generate_key(&attrs, &key),
           PSA_ERROR_INVALID_ARGUMENT);

    psa_set_key_lifetime(&attrs, PSA_KEY_LIFETIME_PERSISTENT);
    expect("import a persistent key",
           psa_import_key(&attrs, data, sizeof(data), &key), PSA_SUCCESS);
    check("make the record read-only", make_read_only(store, key));
    expect("destroy a read-only key", psa_destroy_key(key),
           PSA_ERROR_NOT_PERMITTED);
    expect("the read-only key is still there",
           psa_get_key_attributes(key, &attrs), PSA_SUCCESS);
}

/* A record cut inside its header can be removed; one in a store that is
 * refused stays. */
static void test_destroy_unreadable(const char *store)
{
    static const uint8_t data[16] = { 1 };
    psa_key_attributes_t attrs = psa_key_attributes_init();
    psa_key_id_t key = PSA_KEY_ID_NULL;
    char path[256];

    psa_set_key_type(&attrs, PSA_KEY_TYPE_RAW_DATA);
    psa_set_key_id(&attrs, 0x1235);
    psa_set_key_lifetime(&attrs, PSA_KEY_LIFETIME_PERSISTENT);
    expect("import a persistent key",
           psa_import_key(&attrs, data, sizeof(data), &key), PSA_SUCCESS);

    check("open the store to others", chmod(store, 0777) == 0);
    expect("destroy a key in a refused store", psa_destroy_key(key),
           PSA_ERROR_STORAGE_FAILURE);
    check("close the store again", chmod(store, 0700) == 0);
    expect("the key is still there", psa_get_key_attributes(key, &attrs),
           PSA_SUCCESS);

    record_path(path, sizeof(path), store, key);
    check("cut the record", truncate(path, 4) == 0);
    expect("destroy a damaged key", psa_destroy_key(key), PSA_SUCCESS);
    check("the record is gone", access(path, F_OK) != 0);

    /* A directory opens as a file, but reading it fails. */
    record_path(path, sizeof(path), store, 0x1239);
    check("make a record that cannot be read", mkdir(path, 0700) == 0);
    expect("destroy a key that cannot be read", psa_destroy_key(0x1239),
           PSA_ERROR_STORAGE_FAILURE);
    check("the unreadable record is still there", rmdir(path) == 0);
}

/* 30 <len> alg 03|04 <len> [00] <key>, with two-byte lengths */
static size_t wrap_der(uint8_t *out, const uint8_t *key, size_t len, int spki)
{
    static const uint8_t rsa_alg[15] = {
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
        0x01, 0x05, 0x00
    };
    static const uint8_t version[3] = { 0x02, 0x01, 0x00 };
    size_t inner = len + (spki ? 1u : 0u);
    size_t outer = inner + 4u + sizeof(rsa_alg) + (spki ? 0u : sizeof(version));
    uint8_t *p = out;

    *p++ = 0x30;
    *p++ = 0x82;
    *p++ = (uint8_t)(outer >> 8);
    *p++ = (uint8_t)outer;
    if (!spki) {
        memcpy(p, version, sizeof(version));
        p += sizeof(version);
    }
    memcpy(p, rsa_alg, sizeof(rsa_alg));
    p += sizeof(rsa_alg);
    *p++ = spki ? 0x03 : 0x04;
    *p++ = 0x82;
    *p++ = (uint8_t)(inner >> 8);
    *p++ = (uint8_t)inner;
    if (spki) {
        *p++ = 0x00;
    }
    memcpy(p, key, len);
    return (size_t)(p - out) + len;
}

static void test_rsa_wrapped_key(void)
{
    static uint8_t plain[PSA_EXPORT_KEY_OUTPUT_SIZE(PSA_KEY_TYPE_RSA_KEY_PAIR,
                                                    2048)];
    static const psa_key_type_t types[] = {
        PSA_KEY_TYPE_RSA_KEY_PAIR, PSA_KEY_TYPE_RSA_PUBLIC_KEY
    };
    static const uint8_t hash[SHA256_LEN] = { 1 };
    psa_algorithm_t alg = PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256);
    psa_key_id_t pair = gen_key(PSA_KEY_TYPE_RSA_KEY_PAIR, 2048, alg,
                                ALL_USAGE);
    size_t sig_len = 0;
    size_t i;

    if (pair == PSA_KEY_ID_NULL) {
        return;
    }
    expect("RSA sign", psa_sign_hash(pair, alg, hash, sizeof(hash), sig,
                                     sizeof(sig), &sig_len), PSA_SUCCESS);
    for (i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
        int is_pub = types[i] == PSA_KEY_TYPE_RSA_PUBLIC_KEY;
        size_t max = PSA_EXPORT_KEY_OUTPUT_SIZE(types[i], 2048);
        psa_key_id_t key = PSA_KEY_ID_NULL;
        size_t plain_len = 0;
        size_t len = 0;

        expect("RSA export", is_pub ?
               psa_export_public_key(pair, plain, sizeof(plain), &plain_len) :
               psa_export_key(pair, plain, sizeof(plain), &plain_len),
               PSA_SUCCESS);
        len = wrap_der(big, plain, plain_len, is_pub);
        expect("RSA import, wrapped key",
               import_key(types[i], alg, ALL_USAGE & ~PSA_KEY_USAGE_DERIVE, big,
                          len, &key), PSA_SUCCESS);
        memset(big, 0, len);
        expect("RSA export of a wrapped key",
               psa_export_key(key, big, max, &len), PSA_SUCCESS);
        check("RSA export has the PSA format",
              len == plain_len && memcmp(big, plain, len) == 0);
        expect("RSA verify with a wrapped key",
               psa_verify_hash(key, alg, hash, sizeof(hash), sig, sig_len),
               PSA_SUCCESS);
        (void)psa_destroy_key(key);
    }
    (void)psa_destroy_key(pair);
}

/* u = 0 and u = 1 have a small order, so the shared secret would be zero. */
static void test_montgomery_low_order(size_t bits)
{
    uint8_t peer[56] = { 0 };
    uint8_t out[56];
    size_t peer_len = (bits + 7) / 8;
    size_t len = 0;
    psa_key_id_t key = gen_key(MONT, bits, PSA_ALG_ECDH, PSA_KEY_USAGE_DERIVE);
    int i;

    if (key == PSA_KEY_ID_NULL) {
        return;
    }
    for (i = 0; i < 2; i++) {
        peer[0] = (uint8_t)i;
        check("low-order peer key is refused",
              psa_raw_key_agreement(PSA_ALG_ECDH, key, peer, peer_len, out,
                                    sizeof(out), &len) != PSA_SUCCESS);
    }
    (void)psa_destroy_key(key);
}

typedef struct kdf_input {
    psa_key_derivation_step_t step;
    const uint8_t *data;
    size_t len;
} kdf_input_t;

static const uint8_t kdf_data[16] = { 1, 2, 3 };

/* A step of 0 ends the list. PBKDF2 gets its cost first. */
static psa_status_t kdf_start(psa_key_derivation_operation_t *op,
                              psa_algorithm_t alg, const kdf_input_t *in)
{
    psa_status_t st = psa_key_derivation_setup(op, alg);

    if (st == PSA_SUCCESS && PSA_ALG_IS_PBKDF2(alg)) {
        st = psa_key_derivation_input_integer(
            op, PSA_KEY_DERIVATION_INPUT_COST, 1);
    }
    for (; st == PSA_SUCCESS && in->step != 0; in++) {
        st = psa_key_derivation_input_bytes(op, in->step, in->data, in->len);
    }
    return st;
}

#define KDF_IN(name) { PSA_KEY_DERIVATION_INPUT_##name, kdf_data, \
                       sizeof(kdf_data) }

static void test_kdf_empty_output(void)
{
    static const struct {
        const char *name;
        psa_algorithm_t alg;
        kdf_input_t in[4];
    } kdfs[] = {
        { "HKDF", PSA_ALG_HKDF(PSA_ALG_SHA_256),
          { KDF_IN(SECRET), KDF_IN(INFO), { 0, NULL, 0 } } },
        { "HKDF-Extract", PSA_ALG_HKDF_EXTRACT(PSA_ALG_SHA_256),
          { KDF_IN(SALT), KDF_IN(SECRET), { 0, NULL, 0 } } },
        { "HKDF-Expand", PSA_ALG_HKDF_EXPAND(PSA_ALG_SHA_256),
          { { PSA_KEY_DERIVATION_INPUT_SECRET, big, SHA256_LEN },
            KDF_IN(INFO), { 0, NULL, 0 } } },
        { "TLS 1.2 PRF", PSA_ALG_TLS12_PRF(PSA_ALG_SHA_256),
          { KDF_IN(SEED), KDF_IN(SECRET), KDF_IN(LABEL), { 0, NULL, 0 } } },
        { "TLS 1.2 PSK to MS", PSA_ALG_TLS12_PSK_TO_MS(PSA_ALG_SHA_256),
          { KDF_IN(SEED), KDF_IN(SECRET), KDF_IN(LABEL), { 0, NULL, 0 } } },
        { "PBKDF2", PSA_ALG_PBKDF2_HMAC(PSA_ALG_SHA_256),
          { KDF_IN(SALT), KDF_IN(PASSWORD), { 0, NULL, 0 } } },
        { "SP800-108 HMAC", PSA_ALG_SP800_108_COUNTER_HMAC(PSA_ALG_SHA_256),
          { KDF_IN(SECRET), KDF_IN(LABEL), { 0, NULL, 0 } } },
        { "SP800-108 CMAC", PSA_ALG_SP800_108_COUNTER_CMAC,
          { KDF_IN(SECRET), KDF_IN(LABEL), { 0, NULL, 0 } } }
    };
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    uint8_t whole[16];
    uint8_t out[16];
    size_t i;

    for (i = 0; i < sizeof(kdfs) / sizeof(kdfs[0]); i++) {
        psa_status_t st = kdf_start(&op, kdfs[i].alg, kdfs[i].in);

        printf("%s\n", kdfs[i].name);
        if (st == PSA_ERROR_NOT_SUPPORTED) {
            (void)psa_key_derivation_abort(&op);
            continue;
        }
        expect("kdf inputs", st, PSA_SUCCESS);
        expect("kdf output", psa_key_derivation_output_bytes(&op, whole,
                                                             sizeof(whole)),
               PSA_SUCCESS);
        (void)psa_key_derivation_abort(&op);

        expect("kdf inputs", kdf_start(&op, kdfs[i].alg, kdfs[i].in),
               PSA_SUCCESS);
        expect("kdf empty output",
               psa_key_derivation_output_bytes(&op, NULL, 0), PSA_SUCCESS);
        expect("kdf verify of an empty value",
               psa_key_derivation_verify_bytes(&op, out, 0), PSA_SUCCESS);
        expect("kdf output after an empty one",
               psa_key_derivation_output_bytes(&op, out, sizeof(out)),
               PSA_SUCCESS);
        check("an empty output does not move the stream",
              memcmp(out, whole, sizeof(out)) == 0);
        (void)psa_key_derivation_abort(&op);
    }

    expect("kdf setup",
           psa_key_derivation_setup(&op, PSA_ALG_HKDF(PSA_ALG_SHA_256)),
           PSA_SUCCESS);
    expect("kdf empty output without inputs",
           psa_key_derivation_output_bytes(&op, out, 0), PSA_ERROR_BAD_STATE);
    (void)psa_key_derivation_abort(&op);
}

/* PSK to MS is the PRF over 00 len zeros 00 len psk. */
static void test_psk_to_ms(void)
{
    static const uint8_t ems[] = "extended master secret";
    static const uint8_t premaster[36] = {
        0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16, 1, 2, 3
    };
    static const kdf_input_t seed[2] = { KDF_IN(SEED), { 0, NULL, 0 } };
    static const kdf_input_t no_label[3] = {
        KDF_IN(SEED), KDF_IN(SECRET), { 0, NULL, 0 }
    };
    static const kdf_input_t psk[4] = {
        KDF_IN(SEED), KDF_IN(SECRET),
        { PSA_KEY_DERIVATION_INPUT_LABEL, ems, sizeof(ems) - 1 },
        { 0, NULL, 0 }
    };
    static const kdf_input_t prf[4] = {
        KDF_IN(SEED),
        { PSA_KEY_DERIVATION_INPUT_SECRET, premaster, sizeof(premaster) },
        { PSA_KEY_DERIVATION_INPUT_LABEL, ems, sizeof(ems) - 1 },
        { 0, NULL, 0 }
    };
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    uint8_t want[48];
    uint8_t got[48];
    psa_status_t st = kdf_start(&op, PSA_ALG_TLS12_PRF(PSA_ALG_SHA_256), prf);

    if (st == PSA_ERROR_NOT_SUPPORTED) {
        return;
    }
    expect("PRF inputs", st, PSA_SUCCESS);
    expect("PRF output", psa_key_derivation_output_bytes(&op, want,
                                                         sizeof(want)),
           PSA_SUCCESS);
    (void)psa_key_derivation_abort(&op);
    memset(got, 0, sizeof(got));
    expect("PSK to MS inputs",
           kdf_start(&op, PSA_ALG_TLS12_PSK_TO_MS(PSA_ALG_SHA_256), psk),
           PSA_SUCCESS);
    expect("PSK to MS output",
           psa_key_derivation_output_bytes(&op, got, sizeof(got)),
           PSA_SUCCESS);
    (void)psa_key_derivation_abort(&op);
    check("PSK to MS with a label", memcmp(got, want, sizeof(got)) == 0);

    /* The label before the secret */
    expect("PSK to MS seed",
           kdf_start(&op, PSA_ALG_TLS12_PSK_TO_MS(PSA_ALG_SHA_256), seed),
           PSA_SUCCESS);
    expect("PSK to MS label before the secret",
           psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_LABEL,
                                          ems, sizeof(ems) - 1),
           PSA_ERROR_BAD_STATE);
    (void)psa_key_derivation_abort(&op);

    /* The other secret after the secret */
    expect("PSK to MS inputs",
           kdf_start(&op, PSA_ALG_TLS12_PSK_TO_MS(PSA_ALG_SHA_256), no_label),
           PSA_SUCCESS);
    expect("PSK to MS other secret after the secret",
           psa_key_derivation_input_bytes(
               &op, PSA_KEY_DERIVATION_INPUT_OTHER_SECRET, kdf_data,
               sizeof(kdf_data)), PSA_ERROR_BAD_STATE);
    (void)psa_key_derivation_abort(&op);

    /* Output without a label */
    expect("PSK to MS inputs",
           kdf_start(&op, PSA_ALG_TLS12_PSK_TO_MS(PSA_ALG_SHA_256), no_label),
           PSA_SUCCESS);
    expect("PSK to MS output without a label",
           psa_key_derivation_output_bytes(&op, got, sizeof(got)),
           PSA_ERROR_BAD_STATE);
    (void)psa_key_derivation_abort(&op);
}

static void test_verify_key_alg(void)
{
    static const kdf_input_t in[3] = {
        KDF_IN(SECRET), KDF_IN(INFO), { 0, NULL, 0 }
    };
    psa_algorithm_t alg = PSA_ALG_HKDF(PSA_ALG_SHA_256);
    const struct {
        const char *name;
        psa_algorithm_t alg;
        psa_status_t want;
    } keys[] = {
        { "verify key, same KDF", alg, PSA_SUCCESS },
        { "verify key, other KDF", PSA_ALG_HKDF(PSA_ALG_SHA_512),
          PSA_ERROR_NOT_PERMITTED },
        { "verify key, no algorithm", PSA_ALG_NONE, PSA_ERROR_NOT_PERMITTED }
    };
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    uint8_t out[32];
    size_t i;

    expect("kdf inputs", kdf_start(&op, alg, in), PSA_SUCCESS);
    expect("kdf output", psa_key_derivation_output_bytes(&op, out, sizeof(out)),
           PSA_SUCCESS);
    (void)psa_key_derivation_abort(&op);
    for (i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        psa_key_id_t key = PSA_KEY_ID_NULL;

        expect("import the expected value",
               import_key(PSA_KEY_TYPE_RAW_DATA, keys[i].alg,
                          PSA_KEY_USAGE_VERIFY_DERIVATION, out, sizeof(out),
                          &key), PSA_SUCCESS);
        expect("kdf inputs", kdf_start(&op, alg, in), PSA_SUCCESS);
        expect(keys[i].name, psa_key_derivation_verify_key(&op, key),
               keys[i].want);
        (void)psa_key_derivation_abort(&op);
        (void)psa_destroy_key(key);
    }
}

/* ECDH with HKDF; one expected key allows the KDF only after FFDH */
static void test_verify_key_agreement(void)
{
    static const psa_algorithm_t bases[] = { PSA_ALG_ECDH, PSA_ALG_FFDH };
    psa_algorithm_t kdf = PSA_ALG_HKDF(PSA_ALG_SHA_256);
    psa_algorithm_t alg = PSA_ALG_KEY_AGREEMENT(PSA_ALG_ECDH, kdf);
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_key_id_t pair = gen_key(P256, 256, alg, PSA_KEY_USAGE_DERIVE);
    uint8_t peer[65];
    uint8_t out[32];
    size_t len = 0;
    size_t i;

    if (pair == PSA_KEY_ID_NULL) {
        return;
    }
    expect("export the peer key",
           psa_export_public_key(pair, peer, sizeof(peer), &len), PSA_SUCCESS);
    for (i = 0; i < 3; i++) {
        psa_key_id_t key = PSA_KEY_ID_NULL;

        expect("setup", psa_key_derivation_setup(&op, alg), PSA_SUCCESS);
        expect("key agreement",
               psa_key_derivation_key_agreement(
                   &op, PSA_KEY_DERIVATION_INPUT_SECRET, pair, peer, len),
               PSA_SUCCESS);
        expect("info", psa_key_derivation_input_bytes(
                           &op, PSA_KEY_DERIVATION_INPUT_INFO, kdf_data,
                           sizeof(kdf_data)), PSA_SUCCESS);
        if (i == 0) {
            expect("output", psa_key_derivation_output_bytes(&op, out,
                                                             sizeof(out)),
                   PSA_SUCCESS);
        }
        else {
            expect("import the expected value",
                   import_key(PSA_KEY_TYPE_RAW_DATA,
                              PSA_ALG_KEY_AGREEMENT(bases[i - 1], kdf),
                              PSA_KEY_USAGE_VERIFY_DERIVATION, out,
                              sizeof(out), &key), PSA_SUCCESS);
            expect("verify key after a key agreement",
                   psa_key_derivation_verify_key(&op, key),
                   i == 1 ? PSA_SUCCESS : PSA_ERROR_NOT_PERMITTED);
            (void)psa_destroy_key(key);
        }
        (void)psa_key_derivation_abort(&op);
    }
    (void)psa_destroy_key(pair);
}

static void test_aead_null_length(void)
{
    static const uint8_t in[32] = { 1 };
    psa_key_id_t key = gen_key(PSA_KEY_TYPE_AES, 128, PSA_ALG_GCM,
                               PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);

    if (key == PSA_KEY_ID_NULL) {
        return;
    }
    expect("AEAD encrypt without a length pointer",
           psa_aead_encrypt(key, PSA_ALG_GCM, in, 12, NULL, 0, in, 16, big,
                            sizeof(big), NULL), PSA_ERROR_INVALID_ARGUMENT);
    expect("AEAD decrypt without a length pointer",
           psa_aead_decrypt(key, PSA_ALG_GCM, in, 12, NULL, 0, in, 32, big,
                            sizeof(big), NULL), PSA_ERROR_INVALID_ARGUMENT);
    (void)psa_destroy_key(key);
}

/* CCM has even tag lengths from 4 to 16. */
static void test_ccm_tag_length(void)
{
    static const uint8_t in[16] = { 1 };
    psa_key_id_t key;
    uint8_t out[32];
    uint8_t plain[16];
    size_t tag;
    size_t len;

    for (tag = 2; tag <= 18; tag += 2) {
        psa_algorithm_t alg = PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, tag);
        psa_status_t want = (tag >= 4 && tag <= 16) ?
                            PSA_SUCCESS : PSA_ERROR_INVALID_ARGUMENT;
        psa_aead_operation_t op = PSA_AEAD_OPERATION_INIT;

        key = gen_key(PSA_KEY_TYPE_AES, 128, alg,
                      PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
        if (key == PSA_KEY_ID_NULL) {
            return;
        }
        printf("CCM, %u-byte tag\n", (unsigned)tag);
        expect("usage: CCM tag length",
               psa_check_key_usage(key, alg, PSA_KEY_USAGE_ENCRYPT), want);
        expect("CCM setup", psa_aead_encrypt_setup(&op, key, alg), want);
        (void)psa_aead_abort(&op);
        if (want == PSA_SUCCESS) {
            len = 0;
            expect("CCM encrypt",
                   psa_aead_encrypt(key, alg, in, 12, NULL, 0, in, sizeof(in),
                                    out, sizeof(out), &len), PSA_SUCCESS);
            check("CCM output length", len == sizeof(in) + tag);
            expect("CCM decrypt",
                   psa_aead_decrypt(key, alg, in, 12, NULL, 0, out, len, plain,
                                    sizeof(plain), &len), PSA_SUCCESS);
            check("CCM plaintext",
                  len == sizeof(in) && memcmp(plain, in, sizeof(in)) == 0);
        }
        (void)psa_destroy_key(key);
    }
}

#ifndef WOLFPSA_DES3
/* A default build refuses a 24-byte 3DES key with NOT_SUPPORTED */
static void test_des3_import(void)
{
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key = PSA_KEY_ID_NULL;
    uint8_t data[24];
    size_t i;

    for (i = 0; i < sizeof(data); i++) {
        data[i] = (uint8_t)(i * 5 + 3);
    }
    psa_set_key_type(&attrs, PSA_KEY_TYPE_DES);
    psa_set_key_bits(&attrs, 192);
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_ENCRYPT);
    psa_set_key_algorithm(&attrs, PSA_ALG_CBC_NO_PADDING);
    check("3DES import",
          psa_import_key(&attrs, data, sizeof(data), &key) ==
              PSA_ERROR_NOT_SUPPORTED);
    (void)psa_destroy_key(key);
}

/* A 3DES key already in the store: cipher setup returns NOT_SUPPORTED, export
 * and destroy succeed. */
static void test_des3_stored(const char *store)
{
    static const uint8_t data[24] = { 1, 2, 3 };
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_cipher_operation_t op = PSA_CIPHER_OPERATION_INIT;
    psa_key_type_t type = PSA_KEY_TYPE_DES;
    psa_key_id_t key = PSA_KEY_ID_NULL;
    uint8_t out[24];
    size_t len = 0;

    psa_set_key_type(&attrs, PSA_KEY_TYPE_AES);
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_ENCRYPT |
                                    PSA_KEY_USAGE_EXPORT);
    psa_set_key_algorithm(&attrs, PSA_ALG_CBC_NO_PADDING);
    psa_set_key_id(&attrs, 0x1238);
    psa_set_key_lifetime(&attrs, PSA_KEY_LIFETIME_PERSISTENT);
    if (psa_import_key(&attrs, data, sizeof(data), &key) ==
            PSA_ERROR_NOT_SUPPORTED) {
        return;
    }
    check("make it a 3DES key",
          patch_record(store, key, 0, &type, sizeof(type)));
    expect("encrypt with a stored 3DES key",
           psa_cipher_encrypt_setup(&op, key, PSA_ALG_CBC_NO_PADDING),
           PSA_ERROR_NOT_SUPPORTED);
    (void)psa_cipher_abort(&op);
    expect("export a stored 3DES key",
           psa_export_key(key, out, sizeof(out), &len), PSA_SUCCESS);
    expect("destroy a stored 3DES key", psa_destroy_key(key), PSA_SUCCESS);
}
#endif

int main(void)
{
    char store[] = "/tmp/wolfpsa_input_checks_XXXXXX";
    char cmd[64];

    if (mkdtemp(store) == NULL || setenv("WOLFPSA_TOKEN_PATH", store, 1) != 0) {
        printf("FAIL: store directory\n");
        return 1;
    }
    if (psa_crypto_init() != PSA_SUCCESS) {
        printf("FAIL: psa_crypto_init\n");
        return 1;
    }

    test_random();
    test_null_message("Ed25519", ED, 255, PSA_ALG_PURE_EDDSA);
    test_null_message("Ed448", ED, 448, PSA_ALG_PURE_EDDSA);
    test_null_message("ECDSA", P256, 256, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    test_null_message("ML-DSA", PSA_KEY_TYPE_ML_DSA_KEY_PAIR, 128,
                      PSA_ALG_ML_DSA);
    test_null_message("HashML-DSA", PSA_KEY_TYPE_ML_DSA_KEY_PAIR, 128,
                      PSA_ALG_HASH_ML_DSA(PSA_ALG_SHA_256));
    test_null_message("SLH-DSA",
                      PSA_KEY_TYPE_SLH_DSA_KEY_PAIR(PSA_SLH_DSA_FAMILY_SHAKE_F),
                      128, PSA_ALG_SLH_DSA);
    test_signature_length("Ed25519", ED, 255, PSA_ALG_PURE_EDDSA);
    test_signature_length("Ed448", ED, 448, PSA_ALG_PURE_EDDSA);
    test_signature_length("ML-DSA", PSA_KEY_TYPE_ML_DSA_KEY_PAIR, 128,
                          PSA_ALG_ML_DSA);
    test_signature_length("HashML-DSA", PSA_KEY_TYPE_ML_DSA_KEY_PAIR, 128,
                          PSA_ALG_HASH_ML_DSA(PSA_ALG_SHA_256));
    test_eddsa_s_range(255, PSA_ALG_PURE_EDDSA, 0, 63);
    test_eddsa_s_range(255, PSA_ALG_ED25519PH, 1, 63);
    test_eddsa_s_range(448, PSA_ALG_PURE_EDDSA, 0, 112);
    test_eddsa_s_range(448, PSA_ALG_ED448PH, 1, 112);
    test_hash_length("HashML-DSA", PSA_KEY_TYPE_ML_DSA_KEY_PAIR, 128,
                     PSA_ALG_HASH_ML_DSA(PSA_ALG_SHA_256), SHA256_LEN);
    test_hash_length("deterministic HashML-DSA", PSA_KEY_TYPE_ML_DSA_KEY_PAIR,
                     128, PSA_ALG_DETERMINISTIC_HASH_ML_DSA(PSA_ALG_SHA_256),
                     SHA256_LEN);
    test_hash_length("ECDSA", P256, 256, PSA_ALG_ECDSA(PSA_ALG_SHA_256),
                     SHA256_LEN);
    test_hash_length("ECDSA with SHA-256/192", P256, 256,
                     PSA_ALG_ECDSA(PSA_ALG_SHA_256_192), 24);
    test_hash_length("ECDSA with SHAKE256/192", P256, 256,
                     PSA_ALG_ECDSA(PSA_ALG_SHAKE256_192), 24);
    test_hash_length("ECDSA with SHAKE256/256", P256, 256,
                     PSA_ALG_ECDSA(PSA_ALG_SHAKE256_256), 32);
    check("SHA-256/192 block length",
          PSA_HASH_BLOCK_LENGTH(PSA_ALG_SHA_256_192) == 64);
    check("SHAKE256/192 block length",
          PSA_HASH_BLOCK_LENGTH(PSA_ALG_SHAKE256_192) == 136);
    check("SHAKE256/256 block length",
          PSA_HASH_BLOCK_LENGTH(PSA_ALG_SHAKE256_256) == 136);
    test_ecdsa_any();
    test_any_hash_policy();
    test_message_only_usage("usage flags of pure EdDSA", ED, 255,
                            PSA_ALG_PURE_EDDSA);
    test_message_only_usage("usage flags of pure ML-DSA",
                            PSA_KEY_TYPE_ML_DSA_KEY_PAIR, 128, PSA_ALG_ML_DSA);
    test_rsa_alg();
    test_export_public(PSA_KEY_LIFETIME_VOLATILE);
    test_export_public(PSA_KEY_LIFETIME_PERSISTENT);
    test_null_context();
    test_verify_key_agreement();
    test_usage_query();
    test_read_only(store);
    test_destroy_unreadable(store);
    test_rsa_wrapped_key();
    test_montgomery_low_order(255);
    test_montgomery_low_order(448);
    test_kdf_empty_output();
    test_psk_to_ms();
    test_verify_key_alg();
    test_aead_null_length();
    test_ccm_tag_length();
#ifndef WOLFPSA_DES3
    test_des3_import();
    test_des3_stored(store);
#endif

    (void)snprintf(cmd, sizeof(cmd), "rm -rf %s", store);
    check("remove the store", system(cmd) == 0);

    if (failures != 0) {
        printf("PSA input checks test: %d failures\n", failures);
        return 1;
    }
    printf("PSA input checks test: OK\n");
    return 0;
}
