/* psa_want_surface_test.c
 *
 * The PSA_WANT_* and MBEDTLS_*_C macros seen through psa/crypto.h match what
 * the library supports, and buffers of the *_MAX_SIZE macros are large
 * enough for it.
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

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfpsa/psa/crypto.h>
#include <wolfpsa/mbedtls/pk.h>

#include <stdio.h>
#include <string.h>

/* A macro is defined when its expansion differs from its name */
#define STRINGIFY(m) #m
#define EXPANDED(m) STRINGIFY(m)
#define IS_DEFINED(m) (strcmp(EXPANDED(m), #m) != 0)

#define NOT_CHECKED (-1)
/* A family macro: the library may leave out the parameter set */
#define FAMILY_WANT(defined) ((defined) ? NOT_CHECKED : 0)

/* Without MBEDTLS_PEM_PARSE_C. PEM keys need wolfCrypt's certificate code. */
#if defined(NO_CERTS)
    #define PEM_KEY_RET MBEDTLS_ERR_PK_KEY_INVALID_FORMAT
#else
    #define PEM_KEY_RET NOT_CHECKED
#endif /* NO_CERTS */

/* A PKCS #1 public key needs wolfCrypt's SubjectPublicKeyInfo encoder */
#if defined(WOLFSSL_KEY_TO_DER) || defined(WOLFSSL_CERT_GEN)
    #define RSA_PKCS1_RET 0
#else
    #define RSA_PKCS1_RET MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE
#endif /* WOLFSSL_KEY_TO_DER || WOLFSSL_CERT_GEN */

struct want_case {
    const char* name;
    psa_key_type_t type;
    size_t bits;
    psa_algorithm_t alg;
    int want;    /* the PSA_WANT_* macros of the type and algorithm */
    int feature; /* the MBEDTLS_*_C macros, or NOT_CHECKED */
};

static int failures;

static psa_status_t run_export(psa_key_id_t key)
{
    uint8_t pub[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
    uint8_t pair[PSA_EXPORT_KEY_PAIR_MAX_SIZE];
    size_t len = 0;
    psa_status_t status;

    status = psa_export_public_key(key, pub, sizeof(pub), &len);
    if (status == PSA_SUCCESS) {
        status = psa_export_key(key, pair, sizeof(pair), &len);
    }
    return status;
}

static psa_status_t run_sign(psa_key_id_t key, psa_algorithm_t alg)
{
    uint8_t msg[32];
    uint8_t sig[PSA_SIGNATURE_MAX_SIZE];
    size_t len = 0;
    psa_status_t status;

    memset(msg, 0, sizeof(msg));
    status = run_export(key);
    if (status == PSA_SUCCESS && PSA_ALG_IS_SIGN_MESSAGE(alg)) {
        status = psa_sign_message(key, alg, msg, sizeof(msg), sig,
            sizeof(sig), &len);
        if (status == PSA_SUCCESS) {
            status = psa_verify_message(key, alg, msg, sizeof(msg), sig, len);
        }
    }
    /* Hash-only algorithms such as ECDSA_ANY sign msg as the hash */
    else if (status == PSA_SUCCESS) {
        status = psa_sign_hash(key, alg, msg, sizeof(msg), sig, sizeof(sig),
            &len);
        if (status == PSA_SUCCESS) {
            status = psa_verify_hash(key, alg, msg, sizeof(msg), sig, len);
        }
    }
    return status;
}

static psa_status_t run_ecdh(psa_key_id_t key)
{
    uint8_t pub[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
    uint8_t secret[PSA_RAW_KEY_AGREEMENT_OUTPUT_MAX_SIZE];
    size_t pubLen = 0;
    size_t len = 0;
    psa_status_t status;

    status = run_export(key);
    if (status == PSA_SUCCESS) {
        status = psa_export_public_key(key, pub, sizeof(pub), &pubLen);
    }
    if (status == PSA_SUCCESS) {
        status = psa_raw_key_agreement(PSA_ALG_ECDH, key, pub, pubLen, secret,
            sizeof(secret), &len);
    }
    return status;
}

static psa_status_t run_aead(psa_key_id_t key, psa_key_type_t type,
    psa_algorithm_t alg)
{
    uint8_t nonce[PSA_AEAD_NONCE_MAX_SIZE];
    uint8_t msg[16];
    uint8_t out[PSA_AEAD_ENCRYPT_OUTPUT_MAX_SIZE(sizeof(msg))];
    size_t len = 0;

    memset(nonce, 0, sizeof(nonce));
    memset(msg, 0, sizeof(msg));
    return psa_aead_encrypt(key, alg, nonce, PSA_AEAD_NONCE_LENGTH(type, alg),
        NULL, 0, msg, sizeof(msg), out, sizeof(out), &len);
}

static psa_status_t run_mac(psa_key_id_t key, psa_algorithm_t alg)
{
    uint8_t msg[16];
    uint8_t mac[PSA_MAC_MAX_SIZE];
    size_t len = 0;

    memset(msg, 0, sizeof(msg));
    return psa_mac_compute(key, alg, msg, sizeof(msg), mac, sizeof(mac), &len);
}

/* Returns PSA_SUCCESS, or PSA_ERROR_NOT_SUPPORTED when the library does not
 * support the case */
static psa_status_t run_cipher(psa_key_id_t key, psa_algorithm_t alg)
{
    uint8_t in[16];
    uint8_t out[64];
    size_t len = 0;

    memset(in, 0x5A, sizeof(in));
    return psa_cipher_encrypt(key, alg, in, sizeof(in), out, sizeof(out),
                              &len);
}

/* The inputs before and after the secret, 0 for none */
static psa_status_t run_kdf(psa_algorithm_t alg,
    psa_key_derivation_step_t before, psa_key_derivation_step_t after)
{
    const psa_key_derivation_step_t steps[] = {
        before, PSA_KEY_DERIVATION_INPUT_SECRET, after
    };
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    uint8_t input[32]; /* HKDF-Expand needs a secret of the hash length */
    /* An AES-128 key for CMAC, as AES-256 may be compiled out */
    const size_t secret_len = (alg == PSA_ALG_SP800_108_COUNTER_CMAC) ? 16 :
        sizeof(input);
    uint8_t out[16];
    size_t i;
    psa_status_t status;

    memset(input, 0x3C, sizeof(input));
    status = psa_key_derivation_setup(&op, alg);
    for (i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
        if (status == PSA_SUCCESS && steps[i] != 0) {
            status = psa_key_derivation_input_bytes(&op, steps[i], input,
                steps[i] == PSA_KEY_DERIVATION_INPUT_SECRET ? secret_len :
                sizeof(input));
        }
    }
    if (status == PSA_SUCCESS) {
        status = psa_key_derivation_output_bytes(&op, out, sizeof(out));
    }
    (void)psa_key_derivation_abort(&op);
    return status;
}

static psa_status_t run_pbkdf2(psa_algorithm_t alg)
{
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    uint8_t salt[8];
    uint8_t password[8];
    uint8_t out[16];
    psa_status_t status;

    memset(salt, 0x2B, sizeof(salt));
    memset(password, 0x6D, sizeof(password));
    status = psa_key_derivation_setup(&op, alg);
    if (status == PSA_SUCCESS) {
        status = psa_key_derivation_input_integer(&op,
            PSA_KEY_DERIVATION_INPUT_COST, 2);
    }
    if (status == PSA_SUCCESS) {
        status = psa_key_derivation_input_bytes(&op,
            PSA_KEY_DERIVATION_INPUT_SALT, salt, sizeof(salt));
    }
    if (status == PSA_SUCCESS) {
        status = psa_key_derivation_input_bytes(&op,
            PSA_KEY_DERIVATION_INPUT_PASSWORD, password, sizeof(password));
    }
    if (status == PSA_SUCCESS) {
        status = psa_key_derivation_output_bytes(&op, out, sizeof(out));
    }
    (void)psa_key_derivation_abort(&op);
    return status;
}

static psa_status_t run_case(const struct want_case* c)
{
    psa_key_attributes_t attr = psa_key_attributes_init();
    psa_key_id_t key = PSA_KEY_ID_NULL;
    psa_status_t status;

    if (PSA_ALG_IS_PBKDF2_HMAC(c->alg) ||
            c->alg == PSA_ALG_PBKDF2_AES_CMAC_PRF_128) {
        return run_pbkdf2(c->alg);
    }
    if (PSA_ALG_IS_HKDF_EXTRACT(c->alg)) {
        return run_kdf(c->alg, PSA_KEY_DERIVATION_INPUT_SALT, 0);
    }
    if (PSA_ALG_IS_ANY_HKDF(c->alg)) {
        return run_kdf(c->alg, 0, PSA_KEY_DERIVATION_INPUT_INFO);
    }
    if (PSA_ALG_IS_TLS12_PRF(c->alg)) {
        return run_kdf(c->alg, PSA_KEY_DERIVATION_INPUT_SEED,
            PSA_KEY_DERIVATION_INPUT_LABEL);
    }
    if (PSA_ALG_IS_TLS12_PSK_TO_MS(c->alg)) {
        return run_kdf(c->alg, PSA_KEY_DERIVATION_INPUT_SEED,
            PSA_KEY_DERIVATION_INPUT_LABEL);
    }
    if (PSA_ALG_IS_KEY_DERIVATION(c->alg)) {
        return run_kdf(c->alg, 0, PSA_KEY_DERIVATION_INPUT_LABEL);
    }
    psa_set_key_type(&attr, c->type);
    psa_set_key_bits(&attr, c->bits);
    psa_set_key_algorithm(&attr, c->alg);
    if (PSA_ALG_IS_KEY_AGREEMENT(c->alg)) {
        psa_set_key_usage_flags(&attr,
            PSA_KEY_USAGE_DERIVE | PSA_KEY_USAGE_EXPORT);
    }
    else if (PSA_ALG_IS_AEAD(c->alg) || PSA_ALG_IS_CIPHER(c->alg)) {
        psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT);
    }
    else if (PSA_ALG_IS_MAC(c->alg)) {
        psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
    }
    else if (PSA_ALG_IS_SIGN(c->alg)) {
        psa_set_key_usage_flags(&attr,
            PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE |
            PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH |
            PSA_KEY_USAGE_EXPORT);
    }
    else {
        psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_EXPORT);
    }

    if (PSA_KEY_TYPE_IS_SLH_DSA_PUBLIC_KEY(c->type)) {
        const uint8_t public_key[32] = {0};

        status = psa_import_key(&attr, public_key, sizeof(public_key), &key);
        if (status == PSA_SUCCESS) {
            status = run_export(key);
            (void)psa_destroy_key(key);
        }
        return status;
    }

    status = psa_generate_key(&attr, &key);
    if (status == PSA_SUCCESS) {
        if (PSA_ALG_IS_KEY_AGREEMENT(c->alg)) {
            status = run_ecdh(key);
        }
        else if (PSA_ALG_IS_AEAD(c->alg)) {
            status = run_aead(key, c->type, c->alg);
        }
        else if (PSA_ALG_IS_CIPHER(c->alg)) {
            status = run_cipher(key, c->alg);
        }
        else if (PSA_ALG_IS_MAC(c->alg)) {
            status = run_mac(key, c->alg);
        }
        else if (PSA_ALG_IS_SIGN(c->alg)) {
            status = run_sign(key, c->alg);
        }
        else {
            status = run_export(key);
        }
        (void)psa_destroy_key(key);
    }
    return status;
}

static void check_case(const struct want_case* c)
{
    psa_status_t status = run_case(c);
    int supported = (status == PSA_SUCCESS);

    /* Without its PSA_WANT_ macros, a case may fail with any error */
    if (status != PSA_SUCCESS && status != PSA_ERROR_NOT_SUPPORTED &&
            c->want != 0) {
        printf("FAIL %s: status %d\n", c->name, (int)status);
        failures++;
    }
    else if (c->want != NOT_CHECKED && supported != c->want) {
        printf("FAIL %s: supported %d, PSA_WANT_ macros %d\n", c->name,
            supported, c->want);
        failures++;
    }
    else if (c->feature != NOT_CHECKED && supported != c->feature) {
        printf("FAIL %s: supported %d, MBEDTLS_*_C macros %d\n", c->name,
            supported, c->feature);
        failures++;
    }
    else {
        printf("ok %s: supported %d\n", c->name, supported);
    }
}

/* A P-256 private key, SEC1 without the public key, as DER and PEM */
static const unsigned char ecKeyDer[] = {
    0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20, 0x45, 0xb6, 0x69, 0x02, 0x73,
    0x9c, 0x6c, 0x85, 0xa1, 0x38, 0x5b, 0x72, 0xe8, 0xe8, 0xc7, 0xac, 0xc4,
    0x03, 0x8d, 0x53, 0x35, 0x04, 0xfa, 0x6c, 0x28, 0xdc, 0x34, 0x8d, 0xe1,
    0xa8, 0x09, 0x8c, 0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x03, 0x01, 0x07
};
static const char ecKeyPem[] =
    "-----BEGIN EC PRIVATE KEY-----\n"
    "MDECAQEEIEW2aQJznGyFoThbcujox6zEA41TNQT6bCjcNI3hqAmMoAoGCCqGSM49\n"
    "AwEH\n"
    "-----END EC PRIVATE KEY-----\n";

static void check_pk_parse(const char* name, const unsigned char* key,
    size_t len, int expected)
{
    mbedtls_pk_context pk;
    int ret;

    if (expected == NOT_CHECKED) {
        return;
    }
    mbedtls_pk_init(&pk);
    ret = mbedtls_pk_parse_key(&pk, key, len, NULL, 0);
    mbedtls_pk_free(&pk);
    if (ret != expected) {
        printf("FAIL %s: ret %d, expected %d\n", name, ret, expected);
        failures++;
    }
    else {
        printf("ok %s: ret %d\n", name, ret);
    }
}

/* An RSA-512 SubjectPublicKeyInfo, with the PKCS #1 key at RSA_PKCS1_IDX */
#define RSA_PKCS1_IDX 20
static const unsigned char rsaSpki[] = {
    0x30, 0x5c, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
    0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x4b, 0x00, 0x30, 0x48, 0x02, 0x41,
    0x00, 0xaa, 0x2a, 0x2f, 0x36, 0xd2, 0xd0, 0xa1, 0x77, 0x17, 0x34, 0x3e,
    0x61, 0x9c, 0x08, 0x1b, 0x87, 0x7e, 0x6f, 0xd5, 0x61, 0x1f, 0xec, 0x44,
    0xc3, 0x39, 0xaa, 0x88, 0x02, 0xc3, 0x19, 0x2a, 0x0e, 0xbe, 0xf7, 0x68,
    0x43, 0x12, 0x58, 0x16, 0x58, 0xe7, 0xf0, 0xa2, 0xa6, 0xd9, 0xd4, 0x65,
    0x2d, 0xee, 0x4d, 0x50, 0xb3, 0x13, 0x87, 0xf4, 0x86, 0x97, 0x31, 0xf6,
    0xe2, 0xdc, 0x7a, 0xd3, 0x3b, 0x02, 0x03, 0x01, 0x00, 0x01
};

/* The parse returns err. When that is 0, the key is rsaSpki. */
static void check_rsa_public(mbedtls_pk_context* pk, const char* name,
    const unsigned char* key, size_t len, int err)
{
    int ret = mbedtls_pk_parse_public_key(pk, key, len);

    if (ret != err || (ret == 0 && (pk->pub_len != sizeof(rsaSpki) ||
            memcmp(pk->pub, rsaSpki, sizeof(rsaSpki)) != 0))) {
        printf("FAIL %s: ret %d, expected %d\n", name, ret, err);
        failures++;
    }
    else {
        printf("ok %s: ret %d\n", name, ret);
    }
    if (ret == 0) {
        mbedtls_pk_free(pk);
    }
}

int main(void)
{
    const psa_key_type_t ecc =
        PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1);
    const psa_key_type_t k1 =
        PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_K1);
    const psa_key_type_t bp =
        PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_BRAINPOOL_P_R1);
    const psa_key_type_t mont =
        PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY);
    const psa_key_type_t ed =
        PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_TWISTED_EDWARDS);
    const psa_algorithm_t ecdsaAlg = PSA_ALG_ECDSA(PSA_ALG_SHA_256);
    const int sha256 = IS_DEFINED(PSA_WANT_ALG_SHA_256);
    const int ecdh = IS_DEFINED(PSA_WANT_ALG_ECDH) &&
        IS_DEFINED(PSA_WANT_KEY_TYPE_ECC_KEY_PAIR_GENERATE);
    const int ecdsa = sha256 && IS_DEFINED(PSA_WANT_ALG_ECDSA) &&
        IS_DEFINED(PSA_WANT_KEY_TYPE_ECC_KEY_PAIR_GENERATE);
    const int ecdsaAny = IS_DEFINED(PSA_WANT_ALG_ECDSA_ANY) &&
        IS_DEFINED(PSA_WANT_KEY_TYPE_ECC_KEY_PAIR_GENERATE);
    const int rsaGen = IS_DEFINED(PSA_WANT_KEY_TYPE_RSA_KEY_PAIR_GENERATE);
    const int eddsa = IS_DEFINED(PSA_WANT_ALG_PURE_EDDSA) &&
        IS_DEFINED(PSA_WANT_KEY_TYPE_ECC_KEY_PAIR_GENERATE);
    const int aes = IS_DEFINED(PSA_WANT_KEY_TYPE_AES);
    const int aesC = IS_DEFINED(MBEDTLS_AES_C);
    const struct want_case cases[] = {
        { "secp256r1 ECDH", ecc, 256, PSA_ALG_ECDH,
            ecdh && IS_DEFINED(PSA_WANT_ECC_SECP_R1_256), NOT_CHECKED },
        { "secp384r1 ECDH", ecc, 384, PSA_ALG_ECDH,
            ecdh && IS_DEFINED(PSA_WANT_ECC_SECP_R1_384), NOT_CHECKED },
        { "secp521r1 ECDH", ecc, 521, PSA_ALG_ECDH,
            ecdh && IS_DEFINED(PSA_WANT_ECC_SECP_R1_521), NOT_CHECKED },
        { "secp256r1 ECDSA", ecc, 256, ecdsaAlg,
            ecdsa && IS_DEFINED(PSA_WANT_ECC_SECP_R1_256), NOT_CHECKED },
        { "secp384r1 ECDSA", ecc, 384, ecdsaAlg,
            ecdsa && IS_DEFINED(PSA_WANT_ECC_SECP_R1_384), NOT_CHECKED },
        { "secp521r1 ECDSA", ecc, 521, ecdsaAlg,
            ecdsa && IS_DEFINED(PSA_WANT_ECC_SECP_R1_521), NOT_CHECKED },
        { "secp256r1 ECDSA any", ecc, 256, PSA_ALG_ECDSA_ANY,
            ecdsaAny && IS_DEFINED(PSA_WANT_ECC_SECP_R1_256), NOT_CHECKED },
        { "secp256k1 ECDH", k1, 256, PSA_ALG_ECDH,
            ecdh && IS_DEFINED(PSA_WANT_ECC_SECP_K1_256), NOT_CHECKED },
        { "brainpoolP256r1 ECDH", bp, 256, PSA_ALG_ECDH,
            ecdh && IS_DEFINED(PSA_WANT_ECC_BRAINPOOL_P_R1_256),
            NOT_CHECKED },
        { "brainpoolP384r1 ECDH", bp, 384, PSA_ALG_ECDH,
            ecdh && IS_DEFINED(PSA_WANT_ECC_BRAINPOOL_P_R1_384),
            NOT_CHECKED },
        { "brainpoolP512r1 ECDH", bp, 512, PSA_ALG_ECDH,
            ecdh && IS_DEFINED(PSA_WANT_ECC_BRAINPOOL_P_R1_512),
            NOT_CHECKED },
        { "X25519", mont, 255, PSA_ALG_ECDH,
            ecdh && IS_DEFINED(PSA_WANT_ECC_MONTGOMERY_255), NOT_CHECKED },
        { "X448", mont, 448, PSA_ALG_ECDH,
            ecdh && IS_DEFINED(PSA_WANT_ECC_MONTGOMERY_448), NOT_CHECKED },
        { "Ed25519", ed, 255, PSA_ALG_PURE_EDDSA,
            eddsa && IS_DEFINED(PSA_WANT_ECC_TWISTED_EDWARDS_255),
            NOT_CHECKED },
        { "Ed448", ed, 448, PSA_ALG_PURE_EDDSA,
            eddsa && IS_DEFINED(PSA_WANT_ECC_TWISTED_EDWARDS_448),
            NOT_CHECKED },
        { "AES-128-GCM", PSA_KEY_TYPE_AES, 128, PSA_ALG_GCM,
            aes && IS_DEFINED(PSA_WANT_ALG_GCM),
            aesC && IS_DEFINED(MBEDTLS_GCM_C) },
        { "AES-128-CCM", PSA_KEY_TYPE_AES, 128, PSA_ALG_CCM,
            aes && IS_DEFINED(PSA_WANT_ALG_CCM),
            aesC && IS_DEFINED(MBEDTLS_CCM_C) },
        { "AES-128 CCM* without a tag", PSA_KEY_TYPE_AES, 128,
            PSA_ALG_CCM_STAR_NO_TAG,
            aes && IS_DEFINED(PSA_WANT_ALG_CCM_STAR_NO_TAG), NOT_CHECKED },
        { "AES-128-CBC without padding", PSA_KEY_TYPE_AES, 128,
            PSA_ALG_CBC_NO_PADDING,
            aes && IS_DEFINED(PSA_WANT_ALG_CBC_NO_PADDING), NOT_CHECKED },
        { "AES-128-CBC PKCS#7", PSA_KEY_TYPE_AES, 128, PSA_ALG_CBC_PKCS7,
            aes && IS_DEFINED(PSA_WANT_ALG_CBC_PKCS7), NOT_CHECKED },
        /* 3DES has no PSA_WANT_* macro, so only the status is checked */
        { "3DES-CBC without padding", PSA_KEY_TYPE_DES, 192,
            PSA_ALG_CBC_NO_PADDING, NOT_CHECKED, NOT_CHECKED },
        { "HKDF-SHA-256", 0, 0, PSA_ALG_HKDF(PSA_ALG_SHA_256),
            sha256 && IS_DEFINED(PSA_WANT_ALG_HKDF), NOT_CHECKED },
        { "HKDF-Extract-SHA-256", 0, 0, PSA_ALG_HKDF_EXTRACT(PSA_ALG_SHA_256),
            sha256 && IS_DEFINED(PSA_WANT_ALG_HKDF_EXTRACT), NOT_CHECKED },
        { "HKDF-Expand-SHA-256", 0, 0, PSA_ALG_HKDF_EXPAND(PSA_ALG_SHA_256),
            sha256 && IS_DEFINED(PSA_WANT_ALG_HKDF_EXPAND), NOT_CHECKED },
        { "TLS 1.2 PRF SHA-256", 0, 0, PSA_ALG_TLS12_PRF(PSA_ALG_SHA_256),
            sha256 && IS_DEFINED(PSA_WANT_ALG_TLS12_PRF), NOT_CHECKED },
        { "TLS 1.2 PSK to MS SHA-256", 0, 0,
            PSA_ALG_TLS12_PSK_TO_MS(PSA_ALG_SHA_256),
            sha256 && IS_DEFINED(PSA_WANT_ALG_TLS12_PSK_TO_MS), NOT_CHECKED },
        { "PBKDF2-HMAC-SHA-256", 0, 0, PSA_ALG_PBKDF2_HMAC(PSA_ALG_SHA_256),
            sha256 && IS_DEFINED(PSA_WANT_ALG_PBKDF2_HMAC), NOT_CHECKED },
        { "PBKDF2-AES-CMAC-PRF-128", 0, 0, PSA_ALG_PBKDF2_AES_CMAC_PRF_128,
            IS_DEFINED(PSA_WANT_ALG_PBKDF2_AES_CMAC_PRF_128), NOT_CHECKED },
        { "SP800-108 counter HMAC-SHA-256", 0, 0,
            PSA_ALG_SP800_108_COUNTER_HMAC(PSA_ALG_SHA_256),
            sha256 && IS_DEFINED(PSA_WANT_ALG_SP800_108_COUNTER_HMAC),
            NOT_CHECKED },
        { "SP800-108 counter CMAC", 0, 0, PSA_ALG_SP800_108_COUNTER_CMAC,
            IS_DEFINED(PSA_WANT_ALG_SP800_108_COUNTER_CMAC), NOT_CHECKED },
        { "ChaCha20-Poly1305", PSA_KEY_TYPE_CHACHA20, 256,
            PSA_ALG_CHACHA20_POLY1305,
            IS_DEFINED(PSA_WANT_KEY_TYPE_CHACHA20) &&
                IS_DEFINED(PSA_WANT_ALG_CHACHA20_POLY1305),
            IS_DEFINED(MBEDTLS_CHACHAPOLY_C) },
        { "HMAC-SHA-256", PSA_KEY_TYPE_HMAC, 256,
            PSA_ALG_HMAC(PSA_ALG_SHA_256),
            sha256 && IS_DEFINED(PSA_WANT_KEY_TYPE_HMAC) &&
                IS_DEFINED(PSA_WANT_ALG_HMAC), NOT_CHECKED },
        { "ML-KEM-1024 export", PSA_KEY_TYPE_ML_KEM_KEY_PAIR, 1024,
            PSA_ALG_ML_KEM, FAMILY_WANT(IS_DEFINED(PSA_WANT_KEY_TYPE_ML_KEM)),
            NOT_CHECKED },
        { "ML-DSA-87", PSA_KEY_TYPE_ML_DSA_KEY_PAIR, 256,
            PSA_ALG_ML_DSA, FAMILY_WANT(IS_DEFINED(PSA_WANT_KEY_TYPE_ML_DSA)),
            NOT_CHECKED },
        { "SLH-DSA-SHAKE-128s key pair",
            PSA_KEY_TYPE_SLH_DSA_KEY_PAIR(PSA_SLH_DSA_FAMILY_SHAKE_S), 128,
            PSA_ALG_SLH_DSA, IS_DEFINED(PSA_WANT_KEY_TYPE_SLH_DSA_KEY_PAIR) &&
                IS_DEFINED(PSA_WANT_SLH_DSA_SHAKE_128S), NOT_CHECKED },
        { "SLH-DSA-SHAKE-128s public key",
            PSA_KEY_TYPE_SLH_DSA_PUBLIC_KEY(PSA_SLH_DSA_FAMILY_SHAKE_S), 128,
            PSA_ALG_SLH_DSA, IS_DEFINED(PSA_WANT_KEY_TYPE_SLH_DSA_PUBLIC_KEY) &&
                IS_DEFINED(PSA_WANT_SLH_DSA_SHAKE_128S), NOT_CHECKED },
        { "RSA-2048 PKCS#1 v1.5", PSA_KEY_TYPE_RSA_KEY_PAIR, 2048,
            PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256),
            sha256 && rsaGen && IS_DEFINED(PSA_WANT_ALG_RSA_PKCS1V15_SIGN),
            NOT_CHECKED },
        { "RSA-2048 PKCS#1 v1.5 raw", PSA_KEY_TYPE_RSA_KEY_PAIR, 2048,
            PSA_ALG_RSA_PKCS1V15_SIGN_RAW,
            rsaGen && IS_DEFINED(PSA_WANT_ALG_RSA_PKCS1V15_SIGN_RAW),
            NOT_CHECKED },
        { "RSA-2048 PSS any salt", PSA_KEY_TYPE_RSA_KEY_PAIR, 2048,
            PSA_ALG_RSA_PSS_ANY_SALT(PSA_ALG_SHA_256),
            sha256 && rsaGen && IS_DEFINED(PSA_WANT_ALG_RSA_PSS_ANY_SALT),
            NOT_CHECKED },
    };
    mbedtls_pk_context pk;
    size_t i;
    psa_status_t status;

    status = psa_crypto_init();
    if (status != PSA_SUCCESS) {
        printf("FAIL psa_crypto_init status %d\n", (int)status);
        return 1;
    }

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_case(&cases[i]);
    }
    if (IS_DEFINED(PSA_WANT_ECC_SECP_R1_256)) {
        check_pk_parse("P-256 DER key", ecKeyDer, sizeof(ecKeyDer), 0);
        check_pk_parse("P-256 PEM key", (const unsigned char*)ecKeyPem,
            sizeof(ecKeyPem),
            IS_DEFINED(MBEDTLS_PEM_PARSE_C) ? 0 : PEM_KEY_RET);
    }
    if (IS_DEFINED(PSA_WANT_KEY_TYPE_RSA_PUBLIC_KEY)) {
        mbedtls_pk_init(&pk);
        check_rsa_public(&pk, "RSA PKCS #1 public key",
            rsaSpki + RSA_PKCS1_IDX, sizeof(rsaSpki) - RSA_PKCS1_IDX,
            RSA_PKCS1_RET);
        check_rsa_public(&pk, "RSA SubjectPublicKeyInfo in the same context",
            rsaSpki, sizeof(rsaSpki), 0);
        mbedtls_pk_free(&pk);
    }

    mbedtls_psa_crypto_free();

    if (failures != 0) {
        printf("PSA_WANT surface test: FAIL (%d)\n", failures);
        return 1;
    }
    printf("PSA_WANT surface test: OK\n");
    return 0;
}
