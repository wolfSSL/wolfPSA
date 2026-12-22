/* pk_test.c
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

/* Key parsing and writing through the TF-PSA-Crypto 1.x API. The cases of
 * mbedtls_pk_parse_keyfile and mbedtls_pk_parse_public_keyfile come from
 * TF-PSA-Crypto's tests/suites/test_suite_pkparse.data, and the writing cases
 * from test_suite_pkwrite.data. Run from framework/data_files in an Mbed TLS
 * checkout. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <psa/crypto.h>
#include <mbedtls/pk.h>
#if defined(MBEDTLS_X509_CRT_PARSE_C)
#include <mbedtls/x509_crt.h>
#endif /* MBEDTLS_X509_CRT_PARSE_C */
#include <wolfssl/wolfcrypt/settings.h>
#ifdef WOLFSSL_HAVE_MLDSA
#include <wolfssl/wolfcrypt/wc_mldsa.h>
#endif /* WOLFSSL_HAVE_MLDSA */

#define INVALID MBEDTLS_ERR_PK_KEY_INVALID_FORMAT
#define UNAVAILABLE MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE
#define MISMATCH MBEDTLS_ERR_PK_TYPE_MISMATCH
#define PWD "PolarSSLTest"
#define BAD_PWD "PolarSSLTes"
#define NO_CURVE MBEDTLS_ERR_PK_UNKNOWN_NAMED_CURVE
#define EC_KEY "ec_256_prv.pem"
#define EC_PK8 "ec_prv.pk8param"
#define RSA_PUB "rsa_pkcs8_2048_public.der"
#define EC_PUB "ec_256_pub.der"
#define X25519_PUB "ec_x25519_pub.der"
#define ECDH_HKDF \
    PSA_ALG_KEY_AGREEMENT(PSA_ALG_ECDH, PSA_ALG_HKDF(PSA_ALG_SHA_256))
#define CERT(name) WOLFSSL_CERTS_DIR "/" name
#define MLDSA(name) CERT("mldsa/" name)
#define MLDSA_PUB MLDSA("mldsa44_pub-spki.der")
#if defined(WOLFSSL_HAVE_MLDSA) && !defined(WOLFSSL_MLDSA_NO_ASN1)
    #define TEST_MLDSA
#endif /* WOLFSSL_HAVE_MLDSA && !WOLFSSL_MLDSA_NO_ASN1 */
/* ret and bits of an ML-DSA key, INVALID for a level wolfCrypt does not have */
#ifndef WOLFSSL_NO_ML_DSA_44
    #define MLDSA_44 0, 128
#else
    #define MLDSA_44 INVALID, 0
#endif /* !WOLFSSL_NO_ML_DSA_44 */
#ifndef WOLFSSL_NO_ML_DSA_65
    #define MLDSA_65 0, 192
#else
    #define MLDSA_65 INVALID, 0
#endif /* !WOLFSSL_NO_ML_DSA_65 */
#ifndef WOLFSSL_NO_ML_DSA_87
    #define MLDSA_87 0, 256
#else
    #define MLDSA_87 INVALID, 0
#endif /* !WOLFSSL_NO_ML_DSA_87 */
/* wolfCrypt reads an ML-DSA seed with its template parser only */
#ifdef WOLFSSL_ASN_TEMPLATE
    #define SEED(key) key
#else
    #define SEED(key) INVALID, 0
#endif /* WOLFSSL_ASN_TEMPLATE */

typedef struct {
    const char* file;
    int ret;
    size_t bits;
} ParseCase;

static const ParseCase keyCases[] = {
    { "ec_256_prv.pem", 0, 256 },
    { "ec_256_prv.der", 0, 256 },
    { "ec_256_prv.pk8.pem", 0, 256 },
    { "ec_256_prv.pk8.der", 0, 256 },
    { "ec_384_prv.pem", 0, 384 },
    { "ec_521_prv.pem", 0, 521 },
    { "ec_prv.pk8nopub.pem", 0, 256 },
    { "ec_prv.pk8nopubparam.pem", 0, 256 },
    { "ec_prv.pk8param.pem", 0, 256 },
    { "format_gen.key", 0, 1024 },
    { "rsa_pkcs1_768_clear.der", 0, 768 },
    { "rsa_pkcs1_776_clear.der", 0, 776 },
    /* Not a multiple of 8 bits. Mbed TLS: INVALID */
    { "rsa_pkcs1_769_clear.der", 0, 769 },
    /* Compressed public key. Mbed TLS: 0 */
    { "ec_256_prv.comp.pem", INVALID, 0 },
    { "rsa_pkcs8_pbes2_pbkdf2_1024_aes128cbc.pem",
        MBEDTLS_ERR_PK_PASSWORD_REQUIRED, 0 },
    { "rsa_pkcs8_pbes2_pbkdf2_1024_aes128cbc.der", INVALID, 0 },
    /* Not in Mbed TLS's cases */
    { "ec_224_prv.pem", NO_CURVE, 0 },
    { "server2.key", 0, 2048 },
    { "server5.crt", INVALID, 0 },
#ifdef TEST_MLDSA
    /* PKCS #8 with the seed, the expanded key or both */
    { MLDSA("mldsa44_seed-only.der"), SEED(MLDSA_44) },
    { MLDSA("mldsa44_priv-only.der"), MLDSA_44 },
    { MLDSA("mldsa44_seed-priv.der"), SEED(MLDSA_44) },
    { MLDSA("mldsa65_seed-only.der"), SEED(MLDSA_65) },
    { MLDSA("mldsa65_priv-only.der"), MLDSA_65 },
    { MLDSA("mldsa65_seed-priv.der"), SEED(MLDSA_65) },
    { MLDSA("mldsa87_seed-only.der"), SEED(MLDSA_87) },
    { MLDSA("mldsa87_priv-only.der"), MLDSA_87 },
    { MLDSA("mldsa87_seed-priv.der"), SEED(MLDSA_87) },
    { MLDSA("mldsa65-key.pem"), SEED(MLDSA_65) },
    /* liboqs's form: the expanded key, then the public key */
    { MLDSA("mldsa44_oqskeypair.der"), MLDSA_44 },
    /* The seed or the expanded key bare in the OCTET STRING */
    { MLDSA("mldsa44_bare-seed.der"), INVALID, 0 },
    { MLDSA("mldsa44_bare-priv.der"), INVALID, 0 },
    { MLDSA("mldsa44_pub-spki.der"), INVALID, 0 },
#endif /* TEST_MLDSA */
    { "missing.key", MBEDTLS_ERR_PK_FILE_IO_ERROR, 0 }
};

#if defined(MBEDTLS_PKCS5_C)
/* With the password PWD */
static const ParseCase pwdCases[] = {
    { "rsa_pkcs8_pbes2_pbkdf2_1024_aes128cbc.pem", 0, 1024 },
    { "rsa_pkcs8_pbes2_pbkdf2_1024_aes128cbc.der", 0, 1024 },
    { "rsa_pkcs8_pbes2_pbkdf2_2048_aes128cbc_sha256.pem", 0, 2048 },
    { "rsa_pkcs8_pbes2_pbkdf2_4096_aes256cbc.der", 0, 4096 },
    /* wolfCrypt has no AES-192 for keys, and takes PRFs other than
     * HMAC-SHA256 as HMAC-SHA1. Mbed TLS: 0 */
    { "rsa_pkcs8_pbes2_pbkdf2_1024_aes192cbc.pem", UNAVAILABLE, 0 },
    { "rsa_pkcs8_pbes2_pbkdf2_1024_aes128cbc_sha384.pem",
        MBEDTLS_ERR_PK_PASSWORD_MISMATCH, 0 },
    /* Traditional encrypted PEM is not supported. Mbed TLS: 0 */
    { "test-ca.key", UNAVAILABLE, 0 },
    { "server5.key.enc", UNAVAILABLE, 0 },
    /* DES and PKCS #12, from Mbed TLS 3.6's cases */
    { "rsa_pkcs8_pbes2_pbkdf2_1024_3des_sha256.pem", 0, 1024 },
    { "rsa_pkcs8_pbes2_pbkdf2_2048_des.der", 0, 2048 },
    { "rsa_pkcs8_pbe_sha1_1024_3des.pem", 0, 1024 },
    /* Not an EncryptedPrivateKeyInfo */
    { "server5.crt.der", INVALID, 0 },
    { "ec_256_pub.der", INVALID, 0 }
};

/* With the password BAD_PWD */
static const ParseCase badPwdCases[] = {
    { "rsa_pkcs8_pbes2_pbkdf2_1024_aes128cbc.pem",
        MBEDTLS_ERR_PK_PASSWORD_MISMATCH, 0 },
    { "rsa_pkcs8_pbes2_pbkdf2_1024_aes128cbc.der",
        MBEDTLS_ERR_PK_PASSWORD_MISMATCH, 0 }
};
#endif /* MBEDTLS_PKCS5_C */

static const ParseCase publicCases[] = {
    { "rsa_pkcs8_2048_public.pem", 0, 2048 },
    { "rsa_pkcs8_2048_public.der", 0, 2048 },
    { "rsa_pkcs1_2048_public.pem", 0, 2048 },
    { "rsa_pkcs1_2048_public.der", 0, 2048 },
    { "ec_256_pub.pem", 0, 256 },
    { "ec_256_pub.der", 0, 256 },
    { "ec_384_pub.pem", 0, 384 },
    { "ec_521_pub.pem", 0, 521 },
    { "ec_x25519_pub.der", 0, 255 },
    { "ec_x448_pub.der", 0, 448 },
    { "ec_x25519_pub.pem", 0, 255 },
    { "ec_x448_pub.pem", 0, 448 },
    /* Compressed public keys. Mbed TLS: 0 */
    { "ec_256_pub.comp.pem", INVALID, 0 },
    { "ec_384_pub.comp.pem", INVALID, 0 },
    { "ec_521_pub.comp.pem", INVALID, 0 },
    /* Brainpool curves are not in the build. Mbed TLS: 0 */
    { "ec_bp256_pub.pem", INVALID, 0 },
    { "ec_bp256_pub.comp.pem", INVALID, 0 },
    { "ec_bp384_pub.pem", INVALID, 0 },
    { "ec_bp384_pub.comp.pem", INVALID, 0 },
    { "ec_bp512_pub.pem", INVALID, 0 },
    { "ec_bp512_pub.comp.pem", INVALID, 0 },
    /* Not in Mbed TLS's cases */
    { "rsa4096_pub.pem", 0, 4096 },
    { "ec_224_pub.pem", NO_CURVE, 0 },
    { "ec_256_prv.pem", INVALID, 0 },
    { "server5.crt", INVALID, 0 },
#ifdef TEST_MLDSA
    { MLDSA("mldsa44_pub-spki.der"), MLDSA_44 },
    { MLDSA("mldsa65_pub-spki.der"), MLDSA_65 },
    { MLDSA("mldsa87_pub-spki.der"), MLDSA_87 },
    /* Without SubjectPublicKeyInfo */
    { MLDSA("bench_mldsa_44_pubkey.der"), INVALID, 0 },
    /* A private key */
    { MLDSA("mldsa44_seed-priv.der"), INVALID, 0 },
#endif /* TEST_MLDSA */
    { "missing.pem", MBEDTLS_ERR_PK_FILE_IO_ERROR, 0 }
};

/* What TF-PSA-Crypto allows a public key: verify, encrypt and ECDH */
static const struct {
    const char* file;
    psa_algorithm_t alg;
    psa_key_usage_t usage;
    int can;
} canDoCases[] = {
    { RSA_PUB, PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256),
        PSA_KEY_USAGE_VERIFY_HASH, 1 },
    { RSA_PUB, PSA_ALG_RSA_PSS_ANY_SALT(PSA_ALG_SHA_384),
        PSA_KEY_USAGE_VERIFY_HASH, 1 },
    { RSA_PUB, PSA_ALG_RSA_OAEP(PSA_ALG_SHA_256), PSA_KEY_USAGE_ENCRYPT, 1 },
    { RSA_PUB, PSA_ALG_RSA_PKCS1V15_CRYPT, PSA_KEY_USAGE_ENCRYPT, 1 },
    { RSA_PUB, PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256),
        PSA_KEY_USAGE_SIGN_HASH, 0 },
    { RSA_PUB, PSA_ALG_RSA_OAEP(PSA_ALG_SHA_256), PSA_KEY_USAGE_DECRYPT, 0 },
    { RSA_PUB, PSA_ALG_RSA_OAEP(PSA_ALG_SHA_256),
        PSA_KEY_USAGE_VERIFY_HASH, 0 },
    { EC_PUB, PSA_ALG_ECDSA(PSA_ALG_SHA_256), PSA_KEY_USAGE_VERIFY_HASH, 1 },
    { EC_PUB, PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_SHA_384),
        PSA_KEY_USAGE_VERIFY_HASH, 1 },
    { EC_PUB, PSA_ALG_ECDH, PSA_KEY_USAGE_DERIVE_PUBLIC, 1 },
    { EC_PUB, ECDH_HKDF, PSA_KEY_USAGE_DERIVE_PUBLIC, 1 },
    { EC_PUB, PSA_ALG_ECDSA(PSA_ALG_SHA_256), PSA_KEY_USAGE_SIGN_HASH, 0 },
    { EC_PUB, PSA_ALG_ECDH, PSA_KEY_USAGE_DERIVE, 0 },
    { X25519_PUB, PSA_ALG_ECDH, PSA_KEY_USAGE_DERIVE_PUBLIC, 1 },
    { X25519_PUB, PSA_ALG_ECDSA(PSA_ALG_SHA_256),
        PSA_KEY_USAGE_VERIFY_HASH, 0 }
};

typedef int (*ParseFile)(mbedtls_pk_context* pk, const char* file,
    const char* pwd);

static int fails;

static void Check(int ok, const char* name)
{
    printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok) {
        fails++;
    }
}

static int ParsePublicKeyFile(mbedtls_pk_context* pk, const char* file,
    const char* pwd)
{
    (void)pwd;
    return mbedtls_pk_parse_public_keyfile(pk, file);
}

static int ParseKey(mbedtls_pk_context* pk, const char* file, int pub)
{
    return pub ? mbedtls_pk_parse_public_keyfile(pk, file) :
        mbedtls_pk_parse_keyfile(pk, file, NULL);
}

static void Parse(const ParseCase* cases, size_t count, ParseFile parse,
    const char* label, const char* pwd)
{
    mbedtls_pk_context pk;
    size_t bits;
    size_t i;
    int ret;

    for (i = 0; i < count; i++) {
        mbedtls_pk_init(&pk);
        ret = parse(&pk, cases[i].file, pwd);
        bits = mbedtls_pk_get_bitlen(&pk);
        if (ret == cases[i].ret && bits == cases[i].bits) {
            printf("PASS: %s %s %s\n", label, cases[i].file,
                (pwd == NULL) ? "" : pwd);
        }
        else {
            printf("FAIL: %s %s %s: returned %d, %u bits, expected %d, "
                "%u bits\n", label, cases[i].file, (pwd == NULL) ? "" : pwd,
                ret, (unsigned)bits, cases[i].ret, (unsigned)cases[i].bits);
            fails++;
        }
        mbedtls_pk_free(&pk);
    }
}

static void CanDo(void)
{
    mbedtls_pk_context pk;
    char name[32];
    size_t i;

    for (i = 0; i < sizeof(canDoCases) / sizeof(canDoCases[0]); i++) {
        (void)snprintf(name, sizeof(name), "can_do_psa case %u",
            (unsigned)i);
        mbedtls_pk_init(&pk);
        Check(mbedtls_pk_parse_public_keyfile(&pk, canDoCases[i].file) == 0 &&
            mbedtls_pk_can_do_psa(&pk, canDoCases[i].alg,
                canDoCases[i].usage) == canDoCases[i].can, name);
        mbedtls_pk_free(&pk);
    }
    mbedtls_pk_init(&pk);
    Check(mbedtls_pk_parse_keyfile(&pk, EC_KEY, NULL) == 0 &&
        mbedtls_pk_can_do_psa(&pk, ECDH_HKDF,
            PSA_KEY_USAGE_DERIVE_PUBLIC) == 0,
        "can_do_psa private key, ECDH with a KDF");
    mbedtls_pk_free(&pk);
}

/* The PSA key type of each kind of key */
static void KeyType(void)
{
    static const struct {
        const char* file;
        int pub;
        psa_key_type_t type;
    } cases[] = {
        { "server2.key", 0, PSA_KEY_TYPE_RSA_KEY_PAIR },
        { RSA_PUB, 1, PSA_KEY_TYPE_RSA_PUBLIC_KEY },
        { EC_KEY, 0, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1) },
        { EC_PUB, 1, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1) },
        { X25519_PUB, 1,
            PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_MONTGOMERY) },
        { "ec_x448_pub.der", 1,
            PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_MONTGOMERY) },
#if defined(TEST_MLDSA) && !defined(WOLFSSL_NO_ML_DSA_87)
        /* As many bits as P-256 */
        { MLDSA("mldsa87_priv-only.der"), 0, PSA_KEY_TYPE_ML_DSA_KEY_PAIR },
        { MLDSA("mldsa87_pub-spki.der"), 1, PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY },
#endif /* TEST_MLDSA && !WOLFSSL_NO_ML_DSA_87 */
        { "ec_224_prv.pem", 0, PSA_KEY_TYPE_NONE }
    };
    mbedtls_pk_context pk;
    char name[256];
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        (void)snprintf(name, sizeof(name), "get_key_type %s", cases[i].file);
        mbedtls_pk_init(&pk);
        (void)ParseKey(&pk, cases[i].file, cases[i].pub);
        Check(mbedtls_pk_get_key_type(&pk) == cases[i].type, name);
        mbedtls_pk_free(&pk);
    }
}

/* As TF-PSA-Crypto's test_suite_pk.data: pub is prv's public key, or not */
static void CheckPair(void)
{
    static const struct {
        const char* pub;
        const char* prv;
        int ret;
    } cases[] = {
        { "ec_256_pub.pem", "ec_256_prv.pem", 0 },
        { "ec_256_pub.pem", "server5.key", MISMATCH },
        { "ec_256_pub.pem", "server1.key", MISMATCH },
        { "ec_521_pub.pem", "ec_521_prv.pem", 0 },
        { "ec_521_pub.pem", "ec_256_prv.pem", MISMATCH },
        { "ec_256_pub.pem", "ec_521_prv.pem", MISMATCH },
        { "rsa4096_pub.pem", "server1.key", MISMATCH },
        { "server1.pubkey", "rsa4096_prv.pem", MISMATCH },
#if defined(MBEDTLS_PK_WRITE_C)
        /* RSA keys of one size are compared as written */
        { "server1.pubkey", "server1.key", 0 },
        { "server1.pubkey", "server2.key", MISMATCH },
        { "rsa4096_pub.pem", "rsa4096_prv.pem", 0 },
        { "rsa_pkcs1_2048_public.der", "server1.key", MISMATCH },
#else
        { "server1.pubkey", "server1.key", UNAVAILABLE },
#endif /* MBEDTLS_PK_WRITE_C */
        /* Not in TF-PSA-Crypto's cases */
        { CERT("ecc-keyPub.der"), CERT("ecc-keyPkcs8.der"), 0 },
        { CERT("ecc-keyPub.der"), CERT("ecc-privkey.der"), 0 },
        { X25519_PUB, "ec_256_prv.pem", MISMATCH },
#if defined(TEST_MLDSA) && defined(WOLFSSL_MLDSA_CHECK_KEY) && \
    !defined(WOLFSSL_NO_ML_DSA_44) && !defined(WOLFSSL_NO_ML_DSA_87)
        { MLDSA_PUB, MLDSA("mldsa44_priv-only.der"), 0 },
        /* With another public key after the private key */
        { MLDSA_PUB, MLDSA("mldsa44_oqskeypair.der"), MISMATCH },
        { MLDSA_PUB, MLDSA("mldsa44-key.der"), MISMATCH },
        { MLDSA("mldsa87_pub-spki.der"), MLDSA("mldsa44_priv-only.der"),
            MISMATCH },
        { "ec_256_pub.pem", MLDSA("mldsa87_priv-only.der"), MISMATCH }
#endif /* TEST_MLDSA && WOLFSSL_MLDSA_CHECK_KEY && ML-DSA-44 and 87 */
    };
    mbedtls_pk_context pub;
    mbedtls_pk_context prv;
    mbedtls_pk_context empty;
    char name[256];
    size_t i;

    mbedtls_pk_init(&empty);
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        (void)snprintf(name, sizeof(name), "check_pair %s %s", cases[i].pub,
            cases[i].prv);
        mbedtls_pk_init(&pub);
        mbedtls_pk_init(&prv);
        Check(ParseKey(&pub, cases[i].pub, 1) == 0 &&
            ParseKey(&prv, cases[i].prv, 0) == 0 &&
            mbedtls_pk_check_pair(&pub, &prv) == cases[i].ret &&
            mbedtls_pk_check_pair(&pub, &empty) ==
                PSA_ERROR_INVALID_ARGUMENT &&
            mbedtls_pk_check_pair(&empty, &prv) ==
                PSA_ERROR_INVALID_ARGUMENT &&
            mbedtls_pk_check_pair(NULL, &prv) ==
                PSA_ERROR_INVALID_ARGUMENT &&
            mbedtls_pk_check_pair(&pub, &pub) == MISMATCH &&
            mbedtls_pk_check_pair(&prv, &prv) == MISMATCH &&
            mbedtls_pk_check_pair(&prv, &pub) == MISMATCH, name);
        mbedtls_pk_free(&pub);
        mbedtls_pk_free(&prv);
    }
}

/* The file in buf, with room for a byte after it */
static size_t ReadFile(const char* file, unsigned char* buf, size_t size)
{
    FILE* f;
    size_t len = 0;

    f = fopen(file, "rb");
    if (f != NULL) {
        len = fread(buf, 1, size - 1, f);
        (void)fclose(f);
    }
    return len;
}

/* A private key that does not match the public key in its own DER */
static void CheckPairEccPoint(void)
{
    unsigned char der[256];
    size_t len = ReadFile("ec_256_prv.der", der, sizeof(der));
    mbedtls_pk_context pub;
    mbedtls_pk_context prv;

    mbedtls_pk_init(&pub);
    mbedtls_pk_init(&prv);
    der[7] ^= 1; /* The first byte of the private key */
    Check(len > 0 && mbedtls_pk_parse_public_keyfile(&pub, EC_PUB) == 0 &&
        mbedtls_pk_parse_key(&prv, der, len, NULL, 0) == 0 &&
        mbedtls_pk_check_pair(&pub, &prv) == MISMATCH,
        "check_pair EC key with another public key");
    mbedtls_pk_free(&pub);
    mbedtls_pk_free(&prv);
}

#if defined(TEST_MLDSA) && !defined(WOLFSSL_NO_ML_DSA_44)
/* ML-DSA keys are not used through PSA, and private keys are not written */
static void MlDsaUnused(void)
{
    mbedtls_pk_context pk;
#if defined(MBEDTLS_PK_WRITE_C)
    unsigned char buf[4096];
#endif /* MBEDTLS_PK_WRITE_C */

    mbedtls_pk_init(&pk);
    Check(mbedtls_pk_parse_public_keyfile(&pk, MLDSA_PUB) == 0 &&
        mbedtls_pk_can_do_psa(&pk, PSA_ALG_ML_DSA,
            PSA_KEY_USAGE_VERIFY_MESSAGE) == 0 &&
        mbedtls_pk_can_do_psa(&pk, PSA_ALG_ECDSA(PSA_ALG_SHA_256),
            PSA_KEY_USAGE_VERIFY_HASH) == 0, "ML-DSA key not used");
    mbedtls_pk_free(&pk);
#if defined(MBEDTLS_PK_WRITE_C)
    Check(mbedtls_pk_parse_keyfile(&pk, MLDSA("mldsa44_priv-only.der"),
            NULL) == 0 &&
        mbedtls_pk_write_key_der(&pk, buf, sizeof(buf)) ==
            MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE &&
        mbedtls_pk_write_pubkey_der(&pk, buf, sizeof(buf)) ==
            MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE,
        "ML-DSA private key not written");
    mbedtls_pk_free(&pk);
#endif /* MBEDTLS_PK_WRITE_C */
}

/* An ML-DSA SubjectPublicKeyInfo fills the buffer */
static void MlDsaDer(void)
{
    unsigned char spki[2048];
    size_t len = ReadFile(MLDSA_PUB, spki, sizeof(spki));
    mbedtls_pk_context pk;

    mbedtls_pk_init(&pk);
    Check(len > 0 && mbedtls_pk_parse_public_key(&pk, spki, len) == 0,
        "ML-DSA public key DER");
    mbedtls_pk_free(&pk);
    spki[len] = 0;
    Check(len > 0 && mbedtls_pk_parse_public_key(&pk, spki, len + 1) ==
        INVALID, "ML-DSA public key DER and a NUL");
    mbedtls_pk_free(&pk);
    /* The SEQUENCE ends a byte early: the low byte of its length */
    spki[3]--;
    Check(len > 0 && mbedtls_pk_parse_public_key(&pk, spki, len) == INVALID,
        "ML-DSA public key with a short SEQUENCE");
    mbedtls_pk_free(&pk);
}

#if defined(MBEDTLS_PK_WRITE_C) && defined(MBEDTLS_BASE64_C)
/* An ML-DSA public key written as PEM parses back to the same key */
static void MlDsaPem(void)
{
    unsigned char spki[2048];
    unsigned char pem[4096];
    size_t len = ReadFile(MLDSA_PUB, spki, sizeof(spki));
    mbedtls_pk_context pk;
    int ok;

    mbedtls_pk_init(&pk);
    ok = len > 0 && mbedtls_pk_parse_public_key(&pk, spki, len) == 0 &&
        mbedtls_pk_write_pubkey_pem(&pk, pem, sizeof(pem)) == 0;
    mbedtls_pk_free(&pk);
    Check(ok && mbedtls_pk_parse_public_key(&pk, pem,
            strlen((const char*)pem) + 1) == 0 &&
        mbedtls_pk_get_key_type(&pk) == PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY &&
        pk.pub_len == len && memcmp(pk.pub, spki, len) == 0,
        "ML-DSA public key PEM");
    mbedtls_pk_free(&pk);
}
#endif /* MBEDTLS_PK_WRITE_C && MBEDTLS_BASE64_C */
#endif /* TEST_MLDSA && !WOLFSSL_NO_ML_DSA_44 */

/* The context has PKCS #8 DER from PKCS #8 PEM, and SubjectPublicKeyInfo
 * DER, also from PKCS #1 */
static void KeyDer(void)
{
    unsigned char pk8[256];
    unsigned char spki[512];
    unsigned char ec[128];
    size_t pk8Len;
    size_t spkiLen;
    size_t ecLen;
    mbedtls_pk_context pk;

    pk8Len = ReadFile(EC_PK8 ".der", pk8, sizeof(pk8));
    spkiLen = ReadFile(RSA_PUB, spki, sizeof(spki));
    ecLen = ReadFile(EC_PUB, ec, sizeof(ec));

    mbedtls_pk_init(&pk);
    Check(pk8Len > 0 && mbedtls_pk_parse_keyfile(&pk, EC_PK8 ".pem", NULL) ==
        0 && pk.der_len == pk8Len && memcmp(pk.der, pk8, pk8Len) == 0,
        "PKCS #8 private key DER");
    mbedtls_pk_free(&pk);
    Check(spkiLen > 0 && mbedtls_pk_parse_public_keyfile(&pk,
        "rsa_pkcs1_2048_public.der") == 0 && pk.pub_len == spkiLen &&
        memcmp(pk.pub, spki, spkiLen) == 0, "PKCS #1 public key DER");
    mbedtls_pk_free(&pk);
    Check(ecLen > 0 && mbedtls_pk_parse_public_key(&pk, ec, ecLen) == 0 &&
        pk.pub_len == ecLen && memcmp(pk.pub, ec, ecLen) == 0,
        "EC public key DER");
    mbedtls_pk_free(&pk);

    /* Mbed TLS ignores data after SubjectPublicKeyInfo */
    ec[ecLen] = 0;
    Check(ecLen > 0 && mbedtls_pk_parse_public_key(&pk, ec, ecLen + 1) ==
        INVALID, "public key DER and a NUL");
    mbedtls_pk_free(&pk);

    /* Mbed TLS: INVALID_PUBKEY */
    if (ecLen > 0) {
        ec[ecLen - 1] ^= 1;
    }
    Check(ecLen > 0 && mbedtls_pk_parse_public_key(&pk, ec, ecLen) ==
        INVALID, "point not on the curve");
    mbedtls_pk_free(&pk);
}

/* Empty buffers, NULL and empty contexts, an RSASSA-PSS key, and a second
 * key into one context */
static void BadInput(void)
{
    static const unsigned char der[] = { 0x30, 0x00 };
    static const unsigned char rsaPss[] =
        "-----BEGIN PUBLIC KEY-----\n"
        "MIHTMEEGCSqGSIb3DQEBCjA0oA8wDQYJYIZIAWUDBAIBBQChHDAaBgkqhkiG9w0B\n"
        "AQgwDQYJYIZIAWUDBAIBBQCiAwIBIAOBjQAwgYkCgYEAy08/NMNh/8IdfsRtpvho\n"
        "sx/Ml0BZTwMzSvCF9iwIU5ecOdsLdSwBVwQYckTd+Ig1IpQnCw4gTM4MI81F/VPI\n"
        "RbINzCFFK/q28GffbQn6rlbP0RjfZh/3usV8MF6E7emSfNvkZQ92bSMsdhf5V6k9\n"
        "A2cQ5j8v4If99tR7Y6yA/YECAwEAAQ==\n"
        "-----END PUBLIC KEY-----\n";
    mbedtls_pk_context pk;

    mbedtls_pk_init(&pk);
    Check(mbedtls_pk_parse_key(&pk, der, 0, NULL, 0) == INVALID,
        "parse_key empty");
    Check(mbedtls_pk_parse_public_key(&pk, der, 0) == INVALID,
        "parse_public_key empty");
    Check(mbedtls_pk_parse_public_key(NULL, der, sizeof(der)) ==
        PSA_ERROR_INVALID_ARGUMENT, "parse_public_key NULL");
    Check(mbedtls_pk_parse_public_key(&pk, rsaPss, sizeof(rsaPss)) ==
        MBEDTLS_ERR_PK_UNKNOWN_PK_ALG, "RSASSA-PSS public key");
    Check(mbedtls_pk_get_bitlen(&pk) == 0 && mbedtls_pk_get_bitlen(NULL) == 0 &&
        mbedtls_pk_get_key_type(&pk) == PSA_KEY_TYPE_NONE &&
        mbedtls_pk_get_key_type(NULL) == PSA_KEY_TYPE_NONE,
        "get_bitlen and get_key_type without a key");
    Check(mbedtls_pk_parse_keyfile(&pk, "server2.key", NULL) == 0 &&
        mbedtls_pk_parse_keyfile(&pk, "server5.key", NULL) ==
            PSA_ERROR_INVALID_ARGUMENT &&
        mbedtls_pk_parse_public_keyfile(&pk, EC_PUB) ==
            PSA_ERROR_INVALID_ARGUMENT, "a second key after a private key");
    mbedtls_pk_free(&pk);
    Check(mbedtls_pk_parse_public_keyfile(&pk, EC_PUB) == 0 &&
        mbedtls_pk_parse_public_keyfile(&pk, RSA_PUB) ==
            PSA_ERROR_INVALID_ARGUMENT &&
        mbedtls_pk_parse_keyfile(&pk, "server2.key", NULL) ==
            PSA_ERROR_INVALID_ARGUMENT, "a second key after a public key");
    mbedtls_pk_free(&pk);
}

#if defined(MBEDTLS_PK_WRITE_C)
typedef int (*WriteKey)(const mbedtls_pk_context* ctx, unsigned char* buf,
    size_t size);

/* By public key, then by DER. PEM needs Base64. */
static const WriteKey writers[2][2] = {
#if defined(MBEDTLS_BASE64_C)
    { mbedtls_pk_write_key_pem, mbedtls_pk_write_key_der },
    { mbedtls_pk_write_pubkey_pem, mbedtls_pk_write_pubkey_der }
#else
    { NULL, mbedtls_pk_write_key_der },
    { NULL, mbedtls_pk_write_pubkey_der }
#endif /* MBEDTLS_BASE64_C */
};

/* Each file, parsed and written back, gives the same bytes. Cases from
 * TF-PSA-Crypto's test_suite_pkwrite.data, except unsupported Brainpool
 * and X25519/X448 private keys. PEM cases need Base64. */
static const struct {
    const char* file;
    int pub;
} writeCases[] = {
    { "server1.pubkey.der", 1 },
    { "rsa4096_pub.der", 1 },
    { "ec_256_pub.der", 1 },
    { "ec_521_pub.der", 1 },
    { "ec_x25519_pub.der", 1 },
    { "ec_x448_pub.der", 1 },
    { "server1.key.der", 0 },
    { "rsa4096_prv.der", 0 },
    { "ec_256_prv.der", 0 },
    { "ec_256_long_prv.der", 0 },
    { "ec_521_prv.der", 0 },
    { "ec_521_short_prv.der", 0 },
    /* Not in TF-PSA-Crypto's cases */
    { CERT("ca-ecc384-key.der"), 0 },
#if defined(TEST_MLDSA) && !defined(WOLFSSL_NO_ML_DSA_44)
    { MLDSA_PUB, 1 },
#endif /* TEST_MLDSA && !WOLFSSL_NO_ML_DSA_44 */
#if defined(TEST_MLDSA) && !defined(WOLFSSL_NO_ML_DSA_87)
    { MLDSA("mldsa87_pub-spki.der"), 1 },
#endif /* TEST_MLDSA && !WOLFSSL_NO_ML_DSA_87 */
#if defined(MBEDTLS_BASE64_C)
    { "server1.pubkey", 1 },
    { "rsa4096_pub.pem", 1 },
    { "ec_256_pub.pem", 1 },
    { "ec_521_pub.pem", 1 },
    { "ec_x25519_pub.pem", 1 },
    { "ec_x448_pub.pem", 1 },
    { "server1.key", 0 },
    { "rsa4096_prv.pem", 0 },
    { "ec_256_prv.pem", 0 },
    { "ec_256_long_prv.pem", 0 },
    { "ec_521_prv.pem", 0 },
    { "ec_521_short_prv.pem", 0 },
    /* Not in TF-PSA-Crypto's cases */
    { "ec_384_pub.pem", 1 },
    { "ec_384_prv.pem", 0 }
#endif /* MBEDTLS_BASE64_C */
};

/* Writing the private key, or with pub its public key, gives the file */
static const struct {
    const char* key;
    const char* file;
    int pub;
} writeFromCases[] = {
    /* TF-PSA-Crypto's cases of the public key of a private key */
    { "server1.key.der", "server1.pubkey.der", 1 },
    { "rsa4096_prv.der", "rsa4096_pub.der", 1 },
    { "ec_256_prv.der", "ec_256_pub.der", 1 },
    { "ec_521_prv.der", "ec_521_pub.der", 1 },
    /* PKCS #8 is written as PKCS #1 or SEC1 */
    { CERT("server-keyPkcs8.der"), CERT("server-key.der"), 0 },
    { CERT("ecc-keyPkcs8.der"), CERT("ecc-key.der"), 0 },
    { CERT("ecc-keyPkcs8.der"), CERT("ecc-keyPub.der"), 1 },
    /* SEC1 without the public key, which Mbed TLS derives */
    { CERT("ecc-privkey.der"), CERT("ecc-key.der"), 0 },
    { CERT("ecc-privkey.der"), CERT("ecc-keyPub.der"), 1 },
#if defined(MBEDTLS_BASE64_C)
    { "ec_384_prv.pem", "ec_384_pub.pem", 1 },
    { CERT("server-keyPkcs8.pem"), CERT("server-key.pem"), 0 }
#endif /* MBEDTLS_BASE64_C */
};

/* Each buffer size to len + 2, as TF-PSA-Crypto's pk_write_check_context() */
static int WriteCheckBuf(const mbedtls_pk_context* pk, int pub, int der,
    const unsigned char* exp, size_t len)
{
    unsigned char* buf;
    size_t size;
    size_t i;
    int ret;
    int ok = len > 0;

    for (size = 1; ok && size <= len + 2; size++) {
        buf = (unsigned char*)malloc(size);
        ret = (buf == NULL) ? -1 : writers[pub][der](pk, buf, size);
        if (size < len) {
            ok = ret == PSA_ERROR_BUFFER_TOO_SMALL;
        }
        else if (der) {
            ok = ret == (int)len && memcmp(buf + size - len, exp, len) == 0;
        }
        else {
            ok = ret == 0 && memcmp(buf, exp, len) == 0;
            for (i = len; ok && i < size; i++) {
                ok = buf[i] == 0;
            }
        }
        if (!ok) {
            printf("buffer of %u bytes: returned %d\n", (unsigned)size, ret);
        }
        free(buf);
    }
    return ok;
}

/* The file, with a NUL after PEM */
static int WriteCheck(const mbedtls_pk_context* pk, int pub, const char* file)
{
    static unsigned char exp[4096];
    int der = strstr(file, ".der") != NULL;
    size_t len = ReadFile(file, exp, sizeof(exp));

    if (len > 0 && !der) {
        exp[len++] = '\0';
    }
    return WriteCheckBuf(pk, pub, der, exp, len);
}

static void Write(void)
{
    mbedtls_pk_context pk;
    char name[256];
    size_t i;

    for (i = 0; i < sizeof(writeCases) / sizeof(writeCases[0]); i++) {
        (void)snprintf(name, sizeof(name), "write %s", writeCases[i].file);
        mbedtls_pk_init(&pk);
        Check(ParseKey(&pk, writeCases[i].file, writeCases[i].pub) == 0 &&
            WriteCheck(&pk, writeCases[i].pub, writeCases[i].file), name);
        mbedtls_pk_free(&pk);
    }
    for (i = 0; i < sizeof(writeFromCases) / sizeof(writeFromCases[0]);
            i++) {
        (void)snprintf(name, sizeof(name), "write %s from %s",
            writeFromCases[i].file, writeFromCases[i].key);
        mbedtls_pk_init(&pk);
        Check(ParseKey(&pk, writeFromCases[i].key, 0) == 0 &&
            WriteCheck(&pk, writeFromCases[i].pub, writeFromCases[i].file),
            name);
        mbedtls_pk_free(&pk);
    }
}

#if defined(MBEDTLS_X509_CRT_PARSE_C)
/* A certificate and its private key, as applications check them */
static void CheckPairCert(void)
{
    static const struct {
        const char* crt;
        const char* key;
        int ret;
    } cases[] = {
        { "server2.crt", "server2.key", 0 },
        { "server5.crt", "server5.key", 0 },
        { "server5.crt", "server6.key", MISMATCH },
#if defined(TEST_MLDSA) && defined(WOLFSSL_MLDSA_CHECK_KEY) && \
    !defined(WOLFSSL_NO_ML_DSA_44)
        { MLDSA("mldsa44-cert.der"), MLDSA("mldsa44-key.der"), 0 },
        { MLDSA("mldsa44-cert.der"), MLDSA("mldsa44_priv-only.der"),
            MISMATCH },
#endif /* TEST_MLDSA && WOLFSSL_MLDSA_CHECK_KEY && ML-DSA-44 */
    };
    mbedtls_x509_crt crt;
    mbedtls_pk_context key;
    char name[256];
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        (void)snprintf(name, sizeof(name), "check_pair %s %s", cases[i].crt,
            cases[i].key);
        mbedtls_x509_crt_init(&crt);
        mbedtls_pk_init(&key);
        Check(mbedtls_x509_crt_parse_file(&crt, cases[i].crt) == 0 &&
            mbedtls_pk_parse_keyfile(&key, cases[i].key, NULL) == 0 &&
            mbedtls_pk_check_pair(&crt.pk, &key) == cases[i].ret, name);
        mbedtls_pk_free(&key);
        mbedtls_x509_crt_free(&crt);
    }
}

/* The key of a parsed certificate, as curl writes it to pin it */
static void WriteCert(void)
{
    static const struct {
        const char* crt;
        const char* file;
    } certs[] = {
        { "server1.der", "server1.pubkey.der" },
        { CERT("server-ecc.der"), CERT("ecc-keyPub.der") },
#if defined(MBEDTLS_BASE64_C)
        { "server1.crt", "server1.pubkey" }
#endif /* MBEDTLS_BASE64_C */
    };
    mbedtls_x509_crt crt;
    char name[256];
    size_t i;

    for (i = 0; i < sizeof(certs) / sizeof(certs[0]); i++) {
        (void)snprintf(name, sizeof(name), "write %s of %s", certs[i].file,
            certs[i].crt);
        mbedtls_x509_crt_init(&crt);
        Check(mbedtls_x509_crt_parse_file(&crt, certs[i].crt) == 0 &&
            WriteCheck(&crt.pk, 1, certs[i].file), name);
        mbedtls_x509_crt_free(&crt);
    }
#if defined(TEST_MLDSA) && !defined(WOLFSSL_NO_ML_DSA_44)
    /* No file has the key of an ML-DSA certificate */
    mbedtls_x509_crt_init(&crt);
    Check(mbedtls_x509_crt_parse_file(&crt, MLDSA("mldsa44-cert.der")) == 0 &&
        WriteCheckBuf(&crt.pk, 1, 1, crt.pk_raw.p, crt.pk_raw.len),
        "write the SubjectPublicKeyInfo of mldsa44-cert.der");
    mbedtls_x509_crt_free(&crt);
#endif /* TEST_MLDSA && !WOLFSSL_NO_ML_DSA_44 */
}
#endif /* MBEDTLS_X509_CRT_PARSE_C */

/* Error codes as in TF-PSA-Crypto. With an empty context, DER checks the
 * buffer size first. Writing the private key of a public key returns what
 * TF-PSA-Crypto's psa_export_key() returns. */
static void WriteErrors(void)
{
    static const struct {
        const char* file;
        int ret;
    } pubKeys[] = {
        { RSA_PUB, PSA_ERROR_INVALID_HANDLE },
        { EC_PUB, PSA_ERROR_NOT_SUPPORTED },
#if defined(TEST_MLDSA) && !defined(WOLFSSL_NO_ML_DSA_44)
        /* TF-PSA-Crypto has no ML-DSA keys */
        { MLDSA_PUB, MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE },
#endif /* TEST_MLDSA && !WOLFSSL_NO_ML_DSA_44 */
        { X25519_PUB, PSA_ERROR_NOT_SUPPORTED }
    };
    unsigned char buf[2048];
    mbedtls_pk_context pk;
    size_t i;
    size_t j;
    int ok = 1;

    mbedtls_pk_init(&pk);
    for (i = 0; ok && i < 2; i++) {
        for (j = 0; ok && j < 2; j++) {
            ok = writers[i][j] == NULL ||
                (writers[i][j](&pk, buf, sizeof(buf)) ==
                    MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE &&
                writers[i][j](NULL, buf, sizeof(buf)) ==
                    MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE &&
                writers[i][j](&pk, buf, 0) == (j ?
                    PSA_ERROR_BUFFER_TOO_SMALL :
                    MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE));
        }
    }
    Check(ok, "write an empty context");

    for (i = 0; i < sizeof(pubKeys) / sizeof(pubKeys[0]); i++) {
        (void)snprintf((char*)buf, sizeof(buf), "write the private key of %s",
            pubKeys[i].file);
        mbedtls_pk_init(&pk);
        Check(mbedtls_pk_parse_public_keyfile(&pk, pubKeys[i].file) == 0 &&
            mbedtls_pk_write_key_der(&pk, buf + 128, sizeof(buf) - 128) ==
                pubKeys[i].ret &&
#if defined(MBEDTLS_BASE64_C)
            mbedtls_pk_write_key_pem(&pk, buf + 128, sizeof(buf) - 128) ==
                pubKeys[i].ret &&
#endif /* MBEDTLS_BASE64_C */
            mbedtls_pk_write_pubkey_der(&pk, buf + 128, sizeof(buf) - 128) >
                0, (const char*)buf);
        mbedtls_pk_free(&pk);
    }

#if defined(MBEDTLS_BASE64_C)
    /* PEM too small leaves the buffer as it was */
    memset(buf, 0xA5, sizeof(buf));
    Check(mbedtls_pk_parse_keyfile(&pk, EC_KEY, NULL) == 0 &&
        mbedtls_pk_write_key_pem(&pk, buf, 0) == PSA_ERROR_BUFFER_TOO_SMALL &&
        mbedtls_pk_write_key_pem(&pk, buf, 100) ==
            PSA_ERROR_BUFFER_TOO_SMALL && buf[0] == 0xA5 && buf[99] == 0xA5,
        "write PEM, buffer too small");
    mbedtls_pk_free(&pk);
#endif /* MBEDTLS_BASE64_C */
}
#endif /* MBEDTLS_PK_WRITE_C */

int main(void)
{
    if (psa_crypto_init() != PSA_SUCCESS) {
        printf("FAIL: psa_crypto_init\n");
        return 1;
    }
    Parse(keyCases, sizeof(keyCases) / sizeof(keyCases[0]),
        mbedtls_pk_parse_keyfile, "parse_keyfile", NULL);
#if defined(MBEDTLS_PKCS5_C)
    Parse(pwdCases, sizeof(pwdCases) / sizeof(pwdCases[0]),
        mbedtls_pk_parse_keyfile, "parse_keyfile", PWD);
    Parse(badPwdCases, sizeof(badPwdCases) / sizeof(badPwdCases[0]),
        mbedtls_pk_parse_keyfile, "parse_keyfile", BAD_PWD);
#endif /* MBEDTLS_PKCS5_C */
    Parse(publicCases, sizeof(publicCases) / sizeof(publicCases[0]),
        ParsePublicKeyFile, "parse_public_keyfile", NULL);
    CanDo();
    KeyType();
    CheckPair();
    CheckPairEccPoint();
#if defined(TEST_MLDSA) && !defined(WOLFSSL_NO_ML_DSA_44)
    MlDsaUnused();
    MlDsaDer();
#if defined(MBEDTLS_PK_WRITE_C) && defined(MBEDTLS_BASE64_C)
    MlDsaPem();
#endif /* MBEDTLS_PK_WRITE_C && MBEDTLS_BASE64_C */
#endif /* TEST_MLDSA && !WOLFSSL_NO_ML_DSA_44 */
    KeyDer();
    BadInput();
#if defined(MBEDTLS_PK_WRITE_C)
    Write();
#if defined(MBEDTLS_X509_CRT_PARSE_C)
    CheckPairCert();
    WriteCert();
#endif /* MBEDTLS_X509_CRT_PARSE_C */
    WriteErrors();
#endif /* MBEDTLS_PK_WRITE_C */
    mbedtls_psa_crypto_free();
    return (fails == 0) ? 0 : 1;
}
