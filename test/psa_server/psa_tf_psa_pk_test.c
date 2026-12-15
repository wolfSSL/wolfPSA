/* psa_tf_psa_pk_test.c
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

/* mbedtls/pk.h on wolfSSL's test keys. PK_CERTS_DIR is wolfSSL's certs/. */

#include <stdio.h>

#include <psa/crypto.h>
#include <mbedtls/pk.h>
#include <wolfssl/wolfcrypt/settings.h>

#if defined(WOLFSSL_HAVE_MLDSA) && !defined(WOLFSSL_MLDSA_NO_ASN1) && \
    !defined(WOLFSSL_NO_ML_DSA_44)
    #define TEST_MLDSA
#endif /* WOLFSSL_HAVE_MLDSA && !WOLFSSL_MLDSA_NO_ASN1 && ML-DSA-44 */

#define CERT(name) PK_CERTS_DIR "/" name
#define MLDSA(name) CERT("mldsa/" name)
#define RSA_KEY CERT("server-key.pem")
#define EC_KEY CERT("ecc-key.pem")
#define INVALID MBEDTLS_ERR_PK_KEY_INVALID_FORMAT
#define ENCRYPTED MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE

typedef struct {
    const char* file;
    int ret;
} ParseCase;

static const ParseCase parseCases[] = {
    { RSA_KEY, 0 },
    { CERT("server-key.der"), 0 },
    { CERT("server-keyPkcs8.pem"), 0 },
    { CERT("server-keyPkcs8.der"), 0 },
    { EC_KEY, 0 },
    { CERT("ecc-key.der"), 0 },
    { CERT("ecc-keyPkcs8.pem"), 0 },
    { CERT("ecc-keyPkcs8.der"), 0 },
    { CERT("ca-ecc384-key.pem"), 0 },
    { CERT("server-keyEnc.pem"), ENCRYPTED },
    { CERT("server-keyPkcs8Enc.pem"), MBEDTLS_ERR_PK_PASSWORD_REQUIRED },
    { CERT("server-cert.pem"), INVALID },
#ifdef TEST_MLDSA
    { MLDSA("mldsa44_priv-only.der"), 0 },
#endif /* TEST_MLDSA */
    { CERT("missing.key"), MBEDTLS_ERR_PK_FILE_IO_ERROR },
    /* On Linux, this file reports a larger size than it reads */
    { "/sys/devices/system/cpu/online", MBEDTLS_ERR_PK_FILE_IO_ERROR }
};

#if defined(MBEDTLS_PKCS5_C)
#define PWD "yassl123"

/* With the password PWD */
static const ParseCase pwdCases[] = {
    { CERT("server-keyPkcs8Enc2.pem"), 0 },
    { CERT("server-keyPkcs8.der"), 0 },
    { CERT("server-cert.der"), INVALID },
    { CERT("ecc-keyPub.der"), INVALID }
};

/* With a wrong password */
static const ParseCase badPwdCases[] = {
    { CERT("server-keyPkcs8Enc2.pem"), MBEDTLS_ERR_PK_PASSWORD_MISMATCH }
};
#endif /* MBEDTLS_PKCS5_C */

static const ParseCase publicCases[] = {
    { CERT("ecc-keyPub.der"), 0 },
#ifdef TEST_MLDSA
    { MLDSA("mldsa44_pub-spki.der"), 0 },
#endif /* TEST_MLDSA */
    { CERT("ecc-keyPkcs8.der"), INVALID }
};

static const struct {
    const char* file;
    psa_algorithm_t alg;
    psa_key_usage_t usage;
    int can;
} canDoCases[] = {
    { RSA_KEY, PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256),
        PSA_KEY_USAGE_SIGN_HASH, 1 },
    { RSA_KEY, PSA_ALG_RSA_PSS(PSA_ALG_SHA_256), PSA_KEY_USAGE_VERIFY_HASH, 1 },
    { RSA_KEY, PSA_ALG_RSA_OAEP(PSA_ALG_SHA_256), PSA_KEY_USAGE_DECRYPT, 0 },
    { RSA_KEY, PSA_ALG_RSA_PKCS1V15_CRYPT, PSA_KEY_USAGE_ENCRYPT, 0 },
    { RSA_KEY, PSA_ALG_RSA_PSS(PSA_ALG_SHA_256), PSA_KEY_USAGE_DECRYPT, 0 },
    { RSA_KEY, PSA_ALG_ECDSA(PSA_ALG_SHA_256), PSA_KEY_USAGE_SIGN_HASH, 0 },
    { EC_KEY, MBEDTLS_PK_ALG_ECDSA(PSA_ALG_SHA_256),
        PSA_KEY_USAGE_SIGN_HASH, 1 },
    { EC_KEY, MBEDTLS_PK_ALG_ECDSA(PSA_ALG_SHA_256),
        PSA_KEY_USAGE_VERIFY_HASH, 0 },
    { EC_KEY, PSA_ALG_ECDSA(PSA_ALG_SHA_256), PSA_KEY_USAGE_ENCRYPT, 0 },
    { EC_KEY, PSA_ALG_RSA_PSS(PSA_ALG_SHA_256), PSA_KEY_USAGE_SIGN_HASH, 0 },
    { EC_KEY, PSA_ALG_ECDH, PSA_KEY_USAGE_DERIVE_PUBLIC, 1 }
};

/* DER keys, read into a buffer with a byte after the key */
static const char* const derFiles[] = {
    CERT("server-key.der"),
    CERT("ecc-key.der")
};

static int fails;

static void Check(int ok, const char* name)
{
    printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok) {
        fails++;
    }
}

/* Private keys with pwd, or with pub public keys */
static void Parse(const ParseCase* cases, size_t count, int pub,
    const char* pwd)
{
    mbedtls_pk_context pk;
    size_t i;
    int ret;

    for (i = 0; i < count; i++) {
        mbedtls_pk_init(&pk);
        ret = pub ? mbedtls_pk_parse_public_keyfile(&pk, cases[i].file) :
            mbedtls_pk_parse_keyfile(&pk, cases[i].file, pwd);
        Check(ret == cases[i].ret, cases[i].file);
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
        Check(mbedtls_pk_parse_keyfile(&pk, canDoCases[i].file, NULL) == 0 &&
            mbedtls_pk_can_do_psa(&pk, canDoCases[i].alg,
                canDoCases[i].usage) == canDoCases[i].can, name);
        mbedtls_pk_free(&pk);
    }
}

static void TrailingData(void)
{
    unsigned char buf[4096];
    mbedtls_pk_context pk;
    char name[32];
    FILE* f;
    size_t len;
    size_t i;

    for (i = 0; i < sizeof(derFiles) / sizeof(derFiles[0]); i++) {
        (void)snprintf(name, sizeof(name), "trailing data case %u",
            (unsigned)i);
        len = 0;
        f = fopen(derFiles[i], "rb");
        if (f != NULL) {
            len = fread(buf, 1, sizeof(buf) - 1, f);
            (void)fclose(f);
        }
        buf[len] = 0;
        mbedtls_pk_init(&pk);
        Check(len > 0 && mbedtls_pk_parse_key(&pk, buf, len + 1, NULL, 0) ==
            INVALID, name);
        mbedtls_pk_free(&pk);
    }
}

/* An empty buffer, a second key into one context, NULL and empty contexts */
static void BadInput(void)
{
    static const unsigned char der[] = { 0x30, 0x00 };
    mbedtls_pk_context pk;

    mbedtls_pk_init(&pk);
    Check(mbedtls_pk_can_do_psa(&pk, PSA_ALG_ECDSA(PSA_ALG_SHA_256),
        PSA_KEY_USAGE_SIGN_HASH) == 0, "can_do_psa without a key");
    Check(mbedtls_pk_can_do_psa(NULL, PSA_ALG_ECDSA(PSA_ALG_SHA_256),
        PSA_KEY_USAGE_SIGN_HASH) == 0, "can_do_psa NULL");
    Check(mbedtls_pk_parse_key(NULL, der, sizeof(der), NULL, 0) ==
        PSA_ERROR_INVALID_ARGUMENT, "parse_key NULL");
    Check(mbedtls_pk_parse_key(&pk, der, 0, NULL, 0) == INVALID,
        "parse_key empty");
    Check(mbedtls_pk_parse_keyfile(&pk, EC_KEY, NULL) == 0 &&
        mbedtls_pk_parse_keyfile(&pk, RSA_KEY, NULL) ==
            PSA_ERROR_INVALID_ARGUMENT, "parse_key second key");
    mbedtls_pk_free(&pk);
    mbedtls_pk_free(&pk);
    mbedtls_pk_free(NULL);
}

int main(void)
{
    if (psa_crypto_init() != PSA_SUCCESS) {
        printf("FAIL: psa_crypto_init\n");
        return 1;
    }
    Parse(parseCases, sizeof(parseCases) / sizeof(parseCases[0]), 0, NULL);
#if defined(MBEDTLS_PKCS5_C)
    Parse(pwdCases, sizeof(pwdCases) / sizeof(pwdCases[0]), 0, PWD);
    Parse(badPwdCases, sizeof(badPwdCases) / sizeof(badPwdCases[0]), 0,
        "yassl12");
#endif /* MBEDTLS_PKCS5_C */
    Parse(publicCases, sizeof(publicCases) / sizeof(publicCases[0]), 1,
        NULL);
    CanDo();
    TrailingData();
    BadInput();
    mbedtls_psa_crypto_free();
    return (fails == 0) ? 0 : 1;
}
