/* mbedtls3_test.c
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

/* The Mbed TLS 3.6 API, built with WOLFPSA_MBEDTLS_3. Run from
 * framework/data_files in an Mbed TLS checkout. */

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/ecp.h>
#include <mbedtls/entropy.h>
#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/oid.h>
#include <mbedtls/pk.h>
#include <mbedtls/rsa.h>
#include <mbedtls/sha256.h>
#include <mbedtls/ssl.h>
#ifdef MBEDTLS_SSL_TICKET_C
    #include <mbedtls/ssl_ticket.h>
#endif /* MBEDTLS_SSL_TICKET_C */
#include <mbedtls/version.h>
#include <mbedtls/x509_crt.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/memory.h>

#define ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

/* An application's RNG, declared with 3.6's type. Key generation does not
 * use it. */
static mbedtls_f_rng_t TestRng;
static int TestRng(void* p_rng, unsigned char* output, size_t len)
{
    (void)p_rng;
    return (psa_generate_random(output, len) == PSA_SUCCESS) ? 0 : -1;
}

static int PkSetupEmpty(mbedtls_pk_context* pk, mbedtls_pk_type_t type)
{
    mbedtls_pk_init(pk);
    return mbedtls_pk_setup(pk, mbedtls_pk_info_from_type(type)) == 0;
}

static int PkCanSign(const mbedtls_pk_context* pk)
{
    psa_algorithm_t alg = (mbedtls_pk_get_type(pk) == MBEDTLS_PK_RSA) ?
        PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256) :
        MBEDTLS_PK_ALG_ECDSA(PSA_ALG_SHA_256);

    return mbedtls_pk_can_do_psa(pk, alg, PSA_KEY_USAGE_SIGN_HASH);
}

static int Version(void)
{
    return MBEDTLS_VERSION_MAJOR == 3 &&
        MBEDTLS_VERSION_NUMBER == 0x03060800 &&
        strcmp(MBEDTLS_VERSION_STRING, "3.6.8") == 0 &&
        strcmp(MBEDTLS_VERSION_STRING_FULL, "Mbed TLS 3.6.8") == 0;
}

#ifndef MBEDTLS_DEPRECATED_REMOVED
/* Each range by minor version is the range by TLS version. ssl_test checks
 * the handshakes of the ranges by TLS version. */
static int VersionsMajorMinor(void)
{
    static const struct {
        int minor;
        mbedtls_ssl_protocol_version tls_version;
    } versions[] = {
        { MBEDTLS_SSL_MINOR_VERSION_3, MBEDTLS_SSL_VERSION_TLS1_2 },
        { MBEDTLS_SSL_MINOR_VERSION_4, MBEDTLS_SSL_VERSION_TLS1_3 }
    };
    const size_t count = sizeof(versions) / sizeof(versions[0]);
    mbedtls_ssl_config byMinor;
    mbedtls_ssl_config byVersion;
    size_t i;
    size_t j;
    int ok = 1;

    mbedtls_ssl_config_init(&byMinor);
    mbedtls_ssl_config_init(&byVersion);
    for (i = 0; ok && i < count; i++) {
        for (j = 0; ok && j < count; j++) {
            mbedtls_ssl_conf_min_version(&byMinor, MBEDTLS_SSL_MAJOR_VERSION_3,
                versions[i].minor);
            mbedtls_ssl_conf_max_version(&byMinor, MBEDTLS_SSL_MAJOR_VERSION_3,
                versions[j].minor);
            mbedtls_ssl_conf_min_tls_version(&byVersion,
                versions[i].tls_version);
            mbedtls_ssl_conf_max_tls_version(&byVersion,
                versions[j].tls_version);
            ok = byMinor.min_tls_version == byVersion.min_tls_version &&
                byMinor.max_tls_version == byVersion.max_tls_version;
        }
    }
    mbedtls_ssl_config_free(&byMinor);
    mbedtls_ssl_config_free(&byVersion);
    return ok;
}
#endif /* !MBEDTLS_DEPRECATED_REMOVED */

/* The 3.6-only codes, with Mbed TLS 3.6's text */
static int Strerror(void)
{
    static const struct {
        int code;
        const char* str;
    } errs[] = {
        { MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED,
            "CTR_DRBG - The entropy source failed" },
        { MBEDTLS_ERR_CTR_DRBG_REQUEST_TOO_BIG,
            "CTR_DRBG - The requested random buffer length is too big" },
        { MBEDTLS_ERR_CTR_DRBG_INPUT_TOO_BIG,
            "CTR_DRBG - The input (entropy + additional data) is too large" },
        { MBEDTLS_ERR_ENTROPY_SOURCE_FAILED,
            "ENTROPY - Critical entropy source failure" },
        { MBEDTLS_ERR_ENTROPY_MAX_SOURCES,
            "ENTROPY - No more sources can be added" },
        { MBEDTLS_ERR_ENTROPY_NO_SOURCES_DEFINED,
            "ENTROPY - No sources have been added to poll" },
        { MBEDTLS_ERR_SHA256_BAD_INPUT_DATA,
            "SHA256 - SHA-256 input data was malformed" }
    };
    char buf[128];
    size_t i;
    int ok = 1;

    for (i = 0; ok && i < sizeof(errs) / sizeof(errs[0]); i++) {
        mbedtls_strerror(errs[i].code, buf, sizeof(buf));
        ok = strcmp(buf, errs[i].str) == 0;
        if (!ok) {
            printf("strerror: \"%s\", expected \"%s\"\n", buf, errs[i].str);
        }
    }
    return ok;
}

#if defined(MBEDTLS_ENTROPY_C) || defined(MBEDTLS_CTR_DRBG_C)
/* An application's own error code */
#define TEST_ENTROPY_ERR -1

/* Entropy for a DRBG or a source: counts calls, returns ret */
typedef struct {
    int calls;
    size_t len; /* asked for by the last call */
    size_t size;
    int ret;
} TestEntropy;
#endif /* MBEDTLS_ENTROPY_C || MBEDTLS_CTR_DRBG_C */

#ifdef MBEDTLS_ENTROPY_C
static int TestSource(void* data, unsigned char* output, size_t len,
    size_t* olen)
{
    TestEntropy* e = (TestEntropy*)data;

    e->calls++;
    e->len = len;
    *olen = (e->size < len) ? e->size : len;
    memset(output, 0x5A, *olen);
    return e->ret;
}

/* Each output is at most a block, and new */
static int EntropyOutput(void)
{
    mbedtls_entropy_context entropy;
    unsigned char a[MBEDTLS_ENTROPY_BLOCK_SIZE + 1];
    unsigned char b[MBEDTLS_ENTROPY_BLOCK_SIZE];
    int ok;

    mbedtls_entropy_init(&entropy);
    ok = mbedtls_entropy_func(&entropy, a, sizeof(b)) == 0 &&
        mbedtls_entropy_func(&entropy, b, sizeof(b)) == 0 &&
        memcmp(a, b, sizeof(b)) != 0 &&
        mbedtls_entropy_func(&entropy, a, sizeof(a)) ==
            MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
    mbedtls_entropy_free(&entropy);
    ok = ok && mbedtls_entropy_func(&entropy, b, sizeof(b)) != 0;
    mbedtls_entropy_free(&entropy);
    return ok;
}

/* Polled up to its threshold; its error fails the output */
static int EntropySource(void)
{
    TestEntropy e = { 0, 0, 8, 0 };
    mbedtls_entropy_context entropy;
    unsigned char out[MBEDTLS_ENTROPY_BLOCK_SIZE];
    int ok;

    mbedtls_entropy_init(&entropy);
    ok = mbedtls_entropy_add_source(&entropy, TestSource, &e, 32,
            MBEDTLS_ENTROPY_SOURCE_STRONG) == 0 &&
        mbedtls_entropy_func(&entropy, out, sizeof(out)) == 0 &&
        e.calls == 4 && e.len == MBEDTLS_ENTROPY_MAX_GATHER;
    e.ret = TEST_ENTROPY_ERR;
    ok = ok && mbedtls_entropy_func(&entropy, out, sizeof(out)) ==
        TEST_ENTROPY_ERR;
    mbedtls_entropy_free(&entropy);
    return ok;
}

/* A source that never reaches its threshold fails the output */
static int EntropyThresholdNotReached(void)
{
    TestEntropy e = { 0, 0, 0, 0 };
    mbedtls_entropy_context entropy;
    unsigned char out[MBEDTLS_ENTROPY_BLOCK_SIZE];
    int ok;

    mbedtls_entropy_init(&entropy);
    ok = mbedtls_entropy_add_source(&entropy, TestSource, &e, 1,
            MBEDTLS_ENTROPY_SOURCE_WEAK) == 0 &&
        mbedtls_entropy_func(&entropy, out, sizeof(out)) ==
            MBEDTLS_ERR_ENTROPY_SOURCE_FAILED &&
        e.calls > 1;
    mbedtls_entropy_free(&entropy);
    return ok;
}

/* The default source is one of MBEDTLS_ENTROPY_MAX_SOURCES */
static int EntropyMaxSources(void)
{
    TestEntropy e = { 0, 0, 0, 0 };
    mbedtls_entropy_context entropy;
    int ok = 1;
    int i;

    mbedtls_entropy_init(&entropy);
    for (i = 1; ok && i < MBEDTLS_ENTROPY_MAX_SOURCES; i++) {
        ok = mbedtls_entropy_add_source(&entropy, TestSource, &e, 0,
            MBEDTLS_ENTROPY_SOURCE_WEAK) == 0;
    }
    ok = ok && mbedtls_entropy_add_source(&entropy, TestSource, &e, 0,
        MBEDTLS_ENTROPY_SOURCE_WEAK) == MBEDTLS_ERR_ENTROPY_MAX_SOURCES;
    mbedtls_entropy_free(&entropy);
    return ok;
}
#endif /* MBEDTLS_ENTROPY_C */

#ifdef MBEDTLS_CTR_DRBG_C
/* The seed reads a nonce after the entropy, if it has one */
#if MBEDTLS_CTR_DRBG_ENTROPY_NONCE_LEN > 0
    #define TEST_SEED_CALLS    2
    #define TEST_SEED_LAST_LEN MBEDTLS_CTR_DRBG_ENTROPY_NONCE_LEN
#else
    #define TEST_SEED_CALLS    1
    #define TEST_SEED_LAST_LEN MBEDTLS_CTR_DRBG_ENTROPY_LEN
#endif /* MBEDTLS_CTR_DRBG_ENTROPY_NONCE_LEN > 0 */

static int TestDrbgEntropy(void* data, unsigned char* output, size_t len)
{
    TestEntropy* e = (TestEntropy*)data;

    e->calls++;
    e->len = len;
    memset(output, 0x5A, len);
    return e->ret;
}

/* Entropy at seed, reseed, and each output with prediction resistance */
static int DrbgEntropyCalls(void)
{
    static const unsigned char add[16] = { 0 };
    TestEntropy e = { 0, 0, 0, 0 };
    mbedtls_ctr_drbg_context drbg;
    unsigned char out[16];
    int ok;

    mbedtls_ctr_drbg_init(&drbg);
    ok = mbedtls_ctr_drbg_seed(&drbg, TestDrbgEntropy, &e, NULL, 0) == 0 &&
        e.calls == TEST_SEED_CALLS && e.len == TEST_SEED_LAST_LEN &&
        mbedtls_ctr_drbg_random(&drbg, out, sizeof(out)) == 0 &&
        e.calls == TEST_SEED_CALLS &&
        mbedtls_ctr_drbg_reseed(&drbg, add, sizeof(add)) == 0 &&
        e.calls == TEST_SEED_CALLS + 1 &&
        e.len == MBEDTLS_CTR_DRBG_ENTROPY_LEN;
    mbedtls_ctr_drbg_set_prediction_resistance(&drbg, MBEDTLS_CTR_DRBG_PR_ON);
    ok = ok && mbedtls_ctr_drbg_random(&drbg, out, sizeof(out)) == 0 &&
        mbedtls_ctr_drbg_random(&drbg, out, sizeof(out)) == 0 &&
        e.calls == TEST_SEED_CALLS + 3;
    mbedtls_ctr_drbg_free(&drbg);
    return ok;
}

static int DrbgReseedInterval(void)
{
    TestEntropy e = { 0, 0, 0, 0 };
    mbedtls_ctr_drbg_context drbg;
    unsigned char out[1];
    int ok;
    int i;

    mbedtls_ctr_drbg_init(&drbg);
    ok = mbedtls_ctr_drbg_seed(&drbg, TestDrbgEntropy, &e, NULL, 0) == 0;
    for (i = 0; ok && i < MBEDTLS_CTR_DRBG_RESEED_INTERVAL; i++) {
        ok = mbedtls_ctr_drbg_random(&drbg, out, sizeof(out)) == 0;
    }
    ok = ok && e.calls == TEST_SEED_CALLS &&
        mbedtls_ctr_drbg_random(&drbg, out, sizeof(out)) == 0 &&
        e.calls == TEST_SEED_CALLS + 1;
    mbedtls_ctr_drbg_free(&drbg);
    return ok;
}

/* Entropy function errors, too much input and a DRBG not seeded */
static int DrbgErrors(void)
{
    static const unsigned char custom[MBEDTLS_CTR_DRBG_MAX_SEED_INPUT -
        MBEDTLS_CTR_DRBG_ENTROPY_LEN + 1] = { 0 };
    /* The nonce counts against custom, not against additional */
    const size_t seedMax = sizeof(custom) - 1 -
        MBEDTLS_CTR_DRBG_ENTROPY_NONCE_LEN;
    TestEntropy e = { 0, 0, 0, TEST_ENTROPY_ERR };
    mbedtls_ctr_drbg_context drbg;
    unsigned char out[16];
    int ok;

    mbedtls_ctr_drbg_init(&drbg);
    ok = mbedtls_ctr_drbg_random(&drbg, out, sizeof(out)) ==
            MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED &&
        mbedtls_ctr_drbg_seed(&drbg, TestDrbgEntropy, &e, NULL, 0) ==
            MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED &&
        mbedtls_ctr_drbg_random(&drbg, out, sizeof(out)) ==
            MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED;
    e.ret = 0;
    ok = ok && mbedtls_ctr_drbg_seed(&drbg, TestDrbgEntropy, &e, custom,
            seedMax + 1) == MBEDTLS_ERR_CTR_DRBG_INPUT_TOO_BIG &&
        mbedtls_ctr_drbg_seed(&drbg, TestDrbgEntropy, &e, custom,
            seedMax) == 0 &&
        mbedtls_ctr_drbg_reseed(&drbg, custom, sizeof(custom)) ==
            MBEDTLS_ERR_CTR_DRBG_INPUT_TOO_BIG &&
        mbedtls_ctr_drbg_reseed(&drbg, custom, sizeof(custom) - 1) == 0;
    e.ret = TEST_ENTROPY_ERR;
    mbedtls_ctr_drbg_set_prediction_resistance(&drbg, MBEDTLS_CTR_DRBG_PR_ON);
    ok = ok && mbedtls_ctr_drbg_reseed(&drbg, NULL, 0) ==
            MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED &&
        mbedtls_ctr_drbg_random(&drbg, out, sizeof(out)) ==
            MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED;
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_ctr_drbg_free(&drbg);
    return ok;
}

/* NULL custom or additional input is empty, its length still checked */
static int DrbgNullInput(void)
{
    const size_t tooBig = MBEDTLS_CTR_DRBG_MAX_SEED_INPUT -
        MBEDTLS_CTR_DRBG_ENTROPY_LEN + 1;
    TestEntropy e = { 0, 0, 0, 0 };
    mbedtls_ctr_drbg_context drbg;
    unsigned char out[16];
    int ok;

    mbedtls_ctr_drbg_init(&drbg);
    ok = mbedtls_ctr_drbg_seed(&drbg, TestDrbgEntropy, &e, NULL, tooBig) ==
            MBEDTLS_ERR_CTR_DRBG_INPUT_TOO_BIG &&
        mbedtls_ctr_drbg_seed(&drbg, TestDrbgEntropy, &e, NULL, 1) == 0 &&
        mbedtls_ctr_drbg_reseed(&drbg, NULL, tooBig) ==
            MBEDTLS_ERR_CTR_DRBG_INPUT_TOO_BIG &&
        mbedtls_ctr_drbg_reseed(&drbg, NULL, 1) == 0 &&
        mbedtls_ctr_drbg_random(&drbg, out, sizeof(out)) == 0;
    mbedtls_ctr_drbg_free(&drbg);
    return ok;
}

/* wolfCrypt adds its own seed, so the same entropy gives other output */
static int DrbgOwnSeed(void)
{
    TestEntropy e = { 0, 0, 0, 0 };
    mbedtls_ctr_drbg_context drbg[2];
    unsigned char out[2][32];
    int ok = 1;
    int i;

    for (i = 0; i < 2; i++) {
        mbedtls_ctr_drbg_init(&drbg[i]);
        ok = ok && mbedtls_ctr_drbg_seed(&drbg[i], TestDrbgEntropy, &e, NULL,
                0) == 0 &&
            mbedtls_ctr_drbg_random(&drbg[i], out[i], sizeof(out[i])) == 0;
    }
    ok = ok && memcmp(out[0], out[1], sizeof(out[0])) != 0;
    for (i = 0; i < 2; i++) {
        mbedtls_ctr_drbg_free(&drbg[i]);
    }
    return ok;
}

#ifdef MBEDTLS_ENTROPY_C
/* Seeded from the default entropy source, as most applications do */
static int DrbgRandom(void)
{
    static const unsigned char pers[] = "mbedtls3_test";
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    unsigned char a[32];
    unsigned char b[32];
    unsigned char big[MBEDTLS_CTR_DRBG_MAX_REQUEST + 1];
    int ok;

    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&drbg);
    ok = mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy, pers,
            sizeof(pers)) == 0 &&
        mbedtls_ctr_drbg_random(&drbg, a, sizeof(a)) == 0 &&
        mbedtls_ctr_drbg_random(&drbg, b, sizeof(b)) == 0 &&
        memcmp(a, b, sizeof(a)) != 0 &&
        mbedtls_ctr_drbg_random(&drbg, big, sizeof(big) - 1) == 0 &&
        mbedtls_ctr_drbg_random(&drbg, big, sizeof(big)) ==
            MBEDTLS_ERR_CTR_DRBG_REQUEST_TOO_BIG;
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
    return ok;
}

/* An entropy source error fails the seed */
static int DrbgSourceError(void)
{
    TestEntropy e = { 0, 0, 8, TEST_ENTROPY_ERR };
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    int ok;

    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&drbg);
    ok = mbedtls_entropy_add_source(&entropy, TestSource, &e, 32,
            MBEDTLS_ENTROPY_SOURCE_STRONG) == 0 &&
        mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy, NULL,
            0) == MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED;
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
    return ok;
}

/* The setup of every 3.6 application */
static int ConfRng(void)
{
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_ssl_config conf;
    mbedtls_ssl_context ssl;
    int ok;

    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&drbg);
    mbedtls_ssl_config_init(&conf);
    mbedtls_ssl_init(&ssl);
    ok = mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy, NULL,
            0) == 0 &&
        mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
            MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0;
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
    ok = ok && mbedtls_ssl_setup(&ssl, &conf) == 0;
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
    return ok;
}
#endif /* MBEDTLS_ENTROPY_C */
#endif /* MBEDTLS_CTR_DRBG_C */

#ifdef MBEDTLS_SSL_ALPN
/* 3.6's type of the list. The assignment fails to compile with 4.x's. */
static int ConfAlpn(void)
{
    static const char* protos[] = { "h2", "http/1.1", NULL };
    int (*confAlpn)(mbedtls_ssl_config*, const char**) =
        mbedtls_ssl_conf_alpn_protocols;
    mbedtls_ssl_config conf;
    mbedtls_ssl_context ssl;
    int ok;

    mbedtls_ssl_config_init(&conf);
    mbedtls_ssl_init(&ssl);
    ok = confAlpn(&conf, protos) == 0 &&
        confAlpn(NULL, protos) == MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
            MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0 &&
        mbedtls_ssl_setup(&ssl, &conf) == 0 &&
        mbedtls_ssl_get_alpn_protocol(&ssl) == NULL;
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    return ok;
}
#endif /* MBEDTLS_SSL_ALPN */

#if defined(MBEDTLS_SSL_SESSION_TICKETS) && defined(MBEDTLS_SSL_CLI_C) && \
    defined(MBEDTLS_SSL_PROTO_TLS1_3)
/* As in Mbed TLS 3.6, a read returns TLS 1.3 tickets only once turned on.
 * ssl_test has the reads. */
static int SignalTickets(void)
{
    mbedtls_ssl_config conf;
    int ok;

    mbedtls_ssl_config_init(&conf);
    ok = mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
            MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0 &&
        !conf.signal_tickets;
    mbedtls_ssl_conf_tls13_enable_signal_new_session_tickets(&conf,
        MBEDTLS_SSL_TLS1_3_SIGNAL_NEW_SESSION_TICKETS_ENABLED);
    ok = ok && conf.signal_tickets;
    mbedtls_ssl_conf_tls13_enable_signal_new_session_tickets(&conf,
        MBEDTLS_SSL_TLS1_3_SIGNAL_NEW_SESSION_TICKETS_DISABLED);
    ok = ok && !conf.signal_tickets;
    mbedtls_ssl_config_free(&conf);
    return ok;
}
#endif /* MBEDTLS_SSL_SESSION_TICKETS && MBEDTLS_SSL_CLI_C && TLS1_3 */

#ifdef MBEDTLS_SSL_TICKET_C
/* 3.6's ticket setup takes an RNG and an AEAD cipher. ssl_test has the
 * tickets. */
static int TicketSetup(void)
{
    static const struct {
        mbedtls_cipher_type_t cipher;
        psa_algorithm_t alg;
        size_t bits;
    } ciphers[] = {
#ifdef PSA_WANT_ALG_GCM
        { MBEDTLS_CIPHER_AES_128_GCM, PSA_ALG_GCM, 128 },
        { MBEDTLS_CIPHER_AES_256_GCM, PSA_ALG_GCM, 256 },
#endif /* PSA_WANT_ALG_GCM */
#ifdef PSA_WANT_ALG_CCM
        { MBEDTLS_CIPHER_AES_128_CCM, PSA_ALG_CCM, 128 },
#endif /* PSA_WANT_ALG_CCM */
#ifdef PSA_WANT_ALG_CHACHA20_POLY1305
        { MBEDTLS_CIPHER_CHACHA20_POLY1305, PSA_ALG_CHACHA20_POLY1305, 256 },
#endif /* PSA_WANT_ALG_CHACHA20_POLY1305 */
        { MBEDTLS_CIPHER_NONE, 0, 0 }
    };
    static const unsigned char name[4] = "abc";
    unsigned char key[32];
    mbedtls_ssl_ticket_context ctx;
    const mbedtls_ssl_ticket_key* k;
    size_t i;
    int ret;
    int ok = 1;

    memset(key, 1, sizeof(key));
    for (i = 0; ok && i < ARRAY_LEN(ciphers); i++) {
        mbedtls_ssl_ticket_init(&ctx);
        ret = mbedtls_ssl_ticket_setup(&ctx, TestRng, NULL,
            ciphers[i].cipher, 60);
        k = &ctx.MBEDTLS_PRIVATE(keys)[0];
        ok = (ciphers[i].bits == 0) ?
            ret == MBEDTLS_ERR_SSL_BAD_INPUT_DATA :
            ret == 0 && k->MBEDTLS_PRIVATE(alg) == ciphers[i].alg &&
                k->MBEDTLS_PRIVATE(key_bits) == ciphers[i].bits &&
                k->MBEDTLS_PRIVATE(lifetime) == 60 &&
                /* A short name gets the cipher error */
                mbedtls_ssl_ticket_rotate(&ctx, name, sizeof(name) - 1, key,
                    sizeof(key), 60) == MBEDTLS_ERR_CIPHER_BAD_INPUT_DATA;
        mbedtls_ssl_ticket_free(&ctx);
    }
    return ok;
}
#endif /* MBEDTLS_SSL_TICKET_C */

#ifdef MBEDTLS_SHA256_C
#ifdef MBEDTLS_SHA224_C
    #define TEST_SHA256_TYPES 2
#else
    #define TEST_SHA256_TYPES 1
#endif /* MBEDTLS_SHA224_C */
#define TEST_SHA256_LEN(is224) ((is224) ? 28U : 32U)

/* The FIPS 180-2 examples and the empty message */
static const struct {
    const char* msg;
    size_t repeat; /* updates with msg */
    const char* md[2]; /* by is224, in hex */
} sha256Kats[] = {
    { "", 1, {
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f" } },
    { "abc", 1, {
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7" } },
    { "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 1, {
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        "75388b16512776cc5dba5da1fd890150b0c6455cb4f58b1952522525" } },
    { "aaaaaaaaaa", 100000, {
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
        "20794655980c91d8bbb4c1ea97618a4bf03f42581948b2ee4ee7ad67" } }
};

static int Sha256Is(const unsigned char* md, int is224, const char* hex)
{
    char buf[2 * 32 + 1];
    size_t i;

    for (i = 0; i < TEST_SHA256_LEN(is224); i++) {
        snprintf(buf + 2 * i, 3, "%02x", md[i]);
    }
    return strcmp(buf, hex) == 0;
}

/* One context for all, so each starts after a finish */
static int Sha256Kat(void)
{
    mbedtls_sha256_context ctx;
    unsigned char md[32];
    const unsigned char* msg;
    size_t len;
    size_t i;
    size_t n;
    int is224;
    int ok = 1;

    mbedtls_sha256_init(&ctx);
    for (i = 0; ok && i < ARRAY_LEN(sha256Kats); i++) {
        msg = (const unsigned char*)sha256Kats[i].msg;
        len = strlen(sha256Kats[i].msg);
        for (is224 = 0; ok && is224 < TEST_SHA256_TYPES; is224++) {
            ok = mbedtls_sha256_starts(&ctx, is224) == 0;
            for (n = 0; ok && n < sha256Kats[i].repeat; n++) {
                ok = mbedtls_sha256_update(&ctx, msg, len) == 0;
            }
            ok = ok && mbedtls_sha256_finish(&ctx, md) == 0 &&
                Sha256Is(md, is224, sha256Kats[i].md[is224]);
            if (ok && sha256Kats[i].repeat == 1) {
                ok = mbedtls_sha256(msg, len, md, is224) == 0 &&
                    Sha256Is(md, is224, sha256Kats[i].md[is224]);
            }
        }
    }
    mbedtls_sha256_free(&ctx);
    return ok;
}

/* Three updates, split at each i and j, as one */
static int Sha256Split(void)
{
    mbedtls_sha256_context ctx;
    unsigned char msg[3 * 64 + 1];
    unsigned char want[32];
    unsigned char md[32];
    size_t i;
    size_t j;
    int is224;
    int ok = 1;

    for (i = 0; i < sizeof(msg); i++) {
        msg[i] = (unsigned char)i;
    }
    for (is224 = 0; ok && is224 < TEST_SHA256_TYPES; is224++) {
        ok = mbedtls_sha256(msg, sizeof(msg), want, is224) == 0;
        for (i = 0; ok && i <= sizeof(msg); i++) {
            for (j = i; ok && j <= sizeof(msg); j++) {
                mbedtls_sha256_init(&ctx);
                ok = mbedtls_sha256_starts(&ctx, is224) == 0 &&
                    mbedtls_sha256_update(&ctx, msg, i) == 0 &&
                    mbedtls_sha256_update(&ctx, msg + i, j - i) == 0 &&
                    mbedtls_sha256_update(&ctx, msg + j,
                        sizeof(msg) - j) == 0 &&
                    mbedtls_sha256_finish(&ctx, md) == 0 &&
                    memcmp(md, want, TEST_SHA256_LEN(is224)) == 0;
                mbedtls_sha256_free(&ctx);
            }
        }
    }
    return ok;
}

/* A clone and a struct copy each go on alone */
static int Sha256Copy(void)
{
    mbedtls_sha256_context ctx[3];
    unsigned char msg[100];
    unsigned char want[32];
    unsigned char md[32];
    const size_t shared = 70;
    size_t i;
    int ok;

    for (i = 0; i < sizeof(msg); i++) {
        msg[i] = (unsigned char)i;
    }
    for (i = 0; i < ARRAY_LEN(ctx); i++) {
        mbedtls_sha256_init(&ctx[i]);
    }
    ok = mbedtls_sha256_starts(&ctx[0], 0) == 0 &&
        mbedtls_sha256_update(&ctx[0], msg, shared) == 0;
    mbedtls_sha256_clone(&ctx[1], &ctx[0]);
    ctx[2] = ctx[0];
    for (i = 0; ok && i < ARRAY_LEN(ctx); i++) {
        ok = mbedtls_sha256_update(&ctx[i], msg + shared, 10 * (i + 1)) == 0 &&
            mbedtls_sha256_finish(&ctx[i], md) == 0 &&
            mbedtls_sha256(msg, shared + 10 * (i + 1), want, 0) == 0 &&
            memcmp(md, want, sizeof(md)) == 0;
    }
    for (i = 0; i < ARRAY_LEN(ctx); i++) {
        mbedtls_sha256_free(&ctx[i]);
    }
    return ok;
}

static int Sha256Errors(void)
{
    const int bad = MBEDTLS_ERR_SHA256_BAD_INPUT_DATA;
    mbedtls_sha256_context ctx;
    unsigned char md[32];
    int ok;

    mbedtls_sha256_init(&ctx);
    ok = mbedtls_sha256_starts(NULL, 0) == bad &&
        mbedtls_sha256_starts(&ctx, -1) == bad &&
        mbedtls_sha256_starts(&ctx, TEST_SHA256_TYPES) == bad &&
        mbedtls_sha256(md, 0, md, TEST_SHA256_TYPES) == bad &&
        mbedtls_sha256_starts(&ctx, 0) == 0 &&
        mbedtls_sha256_update(NULL, md, 1) == bad &&
        mbedtls_sha256_update(&ctx, NULL, 1) == bad &&
        mbedtls_sha256_update(&ctx, NULL, 0) == 0 &&
        mbedtls_sha256_finish(NULL, md) == bad &&
        mbedtls_sha256_finish(&ctx, NULL) == bad &&
        mbedtls_sha256_finish(&ctx, md) == 0 &&
        Sha256Is(md, 0, sha256Kats[0].md[0]);
#ifdef MBEDTLS_SHA224_C
    /* is224 not from mbedtls_sha256_init or mbedtls_sha256_starts */
    memset(&ctx, 0xFF, sizeof(ctx));
    ok = ok && mbedtls_sha256_update(&ctx, md, 1) == bad &&
        mbedtls_sha256_finish(&ctx, md) == bad;
#endif /* MBEDTLS_SHA224_C */
    mbedtls_sha256_free(&ctx);
    return ok;
}

/* As in Mbed TLS, with the input it kept */
static int Sha256FinishClears(void)
{
    mbedtls_sha256_context ctx;
    mbedtls_sha256_context zero;
    unsigned char md[32];

    memset(&zero, 0, sizeof(zero));
    mbedtls_sha256_init(&ctx);
    return mbedtls_sha256_starts(&ctx, 0) == 0 &&
        mbedtls_sha256_update(&ctx, (const unsigned char*)"abc", 3) == 0 &&
        mbedtls_sha256_finish(&ctx, md) == 0 &&
        memcmp(&ctx, &zero, sizeof(ctx)) == 0;
}

/* Counted from 2^32 - 64 bytes; the digest is from another SHA-256 */
static int Sha256LengthWrap(void)
{
    mbedtls_sha256_context ctx;
    unsigned char msg[128];
    unsigned char md[32];
    size_t i;
    int ok;

    for (i = 0; i < sizeof(msg); i++) {
        msg[i] = (unsigned char)i;
    }
    mbedtls_sha256_init(&ctx);
    ok = mbedtls_sha256_starts(&ctx, 0) == 0;
    ctx.MBEDTLS_PRIVATE(total)[0] = UINT32_MAX - 63;
    ok = ok && mbedtls_sha256_update(&ctx, msg, 100) == 0 &&
        ctx.MBEDTLS_PRIVATE(total)[0] == 36 &&
        ctx.MBEDTLS_PRIVATE(total)[1] == 1 &&
        mbedtls_sha256_update(&ctx, msg + 100, 28) == 0 &&
        ctx.MBEDTLS_PRIVATE(total)[0] == 64 &&
        ctx.MBEDTLS_PRIVATE(total)[1] == 1 &&
        mbedtls_sha256_finish(&ctx, md) == 0 &&
        Sha256Is(md, 0,
            "de14b7df3ac124c6730a089553862e82cc25b3dded14581c3fb01c2d62860dcb");
    mbedtls_sha256_free(&ctx);
    return ok;
}

/* Applications may reserve the size of Mbed TLS 3.6's */
static int Sha256ContextSize(void)
{
    size_t want = 64 + 2 * 4 + 8 * 4;

#ifdef MBEDTLS_SHA224_C
    want += sizeof(int);
#endif /* MBEDTLS_SHA224_C */
    return sizeof(mbedtls_sha256_context) == want;
}
#endif /* MBEDTLS_SHA256_C */

/* The types that set up a context, as their keys' type */
static int PkInfo(void)
{
    static const struct {
        mbedtls_pk_type_t type;
        int has;
    } types[] = {
        { MBEDTLS_PK_NONE, 0 },
        { MBEDTLS_PK_RSA, 1 },
        { MBEDTLS_PK_ECKEY, 1 },
        { MBEDTLS_PK_ECKEY_DH, 0 },
        { MBEDTLS_PK_ECDSA, 0 },
        { MBEDTLS_PK_RSA_ALT, 0 },
        { MBEDTLS_PK_RSASSA_PSS, 0 },
        { MBEDTLS_PK_ML_DSA, 0 },
        { MBEDTLS_PK_OPAQUE, 0 }
    };
    mbedtls_pk_context pk;
    size_t i;
    int ok = 1;

    for (i = 0; ok && i < ARRAY_LEN(types); i++) {
        if (types[i].has) {
            ok = PkSetupEmpty(&pk, types[i].type) &&
                mbedtls_pk_get_type(&pk) == types[i].type;
            mbedtls_pk_free(&pk);
        }
        else {
            ok = mbedtls_pk_info_from_type(types[i].type) == NULL;
        }
    }
    return ok;
}

/* Set up once, and without a key until one is generated */
static int PkSetup(void)
{
    mbedtls_pk_context pk;
    int ok;

    mbedtls_pk_init(&pk);
    ok = mbedtls_pk_get_type(&pk) == MBEDTLS_PK_NONE &&
        mbedtls_pk_ec(pk) == NULL && mbedtls_pk_rsa(pk) == NULL &&
        mbedtls_pk_setup(&pk, NULL) == MBEDTLS_ERR_PK_BAD_INPUT_DATA &&
        mbedtls_pk_setup(&pk, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)) ==
            0 &&
        mbedtls_pk_ec(pk) != NULL && mbedtls_pk_rsa(pk) == NULL &&
        mbedtls_pk_get_bitlen(&pk) == 0 && mbedtls_pk_get_len(&pk) == 0 &&
        !PkCanSign(&pk) &&
        mbedtls_pk_get_key_type(&pk) == PSA_KEY_TYPE_NONE &&
        mbedtls_pk_setup(&pk, mbedtls_pk_info_from_type(MBEDTLS_PK_RSA)) ==
            MBEDTLS_ERR_PK_BAD_INPUT_DATA &&
        mbedtls_pk_parse_public_keyfile(&pk, "ec_256_pub.der") ==
            MBEDTLS_ERR_PK_BAD_INPUT_DATA &&
        mbedtls_pk_get_type(&pk) == MBEDTLS_PK_ECKEY;
    mbedtls_pk_free(&pk);
    return ok && mbedtls_pk_get_type(&pk) == MBEDTLS_PK_NONE &&
        mbedtls_pk_get_type(NULL) == MBEDTLS_PK_NONE;
}

/* The key of a peer certificate or a public key, through a const context */
static int PkParsedKeys(void)
{
    static const struct {
        const char* file;
        int cert;
        mbedtls_pk_type_t type;
        size_t rsaLen;
        size_t len;
    } keys[] = {
        { "server2.crt", 1, MBEDTLS_PK_RSA, 256, 256 },
        { "server5.crt", 1, MBEDTLS_PK_ECKEY, 0, 32 },
        { "rsa_pkcs8_2048_public.der", 0, MBEDTLS_PK_RSA, 256, 256 },
        { "ec_256_pub.der", 0, MBEDTLS_PK_ECKEY, 0, 32 },
#if defined(WOLFSSL_HAVE_MLDSA) && !defined(WOLFSSL_MLDSA_NO_ASN1) && \
    !defined(WOLFSSL_NO_ML_DSA_44)
        { WOLFSSL_CERTS_DIR "/mldsa/mldsa44-cert.der", 1, MBEDTLS_PK_ML_DSA,
            0, 16 },
        { WOLFSSL_CERTS_DIR "/mldsa/mldsa44_pub-spki.der", 0,
            MBEDTLS_PK_ML_DSA, 0, 16 },
#endif /* WOLFSSL_HAVE_MLDSA && !WOLFSSL_MLDSA_NO_ASN1 && ML-DSA-44 */
        { "ec_x25519_pub.der", 0, MBEDTLS_PK_ECKEY, 0, 32 }
    };
    mbedtls_x509_crt crt;
    mbedtls_pk_context key;
    const mbedtls_pk_context* pk;
    size_t i;
    int ok = 1;

    for (i = 0; ok && i < ARRAY_LEN(keys); i++) {
        mbedtls_x509_crt_init(&crt);
        mbedtls_pk_init(&key);
        if (keys[i].cert) {
            ok = mbedtls_x509_crt_parse_file(&crt, keys[i].file) == 0;
            pk = &crt.pk;
        }
        else {
            ok = mbedtls_pk_parse_public_keyfile(&key, keys[i].file) == 0;
            pk = &key;
        }
        ok = ok && mbedtls_pk_get_type(pk) == keys[i].type &&
            (mbedtls_pk_ec(*pk) != NULL) ==
                (keys[i].type == MBEDTLS_PK_ECKEY) &&
            (mbedtls_pk_rsa(*pk) != NULL) == (keys[i].type == MBEDTLS_PK_RSA) &&
            mbedtls_rsa_get_len(mbedtls_pk_rsa(*pk)) == keys[i].rsaLen &&
            mbedtls_pk_get_len(pk) == keys[i].len;
        mbedtls_pk_free(&key);
        mbedtls_x509_crt_free(&crt);
    }
    return ok;
}

/* The file in buf, with the NUL that Mbed TLS takes after PEM */
static size_t ReadPem(const char* file, unsigned char* buf, size_t size)
{
    FILE* f;
    size_t len = 0;

    f = fopen(file, "rb");
    if (f != NULL) {
        len = fread(buf, 1, size - 1, f);
        (void)fclose(f);
        buf[len++] = '\0';
    }
    return len;
}

/* Counts its calls in p_rng and fails each */
static int FailRng(void* p_rng, unsigned char* output, size_t len)
{
    (void)output;
    (void)len;
    (*(int*)p_rng)++;
    return -1;
}

/* A public key written from prv is its pair, also with 3.6's RNG arguments */
static int PkCheckPairRng(const mbedtls_pk_context* prv, mbedtls_f_rng_t* rng,
    int* calls)
{
#if defined(MBEDTLS_PK_WRITE_C)
    unsigned char der[1024];
    mbedtls_pk_context pub;
    int len = mbedtls_pk_write_pubkey_der(prv, der, sizeof(der));
    int ok;

    mbedtls_pk_init(&pub);
    ok = len > 0 && mbedtls_pk_parse_public_key(&pub,
            der + sizeof(der) - len, (size_t)len) == 0 &&
        mbedtls_pk_check_pair(&pub, prv, rng, calls) == 0 &&
        mbedtls_pk_check_pair(&pub, &pub, rng, calls) ==
            MBEDTLS_ERR_PK_TYPE_MISMATCH;
    mbedtls_pk_free(&pub);
    return ok;
#else
    return mbedtls_pk_check_pair(prv, prv, rng, calls) ==
        MBEDTLS_ERR_PK_TYPE_MISMATCH;
#endif /* MBEDTLS_PK_WRITE_C */
}

/* 3.6's forms, with an RNG they do not call. The calls fail to compile with
 * 4.x's. */
static int PkParseKeyRng(void)
{
    static const struct {
        const char* file;
        mbedtls_pk_type_t type;
    } keys[] = {
        { "server2.key", MBEDTLS_PK_RSA },
        { "server5.key", MBEDTLS_PK_ECKEY }
    };
    mbedtls_f_rng_t* const rng = FailRng;
    unsigned char pem[4096];
    mbedtls_pk_context byBuf;
    mbedtls_pk_context byFile;
    size_t len;
    size_t i;
    int calls = 0;
    int ok = 1;

    for (i = 0; ok && i < ARRAY_LEN(keys); i++) {
        mbedtls_pk_init(&byBuf);
        mbedtls_pk_init(&byFile);
        len = ReadPem(keys[i].file, pem, sizeof(pem));
        ok = mbedtls_pk_parse_key(&byBuf, pem, len, NULL, 0, rng,
                &calls) == 0 &&
            mbedtls_pk_parse_keyfile(&byFile, keys[i].file, NULL, rng,
                &calls) == 0 &&
            mbedtls_pk_get_type(&byBuf) == keys[i].type &&
            mbedtls_pk_get_type(&byFile) == keys[i].type &&
            PkCanSign(&byBuf) && PkCanSign(&byFile) &&
            PkCheckPairRng(&byBuf, rng, &calls);
        mbedtls_pk_free(&byBuf);
        mbedtls_pk_free(&byFile);
    }
    mbedtls_pk_init(&byBuf);
    ok = ok && mbedtls_pk_parse_key(&byBuf, pem, 0, NULL, 0, rng,
            &calls) == MBEDTLS_ERR_PK_KEY_INVALID_FORMAT &&
        mbedtls_pk_parse_keyfile(&byBuf, "missing.key", NULL, rng,
            &calls) == MBEDTLS_ERR_PK_FILE_IO_ERROR;
    mbedtls_pk_free(&byBuf);
    return ok && calls == 0;
}

/* As for a self-signed certificate */
static int EcpGenKey(void)
{
    static const struct {
        mbedtls_ecp_group_id id;
        size_t bits;
    } groups[] = {
        { MBEDTLS_ECP_DP_SECP256R1, 256 },
        { MBEDTLS_ECP_DP_SECP384R1, 384 },
        { MBEDTLS_ECP_DP_SECP521R1, 521 }
    };
    mbedtls_pk_context pk;
    size_t i;
    int ok = 1;

    for (i = 0; ok && i < ARRAY_LEN(groups); i++) {
        ok = PkSetupEmpty(&pk, MBEDTLS_PK_ECKEY) &&
            mbedtls_ecp_gen_key(groups[i].id, mbedtls_pk_ec(pk), TestRng,
                NULL) == 0 &&
            mbedtls_pk_get_type(&pk) == MBEDTLS_PK_ECKEY &&
            mbedtls_pk_get_bitlen(&pk) == groups[i].bits && PkCanSign(&pk);
        mbedtls_pk_free(&pk);
    }
    return ok;
}

/* A new key replaces the one before. A failure keeps it. */
static int EcpGenKeyAgain(void)
{
    static const mbedtls_ecp_group_id unavailable[] = {
        MBEDTLS_ECP_DP_NONE, MBEDTLS_ECP_DP_CURVE25519, MBEDTLS_ECP_DP_CURVE448
    };
    mbedtls_pk_context pk;
    unsigned char first[256];
    size_t firstLen = 0;
    const unsigned char* der = NULL;
    size_t i;
    int ok;

    ok = PkSetupEmpty(&pk, MBEDTLS_PK_ECKEY) &&
        mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(pk),
            TestRng, NULL) == 0 &&
        pk.der_len <= sizeof(first);
    if (ok) {
        firstLen = pk.der_len;
        memcpy(first, pk.der, firstLen);
    }
    ok = ok && mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1,
            mbedtls_pk_ec(pk), TestRng, NULL) == 0 &&
        (pk.der_len != firstLen || memcmp(pk.der, first, firstLen) != 0);
    der = pk.der;
    for (i = 0; ok && i < ARRAY_LEN(unavailable); i++) {
        ok = mbedtls_ecp_gen_key(unavailable[i], mbedtls_pk_ec(pk), TestRng,
            NULL) == MBEDTLS_ERR_ECP_FEATURE_UNAVAILABLE;
    }
    ok = ok && mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, NULL, TestRng,
            NULL) == MBEDTLS_ERR_ECP_BAD_INPUT_DATA &&
        pk.der == der && mbedtls_pk_get_bitlen(&pk) == 256;
    mbedtls_pk_free(&pk);
    return ok;
}

static int allocs;
static int failAt;
static wolfSSL_Malloc_cb origMalloc;
static wolfSSL_Free_cb origFree;
static wolfSSL_Realloc_cb origRealloc;

static void* FailAtMalloc(size_t size)
{
    return (++allocs == failAt) ? NULL : malloc(size);
}

/* Counts wolfSSL's allocations, failing allocation number fail (0: none) */
static void AllocsHook(int fail)
{
    (void)wolfSSL_GetAllocators(&origMalloc, &origFree, &origRealloc);
    (void)wolfSSL_SetAllocators(FailAtMalloc, origFree, origRealloc);
    allocs = 0;
    failAt = fail;
}

/* Returns whether the failing allocation was reached */
static int AllocsUnhook(void)
{
    (void)wolfSSL_SetAllocators(origMalloc, origFree, origRealloc);
    return failAt > 0 && allocs >= failAt;
}

static int EcpGenP256(mbedtls_pk_context* pk)
{
    return mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(*pk),
        TestRng, NULL);
}

static int RsaGen1024(mbedtls_pk_context* pk)
{
    return mbedtls_rsa_gen_key(mbedtls_pk_rsa(*pk), TestRng, NULL, 1024,
        65537);
}

static const struct {
    mbedtls_pk_type_t type;
    int (*gen)(mbedtls_pk_context* pk);
    psa_key_type_t keyType;
} gens[] = {
    { MBEDTLS_PK_ECKEY, EcpGenP256,
        PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1) },
    { MBEDTLS_PK_RSA, RsaGen1024, PSA_KEY_TYPE_RSA_KEY_PAIR }
};

/* Before psa_crypto_init(): a key, or no key in builds that need init */
static int GenKeyNotReady(void)
{
    mbedtls_pk_context pk;
    size_t i;
    int ret;
    int ok = 1;

    for (i = 0; ok && i < ARRAY_LEN(gens); i++) {
        ok = PkSetupEmpty(&pk, gens[i].type);
        ret = ok ? gens[i].gen(&pk) : -1;
        ok = (ret == 0 && mbedtls_pk_get_bitlen(&pk) > 0) ||
            (ret == PSA_ERROR_BAD_STATE && mbedtls_pk_get_bitlen(&pk) == 0);
        mbedtls_pk_free(&pk);
    }
    return ok;
}

/* Each allocation in turn fails, keeping the key before, until a key is
 * generated with none failing */
static int GenKeyFailEachAlloc(void)
{
    mbedtls_pk_context pk;
    const unsigned char* der;
    size_t i;
    int fail;
    int fired;
    int ret;
    int ok = 1;

    for (i = 0; ok && i < ARRAY_LEN(gens); i++) {
        ok = PkSetupEmpty(&pk, gens[i].type) && gens[i].gen(&pk) == 0;
        for (fail = 1, fired = 1; ok && fired && fail < 200; fail++) {
            der = pk.der;
            AllocsHook(fail);
            ret = gens[i].gen(&pk);
            fired = AllocsUnhook();
            ok = (ret == 0 && pk.der != der) || (fired &&
                ret == PSA_ERROR_INSUFFICIENT_MEMORY && pk.der == der);
            if (!ok) {
                printf("type %d, allocation %d failed: returned %d\n",
                    (int)gens[i].type, fail, ret);
            }
        }
        ok = ok && !fired;
        mbedtls_pk_free(&pk);
    }
    return ok;
}

static int RsaGenKey(void)
{
    static const struct {
        unsigned int nbits;
        int exponent;
    } bad[] = {
        { 2048, 1 },
        { 2048, 2 },
        { 2048, 4 },
        { 2047, 65537 },
        { MBEDTLS_RSA_GEN_KEY_MIN_BITS - 2, 65537 },
        { 1U << 20, 65537 }
    };
    mbedtls_pk_context pk;
    const unsigned char* der;
    size_t i;
    int ret;
    int ok;

    ok = PkSetupEmpty(&pk, MBEDTLS_PK_RSA) && !PkCanSign(&pk);
    for (i = 0; ok && i < ARRAY_LEN(bad); i++) {
        ok = mbedtls_rsa_gen_key(mbedtls_pk_rsa(pk), TestRng, NULL,
            bad[i].nbits, bad[i].exponent) == MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }
    ok = ok && mbedtls_pk_get_bitlen(&pk) == 0 &&
        mbedtls_rsa_gen_key(NULL, TestRng, NULL, 2048, 65537) ==
            MBEDTLS_ERR_RSA_BAD_INPUT_DATA &&
        mbedtls_rsa_gen_key(mbedtls_pk_rsa(pk), TestRng, NULL, 2048, 65537) ==
            0 &&
        mbedtls_pk_get_type(&pk) == MBEDTLS_PK_RSA &&
        mbedtls_pk_get_bitlen(&pk) == 2048 &&
        mbedtls_rsa_get_len(mbedtls_pk_rsa(pk)) == 256 && PkCanSign(&pk);
    /* Not a multiple of 16 bits, refused before generating */
    der = pk.der;
    AllocsHook(0);
    ret = mbedtls_rsa_gen_key(mbedtls_pk_rsa(pk), TestRng, NULL, 2050, 65537);
    (void)AllocsUnhook();
    ok = ok && ret == MBEDTLS_ERR_RSA_KEY_GEN_FAILED && allocs == 0 &&
        pk.der == der && mbedtls_pk_get_bitlen(&pk) == 2048;
    mbedtls_pk_free(&pk);
    return ok;
}


/* An OID and the ID it names */
typedef struct {
    const char* oid;
    size_t len;
    int id;
} TestOid;

#define TEST_OID(s, id) { s, sizeof(s) - 1, id }

static const TestOid pkAlgs[] = {
    TEST_OID("\x2A\x86\x48\x86\xF7\x0D\x01\x01\x01", MBEDTLS_PK_RSA),
    TEST_OID("\x2A\x86\x48\xCE\x3D\x02\x01", MBEDTLS_PK_ECKEY),
    TEST_OID("\x2B\x81\x04\x01\x0C", MBEDTLS_PK_ECKEY_DH)
};

static const TestOid ecGrps[] = {
    TEST_OID("\x2A\x86\x48\xCE\x3D\x03\x01\x01", MBEDTLS_ECP_DP_SECP192R1),
    TEST_OID("\x2B\x81\x04\x00\x21", MBEDTLS_ECP_DP_SECP224R1),
    TEST_OID("\x2A\x86\x48\xCE\x3D\x03\x01\x07", MBEDTLS_ECP_DP_SECP256R1),
    TEST_OID("\x2B\x81\x04\x00\x22", MBEDTLS_ECP_DP_SECP384R1),
    TEST_OID("\x2B\x81\x04\x00\x23", MBEDTLS_ECP_DP_SECP521R1),
    TEST_OID("\x2B\x81\x04\x00\x1F", MBEDTLS_ECP_DP_SECP192K1),
    TEST_OID("\x2B\x81\x04\x00\x20", MBEDTLS_ECP_DP_SECP224K1),
    TEST_OID("\x2B\x81\x04\x00\x0A", MBEDTLS_ECP_DP_SECP256K1),
    TEST_OID("\x2B\x24\x03\x03\x02\x08\x01\x01\x07", MBEDTLS_ECP_DP_BP256R1),
    TEST_OID("\x2B\x24\x03\x03\x02\x08\x01\x01\x0B", MBEDTLS_ECP_DP_BP384R1),
    TEST_OID("\x2B\x24\x03\x03\x02\x08\x01\x01\x0D", MBEDTLS_ECP_DP_BP512R1)
};

static mbedtls_asn1_buf TestOidBuf(const TestOid* t)
{
    mbedtls_asn1_buf buf;

    buf.tag = MBEDTLS_ASN1_OID;
    buf.len = t->len;
    buf.p = (unsigned char*)t->oid;
    return buf;
}

/* The OID lookups, with the IDs as int */
static int PkAlgOf(const mbedtls_asn1_buf* oid, int* id)
{
    mbedtls_pk_type_t type = MBEDTLS_PK_NONE;
    int ret = mbedtls_oid_get_pk_alg(oid, &type);

    *id = (int)type;
    return ret;
}

static int PkAlgOid(int id, const char** oid, size_t* len)
{
    return mbedtls_oid_get_oid_by_pk_alg((mbedtls_pk_type_t)id, oid, len);
}

static int EcGrpOf(const mbedtls_asn1_buf* oid, int* id)
{
    mbedtls_ecp_group_id grp = MBEDTLS_ECP_DP_NONE;
    int ret = mbedtls_oid_get_ec_grp(oid, &grp);

    *id = (int)grp;
    return ret;
}

static int EcGrpOid(int id, const char** oid, size_t* len)
{
    return mbedtls_oid_get_oid_by_ec_grp((mbedtls_ecp_group_id)id, oid, len);
}

/* oids map both ways; the IDs in noOid and the OID notIn are not found */
static int OidTable(const TestOid* oids, size_t n, const int* noOid,
    size_t noOidCount, const TestOid* notIn,
    int (*idOf)(const mbedtls_asn1_buf*, int*),
    int (*oidOf)(int, const char**, size_t*))
{
    mbedtls_asn1_buf buf;
    const char* oid;
    size_t len;
    size_t i;
    int id;
    int ok = 1;

    for (i = 0; ok && i < n; i++) {
        buf = TestOidBuf(&oids[i]);
        oid = NULL;
        len = 0;
        ok = idOf(&buf, &id) == 0 && id == oids[i].id &&
            oidOf(oids[i].id, &oid, &len) == 0 && len == oids[i].len &&
            memcmp(oid, oids[i].oid, len) == 0;
    }
    for (i = 0; ok && i < noOidCount; i++) {
        ok = oidOf(noOid[i], &oid, &len) == MBEDTLS_ERR_OID_NOT_FOUND;
    }
    buf = TestOidBuf(notIn);
    ok = ok && idOf(&buf, &id) == MBEDTLS_ERR_OID_NOT_FOUND;
    /* A prefix of an OID in the table */
    buf = TestOidBuf(&oids[0]);
    buf.len--;
    return ok && idOf(&buf, &id) == MBEDTLS_ERR_OID_NOT_FOUND &&
        idOf(NULL, &id) == MBEDTLS_ERR_OID_NOT_FOUND;
}

/* NULL in a case is no text */
static int SameText(const char* got, const char* want)
{
    return (got == NULL || want == NULL) ? got == want :
        strcmp(got, want) == 0;
}

static int ErrorParts(void)
{
    static const struct {
        int code;
        const char* high;
        const char* low;
    } errs[] = {
        { MBEDTLS_ERR_X509_INVALID_DATE,
            "X509 - The date tag or value is invalid", NULL },
        { MBEDTLS_ERR_NET_SOCKET_FAILED, NULL,
            "NET - Failed to open a socket" },
        { MBEDTLS_ERR_OID_NOT_FOUND, NULL, "OID - OID is not found" },
        { MBEDTLS_ERR_PK_FILE_IO_ERROR + MBEDTLS_ERR_NET_SOCKET_FAILED,
            "PK - Read/write of file failed",
            "NET - Failed to open a socket" },
        { -(MBEDTLS_ERR_X509_INVALID_DATE),
            "X509 - The date tag or value is invalid", NULL },
        { -0x88FF, NULL, NULL },
        { MBEDTLS_ERR_ECP_FEATURE_UNAVAILABLE, NULL, NULL },
        { 0, NULL, NULL },
        { INT_MIN, NULL, NULL }
    };
    size_t i;
    int ok = 1;

    for (i = 0; ok && i < ARRAY_LEN(errs); i++) {
        ok = SameText(mbedtls_high_level_strerr(errs[i].code), errs[i].high) &&
            SameText(mbedtls_low_level_strerr(errs[i].code), errs[i].low);
    }
    return ok;
}

/* The short names of a certificate's subject, as a DN printer finds them */
static int OidShortNames(void)
{
    static const char* const want[] = { "C", "O", "CN" };
    static const TestOid unknown = TEST_OID("\x55\x04\x63", 0);
    const mbedtls_x509_name* name;
    const char* shortName = NULL;
    mbedtls_asn1_buf buf = TestOidBuf(&unknown);
    mbedtls_x509_crt crt;
    size_t i = 0;
    int ok;

    mbedtls_x509_crt_init(&crt);
    ok = mbedtls_x509_crt_parse_file(&crt, "server5.crt") == 0;
    for (name = &crt.subject; ok && name != NULL; name = name->next) {
        ok = i < ARRAY_LEN(want) &&
            mbedtls_oid_get_attr_short_name(&name->oid, &shortName) == 0 &&
            strcmp(shortName, want[i++]) == 0;
    }
    mbedtls_x509_crt_free(&crt);
    shortName = NULL;
    return ok && i == ARRAY_LEN(want) &&
        mbedtls_oid_get_attr_short_name(&buf, &shortName) ==
        MBEDTLS_ERR_OID_NOT_FOUND &&
        mbedtls_oid_get_attr_short_name(NULL, &shortName) ==
        MBEDTLS_ERR_OID_NOT_FOUND && shortName == NULL;
}

static int OidNumericTooSmall(void)
{
    mbedtls_asn1_buf buf = TestOidBuf(&pkAlgs[0]);
    char str[4];

    return mbedtls_oid_get_numeric_string(str, sizeof(str), &buf) ==
        MBEDTLS_ERR_OID_BUF_TOO_SMALL;
}

static int OidPkAlgs(void)
{
    static const int noOid[] = {
        MBEDTLS_PK_NONE, MBEDTLS_PK_ECDSA, MBEDTLS_PK_RSASSA_PSS,
        MBEDTLS_PK_ML_DSA
    };
    /* Key OIDs that 3.6 does not name: RSASSA-PSS, X25519 and ML-DSA-44 */
    static const TestOid notIn[] = {
        TEST_OID("\x2A\x86\x48\x86\xF7\x0D\x01\x01\x0A", 0),
        TEST_OID("\x2B\x65\x6E", 0),
        TEST_OID("\x60\x86\x48\x01\x65\x03\x04\x03\x11", 0)
    };
    mbedtls_asn1_buf buf;
    size_t i;
    int id;
    int ok = OidTable(pkAlgs, ARRAY_LEN(pkAlgs), noOid, ARRAY_LEN(noOid),
        &ecGrps[0], PkAlgOf, PkAlgOid);

    for (i = 0; ok && i < ARRAY_LEN(notIn); i++) {
        buf = TestOidBuf(&notIn[i]);
        ok = PkAlgOf(&buf, &id) == MBEDTLS_ERR_OID_NOT_FOUND;
    }
    return ok;
}

static int OidEcGrps(void)
{
    static const int noOid[] = {
        MBEDTLS_ECP_DP_NONE, MBEDTLS_ECP_DP_CURVE25519, MBEDTLS_ECP_DP_CURVE448
    };

    return OidTable(ecGrps, ARRAY_LEN(ecGrps), noOid, ARRAY_LEN(noOid),
        &pkAlgs[0], EcGrpOf, EcGrpOid);
}

#define TEST_SIG(s, md, pk) { s, sizeof(s) - 1, md, pk }

/* The signature algorithms of 3.6, SHA-3 with RSA and ECDSA, and ML-DSA */
static const struct {
    const char* oid;
    size_t len;
    mbedtls_md_type_t md;
    mbedtls_pk_type_t pk;
} sigAlgs[] = {
    TEST_SIG("\x2A\x86\x48\x86\xF7\x0D\x01\x01\x04", MBEDTLS_MD_MD5,
        MBEDTLS_PK_RSA),
    TEST_SIG("\x2A\x86\x48\x86\xF7\x0D\x01\x01\x05", MBEDTLS_MD_SHA1,
        MBEDTLS_PK_RSA),
    TEST_SIG("\x2A\x86\x48\x86\xF7\x0D\x01\x01\x0E", MBEDTLS_MD_SHA224,
        MBEDTLS_PK_RSA),
    TEST_SIG("\x2A\x86\x48\x86\xF7\x0D\x01\x01\x0B", MBEDTLS_MD_SHA256,
        MBEDTLS_PK_RSA),
    TEST_SIG("\x2A\x86\x48\x86\xF7\x0D\x01\x01\x0C", MBEDTLS_MD_SHA384,
        MBEDTLS_PK_RSA),
    TEST_SIG("\x2A\x86\x48\x86\xF7\x0D\x01\x01\x0D", MBEDTLS_MD_SHA512,
        MBEDTLS_PK_RSA),
    TEST_SIG("\x2B\x0E\x03\x02\x1D", MBEDTLS_MD_SHA1, MBEDTLS_PK_RSA),
    TEST_SIG("\x2A\x86\x48\xCE\x3D\x04\x01", MBEDTLS_MD_SHA1,
        MBEDTLS_PK_ECDSA),
    TEST_SIG("\x2A\x86\x48\xCE\x3D\x04\x03\x01", MBEDTLS_MD_SHA224,
        MBEDTLS_PK_ECDSA),
    TEST_SIG("\x2A\x86\x48\xCE\x3D\x04\x03\x02", MBEDTLS_MD_SHA256,
        MBEDTLS_PK_ECDSA),
    TEST_SIG("\x2A\x86\x48\xCE\x3D\x04\x03\x03", MBEDTLS_MD_SHA384,
        MBEDTLS_PK_ECDSA),
    TEST_SIG("\x2A\x86\x48\xCE\x3D\x04\x03\x04", MBEDTLS_MD_SHA512,
        MBEDTLS_PK_ECDSA),
    TEST_SIG("\x2A\x86\x48\x86\xF7\x0D\x01\x01\x0A", MBEDTLS_MD_NONE,
        MBEDTLS_PK_RSASSA_PSS),
    TEST_SIG("\x60\x86\x48\x01\x65\x03\x04\x03\x0D", MBEDTLS_MD_SHA3_224,
        MBEDTLS_PK_RSA),
    TEST_SIG("\x60\x86\x48\x01\x65\x03\x04\x03\x0E", MBEDTLS_MD_SHA3_256,
        MBEDTLS_PK_RSA),
    TEST_SIG("\x60\x86\x48\x01\x65\x03\x04\x03\x0F", MBEDTLS_MD_SHA3_384,
        MBEDTLS_PK_RSA),
    TEST_SIG("\x60\x86\x48\x01\x65\x03\x04\x03\x10", MBEDTLS_MD_SHA3_512,
        MBEDTLS_PK_RSA),
    TEST_SIG("\x60\x86\x48\x01\x65\x03\x04\x03\x09", MBEDTLS_MD_SHA3_224,
        MBEDTLS_PK_ECDSA),
    TEST_SIG("\x60\x86\x48\x01\x65\x03\x04\x03\x0A", MBEDTLS_MD_SHA3_256,
        MBEDTLS_PK_ECDSA),
    TEST_SIG("\x60\x86\x48\x01\x65\x03\x04\x03\x0B", MBEDTLS_MD_SHA3_384,
        MBEDTLS_PK_ECDSA),
    TEST_SIG("\x60\x86\x48\x01\x65\x03\x04\x03\x0C", MBEDTLS_MD_SHA3_512,
        MBEDTLS_PK_ECDSA),
    TEST_SIG("\x60\x86\x48\x01\x65\x03\x04\x03\x11", MBEDTLS_MD_NONE,
        MBEDTLS_PK_ML_DSA),
    TEST_SIG("\x60\x86\x48\x01\x65\x03\x04\x03\x12", MBEDTLS_MD_NONE,
        MBEDTLS_PK_ML_DSA),
    TEST_SIG("\x60\x86\x48\x01\x65\x03\x04\x03\x13", MBEDTLS_MD_NONE,
        MBEDTLS_PK_ML_DSA)
};

static int SigAlgIs(const mbedtls_asn1_buf* oid, mbedtls_md_type_t md,
    mbedtls_pk_type_t pk)
{
    mbedtls_md_type_t gotMd = MBEDTLS_MD_NONE;
    mbedtls_pk_type_t gotPk = MBEDTLS_PK_NONE;

    return mbedtls_oid_get_sig_alg(oid, &gotMd, &gotPk) == 0 &&
        gotMd == md && gotPk == pk;
}

/* Each signature OID and certificates', not a prefix or a key OID */
static int OidSigAlgs(void)
{
    static const struct {
        const char* file;
        mbedtls_md_type_t md;
        mbedtls_pk_type_t pk;
    } certs[] = {
        { "server5.crt", MBEDTLS_MD_SHA256, MBEDTLS_PK_ECDSA },
#if defined(WOLFSSL_HAVE_MLDSA) && !defined(WOLFSSL_MLDSA_NO_ASN1) && \
    !defined(WOLFSSL_NO_ML_DSA_44)
        { WOLFSSL_CERTS_DIR "/mldsa/mldsa44-cert.der", MBEDTLS_MD_NONE,
            MBEDTLS_PK_ML_DSA },
#endif /* WOLFSSL_HAVE_MLDSA && !WOLFSSL_MLDSA_NO_ASN1 && ML-DSA-44 */
    };
    mbedtls_asn1_buf buf;
    mbedtls_md_type_t md;
    mbedtls_pk_type_t pk;
    mbedtls_x509_crt crt;
    size_t i;
    int ok = 1;

    for (i = 0; ok && i < ARRAY_LEN(sigAlgs); i++) {
        buf.tag = MBEDTLS_ASN1_OID;
        buf.len = sigAlgs[i].len;
        buf.p = (unsigned char*)sigAlgs[i].oid;
        ok = SigAlgIs(&buf, sigAlgs[i].md, sigAlgs[i].pk);
        buf.len--;
        ok = ok && mbedtls_oid_get_sig_alg(&buf, &md, &pk) ==
            MBEDTLS_ERR_OID_NOT_FOUND;
    }
    buf = TestOidBuf(&pkAlgs[0]);
    ok = ok && mbedtls_oid_get_sig_alg(&buf, &md, &pk) ==
            MBEDTLS_ERR_OID_NOT_FOUND &&
        mbedtls_oid_get_sig_alg(NULL, &md, &pk) == MBEDTLS_ERR_OID_NOT_FOUND;
    for (i = 0; ok && i < ARRAY_LEN(certs); i++) {
        mbedtls_x509_crt_init(&crt);
        ok = mbedtls_x509_crt_parse_file(&crt, certs[i].file) == 0 &&
            SigAlgIs(&crt.sig_oid, certs[i].md, certs[i].pk);
        mbedtls_x509_crt_free(&crt);
    }
    return ok;
}

#ifdef MBEDTLS_MD_C
/* Each name 3.6 knows gives its hash's info, NULL when not in the build */
static int MdInfoFromString(void)
{
    static const struct {
        const char* name;
        mbedtls_md_type_t type;
    } names[] = {
        { "MD5", MBEDTLS_MD_MD5 },
        { "RIPEMD160", MBEDTLS_MD_RIPEMD160 },
        { "SHA1", MBEDTLS_MD_SHA1 },
        { "SHA", MBEDTLS_MD_SHA1 },
        { "SHA224", MBEDTLS_MD_SHA224 },
        { "SHA256", MBEDTLS_MD_SHA256 },
        { "SHA384", MBEDTLS_MD_SHA384 },
        { "SHA512", MBEDTLS_MD_SHA512 },
        { "SHA3-224", MBEDTLS_MD_SHA3_224 },
        { "SHA3-256", MBEDTLS_MD_SHA3_256 },
        { "SHA3-384", MBEDTLS_MD_SHA3_384 },
        { "SHA3-512", MBEDTLS_MD_SHA3_512 }
    };
    static const char* const notNames[] = {
        "", "sha256", "SHA-256", "SHA256 ", "SHA3_256"
    };
    size_t i;
    int ok = mbedtls_md_get_type(mbedtls_md_info_from_string("SHA256")) ==
            MBEDTLS_MD_SHA256 &&
        mbedtls_md_info_from_string(NULL) == NULL;

    for (i = 0; ok && i < ARRAY_LEN(names); i++) {
        ok = mbedtls_md_info_from_string(names[i].name) ==
            mbedtls_md_info_from_type(names[i].type);
    }
    for (i = 0; ok && i < ARRAY_LEN(notNames); i++) {
        ok = mbedtls_md_info_from_string(notNames[i]) == NULL;
    }
    return ok;
}
#endif /* MBEDTLS_MD_C */

static int ProfileHas(uint32_t mask, int id)
{
    return (mask & MBEDTLS_X509_ID_FLAG(id)) != 0;
}

/* Mbed TLS's values, which applications copy and change */
static int CertProfilePredefined(void)
{
    const mbedtls_x509_crt_profile* def = &mbedtls_x509_crt_profile_default;
    const mbedtls_x509_crt_profile* next = &mbedtls_x509_crt_profile_next;
    const mbedtls_x509_crt_profile* suiteb = &mbedtls_x509_crt_profile_suiteb;
    const mbedtls_x509_crt_profile* none = &mbedtls_x509_crt_profile_none;

    return def->rsa_min_bitlen == 2048 && next->rsa_min_bitlen == 2048 &&
        suiteb->rsa_min_bitlen == 0 &&
        ProfileHas(def->allowed_mds, MBEDTLS_MD_SHA3_256) &&
        !ProfileHas(def->allowed_mds, MBEDTLS_MD_SHA1) &&
        !ProfileHas(next->allowed_mds, MBEDTLS_MD_SHA3_256) &&
        def->allowed_pks == 0xFFFFFFF &&
        ProfileHas(suiteb->allowed_pks, MBEDTLS_PK_ECDSA) &&
        !ProfileHas(suiteb->allowed_pks, MBEDTLS_PK_RSA) &&
        ProfileHas(def->allowed_curves, MBEDTLS_ECP_DP_SECP256R1) &&
        !ProfileHas(def->allowed_curves, MBEDTLS_ECP_DP_SECP256K1) &&
        ProfileHas(next->allowed_curves, MBEDTLS_ECP_DP_SECP256K1) &&
        !ProfileHas(suiteb->allowed_curves, MBEDTLS_ECP_DP_SECP521R1) &&
        none->allowed_mds == 0 && none->allowed_pks == 0 &&
        none->allowed_curves == 0 && none->rsa_min_bitlen == UINT32_MAX;
}

#if defined(MBEDTLS_PK_WRITE_C)
typedef int (*WriteKey)(const mbedtls_pk_context* ctx, unsigned char* buf,
    size_t size);

static const WriteKey writers[] = {
    mbedtls_pk_write_key_der,
    mbedtls_pk_write_pubkey_der,
#if defined(MBEDTLS_BASE64_C)
    mbedtls_pk_write_key_pem,
    mbedtls_pk_write_pubkey_pem
#endif /* MBEDTLS_BASE64_C */
};

/* The public keys of two contexts, written to the end of each buffer */
static int SamePubkey(const mbedtls_pk_context* a,
    const mbedtls_pk_context* b)
{
    unsigned char bufA[512];
    unsigned char bufB[512];
    int lenA = mbedtls_pk_write_pubkey_der(a, bufA, sizeof(bufA));
    int lenB = mbedtls_pk_write_pubkey_der(b, bufB, sizeof(bufB));

    return lenA > 0 && lenA == lenB &&
        memcmp(bufA + sizeof(bufA) - lenA, bufB + sizeof(bufB) - lenB,
            (size_t)lenA) == 0;
}

/* Write a generated key and parse it back: PEM, or DER without Base64 */
static int GenKeyWrite(void)
{
    static unsigned char der[2048];
#if defined(MBEDTLS_BASE64_C)
    static unsigned char pem[4096];
#endif /* MBEDTLS_BASE64_C */
    mbedtls_pk_context pk;
    mbedtls_pk_context back;
    size_t i;
    int len;
    int ok = 1;

    for (i = 0; ok && i < ARRAY_LEN(gens); i++) {
        mbedtls_pk_init(&back);
        ok = PkSetupEmpty(&pk, gens[i].type) && gens[i].gen(&pk) == 0 &&
            mbedtls_pk_get_key_type(&pk) == gens[i].keyType;
        len = ok ? mbedtls_pk_write_key_der(&pk, der, sizeof(der)) : -1;
        ok = len > 0 && (size_t)len == pk.der_len &&
            memcmp(der + sizeof(der) - len, pk.der, pk.der_len) == 0 &&
#if defined(MBEDTLS_BASE64_C)
            mbedtls_pk_write_key_pem(&pk, pem, sizeof(pem)) == 0 &&
            mbedtls_pk_parse_key(&back, pem, strlen((char*)pem) + 1, NULL,
                0, TestRng, NULL) == 0 &&
#else
            mbedtls_pk_parse_key(&back, der + sizeof(der) - len, (size_t)len,
                NULL, 0, TestRng, NULL) == 0 &&
#endif /* MBEDTLS_BASE64_C */
            mbedtls_pk_get_type(&back) == gens[i].type &&
            mbedtls_pk_write_key_der(&back, der, sizeof(der)) == len &&
            memcmp(der + sizeof(der) - len, pk.der, pk.der_len) == 0 &&
            SamePubkey(&pk, &back);
        mbedtls_pk_free(&back);
        mbedtls_pk_free(&pk);
    }
    return ok;
}

/* Each allocation in turn fails, until the key is written with none failing */
static int PkWriteFailEachAlloc(void)
{
    unsigned char buf[2048];
    mbedtls_pk_context pk;
    size_t i;
    size_t j;
    int fail;
    int fired;
    int ret;
    int ok = 1;

    for (i = 0; ok && i < ARRAY_LEN(gens); i++) {
        ok = PkSetupEmpty(&pk, gens[i].type) && gens[i].gen(&pk) == 0;
        for (j = 0; ok && j < ARRAY_LEN(writers); j++) {
            for (fail = 1, fired = 1; ok && fired && fail < 200; fail++) {
                AllocsHook(fail);
                ret = writers[j](&pk, buf, sizeof(buf));
                fired = AllocsUnhook();
                ok = ret >= 0 ||
                    (fired && ret == PSA_ERROR_INSUFFICIENT_MEMORY);
                if (!ok) {
                    printf("type %d, writer %u, allocation %d failed: "
                        "returned %d\n", (int)gens[i].type, (unsigned)j,
                        fail, ret);
                }
            }
            ok = ok && !fired;
        }
        mbedtls_pk_free(&pk);
    }
    return ok;
}

/* mbedtls_pk_write_pubkey() writes the public key backward from *p, as in
 * the SubjectPublicKeyInfo's BIT STRING: PKCS #1 for RSA, a point for EC */
static int PkWritePubkey(void)
{
    static const struct {
        const char* file;
        int prv;
        int len;
    } keys[] = {
        { "rsa_pkcs8_2048_public.der", 0, 270 },
        { "server5.key.der", 1, 65 },
        { "ec_256_pub.der", 0, 65 },
        { "ec_x25519_pub.der", 0, 32 },
        { "ec_x448_pub.der", 0, 56 }
    };
    unsigned char buf[512];
    unsigned char spki[512];
    mbedtls_pk_context pk;
    unsigned char* p;
    size_t i;
    int spkiLen;
    int len;
    int ok;

    mbedtls_pk_init(&pk);
    p = buf + sizeof(buf);
    ok = mbedtls_pk_write_pubkey(&p, buf, &pk) ==
            MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE && p == buf + sizeof(buf);
    for (i = 0; ok && i < ARRAY_LEN(keys); i++) {
        mbedtls_pk_init(&pk);
        ok = (keys[i].prv ?
            mbedtls_pk_parse_keyfile(&pk, keys[i].file, NULL, TestRng,
                NULL) :
            mbedtls_pk_parse_public_keyfile(&pk, keys[i].file)) == 0;
        /* One byte short, then just enough */
        p = buf + keys[i].len - 1;
        ok = ok && mbedtls_pk_write_pubkey(&p, buf, &pk) ==
                MBEDTLS_ERR_ASN1_BUF_TOO_SMALL &&
            p == buf + keys[i].len - 1;
        p = buf + keys[i].len;
        len = ok ? mbedtls_pk_write_pubkey(&p, buf, &pk) : -1;
        spkiLen = mbedtls_pk_write_pubkey_der(&pk, spki, sizeof(spki));
        ok = len == keys[i].len && p == buf && spkiLen > len &&
            spki[sizeof(spki) - len - 1] == 0 &&
            memcmp(buf, spki + sizeof(spki) - len, (size_t)len) == 0;
        mbedtls_pk_free(&pk);
    }
    return ok;
}
#endif /* MBEDTLS_PK_WRITE_C */

static const struct {
    const char* name;
    int (*test)(void);
} cases[] = {
    { "version 3.6.8", Version },
#ifndef MBEDTLS_DEPRECATED_REMOVED
    { "version ranges by major and minor", VersionsMajorMinor },
#endif /* !MBEDTLS_DEPRECATED_REMOVED */
    { "strerror of the ctr_drbg, entropy and sha256 codes", Strerror },
#ifdef MBEDTLS_ENTROPY_C
    { "entropy output", EntropyOutput },
    { "entropy source", EntropySource },
    { "entropy threshold not reached", EntropyThresholdNotReached },
    { "entropy max sources", EntropyMaxSources },
#endif /* MBEDTLS_ENTROPY_C */
#ifdef MBEDTLS_CTR_DRBG_C
    { "ctr_drbg entropy calls", DrbgEntropyCalls },
    { "ctr_drbg reseed interval", DrbgReseedInterval },
    { "ctr_drbg errors", DrbgErrors },
    { "ctr_drbg NULL input", DrbgNullInput },
    { "ctr_drbg own seed", DrbgOwnSeed },
#ifdef MBEDTLS_ENTROPY_C
    { "ctr_drbg random", DrbgRandom },
    { "ctr_drbg entropy source error", DrbgSourceError },
    { "ssl_conf_rng", ConfRng },
#endif /* MBEDTLS_ENTROPY_C */
#endif /* MBEDTLS_CTR_DRBG_C */
#ifdef MBEDTLS_SSL_ALPN
    { "ssl_conf_alpn_protocols", ConfAlpn },
#endif /* MBEDTLS_SSL_ALPN */
#if defined(MBEDTLS_SSL_SESSION_TICKETS) && defined(MBEDTLS_SSL_CLI_C) && \
    defined(MBEDTLS_SSL_PROTO_TLS1_3)
    { "TLS 1.3 tickets signaled only once turned on", SignalTickets },
#endif /* MBEDTLS_SSL_SESSION_TICKETS && MBEDTLS_SSL_CLI_C && TLS1_3 */
#ifdef MBEDTLS_SSL_TICKET_C
    { "ticket setup with an RNG and a cipher", TicketSetup },
#endif /* MBEDTLS_SSL_TICKET_C */
#ifdef MBEDTLS_SHA256_C
    { "sha256 known answers", Sha256Kat },
    { "sha256 updates split at each length", Sha256Split },
    { "sha256_clone and struct copy", Sha256Copy },
    { "sha256 errors", Sha256Errors },
    { "sha256_finish clears the context", Sha256FinishClears },
    { "sha256 input length past 2^32 bytes", Sha256LengthWrap },
    { "sha256 context the size of Mbed TLS 3.6's", Sha256ContextSize },
#endif /* MBEDTLS_SHA256_C */
#ifdef MBEDTLS_MD_C
    { "md_info_from_string", MdInfoFromString },
#endif /* MBEDTLS_MD_C */
    { "pk_info_from_type", PkInfo },
    { "pk_setup", PkSetup },
    { "pk_ec, pk_rsa and pk_get_len of parsed keys", PkParsedKeys },
    { "pk_parse_key and pk_parse_keyfile with an RNG", PkParseKeyRng },
    { "ecp_gen_key", EcpGenKey },
    { "ecp_gen_key again and errors", EcpGenKeyAgain },
    { "ecp_gen_key and rsa_gen_key with each allocation failing",
        GenKeyFailEachAlloc },
    { "rsa_gen_key", RsaGenKey },
    { "high_level_strerr and low_level_strerr", ErrorParts },
    { "oid_get_attr_short_name", OidShortNames },
    { "oid_get_numeric_string too small", OidNumericTooSmall },
    { "oid_get_pk_alg and oid_get_oid_by_pk_alg", OidPkAlgs },
    { "oid_get_ec_grp and oid_get_oid_by_ec_grp", OidEcGrps },
    { "oid_get_sig_alg", OidSigAlgs },
    { "x509_crt_profile predefined profiles", CertProfilePredefined },
#if defined(MBEDTLS_PK_WRITE_C)
    { "pk_write of generated keys", GenKeyWrite },
    { "pk_write with each allocation failing", PkWriteFailEachAlloc },
    { "pk_write_pubkey", PkWritePubkey }
#endif /* MBEDTLS_PK_WRITE_C */
};

/* 1 for a failure */
static int Run(const char* name, int (*test)(void))
{
    int ok = test();

    printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
    return !ok;
}

int main(void)
{
    size_t i;
    int fails;

    fails = Run("ecp_gen_key and rsa_gen_key before psa_crypto_init",
        GenKeyNotReady);
    if (psa_crypto_init() != PSA_SUCCESS) {
        printf("FAIL: psa_crypto_init\n");
        return 1;
    }
    for (i = 0; i < ARRAY_LEN(cases); i++) {
        fails += Run(cases[i].name, cases[i].test);
    }
    mbedtls_psa_crypto_free();
    return (fails == 0) ? 0 : 1;
}
