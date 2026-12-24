/* mbedtls3.c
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

/* Mbed TLS 3.6 names that 4.x removed or made private (MBEDTLS_COMPAT=1), for
 * applications built with WOLFPSA_MBEDTLS_3. Defined here before any include,
 * so the 3.6 declarations are checked against these functions. */

#ifndef WOLFPSA_MBEDTLS_3
    #define WOLFPSA_MBEDTLS_3
#endif /* !WOLFPSA_MBEDTLS_3 */
/* Plain names for the fields Mbed TLS makes private */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif /* HAVE_CONFIG_H */

#include "psa_config.h"

#if defined(WOLFSSL_PSA_ENGINE) && defined(WOLFPSA_MBEDTLS_COMPAT)

#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/logging.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/rsa.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfpsa/psa_engine.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/error.h>
#include <mbedtls/oid.h>
#include <mbedtls/pk.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/sha256.h>
#include <mbedtls/ssl.h>
#include "psa_tf_psa_internal.h"
#include "mbedtls_compat_internal.h"

#if defined(MBEDTLS_SSL_TLS_C) && !defined(MBEDTLS_DEPRECATED_REMOVED)
/* By the bytes of the TLS version */
void mbedtls_ssl_conf_min_version(mbedtls_ssl_config* conf, int major,
    int minor)
{
    WOLFSSL_ENTER("mbedtls_ssl_conf_min_version");

    mbedtls_ssl_conf_min_tls_version(conf,
        (mbedtls_ssl_protocol_version)((major << 8) | minor));
}

void mbedtls_ssl_conf_max_version(mbedtls_ssl_config* conf, int major,
    int minor)
{
    WOLFSSL_ENTER("mbedtls_ssl_conf_max_version");

    mbedtls_ssl_conf_max_tls_version(conf,
        (mbedtls_ssl_protocol_version)((major << 8) | minor));
}
#endif /* MBEDTLS_SSL_TLS_C && !MBEDTLS_DEPRECATED_REMOVED */

#ifdef MBEDTLS_SSL_TLS_C
/* wolfSSL draws its own random numbers */
void mbedtls_ssl_conf_rng(mbedtls_ssl_config* conf, mbedtls_f_rng_t* f_rng,
    void* p_rng)
{
    WOLFSSL_ENTER("mbedtls_ssl_conf_rng");

    (void)conf;
    (void)f_rng;
    (void)p_rng;
}
#endif /* MBEDTLS_SSL_TLS_C */

#if defined(MBEDTLS_SSL_SESSION_TICKETS) && defined(MBEDTLS_SSL_CLI_C) && \
    defined(MBEDTLS_SSL_PROTO_TLS1_3)
void mbedtls_ssl_conf_tls13_enable_signal_new_session_tickets(
    mbedtls_ssl_config* conf, int signal_new_session_tickets)
{
    WOLFSSL_ENTER("mbedtls_ssl_conf_tls13_enable_signal_new_session_tickets");

    if (conf != NULL) {
        conf->signal_tickets = signal_new_session_tickets !=
            MBEDTLS_SSL_TLS1_3_SIGNAL_NEW_SESSION_TICKETS_DISABLED;
    }
}
#endif /* MBEDTLS_SSL_SESSION_TICKETS && MBEDTLS_SSL_CLI_C && TLS1_3 */

#ifdef MBEDTLS_ENTROPY_C
#ifdef MBEDTLS_ENTROPY_SHA512_ACCUMULATOR
#define MBED_ENTROPY_HASH WC_HASH_TYPE_SHA512
#else
#define MBED_ENTROPY_HASH WC_HASH_TYPE_SHA256
#endif /* MBEDTLS_ENTROPY_SHA512_ACCUMULATOR */
/* As Mbed TLS: polls before failing, and the platform source's threshold */
#define MBED_ENTROPY_MAX_LOOP    256
#define MBED_ENTROPY_MIN_DEFAULT 32

/* The default source, in place of Mbed TLS's platform source */
static int MbedEntropyDefault(void* data, unsigned char* output, size_t len,
    size_t* olen)
{
#if defined(CUSTOM_RAND_GENERATE_BLOCK) || defined(WC_RNG_SEED_CB)
    /* No wc_GenerateSeed, or not the seed source the RNG uses */
    WC_RNG rng;
#else
    OS_Seed os;
#endif /* CUSTOM_RAND_GENERATE_BLOCK || WC_RNG_SEED_CB */
    int ret;

    (void)data;
#if defined(CUSTOM_RAND_GENERATE_BLOCK) || defined(WC_RNG_SEED_CB)
    ret = wc_InitRng_ex(&rng, NULL, wolfPSA_GetDefaultDevID());
    if (ret == 0) {
        ret = wc_RNG_GenerateBlock(&rng, output, (word32)len);
        (void)wc_FreeRng(&rng);
    }
#else
    XMEMSET(&os, 0, sizeof(os));
    ret = wc_GenerateSeed(&os, output, (word32)len);
#endif /* CUSTOM_RAND_GENERATE_BLOCK || WC_RNG_SEED_CB */
    if (ret != 0) {
        return MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
    }
    *olen = len;
    return 0;
}

void mbedtls_entropy_init(mbedtls_entropy_context* ctx)
{
    WOLFSSL_ENTER("mbedtls_entropy_init");

    if (ctx != NULL) {
        XMEMSET(ctx, 0, sizeof(*ctx));
#ifdef MBEDTLS_THREADING_C
        mbedtls_mutex_init(&ctx->mutex);
#endif /* MBEDTLS_THREADING_C */
        (void)mbedtls_entropy_add_source(ctx, MbedEntropyDefault, NULL,
            MBED_ENTROPY_MIN_DEFAULT, MBEDTLS_ENTROPY_SOURCE_STRONG);
    }
}

void mbedtls_entropy_free(mbedtls_entropy_context* ctx)
{
    WOLFSSL_ENTER("mbedtls_entropy_free");

    if (ctx != NULL) {
#ifdef MBEDTLS_THREADING_C
        mbedtls_mutex_free(&ctx->mutex);
#endif /* MBEDTLS_THREADING_C */
        wc_ForceZero(ctx, sizeof(*ctx));
    }
}

int mbedtls_entropy_add_source(mbedtls_entropy_context* ctx,
    mbedtls_entropy_f_source_ptr f_source, void* p_source, size_t threshold,
    int strong)
{
    mbedtls_entropy_source_state* src;
    int ret;

    WOLFSSL_ENTER("mbedtls_entropy_add_source");

    if (ctx == NULL || f_source == NULL) {
        return MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
    }
    ret = MBED_LOCK(&ctx->mutex);
    if (ret == 0) {
        if (ctx->source_count >= MBEDTLS_ENTROPY_MAX_SOURCES) {
            ret = MBEDTLS_ERR_ENTROPY_MAX_SOURCES;
        }
        else {
            src = &ctx->source[ctx->source_count++];
            src->f_source = f_source;
            src->p_source = p_source;
            src->size = 0;
            src->threshold = threshold;
            src->strong = strong;
        }
        MBED_UNLOCK(&ctx->mutex);
    }
    return ret;
}

/* Polls each source once. done: thresholds met, a block from strong ones */
static int MbedEntropyGather(mbedtls_entropy_context* ctx, wc_HashAlg* hash,
    int* done)
{
    mbedtls_entropy_source_state* src;
    byte buf[MBEDTLS_ENTROPY_MAX_GATHER];
    byte header[2];
    size_t strong = 0;
    size_t olen;
    int ret = 0;
    int i;

    *done = 1;
    for (i = 0; ret == 0 && i < ctx->source_count; i++) {
        src = &ctx->source[i];
        olen = 0;
        ret = src->f_source(src->p_source, buf, sizeof(buf), &olen);
        if (ret == 0 && olen > sizeof(buf)) {
            ret = MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
        }
        if (ret == 0 && olen > 0) {
            /* As Mbed TLS: the source and length before the data */
            header[0] = (byte)i;
            header[1] = (byte)olen;
            if (wc_HashUpdate(hash, MBED_ENTROPY_HASH, header,
                    sizeof(header)) != 0 ||
                    wc_HashUpdate(hash, MBED_ENTROPY_HASH, buf,
                    (word32)olen) != 0) {
                ret = MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
            }
            src->size += olen;
        }
        if (src->size < src->threshold) {
            *done = 0;
        }
        if (src->strong == MBEDTLS_ENTROPY_SOURCE_STRONG) {
            strong += src->size;
        }
    }
    if (strong < MBEDTLS_ENTROPY_BLOCK_SIZE) {
        *done = 0;
    }
    wc_ForceZero(buf, sizeof(buf));
    return ret;
}

int mbedtls_entropy_func(void* data, unsigned char* output, size_t len)
{
    mbedtls_entropy_context* ctx = (mbedtls_entropy_context*)data;
    wc_HashAlg hash;
    byte digest[MBEDTLS_ENTROPY_BLOCK_SIZE];
    int rounds = 0;
    int done = 0;
    int ret;
    int i;

    WOLFSSL_ENTER("mbedtls_entropy_func");

    if (ctx == NULL || (output == NULL && len > 0) || len > sizeof(digest)) {
        return MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
    }
    if (!wolfPSA_CryptoReady()) {
        return PSA_ERROR_BAD_STATE;
    }
    ret = MBED_LOCK(&ctx->mutex);
    if (ret != 0) {
        return ret;
    }
    if (ctx->source_count == 0) {
        ret = MBEDTLS_ERR_ENTROPY_NO_SOURCES_DEFINED;
    }
    else if (wc_HashInit_ex(&hash, MBED_ENTROPY_HASH, NULL,
            wolfPSA_GetDefaultDevID()) != 0) {
        ret = MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
    }
    else {
        while (ret == 0 && !done) {
            if (rounds++ == MBED_ENTROPY_MAX_LOOP) {
                ret = MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
            }
            else {
                ret = MbedEntropyGather(ctx, &hash, &done);
            }
        }
        if (ret == 0 && wc_HashFinal(&hash, MBED_ENTROPY_HASH, digest) != 0) {
            ret = MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
        }
        (void)wc_HashFree(&hash, MBED_ENTROPY_HASH);
    }
    if (ret == 0 && len > 0) {
        XMEMCPY(output, digest, len);
    }
    for (i = 0; i < ctx->source_count; i++) {
        ctx->source[i].size = 0;
    }
    wc_ForceZero(digest, sizeof(digest));
    MBED_UNLOCK(&ctx->mutex);
    return ret;
}
#endif /* MBEDTLS_ENTROPY_C */

#ifdef MBEDTLS_CTR_DRBG_C
/* seed: MBEDTLS_CTR_DRBG_ENTROPY_LEN bytes from f_entropy, nonceLen more in
 * a second call, then add */
static int MbedDrbgSeedInput(int (*f_entropy)(void*, unsigned char*, size_t),
    void* p_entropy, size_t nonceLen, const unsigned char* add, size_t addLen,
    byte seed[MBEDTLS_CTR_DRBG_MAX_SEED_INPUT], word32* seedLen)
{
    if (addLen > MBEDTLS_CTR_DRBG_MAX_SEED_INPUT -
            MBEDTLS_CTR_DRBG_ENTROPY_LEN - nonceLen) {
        return MBEDTLS_ERR_CTR_DRBG_INPUT_TOO_BIG;
    }
    if (f_entropy(p_entropy, seed, MBEDTLS_CTR_DRBG_ENTROPY_LEN) != 0) {
        return MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED;
    }
    *seedLen = MBEDTLS_CTR_DRBG_ENTROPY_LEN;
    if (nonceLen > 0) {
        if (f_entropy(p_entropy, seed + *seedLen, nonceLen) != 0) {
            return MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED;
        }
        *seedLen += (word32)nonceLen;
    }
    /* NULL add is empty, as in Mbed TLS */
    if (add != NULL && addLen > 0) {
        XMEMCPY(seed + *seedLen, add, addLen);
        *seedLen += (word32)addLen;
    }
    return 0;
}

/* Called with the context locked */
static int MbedDrbgReseed(mbedtls_ctr_drbg_context* ctx,
    const unsigned char* additional, size_t len)
{
    byte seed[MBEDTLS_CTR_DRBG_MAX_SEED_INPUT];
    word32 seedLen = 0;
    int ret;

    ret = MbedDrbgSeedInput(ctx->f_entropy, ctx->p_entropy, 0, additional,
        len, seed, &seedLen);
#ifdef WC_RNG_HAVE_RESEED_NOW
    /* From wolfCrypt's seed source, the input uncredited */
    if (ret == 0 && wc_RNG_DRBG_Reseed_Now(ctx->rng, seed, seedLen) != 0) {
        ret = MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED;
    }
#else
    if (ret == 0 && wc_RNG_DRBG_Reseed(ctx->rng, seed, seedLen) != 0) {
        ret = MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED;
    }
#endif /* WC_RNG_HAVE_RESEED_NOW */
    if (ret == 0) {
        ctx->reseed_counter = 0;
    }
    wc_ForceZero(seed, sizeof(seed));
    return ret;
}

/* Frees what mbedtls_ctr_drbg_seed() made */
static void MbedDrbgUnseed(mbedtls_ctr_drbg_context* ctx)
{
#ifdef MBEDTLS_THREADING_C
    mbedtls_mutex_free(&ctx->mutex);
#endif /* MBEDTLS_THREADING_C */
    wc_rng_free(ctx->rng);
    ctx->rng = NULL;
}

void mbedtls_ctr_drbg_init(mbedtls_ctr_drbg_context* ctx)
{
    WOLFSSL_ENTER("mbedtls_ctr_drbg_init");

    if (ctx != NULL) {
        XMEMSET(ctx, 0, sizeof(*ctx));
    }
}

void mbedtls_ctr_drbg_free(mbedtls_ctr_drbg_context* ctx)
{
    WOLFSSL_ENTER("mbedtls_ctr_drbg_free");

    if (ctx != NULL) {
        MbedDrbgUnseed(ctx);
        XMEMSET(ctx, 0, sizeof(*ctx));
    }
}

int mbedtls_ctr_drbg_seed(mbedtls_ctr_drbg_context* ctx,
    int (*f_entropy)(void*, unsigned char*, size_t), void* p_entropy,
    const unsigned char* custom, size_t len)
{
    byte seed[MBEDTLS_CTR_DRBG_MAX_SEED_INPUT];
    word32 seedLen = 0;
    int ret;

    WOLFSSL_ENTER("mbedtls_ctr_drbg_seed");

    if (ctx == NULL || f_entropy == NULL) {
        return MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED;
    }
    if (!wolfPSA_CryptoReady()) {
        return PSA_ERROR_BAD_STATE;
    }
    MbedDrbgUnseed(ctx);
    ret = MbedDrbgSeedInput(f_entropy, p_entropy,
        MBEDTLS_CTR_DRBG_ENTROPY_NONCE_LEN, custom, len, seed, &seedLen);
    /* wolfCrypt seeds its DRBG itself, with the seed input as the nonce */
    if (ret == 0 && wc_rng_new_ex(&ctx->rng, seed, seedLen, NULL,
            wolfPSA_GetDefaultDevID()) != 0) {
        ret = MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED;
    }
    if (ret == 0) {
        ctx->f_entropy = f_entropy;
        ctx->p_entropy = p_entropy;
        ctx->reseed_counter = 0;
#ifdef MBEDTLS_THREADING_C
        mbedtls_mutex_init(&ctx->mutex);
#endif /* MBEDTLS_THREADING_C */
    }
    wc_ForceZero(seed, sizeof(seed));
    return ret;
}

void mbedtls_ctr_drbg_set_prediction_resistance(mbedtls_ctr_drbg_context* ctx,
    int resistance)
{
    WOLFSSL_ENTER("mbedtls_ctr_drbg_set_prediction_resistance");

    if (ctx != NULL) {
        ctx->prediction_resistance = resistance;
    }
}

int mbedtls_ctr_drbg_reseed(mbedtls_ctr_drbg_context* ctx,
    const unsigned char* additional, size_t len)
{
    int ret;

    WOLFSSL_ENTER("mbedtls_ctr_drbg_reseed");

    if (ctx == NULL || ctx->rng == NULL) {
        return MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED;
    }
    ret = MBED_LOCK(&ctx->mutex);
    if (ret == 0) {
        ret = MbedDrbgReseed(ctx, additional, len);
        MBED_UNLOCK(&ctx->mutex);
    }
    return ret;
}

int mbedtls_ctr_drbg_random(void* p_rng, unsigned char* output,
    size_t output_len)
{
    mbedtls_ctr_drbg_context* ctx = (mbedtls_ctr_drbg_context*)p_rng;
    int ret;

    WOLFSSL_ENTER("mbedtls_ctr_drbg_random");

    if (output_len > MBEDTLS_CTR_DRBG_MAX_REQUEST) {
        return MBEDTLS_ERR_CTR_DRBG_REQUEST_TOO_BIG;
    }
    if (ctx == NULL || ctx->rng == NULL || (output == NULL && output_len > 0)) {
        return MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED;
    }
    ret = MBED_LOCK(&ctx->mutex);
    if (ret == 0) {
        if (ctx->prediction_resistance ||
                ctx->reseed_counter >= MBEDTLS_CTR_DRBG_RESEED_INTERVAL) {
            ret = MbedDrbgReseed(ctx, NULL, 0);
        }
        if (ret == 0 && output_len > 0 && wc_RNG_GenerateBlock(ctx->rng,
                output, (word32)output_len) != 0) {
            ret = MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED;
        }
        if (ret == 0) {
            ctx->reseed_counter++;
        }
        MBED_UNLOCK(&ctx->mutex);
    }
    return ret;
}
#endif /* MBEDTLS_CTR_DRBG_C */

#ifdef MBEDTLS_SHA256_C
/* By is224 */
static const struct {
    int (*initFn)(wc_Sha256* sha, void* heap, int devId);
    int (*finalFn)(wc_Sha256* sha, byte* hash);
    void (*freeFn)(wc_Sha256* sha);
} mbedSha256[] = {
    { wc_InitSha256_ex, wc_Sha256Final, wc_Sha256Free },
#ifdef MBEDTLS_SHA224_C
    { wc_InitSha224_ex, wc_Sha224Final, wc_Sha224Free }
#endif /* MBEDTLS_SHA224_C */
};

static int MbedSha256Valid(int is224)
{
    return is224 >= 0 && (size_t)is224 < XELEM_CNT(mbedSha256);
}

/* As in Mbed TLS, a context has is224 only with SHA-224 */
static int MbedSha256Is224(const mbedtls_sha256_context* ctx)
{
#ifdef MBEDTLS_SHA224_C
    return ctx->is224;
#else
    (void)ctx;
    return 0;
#endif /* MBEDTLS_SHA224_C */
}

/* No callback device: the state is in ctx, cannot live on a device */
static int MbedSha256Init(int is224, wc_Sha256* sha)
{
    return wolfPSA_MbedRet(mbedSha256[is224].initFn(sha, NULL, INVALID_DEVID),
        MBEDTLS_ERR_SHA256_BAD_INPUT_DATA);
}

static void MbedSha256Free(int is224, wc_Sha256* sha)
{
    mbedSha256[is224].freeFn(sha);
    wc_ForceZero(sha, sizeof(*sha));
}

/* sha with the state in ctx */
static int MbedSha256Load(const mbedtls_sha256_context* ctx, wc_Sha256* sha)
{
    int ret;

    if (ctx == NULL || !MbedSha256Valid(MbedSha256Is224(ctx))) {
        return MBEDTLS_ERR_SHA256_BAD_INPUT_DATA;
    }
    ret = MbedSha256Init(MbedSha256Is224(ctx), sha);
    if (ret == 0) {
        XMEMCPY(sha->digest, ctx->state, sizeof(ctx->state));
        sha->buffLen = ctx->total[0] % WC_SHA256_BLOCK_SIZE;
        XMEMCPY(sha->buffer, ctx->buffer, sha->buffLen);
        sha->loLen = ctx->total[0];
        sha->hiLen = ctx->total[1];
    }
    return ret;
}

static void MbedSha256Save(mbedtls_sha256_context* ctx, const wc_Sha256* sha)
{
    XMEMCPY(ctx->state, sha->digest, sizeof(ctx->state));
    XMEMCPY(ctx->buffer, sha->buffer, sha->buffLen);
    ctx->total[0] = sha->loLen;
    ctx->total[1] = sha->hiLen;
}

void mbedtls_sha256_init(mbedtls_sha256_context* ctx)
{
    if (ctx != NULL) {
        XMEMSET(ctx, 0, sizeof(*ctx));
    }
}

void mbedtls_sha256_free(mbedtls_sha256_context* ctx)
{
    if (ctx != NULL) {
        wc_ForceZero(ctx, sizeof(*ctx));
    }
}

void mbedtls_sha256_clone(mbedtls_sha256_context* dst,
    const mbedtls_sha256_context* src)
{
    if (dst != NULL && src != NULL) {
        *dst = *src;
    }
}

int mbedtls_sha256_starts(mbedtls_sha256_context* ctx, int is224)
{
    wc_Sha256 sha;
    int ret;

    WOLFSSL_ENTER("mbedtls_sha256_starts");

    if (ctx == NULL || !MbedSha256Valid(is224)) {
        return MBEDTLS_ERR_SHA256_BAD_INPUT_DATA;
    }
    ret = MbedSha256Init(is224, &sha);
    if (ret == 0) {
        XMEMSET(ctx, 0, sizeof(*ctx));
#ifdef MBEDTLS_SHA224_C
        ctx->is224 = is224;
#endif /* MBEDTLS_SHA224_C */
        MbedSha256Save(ctx, &sha);
        MbedSha256Free(is224, &sha);
    }
    return ret;
}

int mbedtls_sha256_update(mbedtls_sha256_context* ctx,
    const unsigned char* input, size_t ilen)
{
    wc_Sha256 sha;
    word32 len;
    int ret;

    WOLFSSL_ENTER("mbedtls_sha256_update");

    if (ctx == NULL || (input == NULL && ilen > 0)) {
        return MBEDTLS_ERR_SHA256_BAD_INPUT_DATA;
    }
    if (ilen == 0) {
        return 0;
    }
    ret = MbedSha256Load(ctx, &sha);
    if (ret == 0) {
        /* wolfCrypt takes at most UINT32_MAX bytes a call */
        while (ret == 0 && ilen > 0) {
            len = (ilen > UINT32_MAX) ? UINT32_MAX : (word32)ilen;
            ret = wolfPSA_MbedRet(wc_Sha256Update(&sha, input, len),
                MBEDTLS_ERR_SHA256_BAD_INPUT_DATA);
            input += len;
            ilen -= len;
        }
        if (ret == 0) {
            MbedSha256Save(ctx, &sha);
        }
        MbedSha256Free(MbedSha256Is224(ctx), &sha);
    }
    return ret;
}

int mbedtls_sha256_finish(mbedtls_sha256_context* ctx, unsigned char* output)
{
    wc_Sha256 sha;
    int ret;

    WOLFSSL_ENTER("mbedtls_sha256_finish");

    if (output == NULL) {
        return MBEDTLS_ERR_SHA256_BAD_INPUT_DATA;
    }
    ret = MbedSha256Load(ctx, &sha);
    if (ret == 0) {
        ret = wolfPSA_MbedRet(
            mbedSha256[MbedSha256Is224(ctx)].finalFn(&sha, output),
            MBEDTLS_ERR_SHA256_BAD_INPUT_DATA);
        MbedSha256Free(MbedSha256Is224(ctx), &sha);
    }
    /* As in Mbed TLS, finish ends the hash and clears the context */
    mbedtls_sha256_free(ctx);
    return ret;
}

int mbedtls_sha256(const unsigned char* input, size_t ilen,
    unsigned char* output, int is224)
{
    mbedtls_sha256_context ctx;
    int ret;

    mbedtls_sha256_init(&ctx);
    ret = mbedtls_sha256_starts(&ctx, is224);
    if (ret == 0) {
        ret = mbedtls_sha256_update(&ctx, input, ilen);
    }
    if (ret == 0) {
        ret = mbedtls_sha256_finish(&ctx, output);
    }
    mbedtls_sha256_free(&ctx);
    return ret;
}
#endif /* MBEDTLS_SHA256_C */

#if defined(MBEDTLS_MD_C)
/* The names of Mbed TLS 3.6's md.c, which match case */
static const struct {
    const char* name;
    mbedtls_md_type_t type;
} mdNames[] = {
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

/* NULL for a hash not in the build, as mbedtls_md_info_from_type() */
const mbedtls_md_info_t* mbedtls_md_info_from_string(const char* md_name)
{
    size_t i;

    WOLFSSL_ENTER("mbedtls_md_info_from_string");

    for (i = 0; md_name != NULL && i < XELEM_CNT(mdNames); i++) {
        if (XSTRCMP(mdNames[i].name, md_name) == 0) {
            return mbedtls_md_info_from_type(mdNames[i].type);
        }
    }
    return NULL;
}
#endif /* MBEDTLS_MD_C */

struct mbedtls_pk_info_t {
    mbedtls_pk_type_t type;
    int ctxType;
    int canSetup;
};

/* Infos have canSetup: a context set up for the type can get a key */
static const mbedtls_pk_info_t pkInfo[] = {
#ifndef NO_RSA
    { MBEDTLS_PK_RSA, PK_TYPE_RSA, 1 },
    { MBEDTLS_PK_RSA, PK_TYPE_RSA_PUBLIC, 0 },
#endif /* !NO_RSA */
#ifdef HAVE_ECC
    { MBEDTLS_PK_ECKEY, PK_TYPE_ECC, 1 },
    { MBEDTLS_PK_ECKEY, PK_TYPE_ECC_PUBLIC, 0 },
#endif /* HAVE_ECC */
#if defined(HAVE_CURVE25519) || defined(HAVE_CURVE448)
    { MBEDTLS_PK_ECKEY, PK_TYPE_MONTGOMERY_PUBLIC, 0 },
#endif /* HAVE_CURVE25519 || HAVE_CURVE448 */
#ifdef WOLFSSL_HAVE_MLDSA
    { MBEDTLS_PK_ML_DSA, PK_TYPE_MLDSA, 0 },
    { MBEDTLS_PK_ML_DSA, PK_TYPE_MLDSA_PUBLIC, 0 }
#endif /* WOLFSSL_HAVE_MLDSA */
};

const mbedtls_pk_info_t* mbedtls_pk_info_from_type(mbedtls_pk_type_t pk_type)
{
    size_t i;

    for (i = 0; i < XELEM_CNT(pkInfo); i++) {
        if (pkInfo[i].canSetup && pkInfo[i].type == pk_type) {
            return &pkInfo[i];
        }
    }
    return NULL;
}

/* No key until mbedtls_ecp_gen_key() or mbedtls_rsa_gen_key() */
int mbedtls_pk_setup(mbedtls_pk_context* ctx, const mbedtls_pk_info_t* info)
{
    WOLFSSL_ENTER("mbedtls_pk_setup");

    if (ctx == NULL || info == NULL || ctx->type != PK_TYPE_NONE) {
        return MBEDTLS_ERR_PK_BAD_INPUT_DATA;
    }
    ctx->type = info->ctxType;
    return 0;
}

mbedtls_pk_type_t mbedtls_pk_get_type(const mbedtls_pk_context* ctx)
{
    size_t i;

    for (i = 0; ctx != NULL && i < XELEM_CNT(pkInfo); i++) {
        if (pkInfo[i].ctxType == ctx->type) {
            return pkInfo[i].type;
        }
    }
    return MBEDTLS_PK_NONE;
}

#if defined(MBEDTLS_PK_WRITE_C)
int mbedtls_pk_write_pubkey(unsigned char** p, unsigned char* start,
    const mbedtls_pk_context* key)
{
    int ret;

    if (p == NULL || *p == NULL || start == NULL) {
        return MBEDTLS_ERR_PK_BAD_INPUT_DATA;
    }
    ret = wolfPSA_MbedPkWriteDer(key, PK_FORM_PUBLIC, start, *p);
    if (ret > 0) {
        *p -= ret;
    }
    return ret;
}
#endif /* MBEDTLS_PK_WRITE_C */

#if defined(HAVE_ECC) && defined(HAVE_ECC_KEY_EXPORT) && !defined(NO_ASN)
    #define MBED_ECP_GEN
#endif /* HAVE_ECC && HAVE_ECC_KEY_EXPORT && !NO_ASN */
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN) && \
        !defined(WOLFSSL_RSA_PUBLIC_ONLY) && !defined(NO_ASN)
    #define MBED_RSA_GEN
#endif /* !NO_RSA && WOLFSSL_KEY_GEN && !WOLFSSL_RSA_PUBLIC_ONLY && !NO_ASN */

#if defined(MBED_ECP_GEN) || defined(MBED_RSA_GEN)
/* ctx takes der, of a new key, when ret is 0. Else der is freed. */
static int MbedPkTakeKey(mbedtls_pk_context* ctx, int ret, unsigned char* der,
    int len)
{
    if (ret == 0) {
        return wolfPSA_MbedPkSetKey(ctx, der, (size_t)len);
    }
    if (der != NULL) {
        mbedtls_platform_zeroize(der, (size_t)len);
        XFREE(der, NULL, DYNAMIC_TYPE_PRIVATE_KEY);
    }
    return ret;
}
#endif /* MBED_ECP_GEN || MBED_RSA_GEN */

#if defined(MBED_ECP_GEN) || defined(MBEDTLS_X509_CRT_PARSE_C)
/* An OID, the 3.6 ID of what it names and, for a curve, its PSA curve */
typedef struct {
    const byte* oid;
    word32 len;
    int id;
    psa_ecc_family_t family;
    size_t bits;
} MbedOidId;

/* Each 3.6 group with a NamedCurve OID, in the build or not, and its PSA
 * curve. pk has Montgomery public keys only. */
static const MbedOidId ecpGroups[] = {
    { MBED_OID("\x2A\x86\x48\xCE\x3D\x03\x01\x01"), MBEDTLS_ECP_DP_SECP192R1,
        PSA_ECC_FAMILY_SECP_R1, 192 },
    { MBED_OID("\x2B\x81\x04\x00\x21"), MBEDTLS_ECP_DP_SECP224R1,
        PSA_ECC_FAMILY_SECP_R1, 224 },
    { MBED_OID("\x2A\x86\x48\xCE\x3D\x03\x01\x07"), MBEDTLS_ECP_DP_SECP256R1,
        PSA_ECC_FAMILY_SECP_R1, 256 },
    { MBED_OID("\x2B\x81\x04\x00\x22"), MBEDTLS_ECP_DP_SECP384R1,
        PSA_ECC_FAMILY_SECP_R1, 384 },
    { MBED_OID("\x2B\x81\x04\x00\x23"), MBEDTLS_ECP_DP_SECP521R1,
        PSA_ECC_FAMILY_SECP_R1, 521 },
    { MBED_OID("\x2B\x24\x03\x03\x02\x08\x01\x01\x07"), MBEDTLS_ECP_DP_BP256R1,
        PSA_ECC_FAMILY_BRAINPOOL_P_R1, 256 },
    { MBED_OID("\x2B\x24\x03\x03\x02\x08\x01\x01\x0B"), MBEDTLS_ECP_DP_BP384R1,
        PSA_ECC_FAMILY_BRAINPOOL_P_R1, 384 },
    { MBED_OID("\x2B\x24\x03\x03\x02\x08\x01\x01\x0D"), MBEDTLS_ECP_DP_BP512R1,
        PSA_ECC_FAMILY_BRAINPOOL_P_R1, 512 },
    { MBED_OID("\x2B\x81\x04\x00\x1F"), MBEDTLS_ECP_DP_SECP192K1,
        PSA_ECC_FAMILY_SECP_K1, 192 },
    { MBED_OID("\x2B\x81\x04\x00\x20"), MBEDTLS_ECP_DP_SECP224K1,
        PSA_ECC_FAMILY_SECP_K1, 224 },
    { MBED_OID("\x2B\x81\x04\x00\x0A"), MBEDTLS_ECP_DP_SECP256K1,
        PSA_ECC_FAMILY_SECP_K1, 256 }
};
#endif /* MBED_ECP_GEN || MBEDTLS_X509_CRT_PARSE_C */

#ifdef MBED_ECP_GEN
extern int wc_psa_get_ecc_curve_id(psa_key_type_t type, size_t bits);

/* wolfCrypt's curve for the group, if the PSA engine has it */
static int MbedEcpCurveId(mbedtls_ecp_group_id id)
{
    size_t i;

    for (i = 0; i < XELEM_CNT(ecpGroups); i++) {
        if (ecpGroups[i].id == (int)id) {
            return wc_psa_get_ecc_curve_id(
                PSA_KEY_TYPE_ECC_KEY_PAIR(ecpGroups[i].family),
                ecpGroups[i].bits);
        }
    }
    return ECC_CURVE_INVALID;
}

/* From wolfCrypt's RNG, as PSA keys: f_rng is not used */
int mbedtls_ecp_gen_key(mbedtls_ecp_group_id grp_id, mbedtls_ecp_keypair* key,
    mbedtls_f_rng_t* f_rng, void* p_rng)
{
    mbedtls_pk_context* ctx = (mbedtls_pk_context*)key;
    int curveId = MbedEcpCurveId(grp_id);
    /* Fails for a curve the PSA engine lists but wolfCrypt left out */
    int keySz = wc_ecc_get_curve_size_from_id(curveId);
    unsigned char* der = NULL;
    ecc_key* ecc = NULL;
    WC_RNG rng;
    int len = 0;
    int ret;

    WOLFSSL_ENTER("mbedtls_ecp_gen_key");
    (void)f_rng;
    (void)p_rng;

    if (ctx == NULL) {
        return MBEDTLS_ERR_ECP_BAD_INPUT_DATA;
    }
    if (keySz <= 0) {
        return MBEDTLS_ERR_ECP_FEATURE_UNAVAILABLE;
    }
    if (!wolfPSA_CryptoReady()) {
        return PSA_ERROR_BAD_STATE;
    }
    ret = wc_InitRng_ex(&rng, NULL, wolfPSA_GetDefaultDevID());
    if (ret == 0) {
        ecc = wc_ecc_key_new_ex(NULL, wolfPSA_GetDefaultDevID());
        if (ecc == NULL) {
            ret = MEMORY_E;
        }
        if (ret == 0) {
            ret = wc_ecc_make_key_ex(&rng, keySz, ecc, curveId);
        }
        if (ret == 0) {
            ret = wc_EccKeyDerSize(ecc, 1);
        }
        if (ret > 0) {
            len = ret;
            der = (unsigned char*)XMALLOC((size_t)len, NULL,
                DYNAMIC_TYPE_PRIVATE_KEY);
            ret = (der == NULL) ? MEMORY_E :
                wc_EccKeyToDer(ecc, der, (word32)len);
        }
        if (ret > 0) {
            len = ret;
            ret = 0;
        }
        wc_ecc_key_free(ecc);
        (void)wc_FreeRng(&rng);
    }
    return MbedPkTakeKey(ctx, (int)wc_error_to_psa_status(ret), der, len);
}
#else
int mbedtls_ecp_gen_key(mbedtls_ecp_group_id grp_id, mbedtls_ecp_keypair* key,
    mbedtls_f_rng_t* f_rng, void* p_rng)
{
    (void)grp_id;
    (void)key;
    (void)f_rng;
    (void)p_rng;
    return MBEDTLS_ERR_ECP_FEATURE_UNAVAILABLE;
}
#endif /* MBED_ECP_GEN */

size_t mbedtls_rsa_get_len(const mbedtls_rsa_context* ctx)
{
    return (mbedtls_pk_get_bitlen((const mbedtls_pk_context*)ctx) + 7) / 8;
}

#ifdef MBED_RSA_GEN
/* From wolfCrypt's RNG, as PSA keys: f_rng is not used */
int mbedtls_rsa_gen_key(mbedtls_rsa_context* ctx, mbedtls_f_rng_t* f_rng,
    void* p_rng, unsigned int nbits, int exponent)
{
    mbedtls_pk_context* pk = (mbedtls_pk_context*)ctx;
    unsigned char* der = NULL;
    RsaKey* rsa = NULL;
    WC_RNG rng;
    int len = 0;
    int ret;

    WOLFSSL_ENTER("mbedtls_rsa_gen_key");
    (void)f_rng;
    (void)p_rng;

    if (pk == NULL || exponent < 3 || (exponent & 1) == 0 ||
            (nbits & 1) != 0 || nbits < MBEDTLS_RSA_GEN_KEY_MIN_BITS ||
            nbits < RSA_MIN_SIZE || nbits > RSA_MAX_SIZE) {
        return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }
    /* wolfCrypt rounds other sizes down to a multiple of 16 bits */
    if (nbits % 16 != 0) {
        return MBEDTLS_ERR_RSA_KEY_GEN_FAILED;
    }
    if (!wolfPSA_CryptoReady()) {
        return PSA_ERROR_BAD_STATE;
    }
    ret = wc_InitRng_ex(&rng, NULL, wolfPSA_GetDefaultDevID());
    if (ret == 0) {
        rsa = wc_NewRsaKey(NULL, wolfPSA_GetDefaultDevID(), NULL);
        if (rsa == NULL) {
            ret = MEMORY_E;
        }
        if (ret == 0) {
            ret = wc_MakeRsaKey(rsa, (int)nbits, exponent, &rng);
        }
        if (ret == 0) {
            ret = wc_RsaKeyToDer(rsa, NULL, 0);
        }
        if (ret > 0) {
            len = ret;
            der = (unsigned char*)XMALLOC((size_t)len, NULL,
                DYNAMIC_TYPE_PRIVATE_KEY);
            ret = (der == NULL) ? MEMORY_E :
                wc_RsaKeyToDer(rsa, der, (word32)len);
        }
        if (ret > 0) {
            len = ret;
            ret = 0;
        }
        if (rsa != NULL) {
            (void)wc_DeleteRsaKey(rsa, &rsa);
        }
        (void)wc_FreeRng(&rng);
    }
    return MbedPkTakeKey(pk,
        wolfPSA_MbedRet(ret, MBEDTLS_ERR_RSA_KEY_GEN_FAILED), der, len);
}
#else
int mbedtls_rsa_gen_key(mbedtls_rsa_context* ctx, mbedtls_f_rng_t* f_rng,
    void* p_rng, unsigned int nbits, int exponent)
{
    (void)ctx;
    (void)f_rng;
    (void)p_rng;
    (void)nbits;
    (void)exponent;
    return MBEDTLS_ERR_RSA_KEY_GEN_FAILED;
}
#endif /* MBED_RSA_GEN */

const char* mbedtls_high_level_strerr(int error_code)
{
    WOLFSSL_ENTER("mbedtls_high_level_strerr");

    return MbedErrStr(error_code, 1);
}

const char* mbedtls_low_level_strerr(int error_code)
{
    WOLFSSL_ENTER("mbedtls_low_level_strerr");

    return MbedErrStr(error_code, 0);
}

#if defined(MBEDTLS_X509_CRT_PARSE_C)
/* Mbed TLS 3.6 names the OIDs of RSA, EC and ECDH keys of no fixed curve */
static int MbedPkAlgNamed(const MbedKeyAlg* alg)
{
    return alg != NULL && alg->pk <= MBED_PK_ID_ECKEY_DH &&
        alg->group == MBEDTLS_ECP_DP_NONE;
}

/* Sets id to the ID of oid in the n entries at ids */
static int MbedOidToId(const MbedOidId* ids, size_t n,
    const mbedtls_asn1_buf* oid, int* id)
{
    size_t i;

    for (i = 0; oid != NULL && i < n; i++) {
        if (MbedOidIs(oid, ids[i].oid, ids[i].len)) {
            *id = ids[i].id;
            return 0;
        }
    }
    return MBEDTLS_ERR_OID_NOT_FOUND;
}

/* Sets oid and olen to the OID of id in the n entries at ids */
static int MbedIdToOid(const MbedOidId* ids, size_t n, int id,
    const char** oid, size_t* olen)
{
    size_t i;

    for (i = 0; i < n; i++) {
        if (ids[i].id == id) {
            *oid = (const char*)ids[i].oid;
            *olen = ids[i].len;
            return 0;
        }
    }
    return MBEDTLS_ERR_OID_NOT_FOUND;
}

#define MBED_OID_TO_ID(ids, oid, id) MbedOidToId(ids, XELEM_CNT(ids), oid, id)
#define MBED_ID_TO_OID(ids, id, oid, olen) \
    MbedIdToOid(ids, XELEM_CNT(ids), id, oid, olen)

int mbedtls_oid_get_attr_short_name(const mbedtls_asn1_buf* oid,
    const char** short_name)
{
    const char* name = (oid == NULL) ? NULL : MbedAttrShortName(oid);

    WOLFSSL_ENTER("mbedtls_oid_get_attr_short_name");

    if (name == NULL) {
        return MBEDTLS_ERR_OID_NOT_FOUND;
    }
    *short_name = name;
    return 0;
}

int mbedtls_oid_get_pk_alg(const mbedtls_asn1_buf* oid,
    mbedtls_pk_type_t* pk_alg)
{
    const MbedKeyAlg* alg = (oid == NULL) ? NULL : MbedKeyAlgFind(oid, 0);

    WOLFSSL_ENTER("mbedtls_oid_get_pk_alg");

    if (!MbedPkAlgNamed(alg)) {
        return MBEDTLS_ERR_OID_NOT_FOUND;
    }
    *pk_alg = (mbedtls_pk_type_t)alg->pk;
    return 0;
}

int mbedtls_oid_get_oid_by_pk_alg(mbedtls_pk_type_t pk_alg, const char** oid,
    size_t* olen)
{
    const MbedKeyAlg* alg = MbedKeyAlgFind(NULL, (int)pk_alg);

    WOLFSSL_ENTER("mbedtls_oid_get_oid_by_pk_alg");

    if (!MbedPkAlgNamed(alg)) {
        return MBEDTLS_ERR_OID_NOT_FOUND;
    }
    *oid = (const char*)alg->oid;
    *olen = alg->len;
    return 0;
}

int mbedtls_oid_get_sig_alg(const mbedtls_asn1_buf* oid,
    mbedtls_md_type_t* md_alg, mbedtls_pk_type_t* pk_alg)
{
    const MbedSigAlg* sigAlg = MbedSigAlgFind(oid);

    WOLFSSL_ENTER("mbedtls_oid_get_sig_alg");

    if (sigAlg == NULL) {
        return MBEDTLS_ERR_OID_NOT_FOUND;
    }
    *md_alg = (mbedtls_md_type_t)sigAlg->md;
    *pk_alg = (mbedtls_pk_type_t)sigAlg->pk;
    return 0;
}

int mbedtls_oid_get_ec_grp(const mbedtls_asn1_buf* oid,
    mbedtls_ecp_group_id* grp_id)
{
    int id = 0;
    int ret;

    WOLFSSL_ENTER("mbedtls_oid_get_ec_grp");

    ret = MBED_OID_TO_ID(ecpGroups, oid, &id);
    if (ret == 0) {
        *grp_id = (mbedtls_ecp_group_id)id;
    }
    return ret;
}

int mbedtls_oid_get_oid_by_ec_grp(mbedtls_ecp_group_id grp_id,
    const char** oid, size_t* olen)
{
    WOLFSSL_ENTER("mbedtls_oid_get_oid_by_ec_grp");

    return MBED_ID_TO_OID(ecpGroups, (int)grp_id, oid, olen);
}

int MbedEcGroupFind(const mbedtls_asn1_buf* oid)
{
    int id = MBEDTLS_ECP_DP_NONE;

    (void)MBED_OID_TO_ID(ecpGroups, oid, &id);
    return id;
}

wc_static_assert(MBED_PK_ID_RSA == MBEDTLS_PK_RSA);
wc_static_assert(MBED_PK_ID_ECKEY == MBEDTLS_PK_ECKEY);
wc_static_assert(MBED_PK_ID_ECKEY_DH == MBEDTLS_PK_ECKEY_DH);
wc_static_assert(MBED_PK_ID_ECDSA == MBEDTLS_PK_ECDSA);
wc_static_assert(MBED_PK_ID_RSASSA_PSS == MBEDTLS_PK_RSASSA_PSS);
wc_static_assert(MBED_PK_ID_ML_DSA == MBEDTLS_PK_ML_DSA);

/* Mbed TLS's predefined profiles, for 4.x too: the pk and curve ids are 3.6
 * names */
#ifdef HAVE_ECC
    #define MBED_CURVE_FLAG(id) MBEDTLS_X509_ID_FLAG(id)
#else
    #define MBED_CURVE_FLAG(id) 0
#endif /* HAVE_ECC */
#define MBED_PROFILE_MDS (MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA256) | \
    MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA384) | \
    MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA512))
#define MBED_PROFILE_CURVES (MBED_CURVE_FLAG(MBEDTLS_ECP_DP_SECP256R1) | \
    MBED_CURVE_FLAG(MBEDTLS_ECP_DP_SECP384R1) | \
    MBED_CURVE_FLAG(MBEDTLS_ECP_DP_SECP521R1) | \
    MBED_CURVE_FLAG(MBEDTLS_ECP_DP_BP256R1) | \
    MBED_CURVE_FLAG(MBEDTLS_ECP_DP_BP384R1) | \
    MBED_CURVE_FLAG(MBEDTLS_ECP_DP_BP512R1))

const mbedtls_x509_crt_profile mbedtls_x509_crt_profile_default = {
    MBED_PROFILE_MDS | MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA3_256) |
        MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA3_384) |
        MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA3_512),
    0xFFFFFFF,
    MBED_PROFILE_CURVES,
    2048
};

const mbedtls_x509_crt_profile mbedtls_x509_crt_profile_next = {
    MBED_PROFILE_MDS,
    0xFFFFFFF,
    MBED_PROFILE_CURVES | MBED_CURVE_FLAG(MBEDTLS_ECP_DP_SECP256K1),
    2048
};

const mbedtls_x509_crt_profile mbedtls_x509_crt_profile_suiteb = {
    MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA256) |
        MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA384),
    MBEDTLS_X509_ID_FLAG(MBEDTLS_PK_ECDSA) |
        MBEDTLS_X509_ID_FLAG(MBEDTLS_PK_ECKEY),
    MBED_CURVE_FLAG(MBEDTLS_ECP_DP_SECP256R1) |
        MBED_CURVE_FLAG(MBEDTLS_ECP_DP_SECP384R1),
    0
};

const mbedtls_x509_crt_profile mbedtls_x509_crt_profile_none = {
    0,
    0,
    0,
    UINT32_MAX
};
#endif /* MBEDTLS_X509_CRT_PARSE_C */

#endif /* WOLFSSL_PSA_ENGINE && WOLFPSA_MBEDTLS_COMPAT */
