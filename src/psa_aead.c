/* psa_aead.c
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

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include "psa_config.h"

#if defined(WOLFSSL_PSA_ENGINE)

#include <psa/crypto.h>
#include <wolfpsa/psa_engine.h>
#include <wolfpsa/psa_key_storage.h>
#include <wolfpsa/psa_chacha20_poly1305.h>
#include <wolfpsa/psa_ccm.h>
#include <wolfpsa/psa_gcm.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/mem_track.h>
#if defined(HAVE_XCHACHA) || defined(WOLFPSA_CHACHAPOLY)
#include <wolfssl/wolfcrypt/chacha20_poly1305.h>
#endif
#ifdef HAVE_ASCON
#include <wolfssl/wolfcrypt/ascon.h>
#endif
#include "psa_aead_internal.h"
#include "psa_size.h"
#include "psa_output.h"
#include "psa_overlap.h"

static wolfpsa_aead_ctx_t* wolfpsa_aead_get_ctx(psa_aead_operation_t *operation)
{
    return wolfpsa_aead_get_ctx_ptr(operation);
}

static psa_status_t wolfpsa_aead_append(uint8_t **buf, size_t *len,
                                        const uint8_t *data, size_t data_length)
{
    uint8_t *new_buf;

    if (buf == NULL || len == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (data == NULL && data_length > 0) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (data_length == 0) {
        return PSA_SUCCESS;
    }
    if (*len > SIZE_MAX - data_length) {
        return PSA_ERROR_INSUFFICIENT_MEMORY;
    }

    new_buf = (uint8_t *)XMALLOC(*len + data_length, NULL,
                                 DYNAMIC_TYPE_TMP_BUFFER);
    if (new_buf == NULL) {
        return PSA_ERROR_INSUFFICIENT_MEMORY;
    }

    if (*buf != NULL) {
        XMEMCPY(new_buf, *buf, *len);
        wc_ForceZero(*buf, *len);
        XFREE(*buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }

    XMEMCPY(new_buf + *len, data, data_length);
    *buf = new_buf;
    *len += data_length;

    return PSA_SUCCESS;
}

/* WOLFPSA_GCM_ONESHOT_STREAM opts one-shot GCM onto the GCM stream, for
 * software GCM only: ports that run GCM whole skip the GHASH key it needs. */
#ifdef WOLFPSA_GCM_ONESHOT_STREAM
#if defined(WOLF_CRYPTO_CB_FIND) || defined(WOLFSSL_PSOC6_CRYPTO) || \
    defined(FREESCALE_LTC_AES_GCM) || defined(WOLFSSL_SECO_CAAM) || \
    (defined(WOLFSSL_RENESAS_FSPSM_CRYPTONLY) && \
     !defined(NO_WOLFSSL_RENESAS_FSPSM_AES)) || \
    defined(WOLFSSL_XILINX_CRYPT) || defined(WOLFSSL_AFALG_XILINX_AES) || \
    defined(WOLFSSL_AFALG) || defined(WOLFSSL_KCAPI_AES) || \
    defined(WOLFSSL_DEVCRYPTO_AES) || defined(WOLFSSL_TI_CRYPT)
#error "WOLFPSA_GCM_ONESHOT_STREAM needs software GCM and no CB_FIND"
#endif
#if defined(HAVE_AESGCM) && !defined(WOLFSSL_AESGCM_STREAM)
#error "WOLFPSA_GCM_ONESHOT_STREAM needs WOLFSSL_AESGCM_STREAM"
#endif
#ifdef WOLFPSA_GCM
#define WOLFPSA_GCM_STREAM_ONESHOT
#endif
#endif

#if (defined(WOLFPSA_GCM) && \
     (!defined(WOLFPSA_GCM_STREAM_ONESHOT) || defined(WOLF_CRYPTO_CB))) || \
    (defined(WOLFPSA_CCM) && !defined(WOLFSSL_AES_DIRECT))
/* WC_AES_BITSLICED adds 15 * 16 * W words of W bits to Aes (W is
 * WC_AES_BS_WORD_SIZE), 122,880 bytes at W = 64, so keep it off the stack. */
static int wolfpsa_aes_new(Aes **out, int devId)
{
    Aes *aes;
    int ret;

    *out = NULL;

    aes = (Aes *)XMALLOC(sizeof(Aes), NULL, DYNAMIC_TYPE_AES);
    if (aes == NULL) {
        return MEMORY_E;
    }

    /* wc_AesFree() reads fields wc_AesInit() sets, so a failed init must not
     * reach it. */
    ret = wc_AesInit(aes, NULL, devId);
    if (ret != 0) {
        wc_ForceZero(aes, sizeof(*aes));
        XFREE(aes, NULL, DYNAMIC_TYPE_AES);
        return ret;
    }

    *out = aes;
    return 0;
}

static void wolfpsa_aes_delete(Aes *aes)
{
    wc_AesFree(aes);
    wc_ForceZero(aes, sizeof(*aes));
    XFREE(aes, NULL, DYNAMIC_TYPE_AES);
}
#endif

static const uint8_t* wolfpsa_aead_nonnull_data(const uint8_t *data,
                                                size_t data_length)
{
    static const uint8_t empty = 0;

    if (data == NULL && data_length == 0) {
        return &empty;
    }

    return data;
}

static size_t wolfpsa_aead_tag_length(psa_algorithm_t alg)
{
    return PSA_ALG_AEAD_GET_TAG_LENGTH(alg);
}

/* CCM puts the lengths in its first block, so it needs them before data */
static int wolfpsa_aead_lengths_missing(const wolfpsa_aead_ctx_t *ctx)
{
    return PSA_ALG_AEAD_EQUAL(ctx->alg, PSA_ALG_CCM) && !ctx->lengths_set;
}

/* SP 800-38D and RFC 8439 limits */
static const struct {
    psa_algorithm_t alg;
    uint64_t max_ad;
    uint64_t max_plaintext;
} wolfpsa_aead_limits[] = {
    { PSA_ALG_GCM, (1ULL << 61) - 1, 0xFFFFFFFE0ULL },
    { PSA_ALG_CHACHA20_POLY1305, UINT64_MAX, (uint64_t)UINT32_MAX * 64 },
};

/* A zero nonce_length means the nonce is not set yet */
static psa_status_t wolfpsa_aead_check_lengths(psa_algorithm_t alg,
                                               size_t nonce_length,
                                               size_t ad_length,
                                               size_t plaintext_length)
{
    size_t i;
    size_t len_size;

    /* CCM encodes the plaintext length in the 15 - nonce_length bytes */
    if (PSA_ALG_AEAD_EQUAL(alg, PSA_ALG_CCM) && nonce_length != 0) {
        len_size = 15 - nonce_length;
        if (len_size < sizeof(uint64_t) &&
            ((uint64_t)plaintext_length >> (8 * len_size)) != 0) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
    }

    for (i = 0; i < sizeof(wolfpsa_aead_limits) /
                    sizeof(wolfpsa_aead_limits[0]); i++) {
        if (PSA_ALG_AEAD_EQUAL(alg, wolfpsa_aead_limits[i].alg) &&
            ((uint64_t)ad_length > wolfpsa_aead_limits[i].max_ad ||
             (uint64_t)plaintext_length >
             wolfpsa_aead_limits[i].max_plaintext)) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
    }

    /* AAD, and GCM and ChaCha20-Poly1305 data, have 32-bit lengths here */
    if (wolfpsa_check_word32_length(ad_length) != PSA_SUCCESS ||
        (!PSA_ALG_AEAD_EQUAL(alg, PSA_ALG_CCM) &&
         wolfpsa_check_word32_length(plaintext_length) != PSA_SUCCESS)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    return PSA_SUCCESS;
}

static psa_status_t wolfpsa_aead_gcm_check_tag_size(size_t tag_length)
{
    if (tag_length != 4 && tag_length != 8 &&
        (tag_length < 12 || tag_length > 16)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
#ifdef WOLFPSA_GCM
    /* Valid for PSA, but below the minimum wolfCrypt was built with. */
    if (tag_length < WOLFSSL_MIN_AUTH_TAG_SZ) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
#endif
    return PSA_SUCCESS;
}

/* Whether AEAD alg can have the tag length it asks for */
psa_status_t wolfpsa_aead_check_tag_length(psa_algorithm_t alg)
{
    size_t tag_length = wolfpsa_aead_tag_length(alg);

    if (tag_length == 0) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (PSA_ALG_AEAD_EQUAL(alg, PSA_ALG_CCM)) {
        return (tag_length >= 4 && tag_length <= 16 && tag_length % 2 == 0) ?
               PSA_SUCCESS : PSA_ERROR_INVALID_ARGUMENT;
    }
    if (PSA_ALG_AEAD_EQUAL(alg, PSA_ALG_GCM)) {
        return wolfpsa_aead_gcm_check_tag_size(tag_length);
    }
    /* The other algorithms only have their full 16-byte tag. */
    return (tag_length == 16) ? PSA_SUCCESS : PSA_ERROR_NOT_SUPPORTED;
}

/* Whether permitted algorithm key_alg allows AEAD alg and its tag length */
static int wolfpsa_aead_alg_permitted(psa_algorithm_t key_alg,
                                      psa_algorithm_t alg)
{
    size_t key_tag_len = wolfpsa_aead_tag_length(key_alg);
    size_t req_tag_len = wolfpsa_aead_tag_length(alg);

    if (key_tag_len == 0 ||
        PSA_ALG_AEAD_WITH_DEFAULT_LENGTH_TAG(key_alg) !=
        PSA_ALG_AEAD_WITH_DEFAULT_LENGTH_TAG(alg)) {
        return 0;
    }
    if ((key_alg & PSA_ALG_AEAD_AT_LEAST_THIS_LENGTH_FLAG) != 0) {
        return req_tag_len >= key_tag_len;
    }
    return req_tag_len == key_tag_len;
}

/* Whether the permitted or enrollment algorithm allows AEAD alg */
int wolfpsa_aead_key_permits_alg(const psa_key_attributes_t *attributes,
                                 psa_algorithm_t alg)
{
    return wolfpsa_aead_alg_permitted(psa_get_key_algorithm(attributes), alg) ||
           wolfpsa_aead_alg_permitted(
               psa_get_key_enrollment_algorithm(attributes), alg);
}

static psa_status_t wolfpsa_aead_check_key(psa_key_id_t key,
                                           psa_key_usage_t usage,
                                           psa_algorithm_t alg,
                                           psa_key_attributes_t *attributes,
                                           uint8_t **key_data,
                                           size_t *key_data_length)
{
    psa_status_t status;
    psa_key_usage_t key_usage;

    status = wolfpsa_get_key_data(key, attributes, key_data, key_data_length);
    if (status != PSA_SUCCESS) {
        return status;
    }

    if (PSA_ALG_AEAD_EQUAL(alg, PSA_ALG_GCM) ||
        PSA_ALG_AEAD_EQUAL(alg, PSA_ALG_CCM)) {
        if (attributes->type != PSA_KEY_TYPE_AES) {
            wolfpsa_forcezero_free_key_data(*key_data, *key_data_length);
            *key_data = NULL;
            *key_data_length = 0;
            return PSA_ERROR_INVALID_ARGUMENT;
        }
    }
    else if (PSA_ALG_AEAD_EQUAL(alg, PSA_ALG_CHACHA20_POLY1305)) {
        if (attributes->type != PSA_KEY_TYPE_CHACHA20) {
            wolfpsa_forcezero_free_key_data(*key_data, *key_data_length);
            *key_data = NULL;
            *key_data_length = 0;
            return PSA_ERROR_INVALID_ARGUMENT;
        }
    }
    else {
        /* XChaCha20-Poly1305 and Ascon-AEAD128 never reach this function:
         * they are one-shot only and rejected by wolfpsa_aead_setup before
         * the key is checked; the one-shot paths validate the key inline. */
        wolfpsa_forcezero_free_key_data(*key_data, *key_data_length);
        *key_data = NULL;
        *key_data_length = 0;
        return PSA_ERROR_NOT_SUPPORTED;
    }

    key_usage = psa_get_key_usage_flags(attributes);
    if ((key_usage & usage) != usage) {
        wolfpsa_forcezero_free_key_data(*key_data, *key_data_length);
        *key_data = NULL;
        *key_data_length = 0;
        return PSA_ERROR_NOT_PERMITTED;
    }

    if (wolfpsa_aead_tag_length(alg) == 0) {
        wolfpsa_forcezero_free_key_data(*key_data, *key_data_length);
        *key_data = NULL;
        *key_data_length = 0;
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (!wolfpsa_aead_key_permits_alg(attributes, alg)) {
        wolfpsa_forcezero_free_key_data(*key_data, *key_data_length);
        *key_data = NULL;
        *key_data_length = 0;
        return PSA_ERROR_NOT_PERMITTED;
    }

    return PSA_SUCCESS;
}

static psa_status_t wolfpsa_aead_fail(psa_aead_operation_t *operation,
                                      psa_status_t status)
{
    (void)psa_aead_abort(operation);
    return status;
}

/* Set up an AEAD operation. 'multipart' is 1 when the operation is driven
 * through the public multipart API (psa_aead_encrypt_setup() and friends) and
 * 0 for the internal one-shot path, which buffers the payload in update() and
 * calls the wolfCrypt one-shot primitive from finish()/verify(). Only the
 * multipart path needs the wolfCrypt streaming APIs, so the streaming build
 * options are required only when 'multipart' is set. */
static psa_status_t wolfpsa_aead_setup(psa_aead_operation_t *operation,
                                       psa_key_id_t key,
                                       psa_algorithm_t alg,
                                       psa_key_usage_t usage,
                                       int multipart)
{
    psa_key_attributes_t attributes;
    uint8_t *key_data = NULL;
    size_t key_data_length = 0;
    wolfpsa_aead_ctx_t *ctx;
    psa_status_t status;

    if (operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (operation->opaque != (uintptr_t)NULL) {
        return wolfpsa_aead_fail(operation, PSA_ERROR_BAD_STATE);
    }

    /* Only referenced by the streaming-build guards below. */
    (void)multipart;

    if (!PSA_ALG_IS_AEAD(alg) || PSA_ALG_AEAD_EQUAL(alg, PSA_ALG_CCM_STAR_NO_TAG)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if ((alg & PSA_ALG_AEAD_AT_LEAST_THIS_LENGTH_FLAG) != 0) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    /* Multipart GCM streams through the wolfCrypt GCM streaming API, which
     * only exists with WOLFSSL_AESGCM_STREAM; the buffered one-shot path uses
     * wc_AesGcmEncrypt()/wc_AesGcmDecrypt() and needs WOLFPSA_GCM only. */
#if !defined(WOLFPSA_GCM)
    if (PSA_ALG_AEAD_EQUAL(alg, PSA_ALG_GCM)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
#elif !defined(WOLFSSL_AESGCM_STREAM)
    if (multipart && PSA_ALG_AEAD_EQUAL(alg, PSA_ALG_GCM)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
#endif
    /* Multipart CCM streams through the AES-direct block API, which only
     * exists with WOLFSSL_AES_DIRECT; the buffered one-shot path uses
     * wc_AesCcmEncrypt()/wc_AesCcmDecrypt() and needs WOLFPSA_CCM only. */
#if !defined(WOLFPSA_CCM)
    if (PSA_ALG_AEAD_EQUAL(alg, PSA_ALG_CCM)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
#elif !defined(WOLFSSL_AES_DIRECT)
    if (multipart && PSA_ALG_AEAD_EQUAL(alg, PSA_ALG_CCM)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
#endif
#if !defined(WOLFPSA_CHACHAPOLY)
    if (PSA_ALG_AEAD_EQUAL(alg, PSA_ALG_CHACHA20_POLY1305)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
#endif
    /* XChaCha20-Poly1305 and Ascon-AEAD128 are one-shot only; wolfCrypt
     * provides no streaming API for these algorithms. */
    if (PSA_ALG_AEAD_EQUAL(alg, PSA_ALG_XCHACHA20_POLY1305) ||
        PSA_ALG_AEAD_EQUAL(alg, PSA_ALG_ASCON_AEAD128)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    status = wolfpsa_aead_check_key(key, usage, alg, &attributes,
                                    &key_data, &key_data_length);
    if (status != PSA_SUCCESS) {
        return status;
    }

    ctx = (wolfpsa_aead_ctx_t *)XMALLOC(sizeof(*ctx), NULL,
                                        DYNAMIC_TYPE_TMP_BUFFER);
    if (ctx == NULL) {
        wolfpsa_forcezero_free_key_data(key_data, key_data_length);
        return PSA_ERROR_INSUFFICIENT_MEMORY;
    }
    XMEMSET(ctx, 0, sizeof(*ctx));

    ctx->alg = alg;
    ctx->key_type = attributes.type;
    ctx->key_bits = attributes.bits;
    ctx->tag_length = wolfpsa_aead_tag_length(alg);
    if (ctx->tag_length == 0) {
        wolfpsa_forcezero_free_key_data(key_data, key_data_length);
        XFREE(ctx, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    ctx->direction = (usage == PSA_KEY_USAGE_ENCRYPT) ? 1 : 0;
    ctx->multipart = multipart;
    status = wolfpsa_aead_check_tag_length(alg);
    if (status != PSA_SUCCESS) {
        wolfpsa_forcezero_free_key_data(key_data, key_data_length);
        XFREE(ctx, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return status;
    }

    ctx->key = (uint8_t *)XMALLOC(key_data_length, NULL,
                                  DYNAMIC_TYPE_TMP_BUFFER);
    if (ctx->key == NULL) {
        wolfpsa_forcezero_free_key_data(key_data, key_data_length);
        XFREE(ctx, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return PSA_ERROR_INSUFFICIENT_MEMORY;
    }
    XMEMCPY(ctx->key, key_data, key_data_length);
    ctx->key_length = key_data_length;

    wolfpsa_forcezero_free_key_data(key_data, key_data_length);
    operation->opaque = (uintptr_t)ctx;
    return PSA_SUCCESS;
}

psa_status_t psa_aead_encrypt_setup(psa_aead_operation_t *operation,
                                    psa_key_id_t key,
                                    psa_algorithm_t alg)
{
    return wolfpsa_aead_setup(operation, key, alg, PSA_KEY_USAGE_ENCRYPT, 1);
}

psa_status_t psa_aead_decrypt_setup(psa_aead_operation_t *operation,
                                    psa_key_id_t key,
                                    psa_algorithm_t alg)
{
    return wolfpsa_aead_setup(operation, key, alg, PSA_KEY_USAGE_DECRYPT, 1);
}

psa_status_t psa_aead_set_lengths(psa_aead_operation_t *operation,
                                  size_t ad_length,
                                  size_t plaintext_length)
{
    wolfpsa_aead_ctx_t *ctx = wolfpsa_aead_get_ctx(operation);
    psa_status_t status = PSA_SUCCESS;

    if (ctx == NULL) {
        return PSA_ERROR_BAD_STATE;
    }
    if (ctx->lengths_set || ctx->ad_started || ctx->body_started) {
        status = PSA_ERROR_BAD_STATE;
    }
    else {
        status = wolfpsa_aead_check_lengths(ctx->alg, ctx->nonce_length,
                                            ad_length, plaintext_length);
    }
    if (status != PSA_SUCCESS) {
        return wolfpsa_aead_fail(operation, status);
    }

    ctx->ad_expected = ad_length;
    ctx->plaintext_expected = plaintext_length;
    ctx->lengths_set = 1;
    return PSA_SUCCESS;
}

psa_status_t psa_aead_set_nonce(psa_aead_operation_t *operation,
                                const uint8_t *nonce,
                                size_t nonce_length)
{
    wolfpsa_aead_ctx_t *ctx = wolfpsa_aead_get_ctx(operation);
    psa_status_t status;
    size_t expected;

    if (ctx == NULL) {
        return PSA_ERROR_BAD_STATE;
    }
    if (nonce == NULL) {
        return wolfpsa_aead_fail(operation, PSA_ERROR_INVALID_ARGUMENT);
    }
    if (ctx->nonce_length != 0) {
        return wolfpsa_aead_fail(operation, PSA_ERROR_BAD_STATE);
    }

    if (PSA_ALG_AEAD_EQUAL(ctx->alg, PSA_ALG_GCM)) {
        /* GCM (SP 800-38D) accepts any non-empty nonce. A zero-length nonce is
         * invalid for the algorithm; other lengths outside the supported 12 to
         * 24 byte range are valid for GCM but not supported by this
         * implementation. */
        if (nonce_length == 0) {
            return wolfpsa_aead_fail(operation, PSA_ERROR_INVALID_ARGUMENT);
        }
        if (nonce_length < 12 || nonce_length > PSA_AEAD_NONCE_MAX_SIZE) {
            return wolfpsa_aead_fail(operation, PSA_ERROR_NOT_SUPPORTED);
        }
    }
    else if (PSA_ALG_AEAD_EQUAL(ctx->alg, PSA_ALG_CCM)) {
        if (nonce_length < 7 || nonce_length > 13) {
            return wolfpsa_aead_fail(operation, PSA_ERROR_INVALID_ARGUMENT);
        }
    }
    else {
        expected = PSA_AEAD_NONCE_LENGTH(ctx->key_type, ctx->alg);
        if (expected == 0 || nonce_length != expected) {
            return wolfpsa_aead_fail(operation, PSA_ERROR_INVALID_ARGUMENT);
        }
    }
    if (ctx->lengths_set) {
        status = wolfpsa_aead_check_lengths(ctx->alg, nonce_length,
                                            ctx->ad_expected,
                                            ctx->plaintext_expected);
        if (status != PSA_SUCCESS) {
            return wolfpsa_aead_fail(operation, status);
        }
    }

    XMEMCPY(ctx->nonce, nonce, nonce_length);
    ctx->nonce_length = nonce_length;
    return PSA_SUCCESS;
}

psa_status_t psa_aead_generate_nonce(psa_aead_operation_t *operation,
                                     uint8_t *nonce,
                                     size_t nonce_size,
                                     size_t *nonce_length)
{
    wolfpsa_aead_ctx_t *ctx = wolfpsa_aead_get_ctx(operation);
    size_t expected;
    psa_status_t status;

    wolfpsa_clear_length(nonce_length);
    if (ctx == NULL) {
        return PSA_ERROR_BAD_STATE;
    }
    /* A NULL nonce pointer is only an error when the caller declared a
     * nonzero capacity; (NULL, 0) must reach the size check below. */
    if (nonce_length == NULL || (nonce == NULL && nonce_size != 0)) {
        return wolfpsa_aead_fail(operation, PSA_ERROR_INVALID_ARGUMENT);
    }
    if (!ctx->direction) {
        return wolfpsa_aead_fail(operation, PSA_ERROR_BAD_STATE);
    }
    if (ctx->nonce_length != 0) {
        return wolfpsa_aead_fail(operation, PSA_ERROR_BAD_STATE);
    }

    expected = PSA_AEAD_NONCE_LENGTH(ctx->key_type, ctx->alg);
    if (expected == 0 || nonce_size < expected) {
        return wolfpsa_aead_fail(operation, PSA_ERROR_BUFFER_TOO_SMALL);
    }

    status = psa_generate_random(nonce, expected);
    if (status != PSA_SUCCESS) {
        return wolfpsa_aead_fail(operation, status);
    }

    status = psa_aead_set_nonce(operation, nonce, expected);
    if (status != PSA_SUCCESS) {
        return status;
    }

    *nonce_length = expected;
    return PSA_SUCCESS;
}

#if defined(WOLFPSA_GCM) && defined(WOLFSSL_AESGCM_STREAM)
/* wolfCrypt requires wc_AesInit() before the GCM streaming init; the abort
 * path releases it via ctx->gcm_inited. */
static int wolfpsa_aead_gcm_init(wolfpsa_aead_ctx_t *ctx, int devId)
{
    int ret;

    ret = wc_AesInit(&ctx->aes.gcm, NULL, devId);
    if (ret == 0) {
        ctx->gcm_inited = 1;
        ret = (ctx->direction) ?
            wc_AesGcmEncryptInit(&ctx->aes.gcm, ctx->key,
                                 (word32)ctx->key_length, ctx->nonce,
                                 (word32)ctx->nonce_length) :
            wc_AesGcmDecryptInit(&ctx->aes.gcm, ctx->key,
                                 (word32)ctx->key_length, ctx->nonce,
                                 (word32)ctx->nonce_length);
    }
    return ret;
}
#endif

#if (defined(WOLFPSA_GCM) && defined(WOLFSSL_AESGCM_STREAM)) || \
    (defined(WOLFPSA_CHACHAPOLY))
/* Start the GCM or ChaCha20-Poly1305 stream: the nonce is set and AAD and
 * data may follow, in pieces. */
static int wolfpsa_aead_stream_init(wolfpsa_aead_ctx_t *ctx)
{
    int ret = NOT_COMPILED_IN;

#if defined(WOLFPSA_GCM) && defined(WOLFSSL_AESGCM_STREAM)
    if (PSA_ALG_AEAD_EQUAL(ctx->alg, PSA_ALG_GCM)) {
        ret = wolfpsa_aead_gcm_init(ctx, wolfPSA_GetDefaultDevID());
    }
#endif
#if defined(WOLFPSA_CHACHAPOLY)
    if (PSA_ALG_AEAD_EQUAL(ctx->alg, PSA_ALG_CHACHA20_POLY1305)) {
        ret = wc_ChaCha20Poly1305_Init(&ctx->chacha, ctx->key, ctx->nonce,
                                       ctx->direction);
    }
#endif
    return ret;
}

#endif

#if defined(WOLFPSA_AEAD_STREAM_AAD) && \
    ((defined(WOLFPSA_GCM) && defined(WOLFSSL_AESGCM_STREAM)) || \
     (defined(WOLFPSA_CHACHAPOLY)) || \
     (defined(WOLFPSA_CCM) && defined(WOLFSSL_AES_DIRECT)))
#define WOLFPSA_AEAD_STREAMS_AD
#endif

#if defined(WOLFPSA_CHACHAPOLY) || \
    (defined(WOLFPSA_CCM) && !defined(WOLFSSL_AES_DIRECT))
#define WOLFPSA_AEAD_WC_ONESHOT
#endif

#if defined(WOLFPSA_CCM) && defined(WOLFSSL_AES_DIRECT)
static psa_status_t wolfpsa_aead_ccm_start(wolfpsa_aead_ctx_t *ctx,
                                           int devId);
static int wolfpsa_aead_ccm_mac(wolfpsa_aead_ctx_t *ctx, const uint8_t *in,
                                size_t n);
static int wolfpsa_aead_ccm_mac_flush(wolfpsa_aead_ctx_t *ctx);
#endif

#ifdef WOLFPSA_AEAD_STREAMS_AD
/* Multipart GCM, ChaCha20-Poly1305 and CCM take AAD into the stream as it
 * comes, so a long AAD needs no buffer. Feeds it and returns 1 when this
 * applies. */
static int wolfpsa_aead_stream_ad(wolfpsa_aead_ctx_t *ctx,
                                  const uint8_t *input, size_t input_length,
                                  psa_status_t *status)
{
    int ret = 0;

    if (!ctx->multipart) {
        return 0;
    }
#if defined(WOLFPSA_GCM) && defined(WOLFSSL_AESGCM_STREAM)
    if (PSA_ALG_AEAD_EQUAL(ctx->alg, PSA_ALG_GCM)) {
        if (!ctx->streaming) {
            ret = wolfpsa_aead_stream_init(ctx);
        }
        if (ret == 0) {
            ret = (ctx->direction) ?
                wc_AesGcmEncryptUpdate(&ctx->aes.gcm, NULL, NULL, 0, input,
                                       (word32)input_length) :
                wc_AesGcmDecryptUpdate(&ctx->aes.gcm, NULL, NULL, 0, input,
                                       (word32)input_length);
        }
        ctx->streaming = 1;
        *status = wc_error_to_psa_status(ret);
        return 1;
    }
#endif
#if defined(WOLFPSA_CHACHAPOLY)
    if (PSA_ALG_AEAD_EQUAL(ctx->alg, PSA_ALG_CHACHA20_POLY1305)) {
        if (!ctx->streaming) {
            ret = wolfpsa_aead_stream_init(ctx);
        }
        if (ret == 0) {
            ret = wc_ChaCha20Poly1305_UpdateAad(&ctx->chacha, input,
                                                (word32)input_length);
        }
        ctx->streaming = 1;
        *status = wc_error_to_psa_status(ret);
        return 1;
    }
#endif
#if defined(WOLFPSA_CCM) && defined(WOLFSSL_AES_DIRECT)
    if (PSA_ALG_AEAD_EQUAL(ctx->alg, PSA_ALG_CCM)) {
        *status = PSA_SUCCESS;
        if (!ctx->streaming) {
            *status = wolfpsa_aead_ccm_start(ctx,
                                             wolfPSA_GetDefaultDevID());
        }
        ctx->streaming = 1;
        if (*status == PSA_SUCCESS) {
            ret = wolfpsa_aead_ccm_mac(ctx, input, input_length);
            /* The AD is padded to a block boundary once it is all in. */
            if (ret == 0 &&
                    ctx->aad_length + input_length == ctx->ad_expected) {
                ret = wolfpsa_aead_ccm_mac_flush(ctx);
            }
            *status = wc_error_to_psa_status(ret);
        }
        return 1;
    }
#endif
    (void)input;
    (void)input_length;
    (void)status;
    return 0;
}
#endif

psa_status_t psa_aead_update_ad(psa_aead_operation_t *operation,
                                const uint8_t *input,
                                size_t input_length)
{
    wolfpsa_aead_ctx_t *ctx = wolfpsa_aead_get_ctx(operation);
    psa_status_t status = PSA_ERROR_GENERIC_ERROR;
    int streamed = 0;

    if (ctx == NULL) {
        return PSA_ERROR_BAD_STATE;
    }
    if (ctx->body_started) {
        /* AAD after the first data update would never be authenticated, and
         * the PSA Crypto API forbids the sequence anyway. */
        return wolfpsa_aead_fail(operation, PSA_ERROR_BAD_STATE);
    }
    if (ctx->nonce_length == 0 || wolfpsa_aead_lengths_missing(ctx)) {
        return wolfpsa_aead_fail(operation, PSA_ERROR_BAD_STATE);
    }
    if (input_length == 0) {
        ctx->ad_started = 1;
        return PSA_SUCCESS;
    }
    if (input == NULL) {
        return wolfpsa_aead_fail(operation, PSA_ERROR_INVALID_ARGUMENT);
    }
    if (ctx->lengths_set &&
        (input_length > SIZE_MAX - ctx->aad_length ||
         ctx->aad_length + input_length > ctx->ad_expected)) {
        return wolfpsa_aead_fail(operation, PSA_ERROR_INVALID_ARGUMENT);
    }
    /* The streaming backends (GCM, ChaCha) take word32 AAD lengths. */
    if (input_length > SIZE_MAX - ctx->aad_length ||
        wolfpsa_check_word32_length(ctx->aad_length + input_length) !=
        PSA_SUCCESS) {
        return wolfpsa_aead_fail(operation, PSA_ERROR_INVALID_ARGUMENT);
    }

#ifdef WOLFPSA_AEAD_STREAMS_AD
    streamed = wolfpsa_aead_stream_ad(ctx, input, input_length, &status);
    if (streamed && status == PSA_SUCCESS) {
        ctx->aad_length += input_length;
    }
#endif
    if (!streamed) {
        status = wolfpsa_aead_append(&ctx->aad, &ctx->aad_length, input,
                                     input_length);
    }
    if (status == PSA_SUCCESS) {
        ctx->ad_started = 1;
    }
    else {
        psa_aead_abort(operation);
    }
    return status;
}

#if defined(WOLFPSA_CCM) && defined(WOLFSSL_AES_DIRECT)
/* Big-endian increment of the last lenSz bytes of a CCM counter block.
 * Fixed-iteration carry propagation: iteration count depends only on lenSz
 * (a public value), never on the counter bytes. */
static void wolfpsa_aead_ccm_ctr_inc(uint8_t *ctr, size_t lenSz)
{
    size_t i;
    uint8_t carry = 1;
    uint8_t next;

    for (i = 0; i < lenSz; i++) {
        next = (uint8_t)(ctr[15 - i] + carry);
        ctr[15 - i] = next;
        /* A zero result only propagates the carry if one came in; a zero
         * counter byte with no incoming carry must not re-arm it. */
        carry = (uint8_t)(carry & (next == 0));
    }
}

/* Close the running CBC-MAC block: MAC = E(K, MAC ^ block). */
static int wolfpsa_aead_ccm_mac_flush(wolfpsa_aead_ctx_t *ctx)
{
    size_t i;
    int ret = 0;

    if (ctx->ccm_mfill > 0) {
        for (i = 0; i < 16; i++) {
            ctx->ccm_mac[i] = (uint8_t)(ctx->ccm_mac[i] ^ ctx->ccm_mblk[i]);
        }
        ret = wc_AesEncryptDirect(&ctx->aes.ccm, ctx->ccm_mac, ctx->ccm_mac);
        wc_ForceZero(ctx->ccm_mblk, sizeof(ctx->ccm_mblk));
        ctx->ccm_mfill = 0;
    }
    return ret;
}

/* Fold n bytes into the running CBC-MAC block, closing each full block. */
static int wolfpsa_aead_ccm_mac(wolfpsa_aead_ctx_t *ctx, const uint8_t *in,
                                size_t n)
{
    size_t i;
    int ret = 0;

    for (i = 0; (i < n) && (ret == 0); i++) {
        ctx->ccm_mblk[ctx->ccm_mfill] =
            (uint8_t)(ctx->ccm_mblk[ctx->ccm_mfill] ^ in[i]);
        ctx->ccm_mfill++;
        if (ctx->ccm_mfill == 16) {
            ret = wolfpsa_aead_ccm_mac_flush(ctx);
        }
    }
    return ret;
}

/* Key the cipher, MAC B0, queue the AD length prefix and prime the CTR. CCM
 * requires set_lengths, so the AD and message lengths are both known here. */
static psa_status_t wolfpsa_aead_ccm_start(wolfpsa_aead_ctx_t *ctx,
                                           int devId)
{
    size_t nonce_len = ctx->nonce_length;
    size_t lenSz = 15 - nonce_len;
    size_t tag_len = ctx->tag_length;
    size_t ad_len = ctx->ad_expected;
    size_t msg_len;
    size_t i;
    int ret;

    if (nonce_len < 7 || nonce_len > 13 ||
            wolfpsa_check_word32_length(ad_len) != PSA_SUCCESS) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    ctx->ccm_lenSz = lenSz;
    ctx->ccm_tag_len = tag_len;

    ret = wc_AesInit(&ctx->aes.ccm, NULL, devId);
    if (ret == 0) {
        ctx->ccm_aes_inited = 1;
        ret = wc_AesSetKeyDirect(&ctx->aes.ccm, ctx->key,
                                (word32)ctx->key_length, NULL, 0);
    }
    if (ret != 0) {
        return wc_error_to_psa_status(ret);
    }

    /* B0 = [flags][nonce][message length]; the length must fit in the lenSz
     * octets (NIST SP 800-38C A.1), so encode it byte by byte. */
    XMEMSET(ctx->ccm_mac, 0, sizeof(ctx->ccm_mac));
    ctx->ccm_mac[0] = (uint8_t)((ad_len > 0 ? 64 : 0) +
                                8 * ((tag_len - 2) / 2) + (lenSz - 1));
    XMEMCPY(ctx->ccm_mac + 1, ctx->nonce, nonce_len);
    msg_len = ctx->plaintext_expected;
    for (i = 0; i < lenSz; i++) {
        ctx->ccm_mac[15 - i] = (uint8_t)(msg_len & 0xff);
        msg_len >>= 8;
    }
    if (msg_len != 0) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    ret = wc_AesEncryptDirect(&ctx->aes.ccm, ctx->ccm_mac, ctx->ccm_mac);
    if (ret != 0) {
        return wc_error_to_psa_status(ret);
    }

    /* The AD's 2- or 6-byte length prefix opens its first MAC block. */
    XMEMSET(ctx->ccm_mblk, 0, sizeof(ctx->ccm_mblk));
    ctx->ccm_mfill = 0;
    if (ad_len > 0xFEFF) {
        ctx->ccm_mblk[0] = 0xff;
        ctx->ccm_mblk[1] = 0xfe;
        ctx->ccm_mblk[2] = (uint8_t)(ad_len >> 24);
        ctx->ccm_mblk[3] = (uint8_t)(ad_len >> 16);
        ctx->ccm_mfill = 4;
    }
    if (ad_len > 0) {
        ctx->ccm_mblk[ctx->ccm_mfill] = (uint8_t)(ad_len >> 8);
        ctx->ccm_mblk[ctx->ccm_mfill + 1] = (uint8_t)(ad_len & 0xff);
        ctx->ccm_mfill += 2;
    }

    /* CTR: counter block [lenSz-1][nonce][counter=1]; first keystream block */
    XMEMSET(ctx->ccm_ctr, 0, sizeof(ctx->ccm_ctr));
    ctx->ccm_ctr[0] = (uint8_t)(lenSz - 1);
    XMEMCPY(ctx->ccm_ctr + 1, ctx->nonce, nonce_len);
    ctx->ccm_ctr[15] = 1;
    ret = wc_AesEncryptDirect(&ctx->aes.ccm, ctx->ccm_ks, ctx->ccm_ctr);
    if (ret != 0) {
        return wc_error_to_psa_status(ret);
    }
    ctx->ccm_ks_off = 0;
    ctx->ccm_ks_valid = 1;
    return PSA_SUCCESS;
}

/* Start CCM at the first data update with any AD the operation buffered. */
static psa_status_t wolfpsa_aead_ccm_init(wolfpsa_aead_ctx_t *ctx,
                                          int devId)
{
    psa_status_t status;
    int ret = 0;

    status = wolfpsa_aead_ccm_start(ctx, devId);
    if (status == PSA_SUCCESS && ctx->aad_length > 0) {
        ret = wolfpsa_aead_ccm_mac(ctx, wolfpsa_aead_nonnull_data(ctx->aad,
                                   ctx->aad_length), ctx->aad_length);
        if (ret == 0) {
            ret = wolfpsa_aead_ccm_mac_flush(ctx);
        }
        status = wc_error_to_psa_status(ret);
    }
    return status;
}

/* Stream n message bytes: advance the running CBC-MAC over the plaintext and
 * emit the CTR ciphertext. */
static psa_status_t wolfpsa_aead_ccm_update(wolfpsa_aead_ctx_t *ctx,
                                            const uint8_t *in, size_t n,
                                            uint8_t *out)
{
    uint8_t pt_byte;
    size_t i;
    int ret;
    psa_status_t status = PSA_SUCCESS;

    for (i = 0; i < n; i++) {
        if (ctx->ccm_ks_off == 16) {
            wolfpsa_aead_ccm_ctr_inc(ctx->ccm_ctr, ctx->ccm_lenSz);
            ret = wc_AesEncryptDirect(&ctx->aes.ccm, ctx->ccm_ks, ctx->ccm_ctr);
            if (ret != 0) {
                status = wc_error_to_psa_status(ret);
                goto ccm_update_done;
            }
            ctx->ccm_ks_off = 0;
        }
        /* The CBC-MAC is over the plaintext: the input when encrypting,
         * the output when decrypting. Read the input byte before writing
         * the ciphertext so in == out (in-place) works. */
        pt_byte = in[i];
        out[i] = (uint8_t)(pt_byte ^ ctx->ccm_ks[ctx->ccm_ks_off]);
        ctx->ccm_ks_off++;
        if (!ctx->direction) {
            pt_byte = out[i];
        }

        ret = wolfpsa_aead_ccm_mac(ctx, &pt_byte, 1);
        if (ret != 0) {
            status = wc_error_to_psa_status(ret);
            goto ccm_update_done;
        }
    }

ccm_update_done:
    return status;
}

/* Finalize the last (possibly partial) message block and emit the tag:
 * tag = MAC XOR E(K, B1) where B1 = [lenSz-1][nonce][zeros]. */
static psa_status_t wolfpsa_aead_ccm_finish(wolfpsa_aead_ctx_t *ctx,
                                            uint8_t *tag, size_t tag_len)
{
    uint8_t tmp[16];
    uint8_t b1[16];
    size_t i;
    int ret;
    psa_status_t status;

    ret = wolfpsa_aead_ccm_mac_flush(ctx);
    if (ret != 0) {
        status = wc_error_to_psa_status(ret);
        goto ccm_finish_done;
    }

    XMEMSET(b1, 0, sizeof(b1));
    b1[0] = (uint8_t)(ctx->ccm_lenSz - 1);
    XMEMCPY(b1 + 1, ctx->nonce, ctx->nonce_length);
    ret = wc_AesEncryptDirect(&ctx->aes.ccm, tmp, b1);
    if (ret != 0) {
        status = wc_error_to_psa_status(ret);
        goto ccm_finish_done;
    }
    for (i = 0; i < tag_len; i++) {
        tag[i] = (uint8_t)(ctx->ccm_mac[i] ^ tmp[i]);
    }

    status = PSA_SUCCESS;
ccm_finish_done:
    /* tmp held the final MAC block and the S0 keystream block */
    wc_ForceZero(tmp, sizeof(tmp));
    return status;
}
#endif /* WOLFPSA_CCM && WOLFSSL_AES_DIRECT */

/* Stream one update() chunk through the per-algorithm streaming primitive.
 * On the first call the algorithm context is initialised and the AAD is fed
 * (which must precede data for GCM). */
static psa_status_t wolfpsa_aead_stream_update(wolfpsa_aead_ctx_t *ctx,
                                               const uint8_t *in, size_t n,
                                               uint8_t *out)
{
    const uint8_t *aad;
    size_t aad_len;
    int first = !ctx->streaming;
    int ret;

    aad = wolfpsa_aead_nonnull_data(ctx->aad, ctx->aad_length);
    aad_len = (ctx->aad != NULL) ? ctx->aad_length : 0;
    (void)in; (void)n; (void)out; (void)aad; (void)aad_len; (void)first;
    (void)ret;

    if (PSA_ALG_AEAD_EQUAL(ctx->alg, PSA_ALG_GCM)) {
#if defined(WOLFPSA_GCM) && defined(WOLFSSL_AESGCM_STREAM)
        if (first) {
            ret = wolfpsa_aead_stream_init(ctx);
            if (ret != 0) {
                return wc_error_to_psa_status(ret);
            }
        }
        ret = (ctx->direction) ?
            wc_AesGcmEncryptUpdate(&ctx->aes.gcm, out, in, (word32)n,
                                   first ? aad : NULL,
                                   first ? (word32)aad_len : 0) :
            wc_AesGcmDecryptUpdate(&ctx->aes.gcm, out, in, (word32)n,
                                   first ? aad : NULL,
                                   first ? (word32)aad_len : 0);
        if (ret != 0) {
            return wc_error_to_psa_status(ret);
        }
        return PSA_SUCCESS;
#else
        return PSA_ERROR_NOT_SUPPORTED;
#endif
    }
    else if (PSA_ALG_AEAD_EQUAL(ctx->alg, PSA_ALG_CHACHA20_POLY1305)) {
#if defined(WOLFPSA_CHACHAPOLY)
        if (first) {
            ret = wolfpsa_aead_stream_init(ctx);
            if (ret != 0) {
                return wc_error_to_psa_status(ret);
            }
            if (aad_len > 0) {
                ret = wc_ChaCha20Poly1305_UpdateAad(&ctx->chacha, aad,
                                                    (word32)aad_len);
                if (ret != 0) {
                    return wc_error_to_psa_status(ret);
                }
            }
        }
        ret = wc_ChaCha20Poly1305_UpdateData(&ctx->chacha, in, out,
                                             (word32)n);
        if (ret != 0) {
            return wc_error_to_psa_status(ret);
        }
        return PSA_SUCCESS;
#else
        return PSA_ERROR_NOT_SUPPORTED;
#endif
    }
    else if (PSA_ALG_AEAD_EQUAL(ctx->alg, PSA_ALG_CCM)) {
#if defined(WOLFPSA_CCM) && defined(WOLFSSL_AES_DIRECT)
        if (first) {
            ret = wolfpsa_aead_ccm_init(ctx, wolfPSA_GetDefaultDevID());
            if (ret != PSA_SUCCESS) {
                return ret;
            }
        }
        return wolfpsa_aead_ccm_update(ctx, in, n, out);
#else
        return PSA_ERROR_NOT_SUPPORTED;
#endif
    }

    return PSA_ERROR_NOT_SUPPORTED;
}

/* Emit the tag from the streaming state (the payload was already emitted
 * from update()). For decrypt the caller-supplied tag is verified. */
static psa_status_t wolfpsa_aead_stream_final(wolfpsa_aead_ctx_t *ctx,
                                              uint8_t *tag, size_t tag_len)
{
    int ret;

    (void)tag; (void)tag_len; (void)ret;
    if (PSA_ALG_AEAD_EQUAL(ctx->alg, PSA_ALG_GCM)) {
#if defined(WOLFPSA_GCM) && defined(WOLFSSL_AESGCM_STREAM)
        ret = (ctx->direction) ?
            wc_AesGcmEncryptFinal(&ctx->aes.gcm, tag, (word32)tag_len) :
            wc_AesGcmDecryptFinal(&ctx->aes.gcm, tag, (word32)tag_len);
        if (ret != 0) {
            if (ret == AES_GCM_AUTH_E || ret == MAC_CMP_FAILED_E) {
                return PSA_ERROR_INVALID_SIGNATURE;
            }
            return wc_error_to_psa_status(ret);
        }
        return PSA_SUCCESS;
#else
        return PSA_ERROR_NOT_SUPPORTED;
#endif
    }
    else if (PSA_ALG_AEAD_EQUAL(ctx->alg, PSA_ALG_CHACHA20_POLY1305)) {
#if defined(WOLFPSA_CHACHAPOLY)
        uint8_t computed[CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE];
        psa_status_t status;

        ret = wc_ChaCha20Poly1305_Final(&ctx->chacha, computed);
        if (ret != 0) {
            status = wc_error_to_psa_status(ret);
            goto chacha_done;
        }
        if (ctx->direction) {
            XMEMCPY(tag, computed, tag_len);
            status = PSA_SUCCESS;
        }
        else if (wc_ChaCha20Poly1305_CheckTag(computed, tag) != 0) {
            status = PSA_ERROR_INVALID_SIGNATURE;
        }
        else {
            status = PSA_SUCCESS;
        }
chacha_done:
        wc_ForceZero(computed, sizeof(computed));
        return status;
#else
        return PSA_ERROR_NOT_SUPPORTED;
#endif
    }
    else if (PSA_ALG_AEAD_EQUAL(ctx->alg, PSA_ALG_CCM)) {
#if defined(WOLFPSA_CCM) && defined(WOLFSSL_AES_DIRECT)
        if (ctx->direction) {
            return wolfpsa_aead_ccm_finish(ctx, tag, tag_len);
        }
        else {
            uint8_t computed[16];
            volatile int diff = 0;
            size_t i;
            psa_status_t status;

            status = wolfpsa_aead_ccm_finish(ctx, computed, tag_len);
            if (status != PSA_SUCCESS) {
                return status;
            }
            for (i = 0; i < tag_len; i++) {
                diff |= computed[i] ^ tag[i];
            }
            wc_ForceZero(computed, sizeof(computed));
            if (diff != 0) {
                return PSA_ERROR_INVALID_SIGNATURE;
            }
            return PSA_SUCCESS;
        }
#else
        return PSA_ERROR_NOT_SUPPORTED;
#endif
    }

    return PSA_ERROR_NOT_SUPPORTED;
}

#if defined(WOLFPSA_CCM) && defined(WOLFSSL_AES_DIRECT)
static int wolfpsa_aead_wc_error(psa_status_t status, int auth_err)
{
    if (status == PSA_SUCCESS) {
        return 0;
    }
    if (status == PSA_ERROR_INVALID_SIGNATURE) {
        return auth_err;
    }
    if (status == PSA_ERROR_INVALID_ARGUMENT) {
        return BAD_FUNC_ARG;
    }
    if (status == PSA_ERROR_INSUFFICIENT_MEMORY) {
        return MEMORY_E;
    }
    return WC_FAILURE;
}
#endif

#ifdef WOLFPSA_GCM_STREAM_ONESHOT
/* Whole GCM message on the stream; a failed decrypt zeroes the output. */
static int wolfpsa_aead_gcm_run(wolfpsa_aead_ctx_t *ctx, int devId,
    const byte* in, word32 inSz, const byte* aad, word32 aadSz, byte* out,
    byte* tag, word32 tagSz)
{
    int ret;

    ret = wolfpsa_aead_gcm_init(ctx, devId);
    if (ret == 0) {
        ret = (ctx->direction) ?
            wc_AesGcmEncryptUpdate(&ctx->aes.gcm, out, in, inSz, aad, aadSz) :
            wc_AesGcmDecryptUpdate(&ctx->aes.gcm, out, in, inSz, aad, aadSz);
    }
    if (ret == 0) {
        ret = (ctx->direction) ?
            wc_AesGcmEncryptFinal(&ctx->aes.gcm, tag, tagSz) :
            wc_AesGcmDecryptFinal(&ctx->aes.gcm, tag, tagSz);
    }
    if (ret == MAC_CMP_FAILED_E) {
        ret = AES_GCM_AUTH_E;
    }
    if (ret != 0 && !ctx->direction && inSz > 0) {
        wc_ForceZero(out, inSz);
    }
    return ret;
}

static int wolfpsa_aead_gcm_oneshot(int direction, const byte* key,
    word32 keySz, const byte* nonce, word32 nonceSz, const byte* aad,
    word32 aadSz, const byte* in, word32 inSz, byte* out, byte* tag,
    word32 tagSz)
{
#if defined(WC_AES_BITSLICED) || defined(WOLFSSL_SMALL_STACK)
    wolfpsa_aead_ctx_t *ctx = NULL;
#else
    wolfpsa_aead_ctx_t ctx[1];
#endif
    int ret;

    if (key == NULL || nonce == NULL || tag == NULL ||
            (aad == NULL && aadSz > 0) ||
            ((in == NULL || out == NULL) && inSz > 0) ||
            nonceSz == 0 || nonceSz > sizeof(ctx->nonce) ||
            wolfpsa_aead_gcm_check_tag_size(tagSz) != PSA_SUCCESS) {
        return BAD_FUNC_ARG;
    }
#if defined(WC_AES_BITSLICED) || defined(WOLFSSL_SMALL_STACK)
    ctx = (wolfpsa_aead_ctx_t *)XMALLOC(sizeof(*ctx), NULL,
                                        DYNAMIC_TYPE_TMP_BUFFER);
    if (ctx == NULL) {
        return MEMORY_E;
    }
#endif

    XMEMSET(ctx, 0, sizeof(*ctx));
    ctx->alg = PSA_ALG_GCM;
    ctx->direction = direction;
    ctx->key = (uint8_t *)(uintptr_t)key;
    ctx->key_length = keySz;
    XMEMCPY(ctx->nonce, nonce, nonceSz);
    ctx->nonce_length = nonceSz;

    ret = wolfpsa_aead_gcm_run(ctx, INVALID_DEVID, in, inSz, aad, aadSz, out,
                               tag, tagSz);
    if (ctx->gcm_inited) {
        wc_AesFree(&ctx->aes.gcm);
    }
    wc_ForceZero(ctx, sizeof(*ctx));
#if defined(WC_AES_BITSLICED) || defined(WOLFSSL_SMALL_STACK)
    XFREE(ctx, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return ret;
}

int wolfPSA_AesGcmEncrypt(const byte* key, word32 keySz, const byte* nonce,
    word32 nonceSz, const byte* aad, word32 aadSz, const byte* in,
    word32 inSz, byte* out, byte* tag, word32 tagSz)
{
    return wolfpsa_aead_gcm_oneshot(1, key, keySz, nonce, nonceSz, aad,
                                    aadSz, in, inSz, out, tag, tagSz);
}

int wolfPSA_AesGcmDecrypt(const byte* key, word32 keySz, const byte* nonce,
    word32 nonceSz, const byte* aad, word32 aadSz, const byte* in,
    word32 inSz, const byte* tag, word32 tagSz, byte* out)
{
    return wolfpsa_aead_gcm_oneshot(0, key, keySz, nonce, nonceSz, aad,
                                    aadSz, in, inSz, out,
                                    (byte*)(uintptr_t)tag, tagSz);
}
#elif defined(HAVE_AESGCM) && defined(WOLFSSL_AESGCM_STREAM)
/* PSA_WANT_WITHOUT dropped GCM, or WOLFPSA_GCM_ONESHOT_STREAM is not set */
int wolfPSA_AesGcmEncrypt(const byte* key, word32 keySz, const byte* nonce,
    word32 nonceSz, const byte* aad, word32 aadSz, const byte* in,
    word32 inSz, byte* out, byte* tag, word32 tagSz)
{
    (void)key; (void)keySz; (void)nonce; (void)nonceSz; (void)aad;
    (void)aadSz; (void)in; (void)inSz; (void)out; (void)tag; (void)tagSz;
    return NOT_COMPILED_IN;
}

int wolfPSA_AesGcmDecrypt(const byte* key, word32 keySz, const byte* nonce,
    word32 nonceSz, const byte* aad, word32 aadSz, const byte* in,
    word32 inSz, const byte* tag, word32 tagSz, byte* out)
{
    (void)key; (void)keySz; (void)nonce; (void)nonceSz; (void)aad;
    (void)aadSz; (void)in; (void)inSz; (void)tag; (void)tagSz; (void)out;
    return NOT_COMPILED_IN;
}
#endif /* WOLFPSA_GCM_STREAM_ONESHOT */

#if defined(WOLFPSA_CCM) && defined(WOLFSSL_AES_DIRECT)
static int wolfpsa_aead_ccm_oneshot(int direction, const byte* key,
    word32 keySz, const byte* nonce, word32 nonceSz, const byte* aad,
    word32 aadSz, const byte* in, word32 inSz, byte* out, byte* tag,
    word32 tagSz)
{
#if defined(WC_AES_BITSLICED) || defined(WOLFSSL_SMALL_STACK)
    wolfpsa_aead_ctx_t *ctx = NULL;
#else
    wolfpsa_aead_ctx_t ctx[1];
#endif
    psa_status_t status;

    if (key == NULL || nonce == NULL || tag == NULL ||
            (aad == NULL && aadSz > 0) ||
            ((in == NULL || out == NULL) && inSz > 0) ||
            nonceSz > sizeof(ctx->nonce) ||
            wc_AesCcmCheckTagSize((int)tagSz) != 0) {
        return BAD_FUNC_ARG;
    }
#if defined(WC_AES_BITSLICED) || defined(WOLFSSL_SMALL_STACK)
    ctx = (wolfpsa_aead_ctx_t *)XMALLOC(sizeof(*ctx), NULL,
                                        DYNAMIC_TYPE_TMP_BUFFER);
    if (ctx == NULL) {
        return MEMORY_E;
    }
#endif

    XMEMSET(ctx, 0, sizeof(*ctx));
    ctx->alg = PSA_ALG_CCM;
    ctx->direction = direction;
    ctx->key = (uint8_t *)(uintptr_t)key;
    ctx->key_length = keySz;
    XMEMCPY(ctx->nonce, nonce, nonceSz);
    ctx->nonce_length = nonceSz;
    ctx->aad = (uint8_t *)(uintptr_t)aad;
    ctx->aad_length = aadSz;
    ctx->ad_expected = aadSz;
    ctx->plaintext_expected = inSz;
    ctx->tag_length = tagSz;

    status = wolfpsa_aead_ccm_init(ctx, INVALID_DEVID);
    if (status == PSA_SUCCESS) {
        status = wolfpsa_aead_ccm_update(ctx, in, inSz, out);
    }
    if (status == PSA_SUCCESS) {
        status = wolfpsa_aead_stream_final(ctx, tag, tagSz);
    }
    if (ctx->ccm_aes_inited) {
        wc_AesFree(&ctx->aes.ccm);
    }
    wc_ForceZero(ctx, sizeof(*ctx));
#if defined(WC_AES_BITSLICED) || defined(WOLFSSL_SMALL_STACK)
    XFREE(ctx, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    if (status != PSA_SUCCESS && !direction && inSz > 0) {
        wc_ForceZero(out, inSz);
    }
    return wolfpsa_aead_wc_error(status, AES_CCM_AUTH_E);
}

int wolfPSA_AesCcmEncrypt(const byte* key, word32 keySz, const byte* nonce,
    word32 nonceSz, const byte* aad, word32 aadSz, const byte* in,
    word32 inSz, byte* out, byte* tag, word32 tagSz)
{
    return wolfpsa_aead_ccm_oneshot(1, key, keySz, nonce, nonceSz, aad,
                                    aadSz, in, inSz, out, tag, tagSz);
}

int wolfPSA_AesCcmDecrypt(const byte* key, word32 keySz, const byte* nonce,
    word32 nonceSz, const byte* aad, word32 aadSz, const byte* in,
    word32 inSz, const byte* tag, word32 tagSz, byte* out)
{
    return wolfpsa_aead_ccm_oneshot(0, key, keySz, nonce, nonceSz, aad,
                                    aadSz, in, inSz, out,
                                    (byte*)(uintptr_t)tag, tagSz);
}
#elif defined(HAVE_AESCCM) && defined(WOLFSSL_AES_DIRECT)
/* PSA_WANT_WITHOUT dropped CCM, so its streaming code is not built */
int wolfPSA_AesCcmEncrypt(const byte* key, word32 keySz, const byte* nonce,
    word32 nonceSz, const byte* aad, word32 aadSz, const byte* in,
    word32 inSz, byte* out, byte* tag, word32 tagSz)
{
    (void)key; (void)keySz; (void)nonce; (void)nonceSz; (void)aad;
    (void)aadSz; (void)in; (void)inSz; (void)out; (void)tag; (void)tagSz;
    return NOT_COMPILED_IN;
}

int wolfPSA_AesCcmDecrypt(const byte* key, word32 keySz, const byte* nonce,
    word32 nonceSz, const byte* aad, word32 aadSz, const byte* in,
    word32 inSz, const byte* tag, word32 tagSz, byte* out)
{
    (void)key; (void)keySz; (void)nonce; (void)nonceSz; (void)aad;
    (void)aadSz; (void)in; (void)inSz; (void)tag; (void)tagSz; (void)out;
    return NOT_COMPILED_IN;
}
#endif /* WOLFPSA_CCM && WOLFSSL_AES_DIRECT */

psa_status_t psa_aead_update(psa_aead_operation_t *operation,
                             const uint8_t *input,
                             size_t input_length,
                             uint8_t *output,
                             size_t output_size,
                             size_t *output_length)
{
    wolfpsa_aead_ctx_t *ctx = wolfpsa_aead_get_ctx(operation);
    psa_status_t status;
    int moved = 0;

    wolfpsa_clear_length(output_length);
    if (ctx == NULL) {
        return PSA_ERROR_BAD_STATE;
    }
    if (output_length == NULL) {
        return wolfpsa_aead_fail(operation, PSA_ERROR_INVALID_ARGUMENT);
    }
    (void)output;
    (void)output_size;

    if (wolfpsa_aead_lengths_missing(ctx)) {
        return wolfpsa_aead_fail(operation, PSA_ERROR_BAD_STATE);
    }
    if (ctx->nonce_length == 0) {
        return wolfpsa_aead_fail(operation, PSA_ERROR_BAD_STATE);
    }
    if (ctx->lengths_set && ctx->aad_length != ctx->ad_expected) {
        return wolfpsa_aead_fail(operation, PSA_ERROR_INVALID_ARGUMENT);
    }
    if (ctx->lengths_set &&
        (input_length > SIZE_MAX - ctx->input_length ||
         ctx->input_length + input_length > ctx->plaintext_expected)) {
        return wolfpsa_aead_fail(operation, PSA_ERROR_INVALID_ARGUMENT);
    }
    if (input == NULL && input_length > 0) {
        return wolfpsa_aead_fail(operation, PSA_ERROR_INVALID_ARGUMENT);
    }
    /* Any failure from here on aborts the operation */
    ctx->body_started = 1;
    if (input_length == 0) {
        return PSA_SUCCESS;
    }

    if (output == NULL) {
        if (ctx->streaming) {
            return wolfpsa_aead_fail(operation, PSA_ERROR_BAD_STATE);
        }
        /* One-shot path: buffer the payload; finish()/verify() emits it. */
        status = wolfpsa_aead_append(&ctx->input, &ctx->input_length, input,
                                     input_length);
        if (status != PSA_SUCCESS) {
            psa_aead_abort(operation);
        }
        return status;
    }

    /* Multipart path: emit the chunk now; finish()/verify() emits only the
     * tag. Buffering and streaming must not be mixed within one operation. */
    if (ctx->input != NULL) {
        return wolfpsa_aead_fail(operation, PSA_ERROR_BAD_STATE);
    }
    if (output_size < input_length) {
        return wolfpsa_aead_fail(operation, PSA_ERROR_BUFFER_TOO_SMALL);
    }
    /* The total is limited even when psa_aead_set_lengths() was not called. */
    status = PSA_ERROR_NOT_SUPPORTED;
    if (input_length <= SIZE_MAX - ctx->input_length) {
        status = wolfpsa_aead_check_lengths(ctx->alg, ctx->nonce_length,
                                            ctx->aad_length,
                                            ctx->input_length + input_length);
    }
    if (status != PSA_SUCCESS) {
        return wolfpsa_aead_fail(operation, status);
    }
    if (wolfpsa_check_word32_length(input_length) != PSA_SUCCESS) {
        return wolfpsa_aead_fail(operation, PSA_ERROR_INVALID_ARGUMENT);
    }

    /* The backends handle output == input, but not a partial overlap. */
    if (input != output &&
        wolfpsa_overlap(input, input_length, output, input_length)) {
        XMEMMOVE(output, input, input_length);
        input = output;
        moved = 1;
    }
    status = wolfpsa_aead_stream_update(ctx, input, input_length, output);
    if (status != PSA_SUCCESS) {
        if (moved) {
            wc_ForceZero(output, input_length);
        }
        psa_aead_abort(operation);
        return status;
    }
    ctx->streaming = 1;
    /* Track the total streamed payload: finish()/verify() must reject a
     * total that does not match the set_lengths() declaration. */
    ctx->input_length += input_length;
    *output_length = input_length;
    return PSA_SUCCESS;
}

#if defined(WOLFPSA_GCM) && \
    (!defined(WOLFPSA_GCM_STREAM_ONESHOT) || defined(WOLF_CRYPTO_CB))
/* One-shot GCM on wolfCrypt's one-shot calls, which hand the whole AEAD to a
 * crypto callback device. */
static psa_status_t wolfpsa_aead_gcm_wc(wolfpsa_aead_ctx_t *ctx,
                                        const uint8_t *input, uint8_t *out,
                                        uint8_t *tag, size_t tag_len,
                                        int devId)
{
    const uint8_t *aad;
    Aes *aes = NULL;
    int ret;

    aad = wolfpsa_aead_nonnull_data(ctx->aad, ctx->aad_length);
    ret = wolfpsa_aes_new(&aes, devId);
    if (ret != 0) {
        return wc_error_to_psa_status(ret);
    }
    ret = wc_AesGcmSetKey(aes, ctx->key, (word32)ctx->key_length);
    if (ret == 0) {
        ret = (ctx->direction) ?
            wc_AesGcmEncrypt(aes, out, input, (word32)ctx->input_length,
                             ctx->nonce, (word32)ctx->nonce_length, tag,
                             (word32)tag_len, aad, (word32)ctx->aad_length) :
            wc_AesGcmDecrypt(aes, out, input, (word32)ctx->input_length,
                             ctx->nonce, (word32)ctx->nonce_length, tag,
                             (word32)tag_len, aad, (word32)ctx->aad_length);
    }
    wolfpsa_aes_delete(aes);
    if (ret == AES_GCM_AUTH_E || ret == MAC_CMP_FAILED_E) {
        return PSA_ERROR_INVALID_SIGNATURE;
    }
    return wc_error_to_psa_status(ret);
}
#endif

#ifdef WOLFPSA_GCM
/* With WOLFPSA_GCM_ONESHOT_STREAM, one-shot GCM runs on the GCM stream unless
 * a crypto callback device is selected to take it whole. */
static psa_status_t wolfpsa_aead_gcm_final(wolfpsa_aead_ctx_t *ctx,
                                           const uint8_t *input, uint8_t *out,
                                           uint8_t *tag, size_t tag_len)
{
    /* One read, so the path chosen and the key initialised agree. */
    int devId = wolfPSA_GetDefaultDevID();
#ifdef WOLFPSA_GCM_STREAM_ONESHOT
    const uint8_t *aad;
    int ret;

#ifdef WOLF_CRYPTO_CB
    if (devId != INVALID_DEVID) {
        return wolfpsa_aead_gcm_wc(ctx, input, out, tag, tag_len, devId);
    }
#endif
    aad = wolfpsa_aead_nonnull_data(ctx->aad, ctx->aad_length);
    ret = wolfpsa_aead_gcm_run(ctx, devId, input, (word32)ctx->input_length,
                               aad, (word32)ctx->aad_length, out, tag,
                               (word32)tag_len);
    if (ret == AES_GCM_AUTH_E) {
        return PSA_ERROR_INVALID_SIGNATURE;
    }
    return wc_error_to_psa_status(ret);
#else
    return wolfpsa_aead_gcm_wc(ctx, input, out, tag, tag_len, devId);
#endif
}
#endif

static psa_status_t wolfpsa_aead_encrypt_final(wolfpsa_aead_ctx_t *ctx,
                                               uint8_t *ciphertext,
                                               size_t ciphertext_size,
                                               size_t *ciphertext_length,
                                               uint8_t *tag,
                                               size_t tag_size,
                                               size_t *tag_length)
{
#ifdef WOLFPSA_AEAD_WC_ONESHOT
    int ret;
    const uint8_t *aad;
#endif
#if defined(WOLFPSA_CHACHAPOLY)
    size_t chacha_ciphertext_size = 0;
#endif
    const uint8_t *input;
    uint8_t empty_out = 0;
    uint8_t *out;

    /* A NULL tag pointer is only an error when the caller declared a
     * nonzero capacity; (NULL, 0) must reach the size check below. */
    if (ciphertext_length == NULL || tag_length == NULL ||
        (tag == NULL && tag_size != 0)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    /* PSA_AEAD_FINISH_OUTPUT_SIZE() is zero for the streaming algorithms, so a
     * caller that emitted all ciphertext from update() may pass (NULL, 0)
     * here. Only a NULL buffer with a nonzero size is a caller error. */
    if (ciphertext == NULL && ciphertext_size != 0) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (ctx->nonce_length == 0 || wolfpsa_aead_lengths_missing(ctx)) {
        return PSA_ERROR_BAD_STATE;
    }

    if (ctx->streaming) {
        psa_status_t status;

        /* All payload was emitted from update(); emit only the tag.
         * update() enforces the per-chunk maximum, so the total can only
         * be short of the declared length here. */
        if (ctx->lengths_set &&
            (ctx->aad_length != ctx->ad_expected ||
             ctx->input_length != ctx->plaintext_expected)) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        if (tag_size < ctx->tag_length) {
            return PSA_ERROR_BUFFER_TOO_SMALL;
        }
        status = wolfpsa_aead_stream_final(ctx, tag, ctx->tag_length);
        if (status != PSA_SUCCESS) {
            return status;
        }
        *ciphertext_length = 0;
        *tag_length = ctx->tag_length;
        return PSA_SUCCESS;
    }

    if (ctx->lengths_set &&
        (ctx->aad_length != ctx->ad_expected ||
         ctx->input_length != ctx->plaintext_expected)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

#if defined(WOLFPSA_CHACHAPOLY)
    if (PSA_ALG_AEAD_EQUAL(ctx->alg, PSA_ALG_CHACHA20_POLY1305)) {
        if (ctx->input_length > SIZE_MAX - ctx->tag_length) {
            return PSA_ERROR_BUFFER_TOO_SMALL;
        }
        chacha_ciphertext_size = ctx->input_length + ctx->tag_length;
    }
#endif

    if (ciphertext_size < ctx->input_length) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    if (tag_size < ctx->tag_length) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    if ((wolfpsa_check_word32_length(ctx->input_length) != PSA_SUCCESS) ||
        (wolfpsa_check_word32_length(ctx->aad_length) != PSA_SUCCESS)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    input = wolfpsa_aead_nonnull_data(ctx->input, ctx->input_length);
#ifdef WOLFPSA_AEAD_WC_ONESHOT
    aad = wolfpsa_aead_nonnull_data(ctx->aad, ctx->aad_length);
#endif
    /* Nothing is written when the buffer is NULL (the length check above
     * proved there is no buffered payload), but the backends still want a
     * writable pointer. */
    out = (ciphertext != NULL) ? ciphertext : &empty_out;

    if (PSA_ALG_AEAD_EQUAL(ctx->alg, PSA_ALG_GCM)) {
#ifdef WOLFPSA_GCM
        psa_status_t status;

        status = wolfpsa_aead_gcm_final(ctx, input, out, tag,
                                        ctx->tag_length);
        if (status != PSA_SUCCESS) {
            return status;
        }
#else
        return PSA_ERROR_NOT_SUPPORTED;
#endif
    }
    else if (PSA_ALG_AEAD_EQUAL(ctx->alg, PSA_ALG_CCM)) {
#if defined(WOLFPSA_CCM) && defined(WOLFSSL_AES_DIRECT)
        psa_status_t status;

        if (wc_AesCcmCheckTagSize((int)ctx->tag_length) != 0) {
            return PSA_ERROR_NOT_SUPPORTED;
        }
        /* The streaming CCM code serves one-shots too, so wolfCrypt's
         * one-shot CCM is not linked. */
        status = wolfpsa_aead_ccm_init(ctx, wolfPSA_GetDefaultDevID());
        if (status == PSA_SUCCESS) {
            status = wolfpsa_aead_ccm_update(ctx, input, ctx->input_length,
                                             out);
        }
        if (status == PSA_SUCCESS) {
            status = wolfpsa_aead_stream_final(ctx, tag, ctx->tag_length);
        }
        if (status != PSA_SUCCESS) {
            return status;
        }
#elif defined(WOLFPSA_CCM)
        Aes *aes = NULL;
        if (wc_AesCcmCheckTagSize((int)ctx->tag_length) != 0) {
            return PSA_ERROR_NOT_SUPPORTED;
        }
        ret = wolfpsa_aes_new(&aes, wolfPSA_GetDefaultDevID());
        if (ret != 0) {
            return wc_error_to_psa_status(ret);
        }
        ret = wc_AesCcmSetKey(aes, ctx->key, (word32)ctx->key_length);
        if (ret == 0) {
            ret = wc_AesCcmEncrypt(aes, out, input,
                                   (word32)ctx->input_length,
                                   ctx->nonce, (word32)ctx->nonce_length,
                                   tag, (word32)ctx->tag_length,
                                   aad, (word32)ctx->aad_length);
        }
        wolfpsa_aes_delete(aes);
        if (ret != 0) {
            return wc_error_to_psa_status(ret);
        }
#else
        return PSA_ERROR_NOT_SUPPORTED;
#endif
    }
    else if (PSA_ALG_AEAD_EQUAL(ctx->alg, PSA_ALG_CHACHA20_POLY1305)) {
#if defined(WOLFPSA_CHACHAPOLY)
        size_t out_len = 0;
        uint8_t *tmp = (uint8_t *)XMALLOC(chacha_ciphertext_size, NULL,
                                          DYNAMIC_TYPE_TMP_BUFFER);
        if (tmp == NULL) {
            return PSA_ERROR_INSUFFICIENT_MEMORY;
        }
        ret = psa_chacha20_poly1305_encrypt(ctx->key, ctx->key_length, ctx->alg,
                                            ctx->nonce, ctx->nonce_length,
                                            aad, ctx->aad_length,
                                            input, ctx->input_length,
                                            tmp, chacha_ciphertext_size,
                                            &out_len);
        if (ret != 0) {
            wc_ForceZero(tmp, chacha_ciphertext_size);
            XFREE(tmp, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            return (psa_status_t)ret;
        }
        if (out_len < ctx->input_length + ctx->tag_length) {
            wc_ForceZero(tmp, chacha_ciphertext_size);
            XFREE(tmp, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            return PSA_ERROR_GENERIC_ERROR;
        }
        XMEMCPY(out, tmp, ctx->input_length);
        XMEMCPY(tag, tmp + ctx->input_length, ctx->tag_length);
        wc_ForceZero(tmp, chacha_ciphertext_size);
        XFREE(tmp, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#else
        return PSA_ERROR_NOT_SUPPORTED;
#endif
    }
    else {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    *ciphertext_length = ctx->input_length;
    *tag_length = ctx->tag_length;
    return PSA_SUCCESS;
}

static psa_status_t wolfpsa_aead_decrypt_final(wolfpsa_aead_ctx_t *ctx,
                                               uint8_t *plaintext,
                                               size_t plaintext_size,
                                               size_t *plaintext_length,
                                               const uint8_t *tag,
                                               size_t tag_length)
{
#ifdef WOLFPSA_AEAD_WC_ONESHOT
    int ret;
    const uint8_t *aad;
#endif
    const uint8_t *input;
    uint8_t empty_out = 0;
    uint8_t *out;

    /* A NULL tag pointer is only an error when a nonzero length will be
     * read; (NULL, 0) is a tag-length mismatch, handled below. */
    if (plaintext_length == NULL || (tag == NULL && tag_length != 0)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    /* PSA_AEAD_VERIFY_OUTPUT_SIZE() is zero for the streaming algorithms, so a
     * caller that emitted all plaintext from update() may pass (NULL, 0)
     * here. Only a NULL buffer with a nonzero size is a caller error. */
    if (plaintext == NULL && plaintext_size != 0) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (ctx->nonce_length == 0 || wolfpsa_aead_lengths_missing(ctx)) {
        return PSA_ERROR_BAD_STATE;
    }

    if (ctx->streaming) {
        psa_status_t status;

        /* All payload was emitted from update(); verify only the tag.
         * update() enforces the per-chunk maximum, so the total can only
         * be short of the declared length here. */
        if (ctx->lengths_set &&
            (ctx->aad_length != ctx->ad_expected ||
             ctx->input_length != ctx->plaintext_expected)) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        if (tag_length != ctx->tag_length) {
            return PSA_ERROR_INVALID_SIGNATURE;
        }
        status = wolfpsa_aead_stream_final(ctx, (uint8_t *)tag,
                                           ctx->tag_length);
        if (status != PSA_SUCCESS) {
            return status;
        }
        *plaintext_length = 0;
        return PSA_SUCCESS;
    }

    if (ctx->lengths_set &&
        (ctx->aad_length != ctx->ad_expected ||
         ctx->input_length != ctx->plaintext_expected)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    /* Check the tag before the plaintext capacity: a wrong-length tag is a
     * verification mismatch even when the plaintext buffer is also short,
     * matching the reference implementation's ordering. An exact comparison
     * is enough: wolfpsa_aead_setup() rejects every algorithm carrying
     * PSA_ALG_AEAD_AT_LEAST_THIS_LENGTH_FLAG, so ctx->alg never has it. */
    if (tag_length != ctx->tag_length) {
        return PSA_ERROR_INVALID_SIGNATURE;
    }

    if (plaintext_size < ctx->input_length) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    if ((wolfpsa_check_word32_length(ctx->input_length) != PSA_SUCCESS) ||
        (wolfpsa_check_word32_length(ctx->aad_length) != PSA_SUCCESS)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    input = wolfpsa_aead_nonnull_data(ctx->input, ctx->input_length);
#ifdef WOLFPSA_AEAD_WC_ONESHOT
    aad = wolfpsa_aead_nonnull_data(ctx->aad, ctx->aad_length);
#endif
    /* See the note in wolfpsa_aead_encrypt_final(): a zero-length output may
     * legitimately be NULL. */
    out = (plaintext != NULL) ? plaintext : &empty_out;

    if (PSA_ALG_AEAD_EQUAL(ctx->alg, PSA_ALG_GCM)) {
#ifdef WOLFPSA_GCM
        psa_status_t status;

        status = wolfpsa_aead_gcm_final(ctx, input, out,
                                        (uint8_t *)(uintptr_t)tag, tag_length);
        if (status != PSA_SUCCESS) {
            return status;
        }
#else
        return PSA_ERROR_NOT_SUPPORTED;
#endif
    }
    else if (PSA_ALG_AEAD_EQUAL(ctx->alg, PSA_ALG_CCM)) {
#if defined(WOLFPSA_CCM) && defined(WOLFSSL_AES_DIRECT)
        psa_status_t status;

        if (wc_AesCcmCheckTagSize((int)tag_length) != 0) {
            return PSA_ERROR_INVALID_SIGNATURE;
        }
        status = wolfpsa_aead_ccm_init(ctx, wolfPSA_GetDefaultDevID());
        if (status == PSA_SUCCESS) {
            status = wolfpsa_aead_ccm_update(ctx, input, ctx->input_length,
                                             out);
        }
        if (status == PSA_SUCCESS) {
            status = wolfpsa_aead_stream_final(ctx,
                                               (uint8_t *)(uintptr_t)tag,
                                               tag_length);
        }
        if (status != PSA_SUCCESS) {
            /* As wc_AesCcmDecrypt does, release no plaintext on failure. */
            wc_ForceZero(out, ctx->input_length);
            return status;
        }
#elif defined(WOLFPSA_CCM)
        Aes *aes = NULL;
        if (wc_AesCcmCheckTagSize((int)tag_length) != 0) {
            return PSA_ERROR_INVALID_SIGNATURE;
        }
        ret = wolfpsa_aes_new(&aes, wolfPSA_GetDefaultDevID());
        if (ret != 0) {
            return wc_error_to_psa_status(ret);
        }
        ret = wc_AesCcmSetKey(aes, ctx->key, (word32)ctx->key_length);
        if (ret == 0) {
            ret = wc_AesCcmDecrypt(aes, out, input,
                                   (word32)ctx->input_length,
                                   ctx->nonce, (word32)ctx->nonce_length,
                                   tag, (word32)tag_length,
                                   aad, (word32)ctx->aad_length);
        }
        wolfpsa_aes_delete(aes);
        if (ret == AES_CCM_AUTH_E || ret == MAC_CMP_FAILED_E) {
            return PSA_ERROR_INVALID_SIGNATURE;
        }
        if (ret != 0) {
            return wc_error_to_psa_status(ret);
        }
#else
        return PSA_ERROR_NOT_SUPPORTED;
#endif
    }
    else if (PSA_ALG_AEAD_EQUAL(ctx->alg, PSA_ALG_CHACHA20_POLY1305)) {
#if defined(WOLFPSA_CHACHAPOLY)
        size_t out_len = 0;
        size_t ciphertext_len;
        uint8_t *tmp;
        if (ctx->input_length > SIZE_MAX - tag_length) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        ciphertext_len = ctx->input_length + tag_length;
        tmp = (uint8_t *)XMALLOC(ciphertext_len, NULL,
                                          DYNAMIC_TYPE_TMP_BUFFER);
        if (tmp == NULL) {
            return PSA_ERROR_INSUFFICIENT_MEMORY;
        }
        XMEMCPY(tmp, input, ctx->input_length);
        XMEMCPY(tmp + ctx->input_length, tag, tag_length);
        ret = psa_chacha20_poly1305_decrypt(ctx->key, ctx->key_length, ctx->alg,
                                            ctx->nonce, ctx->nonce_length,
                                            aad, ctx->aad_length,
                                            tmp, ciphertext_len,
                                            out, plaintext_size, &out_len);
        wc_ForceZero(tmp, ciphertext_len);
        XFREE(tmp, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (ret != 0) {
            return (psa_status_t)ret;
        }
        *plaintext_length = out_len;
        return PSA_SUCCESS;
#else
        return PSA_ERROR_NOT_SUPPORTED;
#endif
    }
    else {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    *plaintext_length = ctx->input_length;
    return PSA_SUCCESS;
}

psa_status_t psa_aead_finish(psa_aead_operation_t *operation,
                             uint8_t *ciphertext,
                             size_t ciphertext_size,
                             size_t *ciphertext_length,
                             uint8_t *tag,
                             size_t tag_size,
                             size_t *tag_length)
{
    wolfpsa_aead_ctx_t *ctx = wolfpsa_aead_get_ctx(operation);
    psa_status_t status;

    wolfpsa_clear_length(ciphertext_length);
    wolfpsa_clear_length(tag_length);
    if (ctx == NULL) {
        return PSA_ERROR_BAD_STATE;
    }

    if (!ctx->direction) {
        return wolfpsa_aead_fail(operation, PSA_ERROR_BAD_STATE);
    }

    status = wolfpsa_aead_encrypt_final(ctx, ciphertext, ciphertext_size,
                                        ciphertext_length, tag, tag_size,
                                        tag_length);
    psa_aead_abort(operation);
    return status;
}

psa_status_t psa_aead_verify(psa_aead_operation_t *operation,
                             uint8_t *plaintext,
                             size_t plaintext_size,
                             size_t *plaintext_length,
                             const uint8_t *tag,
                             size_t tag_length)
{
    wolfpsa_aead_ctx_t *ctx = wolfpsa_aead_get_ctx(operation);
    uint8_t tag_copy[PSA_AEAD_TAG_MAX_SIZE];
    psa_status_t status;

    wolfpsa_clear_length(plaintext_length);
    if (ctx == NULL) {
        return PSA_ERROR_BAD_STATE;
    }

    if (ctx->direction) {
        return wolfpsa_aead_fail(operation, PSA_ERROR_BAD_STATE);
    }

    /* Buffered plaintext is written before the tag is compared. */
    if (tag != NULL && tag_length <= sizeof(tag_copy)) {
        XMEMCPY(tag_copy, tag, tag_length);
        tag = tag_copy;
    }

    status = wolfpsa_aead_decrypt_final(ctx, plaintext, plaintext_size,
                                        plaintext_length, tag, tag_length);
    psa_aead_abort(operation);
    return status;
}

#ifdef HAVE_XCHACHA
/* One-shot encrypt for XChaCha20-Poly1305.
 * ciphertext = plaintext || tag (16-byte Poly1305 tag appended). */
static psa_status_t wolfpsa_xchacha_oneshot_encrypt(
    psa_key_id_t key,
    psa_algorithm_t alg,
    const uint8_t *nonce, size_t nonce_length,
    const uint8_t *additional_data, size_t additional_data_length,
    const uint8_t *plaintext, size_t plaintext_length,
    uint8_t *ciphertext, size_t ciphertext_size, size_t *ciphertext_length)
{
    psa_key_attributes_t attributes;
    uint8_t *key_data = NULL;
    size_t key_data_length = 0;
    psa_status_t status;
    psa_key_usage_t key_usage;
    int ret;
    /* Encrypt produces plaintext_length bytes of ciphertext plus 16-byte tag. */
    size_t out_len;

    /* Only the native 16-byte tag is supported. A shortened-tag or
     * at-least-this-length variant differs from the base algorithm and must be
     * rejected rather than silently emitting a full-length tag. */
    if (alg != PSA_ALG_XCHACHA20_POLY1305) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (nonce_length != XCHACHA20_POLY1305_AEAD_NONCE_SIZE) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (ciphertext_length == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    /* Check for overflow before output-size check. */
    if (plaintext_length > SIZE_MAX - CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    out_len = plaintext_length + CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE;
    if (ciphertext_size < out_len) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    status = wolfpsa_get_key_data(key, &attributes, &key_data, &key_data_length);
    if (status != PSA_SUCCESS) {
        return status;
    }

    if (attributes.type != PSA_KEY_TYPE_XCHACHA20 ||
        key_data_length != CHACHA20_POLY1305_AEAD_KEYSIZE) {
        wolfpsa_forcezero_free_key_data(key_data, key_data_length);
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    key_usage = psa_get_key_usage_flags(&attributes);
    if ((key_usage & PSA_KEY_USAGE_ENCRYPT) == 0) {
        wolfpsa_forcezero_free_key_data(key_data, key_data_length);
        return PSA_ERROR_NOT_PERMITTED;
    }

    if (!wolfpsa_aead_key_permits_alg(&attributes, alg)) {
        wolfpsa_forcezero_free_key_data(key_data, key_data_length);
        return PSA_ERROR_NOT_PERMITTED;
    }

    ret = wc_XChaCha20Poly1305_Encrypt(
        ciphertext, ciphertext_size,
        wolfpsa_aead_nonnull_data(plaintext, plaintext_length),
        plaintext_length,
        additional_data, additional_data_length,
        nonce, nonce_length,
        key_data, key_data_length);

    wolfpsa_forcezero_free_key_data(key_data, key_data_length);

    if (ret != 0) {
        return wc_error_to_psa_status(ret);
    }

    *ciphertext_length = out_len;
    return PSA_SUCCESS;
}

/* One-shot decrypt for XChaCha20-Poly1305.
 * ciphertext = ciphertext_body || tag (16-byte Poly1305 tag appended). */
static psa_status_t wolfpsa_xchacha_oneshot_decrypt(
    psa_key_id_t key,
    psa_algorithm_t alg,
    const uint8_t *nonce, size_t nonce_length,
    const uint8_t *additional_data, size_t additional_data_length,
    const uint8_t *ciphertext, size_t ciphertext_length,
    uint8_t *plaintext, size_t plaintext_size, size_t *plaintext_length)
{
    psa_key_attributes_t attributes;
    uint8_t *key_data = NULL;
    size_t key_data_length = 0;
    psa_status_t status;
    psa_key_usage_t key_usage;
    int ret;
    size_t pt_len;
    uint8_t empty_out = 0;

    /* Only the native 16-byte tag is supported. A shortened-tag or
     * at-least-this-length variant differs from the base algorithm and must be
     * rejected rather than mis-framing the trailing tag bytes. */
    if (alg != PSA_ALG_XCHACHA20_POLY1305) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (nonce_length != XCHACHA20_POLY1305_AEAD_NONCE_SIZE) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (plaintext_length == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (ciphertext_length < CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    pt_len = ciphertext_length - CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE;
    if (plaintext_size < pt_len) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    status = wolfpsa_get_key_data(key, &attributes, &key_data, &key_data_length);
    if (status != PSA_SUCCESS) {
        return status;
    }

    if (attributes.type != PSA_KEY_TYPE_XCHACHA20 ||
        key_data_length != CHACHA20_POLY1305_AEAD_KEYSIZE) {
        wolfpsa_forcezero_free_key_data(key_data, key_data_length);
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    key_usage = psa_get_key_usage_flags(&attributes);
    if ((key_usage & PSA_KEY_USAGE_DECRYPT) == 0) {
        wolfpsa_forcezero_free_key_data(key_data, key_data_length);
        return PSA_ERROR_NOT_PERMITTED;
    }

    if (!wolfpsa_aead_key_permits_alg(&attributes, alg)) {
        wolfpsa_forcezero_free_key_data(key_data, key_data_length);
        return PSA_ERROR_NOT_PERMITTED;
    }

    /* wc_XChaCha20Poly1305_Decrypt expects src = ciphertext || tag and a
     * non-NULL dst with room for pt_len bytes. */
    ret = wc_XChaCha20Poly1305_Decrypt(
        (pt_len == 0) ? &empty_out : plaintext, pt_len,
        ciphertext, ciphertext_length,
        additional_data, additional_data_length,
        nonce, nonce_length,
        key_data, key_data_length);

    wolfpsa_forcezero_free_key_data(key_data, key_data_length);

    if (ret == MAC_CMP_FAILED_E) {
        return PSA_ERROR_INVALID_SIGNATURE;
    }
    if (ret != 0) {
        return wc_error_to_psa_status(ret);
    }

    *plaintext_length = pt_len;
    return PSA_SUCCESS;
}
#endif /* HAVE_XCHACHA */

#ifdef HAVE_ASCON
/* One-shot encrypt for Ascon-AEAD128.
 * ciphertext = encrypted_body || tag (16-byte tag appended). */
static psa_status_t wolfpsa_ascon_oneshot_encrypt(
    psa_key_id_t key,
    psa_algorithm_t alg,
    const uint8_t *nonce, size_t nonce_length,
    const uint8_t *additional_data, size_t additional_data_length,
    const uint8_t *plaintext, size_t plaintext_length,
    uint8_t *ciphertext, size_t ciphertext_size, size_t *ciphertext_length)
{
    psa_key_attributes_t attributes;
    uint8_t *key_data = NULL;
    size_t key_data_length = 0;
    psa_status_t status;
    psa_key_usage_t key_usage;
    wc_AsconAEAD128 ascon;
    int ret;
    size_t out_len;

    /* Only the native 16-byte tag is supported. A shortened-tag or
     * at-least-this-length variant differs from the base algorithm and must be
     * rejected rather than silently emitting a full-length tag. */
    if (alg != PSA_ALG_ASCON_AEAD128) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (nonce_length != ASCON_AEAD128_NONCE_SZ) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (ciphertext_length == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (plaintext_length > SIZE_MAX - ASCON_AEAD128_TAG_SZ) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    out_len = plaintext_length + ASCON_AEAD128_TAG_SZ;
    if (ciphertext_size < out_len) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    if ((wolfpsa_check_word32_length(plaintext_length) != PSA_SUCCESS) ||
        (wolfpsa_check_word32_length(additional_data_length) != PSA_SUCCESS)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    status = wolfpsa_get_key_data(key, &attributes, &key_data, &key_data_length);
    if (status != PSA_SUCCESS) {
        return status;
    }

    if (attributes.type != PSA_KEY_TYPE_ASCON ||
        key_data_length != ASCON_AEAD128_KEY_SZ) {
        wolfpsa_forcezero_free_key_data(key_data, key_data_length);
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    key_usage = psa_get_key_usage_flags(&attributes);
    if ((key_usage & PSA_KEY_USAGE_ENCRYPT) == 0) {
        wolfpsa_forcezero_free_key_data(key_data, key_data_length);
        return PSA_ERROR_NOT_PERMITTED;
    }

    if (!wolfpsa_aead_key_permits_alg(&attributes, alg)) {
        wolfpsa_forcezero_free_key_data(key_data, key_data_length);
        return PSA_ERROR_NOT_PERMITTED;
    }

    ret = wc_AsconAEAD128_Init(&ascon);
    if (ret == 0) {
        ret = wc_AsconAEAD128_SetKey(&ascon, key_data);
    }
    if (ret == 0) {
        ret = wc_AsconAEAD128_SetNonce(&ascon, nonce);
    }
    if (ret == 0) {
        ret = wc_AsconAEAD128_SetAD(&ascon, additional_data,
                                    (word32)additional_data_length);
    }
    if (ret == 0) {
        ret = wc_AsconAEAD128_EncryptUpdate(&ascon, ciphertext,
                                            plaintext, (word32)plaintext_length);
    }
    if (ret == 0) {
        /* Tag is written to ciphertext + plaintext_length. */
        ret = wc_AsconAEAD128_EncryptFinal(&ascon,
                                           ciphertext + plaintext_length);
    }

    wc_AsconAEAD128_Clear(&ascon);
    wc_ForceZero(&ascon, sizeof(ascon));
    wolfpsa_forcezero_free_key_data(key_data, key_data_length);

    if (ret != 0) {
        return wc_error_to_psa_status(ret);
    }

    *ciphertext_length = out_len;
    return PSA_SUCCESS;
}

/* One-shot decrypt for Ascon-AEAD128.
 * ciphertext = encrypted_body || tag (16-byte tag appended). */
static psa_status_t wolfpsa_ascon_oneshot_decrypt(
    psa_key_id_t key,
    psa_algorithm_t alg,
    const uint8_t *nonce, size_t nonce_length,
    const uint8_t *additional_data, size_t additional_data_length,
    const uint8_t *ciphertext, size_t ciphertext_length,
    uint8_t *plaintext, size_t plaintext_size, size_t *plaintext_length)
{
    psa_key_attributes_t attributes;
    uint8_t *key_data = NULL;
    size_t key_data_length = 0;
    psa_status_t status;
    psa_key_usage_t key_usage;
    wc_AsconAEAD128 ascon;
    int ret;
    size_t ct_len; /* ciphertext body length (without tag) */

    /* Only the native 16-byte tag is supported. A shortened-tag or
     * at-least-this-length variant differs from the base algorithm and must be
     * rejected rather than mis-framing the trailing tag bytes. */
    if (alg != PSA_ALG_ASCON_AEAD128) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (nonce_length != ASCON_AEAD128_NONCE_SZ) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (plaintext_length == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (ciphertext_length < ASCON_AEAD128_TAG_SZ) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    ct_len = ciphertext_length - ASCON_AEAD128_TAG_SZ;
    if (plaintext_size < ct_len) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    if ((wolfpsa_check_word32_length(ct_len) != PSA_SUCCESS) ||
        (wolfpsa_check_word32_length(additional_data_length) != PSA_SUCCESS)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    status = wolfpsa_get_key_data(key, &attributes, &key_data, &key_data_length);
    if (status != PSA_SUCCESS) {
        return status;
    }

    if (attributes.type != PSA_KEY_TYPE_ASCON ||
        key_data_length != ASCON_AEAD128_KEY_SZ) {
        wolfpsa_forcezero_free_key_data(key_data, key_data_length);
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    key_usage = psa_get_key_usage_flags(&attributes);
    if ((key_usage & PSA_KEY_USAGE_DECRYPT) == 0) {
        wolfpsa_forcezero_free_key_data(key_data, key_data_length);
        return PSA_ERROR_NOT_PERMITTED;
    }

    if (!wolfpsa_aead_key_permits_alg(&attributes, alg)) {
        wolfpsa_forcezero_free_key_data(key_data, key_data_length);
        return PSA_ERROR_NOT_PERMITTED;
    }

    ret = wc_AsconAEAD128_Init(&ascon);
    if (ret == 0) {
        ret = wc_AsconAEAD128_SetKey(&ascon, key_data);
    }
    if (ret == 0) {
        ret = wc_AsconAEAD128_SetNonce(&ascon, nonce);
    }
    if (ret == 0) {
        ret = wc_AsconAEAD128_SetAD(&ascon, additional_data,
                                    (word32)additional_data_length);
    }
    if (ret == 0) {
        ret = wc_AsconAEAD128_DecryptUpdate(&ascon, plaintext,
                                            ciphertext, (word32)ct_len);
    }
    if (ret == 0) {
        /* Tag is at ciphertext + ct_len. */
        ret = wc_AsconAEAD128_DecryptFinal(&ascon, ciphertext + ct_len);
    }
    if (ret != 0 && ct_len > 0 && plaintext != NULL) {
        wc_ForceZero(plaintext, ct_len);
    }

    wc_AsconAEAD128_Clear(&ascon);
    wc_ForceZero(&ascon, sizeof(ascon));
    wolfpsa_forcezero_free_key_data(key_data, key_data_length);

    if (ret == MAC_CMP_FAILED_E || ret == ASCON_AUTH_E) {
        return PSA_ERROR_INVALID_SIGNATURE;
    }
    if (ret != 0) {
        return wc_error_to_psa_status(ret);
    }

    *plaintext_length = ct_len;
    return PSA_SUCCESS;
}
#endif /* HAVE_ASCON */

#if defined(HAVE_XCHACHA) || defined(HAVE_ASCON)
typedef psa_status_t (*wolfpsa_aead_oneshot_fn)(
    psa_key_id_t key, psa_algorithm_t alg,
    const uint8_t *nonce, size_t nonce_length,
    const uint8_t *additional_data, size_t additional_data_length,
    const uint8_t *input, size_t input_length,
    uint8_t *output, size_t output_size, size_t *output_length);

/* Runs a one-shot helper that works on the caller's buffers, through a
 * temporary output when that would overwrite an input still in use. */
static psa_status_t wolfpsa_aead_oneshot(
    wolfpsa_aead_oneshot_fn oneshot, int encrypt,
    psa_key_id_t key, psa_algorithm_t alg,
    const uint8_t *nonce, size_t nonce_length,
    const uint8_t *additional_data, size_t additional_data_length,
    const uint8_t *input, size_t input_length,
    uint8_t *output, size_t output_size, size_t *output_length)
{
    uint8_t *tmp;
    size_t tmp_size = output_size;
    psa_status_t status;

    /* The caller's buffer may be far larger than the output. */
    if (tmp_size > input_length &&
        tmp_size - input_length > PSA_AEAD_TAG_MAX_SIZE) {
        tmp_size = input_length + PSA_AEAD_TAG_MAX_SIZE;
    }

    /* Only encryption is safe with output == input. */
    if (output_length == NULL ||
        (!wolfpsa_overlap(output, tmp_size, nonce, nonce_length) &&
         !wolfpsa_overlap(output, tmp_size, additional_data,
                          additional_data_length) &&
         ((encrypt && output == input) ||
          !wolfpsa_overlap(output, tmp_size, input, input_length)))) {
        return oneshot(key, alg, nonce, nonce_length, additional_data,
                       additional_data_length, input, input_length, output,
                       output_size, output_length);
    }

    tmp = (uint8_t *)XMALLOC(tmp_size, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (tmp == NULL) {
        return PSA_ERROR_INSUFFICIENT_MEMORY;
    }
    status = oneshot(key, alg, nonce, nonce_length, additional_data,
                     additional_data_length, input, input_length, tmp,
                     tmp_size, output_length);
    if (status == PSA_SUCCESS) {
        XMEMCPY(output, tmp, *output_length);
    }
    wolfpsa_forcezero_free_key_data(tmp, tmp_size);
    return status;
}
#endif /* HAVE_XCHACHA || HAVE_ASCON */

/* WOLFPSA_AEAD_BORROW: one-shot GCM and CCM read the caller's buffers in place
 * instead of copying them. Only for callers whose inputs nobody else can change
 * during the call; the output must not overlap the AAD or partly the input. */
static int wolfpsa_aead_can_borrow(psa_algorithm_t alg,
                                   const uint8_t *aad, size_t aad_length,
                                   const uint8_t *input, size_t input_length,
                                   const uint8_t *output, size_t output_size)
{
#ifdef WOLFPSA_AEAD_BORROW
    if (!PSA_ALG_AEAD_EQUAL(alg, PSA_ALG_GCM) &&
        !PSA_ALG_AEAD_EQUAL(alg, PSA_ALG_CCM)) {
        return 0;
    }
    return !wolfpsa_overlap(output, output_size, aad, aad_length) &&
           (output == input ||
            !wolfpsa_overlap(output, output_size, input, input_length));
#else
    (void)alg; (void)aad; (void)aad_length; (void)input; (void)input_length;
    (void)output; (void)output_size;
    return 0;
#endif
}

static psa_status_t wolfpsa_aead_borrow(psa_aead_operation_t *operation,
                                        const uint8_t *aad, size_t aad_length,
                                        const uint8_t *input,
                                        size_t input_length)
{
    wolfpsa_aead_ctx_t *ctx = wolfpsa_aead_get_ctx(operation);

    if (ctx == NULL || ctx->aad != NULL || ctx->input != NULL) {
        return PSA_ERROR_BAD_STATE;
    }
    if ((aad == NULL && aad_length != 0) ||
        (input == NULL && input_length != 0)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    ctx->borrowed = 1;
    ctx->aad = (uint8_t *)(uintptr_t)aad;
    ctx->aad_length = aad_length;
    ctx->input = (uint8_t *)(uintptr_t)input;
    ctx->input_length = input_length;
    return PSA_SUCCESS;
}

/* One-shot middle: lengths, nonce and all input; aborts on failure. The
 * update leaves the data buffered, so out_len is always 0. */
static psa_status_t wolfpsa_aead_oneshot_feed(psa_aead_operation_t *operation,
                                              psa_algorithm_t alg,
                                              const uint8_t *nonce,
                                              size_t nonce_length,
                                              const uint8_t *ad,
                                              size_t ad_length,
                                              const uint8_t *input,
                                              size_t input_length,
                                              uint8_t *output,
                                              size_t output_size,
                                              size_t *out_len)
{
    psa_status_t status = PSA_SUCCESS;

    if (PSA_ALG_AEAD_EQUAL(alg, PSA_ALG_CCM)) {
        status = psa_aead_set_lengths(operation, ad_length, input_length);
    }
    if (status == PSA_SUCCESS) {
        status = psa_aead_set_nonce(operation, nonce, nonce_length);
    }
    if (status == PSA_SUCCESS &&
        wolfpsa_aead_can_borrow(alg, ad, ad_length, input, input_length,
                                output, output_size)) {
        status = wolfpsa_aead_borrow(operation, ad, ad_length, input,
                                     input_length);
    }
    else if (status == PSA_SUCCESS) {
        status = psa_aead_update_ad(operation, ad, ad_length);
        if (status == PSA_SUCCESS) {
            status = psa_aead_update(operation, input, input_length, NULL, 0,
                                     out_len);
        }
    }
    if (status != PSA_SUCCESS) {
        psa_aead_abort(operation);
    }
    return status;
}

psa_status_t psa_aead_encrypt(psa_key_id_t key,
                              psa_algorithm_t alg,
                              const uint8_t *nonce,
                              size_t nonce_length,
                              const uint8_t *additional_data,
                              size_t additional_data_length,
                              const uint8_t *plaintext,
                              size_t plaintext_length,
                              uint8_t *ciphertext,
                              size_t ciphertext_size,
                              size_t *ciphertext_length)
{
    psa_aead_operation_t operation = PSA_AEAD_OPERATION_INIT;
    psa_status_t status;
    uint8_t tag[PSA_AEAD_TAG_MAX_SIZE];
    size_t tag_length = 0;
    size_t out_len = 0;

    wolfpsa_clear_length(ciphertext_length);
    if (ciphertext_length == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    /* One-shot-only algorithms: bypass the multipart state machine. */
#ifdef HAVE_XCHACHA
    if (PSA_ALG_AEAD_EQUAL(alg, PSA_ALG_XCHACHA20_POLY1305)) {
        return wolfpsa_aead_oneshot(wolfpsa_xchacha_oneshot_encrypt, 1,
            key, alg, nonce, nonce_length,
            additional_data, additional_data_length, plaintext, plaintext_length,
            ciphertext, ciphertext_size, ciphertext_length);
    }
#endif /* HAVE_XCHACHA */
#ifdef HAVE_ASCON
    if (PSA_ALG_AEAD_EQUAL(alg, PSA_ALG_ASCON_AEAD128)) {
        return wolfpsa_aead_oneshot(wolfpsa_ascon_oneshot_encrypt, 1,
            key, alg, nonce, nonce_length,
            additional_data, additional_data_length, plaintext, plaintext_length,
            ciphertext, ciphertext_size, ciphertext_length);
    }
#endif /* HAVE_ASCON */

    status = wolfpsa_aead_setup(&operation, key, alg, PSA_KEY_USAGE_ENCRYPT, 0);
    if (status != PSA_SUCCESS) {
        return status;
    }

    status = wolfpsa_aead_oneshot_feed(&operation, alg, nonce, nonce_length,
                                       additional_data, additional_data_length,
                                       plaintext, plaintext_length, ciphertext,
                                       ciphertext_size, &out_len);
    if (status != PSA_SUCCESS) {
        return status;
    }

    {
        size_t needed_tag_len = wolfpsa_aead_tag_length(alg);
        if (needed_tag_len > ciphertext_size ||
            ciphertext_size - needed_tag_len < plaintext_length) {
            psa_aead_abort(&operation);
            return PSA_ERROR_BUFFER_TOO_SMALL;
        }
    }

    status = psa_aead_finish(&operation, ciphertext, ciphertext_size,
                             &out_len, tag, sizeof(tag), &tag_length);
    if (status != PSA_SUCCESS) {
        return status;
    }

    if (ciphertext_size < out_len + tag_length) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    XMEMCPY(ciphertext + out_len, tag, tag_length);
    *ciphertext_length = out_len + tag_length;
    return PSA_SUCCESS;
}

psa_status_t psa_aead_decrypt(psa_key_id_t key,
                              psa_algorithm_t alg,
                              const uint8_t *nonce,
                              size_t nonce_length,
                              const uint8_t *additional_data,
                              size_t additional_data_length,
                              const uint8_t *ciphertext,
                              size_t ciphertext_length,
                              uint8_t *plaintext,
                              size_t plaintext_size,
                              size_t *plaintext_length)
{
    psa_aead_operation_t operation = PSA_AEAD_OPERATION_INIT;
    psa_status_t status;
    size_t tag_length;
    size_t ct_len;

    wolfpsa_clear_length(plaintext_length);
    if (plaintext_length == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    /* One-shot-only algorithms: bypass the multipart state machine. */
#ifdef HAVE_XCHACHA
    if (PSA_ALG_AEAD_EQUAL(alg, PSA_ALG_XCHACHA20_POLY1305)) {
        return wolfpsa_aead_oneshot(wolfpsa_xchacha_oneshot_decrypt, 0,
            key, alg, nonce, nonce_length,
            additional_data, additional_data_length, ciphertext, ciphertext_length,
            plaintext, plaintext_size, plaintext_length);
    }
#endif /* HAVE_XCHACHA */
#ifdef HAVE_ASCON
    if (PSA_ALG_AEAD_EQUAL(alg, PSA_ALG_ASCON_AEAD128)) {
        return wolfpsa_aead_oneshot(wolfpsa_ascon_oneshot_decrypt, 0,
            key, alg, nonce, nonce_length,
            additional_data, additional_data_length, ciphertext, ciphertext_length,
            plaintext, plaintext_size, plaintext_length);
    }
#endif /* HAVE_ASCON */

    status = wolfpsa_aead_setup(&operation, key, alg, PSA_KEY_USAGE_DECRYPT, 0);
    if (status != PSA_SUCCESS) {
        return status;
    }

    tag_length = wolfpsa_aead_tag_length(alg);
    if (tag_length == 0 || tag_length > PSA_AEAD_TAG_MAX_SIZE ||
        ciphertext_length < tag_length || ciphertext == NULL) {
        psa_aead_abort(&operation);
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    ct_len = ciphertext_length - tag_length;

    status = wolfpsa_aead_oneshot_feed(&operation, alg, nonce, nonce_length,
                                       additional_data, additional_data_length,
                                       ciphertext, ct_len, plaintext,
                                       plaintext_size, plaintext_length);
    if (status != PSA_SUCCESS) {
        return status;
    }

    status = psa_aead_verify(&operation, plaintext, plaintext_size,
                             plaintext_length, ciphertext + ct_len,
                             tag_length);
    return status;
}

psa_status_t psa_aead_abort(psa_aead_operation_t *operation)
{
    wolfpsa_aead_ctx_t *ctx = wolfpsa_aead_get_ctx(operation);
#if (defined(WOLFPSA_GCM) && defined(WOLFSSL_AESGCM_STREAM)) || \
    (defined(WOLFPSA_CCM) && defined(WOLFSSL_AES_DIRECT))
    /* The two share one union, so at most one of them may be freed. */
    Aes *live_aes = NULL;
#endif

    if (operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (ctx != NULL) {
#if defined(WOLFPSA_GCM) && defined(WOLFSSL_AESGCM_STREAM)
        if (ctx->gcm_inited) {
            live_aes = &ctx->aes.gcm;
        }
#endif
#if defined(WOLFPSA_CCM) && defined(WOLFSSL_AES_DIRECT)
        if (live_aes == NULL && ctx->ccm_aes_inited) {
            live_aes = &ctx->aes.ccm;
        }
#endif
#if (defined(WOLFPSA_GCM) && defined(WOLFSSL_AESGCM_STREAM)) || \
    (defined(WOLFPSA_CCM) && defined(WOLFSSL_AES_DIRECT))
        if (live_aes != NULL) {
            wc_AesFree(live_aes);
        }
#endif
        if (ctx->aad != NULL && !ctx->borrowed) {
            wc_ForceZero(ctx->aad, ctx->aad_length);
            XFREE(ctx->aad, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
        if (ctx->input != NULL && !ctx->borrowed) {
            wc_ForceZero(ctx->input, ctx->input_length);
            XFREE(ctx->input, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
        if (ctx->key != NULL) {
            wc_ForceZero(ctx->key, ctx->key_length);
            XFREE(ctx->key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
        wc_ForceZero(ctx, sizeof(*ctx));
        XFREE(ctx, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        operation->opaque = (uintptr_t)NULL;
    }

    return PSA_SUCCESS;
}

#endif /* WOLFSSL_PSA_ENGINE */
