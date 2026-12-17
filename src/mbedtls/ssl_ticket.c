/* ssl_ticket.c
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

/* Mbed TLS stock ticket callbacks (MBEDTLS_COMPAT=1), with Mbed TLS 4.x's
 * ticket layout: key name, IV, length, encrypted session, tag. */

/* Plain names for the fields Mbed TLS makes private */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif /* HAVE_CONFIG_H */

#include "psa_config.h"

#if defined(WOLFSSL_PSA_ENGINE) && defined(WOLFPSA_MBEDTLS_COMPAT)

#include <wolfssl/wolfcrypt/logging.h>
#include <wolfssl/wolfcrypt/memory.h>
#include <mbedtls/ssl_ticket.h>
#include "mbedtls_compat_internal.h"

/* In the generated config with a server's session tickets */
#if defined(MBEDTLS_SSL_TICKET_C) != (defined(MBEDTLS_SSL_SESSION_TICKETS) && \
        defined(MBEDTLS_SSL_SRV_C))
    #error "MBEDTLS_SSL_TICKET_C does not match server session tickets"
#endif /* MBEDTLS_SSL_TICKET_C != (SESSION_TICKETS && SRV_C) */

#if defined(MBEDTLS_SSL_TICKET_C)

#define MBED_TICKET_NAME_SZ MBEDTLS_SSL_TICKET_KEY_NAME_BYTES
#define MBED_TICKET_IV_SZ   12
#define MBED_TICKET_LEN_SZ  2
#define MBED_TICKET_TAG_SZ  16
/* Authenticated, not encrypted: the key name, IV and length */
#define MBED_TICKET_AAD_SZ  \
    (MBED_TICKET_NAME_SZ + MBED_TICKET_IV_SZ + MBED_TICKET_LEN_SZ)
#define MBED_TICKET_MIN_SZ  (MBED_TICKET_AAD_SZ + MBED_TICKET_TAG_SZ)

/* The 4.x function, also in a library built with WOLFPSA_MBEDTLS_3 */
#undef mbedtls_ssl_ticket_setup

/* As Mbed TLS maps PSA errors for TLS. Others are returned as they are. */
static int MbedTicketErr(psa_status_t status)
{
    static const struct {
        psa_status_t psa;
        int ssl;
    } map[] = {
        { PSA_ERROR_INSUFFICIENT_MEMORY, MBEDTLS_ERR_SSL_ALLOC_FAILED },
        { PSA_ERROR_NOT_SUPPORTED, MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE },
        { PSA_ERROR_INVALID_SIGNATURE, MBEDTLS_ERR_SSL_INVALID_MAC },
        { PSA_ERROR_INVALID_ARGUMENT, MBEDTLS_ERR_SSL_BAD_INPUT_DATA },
        { PSA_ERROR_BAD_STATE, MBEDTLS_ERR_SSL_INTERNAL_ERROR },
        { PSA_ERROR_BUFFER_TOO_SMALL, MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL }
    };
    size_t i;

    for (i = 0; i < XELEM_CNT(map); i++) {
        if (map[i].psa == status) {
            return map[i].ssl;
        }
    }
    return (int)status;
}

/* Replaces a key with k, named name, and makes it active. A failure changes
 * nothing. */
static int MbedTicketSetKey(mbedtls_ssl_ticket_context* ctx, size_t index,
    const unsigned char* name, const unsigned char* k, uint32_t lifetime)
{
    mbedtls_ssl_ticket_key* key = &ctx->keys[index];
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    mbedtls_svc_key_id_t id = PSA_KEY_ID_NULL;
    psa_status_t status;

    psa_set_key_usage_flags(&attr,
        PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attr, key->alg);
    psa_set_key_type(&attr, key->key_type);
    psa_set_key_bits(&attr, key->key_bits);
    status = psa_import_key(&attr, k, PSA_BITS_TO_BYTES(key->key_bits), &id);
    psa_reset_key_attributes(&attr);
    if (status == PSA_SUCCESS) {
        (void)psa_destroy_key(key->key);
        key->key = id;
        XMEMCPY(key->name, name, MBED_TICKET_NAME_SZ);
#if defined(MBEDTLS_HAVE_TIME)
        key->generation_time = mbedtls_time(NULL);
#endif /* MBEDTLS_HAVE_TIME */
        key->lifetime = lifetime;
        ctx->active = (unsigned char)index;
    }
    return MbedTicketErr(status);
}

/* A random name and key, for the context's ticket lifetime */
static int MbedTicketGenKey(mbedtls_ssl_ticket_context* ctx, size_t index)
{
    unsigned char name[MBED_TICKET_NAME_SZ];
    unsigned char k[MBEDTLS_SSL_TICKET_MAX_KEY_BYTES];
    int ret;

    ret = MbedTicketErr(psa_generate_random(name, sizeof(name)));
    if (ret == 0) {
        ret = MbedTicketErr(psa_generate_random(k, sizeof(k)));
    }
    if (ret == 0) {
        ret = MbedTicketSetKey(ctx, index, name, k, ctx->ticket_lifetime);
    }
    wc_ForceZero(k, sizeof(k));
    return ret;
}

/* As in Mbed TLS, once the active key's lifetime is over, the other key is
 * made again and becomes active. A lifetime of 0 never ends. */
static int MbedTicketUpdateKeys(mbedtls_ssl_ticket_context* ctx)
{
#if defined(MBEDTLS_HAVE_TIME)
    const mbedtls_ssl_ticket_key* key = &ctx->keys[ctx->active];
    const mbedtls_time_t now = mbedtls_time(NULL);

    if (key->lifetime == 0 || (now >= key->generation_time &&
            (uint64_t)(now - key->generation_time) < key->lifetime)) {
        return 0;
    }
    return MbedTicketGenKey(ctx, 1 - ctx->active);
#else
    (void)ctx;
    return 0;
#endif /* MBEDTLS_HAVE_TIME */
}

void mbedtls_ssl_ticket_init(mbedtls_ssl_ticket_context* ctx)
{
    WOLFSSL_ENTER("mbedtls_ssl_ticket_init");

    if (ctx != NULL) {
        XMEMSET(ctx, 0, sizeof(*ctx));
#ifdef MBEDTLS_THREADING_C
        mbedtls_mutex_init(&ctx->mutex);
#endif /* MBEDTLS_THREADING_C */
    }
}

/* As in Mbed TLS, both keys are made now. The first one, made last, is
 * active. */
int mbedtls_ssl_ticket_setup(mbedtls_ssl_ticket_context* ctx,
    psa_algorithm_t alg, psa_key_type_t key_type, psa_key_bits_t key_bits,
    uint32_t lifetime)
{
    size_t i;
    int ret = 0;

    WOLFSSL_ENTER("mbedtls_ssl_ticket_setup");

    if (ctx == NULL || !PSA_ALG_IS_AEAD(alg) ||
            key_bits > 8 * MBEDTLS_SSL_TICKET_MAX_KEY_BYTES) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    ctx->ticket_lifetime = lifetime;
    for (i = XELEM_CNT(ctx->keys); ret == 0 && i-- > 0; ) {
        ctx->keys[i].alg = alg;
        ctx->keys[i].key_type = key_type;
        ctx->keys[i].key_bits = key_bits;
        ret = MbedTicketGenKey(ctx, i);
    }
    return ret;
}

/* As in Mbed TLS, k replaces the inactive key, which becomes active */
int mbedtls_ssl_ticket_rotate(mbedtls_ssl_ticket_context* ctx,
    const unsigned char* name, size_t nlength, const unsigned char* k,
    size_t klength, uint32_t lifetime)
{
    size_t index;
    int ret;

    WOLFSSL_ENTER("mbedtls_ssl_ticket_rotate");

    if (ctx == NULL || name == NULL || k == NULL) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    ret = MBED_LOCK(&ctx->mutex);
    if (ret != 0) {
        return ret;
    }
    index = 1 - ctx->active;
    if (nlength < MBED_TICKET_NAME_SZ ||
            klength * 8 < ctx->keys[index].key_bits) {
        /* Mbed TLS 4.x's MBEDTLS_ERR_CIPHER_BAD_INPUT_DATA */
        ret = PSA_ERROR_INVALID_ARGUMENT;
    }
    if (ret == 0) {
        ret = MbedTicketSetKey(ctx, index, name, k, lifetime);
    }
    if (ret == 0) {
        ctx->ticket_lifetime = lifetime;
    }
    MBED_UNLOCK(&ctx->mutex);
    return ret;
}

/* The active key's name and a random IV, then the saved session, encrypted
 * in place */
int mbedtls_ssl_ticket_write(void* p_ticket,
    const mbedtls_ssl_session* session, unsigned char* start,
    const unsigned char* end, size_t* tlen, uint32_t* lifetime)
{
    mbedtls_ssl_ticket_context* ctx = (mbedtls_ssl_ticket_context*)p_ticket;
    unsigned char* iv;
    unsigned char* state;
    const mbedtls_ssl_ticket_key* key;
    size_t clearLen = 0;
    size_t cipherLen = 0;
    int ret;

    WOLFSSL_ENTER("mbedtls_ssl_ticket_write");

    if (ctx == NULL || session == NULL || start == NULL || end == NULL ||
            tlen == NULL || lifetime == NULL) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    *tlen = 0;
    if (end < start || (size_t)(end - start) < MBED_TICKET_MIN_SZ) {
        return MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL;
    }
    iv = start + MBED_TICKET_NAME_SZ;
    state = start + MBED_TICKET_AAD_SZ;
    ret = MBED_LOCK(&ctx->mutex);
    if (ret != 0) {
        return ret;
    }
    ret = MbedTicketUpdateKeys(ctx);
    key = &ctx->keys[ctx->active];
    if (ret == 0) {
        *lifetime = key->lifetime;
        XMEMCPY(start, key->name, MBED_TICKET_NAME_SZ);
        ret = MbedTicketErr(psa_generate_random(iv, MBED_TICKET_IV_SZ));
    }
    if (ret == 0) {
        ret = mbedtls_ssl_session_save(session, state, (size_t)(end - state),
            &clearLen);
    }
    if (ret == 0 && clearLen > 0xFFFF) {
        ret = MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    if (ret == 0) {
        state[-2] = (unsigned char)(clearLen >> 8);
        state[-1] = (unsigned char)clearLen;
        ret = MbedTicketErr(psa_aead_encrypt(key->key, key->alg, iv,
            MBED_TICKET_IV_SZ, start, MBED_TICKET_AAD_SZ, state, clearLen,
            state, (size_t)(end - state), &cipherLen));
    }
    if (ret == 0 && cipherLen != clearLen + MBED_TICKET_TAG_SZ) {
        ret = MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    if (ret == 0) {
        *tlen = MBED_TICKET_AAD_SZ + cipherLen;
    }
    else {
        wc_ForceZero(start, (size_t)(end - start));
    }
    MBED_UNLOCK(&ctx->mutex);
    return ret;
}

static const mbedtls_ssl_ticket_key* MbedTicketKey(
    const mbedtls_ssl_ticket_context* ctx, const unsigned char* name)
{
    size_t i;

    for (i = 0; i < XELEM_CNT(ctx->keys); i++) {
        if (XMEMCMP(name, ctx->keys[i].name, MBED_TICKET_NAME_SZ) == 0) {
            return &ctx->keys[i];
        }
    }
    return NULL;
}

/* As in Mbed TLS, decrypted in place. A ticket older than its key's
 * lifetime has expired. */
int mbedtls_ssl_ticket_parse(void* p_ticket, mbedtls_ssl_session* session,
    unsigned char* buf, size_t len)
{
    mbedtls_ssl_ticket_context* ctx = (mbedtls_ssl_ticket_context*)p_ticket;
    unsigned char* iv;
    unsigned char* state;
    const mbedtls_ssl_ticket_key* key = NULL;
    size_t encLen = 0;
    size_t clearLen = 0;
#if defined(MBEDTLS_HAVE_TIME)
    mbedtls_ms_time_t created = 0;
    mbedtls_ms_time_t age;
#endif /* MBEDTLS_HAVE_TIME */
    int ret;

    WOLFSSL_ENTER("mbedtls_ssl_ticket_parse");

    if (ctx == NULL || session == NULL || buf == NULL ||
            len < MBED_TICKET_MIN_SZ) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    iv = buf + MBED_TICKET_NAME_SZ;
    state = buf + MBED_TICKET_AAD_SZ;
    ret = MBED_LOCK(&ctx->mutex);
    if (ret != 0) {
        return ret;
    }
    ret = MbedTicketUpdateKeys(ctx);
    if (ret == 0) {
        encLen = ((size_t)state[-2] << 8) | state[-1];
        if (len != MBED_TICKET_MIN_SZ + encLen) {
            ret = MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
        }
    }
    if (ret == 0) {
        key = MbedTicketKey(ctx, buf);
        /* As in Mbed TLS, the likely reason */
        if (key == NULL) {
            ret = MBEDTLS_ERR_SSL_SESSION_TICKET_EXPIRED;
        }
    }
    if (ret == 0) {
        ret = MbedTicketErr(psa_aead_decrypt(key->key, key->alg, iv,
            MBED_TICKET_IV_SZ, buf, MBED_TICKET_AAD_SZ, state,
            encLen + MBED_TICKET_TAG_SZ, state, encLen, &clearLen));
    }
    if (ret == 0 && clearLen != encLen) {
        ret = MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    if (ret == 0) {
        ret = mbedtls_ssl_session_load(session, state, clearLen);
    }
#if defined(MBEDTLS_HAVE_TIME)
    if (ret == 0) {
        ret = mbedtls_ssl_session_get_ticket_creation_time(session, &created);
    }
    if (ret == 0) {
        age = mbedtls_ms_time() - created;
        if (age < 0 || age > (mbedtls_ms_time_t)key->lifetime * 1000) {
            ret = MBEDTLS_ERR_SSL_SESSION_TICKET_EXPIRED;
        }
    }
#endif /* MBEDTLS_HAVE_TIME */
    MBED_UNLOCK(&ctx->mutex);
    return ret;
}

void mbedtls_ssl_ticket_free(mbedtls_ssl_ticket_context* ctx)
{
    size_t i;

    WOLFSSL_ENTER("mbedtls_ssl_ticket_free");

    if (ctx == NULL) {
        return;
    }
    for (i = 0; i < XELEM_CNT(ctx->keys); i++) {
        (void)psa_destroy_key(ctx->keys[i].key);
    }
#ifdef MBEDTLS_THREADING_C
    mbedtls_mutex_free(&ctx->mutex);
#endif /* MBEDTLS_THREADING_C */
    wc_ForceZero(ctx, sizeof(*ctx));
}

#endif /* MBEDTLS_SSL_TICKET_C */

#endif /* WOLFSSL_PSA_ENGINE && WOLFPSA_MBEDTLS_COMPAT */
