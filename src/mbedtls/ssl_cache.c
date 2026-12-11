/* ssl_cache.c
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

/* Mbed TLS session cache (MBEDTLS_COMPAT=1), entries oldest first. */

/* Plain names for the fields Mbed TLS makes private */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif /* HAVE_CONFIG_H */

#include "psa_config.h"

#if defined(WOLFSSL_PSA_ENGINE) && defined(WOLFPSA_MBEDTLS_COMPAT)

#include <wolfssl/wolfcrypt/logging.h>
#include <wolfssl/wolfcrypt/memory.h>
#include <mbedtls/ssl_cache.h>
#include "mbedtls_compat_internal.h"

/* In the generated config with TLS, HAVE_EXT_CACHE and the session cache */
#if defined(MBEDTLS_SSL_CACHE_C) != (defined(MBEDTLS_SSL_TLS_C) && \
        defined(HAVE_EXT_CACHE) && !defined(NO_SESSION_CACHE))
    #error "MBEDTLS_SSL_CACHE_C does not match TLS and wolfSSL's caches"
#endif /* MBEDTLS_SSL_CACHE_C != (TLS && HAVE_EXT_CACHE && session cache) */

#if defined(MBEDTLS_SSL_CACHE_C)

/* A saved session contains the session's secrets */
static void MbedCacheDataFree(unsigned char* data, size_t len)
{
    if (data != NULL) {
        wc_ForceZero(data, len);
        XFREE(data, NULL, DYNAMIC_TYPE_SESSION);
    }
}

static void MbedCacheEntryFree(mbedtls_ssl_cache_entry* entry)
{
    MbedCacheDataFree(entry->session, entry->session_len);
    XFREE(entry, NULL, DYNAMIC_TYPE_SESSION);
}

/* As in Mbed TLS, kept for timeout seconds, or with 0 until replaced */
static int MbedCacheExpired(const mbedtls_ssl_cache_context* cache,
    const mbedtls_ssl_cache_entry* entry)
{
#if defined(MBEDTLS_HAVE_TIME)
    return cache->timeout != 0 &&
        mbedtls_time(NULL) - entry->timestamp > cache->timeout;
#else
    (void)cache;
    (void)entry;
    return 0;
#endif /* MBEDTLS_HAVE_TIME */
}

/* The link to the entry for id, or the NULL that ends the chain */
static mbedtls_ssl_cache_entry** MbedCacheFind(
    mbedtls_ssl_cache_context* cache, const unsigned char* id, size_t len)
{
    mbedtls_ssl_cache_entry** link = &cache->chain;

    while (*link != NULL && ((*link)->session_id_len != len ||
            XMEMCMP((*link)->session_id, id, len) != 0)) {
        link = &(*link)->next;
    }
    return link;
}

/* Unlinks and frees the expired entries, with their secrets */
static void MbedCachePrune(mbedtls_ssl_cache_context* cache)
{
    mbedtls_ssl_cache_entry** link = &cache->chain;
    mbedtls_ssl_cache_entry* entry;

    while (*link != NULL) {
        entry = *link;
        if (MbedCacheExpired(cache, entry)) {
            *link = entry->next;
            MbedCacheEntryFree(entry);
        }
        else {
            link = &entry->next;
        }
    }
}

/* Unlinks id's entry, else the oldest if full, else makes one */
static int MbedCacheTake(mbedtls_ssl_cache_context* cache,
    const unsigned char* id, size_t len, mbedtls_ssl_cache_entry** entry)
{
    mbedtls_ssl_cache_entry** link;
    const mbedtls_ssl_cache_entry* e;
    int count = 0;

    MbedCachePrune(cache);
    link = MbedCacheFind(cache, id, len);
    for (e = cache->chain; e != NULL; e = e->next) {
        count++;
    }
    if (*link == NULL && cache->chain != NULL &&
            count >= cache->max_entries) {
        link = &cache->chain;
    }
    *entry = *link;
    if (*entry != NULL) {
        *link = (*entry)->next;
        MbedCacheDataFree((*entry)->session, (*entry)->session_len);
    }
    else if (count < cache->max_entries) {
        *entry = (mbedtls_ssl_cache_entry*)XMALLOC(sizeof(**entry), NULL,
            DYNAMIC_TYPE_SESSION);
        if (*entry == NULL) {
            return MBEDTLS_ERR_SSL_ALLOC_FAILED;
        }
    }
    else {
        /* As in Mbed TLS, a cache of no entries */
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    XMEMSET(*entry, 0, sizeof(**entry));
    return 0;
}

void mbedtls_ssl_cache_init(mbedtls_ssl_cache_context* cache)
{
    WOLFSSL_ENTER("mbedtls_ssl_cache_init");

    if (cache != NULL) {
        XMEMSET(cache, 0, sizeof(*cache));
        cache->timeout = MBEDTLS_SSL_CACHE_DEFAULT_TIMEOUT;
        cache->max_entries = MBEDTLS_SSL_CACHE_DEFAULT_MAX_ENTRIES;
#ifdef MBEDTLS_THREADING_C
        mbedtls_mutex_init(&cache->mutex);
#endif /* MBEDTLS_THREADING_C */
    }
}

void mbedtls_ssl_cache_free(mbedtls_ssl_cache_context* cache)
{
    mbedtls_ssl_cache_entry* entry;

    WOLFSSL_ENTER("mbedtls_ssl_cache_free");

    if (cache == NULL) {
        return;
    }
    while (cache->chain != NULL) {
        entry = cache->chain;
        cache->chain = entry->next;
        MbedCacheEntryFree(entry);
    }
#ifdef MBEDTLS_THREADING_C
    mbedtls_mutex_free(&cache->mutex);
#endif /* MBEDTLS_THREADING_C */
    XMEMSET(cache, 0, sizeof(*cache));
}

int mbedtls_ssl_cache_get(void* data, unsigned char const* session_id,
    size_t session_id_len, mbedtls_ssl_session* session)
{
    mbedtls_ssl_cache_context* cache = (mbedtls_ssl_cache_context*)data;
    const mbedtls_ssl_cache_entry* entry;
    int ret;

    WOLFSSL_ENTER("mbedtls_ssl_cache_get");

    if (cache == NULL || session_id == NULL || session == NULL) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    ret = MBED_LOCK(&cache->mutex);
    if (ret == 0) {
        MbedCachePrune(cache);
        entry = *MbedCacheFind(cache, session_id, session_id_len);
        if (entry == NULL) {
            ret = MBEDTLS_ERR_SSL_CACHE_ENTRY_NOT_FOUND;
        }
        else {
            ret = mbedtls_ssl_session_load(session, entry->session,
                entry->session_len);
        }
        MBED_UNLOCK(&cache->mutex);
    }
    return ret;
}

int mbedtls_ssl_cache_set(void* data, unsigned char const* session_id,
    size_t session_id_len, const mbedtls_ssl_session* session)
{
    mbedtls_ssl_cache_context* cache = (mbedtls_ssl_cache_context*)data;
    mbedtls_ssl_cache_entry* entry = NULL;
    unsigned char* buf = NULL;
    size_t len = 0;
    int ret;

    WOLFSSL_ENTER("mbedtls_ssl_cache_set");

    if (cache == NULL || session_id == NULL ||
            session_id_len > sizeof(entry->session_id)) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    /* Saved before the cache is locked */
    ret = mbedtls_ssl_session_save(session, NULL, 0, &len);
    if (ret == MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL) {
        buf = (unsigned char*)XMALLOC(len, NULL, DYNAMIC_TYPE_SESSION);
        ret = (buf == NULL) ? MBEDTLS_ERR_SSL_ALLOC_FAILED :
            mbedtls_ssl_session_save(session, buf, len, &len);
    }
    if (ret == 0) {
        ret = MBED_LOCK(&cache->mutex);
    }
    if (ret == 0) {
        ret = MbedCacheTake(cache, session_id, session_id_len, &entry);
        if (ret == 0) {
#if defined(MBEDTLS_HAVE_TIME)
            entry->timestamp = mbedtls_time(NULL);
#endif /* MBEDTLS_HAVE_TIME */
            XMEMCPY(entry->session_id, session_id, session_id_len);
            entry->session_id_len = session_id_len;
            entry->session = buf;
            entry->session_len = len;
            buf = NULL;
            /* Taken out, id is not in the chain: this is the chain's end */
            *MbedCacheFind(cache, session_id, session_id_len) = entry;
        }
        MBED_UNLOCK(&cache->mutex);
    }
    MbedCacheDataFree(buf, len);
    return ret;
}

/* As in Mbed TLS, 0 when id is not cached */
int mbedtls_ssl_cache_remove(void* data, unsigned char const* session_id,
    size_t session_id_len)
{
    mbedtls_ssl_cache_context* cache = (mbedtls_ssl_cache_context*)data;
    mbedtls_ssl_cache_entry** link;
    mbedtls_ssl_cache_entry* entry;
    int ret;

    WOLFSSL_ENTER("mbedtls_ssl_cache_remove");

    if (cache == NULL || session_id == NULL) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    ret = MBED_LOCK(&cache->mutex);
    if (ret == 0) {
        link = MbedCacheFind(cache, session_id, session_id_len);
        entry = *link;
        if (entry != NULL) {
            *link = entry->next;
            MbedCacheEntryFree(entry);
        }
        MBED_UNLOCK(&cache->mutex);
    }
    return ret;
}

void mbedtls_ssl_cache_set_max_entries(mbedtls_ssl_cache_context* cache,
    int max)
{
    WOLFSSL_ENTER("mbedtls_ssl_cache_set_max_entries");

    if (cache != NULL) {
        cache->max_entries = (max < 0) ? 0 : max;
    }
}

#if defined(MBEDTLS_HAVE_TIME)
void mbedtls_ssl_cache_set_timeout(mbedtls_ssl_cache_context* cache,
    int timeout)
{
    WOLFSSL_ENTER("mbedtls_ssl_cache_set_timeout");

    if (cache != NULL) {
        cache->timeout = (timeout < 0) ? 0 : timeout;
    }
}
#endif /* MBEDTLS_HAVE_TIME */

#endif /* MBEDTLS_SSL_CACHE_C */

#endif /* WOLFSSL_PSA_ENGINE && WOLFPSA_MBEDTLS_COMPAT */
