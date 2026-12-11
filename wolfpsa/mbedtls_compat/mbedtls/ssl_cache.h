/* ssl_cache.h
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

/* A server's session cache, the same in Mbed TLS 3.6 and 4.x */

#ifndef MBEDTLS_SSL_CACHE_H
#define MBEDTLS_SSL_CACHE_H

#include "mbedtls/private_access.h"
#include "mbedtls/build_info.h"
#include "mbedtls/ssl.h"
#if defined(MBEDTLS_THREADING_C)
    #include "mbedtls/threading.h"
#endif /* MBEDTLS_THREADING_C */

#ifdef __cplusplus
    extern "C" {
#endif /* __cplusplus */

/* In seconds, 1 day */
#ifndef MBEDTLS_SSL_CACHE_DEFAULT_TIMEOUT
#define MBEDTLS_SSL_CACHE_DEFAULT_TIMEOUT       (24 * 60 * 60)
#endif /* !MBEDTLS_SSL_CACHE_DEFAULT_TIMEOUT */
#ifndef MBEDTLS_SSL_CACHE_DEFAULT_MAX_ENTRIES
#define MBEDTLS_SSL_CACHE_DEFAULT_MAX_ENTRIES   50
#endif /* !MBEDTLS_SSL_CACHE_DEFAULT_MAX_ENTRIES */

typedef struct mbedtls_ssl_cache_context mbedtls_ssl_cache_context;
typedef struct mbedtls_ssl_cache_entry mbedtls_ssl_cache_entry;

/* A session saved with mbedtls_ssl_session_save() */
struct mbedtls_ssl_cache_entry {
#if defined(MBEDTLS_HAVE_TIME)
    mbedtls_time_t MBEDTLS_PRIVATE(timestamp);
#endif /* MBEDTLS_HAVE_TIME */
    unsigned char MBEDTLS_PRIVATE(session_id)[32];
    size_t MBEDTLS_PRIVATE(session_id_len);
    unsigned char* MBEDTLS_PRIVATE(session);
    size_t MBEDTLS_PRIVATE(session_len);
    mbedtls_ssl_cache_entry* MBEDTLS_PRIVATE(next);
};

/* Entries oldest first */
struct mbedtls_ssl_cache_context {
    mbedtls_ssl_cache_entry* MBEDTLS_PRIVATE(chain);
    int MBEDTLS_PRIVATE(timeout); /* seconds, 0 for none */
    int MBEDTLS_PRIVATE(max_entries);
#if defined(MBEDTLS_THREADING_C)
    mbedtls_threading_mutex_t MBEDTLS_PRIVATE(mutex);
#endif /* MBEDTLS_THREADING_C */
};

void mbedtls_ssl_cache_init(mbedtls_ssl_cache_context* cache);
void mbedtls_ssl_cache_free(mbedtls_ssl_cache_context* cache);
int mbedtls_ssl_cache_get(void* data, unsigned char const* session_id,
    size_t session_id_len, mbedtls_ssl_session* session);
int mbedtls_ssl_cache_set(void* data, unsigned char const* session_id,
    size_t session_id_len, const mbedtls_ssl_session* session);
int mbedtls_ssl_cache_remove(void* data, unsigned char const* session_id,
    size_t session_id_len);
void mbedtls_ssl_cache_set_max_entries(mbedtls_ssl_cache_context* cache,
    int max);

#if defined(MBEDTLS_HAVE_TIME)
void mbedtls_ssl_cache_set_timeout(mbedtls_ssl_cache_context* cache,
    int timeout);

static inline int mbedtls_ssl_cache_get_timeout(
    mbedtls_ssl_cache_context* cache)
{
    return cache->MBEDTLS_PRIVATE(timeout);
}
#endif /* MBEDTLS_HAVE_TIME */

#ifdef __cplusplus
    } /* extern "C" */
#endif /* __cplusplus */

#endif /* MBEDTLS_SSL_CACHE_H */
