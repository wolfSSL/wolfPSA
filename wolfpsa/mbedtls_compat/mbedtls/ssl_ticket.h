/* ssl_ticket.h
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

/* A server's stock ticket callbacks: the session, saved and encrypted with a
 * PSA AEAD key. Mbed TLS 4.x, and 3.6 with WOLFPSA_MBEDTLS_3. */

#ifndef MBEDTLS_SSL_TICKET_H
#define MBEDTLS_SSL_TICKET_H

#include "mbedtls/private_access.h"
#include "mbedtls/build_info.h"
#include "mbedtls/ssl.h"
#include "psa/crypto.h"
#if defined(MBEDTLS_HAVE_TIME)
    #include "mbedtls/platform_time.h"
#endif /* MBEDTLS_HAVE_TIME */
#if defined(MBEDTLS_THREADING_C)
    #include "mbedtls/threading.h"
#endif /* MBEDTLS_THREADING_C */

#ifdef __cplusplus
    extern "C" {
#endif /* __cplusplus */

#define MBEDTLS_SSL_TICKET_MAX_KEY_BYTES  32
#define MBEDTLS_SSL_TICKET_KEY_NAME_BYTES 4

typedef struct mbedtls_ssl_ticket_key {
    unsigned char MBEDTLS_PRIVATE(name)[MBEDTLS_SSL_TICKET_KEY_NAME_BYTES];
#if defined(MBEDTLS_HAVE_TIME)
    mbedtls_time_t MBEDTLS_PRIVATE(generation_time); /* seconds */
#endif /* MBEDTLS_HAVE_TIME */
    uint32_t MBEDTLS_PRIVATE(lifetime); /* of the key and its tickets */
    mbedtls_svc_key_id_t MBEDTLS_PRIVATE(key);
    psa_algorithm_t MBEDTLS_PRIVATE(alg);
    psa_key_type_t MBEDTLS_PRIVATE(key_type);
    size_t MBEDTLS_PRIVATE(key_bits);
} mbedtls_ssl_ticket_key;

/* Two keys: the active one encrypts, either decrypts */
typedef struct mbedtls_ssl_ticket_context {
    mbedtls_ssl_ticket_key MBEDTLS_PRIVATE(keys)[2];
    unsigned char MBEDTLS_PRIVATE(active);
    uint32_t MBEDTLS_PRIVATE(ticket_lifetime); /* seconds, of new keys */
#if defined(MBEDTLS_THREADING_C)
    mbedtls_threading_mutex_t MBEDTLS_PRIVATE(mutex);
#endif /* MBEDTLS_THREADING_C */
} mbedtls_ssl_ticket_context;

void mbedtls_ssl_ticket_init(mbedtls_ssl_ticket_context* ctx);
int mbedtls_ssl_ticket_setup(mbedtls_ssl_ticket_context* ctx,
    psa_algorithm_t alg, psa_key_type_t key_type, psa_key_bits_t key_bits,
    uint32_t lifetime);
int mbedtls_ssl_ticket_rotate(mbedtls_ssl_ticket_context* ctx,
    const unsigned char* name, size_t nlength, const unsigned char* k,
    size_t klength, uint32_t lifetime);
mbedtls_ssl_ticket_write_t mbedtls_ssl_ticket_write;
mbedtls_ssl_ticket_parse_t mbedtls_ssl_ticket_parse;
void mbedtls_ssl_ticket_free(mbedtls_ssl_ticket_context* ctx);

#ifdef WOLFPSA_MBEDTLS_3
/* The AEAD ciphers of 3.6's mbedtls_cipher_type_t that tickets take */
typedef enum {
    MBEDTLS_CIPHER_NONE = 0,
    MBEDTLS_CIPHER_AES_128_GCM = 14,
    MBEDTLS_CIPHER_AES_192_GCM = 15,
    MBEDTLS_CIPHER_AES_256_GCM = 16,
    MBEDTLS_CIPHER_AES_128_CCM = 38,
    MBEDTLS_CIPHER_AES_192_CCM = 39,
    MBEDTLS_CIPHER_AES_256_CCM = 40,
    MBEDTLS_CIPHER_CHACHA20_POLY1305 = 77
} mbedtls_cipher_type_t;

/* 3.6 takes an RNG and a cipher. Keys and IVs come from the PSA RNG. */
static inline int wolfPSA_MbedSslTicketSetup(mbedtls_ssl_ticket_context* ctx,
    mbedtls_f_rng_t* f_rng, void* p_rng, mbedtls_cipher_type_t cipher,
    uint32_t lifetime)
{
    static const struct {
        mbedtls_cipher_type_t cipher;
        psa_algorithm_t alg;
        psa_key_type_t type;
        psa_key_bits_t bits;
    } map[] = {
        { MBEDTLS_CIPHER_AES_128_GCM, PSA_ALG_GCM, PSA_KEY_TYPE_AES, 128 },
        { MBEDTLS_CIPHER_AES_192_GCM, PSA_ALG_GCM, PSA_KEY_TYPE_AES, 192 },
        { MBEDTLS_CIPHER_AES_256_GCM, PSA_ALG_GCM, PSA_KEY_TYPE_AES, 256 },
        { MBEDTLS_CIPHER_AES_128_CCM, PSA_ALG_CCM, PSA_KEY_TYPE_AES, 128 },
        { MBEDTLS_CIPHER_AES_192_CCM, PSA_ALG_CCM, PSA_KEY_TYPE_AES, 192 },
        { MBEDTLS_CIPHER_AES_256_CCM, PSA_ALG_CCM, PSA_KEY_TYPE_AES, 256 },
        { MBEDTLS_CIPHER_CHACHA20_POLY1305, PSA_ALG_CHACHA20_POLY1305,
            PSA_KEY_TYPE_CHACHA20, 256 }
    };
    size_t i;

    (void)f_rng;
    (void)p_rng;
    for (i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
        if (map[i].cipher == cipher) {
            return mbedtls_ssl_ticket_setup(ctx, map[i].alg, map[i].type,
                map[i].bits, lifetime);
        }
    }
    return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
}
#define mbedtls_ssl_ticket_setup wolfPSA_MbedSslTicketSetup
#endif /* WOLFPSA_MBEDTLS_3 */

#ifdef __cplusplus
    } /* extern "C" */
#endif /* __cplusplus */

#endif /* MBEDTLS_SSL_TICKET_H */
