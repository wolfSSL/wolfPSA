/* cipher.h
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

/* Mbed TLS 3.6 cipher.h: only what mbedtls/ssl_ticket.h uses */

#ifndef MBEDTLS_CIPHER_H
#define MBEDTLS_CIPHER_H

#include "mbedtls/build_info.h"

#ifndef WOLFPSA_MBEDTLS_3
    #error "mbedtls/cipher.h is Mbed TLS 3.6 API: define WOLFPSA_MBEDTLS_3"
#endif /* !WOLFPSA_MBEDTLS_3 */

#include "psa/crypto.h"

/* The 4.x value: one library serves both APIs */
#define MBEDTLS_ERR_CIPHER_BAD_INPUT_DATA PSA_ERROR_INVALID_ARGUMENT

/* The AEAD ciphers that tickets take */
typedef enum {
    MBEDTLS_CIPHER_NONE = 0,
    MBEDTLS_CIPHER_AES_128_GCM,
    MBEDTLS_CIPHER_AES_192_GCM,
    MBEDTLS_CIPHER_AES_256_GCM,
    MBEDTLS_CIPHER_AES_128_CCM,
    MBEDTLS_CIPHER_AES_192_CCM,
    MBEDTLS_CIPHER_AES_256_CCM,
    MBEDTLS_CIPHER_CHACHA20_POLY1305
} mbedtls_cipher_type_t;

#endif /* MBEDTLS_CIPHER_H */
