/* sha256.h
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

#ifndef MBEDTLS_SHA256_H
#define MBEDTLS_SHA256_H

#include "mbedtls/build_info.h"

#ifndef WOLFPSA_MBEDTLS_3
    #error "mbedtls/sha256.h is Mbed TLS 3.6 API: define WOLFPSA_MBEDTLS_3"
#endif /* !WOLFPSA_MBEDTLS_3 */

#include "mbedtls/private_access.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
    extern "C" {
#endif /* __cplusplus */

#define MBEDTLS_ERR_SHA256_BAD_INPUT_DATA -0x0074

/* As in Mbed TLS: plain data, which a struct copy copies */
typedef struct mbedtls_sha256_context {
    unsigned char MBEDTLS_PRIVATE(buffer)[64]; /* input after the last block */
    uint32_t MBEDTLS_PRIVATE(total)[2]; /* bytes of input, low word first */
    uint32_t MBEDTLS_PRIVATE(state)[8]; /* state after the last block */
#if defined(MBEDTLS_SHA224_C)
    int MBEDTLS_PRIVATE(is224);
#endif /* MBEDTLS_SHA224_C */
} mbedtls_sha256_context;

#if defined(MBEDTLS_SHA256_C)
void mbedtls_sha256_init(mbedtls_sha256_context* ctx);
void mbedtls_sha256_free(mbedtls_sha256_context* ctx);
void mbedtls_sha256_clone(mbedtls_sha256_context* dst,
    const mbedtls_sha256_context* src);
int mbedtls_sha256_starts(mbedtls_sha256_context* ctx, int is224);
int mbedtls_sha256_update(mbedtls_sha256_context* ctx,
    const unsigned char* input, size_t ilen);
int mbedtls_sha256_finish(mbedtls_sha256_context* ctx, unsigned char* output);
int mbedtls_sha256(const unsigned char* input, size_t ilen,
    unsigned char* output, int is224);
#endif /* MBEDTLS_SHA256_C */

#ifdef __cplusplus
    } /* extern "C" */
#endif /* __cplusplus */

#endif /* MBEDTLS_SHA256_H */
