/* pk.h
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

#ifndef MBEDTLS_PK_H
#define MBEDTLS_PK_H

#include "tf-psa-crypto/build_info.h"
#include "mbedtls/md.h"
#include "psa/crypto.h"
#if defined(WOLFPSA_MBEDTLS_3)
#include "mbedtls/ecp.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/rsa.h"
#endif /* WOLFPSA_MBEDTLS_3 */

#include <stddef.h>

#ifdef __cplusplus
    extern "C" {
#endif /* __cplusplus */

/* TF-PSA-Crypto returns PSA_ERROR_INVALID_ARGUMENT and
 * PSA_ERROR_INSUFFICIENT_MEMORY for bad input and allocation failures */
#define MBEDTLS_ERR_PK_TYPE_MISMATCH       -0x3F00
#define MBEDTLS_ERR_PK_FILE_IO_ERROR       -0x3E00
#define MBEDTLS_ERR_PK_KEY_INVALID_VERSION -0x3D80
#define MBEDTLS_ERR_PK_KEY_INVALID_FORMAT  -0x3D00
#define MBEDTLS_ERR_PK_UNKNOWN_PK_ALG      -0x3C80
#define MBEDTLS_ERR_PK_PASSWORD_REQUIRED   -0x3C00
#define MBEDTLS_ERR_PK_PASSWORD_MISMATCH   -0x3B80
#define MBEDTLS_ERR_PK_INVALID_PUBKEY      -0x3B00
#define MBEDTLS_ERR_PK_INVALID_ALG         -0x3A80
#define MBEDTLS_ERR_PK_UNKNOWN_NAMED_CURVE -0x3A00
#define MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE -0x3980
/* From TF-PSA-Crypto's compat-3-crypto.h, which its pk.h includes */
#define MBEDTLS_ERR_ASN1_BUF_TOO_SMALL     PSA_ERROR_BUFFER_TOO_SMALL

/* Mbed TLS's sizes, from bignum.h and ecp.h */
#if !defined(MBEDTLS_MPI_MAX_SIZE)
#define MBEDTLS_MPI_MAX_SIZE  1024
#endif /* !MBEDTLS_MPI_MAX_SIZE */
#if PSA_VENDOR_ECC_MAX_CURVE_BITS > 0
#define MBEDTLS_ECP_MAX_BYTES PSA_BITS_TO_BYTES(PSA_VENDOR_ECC_MAX_CURVE_BITS)
#else
/* As Mbed TLS without EC, so arrays of this size still build */
#define MBEDTLS_ECP_MAX_BYTES 1
#endif /* PSA_VENDOR_ECC_MAX_CURVE_BITS > 0 */

#if defined(PSA_WANT_ALG_DETERMINISTIC_ECDSA)
    #define MBEDTLS_PK_ALG_ECDSA(hash_alg) PSA_ALG_DETERMINISTIC_ECDSA(hash_alg)
#else
    #define MBEDTLS_PK_ALG_ECDSA(hash_alg) PSA_ALG_ECDSA(hash_alg)
#endif /* PSA_WANT_ALG_DETERMINISTIC_ECDSA */

#if !defined(WOLFPSA_MBEDTLS_3)
/* For allowed_pks: the ids of Mbed TLS 3.6, not 4.x's 1, 2 and 3 */
typedef enum {
    MBEDTLS_PK_SIGALG_NONE = 0,
    MBEDTLS_PK_SIGALG_RSA_PKCS1V15 = 1,
    MBEDTLS_PK_SIGALG_ECDSA = 4,
    MBEDTLS_PK_SIGALG_RSA_PSS = 6
} mbedtls_pk_sigalg_t;
#endif /* !WOLFPSA_MBEDTLS_3 */

/* der has a private key's DER, or pub a public key's SubjectPublicKeyInfo */
typedef struct mbedtls_pk_context {
    unsigned char* der;
    size_t der_len;
    unsigned char* pub;
    size_t pub_len;
    size_t bits;
    int type;
    psa_key_type_t psa_type;
} mbedtls_pk_context;

/* The supported subset of MBEDTLS_PK_C and MBEDTLS_PK_PARSE_C */
void mbedtls_pk_init(mbedtls_pk_context* ctx);
void mbedtls_pk_free(mbedtls_pk_context* ctx);
size_t mbedtls_pk_get_bitlen(const mbedtls_pk_context* ctx);
psa_key_type_t mbedtls_pk_get_key_type(const mbedtls_pk_context* ctx);
int mbedtls_pk_parse_key(mbedtls_pk_context* ctx, const unsigned char* key,
    size_t keylen, const unsigned char* pwd, size_t pwdlen);
int mbedtls_pk_parse_public_key(mbedtls_pk_context* ctx,
    const unsigned char* key, size_t keylen);
int mbedtls_pk_can_do_psa(const mbedtls_pk_context* pk, psa_algorithm_t alg,
    psa_key_usage_t usage);
/* 0 when pub, a public key, is the public key of prv, a private key, else
 * MBEDTLS_ERR_PK_TYPE_MISMATCH. PSA_ERROR_INVALID_ARGUMENT when either has
 * no key, MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE when the build cannot check. */
int mbedtls_pk_check_pair(const mbedtls_pk_context* pub,
    const mbedtls_pk_context* prv);
#if defined(MBEDTLS_FS_IO)
int mbedtls_pk_parse_keyfile(mbedtls_pk_context* ctx, const char* path,
    const char* password);
int mbedtls_pk_parse_public_keyfile(mbedtls_pk_context* ctx,
    const char* path);
#endif /* MBEDTLS_FS_IO */

#if defined(MBEDTLS_PK_WRITE_C)
/* DER at the end of buf: returns its length */
int mbedtls_pk_write_key_der(const mbedtls_pk_context* ctx,
    unsigned char* buf, size_t size);
int mbedtls_pk_write_pubkey_der(const mbedtls_pk_context* ctx,
    unsigned char* buf, size_t size);
/* Not under MBEDTLS_PEM_WRITE_C, which needs MBEDTLS_COMPAT=1 */
#if defined(MBEDTLS_BASE64_C)
int mbedtls_pk_write_pubkey_pem(const mbedtls_pk_context* ctx,
    unsigned char* buf, size_t size);
int mbedtls_pk_write_key_pem(const mbedtls_pk_context* ctx,
    unsigned char* buf, size_t size);
#endif /* MBEDTLS_BASE64_C */
#endif /* MBEDTLS_PK_WRITE_C */

#if defined(WOLFPSA_MBEDTLS_3)
#define MBEDTLS_ERR_PK_ALLOC_FAILED   PSA_ERROR_INSUFFICIENT_MEMORY
#define MBEDTLS_ERR_PK_BAD_INPUT_DATA PSA_ERROR_INVALID_ARGUMENT

typedef enum {
    MBEDTLS_PK_NONE = 0,
    MBEDTLS_PK_RSA,
    MBEDTLS_PK_ECKEY,
    MBEDTLS_PK_ECKEY_DH,
    MBEDTLS_PK_ECDSA,
    MBEDTLS_PK_RSA_ALT,
    MBEDTLS_PK_RSASSA_PSS,
    MBEDTLS_PK_OPAQUE,
    MBEDTLS_PK_ML_DSA = 24
} mbedtls_pk_type_t;

typedef struct mbedtls_pk_info_t mbedtls_pk_info_t;

/* Has MBEDTLS_PK_RSA and MBEDTLS_PK_ECKEY */
const mbedtls_pk_info_t* mbedtls_pk_info_from_type(mbedtls_pk_type_t pk_type);
int mbedtls_pk_setup(mbedtls_pk_context* ctx, const mbedtls_pk_info_t* info);
mbedtls_pk_type_t mbedtls_pk_get_type(const mbedtls_pk_context* ctx);

static inline size_t mbedtls_pk_get_len(const mbedtls_pk_context* ctx)
{
    return (mbedtls_pk_get_bitlen(ctx) + 7) / 8;
}

#if defined(MBEDTLS_PK_WRITE_C)
int mbedtls_pk_write_pubkey(unsigned char** p, unsigned char* start,
    const mbedtls_pk_context* key);
#endif /* MBEDTLS_PK_WRITE_C */

/* The key is the context. As in 3.6, a const context's key can change. */
static inline mbedtls_ecp_keypair* wolfPSA_MbedPkEc(
    const mbedtls_pk_context* pk)
{
    return (mbedtls_pk_get_type(pk) == MBEDTLS_PK_ECKEY) ?
        (mbedtls_ecp_keypair*)(uintptr_t)pk : NULL;
}

static inline mbedtls_rsa_context* wolfPSA_MbedPkRsa(
    const mbedtls_pk_context* pk)
{
    return (mbedtls_pk_get_type(pk) == MBEDTLS_PK_RSA) ?
        (mbedtls_rsa_context*)(uintptr_t)pk : NULL;
}

/* 3.6 takes the context by value: here pk must be an lvalue */
#define mbedtls_pk_ec(pk)  wolfPSA_MbedPkEc(&(pk))
#define mbedtls_pk_rsa(pk) wolfPSA_MbedPkRsa(&(pk))

/* 3.6 takes an RNG, which wolfCrypt does not need here */
static inline int wolfPSA_MbedPkParseKey(mbedtls_pk_context* ctx,
    const unsigned char* key, size_t keylen, const unsigned char* pwd,
    size_t pwdlen, mbedtls_f_rng_t* f_rng, void* p_rng)
{
    (void)f_rng;
    (void)p_rng;
    return mbedtls_pk_parse_key(ctx, key, keylen, pwd, pwdlen);
}
#define mbedtls_pk_parse_key wolfPSA_MbedPkParseKey

static inline int wolfPSA_MbedPkCheckPair(const mbedtls_pk_context* pub,
    const mbedtls_pk_context* prv, mbedtls_f_rng_t* f_rng, void* p_rng)
{
    (void)f_rng;
    (void)p_rng;
    return mbedtls_pk_check_pair(pub, prv);
}
#define mbedtls_pk_check_pair wolfPSA_MbedPkCheckPair

#if defined(MBEDTLS_FS_IO)
static inline int wolfPSA_MbedPkParseKeyfile(mbedtls_pk_context* ctx,
    const char* path, const char* password, mbedtls_f_rng_t* f_rng,
    void* p_rng)
{
    (void)f_rng;
    (void)p_rng;
    return mbedtls_pk_parse_keyfile(ctx, path, password);
}
#define mbedtls_pk_parse_keyfile wolfPSA_MbedPkParseKeyfile
#endif /* MBEDTLS_FS_IO */
#endif /* WOLFPSA_MBEDTLS_3 */

#ifdef __cplusplus
    } /* extern "C" */
#endif /* __cplusplus */

#endif /* MBEDTLS_PK_H */
