/* psa_tf_psa_internal.h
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

#ifndef WOLFPSA_TF_PSA_INTERNAL_H
#define WOLFPSA_TF_PSA_INTERNAL_H

#include <stddef.h>

#include <wolfssl/wolfcrypt/types.h>
#include <mbedtls/pk.h>

/* mbedtls_pk_context's type */
enum {
    PK_TYPE_NONE = 0,
    PK_TYPE_RSA = 1,
    PK_TYPE_ECC = 2,
    PK_TYPE_RSA_PUBLIC = 3,
    PK_TYPE_ECC_PUBLIC = 4,
    PK_TYPE_MONTGOMERY_PUBLIC = 5,
    PK_TYPE_MLDSA = 6,
    PK_TYPE_MLDSA_PUBLIC = 7
};

/* MEMORY_E and RNG_FAILURE_E keep their PSA status, other errors become err */
WOLFSSL_LOCAL int wolfPSA_MbedRet(int wcRet, int err);

#if defined(WOLFPSA_MBEDTLS_COMPAT) && !defined(NO_ASN)
/* Takes der, a private key, as ctx's key. ctx is kept on failure. */
WOLFSSL_LOCAL int wolfPSA_MbedPkSetKey(mbedtls_pk_context* ctx,
    unsigned char* der, size_t derLen);
#endif /* WOLFPSA_MBEDTLS_COMPAT && !NO_ASN */

#ifdef MBEDTLS_SSL_TLS_C
/* Frees the cipher suite names, for mbedtls_psa_crypto_free() */
WOLFSSL_LOCAL void wolfPSA_MbedSuitesFree(void);
#endif /* MBEDTLS_SSL_TLS_C */

#if defined(MBEDTLS_PK_WRITE_C)
/* What wolfPSA_MbedPkWriteDer() writes */
enum {
    PK_FORM_KEY = 0,    /* the private key, PKCS #1 or SEC1 */
    PK_FORM_SPKI = 1,   /* SubjectPublicKeyInfo */
    PK_FORM_PUBLIC = 2  /* its subjectPublicKey, without the unused bits */
};

/* Writes ctx's key as form, ending at end and starting no earlier than
 * start. Returns its length. */
WOLFSSL_LOCAL int wolfPSA_MbedPkWriteDer(const mbedtls_pk_context* ctx,
    int form, unsigned char* start, unsigned char* end);
#endif /* MBEDTLS_PK_WRITE_C */

#if defined(MBEDTLS_BASE64_C)
/* As mbedtls_pem_write_buffer(), but der and buf must not overlap, and size
 * must be 0 when buf is NULL */
WOLFSSL_LOCAL int wolfPSA_MbedPemWrite(const char* begin, const char* end,
    const unsigned char* der, size_t derLen, unsigned char* buf, size_t size,
    size_t* olen);
#endif /* MBEDTLS_BASE64_C */

#if defined(MBEDTLS_FS_IO)
/* Loads path with the errors of Mbed TLS's mbedtls_pk_load_file(). Free *buf
 * with wolfPSA_MbedFreeFile() whatever the result. */
WOLFSSL_LOCAL int wolfPSA_MbedLoadFile(const char* path, unsigned char** buf,
    size_t* len);
WOLFSSL_LOCAL void wolfPSA_MbedFreeFile(unsigned char* buf, size_t len);
#endif /* MBEDTLS_FS_IO */

#endif /* WOLFPSA_TF_PSA_INTERNAL_H */
