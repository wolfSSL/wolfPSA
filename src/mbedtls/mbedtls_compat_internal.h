/* mbedtls_compat_internal.h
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

/* Shared by the files in src/mbedtls. Not part of the public API. */

#ifndef MBEDTLS_COMPAT_INTERNAL_H
#define MBEDTLS_COMPAT_INTERNAL_H

#include <stddef.h>
#include <wolfssl/wolfcrypt/types.h>
#include <mbedtls/threading.h>

/* A context's mutex with MBEDTLS_THREADING_C. MBED_LOCK() is 0 on success. */
#ifdef MBEDTLS_THREADING_C
#define MBED_LOCK(m)   mbedtls_mutex_lock(m)
#define MBED_UNLOCK(m) (void)mbedtls_mutex_unlock(m)
#else
#define MBED_LOCK(m)   0
#define MBED_UNLOCK(m) WC_DO_NOTHING
#endif /* MBEDTLS_THREADING_C */

enum {
    MBED_IO_RECV = 0,
    MBED_IO_SEND = 1
};

/* I/O error code in one direction, toWolf from Mbed TLS to wolfSSL */
WOLFSSL_LOCAL int MbedIoErr(int code, int dir, int toWolf);
/* An I/O length as an int, at most max */
WOLFSSL_LOCAL int MbedIoLen(size_t len, int max);

struct DecodedCert;
/* Decodes der without verifying it. Free cert with wc_FreeDecodedCert()
 * regardless of result. */
WOLFSSL_LOCAL int MbedCertDecode(struct DecodedCert* cert, const byte* der,
    word32 len);

/* An OID's content and length, for tables */
#define MBED_OID(s) (const byte*)(s), (word32)(sizeof(s) - 1)

struct mbedtls_asn1_buf;
/* Whether oid is the len bytes at want */
WOLFSSL_LOCAL int MbedOidIs(const struct mbedtls_asn1_buf* oid,
    const byte* want, word32 len);
/* The short name of an X.520 attribute type, or NULL */
WOLFSSL_LOCAL const char* MbedAttrShortName(
    const struct mbedtls_asn1_buf* oid);

/* Text of the high (high != 0) or low-level part of errnum, or NULL */
WOLFSSL_LOCAL const char* MbedErrStr(int errnum, int high);

/* MBEDTLS_PK_* of 3.6, for allowed_pks and the signature algorithms */
#define MBED_PK_ID_RSA        1
#define MBED_PK_ID_ECKEY      2
#define MBED_PK_ID_ECKEY_DH   3
#define MBED_PK_ID_ECDSA      4
#define MBED_PK_ID_RSASSA_PSS 6
#define MBED_PK_ID_ML_DSA     24

/* A signature algorithm OID, with its hash, pk type and Mbed TLS name */
typedef struct {
    const byte* oid;
    word32 len;
    int md;
    int pk;
#if !defined(MBEDTLS_X509_REMOVE_INFO)
    const char* name;
#endif /* !MBEDTLS_X509_REMOVE_INFO */
} MbedSigAlg;

/* The signature algorithm of oid, or NULL */
WOLFSSL_LOCAL const MbedSigAlg* MbedSigAlgFind(
    const struct mbedtls_asn1_buf* oid);

/* How the profile checks a key: by RSA size, by curve, or neither */
enum {
    MBED_KEY_RSA,
    MBED_KEY_EC,
    MBED_KEY_ANY
};

/* A public key algorithm: its allowed_pks id, the check of its keys and,
 * when the OID names one, its curve */
typedef struct {
    const byte* oid;
    word32 len;
    int pk;
    int check;
    int group;
} MbedKeyAlg;

/* The key algorithm of oid or, with oid NULL, the first of pk, or NULL */
WOLFSSL_LOCAL const MbedKeyAlg* MbedKeyAlgFind(
    const struct mbedtls_asn1_buf* oid, int pk);

/* The 3.6 group of a NamedCurve OID, or MBEDTLS_ECP_DP_NONE */
WOLFSSL_LOCAL int MbedEcGroupFind(const struct mbedtls_asn1_buf* oid);

struct mbedtls_x509_crt;
struct mbedtls_x509_crl;
struct mbedtls_x509_crt_profile;
/* What MbedCrtVerify() checks, and with what */
typedef struct {
    struct mbedtls_x509_crt* chain; /* the first one is verified */
    int chainLen;
    struct mbedtls_x509_crt* cas;
    const byte* loaded; /* per CA of cas, whether it may be used, or NULL */
    int caCount;
    const struct mbedtls_x509_crl* crls;
    const struct mbedtls_x509_crt_profile* profile;
    const uint32_t* found; /* flags already found, per certificate of chain */
    const char* cn; /* the name to check when found is NULL, or NULL */
    int (*f_vrfy)(void*, struct mbedtls_x509_crt*, int, uint32_t*);
    void* p_vrfy;
} MbedVerifyArgs;

/* As Mbed TLS: finds the path from the first certificate of chain to a CA in
 * cas, and calls f_vrfy for each certificate on it from the top down, the CA
 * from cas first. To the flags found, or without them its own for the dates,
 * signatures and cn, it adds the profile's for the signatures and keys,
 * those of the CRLs, and NOT_TRUSTED at the top of a path to no CA. Sets
 * *flags to the flags of all. Without found, the path goes through no CA
 * with a critical nameConstraints. */
WOLFSSL_LOCAL int MbedCrtVerify(const MbedVerifyArgs* args, uint32_t* flags);

/* Not in the public headers, as in Mbed TLS: applications declare them */
struct mbedtls_ssl_context;
struct mbedtls_ssl_ciphersuite_t;
int mbedtls_ssl_flush_output(struct mbedtls_ssl_context* ssl);
int mbedtls_ssl_ciphersuite_uses_psk(
    const struct mbedtls_ssl_ciphersuite_t* info);

#endif /* MBEDTLS_COMPAT_INTERNAL_H */
