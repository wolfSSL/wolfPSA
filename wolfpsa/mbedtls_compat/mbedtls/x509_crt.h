/* x509_crt.h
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

#ifndef MBEDTLS_X509_CRT_H
#define MBEDTLS_X509_CRT_H

#include "mbedtls/private_access.h"
#include "mbedtls/x509.h"
#include "mbedtls/x509_crl.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
    extern "C" {
#endif /* __cplusplus */

#if !defined(MBEDTLS_X509_MAX_FILE_PATH_LEN)
#define MBEDTLS_X509_MAX_FILE_PATH_LEN 512
#endif /* !MBEDTLS_X509_MAX_FILE_PATH_LEN */

/* One certificate per node. The buffers point into raw, the DER. */
typedef struct mbedtls_x509_crt {
    int MBEDTLS_PRIVATE(own_buffer); /* raw is a copy, freed with the node */
    mbedtls_x509_buf raw;
    mbedtls_x509_buf tbs;

    int version;
    mbedtls_x509_buf serial;
    mbedtls_x509_buf sig_oid;

    mbedtls_x509_buf issuer_raw;
    mbedtls_x509_buf subject_raw;
    mbedtls_x509_name issuer;
    mbedtls_x509_name subject;

    mbedtls_x509_time valid_from;
    mbedtls_x509_time valid_to;

    mbedtls_x509_buf pk_raw;
    mbedtls_pk_context pk;

    mbedtls_x509_buf issuer_id;
    mbedtls_x509_buf subject_id;
    mbedtls_x509_buf v3_ext;
    mbedtls_x509_sequence subject_alt_names;
    mbedtls_x509_buf subject_key_id;
    mbedtls_x509_authority authority_key_id;
    mbedtls_x509_sequence certificate_policies;

    int MBEDTLS_PRIVATE(ext_types);
    int MBEDTLS_PRIVATE(ca_istrue);
    int MBEDTLS_PRIVATE(max_pathlen);
    unsigned int MBEDTLS_PRIVATE(key_usage);
    mbedtls_x509_sequence ext_key_usage;
    unsigned char MBEDTLS_PRIVATE(ns_cert_type);
    int MBEDTLS_PRIVATE(name_constrained); /* critical nameConstraints */

    struct mbedtls_x509_crt* next;
} mbedtls_x509_crt;

/* X509_CRT_ERROR_INFO(code, name, text) for each verify flag */
#define MBEDTLS_X509_CRT_ERROR_INFO_LIST \
    X509_CRT_ERROR_INFO(MBEDTLS_X509_BADCERT_EXPIRED, \
        "MBEDTLS_X509_BADCERT_EXPIRED", \
        "The certificate validity has expired") \
    X509_CRT_ERROR_INFO(MBEDTLS_X509_BADCERT_REVOKED, \
        "MBEDTLS_X509_BADCERT_REVOKED", \
        "The certificate has been revoked (is on a CRL)") \
    X509_CRT_ERROR_INFO(MBEDTLS_X509_BADCERT_CN_MISMATCH, \
        "MBEDTLS_X509_BADCERT_CN_MISMATCH", \
        "The certificate Common Name (CN) does not match with the " \
        "expected CN") \
    X509_CRT_ERROR_INFO(MBEDTLS_X509_BADCERT_NOT_TRUSTED, \
        "MBEDTLS_X509_BADCERT_NOT_TRUSTED", \
        "The certificate is not correctly signed by the trusted CA") \
    X509_CRT_ERROR_INFO(MBEDTLS_X509_BADCRL_NOT_TRUSTED, \
        "MBEDTLS_X509_BADCRL_NOT_TRUSTED", \
        "The CRL is not correctly signed by the trusted CA") \
    X509_CRT_ERROR_INFO(MBEDTLS_X509_BADCRL_EXPIRED, \
        "MBEDTLS_X509_BADCRL_EXPIRED", \
        "The CRL is expired") \
    X509_CRT_ERROR_INFO(MBEDTLS_X509_BADCERT_MISSING, \
        "MBEDTLS_X509_BADCERT_MISSING", \
        "Certificate was missing") \
    X509_CRT_ERROR_INFO(MBEDTLS_X509_BADCERT_SKIP_VERIFY, \
        "MBEDTLS_X509_BADCERT_SKIP_VERIFY", \
        "Certificate verification was skipped") \
    X509_CRT_ERROR_INFO(MBEDTLS_X509_BADCERT_OTHER, \
        "MBEDTLS_X509_BADCERT_OTHER", \
        "Other reason (can be used by verify callback)") \
    X509_CRT_ERROR_INFO(MBEDTLS_X509_BADCERT_FUTURE, \
        "MBEDTLS_X509_BADCERT_FUTURE", \
        "The certificate validity starts in the future") \
    X509_CRT_ERROR_INFO(MBEDTLS_X509_BADCRL_FUTURE, \
        "MBEDTLS_X509_BADCRL_FUTURE", \
        "The CRL is from the future") \
    X509_CRT_ERROR_INFO(MBEDTLS_X509_BADCERT_KEY_USAGE, \
        "MBEDTLS_X509_BADCERT_KEY_USAGE", \
        "Usage does not match the keyUsage extension") \
    X509_CRT_ERROR_INFO(MBEDTLS_X509_BADCERT_EXT_KEY_USAGE, \
        "MBEDTLS_X509_BADCERT_EXT_KEY_USAGE", \
        "Usage does not match the extendedKeyUsage extension") \
    X509_CRT_ERROR_INFO(MBEDTLS_X509_BADCERT_NS_CERT_TYPE, \
        "MBEDTLS_X509_BADCERT_NS_CERT_TYPE", \
        "Usage does not match the nsCertType extension") \
    X509_CRT_ERROR_INFO(MBEDTLS_X509_BADCERT_BAD_MD, \
        "MBEDTLS_X509_BADCERT_BAD_MD", \
        "The certificate is signed with an unacceptable hash.") \
    X509_CRT_ERROR_INFO(MBEDTLS_X509_BADCERT_BAD_PK, \
        "MBEDTLS_X509_BADCERT_BAD_PK", \
        "The certificate is signed with an unacceptable PK alg (eg RSA " \
        "vs ECDSA).") \
    X509_CRT_ERROR_INFO(MBEDTLS_X509_BADCERT_BAD_KEY, \
        "MBEDTLS_X509_BADCERT_BAD_KEY", \
        "The certificate is signed with an unacceptable key (eg bad " \
        "curve, RSA too short).") \
    X509_CRT_ERROR_INFO(MBEDTLS_X509_BADCRL_BAD_MD, \
        "MBEDTLS_X509_BADCRL_BAD_MD", \
        "The CRL is signed with an unacceptable hash.") \
    X509_CRT_ERROR_INFO(MBEDTLS_X509_BADCRL_BAD_PK, \
        "MBEDTLS_X509_BADCRL_BAD_PK", \
        "The CRL is signed with an unacceptable PK alg (eg RSA vs " \
        "ECDSA).") \
    X509_CRT_ERROR_INFO(MBEDTLS_X509_BADCRL_BAD_KEY, \
        "MBEDTLS_X509_BADCRL_BAD_KEY", \
        "The CRL is signed with an unacceptable key (eg bad curve, RSA " \
        "too short).")

/* The bit of an MBEDTLS_MD_*, MBEDTLS_PK_* or MBEDTLS_ECP_DP_* id */
#define MBEDTLS_X509_ID_FLAG(id) (UINT32_C(1) << ((id) - 1))

/* As in Mbed TLS, but allowed_pks has the ids of Mbed TLS 3.6, also in a
 * 4.x build: RSA 1, ECKEY 2, ECKEY_DH 3, ECDSA 4 and RSASSA_PSS 6, with
 * MBEDTLS_PK_SIGALG_* for those of signatures. Add MBEDTLS_X509_ID_FLAG(24)
 * for ML-DSA. Ed25519, Ed448, SLH-DSA, LMS and XMSS are always allowed. */
typedef struct mbedtls_x509_crt_profile {
    uint32_t allowed_mds;
    uint32_t allowed_pks;
    uint32_t allowed_curves;
    uint32_t rsa_min_bitlen;
} mbedtls_x509_crt_profile;

#if defined(MBEDTLS_X509_CRT_PARSE_C)
extern const mbedtls_x509_crt_profile mbedtls_x509_crt_profile_default;
extern const mbedtls_x509_crt_profile mbedtls_x509_crt_profile_next;
extern const mbedtls_x509_crt_profile mbedtls_x509_crt_profile_suiteb;
extern const mbedtls_x509_crt_profile mbedtls_x509_crt_profile_none;

void mbedtls_x509_crt_init(mbedtls_x509_crt* crt);
void mbedtls_x509_crt_free(mbedtls_x509_crt* crt);
int mbedtls_x509_crt_parse(mbedtls_x509_crt* chain,
    const unsigned char* buf, size_t buflen);
int mbedtls_x509_crt_parse_der(mbedtls_x509_crt* chain,
    const unsigned char* buf, size_t buflen);
int mbedtls_x509_crt_parse_der_nocopy(mbedtls_x509_crt* chain,
    const unsigned char* buf, size_t buflen);
#if defined(MBEDTLS_FS_IO)
int mbedtls_x509_crt_parse_file(mbedtls_x509_crt* chain, const char* path);
int mbedtls_x509_crt_parse_path(mbedtls_x509_crt* chain, const char* path);
#endif /* MBEDTLS_FS_IO */
int mbedtls_x509_crt_get_ca_istrue(const mbedtls_x509_crt* crt);
int mbedtls_x509_crt_check_key_usage(const mbedtls_x509_crt* crt,
    unsigned int usage);
int mbedtls_x509_crt_check_extended_key_usage(const mbedtls_x509_crt* crt,
    const char* usage_oid, size_t usage_len);
int mbedtls_x509_crt_verify(mbedtls_x509_crt* crt,
    mbedtls_x509_crt* trust_ca, mbedtls_x509_crl* ca_crl, const char* cn,
    uint32_t* flags, int (*f_vrfy)(void*, mbedtls_x509_crt*, int, uint32_t*),
    void* p_vrfy);
int mbedtls_x509_crt_verify_with_profile(mbedtls_x509_crt* crt,
    mbedtls_x509_crt* trust_ca, mbedtls_x509_crl* ca_crl,
    const mbedtls_x509_crt_profile* profile, const char* cn, uint32_t* flags,
    int (*f_vrfy)(void*, mbedtls_x509_crt*, int, uint32_t*), void* p_vrfy);
#if defined(MBEDTLS_X509_CRL_PARSE_C)
int mbedtls_x509_crt_is_revoked(const mbedtls_x509_crt* crt,
    const mbedtls_x509_crl* crl);
#endif /* MBEDTLS_X509_CRL_PARSE_C */
#if !defined(MBEDTLS_X509_REMOVE_INFO)
int mbedtls_x509_crt_info(char* buf, size_t size, const char* prefix,
    const mbedtls_x509_crt* crt);
int mbedtls_x509_crt_verify_info(char* buf, size_t size, const char* prefix,
    uint32_t flags);
#endif /* !MBEDTLS_X509_REMOVE_INFO */
#endif /* MBEDTLS_X509_CRT_PARSE_C */

static inline int mbedtls_x509_crt_has_ext_type(const mbedtls_x509_crt* ctx,
    int ext_type)
{
    return (ctx->MBEDTLS_PRIVATE(ext_types) & ext_type) != 0;
}

#ifdef __cplusplus
    } /* extern "C" */
#endif /* __cplusplus */

#endif /* MBEDTLS_X509_CRT_H */
