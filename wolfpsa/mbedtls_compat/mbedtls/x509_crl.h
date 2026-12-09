/* x509_crl.h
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

#ifndef MBEDTLS_X509_CRL_H
#define MBEDTLS_X509_CRL_H

#include "mbedtls/private_access.h"
#include "mbedtls/x509.h"

#include <stddef.h>

#ifdef __cplusplus
    extern "C" {
#endif /* __cplusplus */

/* One revoked certificate. The buffers point into the CRL's raw. */
typedef struct mbedtls_x509_crl_entry {
    mbedtls_x509_buf raw;
    mbedtls_x509_buf serial;
    mbedtls_x509_time revocation_date;
    mbedtls_x509_buf entry_ext;
    struct mbedtls_x509_crl_entry* next;
} mbedtls_x509_crl_entry;

/* One CRL per node, with version 0 when the node has none. The buffers
 * point into raw, a copy of the DER. */
typedef struct mbedtls_x509_crl {
    mbedtls_x509_buf raw;
    mbedtls_x509_buf tbs;

    int version;
    mbedtls_x509_buf sig_oid;

    mbedtls_x509_buf issuer_raw;
    mbedtls_x509_name issuer;

    mbedtls_x509_time this_update;
    mbedtls_x509_time next_update;

    mbedtls_x509_crl_entry entry;

    mbedtls_x509_buf crl_ext;

    mbedtls_x509_buf MBEDTLS_PRIVATE(sig_oid2);
    mbedtls_x509_buf MBEDTLS_PRIVATE(sig);

    struct mbedtls_x509_crl* next;
} mbedtls_x509_crl;

#if defined(MBEDTLS_X509_CRL_PARSE_C)
void mbedtls_x509_crl_init(mbedtls_x509_crl* crl);
void mbedtls_x509_crl_free(mbedtls_x509_crl* crl);
int mbedtls_x509_crl_parse_der(mbedtls_x509_crl* chain,
    const unsigned char* buf, size_t buflen);
int mbedtls_x509_crl_parse(mbedtls_x509_crl* chain,
    const unsigned char* buf, size_t buflen);
#if defined(MBEDTLS_FS_IO)
int mbedtls_x509_crl_parse_file(mbedtls_x509_crl* chain, const char* path);
#endif /* MBEDTLS_FS_IO */
#if !defined(MBEDTLS_X509_REMOVE_INFO)
int mbedtls_x509_crl_info(char* buf, size_t size, const char* prefix,
    const mbedtls_x509_crl* crl);
#endif /* !MBEDTLS_X509_REMOVE_INFO */
#endif /* MBEDTLS_X509_CRL_PARSE_C */

#ifdef __cplusplus
    } /* extern "C" */
#endif /* __cplusplus */

#endif /* MBEDTLS_X509_CRL_H */
