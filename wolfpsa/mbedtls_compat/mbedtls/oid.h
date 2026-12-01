/* oid.h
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

/* The functions only, without the MBEDTLS_OID_* values */

#ifndef MBEDTLS_OID_H
#define MBEDTLS_OID_H

#include "mbedtls/build_info.h"
#include "mbedtls/asn1.h"

#include <stddef.h>

#ifdef WOLFPSA_MBEDTLS_3
    #include "psa/crypto.h"
    #define MBEDTLS_ERR_OID_NOT_FOUND     -0x002E
    #define MBEDTLS_ERR_OID_BUF_TOO_SMALL PSA_ERROR_BUFFER_TOO_SMALL
#endif /* WOLFPSA_MBEDTLS_3 */

#if defined(MBEDTLS_X509_CRT_PARSE_C)

#ifdef WOLFPSA_MBEDTLS_3
    #include "mbedtls/ecp.h"
    #include "mbedtls/pk.h"
#endif /* WOLFPSA_MBEDTLS_3 */

#ifdef __cplusplus
    extern "C" {
#endif /* __cplusplus */

int mbedtls_oid_get_numeric_string(char* buf, size_t size,
    const mbedtls_asn1_buf* oid);

#ifdef WOLFPSA_MBEDTLS_3
int mbedtls_oid_get_attr_short_name(const mbedtls_asn1_buf* oid,
    const char** short_name);
int mbedtls_oid_get_pk_alg(const mbedtls_asn1_buf* oid,
    mbedtls_pk_type_t* pk_alg);
int mbedtls_oid_get_oid_by_pk_alg(mbedtls_pk_type_t pk_alg, const char** oid,
    size_t* olen);
int mbedtls_oid_get_ec_grp(const mbedtls_asn1_buf* oid,
    mbedtls_ecp_group_id* grp_id);
int mbedtls_oid_get_oid_by_ec_grp(mbedtls_ecp_group_id grp_id,
    const char** oid, size_t* olen);
#endif /* WOLFPSA_MBEDTLS_3 */

#ifdef __cplusplus
    } /* extern "C" */
#endif /* __cplusplus */

#endif /* MBEDTLS_X509_CRT_PARSE_C */

#endif /* MBEDTLS_OID_H */
