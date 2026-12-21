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

/* The functions, and of the MBEDTLS_OID_* values the name attributes, the
 * certificate extensions, the extended key usages and their prefixes */

#ifndef MBEDTLS_OID_H
#define MBEDTLS_OID_H

#include "mbedtls/build_info.h"
#include "mbedtls/asn1.h"

#include <stddef.h>

#define MBEDTLS_OID_ISO_MEMBER_BODIES       "\x2a"
#define MBEDTLS_OID_ISO_IDENTIFIED_ORG      "\x2b"
#define MBEDTLS_OID_ISO_CCITT_DS            "\x55"
#define MBEDTLS_OID_ISO_ITU_COUNTRY         "\x60"
#define MBEDTLS_OID_COUNTRY_US              "\x86\x48"
#define MBEDTLS_OID_ORG_RSA_DATA_SECURITY   "\x86\xf7\x0d"
#define MBEDTLS_OID_RSA_COMPANY             MBEDTLS_OID_ISO_MEMBER_BODIES \
    MBEDTLS_OID_COUNTRY_US MBEDTLS_OID_ORG_RSA_DATA_SECURITY
#define MBEDTLS_OID_PKCS                    MBEDTLS_OID_RSA_COMPANY "\x01"
#define MBEDTLS_OID_PKCS9                   MBEDTLS_OID_PKCS "\x09"
#define MBEDTLS_OID_PKCS9_EMAIL             MBEDTLS_OID_PKCS9 "\x01"

#define MBEDTLS_OID_ORG_DOD                 "\x06"
#define MBEDTLS_OID_INTERNET                MBEDTLS_OID_ISO_IDENTIFIED_ORG \
    MBEDTLS_OID_ORG_DOD "\x01"
#define MBEDTLS_OID_PKIX                    MBEDTLS_OID_INTERNET "\x05\x05\x07"

#define MBEDTLS_OID_ORGANIZATION            "\x01"
#define MBEDTLS_OID_ISO_ITU_US_ORG          MBEDTLS_OID_ISO_ITU_COUNTRY \
    MBEDTLS_OID_COUNTRY_US MBEDTLS_OID_ORGANIZATION
#define MBEDTLS_OID_ORG_NETSCAPE            "\x86\xF8\x42"
#define MBEDTLS_OID_NETSCAPE                MBEDTLS_OID_ISO_ITU_US_ORG \
    MBEDTLS_OID_ORG_NETSCAPE
#define MBEDTLS_OID_NS_CERT                 MBEDTLS_OID_NETSCAPE "\x01"
#define MBEDTLS_OID_NS_CERT_TYPE            MBEDTLS_OID_NS_CERT "\x01"

#define MBEDTLS_OID_ID_CE                   MBEDTLS_OID_ISO_CCITT_DS "\x1D"
#define MBEDTLS_OID_SUBJECT_DIRECTORY_ATTRS MBEDTLS_OID_ID_CE "\x09"
#define MBEDTLS_OID_SUBJECT_KEY_IDENTIFIER  MBEDTLS_OID_ID_CE "\x0E"
#define MBEDTLS_OID_KEY_USAGE               MBEDTLS_OID_ID_CE "\x0F"
#define MBEDTLS_OID_PRIVATE_KEY_USAGE_PERIOD MBEDTLS_OID_ID_CE "\x10"
#define MBEDTLS_OID_SUBJECT_ALT_NAME        MBEDTLS_OID_ID_CE "\x11"
#define MBEDTLS_OID_ISSUER_ALT_NAME         MBEDTLS_OID_ID_CE "\x12"
#define MBEDTLS_OID_BASIC_CONSTRAINTS       MBEDTLS_OID_ID_CE "\x13"
#define MBEDTLS_OID_CRL_NUMBER              MBEDTLS_OID_ID_CE "\x14"
#define MBEDTLS_OID_NAME_CONSTRAINTS        MBEDTLS_OID_ID_CE "\x1E"
#define MBEDTLS_OID_CRL_DISTRIBUTION_POINTS MBEDTLS_OID_ID_CE "\x1F"
#define MBEDTLS_OID_CERTIFICATE_POLICIES    MBEDTLS_OID_ID_CE "\x20"
#define MBEDTLS_OID_ANY_POLICY              MBEDTLS_OID_CERTIFICATE_POLICIES \
    "\x00"
#define MBEDTLS_OID_POLICY_MAPPINGS         MBEDTLS_OID_ID_CE "\x21"
#define MBEDTLS_OID_AUTHORITY_KEY_IDENTIFIER MBEDTLS_OID_ID_CE "\x23"
#define MBEDTLS_OID_POLICY_CONSTRAINTS      MBEDTLS_OID_ID_CE "\x24"
#define MBEDTLS_OID_EXTENDED_KEY_USAGE      MBEDTLS_OID_ID_CE "\x25"
#define MBEDTLS_OID_FRESHEST_CRL            MBEDTLS_OID_ID_CE "\x2E"
#define MBEDTLS_OID_INIHIBIT_ANYPOLICY      MBEDTLS_OID_ID_CE "\x36"
#define MBEDTLS_OID_ANY_EXTENDED_KEY_USAGE  MBEDTLS_OID_EXTENDED_KEY_USAGE \
    "\x00"
#define MBEDTLS_OID_KP                      MBEDTLS_OID_PKIX "\x03"
#define MBEDTLS_OID_SERVER_AUTH             MBEDTLS_OID_KP "\x01"
#define MBEDTLS_OID_CLIENT_AUTH             MBEDTLS_OID_KP "\x02"
#define MBEDTLS_OID_CODE_SIGNING            MBEDTLS_OID_KP "\x03"
#define MBEDTLS_OID_EMAIL_PROTECTION        MBEDTLS_OID_KP "\x04"
#define MBEDTLS_OID_TIME_STAMPING           MBEDTLS_OID_KP "\x08"
#define MBEDTLS_OID_OCSP_SIGNING            MBEDTLS_OID_KP "\x09"
#define MBEDTLS_OID_WISUN_FAN               MBEDTLS_OID_INTERNET \
    "\x04\x01\x82\xe4\x25\x01"

#define MBEDTLS_OID_AT                      MBEDTLS_OID_ISO_CCITT_DS "\x04"
#define MBEDTLS_OID_AT_CN                   MBEDTLS_OID_AT "\x03"
#define MBEDTLS_OID_AT_SUR_NAME             MBEDTLS_OID_AT "\x04"
#define MBEDTLS_OID_AT_SERIAL_NUMBER        MBEDTLS_OID_AT "\x05"
#define MBEDTLS_OID_AT_COUNTRY              MBEDTLS_OID_AT "\x06"
#define MBEDTLS_OID_AT_LOCALITY             MBEDTLS_OID_AT "\x07"
#define MBEDTLS_OID_AT_STATE                MBEDTLS_OID_AT "\x08"
#define MBEDTLS_OID_AT_ORGANIZATION         MBEDTLS_OID_AT "\x0A"
#define MBEDTLS_OID_AT_ORG_UNIT             MBEDTLS_OID_AT "\x0B"
#define MBEDTLS_OID_AT_TITLE                MBEDTLS_OID_AT "\x0C"
#define MBEDTLS_OID_AT_POSTAL_ADDRESS       MBEDTLS_OID_AT "\x10"
#define MBEDTLS_OID_AT_POSTAL_CODE          MBEDTLS_OID_AT "\x11"
#define MBEDTLS_OID_AT_GIVEN_NAME           MBEDTLS_OID_AT "\x2A"
#define MBEDTLS_OID_AT_INITIALS             MBEDTLS_OID_AT "\x2B"
#define MBEDTLS_OID_AT_GENERATION_QUALIFIER MBEDTLS_OID_AT "\x2C"
#define MBEDTLS_OID_AT_UNIQUE_IDENTIFIER    MBEDTLS_OID_AT "\x2D"
#define MBEDTLS_OID_AT_DN_QUALIFIER         MBEDTLS_OID_AT "\x2E"
#define MBEDTLS_OID_AT_PSEUDONYM            MBEDTLS_OID_AT "\x41"
#define MBEDTLS_OID_UID \
    "\x09\x92\x26\x89\x93\xF2\x2C\x64\x01\x01"
#define MBEDTLS_OID_DOMAIN_COMPONENT \
    "\x09\x92\x26\x89\x93\xF2\x2C\x64\x01\x19"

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
int mbedtls_oid_get_sig_alg(const mbedtls_asn1_buf* oid,
    mbedtls_md_type_t* md_alg, mbedtls_pk_type_t* pk_alg);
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
