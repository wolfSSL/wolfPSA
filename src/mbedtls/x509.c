/* x509.c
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

/* Mbed TLS 4.x X.509 API on wolfCrypt (MBEDTLS_COMPAT=1). */

/* Plain names for the fields Mbed TLS makes private */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif /* HAVE_CONFIG_H */

#include "psa_config.h"

#if defined(WOLFSSL_PSA_ENGINE) && defined(WOLFPSA_MBEDTLS_COMPAT)

#include <limits.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/logging.h>
#include <wolfssl/wolfcrypt/misc.h>
#ifndef NO_INLINE
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif /* !NO_INLINE */
#include <wolfpsa/psa_engine.h>
#include <mbedtls/ecp.h>
#include <mbedtls/oid.h>
#include <mbedtls/pem.h>
#include <mbedtls/x509_crt.h>
#include "psa_tf_psa_internal.h"
#include "mbedtls_compat_internal.h"

/* The generated config has MBEDTLS_X509_CRT_PARSE_C when wolfCrypt parses
 * certificates */
#if defined(MBEDTLS_X509_CRT_PARSE_C) == \
        (defined(NO_ASN) || defined(NO_CERTS))
    #error "MBEDTLS_X509_CRT_PARSE_C does not match NO_ASN and NO_CERTS"
#endif /* MBEDTLS_X509_CRT_PARSE_C == (NO_ASN || NO_CERTS) */

#if defined(MBEDTLS_X509_CRT_PARSE_C)

#if defined(MBEDTLS_FS_IO) && !defined(NO_WOLFSSL_DIR) && !defined(_WIN32)
    #define WOLFPSA_X509_DIR
    #include <dirent.h>
    #include <errno.h>
    #include <sys/stat.h>
#endif /* MBEDTLS_FS_IO && !NO_WOLFSSL_DIR && !_WIN32 */

int MbedCertDecode(DecodedCert* cert, const byte* der, word32 len)
{
    wc_InitDecodedCert(cert, der, len, NULL);
    return wc_ParseCert(cert, CERT_TYPE, NO_VERIFY, NULL);
}

/* Sets *len to the certificate's length, dropping trailing data */
static int MbedCertLen(const unsigned char* buf, size_t* len)
{
    word32 idx = 0;
    int seqLen;

    if (GetSequence(buf, &idx, &seqLen, (word32)*len) < 0) {
        return MBEDTLS_ERR_X509_INVALID_FORMAT;
    }
    *len = idx + (word32)seqLen;
    return 0;
}

/* Reads the header at *idx into buf and moves *idx to the content */
static int MbedDerItem(unsigned char* der, word32* idx, word32 end,
    mbedtls_x509_buf* buf)
{
    byte tag;
    int len;

    XMEMSET(buf, 0, sizeof(*buf));
    if (GetASNTag(der, idx, &tag, end) < 0 ||
            GetLength(der, idx, &len, end) < 0) {
        return MBEDTLS_ERR_X509_INVALID_FORMAT;
    }
    buf->tag = tag;
    buf->len = (size_t)len;
    buf->p = der + *idx;
    return 0;
}

/* As MbedDerItem, but raw spans the whole item and *idx moves past it */
static int MbedDerRaw(unsigned char* der, word32* idx, word32 end,
    mbedtls_x509_buf* raw)
{
    word32 start = *idx;
    int ret;

    ret = MbedDerItem(der, idx, end, raw);
    if (ret == 0) {
        *idx += (word32)raw->len;
        raw->p = der + start;
        raw->len = *idx - start;
    }
    return ret;
}

/* As MbedDerItem, for the tag tag, ending at end if last, else err */
static int MbedDerTag(unsigned char* der, word32* idx, word32 end, byte tag,
    int last, int err, mbedtls_x509_buf* buf)
{
    if (MbedDerItem(der, idx, end, buf) != 0 || buf->tag != tag ||
            (last && *idx + buf->len != end)) {
        return err;
    }
    return 0;
}

static void* MbedEntryNew(size_t size)
{
    void* entry = XMALLOC(size, NULL, DYNAMIC_TYPE_X509);

    if (entry != NULL) {
        XMEMSET(entry, 0, size);
    }
    return entry;
}

/* Whether c is one of the n bytes at set */
static int MbedByteIn(byte c, const byte* set, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++) {
        if (set[i] == c) {
            return 1;
        }
    }
    return 0;
}

/* Frees the entries after the first, which is part of the certificate */
static void MbedNameFree(mbedtls_x509_name* name)
{
    mbedtls_x509_name* cur = name->next;
    mbedtls_x509_name* next;

    while (cur != NULL) {
        next = cur->next;
        XFREE(cur, NULL, DYNAMIC_TYPE_X509);
        cur = next;
    }
}

static void MbedSeqFree(mbedtls_x509_sequence* seq)
{
    mbedtls_x509_sequence* cur = seq->next;
    mbedtls_x509_sequence* next;

    while (cur != NULL) {
        next = cur->next;
        XFREE(cur, NULL, DYNAMIC_TYPE_X509);
        cur = next;
    }
}

/* Frees what crt owns, but not crt */
static void MbedCertFreeFields(mbedtls_x509_crt* crt)
{
    if (crt->own_buffer) {
        XFREE(crt->raw.p, NULL, DYNAMIC_TYPE_CERT);
    }
    mbedtls_pk_free(&crt->pk);
    MbedNameFree(&crt->issuer);
    MbedNameFree(&crt->subject);
    MbedSeqFree(&crt->subject_alt_names);
    MbedSeqFree(&crt->authority_key_id.authorityCertIssuer);
    MbedSeqFree(&crt->certificate_policies);
    MbedSeqFree(&crt->ext_key_usage);
}

/* The value types Mbed TLS accepts in a name */
static const byte mbedNameTags[] = {
    MBEDTLS_ASN1_BMP_STRING, MBEDTLS_ASN1_UTF8_STRING, MBEDTLS_ASN1_T61_STRING,
    MBEDTLS_ASN1_PRINTABLE_STRING, MBEDTLS_ASN1_IA5_STRING,
    MBEDTLS_ASN1_UNIVERSAL_STRING, MBEDTLS_ASN1_BIT_STRING
};

/* Name at *idx, one entry per attribute in name */
static int MbedNameParse(unsigned char* der, word32* idx, word32 end,
    mbedtls_x509_buf* raw, mbedtls_x509_name* name)
{
    const int err = MBEDTLS_ERR_X509_INVALID_NAME;
    mbedtls_x509_name* cur = NULL;
    mbedtls_x509_buf item;
    word32 i = *idx;
    word32 nameEnd = 0;
    word32 setStart = 0;
    word32 setEnd = 0;
    word32 attrEnd = 0;
    int ret;

    ret = MbedDerRaw(der, idx, end, raw);
    if (ret == 0) {
        ret = MbedDerItem(der, &i, end, &item);
        nameEnd = *idx;
    }
    while (ret == 0 && i < nameEnd) {
        if (i >= setEnd) {
            ret = MbedDerTag(der, &i, nameEnd, ASN_SET | ASN_CONSTRUCTED, 0,
                err, &item);
            setStart = i;
            setEnd = i + (word32)item.len;
        }
        if (ret == 0 && cur == NULL) {
            cur = name;
        }
        else if (ret == 0) {
            cur->next_merged = (i != setStart);
            cur->next = (mbedtls_x509_name*)MbedEntryNew(sizeof(*cur));
            cur = cur->next;
            if (cur == NULL) {
                ret = MBEDTLS_ERR_X509_ALLOC_FAILED;
            }
        }
        if (ret == 0) {
            ret = MbedDerTag(der, &i, setEnd, ASN_SEQUENCE | ASN_CONSTRUCTED, 0,
                err, &item);
            attrEnd = i + (word32)item.len;
        }
        if (ret == 0) {
            ret = MbedDerTag(der, &i, attrEnd, ASN_OBJECT_ID, 0, err,
                &cur->oid);
            i += (word32)cur->oid.len;
        }
        if (ret == 0 && (MbedDerItem(der, &i, attrEnd, &cur->val) != 0 ||
                i + (word32)cur->val.len != attrEnd ||
                !MbedByteIn((byte)cur->val.tag, mbedNameTags,
                sizeof(mbedNameTags)))) {
            ret = err;
        }
        i = attrEnd;
    }
    return ret;
}

/* PolicyInformation from idx to end: the OID into oid, then qualifiers */
static int MbedPolicyParse(unsigned char* der, word32 idx, word32 end,
    mbedtls_x509_buf* oid)
{
    const int err = MBEDTLS_ERR_X509_INVALID_EXTENSIONS;
    mbedtls_x509_buf item;
    int ret;

    ret = MbedDerTag(der, &idx, end, ASN_OBJECT_ID, 0, err, oid);
    idx += (word32)oid->len;
    if (ret == 0 && idx < end) {
        ret = MbedDerTag(der, &idx, end, ASN_SEQUENCE | ASN_CONSTRUCTED, 1,
            err, &item);
    }
    return ret;
}

/* MbedSeqParse() flags */
#define MBED_SEQ_POLICY    0x01 /* PolicyInformation, keep the OID of each */
#define MBED_SEQ_NOT_EMPTY 0x02

/* Items from idx to end, with the MBED_SEQ_* flags */
static int MbedSeqParse(unsigned char* der, word32 idx, word32 end,
    mbedtls_x509_sequence* seq, int flags)
{
    mbedtls_x509_sequence* cur = NULL;
    mbedtls_x509_buf item;
    word32 next;
    int ret = 0;

    while (ret == 0 && idx < end) {
        if (MbedDerItem(der, &idx, end, &item) != 0) {
            ret = MBEDTLS_ERR_X509_INVALID_EXTENSIONS;
        }
        next = idx + (word32)item.len;
        if (ret == 0 && (flags & MBED_SEQ_POLICY) != 0) {
            ret = item.tag == (ASN_SEQUENCE | ASN_CONSTRUCTED) ?
                MbedPolicyParse(der, idx, next, &item) :
                MBEDTLS_ERR_X509_INVALID_EXTENSIONS;
        }
        if (ret == 0 && cur == NULL) {
            cur = seq;
        }
        else if (ret == 0) {
            cur->next = (mbedtls_x509_sequence*)MbedEntryNew(sizeof(*cur));
            cur = cur->next;
            if (cur == NULL) {
                ret = MBEDTLS_ERR_X509_ALLOC_FAILED;
            }
        }
        if (ret == 0) {
            cur->buf = item;
            idx = next;
        }
    }
    if (ret == 0 && cur == NULL && (flags & MBED_SEQ_NOT_EMPTY) != 0) {
        ret = MBEDTLS_ERR_X509_INVALID_EXTENSIONS;
    }
    return ret;
}

typedef struct {
    const byte* oid;
    word32 len;
    const char* name;
} MbedOidName;

/* The extensions Mbed TLS reports in ext_types, and the tag of each value */
static const struct {
    const byte* oid;
    word32 len;
    byte tag;
    int type;
} mbedExts[] = {
    { MBED_OID(MBEDTLS_OID_BASIC_CONSTRAINTS), ASN_SEQUENCE | ASN_CONSTRUCTED,
        MBEDTLS_X509_EXT_BASIC_CONSTRAINTS },
    { MBED_OID(MBEDTLS_OID_KEY_USAGE), ASN_BIT_STRING,
        MBEDTLS_X509_EXT_KEY_USAGE },
    { MBED_OID(MBEDTLS_OID_EXTENDED_KEY_USAGE), ASN_SEQUENCE | ASN_CONSTRUCTED,
        MBEDTLS_X509_EXT_EXTENDED_KEY_USAGE },
    { MBED_OID(MBEDTLS_OID_SUBJECT_ALT_NAME), ASN_SEQUENCE | ASN_CONSTRUCTED,
        MBEDTLS_X509_EXT_SUBJECT_ALT_NAME },
    { MBED_OID(MBEDTLS_OID_NS_CERT_TYPE), ASN_BIT_STRING,
        MBEDTLS_X509_EXT_NS_CERT_TYPE },
    { MBED_OID(MBEDTLS_OID_CERTIFICATE_POLICIES),
        ASN_SEQUENCE | ASN_CONSTRUCTED, MBEDTLS_X509_EXT_CERTIFICATE_POLICIES },
    { MBED_OID(MBEDTLS_OID_SUBJECT_KEY_IDENTIFIER), ASN_OCTET_STRING,
        MBEDTLS_X509_EXT_SUBJECT_KEY_IDENTIFIER },
    { MBED_OID(MBEDTLS_OID_AUTHORITY_KEY_IDENTIFIER),
        ASN_SEQUENCE | ASN_CONSTRUCTED,
        MBEDTLS_X509_EXT_AUTHORITY_KEY_IDENTIFIER }
};

int MbedOidIs(const mbedtls_x509_buf* oid, const byte* want, word32 len)
{
    return oid->len == len && XMEMCMP(oid->p, want, len) == 0;
}

/* The name of oid in the n entries at names, or NULL */
static const char* MbedOidFind(const MbedOidName* names, size_t n,
    const mbedtls_x509_buf* oid)
{
    size_t i;

    for (i = 0; i < n; i++) {
        if (MbedOidIs(oid, names[i].oid, names[i].len)) {
            return names[i].name;
        }
    }
    return NULL;
}

#define MBED_OID_FIND(names, oid) MbedOidFind(names, XELEM_CNT(names), oid)

/* A HardwareModuleName otherName, the only one Mbed TLS reads */
static int MbedHwModuleName(const mbedtls_x509_buf* san,
    mbedtls_x509_buf* hwType, mbedtls_x509_buf* hwSerial)
{
    const int err = MBEDTLS_ERR_X509_INVALID_EXTENSIONS;
    unsigned char* der = san->p;
    mbedtls_x509_buf item;
    word32 idx = 0;
    word32 end = (word32)san->len;
    int ret;

    ret = MbedDerTag(der, &idx, end, ASN_OBJECT_ID, 0, err, &item);
    if (ret == 0 && !MbedOidIs(&item,
            MBED_OID("\x2B\x06\x01\x05\x05\x07\x08\x04"))) {
        ret = MBEDTLS_ERR_X509_FEATURE_UNAVAILABLE;
    }
    if (ret == 0) {
        idx += (word32)item.len;
        ret = MbedDerTag(der, &idx, end, ASN_CONTEXT_SPECIFIC | ASN_CONSTRUCTED,
            1, err, &item);
    }
    if (ret == 0) {
        ret = MbedDerTag(der, &idx, end, ASN_SEQUENCE | ASN_CONSTRUCTED, 1,
            err, &item);
    }
    if (ret == 0) {
        ret = MbedDerTag(der, &idx, end, ASN_OBJECT_ID, 0, err, hwType);
    }
    if (ret == 0) {
        idx += (word32)hwType->len;
        ret = MbedDerTag(der, &idx, end, ASN_OCTET_STRING, 1, err, hwSerial);
    }
    return ret;
}

/* The Name in a directoryName. Free name with MbedNameFree(). */
static int MbedSanName(const mbedtls_x509_buf* san, mbedtls_x509_name* name)
{
    mbedtls_x509_buf raw;
    word32 idx = 0;
    int ret = MBEDTLS_ERR_X509_INVALID_NAME;

    if (san->len > 0 && san->p[0] == (ASN_SEQUENCE | ASN_CONSTRUCTED)) {
        ret = MbedNameParse(san->p, &idx, (word32)san->len, &raw, name);
    }
    if ((ret == 0 && name->oid.p == NULL) ||
            (ret != 0 && ret != MBEDTLS_ERR_X509_ALLOC_FAILED)) {
        ret = MBEDTLS_ERR_X509_INVALID_NAME;
    }
    return ret;
}

/* The GeneralName tag number, or -1 if not context specific */
static int MbedSanType(const mbedtls_x509_buf* san)
{
    if ((san->tag & MBEDTLS_ASN1_TAG_CLASS_MASK) !=
            MBEDTLS_ASN1_CONTEXT_SPECIFIC) {
        return -1;
    }
    return san->tag & MBEDTLS_ASN1_TAG_VALUE_MASK;
}

/* Reads a SAN as Mbed TLS does, FEATURE_UNAVAILABLE for types it skips */
static int MbedSanParse(const mbedtls_x509_buf* san, mbedtls_x509_buf* hwType,
    mbedtls_x509_buf* hwSerial, mbedtls_x509_name* name)
{
    int ret = 0;

    XMEMSET(hwType, 0, sizeof(*hwType));
    XMEMSET(hwSerial, 0, sizeof(*hwSerial));
    XMEMSET(name, 0, sizeof(*name));
    switch (MbedSanType(san)) {
        case MBEDTLS_X509_SAN_OTHER_NAME:
            ret = MbedHwModuleName(san, hwType, hwSerial);
            break;
        case MBEDTLS_X509_SAN_IP_ADDRESS:
            if (san->len != 4 && san->len != 16) {
                ret = MBEDTLS_ERR_X509_BAD_INPUT_DATA;
            }
            break;
        case MBEDTLS_X509_SAN_DIRECTORY_NAME:
            ret = MbedSanName(san, name);
            break;
        case MBEDTLS_X509_SAN_RFC822_NAME:
        case MBEDTLS_X509_SAN_DNS_NAME:
        case MBEDTLS_X509_SAN_UNIFORM_RESOURCE_IDENTIFIER:
            break;
        default:
            ret = MBEDTLS_ERR_X509_FEATURE_UNAVAILABLE;
            break;
    }
    return ret;
}

/* GeneralNames from idx to end, checked as Mbed TLS checks them */
static int MbedSanSeqParse(unsigned char* der, word32 idx, word32 end,
    mbedtls_x509_sequence* seq)
{
    const mbedtls_x509_sequence* cur;
    mbedtls_x509_buf hwType;
    mbedtls_x509_buf hwSerial;
    mbedtls_x509_name name;
    int ret;

    ret = MbedSeqParse(der, idx, end, seq, 0);
    for (cur = seq; ret == 0 && cur != NULL && cur->buf.p != NULL;
            cur = cur->next) {
        if (MbedSanType(&cur->buf) < 0) {
            ret = MBEDTLS_ERR_X509_INVALID_EXTENSIONS;
        }
        else {
            ret = MbedSanParse(&cur->buf, &hwType, &hwSerial, &name);
            MbedNameFree(&name);
        }
        if (ret == MBEDTLS_ERR_X509_FEATURE_UNAVAILABLE) {
            ret = 0;
        }
    }
    return ret;
}

/* AuthorityKeyIdentifier from idx to end: key ID, then issuer and serial */
static int MbedAuthKeyIdParse(unsigned char* der, word32 idx, word32 end,
    mbedtls_x509_authority* akid)
{
    const int err = MBEDTLS_ERR_X509_INVALID_EXTENSIONS;
    mbedtls_x509_buf item;
    int ret = 0;

    if (idx < end && der[idx] == ASN_CONTEXT_SPECIFIC) {
        ret = MbedDerTag(der, &idx, end, ASN_CONTEXT_SPECIFIC, 0, err,
            &akid->keyIdentifier);
        akid->keyIdentifier.tag = MBEDTLS_ASN1_OCTET_STRING;
        idx += (word32)akid->keyIdentifier.len;
    }
    /* The issuer and serial number are both present or both absent */
    if (ret == 0 && idx < end) {
        ret = MbedDerTag(der, &idx, end,
            ASN_CONTEXT_SPECIFIC | ASN_CONSTRUCTED | 1, 0, err, &item);
        if (ret == 0) {
            /* GeneralNames, implicit tag */
            ret = MbedSanSeqParse(der, idx, idx + (word32)item.len,
                &akid->authorityCertIssuer);
            idx += (word32)item.len;
        }
        if (ret == 0) {
            ret = MbedDerTag(der, &idx, end, ASN_CONTEXT_SPECIFIC | 2, 1, err,
                &akid->authorityCertSerialNumber);
            akid->authorityCertSerialNumber.tag = MBEDTLS_ASN1_INTEGER;
        }
    }
    return ret;
}

/* Parses the extension at *idx into its OID, critical flag and end.
 * Leaves *idx at the start of the extension value. */
static int MbedExtNext(unsigned char* der, word32* idx, word32 end,
    mbedtls_x509_buf* oid, int* critical, word32* extEnd)
{
    const int err = MBEDTLS_ERR_X509_INVALID_EXTENSIONS;
    mbedtls_x509_buf item;
    int ret;

    *critical = 0;
    ret = MbedDerTag(der, idx, end, ASN_SEQUENCE | ASN_CONSTRUCTED, 0, err,
        &item);
    if (ret == 0) {
        *extEnd = *idx + (word32)item.len;
        ret = MbedDerTag(der, idx, *extEnd, ASN_OBJECT_ID, 0, err, oid);
    }
    if (ret == 0) {
        *idx += (word32)oid->len;
        if (*idx < *extEnd && der[*idx] == ASN_BOOLEAN) {
            ret = MbedDerTag(der, idx, *extEnd, ASN_BOOLEAN, 0, err, &item);
            if (ret == 0 && item.len != 1) {
                ret = err;
            }
            *critical = (ret == 0 && item.p[0] != 0);
            *idx += (word32)item.len;
        }
    }
    if (ret == 0) {
        ret = MbedDerTag(der, idx, *extEnd, ASN_OCTET_STRING, 1, err, &item);
    }
    return ret;
}

/* Extensions at idx. Scalar values come from wolfCrypt's decode. */
static int MbedExtParse(mbedtls_x509_crt* crt, unsigned char* der,
    word32 idx, word32 end)
{
    mbedtls_x509_buf item;
    mbedtls_x509_buf oid;
    word32 extEnd = 0;
    size_t i;
    byte tag = 0;
    int critical;
    int type;
    int ret;

    ret = MbedDerItem(der, &idx, end, &item);
    end = idx + (word32)item.len;
    while (ret == 0 && idx < end) {
        ret = MbedExtNext(der, &idx, end, &oid, &critical, &extEnd);
        type = 0;
        for (i = 0; ret == 0 && i < sizeof(mbedExts) / sizeof(mbedExts[0]);
                i++) {
            if (MbedOidIs(&oid, mbedExts[i].oid, mbedExts[i].len)) {
                type = mbedExts[i].type;
                tag = mbedExts[i].tag;
            }
        }
        /* Each once, with one value that fills the OCTET STRING */
        if ((crt->ext_types & type) != 0 || (type != 0 &&
                MbedDerTag(der, &idx, extEnd, tag, 1,
                MBEDTLS_ERR_X509_INVALID_EXTENSIONS, &item) != 0)) {
            ret = MBEDTLS_ERR_X509_INVALID_EXTENSIONS;
        }
        else if (type == MBEDTLS_X509_EXT_SUBJECT_ALT_NAME) {
            ret = MbedSanSeqParse(der, idx, extEnd, &crt->subject_alt_names);
        }
        else if (type == MBEDTLS_X509_EXT_EXTENDED_KEY_USAGE) {
            ret = MbedSeqParse(der, idx, extEnd, &crt->ext_key_usage,
                MBED_SEQ_NOT_EMPTY);
        }
        else if (type == MBEDTLS_X509_EXT_CERTIFICATE_POLICIES) {
            ret = MbedSeqParse(der, idx, extEnd, &crt->certificate_policies,
                MBED_SEQ_POLICY | MBED_SEQ_NOT_EMPTY);
        }
        else if (type == MBEDTLS_X509_EXT_SUBJECT_KEY_IDENTIFIER) {
            crt->subject_key_id = item;
        }
        else if (type == MBEDTLS_X509_EXT_AUTHORITY_KEY_IDENTIFIER) {
            ret = MbedAuthKeyIdParse(der, idx, extEnd,
                &crt->authority_key_id);
        }
        if (critical && MbedOidIs(&oid,
                MBED_OID(MBEDTLS_OID_NAME_CONSTRAINTS))) {
            crt->name_constrained = 1;
        }
        crt->ext_types |= type;
        idx = extEnd;
    }
    return ret;
}

/* The n digits at *p as a number, or -1. *p moves past them. */
static int MbedDigits(const unsigned char** p, size_t n)
{
    int value = 0;

    for (; n > 0; n--, (*p)++) {
        if (**p < '0' || **p > '9') {
            return -1;
        }
        value = value * 10 + (**p - '0');
    }
    return value;
}

/* Whether a time with no negative fields is in range, as Mbed TLS checks */
static int MbedTimeInRange(const mbedtls_x509_time* t)
{
    static const byte days[] = {
        31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31
    };
    int leap = (t->year % 4 == 0 && t->year % 100 != 0) ||
        t->year % 400 == 0;

    return t->mon >= 1 && t->mon <= 12 && t->day >= 1 &&
        t->day <= days[t->mon - 1] - (t->mon == 2 && !leap) &&
        t->hour <= 23 && t->min <= 59 && t->sec <= 59;
}

/* UTCTime or GeneralizedTime in seconds, as Mbed TLS reads them */
static int MbedTimeParse(const mbedtls_x509_buf* in, mbedtls_x509_time* t)
{
    const unsigned char* p = in->p;
    size_t yearLen = (in->tag == ASN_UTC_TIME) ? 2 : 4;

    /* As Mbed TLS: Z is optional */
    if ((in->tag != ASN_UTC_TIME && in->tag != ASN_GENERALIZED_TIME) ||
            (in->len != yearLen + 10 &&
            (in->len != yearLen + 11 || in->p[in->len - 1] != 'Z'))) {
        return MBEDTLS_ERR_X509_INVALID_DATE;
    }
    t->year = MbedDigits(&p, yearLen);
    t->mon = MbedDigits(&p, 2);
    t->day = MbedDigits(&p, 2);
    t->hour = MbedDigits(&p, 2);
    t->min = MbedDigits(&p, 2);
    t->sec = MbedDigits(&p, 2);
    if (t->year < 0 || t->mon < 0 || t->day < 0 || t->hour < 0 ||
            t->min < 0 || t->sec < 0) {
        return MBEDTLS_ERR_X509_INVALID_DATE;
    }
    if (yearLen == 2) {
        t->year += (t->year < 50) ? 2000 : 1900;
    }
    return MbedTimeInRange(t) ? 0 : MBEDTLS_ERR_X509_INVALID_DATE;
}

/* The time at *idx into t, moving *idx past it */
static int MbedTimeAt(unsigned char* der, word32* idx, word32 end,
    mbedtls_x509_time* t)
{
    mbedtls_x509_buf item;
    int ret;

    ret = MbedDerItem(der, idx, end, &item);
    if (ret == 0) {
        *idx += (word32)item.len;
        ret = MbedTimeParse(&item, t);
    }
    return (ret == 0) ? 0 : MBEDTLS_ERR_X509_INVALID_DATE;
}

/* Validity at *idx */
static int MbedValidityParse(unsigned char* der, word32* idx, word32 end,
    mbedtls_x509_crt* crt)
{
    mbedtls_x509_buf item;
    word32 i = *idx;
    int ret;

    ret = MbedDerRaw(der, idx, end, &item);
    if (ret == 0) {
        ret = MbedDerItem(der, &i, end, &item);
    }
    if (ret == 0) {
        ret = MbedTimeAt(der, &i, *idx, &crt->valid_from);
    }
    if (ret == 0) {
        ret = MbedTimeAt(der, &i, *idx, &crt->valid_to);
    }
    return ret;
}

/* Sets the fields of crt from crt->raw, which cert decoded */
static int MbedCertFields(mbedtls_x509_crt* crt, const DecodedCert* cert)
{
    unsigned char* der = crt->raw.p;
    mbedtls_x509_buf item;
    word32 idx = 0;
    word32 end = (word32)crt->raw.len;
    word32 next;
    int ret;

    crt->version = cert->version + 1;
    crt->ca_istrue = cert->isCA;
    crt->max_pathlen = cert->pathLengthSet ? cert->pathLength + 1 : 0;
    crt->key_usage = cert->extKeyUsage;
#ifndef IGNORE_NETSCAPE_CERT_TYPE
    crt->ns_cert_type = cert->nsCertType;
#endif /* !IGNORE_NETSCAPE_CERT_TYPE */

    ret = MbedDerItem(der, &idx, end, &item);
    if (ret == 0) {
        next = idx;
        ret = MbedDerRaw(der, &next, end, &crt->tbs);
        end = next;
    }
    if (ret == 0) {
        ret = MbedDerItem(der, &idx, end, &item);
    }
    if (ret == 0 && idx < end &&
            der[idx] == (ASN_CONTEXT_SPECIFIC | ASN_CONSTRUCTED)) {
        ret = MbedDerRaw(der, &idx, end, &item);
    }
    if (ret == 0) {
        ret = MbedDerItem(der, &idx, end, &crt->serial);
        idx += (word32)crt->serial.len;
    }
    if (ret == 0) {
        ret = MbedDerItem(der, &idx, end, &item);
        next = idx + (word32)item.len;
    }
    if (ret == 0) {
        ret = MbedDerItem(der, &idx, next, &crt->sig_oid);
        idx = next;
    }
    if (ret == 0) {
        ret = MbedNameParse(der, &idx, end, &crt->issuer_raw, &crt->issuer);
    }
    if (ret == 0) {
        ret = MbedValidityParse(der, &idx, end, crt);
    }
    if (ret == 0) {
        ret = MbedNameParse(der, &idx, end, &crt->subject_raw,
            &crt->subject);
    }
    if (ret == 0) {
        ret = MbedDerRaw(der, &idx, end, &crt->pk_raw);
    }
    if (ret == 0) {
        ret = mbedtls_pk_parse_public_key(&crt->pk, crt->pk_raw.p,
            crt->pk_raw.len);
        /* A key pk cannot hold, such as Ed25519, leaves pk empty */
        if (ret == MBEDTLS_ERR_PK_KEY_INVALID_FORMAT ||
                ret == MBEDTLS_ERR_PK_UNKNOWN_PK_ALG ||
                ret == MBEDTLS_ERR_PK_UNKNOWN_NAMED_CURVE) {
            ret = 0;
        }
    }
    while (ret == 0 && idx < end) {
        ret = MbedDerItem(der, &idx, end, &item);
        next = idx + (word32)item.len;
        if (ret == 0 && item.tag == (ASN_CONTEXT_SPECIFIC | 1)) {
            crt->issuer_id = item;
        }
        else if (ret == 0 && item.tag == (ASN_CONTEXT_SPECIFIC | 2)) {
            crt->subject_id = item;
        }
        else if (ret == 0 &&
                item.tag == (ASN_CONTEXT_SPECIFIC | ASN_CONSTRUCTED | 3)) {
            crt->v3_ext = item;
            ret = MbedExtParse(crt, der, idx, next);
        }
        idx = next;
    }
    return ret;
}

/* Sets crt's fields from buf, or a copy of it, freeing them on failure */
static int MbedCertLoad(mbedtls_x509_crt* crt, const unsigned char* buf,
    size_t len, int copy)
{
    DecodedCert* cert;
    int ret;

    XMEMSET(crt, 0, sizeof(*crt));
    crt->own_buffer = copy;
    crt->raw.p = copy ? (unsigned char*)XMALLOC(len, NULL, DYNAMIC_TYPE_CERT) :
        (unsigned char*)buf;
    cert = (DecodedCert*)XMALLOC(sizeof(*cert), NULL, DYNAMIC_TYPE_DCERT);
    if (crt->raw.p == NULL || cert == NULL) {
        ret = MBEDTLS_ERR_X509_ALLOC_FAILED;
    }
    else {
        if (copy) {
            XMEMCPY(crt->raw.p, buf, len);
        }
        crt->raw.len = len;
        crt->raw.tag = MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE;
        ret = MbedCertDecode(cert, crt->raw.p, (word32)len);
        ret = wolfPSA_MbedRet(ret, MBEDTLS_ERR_X509_INVALID_FORMAT);
        if (ret == 0) {
            ret = MbedCertFields(crt, cert);
        }
        wc_FreeDecodedCert(cert);
    }
    XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
    if (ret != 0) {
        MbedCertFreeFields(crt);
        XMEMSET(crt, 0, sizeof(*crt));
    }
    return ret;
}

/* The checks common to the parse functions, before any allocation */
static int MbedParseCheck(const void* chain, const void* in)
{
    if (chain == NULL || in == NULL) {
        return MBEDTLS_ERR_X509_BAD_INPUT_DATA;
    }
    return wolfPSA_CryptoReady() ? 0 : PSA_ERROR_BAD_STATE;
}

void mbedtls_x509_crt_init(mbedtls_x509_crt* crt)
{
    WOLFSSL_ENTER("mbedtls_x509_crt_init");

    if (crt != NULL) {
        XMEMSET(crt, 0, sizeof(*crt));
    }
}

void mbedtls_x509_crt_free(mbedtls_x509_crt* crt)
{
    mbedtls_x509_crt* cur = crt;
    mbedtls_x509_crt* next;

    WOLFSSL_ENTER("mbedtls_x509_crt_free");

    while (cur != NULL) {
        next = cur->next;
        MbedCertFreeFields(cur);
        if (cur != crt) {
            XFREE(cur, NULL, DYNAMIC_TYPE_X509);
        }
        cur = next;
    }
    if (crt != NULL) {
        XMEMSET(crt, 0, sizeof(*crt));
    }
}

#ifdef WOLFSSL_PEM_TO_DER
/* Decodes the first PEM block of type in *buf into *der. Moves *buf and *left
 * past the block, or sets *left to 0 when its end is not found. */
static int MbedPemNext(const unsigned char** buf, size_t* left, int type,
    DerBuffer** der)
{
    static const char eol[] = " \r\n";
    EncryptedInfo info;
    size_t i;
    int ret;

    *der = NULL;
    XMEMSET(&info, 0, sizeof(info));
    ret = wc_PemToDer(*buf, (long)*left, type, der, NULL, &info, NULL);
    /* Set once the footer is found, also when the block does not decode */
    if (info.consumed <= 0 || (size_t)info.consumed > *left) {
        *left = 0;
    }
    else {
        *buf += info.consumed;
        *left -= (size_t)info.consumed;
    }
    /* wolfSSL skips only line ends. As Mbed TLS, also a space before them. */
    for (i = 0; eol[i] != '\0'; i++) {
        if (*left > 0 && **buf == (unsigned char)eol[i]) {
            (*buf)++;
            (*left)--;
        }
    }
    return ret;
}
#endif /* WOLFSSL_PEM_TO_DER */

/* Returns 0 if all certificates parse, the number that failed if some parse,
 * else an error. buf is DER when pem is 0 or it has no PEM header. */
static int MbedCertParse(mbedtls_x509_crt* chain, const unsigned char* buf,
    size_t len, int pem)
{
    int parsed = 0;
    int failed = 0;
    int ret;
#ifdef WOLFSSL_PEM_TO_DER
    const unsigned char* cur = buf;
    size_t left = len;
    DerBuffer* der;

    while (pem && left > 0) {
        ret = MbedPemNext(&cur, &left, CERT_TYPE, &der);
        if (ret == WC_NO_ERR_TRACE(ASN_NO_PEM_HEADER)) {
            break;
        }
        if (ret == 0) {
            ret = mbedtls_x509_crt_parse_der(chain, der->buffer,
                der->length);
        }
        else {
            ret = wolfPSA_MbedRet(ret, MBEDTLS_ERR_X509_INVALID_FORMAT);
        }
        wc_FreeDer(&der);
        if (ret == MBEDTLS_ERR_X509_ALLOC_FAILED) {
            return ret;
        }
        if (ret == 0) {
            parsed++;
        }
        else {
            failed++;
        }
    }
#else
    (void)pem;
#endif /* WOLFSSL_PEM_TO_DER */

    if (parsed > 0) {
        ret = failed;
    }
    else if (failed > 0) {
        ret = MBEDTLS_ERR_X509_INVALID_FORMAT;
    }
    else {
        ret = mbedtls_x509_crt_parse_der(chain, buf, len);
    }
    return ret;
}

int mbedtls_x509_crt_parse(mbedtls_x509_crt* chain,
    const unsigned char* buf, size_t buflen)
{
    int ret;

    WOLFSSL_ENTER("mbedtls_x509_crt_parse");

    ret = MbedParseCheck(chain, buf);
    if (ret == 0) {
        /* As in Mbed TLS, only NUL terminated data can be PEM */
        ret = MbedCertParse(chain, buf, buflen,
            buflen > 0 && buf[buflen - 1] == '\0');
    }
    return ret;
}

/* Adds the certificate at the start of buf to chain, copied if copy is set */
static int MbedCertParseDer(mbedtls_x509_crt* chain, const unsigned char* buf,
    size_t buflen, int copy)
{
    mbedtls_x509_crt* crt = chain;
    mbedtls_x509_crt loaded;
    int ret;

    ret = MbedParseCheck(chain, buf);
    if (ret == 0 && (word32)buflen != buflen) {
        ret = MBEDTLS_ERR_X509_BAD_INPUT_DATA;
    }
    if (ret == 0) {
        ret = MbedCertLen(buf, &buflen);
    }
    if (ret == 0) {
        ret = MbedCertLoad(&loaded, buf, buflen, copy);
    }
    if (ret != 0) {
        return ret;
    }

    while (crt->next != NULL) {
        crt = crt->next;
    }

    if (crt->raw.p != NULL) {
        crt->next = (mbedtls_x509_crt*)XMALLOC(sizeof(*crt), NULL,
            DYNAMIC_TYPE_X509);
        if (crt->next == NULL) {
            MbedCertFreeFields(&loaded);
            return MBEDTLS_ERR_X509_ALLOC_FAILED;
        }
        crt = crt->next;
    }

    /* The lists start in the struct and point only forward, so it copies */
    *crt = loaded;
    return 0;
}

int mbedtls_x509_crt_parse_der(mbedtls_x509_crt* chain,
    const unsigned char* buf, size_t buflen)
{
    WOLFSSL_ENTER("mbedtls_x509_crt_parse_der");

    return MbedCertParseDer(chain, buf, buflen, 1);
}

/* As in Mbed TLS, buf must stay valid and unchanged while chain is used */
int mbedtls_x509_crt_parse_der_nocopy(mbedtls_x509_crt* chain,
    const unsigned char* buf, size_t buflen)
{
    WOLFSSL_ENTER("mbedtls_x509_crt_parse_der_nocopy");

    return MbedCertParseDer(chain, buf, buflen, 0);
}

#if defined(MBEDTLS_FS_IO)
int mbedtls_x509_crt_parse_file(mbedtls_x509_crt* chain, const char* path)
{
    unsigned char* buf = NULL;
    size_t len = 0;
    int ret;

    WOLFSSL_ENTER("mbedtls_x509_crt_parse_file");

    ret = MbedParseCheck(chain, path);
    if (ret == 0) {
        ret = wolfPSA_MbedLoadFile(path, &buf, &len);
    }
    if (ret == 0) {
        /* Mbed TLS NUL terminates a file with a PEM header */
        ret = MbedCertParse(chain, buf, len, 1);
    }
    wolfPSA_MbedFreeFile(buf, len);
    return ret;
}

#ifdef WOLFPSA_X509_DIR
/* As in Mbed TLS, a file that does not parse counts as one failure, and an
 * entry that stat() does not find, such as a dangling symlink, is skipped */
static int MbedParseDir(mbedtls_x509_crt* chain, const char* path)
{
    char name[MBEDTLS_X509_MAX_FILE_PATH_LEN];
    struct dirent* entry;
    struct stat st;
    DIR* dir;
    int failed = 0;
    int fileRet;
    int ret = 0;

    dir = opendir(path);
    if (dir == NULL) {
        return MBEDTLS_ERR_X509_FILE_IO_ERROR;
    }

    while (ret == 0) {
        errno = 0;
        entry = readdir(dir);
        if (entry == NULL) {
            /* NULL at the end, and on an error with errno set */
            if (errno != 0) {
                ret = MBEDTLS_ERR_X509_FILE_IO_ERROR;
            }
            break;
        }
        fileRet = XSNPRINTF(name, sizeof(name), "%s/%s", path, entry->d_name);
        if (fileRet < 0 || (size_t)fileRet >= sizeof(name)) {
            ret = MBEDTLS_ERR_X509_BUFFER_TOO_SMALL;
        }
        else if (stat(name, &st) != 0) {
            if (errno != ENOENT) {
                ret = MBEDTLS_ERR_X509_FILE_IO_ERROR;
            }
        }
        else if (S_ISREG(st.st_mode)) {
            fileRet = mbedtls_x509_crt_parse_file(chain, name);
            failed += (fileRet < 0) ? 1 : fileRet;
        }
    }
    (void)closedir(dir);

    return (ret == 0) ? failed : ret;
}
#endif /* WOLFPSA_X509_DIR */

int mbedtls_x509_crt_parse_path(mbedtls_x509_crt* chain, const char* path)
{
    int ret;

    WOLFSSL_ENTER("mbedtls_x509_crt_parse_path");

    ret = MbedParseCheck(chain, path);
    if (ret == 0) {
#ifdef WOLFPSA_X509_DIR
        ret = MbedParseDir(chain, path);
#else
        ret = MBEDTLS_ERR_X509_FILE_IO_ERROR;
#endif /* WOLFPSA_X509_DIR */
    }
    return ret;
}
#endif /* MBEDTLS_FS_IO */

/* AlgorithmIdentifier at *idx: the OID, and the parameters if any */
static int MbedAlgParse(unsigned char* der, word32* idx, word32 end,
    mbedtls_x509_buf* oid, mbedtls_x509_buf* params)
{
    const int err = MBEDTLS_ERR_X509_INVALID_ALG;
    mbedtls_x509_buf item;
    word32 algEnd = 0;
    int ret;

    XMEMSET(params, 0, sizeof(*params));
    ret = MbedDerTag(der, idx, end, ASN_SEQUENCE | ASN_CONSTRUCTED, 0, err,
        &item);
    if (ret == 0) {
        algEnd = *idx + (word32)item.len;
        ret = MbedDerTag(der, idx, algEnd, ASN_OBJECT_ID, 0, err, oid);
    }
    if (ret == 0) {
        *idx += (word32)oid->len;
        if (*idx < algEnd && (MbedDerItem(der, idx, algEnd, params) != 0 ||
                *idx + params->len != algEnd)) {
            ret = err;
        }
        *idx = algEnd;
    }
    return ret;
}

/* Signature at *idx, with no unused bits and at least one byte */
static int MbedSigParse(unsigned char* der, word32* idx, word32 end,
    mbedtls_x509_buf* sig)
{
    const int err = MBEDTLS_ERR_X509_INVALID_SIGNATURE;

    if (MbedDerTag(der, idx, end, ASN_BIT_STRING, 0, err, sig) != 0 ||
            sig->len < 2 || sig->p[0] != 0) {
        return err;
    }
    *idx += (word32)sig->len;
    sig->p++;
    sig->len--;
    return 0;
}

/* Whether the len bytes at a and b differ only in letter case */
static int MbedCaseSame(const byte* a, const byte* b, size_t len)
{
    size_t i;
    int same = 1;

    for (i = 0; same && i < len; i++) {
        /* 0x20 apart, and a letter */
        same = a[i] == b[i] || ((a[i] ^ b[i]) == 0x20 &&
            (a[i] | 0x20) >= 'a' && (a[i] | 0x20) <= 'z');
    }
    return same;
}

/* As Mbed TLS: the same, or UTF8String or PrintableString values that differ
 * only in letter case */
static int MbedValueSame(const mbedtls_x509_buf* a, const mbedtls_x509_buf* b)
{
    static const byte text[] = {
        MBEDTLS_ASN1_UTF8_STRING, MBEDTLS_ASN1_PRINTABLE_STRING
    };
    int same;

    if (a->len != b->len) {
        return 0;
    }
    same = a->tag == b->tag && XMEMCMP(a->p, b->p, a->len) == 0;
    if (!same && MbedByteIn((byte)a->tag, text, sizeof(text)) &&
            MbedByteIn((byte)b->tag, text, sizeof(text))) {
        same = MbedCaseSame(a->p, b->p, a->len);
    }
    return same;
}

/* As Mbed TLS: the same attribute types and values, in the same sets */
static int MbedNameSame(const mbedtls_x509_name* a, const mbedtls_x509_name* b)
{
    for (; a != NULL && b != NULL; a = a->next, b = b->next) {
        if (a->oid.tag != b->oid.tag || a->oid.len != b->oid.len ||
                XMEMCMP(a->oid.p, b->oid.p, a->oid.len) != 0 ||
                !MbedValueSame(&a->val, &b->val) ||
                a->next_merged != b->next_merged) {
            return 0;
        }
    }
    return a == NULL && b == NULL;
}

/* The signature algorithm after the TBS of the certificate or CRL raw, with
 * *idx moved past it */
static int MbedSigAlgParse(const mbedtls_x509_buf* raw,
    const mbedtls_x509_buf* tbs, word32* idx, mbedtls_x509_buf* oid,
    mbedtls_x509_buf* params)
{
    *idx = (word32)(tbs->p + tbs->len - raw->p);
    return MbedAlgParse(raw->p, idx, (word32)raw->len, oid, params);
}

/* Sets *good to whether ca's key signed the certificate or CRL raw */
static int MbedSigned(const mbedtls_x509_buf* raw, const mbedtls_x509_buf* tbs,
    const mbedtls_x509_crt* ca, int* good)
{
    unsigned char* der = raw->p;
    const word32 end = (word32)raw->len;
    word32 idx = 0;
    mbedtls_x509_buf oid;
    mbedtls_x509_buf params;
    mbedtls_x509_buf sig;
    const byte* sigParams = NULL;
    word32 sigParamsSz = 0;
    SignatureCtx sigCtx;
    DecodedCert* cert = NULL;
    int ret;

    /* The algorithm after the TBS, with its parameters' header */
    ret = MbedSigAlgParse(raw, tbs, &idx, &oid, &params);
    if (ret == 0 && params.tag != 0) {
        sigParams = oid.p + oid.len;
        sigParamsSz = (word32)(params.p + params.len - sigParams);
    }
    if (ret == 0) {
        ret = MbedSigParse(der, &idx, end, &sig);
    }
    if (ret == 0) {
        cert = (DecodedCert*)XMALLOC(sizeof(*cert), NULL, DYNAMIC_TYPE_DCERT);
        ret = (cert == NULL) ? MEMORY_E :
            MbedCertDecode(cert, ca->raw.p, (word32)ca->raw.len);
    }
    if (ret == 0) {
        InitSignatureCtx(&sigCtx, NULL, wolfPSA_GetDefaultDevID());
        ret = ConfirmSignature(&sigCtx, tbs->p, (word32)tbs->len,
            cert->publicKey, cert->pubKeySize, cert->keyOID, sig.p,
            (word32)sig.len, wc_oid_sum(oid.p, (int)oid.len), sigParams,
            sigParamsSz, NULL);
    }
    if (cert != NULL) {
        wc_FreeDecodedCert(cert);
        XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
    }
    *good = ret == 0;
    return (ret == WC_NO_ERR_TRACE(MEMORY_E)) ?
        MBEDTLS_ERR_X509_ALLOC_FAILED : 0;
}

/* As Mbed TLS: whether crt may sign others, v1 and v2 only from the CA list */
static int MbedMaySign(const mbedtls_x509_crt* crt, int fromList)
{
    return (fromList && crt->version < 3) || (crt->ca_istrue &&
        mbedtls_x509_crt_check_key_usage(crt,
            MBEDTLS_X509_KU_KEY_CERT_SIGN) == 0);
}

/* As Mbed TLS: BADCERT_EXPIRED and BADCERT_FUTURE */
static uint32_t MbedDateFlags(const mbedtls_x509_crt* crt)
{
    return (mbedtls_x509_time_is_past(&crt->valid_to) ?
        MBEDTLS_X509_BADCERT_EXPIRED : 0) |
        (mbedtls_x509_time_is_future(&crt->valid_from) ?
        MBEDTLS_X509_BADCERT_FUTURE : 0);
}

/* Finds crt's issuer in count certificates of list by name, CA bits and path
 * length, pathCnt below it. From the CA list it needs the key, and in the
 * chain sent the first by name is kept if none signed it. As Mbed TLS, one
 * in date is preferred. Without ncOk, a CA with a critical nameConstraints
 * is skipped, as its constraints are not checked. */
static int MbedIssuerFind(const mbedtls_x509_crt* crt, mbedtls_x509_crt* list,
    const byte* loaded, int count, int fromList, int ncOk, int pathCnt,
    mbedtls_x509_crt** issuer, int* pos, int* good)
{
    int best = -1;
    int rank;
    int sig = 0;
    int i;
    int ret = 0;

    *issuer = NULL;
    *good = 0;
    for (i = 0; ret == 0 && best < 3 && list != NULL && i < count;
            list = list->next, i++) {
        /* max_pathlen is one more than pathLenConstraint, 0 for none */
        if ((loaded != NULL && !loaded[i]) ||
                !MbedNameSame(&crt->issuer, &list->subject) ||
                !MbedMaySign(list, fromList) ||
                (list->name_constrained && !ncOk) ||
                (list->max_pathlen > 0 && list->max_pathlen < 1 + pathCnt)) {
            continue;
        }
        ret = MbedSigned(&crt->raw, &crt->tbs, list, &sig);
        rank = sig * 2 + (MbedDateFlags(list) == 0);
        if ((sig || !fromList) && rank > best) {
            best = rank;
            *issuer = list;
            *pos = i;
            *good = sig;
        }
    }
    return ret;
}

/* As Mbed TLS: whether crt is self-issued and a CA in cas that may be used */
static int MbedLocallyTrusted(const mbedtls_x509_crt* crt,
    const mbedtls_x509_crt* cas, const byte* loaded, int count)
{
    int i;

    if (!MbedNameSame(&crt->issuer, &crt->subject)) {
        return 0;
    }
    for (i = 0; cas != NULL && i < count; cas = cas->next, i++) {
        if ((loaded == NULL || loaded[i]) && cas->raw.len == crt->raw.len &&
                XMEMCMP(cas->raw.p, crt->raw.p, crt->raw.len) == 0) {
            return 1;
        }
    }
    return 0;
}

/* A certificate of a path, its position in the chain, and whether the next
 * one up signed it */
typedef struct {
    mbedtls_x509_crt* crt;
    int at;
    int good;
} MbedPathCert;

/* Finds the path from the first certificate of the chain to a CA of cas, by
 * name and signature, as Mbed TLS does. Each issuer needs the CA bit and,
 * with key usage, keyCertSign, but v1 and v2 issuers in cas need neither.
 * path has room for chainLen, or MBEDTLS_X509_MAX_INTERMEDIATE_CA + 1 if
 * fewer. *ca is NULL for none, and also when the first is self-issued and in
 * cas, with or without the CA bit. *anchored is set for both. */
static int MbedCertPath(const MbedVerifyArgs* args, MbedPathCert* path,
    int* len, mbedtls_x509_crt** ca, int* anchored)
{
    /* wolfSSL checks name constraints in a handshake */
    const int ncOk = args->found != NULL;
    mbedtls_x509_crt* crt = args->chain;
    mbedtls_x509_crt* issuer;
    int at = 0;
    int pos = 0;
    int good = 0;
    int selfCnt = 0;
    int ret = 0;

    *ca = NULL;
    *len = 0;
    *anchored = MbedLocallyTrusted(crt, args->cas, args->loaded,
        args->caCount);
    while (ret == 0 && crt != NULL) {
        path[*len].crt = crt;
        path[*len].at = at;
        path[*len].good = 1;
        (*len)++;
        issuer = NULL;
        if (!*anchored) {
            ret = MbedIssuerFind(crt, args->cas, args->loaded, args->caCount,
                1, ncOk, *len - 1 - selfCnt, ca, &pos, &good);
            *anchored = *ca != NULL;
        }
        if (ret == 0 && !*anchored) {
            ret = MbedIssuerFind(crt, crt->next, NULL, args->chainLen - at - 1,
                0, ncOk, *len - 1 - selfCnt, &issuer, &pos, &good);
            path[*len - 1].good = issuer == NULL || good;
            at += pos + 1;
        }
        /* As Mbed TLS: self-issued intermediates do not count for path
         * length, and at most MBEDTLS_X509_MAX_INTERMEDIATE_CA of the chain */
        if (*len > 1 && MbedNameSame(&crt->issuer, &crt->subject)) {
            selfCnt++;
        }
        if (ret == 0 && issuer != NULL &&
                *len > MBEDTLS_X509_MAX_INTERMEDIATE_CA) {
            ret = MBEDTLS_ERR_X509_FATAL_ERROR;
        }
        crt = issuer;
    }
    return ret;
}

/* id-sigAlgs, the arc of NIST's signature algorithms */
#define MBED_OID_SIG_ALGS "\x60\x86\x48\x01\x65\x03\x04\x03"
/* The OIDs of ML-DSA keys and signatures */
#define MBED_OID_ML_DSA_44 MBED_OID_SIG_ALGS "\x11"
#define MBED_OID_ML_DSA_65 MBED_OID_SIG_ALGS "\x12"
#define MBED_OID_ML_DSA_87 MBED_OID_SIG_ALGS "\x13"

/* Keys and signatures no profile can name, so they pass any: Ed25519, Ed448,
 * HSS/LMS, XMSS and XMSS^MT, and SLH-DSA in MbedOutsideProfile() */
static const struct {
    const byte* oid;
    word32 len;
} mbedOutsideProfile[] = {
    { MBED_OID("\x2B\x65\x70") },
    { MBED_OID("\x2B\x65\x71") },
    { MBED_OID("\x2A\x86\x48\x86\xF7\x0D\x01\x09\x10\x03\x11") },
    { MBED_OID("\x2B\x06\x01\x05\x05\x07\x06\x22") },
    { MBED_OID("\x2B\x06\x01\x05\x05\x07\x06\x23") }
};

/* Whether oid is in mbedOutsideProfile or is SLH-DSA, id-sigAlgs 20 to 31 */
static int MbedOutsideProfile(const mbedtls_x509_buf* oid)
{
    const word32 arc = (word32)sizeof(MBED_OID_SIG_ALGS) - 1;
    size_t i;

    if (oid->len == arc + 1 && XMEMCMP(oid->p, MBED_OID_SIG_ALGS, arc) == 0 &&
            oid->p[arc] >= 20 && oid->p[arc] <= 31) {
        return 1;
    }
    for (i = 0; i < XELEM_CNT(mbedOutsideProfile); i++) {
        if (MbedOidIs(oid, mbedOutsideProfile[i].oid,
                mbedOutsideProfile[i].len)) {
            return 1;
        }
    }
    return 0;
}

/* The hash of each hashAlgorithm OID of RSASSA-PSS parameters */
static const struct {
    const byte* oid;
    word32 len;
    int md;
} mbedPssMds[] = {
    { MBED_OID("\x2B\x0E\x03\x02\x1A"), MBEDTLS_MD_SHA1 },
    { MBED_OID("\x60\x86\x48\x01\x65\x03\x04\x02\x04"), MBEDTLS_MD_SHA224 },
    { MBED_OID("\x60\x86\x48\x01\x65\x03\x04\x02\x01"), MBEDTLS_MD_SHA256 },
    { MBED_OID("\x60\x86\x48\x01\x65\x03\x04\x02\x02"), MBEDTLS_MD_SHA384 },
    { MBED_OID("\x60\x86\x48\x01\x65\x03\x04\x02\x03"), MBEDTLS_MD_SHA512 },
    { MBED_OID("\x60\x86\x48\x01\x65\x03\x04\x02\x07"), MBEDTLS_MD_SHA3_224 },
    { MBED_OID("\x60\x86\x48\x01\x65\x03\x04\x02\x08"), MBEDTLS_MD_SHA3_256 },
    { MBED_OID("\x60\x86\x48\x01\x65\x03\x04\x02\x09"), MBEDTLS_MD_SHA3_384 },
    { MBED_OID("\x60\x86\x48\x01\x65\x03\x04\x02\x0A"), MBEDTLS_MD_SHA3_512 }
};

/* As Mbed TLS: the hash of RSASSA-PSS parameters, SHA-1 if not given */
static int MbedPssMd(const mbedtls_x509_buf* params)
{
    const word32 end = (word32)params->len;
    mbedtls_x509_buf hash;
    mbedtls_x509_buf oid;
    mbedtls_x509_buf hashParams;
    word32 hashEnd;
    word32 idx = 0;
    size_t i;

    if (params->tag != (ASN_SEQUENCE | ASN_CONSTRUCTED)) {
        return MBEDTLS_MD_NONE;
    }
    /* [0] hashAlgorithm */
    if (end == 0 || params->p[0] != (ASN_CONTEXT_SPECIFIC | ASN_CONSTRUCTED)) {
        return MBEDTLS_MD_SHA1;
    }
    if (MbedDerItem(params->p, &idx, end, &hash) != 0) {
        return MBEDTLS_MD_NONE;
    }
    hashEnd = idx + (word32)hash.len;
    if (MbedAlgParse(params->p, &idx, hashEnd, &oid, &hashParams) != 0) {
        return MBEDTLS_MD_NONE;
    }
    for (i = 0; i < XELEM_CNT(mbedPssMds); i++) {
        if (MbedOidIs(&oid, mbedPssMds[i].oid, mbedPssMds[i].len)) {
            return mbedPssMds[i].md;
        }
    }
    return MBEDTLS_MD_NONE;
}

/* As Mbed TLS: the profile's flags, badMd and badPk, for the signature
 * algorithm of the certificate or CRL raw. ML-DSA has no separate hash. */
static uint32_t MbedSigFlags(const mbedtls_x509_crt_profile* profile,
    const mbedtls_x509_buf* raw, const mbedtls_x509_buf* tbs, uint32_t badMd,
    uint32_t badPk)
{
    const MbedSigAlg* alg = NULL;
    mbedtls_x509_buf oid;
    mbedtls_x509_buf params;
    uint32_t flags = 0;
    word32 idx;
    int md;

    if (MbedSigAlgParse(raw, tbs, &idx, &oid, &params) == 0) {
        if (MbedOutsideProfile(&oid)) {
            return 0;
        }
        alg = MbedSigAlgFind(&oid);
    }
    if (alg == NULL) {
        return badMd | badPk;
    }
    md = (alg->pk == MBED_PK_ID_RSASSA_PSS) ? MbedPssMd(&params) : alg->md;
    if (alg->pk != MBED_PK_ID_ML_DSA && (md == MBEDTLS_MD_NONE ||
            (profile->allowed_mds & MBEDTLS_X509_ID_FLAG(md)) == 0)) {
        flags |= badMd;
    }
    if ((profile->allowed_pks & MBEDTLS_X509_ID_FLAG(alg->pk)) == 0) {
        flags |= badPk;
    }
    return flags;
}

/* id-ecPublicKey before X25519 and X448, as MbedKeyAlgFind() takes the first */
static const MbedKeyAlg mbedKeyAlgs[] = {
    { MBED_OID("\x2A\x86\x48\x86\xF7\x0D\x01\x01\x01"), MBED_PK_ID_RSA,
        MBED_KEY_RSA, MBEDTLS_ECP_DP_NONE },
    { MBED_OID("\x2A\x86\x48\x86\xF7\x0D\x01\x01\x0A"), MBED_PK_ID_RSASSA_PSS,
        MBED_KEY_RSA, MBEDTLS_ECP_DP_NONE },
    { MBED_OID("\x2A\x86\x48\xCE\x3D\x02\x01"), MBED_PK_ID_ECKEY,
        MBED_KEY_EC, MBEDTLS_ECP_DP_NONE },
    { MBED_OID("\x2B\x81\x04\x01\x0C"), MBED_PK_ID_ECKEY_DH,
        MBED_KEY_EC, MBEDTLS_ECP_DP_NONE },
    { MBED_OID("\x2B\x65\x6E"), MBED_PK_ID_ECKEY,
        MBED_KEY_EC, MBEDTLS_ECP_DP_CURVE25519 },
    { MBED_OID("\x2B\x65\x6F"), MBED_PK_ID_ECKEY,
        MBED_KEY_EC, MBEDTLS_ECP_DP_CURVE448 },
    { MBED_OID(MBED_OID_ML_DSA_44), MBED_PK_ID_ML_DSA,
        MBED_KEY_ANY, MBEDTLS_ECP_DP_NONE },
    { MBED_OID(MBED_OID_ML_DSA_65), MBED_PK_ID_ML_DSA,
        MBED_KEY_ANY, MBEDTLS_ECP_DP_NONE },
    { MBED_OID(MBED_OID_ML_DSA_87), MBED_PK_ID_ML_DSA,
        MBED_KEY_ANY, MBEDTLS_ECP_DP_NONE }
};

const MbedKeyAlg* MbedKeyAlgFind(const mbedtls_x509_buf* oid, int pk)
{
    size_t i;

    for (i = 0; i < XELEM_CNT(mbedKeyAlgs); i++) {
        if ((oid != NULL) ? MbedOidIs(oid, mbedKeyAlgs[i].oid,
                mbedKeyAlgs[i].len) : mbedKeyAlgs[i].pk == pk) {
            return &mbedKeyAlgs[i];
        }
    }
    return NULL;
}

/* The bits of the modulus of the RSAPublicKey in the BIT STRING at idx, 0 if
 * there is none. pk holds no RSASSA-PSS key. */
static word32 MbedRsaBits(unsigned char* der, word32 idx, word32 end)
{
    const int err = MBEDTLS_ERR_X509_INVALID_FORMAT;
    mbedtls_x509_buf item;
    word32 bits = 0;
    size_t i = 0;
    byte top;

    if (MbedDerTag(der, &idx, end, ASN_BIT_STRING, 0, err, &item) != 0 ||
            item.len == 0 || der[idx++] != 0 ||
            MbedDerTag(der, &idx, end, ASN_SEQUENCE | ASN_CONSTRUCTED, 0, err,
                &item) != 0 ||
            MbedDerTag(der, &idx, end, ASN_INTEGER, 0, err, &item) != 0) {
        return 0;
    }
    for (; i < item.len && item.p[i] == 0; i++) {
    }
    if (i < item.len) {
        bits = (word32)(item.len - i - 1) * 8;
        for (top = item.p[i]; top != 0; top >>= 1) {
            bits++;
        }
    }
    return bits;
}

/* As Mbed TLS: the profile's BAD_PK for the type of crt's key, and BAD_KEY
 * for its size or curve. None for no crt. */
static uint32_t MbedKeyFlags(const mbedtls_x509_crt_profile* profile,
    const mbedtls_x509_crt* crt)
{
    const MbedKeyAlg* alg = NULL;
    mbedtls_x509_buf spki;
    mbedtls_x509_buf oid;
    mbedtls_x509_buf params;
    uint32_t flags = 0;
    word32 idx = 0;
    int group;

    if (crt == NULL) {
        return 0;
    }
    if (MbedDerItem(crt->pk_raw.p, &idx, (word32)crt->pk_raw.len,
            &spki) == 0 && MbedAlgParse(crt->pk_raw.p, &idx,
            (word32)crt->pk_raw.len, &oid, &params) == 0) {
        if (MbedOutsideProfile(&oid)) {
            return 0;
        }
        alg = MbedKeyAlgFind(&oid, 0);
    }
    if (alg == NULL) {
        return MBEDTLS_X509_BADCERT_BAD_PK | MBEDTLS_X509_BADCERT_BAD_KEY;
    }
    if ((profile->allowed_pks & MBEDTLS_X509_ID_FLAG(alg->pk)) == 0) {
        flags |= MBEDTLS_X509_BADCERT_BAD_PK;
    }
    if (alg->check == MBED_KEY_RSA && MbedRsaBits(crt->pk_raw.p, idx,
            (word32)crt->pk_raw.len) < profile->rsa_min_bitlen) {
        flags |= MBEDTLS_X509_BADCERT_BAD_KEY;
    }
    else if (alg->check == MBED_KEY_EC) {
        group = alg->group;
        if (group == MBEDTLS_ECP_DP_NONE && params.tag == ASN_OBJECT_ID) {
            group = MbedEcGroupFind(&params);
        }
        if (group == MBEDTLS_ECP_DP_NONE ||
                (profile->allowed_curves & MBEDTLS_X509_ID_FLAG(group)) == 0) {
            flags |= MBEDTLS_X509_BADCERT_BAD_KEY;
        }
    }
    return flags;
}

#if defined(MBEDTLS_X509_CRL_PARSE_C)
/* Frees what crl owns, but not crl */
static void MbedCrlFreeFields(mbedtls_x509_crl* crl)
{
    mbedtls_x509_crl_entry* cur = crl->entry.next;
    mbedtls_x509_crl_entry* next;

    while (cur != NULL) {
        next = cur->next;
        XFREE(cur, NULL, DYNAMIC_TYPE_X509);
        cur = next;
    }
    MbedNameFree(&crl->issuer);
    XFREE(crl->raw.p, NULL, DYNAMIC_TYPE_CRL);
}

/* The optional version at *idx: 0 for v1, 1 for v2, -1 for any other */
static int MbedCrlVersion(unsigned char* der, word32* idx, word32 end,
    int* version)
{
    mbedtls_x509_buf item;
    size_t i;

    *version = 0;
    if (*idx >= end || der[*idx] != ASN_INTEGER) {
        return 0;
    }
    if (MbedDerItem(der, idx, end, &item) != 0 || item.len == 0 ||
            (item.p[0] & 0x80) != 0) {
        return MBEDTLS_ERR_X509_INVALID_VERSION;
    }
    *idx += (word32)item.len;
    for (i = 0; i + 1 < item.len && item.p[i] == 0; i++) {
    }
    *version = (i + 1 == item.len && item.p[i] <= 1) ? item.p[i] : -1;
    return 0;
}

/* As Mbed TLS: a known algorithm, with parameters only for RSASSA-PSS */
static int MbedCrlSigAlg(const mbedtls_x509_buf* oid,
    const mbedtls_x509_buf* params)
{
    const MbedSigAlg* alg = MbedSigAlgFind(oid);

    if (alg == NULL || (alg->pk != MBED_PK_ID_RSASSA_PSS &&
            ((params->tag != 0 && params->tag != ASN_TAG_NULL) ||
            params->len != 0))) {
        return MBEDTLS_ERR_X509_UNKNOWN_SIG_ALG;
    }
    return 0;
}

/* One revoked certificate, from *idx to end */
static int MbedCrlEntry(unsigned char* der, word32* idx, word32 end,
    mbedtls_x509_crl_entry* entry)
{
    const int err = MBEDTLS_ERR_X509_INVALID_EXTENSIONS;
    mbedtls_x509_buf item;
    word32 start;
    int ret = 0;

    /* As Mbed TLS, also a serial with the tag [2] */
    if (*idx >= end || (der[*idx] != ASN_INTEGER &&
            der[*idx] != (ASN_CONTEXT_SPECIFIC | 2)) ||
            MbedDerItem(der, idx, end, &entry->serial) != 0 ||
            entry->serial.len == 0) {
        ret = MBEDTLS_ERR_X509_INVALID_SERIAL;
    }
    if (ret == 0) {
        *idx += (word32)entry->serial.len;
        ret = MbedTimeAt(der, idx, end, &entry->revocation_date);
    }
    if (ret == 0 && *idx < end) {
        /* As Mbed TLS: p at the tag, len of the content */
        start = *idx;
        ret = MbedDerTag(der, idx, end, ASN_SEQUENCE | ASN_CONSTRUCTED, 1, err,
            &entry->entry_ext);
        entry->entry_ext.p = der + start;
    }
    while (ret == 0 && *idx < end) {
        ret = MbedDerTag(der, idx, end, ASN_SEQUENCE | ASN_CONSTRUCTED, 0, err,
            &item);
        *idx += (word32)item.len;
    }
    return ret;
}

/* revokedCertificates at *idx, if there, into the list at entry */
static int MbedCrlEntries(unsigned char* der, word32* idx, word32 end,
    mbedtls_x509_crl_entry* entry)
{
    mbedtls_x509_buf item;
    word32 listEnd;
    word32 entryEnd;
    int ret;

    if (*idx >= end || der[*idx] != (ASN_SEQUENCE | ASN_CONSTRUCTED)) {
        return 0;
    }
    ret = MbedDerItem(der, idx, end, &item);
    listEnd = *idx + (word32)item.len;
    while (ret == 0 && *idx < listEnd) {
        if (entry->raw.p != NULL) {
            entry->next = (mbedtls_x509_crl_entry*)MbedEntryNew(
                sizeof(*entry));
            entry = entry->next;
        }
        if (entry == NULL) {
            ret = MBEDTLS_ERR_X509_ALLOC_FAILED;
        }
        else {
            ret = MbedDerTag(der, idx, listEnd, ASN_SEQUENCE | ASN_CONSTRUCTED,
                0, MBEDTLS_ERR_X509_INVALID_FORMAT, &entry->raw);
        }
        if (ret == 0) {
            entryEnd = *idx + (word32)entry->raw.len;
            ret = MbedCrlEntry(der, idx, entryEnd, entry);
        }
    }
    return ret;
}

/* crlExtensions at *idx. Mbed TLS reads none, and refuses a critical one. */
static int MbedCrlExtParse(unsigned char* der, word32* idx, word32 end,
    mbedtls_x509_buf* crlExt)
{
    const int err = MBEDTLS_ERR_X509_INVALID_EXTENSIONS;
    mbedtls_x509_buf item;
    word32 extEnd = 0;
    word32 i = 0;
    int critical;
    int ret;

    if (*idx >= end) {
        return 0;
    }
    ret = MbedDerTag(der, idx, end, ASN_CONTEXT_SPECIFIC | ASN_CONSTRUCTED, 0,
        MBEDTLS_ERR_X509_INVALID_FORMAT, crlExt);
    if (ret == 0) {
        i = *idx;
        *idx += (word32)crlExt->len;
        ret = MbedDerTag(der, &i, *idx, ASN_SEQUENCE | ASN_CONSTRUCTED, 1, err,
            &item);
    }
    while (ret == 0 && i < *idx) {
        ret = MbedExtNext(der, &i, *idx, &item, &critical, &extEnd);
        if (ret == 0 && critical) {
            ret = err;
        }
        i = extEnd;
    }
    return ret;
}

/* TBSCertList, from *idx to end */
static int MbedCrlTbs(mbedtls_x509_crl* crl, unsigned char* der, word32* idx,
    word32 end, mbedtls_x509_buf* params)
{
    int version = 0;
    int ret;

    ret = MbedCrlVersion(der, idx, end, &version);
    if (ret == 0) {
        ret = MbedAlgParse(der, idx, end, &crl->sig_oid, params);
    }
    if (ret == 0 && version < 0) {
        ret = MBEDTLS_ERR_X509_UNKNOWN_VERSION;
    }
    if (ret == 0) {
        crl->version = version + 1;
        ret = MbedCrlSigAlg(&crl->sig_oid, params);
    }
    if (ret == 0 && (*idx >= end ||
            der[*idx] != (ASN_SEQUENCE | ASN_CONSTRUCTED))) {
        ret = MBEDTLS_ERR_X509_INVALID_FORMAT;
    }
    if (ret == 0) {
        ret = MbedNameParse(der, idx, end, &crl->issuer_raw, &crl->issuer);
    }
    if (ret == 0 && crl->issuer.oid.p == NULL) {
        ret = MBEDTLS_ERR_X509_INVALID_NAME;
    }
    if (ret == 0) {
        ret = MbedTimeAt(der, idx, end, &crl->this_update);
    }
    if (ret == 0 && *idx < end && (der[*idx] == ASN_UTC_TIME ||
            der[*idx] == ASN_GENERALIZED_TIME)) {
        ret = MbedTimeAt(der, idx, end, &crl->next_update);
    }
    if (ret == 0) {
        ret = MbedCrlEntries(der, idx, end, &crl->entry);
    }
    if (ret == 0 && crl->version == 2) {
        ret = MbedCrlExtParse(der, idx, end, &crl->crl_ext);
    }
    if (ret == 0 && *idx != end) {
        ret = MBEDTLS_ERR_X509_INVALID_FORMAT;
    }
    return ret;
}

/* Whether the algorithm after the TBS is the one in it. Absent and NULL
 * parameters are the same, as Mbed TLS takes either. */
static int MbedCrlSigAlgSame(const mbedtls_x509_crl* crl,
    const mbedtls_x509_buf* params, const mbedtls_x509_buf* params2)
{
    const int tag = (params->tag == ASN_TAG_NULL) ? 0 : params->tag;
    const int tag2 = (params2->tag == ASN_TAG_NULL) ? 0 : params2->tag;

    return crl->sig_oid.len == crl->sig_oid2.len &&
        XMEMCMP(crl->sig_oid.p, crl->sig_oid2.p, crl->sig_oid.len) == 0 &&
        tag == tag2 && params->len == params2->len &&
        (params->len == 0 ||
        XMEMCMP(params->p, params2->p, params->len) == 0);
}

/* Sets the fields of crl from crl->raw, as Mbed TLS parses a CRL */
static int MbedCrlFields(mbedtls_x509_crl* crl)
{
    unsigned char* der = crl->raw.p;
    const word32 end = (word32)crl->raw.len;
    mbedtls_x509_buf item;
    mbedtls_x509_buf params;
    mbedtls_x509_buf params2;
    word32 idx = 0;
    word32 tbsEnd = 0;
    int ret;

    ret = MbedDerTag(der, &idx, end, ASN_SEQUENCE | ASN_CONSTRUCTED, 1,
        MBEDTLS_ERR_X509_INVALID_FORMAT, &item);
    if (ret == 0) {
        crl->tbs.p = der + idx;
        ret = MbedDerTag(der, &idx, end, ASN_SEQUENCE | ASN_CONSTRUCTED, 0,
            MBEDTLS_ERR_X509_INVALID_FORMAT, &item);
    }
    if (ret == 0) {
        tbsEnd = idx + (word32)item.len;
        crl->tbs.len = (size_t)(der + tbsEnd - crl->tbs.p);
        ret = MbedCrlTbs(crl, der, &idx, tbsEnd, &params);
    }
    if (ret == 0) {
        ret = MbedAlgParse(der, &idx, end, &crl->sig_oid2, &params2);
    }
    if (ret == 0 && !MbedCrlSigAlgSame(crl, &params, &params2)) {
        ret = MBEDTLS_ERR_X509_SIG_MISMATCH;
    }
    if (ret == 0) {
        ret = MbedSigParse(der, &idx, end, &crl->sig);
    }
    if (ret == 0 && idx != end) {
        ret = MBEDTLS_ERR_X509_INVALID_FORMAT;
    }
    return ret;
}

/* Sets crl from a copy of the len bytes at buf, leaving it empty on failure */
static int MbedCrlLoad(mbedtls_x509_crl* crl, const unsigned char* buf,
    size_t len)
{
    int ret;

    XMEMSET(crl, 0, sizeof(*crl));
    crl->raw.p = (unsigned char*)XMALLOC(len, NULL, DYNAMIC_TYPE_CRL);
    if (crl->raw.p == NULL) {
        ret = MBEDTLS_ERR_X509_ALLOC_FAILED;
    }
    else {
        XMEMCPY(crl->raw.p, buf, len);
        crl->raw.len = len;
        ret = MbedCrlFields(crl);
    }
    if (ret != 0) {
        MbedCrlFreeFields(crl);
        XMEMSET(crl, 0, sizeof(*crl));
    }
    return ret;
}

void mbedtls_x509_crl_init(mbedtls_x509_crl* crl)
{
    WOLFSSL_ENTER("mbedtls_x509_crl_init");

    if (crl != NULL) {
        XMEMSET(crl, 0, sizeof(*crl));
    }
}

void mbedtls_x509_crl_free(mbedtls_x509_crl* crl)
{
    mbedtls_x509_crl* cur = crl;
    mbedtls_x509_crl* next;

    WOLFSSL_ENTER("mbedtls_x509_crl_free");

    while (cur != NULL) {
        next = cur->next;
        MbedCrlFreeFields(cur);
        if (cur != crl) {
            XFREE(cur, NULL, DYNAMIC_TYPE_X509);
        }
        cur = next;
    }
    if (crl != NULL) {
        XMEMSET(crl, 0, sizeof(*crl));
    }
}

/* Adds the CRL in buf to chain. A failure leaves chain as it was. */
int mbedtls_x509_crl_parse_der(mbedtls_x509_crl* chain,
    const unsigned char* buf, size_t buflen)
{
    mbedtls_x509_crl* crl = chain;
    mbedtls_x509_crl loaded;
    int ret;

    WOLFSSL_ENTER("mbedtls_x509_crl_parse_der");

    ret = MbedParseCheck(chain, buf);
    if (ret == 0 && (word32)buflen != buflen) {
        ret = MBEDTLS_ERR_X509_BAD_INPUT_DATA;
    }
    if (ret == 0 && buflen == 0) {
        ret = MBEDTLS_ERR_X509_INVALID_FORMAT;
    }
    if (ret == 0) {
        ret = MbedCrlLoad(&loaded, buf, buflen);
    }
    if (ret != 0) {
        return ret;
    }

    while (crl->version != 0 && crl->next != NULL) {
        crl = crl->next;
    }
    if (crl->version != 0) {
        crl->next = (mbedtls_x509_crl*)MbedEntryNew(sizeof(*crl));
        if (crl->next == NULL) {
            MbedCrlFreeFields(&loaded);
            return MBEDTLS_ERR_X509_ALLOC_FAILED;
        }
        crl = crl->next;
    }

    /* The lists start in the struct and point only forward, so it copies */
    loaded.next = crl->next;
    *crl = loaded;
    return 0;
}

/* As Mbed TLS: if the first pemLen bytes of buf start with a PEM CRL, all up
 * to their end must be CRL blocks that parse. Else buf is one DER CRL. */
static int MbedCrlParse(mbedtls_x509_crl* chain, const unsigned char* buf,
    size_t buflen, size_t pemLen)
{
    int pem = 0;
    int ret = 0;
#ifdef WOLFSSL_PEM_TO_DER
    const unsigned char* cur = buf;
    DerBuffer* der;

    while (ret == 0 && pemLen > 0) {
        ret = MbedPemNext(&cur, &pemLen, CRL_TYPE, &der);
        if (ret == 0) {
            pem = 1;
            ret = mbedtls_x509_crl_parse_der(chain, der->buffer, der->length);
        }
        else if (pem && ret == WC_NO_ERR_TRACE(ASN_NO_PEM_HEADER)) {
            ret = MBEDTLS_ERR_PEM_NO_HEADER_FOOTER_PRESENT;
        }
        else if (pem || ret == WC_NO_ERR_TRACE(MEMORY_E)) {
            ret = wolfPSA_MbedRet(ret, MBEDTLS_ERR_PEM_INVALID_DATA);
        }
        else {
            pemLen = 0;
            ret = 0;
        }
        wc_FreeDer(&der);
    }
#else
    (void)pemLen;
#endif /* WOLFSSL_PEM_TO_DER */

    if (ret == 0 && !pem) {
        ret = mbedtls_x509_crl_parse_der(chain, buf, buflen);
    }
    return ret;
}

int mbedtls_x509_crl_parse(mbedtls_x509_crl* chain, const unsigned char* buf,
    size_t buflen)
{
    int ret;

    WOLFSSL_ENTER("mbedtls_x509_crl_parse");

    ret = MbedParseCheck(chain, buf);
    if (ret == 0) {
        /* As in Mbed TLS, PEM only when NUL terminated, up to the NUL */
        ret = MbedCrlParse(chain, buf, buflen,
            (buflen > 0 && buf[buflen - 1] == '\0') ? buflen - 1 : 0);
    }
    return ret;
}

#if defined(MBEDTLS_FS_IO)
int mbedtls_x509_crl_parse_file(mbedtls_x509_crl* chain, const char* path)
{
    unsigned char* buf = NULL;
    size_t len = 0;
    int ret;

    WOLFSSL_ENTER("mbedtls_x509_crl_parse_file");

    ret = MbedParseCheck(chain, path);
    if (ret == 0) {
        ret = wolfPSA_MbedLoadFile(path, &buf, &len);
    }
    if (ret == 0) {
        ret = MbedCrlParse(chain, buf, len, len);
    }
    wolfPSA_MbedFreeFile(buf, len);
    return ret;
}
#endif /* MBEDTLS_FS_IO */

int mbedtls_x509_crt_is_revoked(const mbedtls_x509_crt* crt,
    const mbedtls_x509_crl* crl)
{
    const mbedtls_x509_crl_entry* cur;

    WOLFSSL_ENTER("mbedtls_x509_crt_is_revoked");

    if (crt == NULL || crl == NULL) {
        return 0;
    }
    /* As Mbed TLS, whatever the revocation date */
    for (cur = &crl->entry; cur != NULL && cur->serial.len != 0;
            cur = cur->next) {
        if (cur->serial.len == crt->serial.len &&
                XMEMCMP(cur->serial.p, crt->serial.p, crt->serial.len) == 0) {
            return 1;
        }
    }
    return 0;
}

/* Checks crt against the CRLs in the list crl that ca issued, and those
 * against profile, as Mbed TLS does. Adds MBEDTLS_X509_BADCRL_* flags, and
 * MBEDTLS_X509_BADCERT_REVOKED and BAD_KEY, to *flags, none when ca is NULL.
 * Returns 0, or MBEDTLS_ERR_X509_ALLOC_FAILED. */
static int MbedCrlFlags(const mbedtls_x509_crt* crt,
    const mbedtls_x509_crt* ca, const mbedtls_x509_crl* crl,
    const mbedtls_x509_crt_profile* profile, uint32_t* flags)
{
    int good;
    int ret = 0;

    for (; ca != NULL && crl != NULL; crl = crl->next) {
        if (crl->version == 0 || !MbedNameSame(&crl->issuer, &ca->subject)) {
            continue;
        }
        good = mbedtls_x509_crt_check_key_usage(ca,
            MBEDTLS_X509_KU_CRL_SIGN) == 0;
        if (good) {
            *flags |= MbedSigFlags(profile, &crl->raw, &crl->tbs,
                MBEDTLS_X509_BADCRL_BAD_MD, MBEDTLS_X509_BADCRL_BAD_PK) |
                (MbedKeyFlags(profile, ca) & MBEDTLS_X509_BADCERT_BAD_KEY);
            ret = MbedSigned(&crl->raw, &crl->tbs, ca, &good);
        }
        if (ret != 0) {
            break;
        }
        if (!good) {
            *flags |= MBEDTLS_X509_BADCRL_NOT_TRUSTED;
            break;
        }
        if (mbedtls_x509_time_is_past(&crl->next_update)) {
            *flags |= MBEDTLS_X509_BADCRL_EXPIRED;
        }
        if (mbedtls_x509_time_is_future(&crl->this_update)) {
            *flags |= MBEDTLS_X509_BADCRL_FUTURE;
        }
        if (mbedtls_x509_crt_is_revoked(crt, crl)) {
            *flags |= MBEDTLS_X509_BADCERT_REVOKED;
            break;
        }
    }
    return ret;
}
#endif /* MBEDTLS_X509_CRL_PARSE_C */

/* As inet_pton(): whether cn is an IPv4 address, four decimal numbers without
 * leading zeros, and its bytes at dst */
static int MbedIpv4Parse(const char* cn, byte* dst)
{
    int digits;
    int octet;
    int i;

    for (i = 0; i < 4; i++) {
        if (i > 0 && *cn++ != '.') {
            return 0;
        }
        octet = 0;
        for (digits = 0; digits < 3 && cn[digits] >= '0' &&
                cn[digits] <= '9'; digits++) {
            octet = octet * 10 + (cn[digits] - '0');
        }
        if (digits == 0 || (digits > 1 && cn[0] == '0') || octet > 255) {
            return 0;
        }
        dst[i] = (byte)octet;
        cn += digits;
    }
    return *cn == '\0';
}

/* As inet_pton(): whether cn is an IPv6 address, with at most one "::" and
 * perhaps an IPv4 address last, and its bytes at dst */
static int MbedIpv6Parse(const char* cn, byte* dst)
{
    byte addr[16];
    const char* start;
    int gap = -1;
    int len = 0;
    int group;
    int d;

    /* A leading colon only in "::", the second one read as the gap */
    if (*cn == ':' && *++cn != ':') {
        return 0;
    }
    while (*cn != '\0') {
        start = cn;
        group = 0;
        while (cn - start < 4 && (d = HexCharToByte(*cn)) >= 0) {
            group = (group << 4) | d;
            cn++;
        }
        if (*cn == '.' && len <= 12 && MbedIpv4Parse(start, addr + len)) {
            len += 4;
            break;
        }
        if (cn == start && *cn == ':' && gap < 0) {
            gap = len;
            cn++;
            continue;
        }
        if (cn == start || len == 16 || (*cn != ':' && *cn != '\0') ||
                (*cn == ':' && cn[1] == '\0')) {
            return 0;
        }
        addr[len++] = (byte)(group >> 8);
        addr[len++] = (byte)group;
        if (*cn == ':') {
            cn++;
        }
    }
    /* Eight groups without "::", fewer with it */
    if ((gap < 0) != (len == 16)) {
        return 0;
    }
    if (gap >= 0) {
        XMEMMOVE(addr + 16 - (len - gap), addr + gap, (size_t)(len - gap));
        XMEMSET(addr + gap, 0, (size_t)(16 - len));
    }
    XMEMCPY(dst, addr, sizeof(addr));
    return 1;
}

/* As Mbed TLS: an IPv6 address if cn has a colon, else IPv4 */
size_t mbedtls_x509_crt_parse_cn_inet_pton(const char* cn, void* dst)
{
    if (XSTRSTR(cn, ":") != NULL) {
        return MbedIpv6Parse(cn, (byte*)dst) ? 16 : 0;
    }
    return MbedIpv4Parse(cn, (byte*)dst) ? 4 : 0;
}

/* Whether the len bytes at s are letters, digits, bytes of extra and, with
 * high, those from 0x80. Not when len is 0. */
static int MbedCharsIn(const char* s, size_t len, const char* extra, int high)
{
    size_t i;
    int in = len > 0;

    for (i = 0; in && i < len; i++) {
        const byte c = (byte)s[i];

        in = ((c | 0x20) >= 'a' && (c | 0x20) <= 'z') ||
            (c >= '0' && c <= '9') || (high && c >= 0x80) ||
            MbedByteIn(c, (const byte*)extra, XSTRLEN(extra));
    }
    return in;
}

/* As Mbed TLS: whether the DNS name is cn, of len bytes, but for letter
 * case, or "*." and all of cn after its first label */
static int MbedDnsSame(const mbedtls_x509_buf* name, const char* cn,
    size_t len)
{
    const char* dot = XSTRSTR(cn, ".");

    if (name->len == len && MbedCaseSame(name->p, (const byte*)cn, len)) {
        return 1;
    }
    return name->len >= 3 && name->p[0] == '*' && name->p[1] == '.' &&
        dot != NULL && dot != cn && (size_t)(cn + len - dot) == name->len - 1 &&
        MbedCaseSame(name->p + 1, (const byte*)dot, name->len - 1);
}

/* As Mbed TLS: whether a SAN of type matches cn, of len bytes: DNS names by
 * MbedDnsSame(), IP addresses and URIs exactly */
static int MbedSanSame(const mbedtls_x509_sequence* san, int type,
    const char* cn, size_t len)
{
    for (; san != NULL; san = san->next) {
        if ((san->buf.tag & MBEDTLS_ASN1_TAG_VALUE_MASK) != type) {
            continue;
        }
        if ((type == MBEDTLS_X509_SAN_DNS_NAME) ?
                MbedDnsSame(&san->buf, cn, len) :
                (san->buf.len == len && XMEMCMP(san->buf.p, cn, len) == 0)) {
            return 1;
        }
    }
    return 0;
}

/* As Mbed TLS: CN_MISMATCH unless cn, as an IP address, URI or DNS name,
 * matches a SAN of its type or, without SANs, a CN of the subject */
static uint32_t MbedNameFlags(const mbedtls_x509_crt* crt, const char* cn)
{
    uint32_t ip[4];
    const char* colon = XSTRSTR(cn, ":");
    const size_t ipLen = mbedtls_x509_crt_parse_cn_inet_pton(cn, ip);
    const mbedtls_x509_name* name;
    size_t len = XSTRLEN(cn);
    int type = MBEDTLS_X509_SAN_NONE;
    int same = 0;

    if (ipLen != 0) {
        type = MBEDTLS_X509_SAN_IP_ADDRESS;
    }
    else if (colon != NULL && MbedCharsIn(cn, (size_t)(colon - cn), "+-.",
            0)) {
        type = MBEDTLS_X509_SAN_UNIFORM_RESOURCE_IDENTIFIER;
    }
    else if (MbedCharsIn(cn, len, "-.", 0)) {
        type = MBEDTLS_X509_SAN_DNS_NAME;
    }

    if (crt->ext_types & MBEDTLS_X509_EXT_SUBJECT_ALT_NAME) {
        if (type == MBEDTLS_X509_SAN_IP_ADDRESS) {
            cn = (const char*)ip;
            len = ipLen;
        }
        same = MbedSanSame(&crt->subject_alt_names, type, cn, len);
    }
    else if (type == MBEDTLS_X509_SAN_DNS_NAME ||
            type == MBEDTLS_X509_SAN_NONE) {
        for (name = &crt->subject; !same && name != NULL; name = name->next) {
            same = MbedOidIs(&name->oid, MBED_OID(MBEDTLS_OID_AT_CN)) &&
                ((MbedCharsIn(cn, len, "-._", 1) &&
                MbedDnsSame(&name->val, cn, len)) ||
                (name->val.len == len && XMEMCMP(name->val.p, cn, len) == 0));
        }
    }
    return same ? 0 : MBEDTLS_X509_BADCERT_CN_MISMATCH;
}

/* The flags Mbed TLS finds itself for a certificate of the path: dates, the
 * signature and, for the first, the name */
static uint32_t MbedOwnFlags(const MbedVerifyArgs* args,
    const MbedPathCert* cert, int depth)
{
    uint32_t flags = MbedDateFlags(cert->crt);

    if (!cert->good) {
        flags |= MBEDTLS_X509_BADCERT_NOT_TRUSTED;
    }
    if (depth == 0 && args->cn != NULL) {
        flags |= MbedNameFlags(cert->crt, args->cn);
    }
    return flags;
}

int MbedCrtVerify(const MbedVerifyArgs* args, uint32_t* flags)
{
    const uint32_t* found = args->found;
    MbedPathCert* path;
    mbedtls_x509_crt* ca = NULL;
    mbedtls_x509_crt* parent;
    mbedtls_x509_crt* crt;
    uint32_t pathFlags = 0;
    uint32_t crtFlags = 0;
    int anchored = 0;
    int signedAll = 1;
    int untrusted;
    int len = 0;
    int depth;
    int i;
    int ret;

    path = (MbedPathCert*)XMALLOC(min((word32)args->chainLen,
        MBEDTLS_X509_MAX_INTERMEDIATE_CA + 1) * sizeof(*path), NULL,
        DYNAMIC_TYPE_TMP_BUFFER);
    ret = (path == NULL) ? MBEDTLS_ERR_X509_ALLOC_FAILED :
        MbedCertPath(args, path, &len, &ca, &anchored);
    for (i = 0; ret == 0 && i < len; i++) {
        pathFlags |= (found != NULL) ? found[path[i].at] : 0;
        signedAll &= path[i].good;
    }
    /* wolfSSL also trusts CAs kept from earlier handshakes, Mbed TLS does not.
     * Nothing to add if wolfSSL already flagged the path as not trusted. */
    untrusted = (found == NULL) ? !anchored : (!(anchored && signedAll) &&
        (pathFlags & MBEDTLS_X509_BADCERT_NOT_TRUSTED) == 0);
    if (ret == 0 && ca != NULL) {
        crtFlags = MbedDateFlags(ca);
        if (args->f_vrfy != NULL) {
            ret = args->f_vrfy(args->p_vrfy, ca, len, &crtFlags);
        }
    }
    *flags = crtFlags;

    for (depth = len - 1, parent = ca; ret == 0 && depth >= 0; depth--) {
        crt = path[depth].crt;
        crtFlags = (found != NULL) ? found[path[depth].at] :
            MbedOwnFlags(args, &path[depth], depth);
        /* As Mbed TLS: the signature of each one and the key that made it,
         * and the first one's own key */
        crtFlags |= MbedSigFlags(args->profile, &crt->raw, &crt->tbs,
            MBEDTLS_X509_BADCERT_BAD_MD, MBEDTLS_X509_BADCERT_BAD_PK) |
            (MbedKeyFlags(args->profile, parent) &
                MBEDTLS_X509_BADCERT_BAD_KEY);
        if (depth == 0) {
            crtFlags |= MbedKeyFlags(args->profile, crt);
        }
        if (depth == len - 1 && untrusted) {
            crtFlags |= MBEDTLS_X509_BADCERT_NOT_TRUSTED;
        }
#if defined(MBEDTLS_X509_CRL_PARSE_C)
        /* As Mbed TLS: the CRLs of the CA that signed it */
        ret = MbedCrlFlags(crt, parent, args->crls, args->profile,
            &crtFlags);
#endif /* MBEDTLS_X509_CRL_PARSE_C */
        if (ret == 0 && args->f_vrfy != NULL) {
            ret = args->f_vrfy(args->p_vrfy, crt, depth, &crtFlags);
        }
        *flags |= crtFlags;
        parent = crt;
    }
    XFREE(path, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    /* As in Mbed TLS, so it does not read as a failed verify */
    return (ret == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED) ?
        MBEDTLS_ERR_X509_FATAL_ERROR : ret;
}

int mbedtls_x509_crt_verify_with_profile(mbedtls_x509_crt* crt,
    mbedtls_x509_crt* trust_ca, mbedtls_x509_crl* ca_crl,
    const mbedtls_x509_crt_profile* profile, const char* cn, uint32_t* flags,
    int (*f_vrfy)(void*, mbedtls_x509_crt*, int, uint32_t*), void* p_vrfy)
{
    const mbedtls_x509_crt* cur;
    MbedVerifyArgs args;
    int ret = 0;

    WOLFSSL_ENTER("mbedtls_x509_crt_verify_with_profile");

    if (flags == NULL) {
        return MBEDTLS_ERR_X509_BAD_INPUT_DATA;
    }
    XMEMSET(&args, 0, sizeof(args));
    args.chain = crt;
    args.cas = trust_ca;
    args.crls = ca_crl;
    args.profile = profile;
    args.cn = cn;
    args.f_vrfy = f_vrfy;
    args.p_vrfy = p_vrfy;
    for (cur = crt; cur != NULL; cur = cur->next) {
        args.chainLen++;
    }
    for (cur = trust_ca; cur != NULL; cur = cur->next) {
        args.caCount++;
    }
    if (profile == NULL || crt == NULL || crt->raw.p == NULL) {
        ret = MBEDTLS_ERR_X509_BAD_INPUT_DATA;
    }
    if (ret == 0) {
        ret = MbedCrtVerify(&args, flags);
    }
    if (ret != 0) {
        *flags = (uint32_t)-1;
    }
    else if (*flags != 0) {
        ret = MBEDTLS_ERR_X509_CERT_VERIFY_FAILED;
    }
    return ret;
}

int mbedtls_x509_crt_verify(mbedtls_x509_crt* crt,
    mbedtls_x509_crt* trust_ca, mbedtls_x509_crl* ca_crl, const char* cn,
    uint32_t* flags, int (*f_vrfy)(void*, mbedtls_x509_crt*, int, uint32_t*),
    void* p_vrfy)
{
    return mbedtls_x509_crt_verify_with_profile(crt, trust_ca, ca_crl,
        &mbedtls_x509_crt_profile_default, cn, flags, f_vrfy, p_vrfy);
}

/* Moves p and n past what XSNPRINTF wrote, as MBEDTLS_X509_SAFE_SNPRINTF */
static int MbedAdvance(int ret, char** p, size_t* n)
{
    if (ret < 0 || (size_t)ret >= *n) {
        return MBEDTLS_ERR_X509_BUFFER_TOO_SMALL;
    }
    *p += ret;
    *n -= (size_t)ret;
    return 0;
}

/* The attributes Mbed TLS prints by short name */
static const MbedOidName mbedAttrs[] = {
    { MBED_OID(MBEDTLS_OID_AT_CN), "CN" },
    { MBED_OID(MBEDTLS_OID_AT_COUNTRY), "C" },
    { MBED_OID(MBEDTLS_OID_AT_LOCALITY), "L" },
    { MBED_OID(MBEDTLS_OID_AT_STATE), "ST" },
    { MBED_OID(MBEDTLS_OID_AT_ORGANIZATION), "O" },
    { MBED_OID(MBEDTLS_OID_AT_ORG_UNIT), "OU" },
    { MBED_OID(MBEDTLS_OID_PKCS9_EMAIL), "emailAddress" },
    { MBED_OID(MBEDTLS_OID_AT_SERIAL_NUMBER), "serialNumber" },
    { MBED_OID(MBEDTLS_OID_AT_POSTAL_ADDRESS), "postalAddress" },
    { MBED_OID(MBEDTLS_OID_AT_POSTAL_CODE), "postalCode" },
    { MBED_OID(MBEDTLS_OID_AT_SUR_NAME), "SN" },
    { MBED_OID(MBEDTLS_OID_AT_GIVEN_NAME), "GN" },
    { MBED_OID(MBEDTLS_OID_AT_INITIALS), "initials" },
    { MBED_OID(MBEDTLS_OID_AT_GENERATION_QUALIFIER), "generationQualifier" },
    { MBED_OID(MBEDTLS_OID_AT_TITLE), "title" },
    { MBED_OID(MBEDTLS_OID_AT_DN_QUALIFIER), "dnQualifier" },
    { MBED_OID(MBEDTLS_OID_AT_PSEUDONYM), "pseudonym" },
    { MBED_OID(MBEDTLS_OID_UID), "uid" },
    { MBED_OID(MBEDTLS_OID_DOMAIN_COMPONENT), "DC" },
    { MBED_OID(MBEDTLS_OID_AT_UNIQUE_IDENTIFIER), "uniqueIdentifier" }
};

const char* MbedAttrShortName(const mbedtls_x509_buf* oid)
{
    return MBED_OID_FIND(mbedAttrs, oid);
}

/* Appends oid in dotted decimal form. Nothing is appended on error. */
static int MbedOidPrint(char** p, size_t* n, const mbedtls_x509_buf* oid)
{
    char* q = *p;
    size_t m = *n;
    word32 value = 0;
    word32 arc;
    size_t i;
    int first = 1;
    int ret = 0;

    if (oid->len == 0) {
        return MBEDTLS_ERR_ASN1_OUT_OF_DATA;
    }
    for (i = 0; ret == 0 && i < oid->len; i++) {
        if ((value == 0 && oid->p[i] == 0x80) || value > (0xFFFFFFFFU >> 7)) {
            return MBEDTLS_ERR_ASN1_INVALID_DATA;
        }
        value = (value << 7) | (oid->p[i] & 0x7F);
        if ((oid->p[i] & 0x80) != 0) {
            continue;
        }
        if (first) {
            arc = (value < 80) ? value / 40 : 2;
            ret = MbedAdvance(XSNPRINTF(q, m, "%u.%u", arc, value - arc * 40),
                &q, &m);
            first = 0;
        }
        else {
            ret = MbedAdvance(XSNPRINTF(q, m, ".%u", value), &q, &m);
        }
        value = 0;
    }
    /* The last byte has the continuation bit */
    if (ret == 0 && value != 0) {
        ret = MBEDTLS_ERR_ASN1_OUT_OF_DATA;
    }
    if (ret == 0) {
        *p = q;
        *n = m;
    }
    return ret;
}

int mbedtls_oid_get_numeric_string(char* buf, size_t size,
    const mbedtls_asn1_buf* oid)
{
    char* p = buf;
    size_t n = size;
    int ret;

    WOLFSSL_ENTER("mbedtls_oid_get_numeric_string");

    /* As in Mbed TLS, so that the length fits in the return value */
    if (size > INT_MAX) {
        return MBEDTLS_ERR_ASN1_INVALID_LENGTH;
    }
    ret = MbedOidPrint(&p, &n, oid);
    return (ret == 0) ? (int)(size - n) : ret;
}

/* Whether RFC 4514 escapes c anywhere in a value */
static int MbedDnSpecial(byte c)
{
    static const char special[] = ",=+<>;\"\\";

    return MbedByteIn(c, (const byte*)special, sizeof(special) - 1);
}

/* Room for extra characters after j and a NUL, as Mbed TLS checks */
#define MBED_DN_ROOM(j, extra, size) ((j) + (extra) + 1 < (size))

/* "#" and the hex of the DER, or the text escaped as in RFC 4514 */
static int MbedDnValue(char* s, size_t size, const mbedtls_x509_name* name,
    int hex)
{
    static const char hexDigits[] = "0123456789ABCDEF";
    byte hdr[1 + MAX_LENGTH_SZ];
    word32 hdrSz;
    size_t j = 0;
    size_t i;
    byte c;

    if (hex) {
        /* Two characters a byte, so a longer value cannot fit */
        if (name->val.len >= size / 2) {
            return MBEDTLS_ERR_X509_BUFFER_TOO_SMALL;
        }
        hdr[0] = (byte)name->val.tag;
        hdrSz = 1 + SetLength((word32)name->val.len, hdr + 1);
        s[j++] = '#';
        for (i = 0; i < hdrSz + name->val.len; i++) {
            if (!MBED_DN_ROOM(j, 1, size)) {
                return MBEDTLS_ERR_X509_BUFFER_TOO_SMALL;
            }
            c = (i < hdrSz) ? hdr[i] : name->val.p[i - hdrSz];
            s[j++] = hexDigits[c >> 4];
            s[j++] = hexDigits[c & 0x0F];
        }
    }
    for (i = 0; !hex && i < name->val.len; i++) {
        c = name->val.p[i];
        if (!MBED_DN_ROOM(j, 0, size)) {
            return MBEDTLS_ERR_X509_BUFFER_TOO_SMALL;
        }
        if (c == '\0') {
            return MBEDTLS_ERR_X509_INVALID_NAME;
        }
        if (MbedDnSpecial(c) || (i == 0 && (c == '#' || c == ' ')) ||
                (i == name->val.len - 1 && c == ' ')) {
            if (!MBED_DN_ROOM(j, 1, size)) {
                return MBEDTLS_ERR_X509_BUFFER_TOO_SMALL;
            }
            s[j++] = '\\';
            s[j++] = (char)c;
        }
        else if (c < 32 || c >= 127) {
            if (!MBED_DN_ROOM(j, 3, size)) {
                return MBEDTLS_ERR_X509_BUFFER_TOO_SMALL;
            }
            s[j++] = '\\';
            s[j++] = hexDigits[c >> 4];
            s[j++] = hexDigits[c & 0x0F];
        }
        else {
            s[j++] = (char)c;
        }
    }
    s[j] = '\0';
    return 0;
}

int mbedtls_x509_dn_gets(char* buf, size_t size, const mbedtls_x509_name* dn)
{
    char s[MBEDTLS_X509_MAX_DN_NAME_SIZE];
    const mbedtls_x509_name* name;
    const char* shortName;
    char* p = buf;
    size_t n = size;
    int merge = 0;
    int hex;
    int ret = 0;

    if (size > 0) {
        buf[0] = '\0';
    }
    for (name = dn; ret == 0 && name != NULL; name = name->next) {
        if (name->oid.p == NULL) {
            continue;
        }
        if (name != dn) {
            ret = MbedAdvance(XSNPRINTF(p, n, merge ? " + " : ", "), &p, &n);
        }
        hex = name->val.tag != MBEDTLS_ASN1_UTF8_STRING &&
            name->val.tag != MBEDTLS_ASN1_PRINTABLE_STRING &&
            name->val.tag != MBEDTLS_ASN1_IA5_STRING;
        shortName = MbedAttrShortName(&name->oid);
        if (ret == 0 && shortName != NULL) {
            ret = MbedAdvance(XSNPRINTF(p, n, "%s=", shortName), &p, &n);
        }
        else if (ret == 0) {
            ret = MbedOidPrint(&p, &n, &name->oid);
            if (ret == 0) {
                ret = MbedAdvance(XSNPRINTF(p, n, "="), &p, &n);
                hex = 1;
            }
            else if (ret != MBEDTLS_ERR_X509_BUFFER_TOO_SMALL) {
                ret = MbedAdvance(XSNPRINTF(p, n, "\?\?="), &p, &n);
            }
        }
        if (ret == 0) {
            ret = MbedDnValue(s, sizeof(s), name, hex);
        }
        if (ret == 0) {
            ret = MbedAdvance(XSNPRINTF(p, n, "%s", s), &p, &n);
        }
        merge = name->next_merged;
    }
    return (ret == 0) ? (int)(size - n) : ret;
}

int mbedtls_x509_serial_gets(char* buf, size_t size,
    const mbedtls_x509_buf* serial)
{
    /* As Mbed TLS: up to 32 bytes, else the first 28 and "...." */
    size_t shown = (serial->len <= 32) ? serial->len : 28;
    char* p = buf;
    size_t n = size;
    size_t i;
    int ret = 0;

    if (size > 0) {
        buf[0] = '\0';
    }
    for (i = 0; ret == 0 && i < shown; i++) {
        if (i == 0 && shown > 1 && serial->p[0] == 0) {
            continue;
        }
        ret = MbedAdvance(XSNPRINTF(p, n, "%02X%s", serial->p[i],
            (i < shown - 1) ? ":" : ""), &p, &n);
    }
    if (ret == 0 && shown != serial->len) {
        ret = MbedAdvance(XSNPRINTF(p, n, "...."), &p, &n);
    }
    return (ret == 0) ? (int)(size - n) : ret;
}

#ifndef NO_ASN_TIME
/* Negative, 0 or positive as a is before, equal to or after b */
static int MbedTimeCmp(const mbedtls_x509_time* a, const mbedtls_x509_time* b)
{
    int diff = (a->year - b->year) * 10000 + (a->mon - b->mon) * 100 +
        (a->day - b->day);

    if (diff == 0) {
        diff = (a->hour - b->hour) * 10000 + (a->min - b->min) * 100 +
            (a->sec - b->sec);
    }
    return diff;
}

static int MbedTimeNow(mbedtls_x509_time* now)
{
    time_t t = wc_Time(NULL);
    struct tm* tm;
    struct tm* tmpTime = NULL;
#if defined(NEED_TMP_TIME)
    struct tm tmpTimeStorage;
    tmpTime = &tmpTimeStorage;
#endif /* NEED_TMP_TIME */
    (void)tmpTime;

    tm = (t == (time_t)-1) ? NULL : XGMTIME(&t, tmpTime);
    if (tm == NULL) {
        return MBEDTLS_ERR_X509_FATAL_ERROR;
    }
    now->year = tm->tm_year + 1900;
    now->mon = tm->tm_mon + 1;
    now->day = tm->tm_mday;
    now->hour = tm->tm_hour;
    now->min = tm->tm_min;
    now->sec = tm->tm_sec;
    return 0;
}
#endif /* !NO_ASN_TIME */

/* Without a clock, as Mbed TLS without MBEDTLS_HAVE_TIME_DATE: neither */
int mbedtls_x509_time_is_past(const mbedtls_x509_time* to)
{
#ifndef NO_ASN_TIME
    mbedtls_x509_time now;

    return MbedTimeNow(&now) != 0 || MbedTimeCmp(to, &now) < 0;
#else
    (void)to;
    return 0;
#endif /* !NO_ASN_TIME */
}

int mbedtls_x509_time_is_future(const mbedtls_x509_time* from)
{
#ifndef NO_ASN_TIME
    mbedtls_x509_time now;

    return MbedTimeNow(&now) != 0 || MbedTimeCmp(from, &now) > 0;
#else
    (void)from;
    return 0;
#endif /* !NO_ASN_TIME */
}

int mbedtls_x509_crt_get_ca_istrue(const mbedtls_x509_crt* crt)
{
    if ((crt->ext_types & MBEDTLS_X509_EXT_BASIC_CONSTRAINTS) == 0) {
        return MBEDTLS_ERR_X509_INVALID_EXTENSIONS;
    }
    return crt->ca_istrue;
}

/* encipherOnly and decipherOnly may be set only if asked for */
int mbedtls_x509_crt_check_key_usage(const mbedtls_x509_crt* crt,
    unsigned int usage)
{
    const unsigned int may = MBEDTLS_X509_KU_ENCIPHER_ONLY |
        MBEDTLS_X509_KU_DECIPHER_ONLY;

    if ((crt->ext_types & MBEDTLS_X509_EXT_KEY_USAGE) == 0) {
        return 0;
    }
    if ((crt->key_usage & usage & ~may) != (usage & ~may) ||
            (crt->key_usage & may & ~usage) != 0) {
        return MBEDTLS_ERR_X509_BAD_INPUT_DATA;
    }
    return 0;
}

int mbedtls_x509_crt_check_extended_key_usage(const mbedtls_x509_crt* crt,
    const char* usage_oid, size_t usage_len)
{
    const mbedtls_x509_sequence* cur;

    if ((crt->ext_types & MBEDTLS_X509_EXT_EXTENDED_KEY_USAGE) == 0) {
        return 0;
    }
    for (cur = &crt->ext_key_usage; cur != NULL; cur = cur->next) {
        if (MbedOidIs(&cur->buf, (const byte*)usage_oid, (word32)usage_len) ||
                MbedOidIs(&cur->buf,
                    MBED_OID(MBEDTLS_OID_ANY_EXTENDED_KEY_USAGE))) {
            return 0;
        }
    }
    return MBEDTLS_ERR_X509_BAD_INPUT_DATA;
}

/* name is for mbedtls_x509_crt_info only */
#if !defined(MBEDTLS_X509_REMOVE_INFO)
    #define MBED_SIG_ALG(oid, md, pk, name) { MBED_OID(oid), md, pk, name }
#else
    #define MBED_SIG_ALG(oid, md, pk, name) { MBED_OID(oid), md, pk }
#endif /* !MBEDTLS_X509_REMOVE_INFO */

/* The signature algorithms of Mbed TLS 3.6, SHA-3 with RSA and ECDSA, and
 * ML-DSA */
static const MbedSigAlg mbedSigAlgs[] = {
    MBED_SIG_ALG("\x2A\x86\x48\x86\xF7\x0D\x01\x01\x04", MBEDTLS_MD_MD5,
        MBED_PK_ID_RSA, "RSA with MD5"),
    MBED_SIG_ALG("\x2A\x86\x48\x86\xF7\x0D\x01\x01\x05", MBEDTLS_MD_SHA1,
        MBED_PK_ID_RSA, "RSA with SHA1"),
    MBED_SIG_ALG("\x2A\x86\x48\x86\xF7\x0D\x01\x01\x0E", MBEDTLS_MD_SHA224,
        MBED_PK_ID_RSA, "RSA with SHA-224"),
    MBED_SIG_ALG("\x2A\x86\x48\x86\xF7\x0D\x01\x01\x0B", MBEDTLS_MD_SHA256,
        MBED_PK_ID_RSA, "RSA with SHA-256"),
    MBED_SIG_ALG("\x2A\x86\x48\x86\xF7\x0D\x01\x01\x0C", MBEDTLS_MD_SHA384,
        MBED_PK_ID_RSA, "RSA with SHA-384"),
    MBED_SIG_ALG("\x2A\x86\x48\x86\xF7\x0D\x01\x01\x0D", MBEDTLS_MD_SHA512,
        MBED_PK_ID_RSA, "RSA with SHA-512"),
    MBED_SIG_ALG("\x2B\x0E\x03\x02\x1D", MBEDTLS_MD_SHA1,
        MBED_PK_ID_RSA, "RSA with SHA1"),
    MBED_SIG_ALG("\x2A\x86\x48\xCE\x3D\x04\x01", MBEDTLS_MD_SHA1,
        MBED_PK_ID_ECDSA, "ECDSA with SHA1"),
    MBED_SIG_ALG("\x2A\x86\x48\xCE\x3D\x04\x03\x01", MBEDTLS_MD_SHA224,
        MBED_PK_ID_ECDSA, "ECDSA with SHA224"),
    MBED_SIG_ALG("\x2A\x86\x48\xCE\x3D\x04\x03\x02", MBEDTLS_MD_SHA256,
        MBED_PK_ID_ECDSA, "ECDSA with SHA256"),
    MBED_SIG_ALG("\x2A\x86\x48\xCE\x3D\x04\x03\x03", MBEDTLS_MD_SHA384,
        MBED_PK_ID_ECDSA, "ECDSA with SHA384"),
    MBED_SIG_ALG("\x2A\x86\x48\xCE\x3D\x04\x03\x04", MBEDTLS_MD_SHA512,
        MBED_PK_ID_ECDSA, "ECDSA with SHA512"),
    MBED_SIG_ALG("\x2A\x86\x48\x86\xF7\x0D\x01\x01\x0A", MBEDTLS_MD_NONE,
        MBED_PK_ID_RSASSA_PSS, "RSASSA-PSS"),
    MBED_SIG_ALG(MBED_OID_SIG_ALGS "\x0D", MBEDTLS_MD_SHA3_224,
        MBED_PK_ID_RSA, "RSA with SHA3-224"),
    MBED_SIG_ALG(MBED_OID_SIG_ALGS "\x0E", MBEDTLS_MD_SHA3_256,
        MBED_PK_ID_RSA, "RSA with SHA3-256"),
    MBED_SIG_ALG(MBED_OID_SIG_ALGS "\x0F", MBEDTLS_MD_SHA3_384,
        MBED_PK_ID_RSA, "RSA with SHA3-384"),
    MBED_SIG_ALG(MBED_OID_SIG_ALGS "\x10", MBEDTLS_MD_SHA3_512,
        MBED_PK_ID_RSA, "RSA with SHA3-512"),
    MBED_SIG_ALG(MBED_OID_SIG_ALGS "\x09", MBEDTLS_MD_SHA3_224,
        MBED_PK_ID_ECDSA, "ECDSA with SHA3-224"),
    MBED_SIG_ALG(MBED_OID_SIG_ALGS "\x0A", MBEDTLS_MD_SHA3_256,
        MBED_PK_ID_ECDSA, "ECDSA with SHA3-256"),
    MBED_SIG_ALG(MBED_OID_SIG_ALGS "\x0B", MBEDTLS_MD_SHA3_384,
        MBED_PK_ID_ECDSA, "ECDSA with SHA3-384"),
    MBED_SIG_ALG(MBED_OID_SIG_ALGS "\x0C", MBEDTLS_MD_SHA3_512,
        MBED_PK_ID_ECDSA, "ECDSA with SHA3-512"),
    MBED_SIG_ALG(MBED_OID_ML_DSA_44, MBEDTLS_MD_NONE,
        MBED_PK_ID_ML_DSA, "ML-DSA-44"),
    MBED_SIG_ALG(MBED_OID_ML_DSA_65, MBEDTLS_MD_NONE,
        MBED_PK_ID_ML_DSA, "ML-DSA-65"),
    MBED_SIG_ALG(MBED_OID_ML_DSA_87, MBEDTLS_MD_NONE,
        MBED_PK_ID_ML_DSA, "ML-DSA-87")
};

#if !defined(WOLFPSA_MBEDTLS_3)
wc_static_assert(MBED_PK_ID_RSA == MBEDTLS_PK_SIGALG_RSA_PKCS1V15);
wc_static_assert(MBED_PK_ID_ECDSA == MBEDTLS_PK_SIGALG_ECDSA);
wc_static_assert(MBED_PK_ID_RSASSA_PSS == MBEDTLS_PK_SIGALG_RSA_PSS);
#endif /* !WOLFPSA_MBEDTLS_3 */

const MbedSigAlg* MbedSigAlgFind(const mbedtls_x509_buf* oid)
{
    size_t i;

    for (i = 0; oid != NULL && i < XELEM_CNT(mbedSigAlgs); i++) {
        if (MbedOidIs(oid, mbedSigAlgs[i].oid, mbedSigAlgs[i].len)) {
            return &mbedSigAlgs[i];
        }
    }
    return NULL;
}

#if !defined(MBEDTLS_X509_REMOVE_INFO)
static const MbedOidName mbedExtKeyUsages[] = {
    { MBED_OID(MBEDTLS_OID_SERVER_AUTH), "TLS Web Server Authentication" },
    { MBED_OID(MBEDTLS_OID_CLIENT_AUTH), "TLS Web Client Authentication" },
    { MBED_OID(MBEDTLS_OID_CODE_SIGNING), "Code Signing" },
    { MBED_OID(MBEDTLS_OID_EMAIL_PROTECTION), "E-mail Protection" },
    { MBED_OID(MBEDTLS_OID_TIME_STAMPING), "Time Stamping" },
    { MBED_OID(MBEDTLS_OID_OCSP_SIGNING), "OCSP Signing" },
    { MBED_OID(MBEDTLS_OID_WISUN_FAN),
        "Wi-SUN Alliance Field Area Network (FAN)" }
};

static const MbedOidName mbedPolicies[] = {
    { MBED_OID(MBEDTLS_OID_ANY_POLICY), "Any Policy" }
};

typedef struct {
    word32 flag;
    const char* name;
} MbedFlagName;

static const MbedFlagName mbedCertTypes[] = {
    { MBEDTLS_X509_NS_CERT_TYPE_SSL_CLIENT, "SSL Client" },
    { MBEDTLS_X509_NS_CERT_TYPE_SSL_SERVER, "SSL Server" },
    { MBEDTLS_X509_NS_CERT_TYPE_EMAIL, "Email" },
    { MBEDTLS_X509_NS_CERT_TYPE_OBJECT_SIGNING, "Object Signing" },
    { MBEDTLS_X509_NS_CERT_TYPE_RESERVED, "Reserved" },
    { MBEDTLS_X509_NS_CERT_TYPE_SSL_CA, "SSL CA" },
    { MBEDTLS_X509_NS_CERT_TYPE_EMAIL_CA, "Email CA" },
    { MBEDTLS_X509_NS_CERT_TYPE_OBJECT_SIGNING_CA, "Object Signing CA" }
};

static const MbedFlagName mbedKeyUsages[] = {
    { MBEDTLS_X509_KU_DIGITAL_SIGNATURE, "Digital Signature" },
    { MBEDTLS_X509_KU_NON_REPUDIATION, "Non Repudiation" },
    { MBEDTLS_X509_KU_KEY_ENCIPHERMENT, "Key Encipherment" },
    { MBEDTLS_X509_KU_DATA_ENCIPHERMENT, "Data Encipherment" },
    { MBEDTLS_X509_KU_KEY_AGREEMENT, "Key Agreement" },
    { MBEDTLS_X509_KU_KEY_CERT_SIGN, "Key Cert Sign" },
    { MBEDTLS_X509_KU_CRL_SIGN, "CRL Sign" },
    { MBEDTLS_X509_KU_ENCIPHER_ONLY, "Encipher Only" },
    { MBEDTLS_X509_KU_DECIPHER_ONLY, "Decipher Only" }
};

#define X509_CRT_ERROR_INFO(code, name, text) { (code), (text) },
static const MbedFlagName mbedVerifyInfo[] = {
    MBEDTLS_X509_CRT_ERROR_INFO_LIST
};
#undef X509_CRT_ERROR_INFO

/* The names of the flags set, comma separated */
static int MbedInfoFlags(char** p, size_t* n, word32 flags,
    const MbedFlagName* names, size_t count)
{
    const char* sep = "";
    size_t i;
    int ret = 0;

    for (i = 0; ret == 0 && i < count; i++) {
        if ((flags & names[i].flag) != 0) {
            ret = MbedAdvance(XSNPRINTF(*p, *n, "%s%s", sep, names[i].name),
                p, n);
            sep = ", ";
        }
    }
    return ret;
}

/* The names of the OIDs in seq, comma separated, "???" when unknown */
static int MbedInfoOids(char** p, size_t* n, const mbedtls_x509_sequence* seq,
    const MbedOidName* names, size_t count)
{
    const char* sep = "";
    const char* name;
    int ret = 0;

    for (; ret == 0 && seq != NULL; seq = seq->next) {
        name = MbedOidFind(names, count, &seq->buf);
        ret = MbedAdvance(XSNPRINTF(*p, *n, "%s%s", sep,
            (name != NULL) ? name : "???"), p, n);
        sep = ", ";
    }
    return ret;
}

static int MbedInfoHwModuleName(char** p, size_t* n, const char* prefix,
    const mbedtls_x509_buf* hwType, const mbedtls_x509_buf* hwSerial)
{
    size_t i;
    int ret;

    ret = MbedAdvance(XSNPRINTF(*p, *n, "\n%s        hardware module name :"
        "\n%s            hardware type          : ", prefix, prefix), p, n);
    if (ret == 0 && MbedOidPrint(p, n, hwType) != 0) {
        ret = MBEDTLS_ERR_X509_BUFFER_TOO_SMALL;
    }
    if (ret == 0) {
        ret = MbedAdvance(XSNPRINTF(*p, *n,
            "\n%s            hardware serial number : ", prefix), p, n);
    }
    for (i = 0; ret == 0 && i < hwSerial->len; i++) {
        ret = MbedAdvance(XSNPRINTF(*p, *n, "%02X",
            (unsigned int)hwSerial->p[i]), p, n);
    }
    return ret;
}

/* IPv4 in dotted decimal, IPv6 as eight hex groups without leading zeros */
static int MbedInfoIp(char** p, size_t* n, const mbedtls_x509_buf* ip)
{
    size_t i;
    int ret = 0;

    for (i = 0; ret == 0 && i < ip->len; i++) {
        if (ip->len == 4) {
            ret = MbedAdvance(XSNPRINTF(*p, *n, "%s%u", (i > 0) ? "." : "",
                (unsigned int)ip->p[i]), p, n);
        }
        else if (i % 2 == 0) {
            ret = MbedAdvance(XSNPRINTF(*p, *n, "%s%X", (i > 0) ? ":" : "",
                ((unsigned int)ip->p[i] << 8) | ip->p[i + 1]), p, n);
        }
    }
    return ret;
}

/* The names Mbed TLS prints, by GeneralName tag */
static const char* const mbedSanNames[] = {
    "otherName", "rfc822Name", "dNSName", NULL, "directoryName", NULL,
    "uniformResourceIdentifier", "iPAddress"
};

/* One subject alternative name, as Mbed TLS prints it */
static int MbedInfoSan(char** p, size_t* n, const char* prefix,
    const mbedtls_x509_buf* san)
{
    mbedtls_x509_buf hwType;
    mbedtls_x509_buf hwSerial;
    mbedtls_x509_name name;
    int type = MbedSanType(san);
    int ret;

    ret = MbedSanParse(san, &hwType, &hwSerial, &name);
    if (ret == MBEDTLS_ERR_X509_FEATURE_UNAVAILABLE) {
        ret = MbedAdvance(XSNPRINTF(*p, *n, "\n%s    <unsupported>", prefix),
            p, n);
    }
    else if (ret != 0 && ret != MBEDTLS_ERR_X509_ALLOC_FAILED) {
        ret = MbedAdvance(XSNPRINTF(*p, *n, "\n%s    <malformed>", prefix),
            p, n);
    }
    else if (ret == 0) {
        ret = MbedAdvance(XSNPRINTF(*p, *n, "\n%s    %s :%s", prefix,
            mbedSanNames[type],
            (type == MBEDTLS_X509_SAN_OTHER_NAME) ? "" : " "), p, n);
        if (ret == 0 && type == MBEDTLS_X509_SAN_OTHER_NAME) {
            ret = MbedInfoHwModuleName(p, n, prefix, &hwType, &hwSerial);
        }
        else if (ret == 0 && type == MBEDTLS_X509_SAN_IP_ADDRESS) {
            ret = MbedInfoIp(p, n, san);
        }
        else if (ret == 0 && type == MBEDTLS_X509_SAN_DIRECTORY_NAME) {
            /* As Mbed TLS, an error from mbedtls_x509_dn_gets() as is */
            ret = mbedtls_x509_dn_gets(*p, *n, &name);
            if (ret >= 0) {
                ret = MbedAdvance(ret, p, n);
            }
        }
        else if (ret == 0 && san->len >= *n) {
            ret = MBEDTLS_ERR_X509_BUFFER_TOO_SMALL;
        }
        else if (ret == 0) {
            /* The bytes as they are, as Mbed TLS */
            XMEMCPY(*p, san->p, san->len);
            *p += san->len;
            *n -= san->len;
        }
    }
    MbedNameFree(&name);
    return ret;
}

/* As Mbed TLS's mbedtls_x509_pk_type_as_string() */
static const char* MbedPkTypeName(const mbedtls_pk_context* pk)
{
    switch (pk->type) {
        case PK_TYPE_RSA:
        case PK_TYPE_RSA_PUBLIC:
            return "RSA";
        case PK_TYPE_ECC:
        case PK_TYPE_ECC_PUBLIC:
        case PK_TYPE_MONTGOMERY_PUBLIC:
            return "EC";
        case PK_TYPE_MLDSA:
        case PK_TYPE_MLDSA_PUBLIC:
            return "ML-DSA";
        default:
            return "NONE";
    }
}

static int MbedInfoDate(char** p, size_t* n, const mbedtls_x509_time* t)
{
    return MbedAdvance(XSNPRINTF(*p, *n, "%04d-%02d-%02d %02d:%02d:%02d",
        t->year, t->mon, t->day, t->hour, t->min, t->sec), p, n);
}

static int MbedInfoTime(char** p, size_t* n, const char* prefix,
    const char* label, const mbedtls_x509_time* t)
{
    int ret;

    ret = MbedAdvance(XSNPRINTF(*p, *n, "\n%s%s: ", prefix, label), p, n);
    return (ret == 0) ? MbedInfoDate(p, n, t) : ret;
}

/* Mbed TLS pads the key size label to this width */
#define MBED_INFO_KEY_WIDTH 18

static int MbedInfoCert(char** p, size_t* n, const char* prefix,
    const mbedtls_x509_crt* crt)
{
    const MbedSigAlg* sigAlg = MbedSigAlgFind(&crt->sig_oid);
    const mbedtls_x509_sequence* san;
    char keySize[MBED_INFO_KEY_WIDTH];
    int ret;

    ret = MbedAdvance(XSNPRINTF(*p, *n, "%scert. version     : %d\n"
        "%sserial number     : ", prefix, crt->version, prefix), p, n);
    if (ret == 0) {
        ret = MbedAdvance(mbedtls_x509_serial_gets(*p, *n, &crt->serial), p,
            n);
    }
    if (ret == 0) {
        ret = MbedAdvance(XSNPRINTF(*p, *n, "\n%sissuer name       : ",
            prefix), p, n);
    }
    if (ret == 0) {
        ret = MbedAdvance(mbedtls_x509_dn_gets(*p, *n, &crt->issuer), p, n);
    }
    if (ret == 0) {
        ret = MbedAdvance(XSNPRINTF(*p, *n, "\n%ssubject name      : ",
            prefix), p, n);
    }
    if (ret == 0) {
        ret = MbedAdvance(mbedtls_x509_dn_gets(*p, *n, &crt->subject), p, n);
    }
    if (ret == 0) {
        ret = MbedInfoTime(p, n, prefix, "issued  on        ",
            &crt->valid_from);
    }
    if (ret == 0) {
        ret = MbedInfoTime(p, n, prefix, "expires on        ",
            &crt->valid_to);
    }
    if (ret == 0) {
        (void)XSNPRINTF(keySize, sizeof(keySize), "%s key size",
            MbedPkTypeName(&crt->pk));
        ret = MbedAdvance(XSNPRINTF(*p, *n, "\n%ssigned using      : %s"
            "\n%s%-*s: %d bits", prefix,
            (sigAlg != NULL) ? sigAlg->name : "???",
            prefix, MBED_INFO_KEY_WIDTH, keySize,
            (int)mbedtls_pk_get_bitlen(&crt->pk)), p, n);
    }
    if (ret == 0 && (crt->ext_types & MBEDTLS_X509_EXT_BASIC_CONSTRAINTS)) {
        ret = MbedAdvance(XSNPRINTF(*p, *n, "\n%sbasic constraints : CA=%s",
            prefix, crt->ca_istrue ? "true" : "false"), p, n);
        if (ret == 0 && crt->max_pathlen > 0) {
            ret = MbedAdvance(XSNPRINTF(*p, *n, ", max_pathlen=%d",
                crt->max_pathlen - 1), p, n);
        }
    }
    if (ret == 0 && (crt->ext_types & MBEDTLS_X509_EXT_SUBJECT_ALT_NAME)) {
        ret = MbedAdvance(XSNPRINTF(*p, *n, "\n%ssubject alt name  :",
            prefix), p, n);
        for (san = &crt->subject_alt_names; ret == 0 && san != NULL;
                san = san->next) {
            ret = MbedInfoSan(p, n, prefix, &san->buf);
        }
    }
    if (ret == 0 && (crt->ext_types & MBEDTLS_X509_EXT_NS_CERT_TYPE)) {
        ret = MbedAdvance(XSNPRINTF(*p, *n, "\n%scert. type        : ",
            prefix), p, n);
        if (ret == 0) {
            ret = MbedInfoFlags(p, n, crt->ns_cert_type, mbedCertTypes,
                XELEM_CNT(mbedCertTypes));
        }
    }
    if (ret == 0 && (crt->ext_types & MBEDTLS_X509_EXT_KEY_USAGE)) {
        ret = MbedAdvance(XSNPRINTF(*p, *n, "\n%skey usage         : ",
            prefix), p, n);
        if (ret == 0) {
            ret = MbedInfoFlags(p, n, crt->key_usage, mbedKeyUsages,
                XELEM_CNT(mbedKeyUsages));
        }
    }
    if (ret == 0 && (crt->ext_types & MBEDTLS_X509_EXT_EXTENDED_KEY_USAGE)) {
        ret = MbedAdvance(XSNPRINTF(*p, *n, "\n%sext key usage     : ",
            prefix), p, n);
        if (ret == 0) {
            ret = MbedInfoOids(p, n, &crt->ext_key_usage, mbedExtKeyUsages,
                XELEM_CNT(mbedExtKeyUsages));
        }
    }
    if (ret == 0 &&
            (crt->ext_types & MBEDTLS_X509_EXT_CERTIFICATE_POLICIES)) {
        ret = MbedAdvance(XSNPRINTF(*p, *n, "\n%scertificate policies : ",
            prefix), p, n);
        if (ret == 0) {
            ret = MbedInfoOids(p, n, &crt->certificate_policies,
                mbedPolicies, XELEM_CNT(mbedPolicies));
        }
    }
    if (ret == 0) {
        ret = MbedAdvance(XSNPRINTF(*p, *n, "\n"), p, n);
    }
    return ret;
}

int mbedtls_x509_crt_info(char* buf, size_t size, const char* prefix,
    const mbedtls_x509_crt* crt)
{
    char* p = buf;
    size_t n = size;
    int ret;

    if (crt == NULL) {
        ret = MbedAdvance(XSNPRINTF(p, n, "\nCertificate is uninitialised!\n"),
            &p, &n);
    }
    else {
        ret = MbedInfoCert(&p, &n, prefix, crt);
    }
    return (ret == 0) ? (int)(size - n) : ret;
}

int mbedtls_x509_crt_verify_info(char* buf, size_t size, const char* prefix,
    uint32_t flags)
{
    char* p = buf;
    size_t n = size;
    size_t i;
    int ret = 0;

    if (size > 0) {
        buf[0] = '\0';
    }
    for (i = 0; ret == 0 && i < XELEM_CNT(mbedVerifyInfo); i++) {
        if ((flags & mbedVerifyInfo[i].flag) != 0) {
            ret = MbedAdvance(XSNPRINTF(p, n, "%s%s\n", prefix,
                mbedVerifyInfo[i].name), &p, &n);
            flags &= ~(uint32_t)mbedVerifyInfo[i].flag;
        }
    }
    if (ret == 0 && flags != 0) {
        ret = MbedAdvance(XSNPRINTF(p, n,
            "%sUnknown reason (this should not happen)\n", prefix), &p, &n);
    }
    return (ret == 0) ? (int)(size - n) : ret;
}

#if defined(MBEDTLS_X509_CRL_PARSE_C)
static int MbedInfoCrl(char** p, size_t* n, const char* prefix,
    const mbedtls_x509_crl* crl)
{
    const MbedSigAlg* sigAlg = MbedSigAlgFind(&crl->sig_oid);
    const mbedtls_x509_crl_entry* entry;
    int ret;

    ret = MbedAdvance(XSNPRINTF(*p, *n, "%sCRL version   : %d\n"
        "%sissuer name   : ", prefix, crl->version, prefix), p, n);
    if (ret == 0) {
        ret = MbedAdvance(mbedtls_x509_dn_gets(*p, *n, &crl->issuer), p, n);
    }
    if (ret == 0) {
        ret = MbedInfoTime(p, n, prefix, "this update   ", &crl->this_update);
    }
    if (ret == 0) {
        ret = MbedInfoTime(p, n, prefix, "next update   ", &crl->next_update);
    }
    if (ret == 0) {
        ret = MbedAdvance(XSNPRINTF(*p, *n, "\n%sRevoked certificates:",
            prefix), p, n);
    }
    for (entry = &crl->entry; ret == 0 && entry != NULL &&
            entry->raw.len != 0; entry = entry->next) {
        ret = MbedAdvance(XSNPRINTF(*p, *n, "\n%sserial number: ", prefix),
            p, n);
        if (ret == 0) {
            ret = MbedAdvance(mbedtls_x509_serial_gets(*p, *n, &entry->serial),
                p, n);
        }
        if (ret == 0) {
            ret = MbedAdvance(XSNPRINTF(*p, *n, " revocation date: "), p, n);
        }
        if (ret == 0) {
            ret = MbedInfoDate(p, n, &entry->revocation_date);
        }
    }
    if (ret == 0) {
        ret = MbedAdvance(XSNPRINTF(*p, *n, "\n%ssigned using  : %s\n", prefix,
            (sigAlg != NULL) ? sigAlg->name : "???"), p, n);
    }
    return ret;
}

int mbedtls_x509_crl_info(char* buf, size_t size, const char* prefix,
    const mbedtls_x509_crl* crl)
{
    char* p = buf;
    size_t n = size;
    int ret;

    if (crl == NULL) {
        ret = MBEDTLS_ERR_X509_BAD_INPUT_DATA;
    }
    else {
        ret = MbedInfoCrl(&p, &n, prefix, crl);
    }
    return (ret == 0) ? (int)(size - n) : ret;
}
#endif /* MBEDTLS_X509_CRL_PARSE_C */
#endif /* !MBEDTLS_X509_REMOVE_INFO */

#endif /* MBEDTLS_X509_CRT_PARSE_C */

#endif /* WOLFSSL_PSA_ENGINE && WOLFPSA_MBEDTLS_COMPAT */
