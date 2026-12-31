/* psa_tf_psa.c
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

/* TF-PSA-Crypto functions outside the PSA Crypto API. */

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif /* HAVE_CONFIG_H */

#include "psa_config.h"

#if defined(WOLFSSL_PSA_ENGINE)

#include <limits.h>
#include <stdint.h>

#include <psa/crypto.h>
#include <mbedtls/base64.h>
#include <mbedtls/constant_time.h>
#include <mbedtls/md.h>
#include <mbedtls/pk.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/psa_util.h>
#include <mbedtls/threading.h>
#include <wolfssl/wolfcrypt/memory.h>
#include <wolfssl/wolfcrypt/misc.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/coding.h>
#include <wolfssl/wolfcrypt/rsa.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/curve25519.h>
#include <wolfssl/wolfcrypt/curve448.h>
#ifdef WOLFSSL_HAVE_MLDSA
    #include <wolfssl/wolfcrypt/wc_mldsa.h>
    #include "psa_pqc_internal.h"
#endif /* WOLFSSL_HAVE_MLDSA */
#include <wolfpsa/psa_engine.h>
#include "psa_lock.h"
#include "psa_tf_psa_internal.h"
#ifndef NO_INLINE
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

/* The 4.x functions, also in a library built with WOLFPSA_MBEDTLS_3 */
#undef mbedtls_pk_check_pair
#undef mbedtls_pk_parse_key
#undef mbedtls_pk_parse_keyfile

/* The generated crypto config must match the build's NO_FILESYSTEM */
#if defined(MBEDTLS_FS_IO) == defined(NO_FILESYSTEM)
    #error "MBEDTLS_FS_IO must be defined exactly when NO_FILESYSTEM is not"
#endif /* defined(MBEDTLS_FS_IO) == defined(NO_FILESYSTEM) */

#if defined(MBEDTLS_BASE64_C) == defined(NO_CODING)
    #error "MBEDTLS_BASE64_C must be defined exactly when NO_CODING is not"
#endif /* defined(MBEDTLS_BASE64_C) == defined(NO_CODING) */

#if defined(MBEDTLS_PKCS5_C) != \
        (defined(HAVE_PKCS8) && !defined(NO_PWDBASED))
    #error "MBEDTLS_PKCS5_C must match HAVE_PKCS8 && !NO_PWDBASED"
#endif /* MBEDTLS_PKCS5_C != (HAVE_PKCS8 && !NO_PWDBASED) */

/* MBEDTLS_THREADING_C promises a key store safe to use from any thread */
#if defined(MBEDTLS_THREADING_C) && \
        (!defined(WOLFPSA_THREAD_SAFE) || defined(SINGLE_THREADED))
    #error "MBEDTLS_THREADING_C needs WOLFPSA_THREAD_SAFE, not SINGLE_THREADED"
#endif /* MBEDTLS_THREADING_C && (!WOLFPSA_THREAD_SAFE || SINGLE_THREADED) */

void mbedtls_psa_crypto_free(void)
{
#ifdef MBEDTLS_SSL_TLS_C
    /* Before the cleanup, which can change the allocator */
    wolfPSA_MbedSuitesFree();
#endif /* MBEDTLS_SSL_TLS_C */
    wolfPSA_CryptoCleanup();
}

void mbedtls_platform_zeroize(void *buf, size_t len)
{
    if (buf != NULL && len > 0) {
        wc_ForceZero(buf, len);
    }
}

int mbedtls_ct_memcmp(const void* a, const void* b, size_t n)
{
    const byte* x = (const byte*)a;
    const byte* y = (const byte*)b;
    int diff = 0;
    int len;

    /* ConstantCompare() takes an int length */
    for (; n > 0; n -= (size_t)len) {
        len = (n > INT_MAX) ? INT_MAX : (int)n;
        diff |= ConstantCompare(x, y, len);
        x += len;
        y += len;
    }
    return diff;
}

void mbedtls_pk_init(mbedtls_pk_context* ctx)
{
    if (ctx != NULL) {
        XMEMSET(ctx, 0, sizeof(*ctx));
    }
}

void mbedtls_pk_free(mbedtls_pk_context* ctx)
{
    if (ctx != NULL) {
        mbedtls_platform_zeroize(ctx->der, ctx->der_len);
        XFREE(ctx->der, NULL, DYNAMIC_TYPE_PRIVATE_KEY);
        XFREE(ctx->pub, NULL, DYNAMIC_TYPE_PUBLIC_KEY);
        XMEMSET(ctx, 0, sizeof(*ctx));
    }
}

size_t mbedtls_pk_get_bitlen(const mbedtls_pk_context* ctx)
{
    return (ctx == NULL) ? 0 : ctx->bits;
}

psa_key_type_t mbedtls_pk_get_key_type(const mbedtls_pk_context* ctx)
{
    return (ctx == NULL) ? PSA_KEY_TYPE_NONE : ctx->psa_type;
}

/* A context from mbedtls_pk_setup() has a type but no key yet */
static int PkHasKey(const mbedtls_pk_context* ctx)
{
    return ctx != NULL && (ctx->der != NULL || ctx->pub != NULL);
}

int wolfPSA_MbedRet(int wcRet, int err)
{
    if (wcRet == 0) {
        return 0;
    }
    if (wcRet == WC_NO_ERR_TRACE(RNG_FAILURE_E)) {
        return PSA_ERROR_INSUFFICIENT_ENTROPY;
    }
    return (wcRet == WC_NO_ERR_TRACE(MEMORY_E)) ?
        PSA_ERROR_INSUFFICIENT_MEMORY : err;
}

#ifndef NO_ASN
#if defined(WOLFSSL_HAVE_MLDSA) && !defined(WOLFSSL_MLDSA_NO_ASN1)
    #define PK_MLDSA
#endif /* WOLFSSL_HAVE_MLDSA && !WOLFSSL_MLDSA_NO_ASN1 */

/* A decoded key must fill the buffer */
static int PkDecodeRet(int wcRet, word32 idx, word32 len)
{
    if (wcRet == 0 && idx != len) {
        return MBEDTLS_ERR_PK_KEY_INVALID_FORMAT;
    }
    return wolfPSA_MbedRet(wcRet, MBEDTLS_ERR_PK_KEY_INVALID_FORMAT);
}

/* ctx's private key, or with pub its public key */
static const byte* PkDer(const mbedtls_pk_context* ctx, int pub, word32* len)
{
    *len = (word32)(pub ? ctx->pub_len : ctx->der_len);
    return pub ? ctx->pub : ctx->der;
}

#ifndef NO_RSA
/* A SubjectPublicKeyInfo of id-RSASSA-PSS, which Mbed TLS does not parse */
static int PkRsaIsPss(const byte* der, word32 len)
{
    word32 idx = 0;
    word32 oid = 0;
    int seqLen;

    return GetSequence(der, &idx, &seqLen, len) >= 0 &&
        GetSequence(der, &idx, &seqLen, len) >= 0 &&
        GetObjectId(der, &idx, &oid, oidKeyType, len) == 0 &&
        oid == RSAPSSk;
}

#if defined(WOLFSSL_KEY_TO_DER) || defined(WOLFSSL_CERT_GEN)
/* Replaces pub, which can be PKCS #1, with the key's SubjectPublicKeyInfo */
static int PkRsaSetSpki(mbedtls_pk_context* ctx, RsaKey* rsa)
{
    unsigned char* spki;
    int len;
    int ret;

    len = wc_RsaKeyToPublicDer(rsa, NULL, 0);
    if (len < 0) {
        return wolfPSA_MbedRet(len, MBEDTLS_ERR_PK_KEY_INVALID_FORMAT);
    }
    spki = (unsigned char*)XMALLOC((size_t)len, NULL, DYNAMIC_TYPE_PUBLIC_KEY);
    if (spki == NULL) {
        return PSA_ERROR_INSUFFICIENT_MEMORY;
    }
    ret = wc_RsaKeyToPublicDer(rsa, spki, (word32)len);
    if (ret != len) {
        XFREE(spki, NULL, DYNAMIC_TYPE_PUBLIC_KEY);
        return wolfPSA_MbedRet(ret, MBEDTLS_ERR_PK_KEY_INVALID_FORMAT);
    }
    XFREE(ctx->pub, NULL, DYNAMIC_TYPE_PUBLIC_KEY);
    ctx->pub = spki;
    ctx->pub_len = (size_t)len;
    return 0;
}
#else
/* Without wolfCrypt's encoder, pub must be a SubjectPublicKeyInfo already */
static int PkRsaSetSpki(mbedtls_pk_context* ctx, RsaKey* rsa)
{
    const word32 len = (word32)ctx->pub_len;
    word32 idx = 0;
    int seqLen;

    (void)rsa;
    return (GetSequence(ctx->pub, &idx, &seqLen, len) >= 0 &&
        GetSequence(ctx->pub, &idx, &seqLen, len) >= 0) ? 0 :
        MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE;
}
#endif /* WOLFSSL_KEY_TO_DER || WOLFSSL_CERT_GEN */

static int PkRsaDecode(mbedtls_pk_context* ctx, int pub)
{
    RsaKey* rsa;
    word32 len;
    const byte* der = PkDer(ctx, pub, &len);
    word32 idx = 0;
    int ret;

    rsa = wc_NewRsaKey(NULL, INVALID_DEVID, NULL);
    if (rsa == NULL) {
        return PSA_ERROR_INSUFFICIENT_MEMORY;
    }
    ret = pub ? wc_RsaPublicKeyDecode(der, &idx, rsa, len) :
        wc_RsaPrivateKeyDecode(der, &idx, rsa, len);
    ret = PkDecodeRet(ret, idx, len);
    if (ret == 0 && pub && PkRsaIsPss(der, len)) {
        ret = MBEDTLS_ERR_PK_UNKNOWN_PK_ALG;
    }
    if (ret == 0 && pub) {
        ret = PkRsaSetSpki(ctx, rsa);
    }
    if (ret == 0) {
        ctx->bits = (size_t)mp_count_bits(&rsa->n);
        ctx->psa_type = PSA_KEY_TYPE_RSA_PUBLIC_KEY;
    }
    wc_DeleteRsaKey(rsa, &rsa);
    return ret;
}
#endif /* !NO_RSA */

#ifdef HAVE_ECC
extern size_t wc_psa_get_ecc_curve_bits(int curve_id,
    psa_ecc_family_t* family);

/* The size and type of the key's curve, if the PSA engine has the curve */
static int PkEccType(mbedtls_pk_context* ctx, const ecc_key* ecc)
{
    psa_ecc_family_t family = 0;

    ctx->bits = wc_psa_get_ecc_curve_bits(ecc->dp->id, &family);
    if (ctx->bits == 0) {
        return MBEDTLS_ERR_PK_UNKNOWN_NAMED_CURVE;
    }
    ctx->psa_type = PSA_KEY_TYPE_ECC_PUBLIC_KEY(family);
    return 0;
}

static int PkEccDecode(mbedtls_pk_context* ctx, int pub)
{
    ecc_key* ecc;
    word32 len;
    const byte* der = PkDer(ctx, pub, &len);
    word32 idx = 0;
    int ret;

    ecc = wc_ecc_key_new(NULL);
    if (ecc == NULL) {
        return PSA_ERROR_INSUFFICIENT_MEMORY;
    }
    ret = pub ? wc_EccPublicKeyDecode(der, &idx, ecc, len) :
        wc_EccPrivateKeyDecode(der, &idx, ecc, len);
    ret = PkDecodeRet(ret, idx, len);
    if (ret == 0) {
        ret = PkEccType(ctx, ecc);
    }
    wc_ecc_key_free(ecc);
    return ret;
}
#endif /* HAVE_ECC */

#if defined(HAVE_CURVE25519) && defined(HAVE_CURVE25519_KEY_IMPORT)
/* A public key only */
static int PkX25519Decode(mbedtls_pk_context* ctx, int pub)
{
    curve25519_key* x25519;
    word32 len;
    const byte* der = PkDer(ctx, pub, &len);
    word32 idx = 0;
    int ret;

    x25519 = wc_curve25519_new(NULL, INVALID_DEVID, NULL);
    if (x25519 == NULL) {
        return PSA_ERROR_INSUFFICIENT_MEMORY;
    }
    ret = wc_Curve25519PublicKeyDecode(der, &idx, x25519, len);
    ret = PkDecodeRet(ret, idx, len);
    if (ret == 0) {
        ctx->bits = 255;
        ctx->psa_type = PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_MONTGOMERY);
    }
    wc_curve25519_delete(x25519, &x25519);
    return ret;
}
#endif /* HAVE_CURVE25519 && HAVE_CURVE25519_KEY_IMPORT */

#if defined(HAVE_CURVE448) && defined(HAVE_CURVE448_KEY_IMPORT)
/* A public key only */
static int PkX448Decode(mbedtls_pk_context* ctx, int pub)
{
    curve448_key* x448;
    word32 len;
    const byte* der = PkDer(ctx, pub, &len);
    word32 idx = 0;
    int ret;

    x448 = wc_curve448_new(NULL, INVALID_DEVID, NULL);
    if (x448 == NULL) {
        return PSA_ERROR_INSUFFICIENT_MEMORY;
    }
    ret = wc_Curve448PublicKeyDecode(der, &idx, x448, len);
    ret = PkDecodeRet(ret, idx, len);
    if (ret == 0) {
        ctx->bits = 448;
        ctx->psa_type = PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_MONTGOMERY);
    }
    wc_curve448_delete(x448, &x448);
    return ret;
}
#endif /* HAVE_CURVE448 && HAVE_CURVE448_KEY_IMPORT */

#ifdef PK_MLDSA
/* Whether all of der is an ML-DSA SubjectPublicKeyInfo if pub, else PKCS #8 */
static int PkIsMlDsa(const byte* der, word32 len, int pub)
{
    word32 idx = 0;
    word32 oid = 0;
    int seqLen = 0;
    int version = 0;

    if (GetSequence(der, &idx, &seqLen, len) < 0 ||
            idx + (word32)seqLen != len ||
            (!pub && GetMyVersion(der, &idx, &version, len) < 0) ||
            GetAlgoId(der, &idx, &oid, oidKeyType, len) < 0) {
        return 0;
    }
    return oid == ML_DSA_44k || oid == ML_DSA_65k || oid == ML_DSA_87k;
}

/* A private key may have the seed, the expanded key or both */
static int PkMlDsaDecode(mbedtls_pk_context* ctx, int pub)
{
    wc_MlDsaKey* mldsa;
    word32 len;
    const byte* der = PkDer(ctx, pub, &len);
    word32 idx = 0;
    byte level = 0;
    int ret;

    if (!PkIsMlDsa(der, len, pub)) {
        return MBEDTLS_ERR_PK_KEY_INVALID_FORMAT;
    }
    mldsa = wc_MlDsaKey_New(NULL, wolfPSA_GetDefaultDevID());
    if (mldsa == NULL) {
        return PSA_ERROR_INSUFFICIENT_MEMORY;
    }
    if (pub) {
        ret = wc_MlDsaKey_PublicKeyDecode(mldsa, der, len, &idx);
    }
    else {
        PRIVATE_KEY_UNLOCK();
        ret = wc_MlDsaKey_PrivateKeyDecode(mldsa, der, len, &idx);
        PRIVATE_KEY_LOCK();
    }
    if (ret == 0) {
        ret = wc_MlDsaKey_GetParams(mldsa, &level);
    }
    /* A public key fills der, as checked above, but idx can stop short */
    ret = PkDecodeRet(ret, pub ? len : idx, len);
    if (ret == 0) {
        ctx->bits = wolfpsa_mldsa_level_to_bits(level);
        ctx->psa_type = PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY;
        ret = (ctx->bits == 0) ? MBEDTLS_ERR_PK_KEY_INVALID_FORMAT : 0;
    }
    wc_MlDsaKey_Delete(mldsa, &mldsa);
    return ret;
}
#endif /* PK_MLDSA */

/* Tried in turn. keyType is PK_TYPE_NONE for types with public keys only. */
static const struct {
    int keyType;
    int publicType;
    int (*decode)(mbedtls_pk_context* ctx, int pub);
} pkDecoders[] = {
#ifndef NO_RSA
    { PK_TYPE_RSA, PK_TYPE_RSA_PUBLIC, PkRsaDecode },
#endif /* !NO_RSA */
#ifdef HAVE_ECC
    { PK_TYPE_ECC, PK_TYPE_ECC_PUBLIC, PkEccDecode },
#endif /* HAVE_ECC */
#if defined(HAVE_CURVE25519) && defined(HAVE_CURVE25519_KEY_IMPORT)
    { PK_TYPE_NONE, PK_TYPE_MONTGOMERY_PUBLIC, PkX25519Decode },
#endif /* HAVE_CURVE25519 && HAVE_CURVE25519_KEY_IMPORT */
#if defined(HAVE_CURVE448) && defined(HAVE_CURVE448_KEY_IMPORT)
    { PK_TYPE_NONE, PK_TYPE_MONTGOMERY_PUBLIC, PkX448Decode },
#endif /* HAVE_CURVE448 && HAVE_CURVE448_KEY_IMPORT */
#ifdef PK_MLDSA
    { PK_TYPE_MLDSA, PK_TYPE_MLDSA_PUBLIC, PkMlDsaDecode },
#endif /* PK_MLDSA */
    /* Never tried, it keeps the table from being empty */
    { PK_TYPE_NONE, PK_TYPE_NONE, NULL }
};

/* ctx's types and bits, from its private key or with pub its public key */
static int PkCheck(mbedtls_pk_context* ctx, int pub)
{
    int ret = MBEDTLS_ERR_PK_KEY_INVALID_FORMAT;
    int type = PK_TYPE_NONE;
    size_t i;

    for (i = 0; ret == MBEDTLS_ERR_PK_KEY_INVALID_FORMAT &&
            i < XELEM_CNT(pkDecoders); i++) {
        type = pub ? pkDecoders[i].publicType : pkDecoders[i].keyType;
        if (type != PK_TYPE_NONE) {
            ret = pkDecoders[i].decode(ctx, pub);
        }
    }
    if (ret == 0) {
        ctx->type = type;
        /* The decoders set the public key type */
        if (!pub) {
            ctx->psa_type =
                PSA_KEY_TYPE_KEY_PAIR_OF_PUBLIC_KEY(ctx->psa_type);
        }
    }
    return ret;
}

#ifdef WOLFPSA_MBEDTLS_COMPAT
int wolfPSA_MbedPkSetKey(mbedtls_pk_context* ctx, unsigned char* der,
    size_t derLen)
{
    mbedtls_pk_context key;
    int ret;

    mbedtls_pk_init(&key);
    key.der = der;
    key.der_len = derLen;
    ret = PkCheck(&key, 0);
    if (ret == 0) {
        mbedtls_pk_free(ctx);
        *ctx = key;
    }
    else {
        mbedtls_pk_free(&key);
    }
    return ret;
}
#endif /* WOLFPSA_MBEDTLS_COMPAT */

/* PEM marks of an encrypted PKCS #8 key and of a traditional encrypted key */
#define PK_PEM_PKCS8_ENCRYPTED "-----BEGIN ENCRYPTED PRIVATE KEY-----"
#define PK_PEM_PKCS8_ENCRYPTED_END "-----END ENCRYPTED PRIVATE KEY-----"
#define PK_PEM_ENCRYPTED "Proc-Type: 4,ENCRYPTED"

/* Offset of mark in key, or keylen */
static size_t PkFindMark(const unsigned char* key, size_t keylen,
    const char* mark)
{
    size_t markLen = XSTRLEN(mark);
    size_t i;

    for (i = 0; i + markLen <= keylen; i++) {
        if (XMEMCMP(key + i, mark, markLen) == 0) {
            return i;
        }
    }
    return keylen;
}

/* An EncryptedPrivateKeyInfo: an AlgorithmIdentifier, then an OCTET STRING */
static int PkIsEncryptedPkcs8(const byte* der, word32 len)
{
    word32 idx = 0;
    word32 algEnd;
    word32 oid;
    int seqLen;
    byte tag = 0;

    if (GetSequence(der, &idx, &seqLen, len) < 0 ||
            GetSequence(der, &idx, &seqLen, len) < 0) {
        return 0;
    }
    algEnd = idx + (word32)seqLen;
    return GetObjectId(der, &idx, &oid, oidIgnoreType, algEnd) >= 0 &&
        GetASNTag(der, &algEnd, &tag, len) >= 0 && tag == ASN_OCTET_STRING;
}

/* Decrypts an EncryptedPrivateKeyInfo in place, clears the rest, and checks
 * the key */
static int PkDecrypt(mbedtls_pk_context* ctx, const unsigned char* pwd,
    size_t pwdlen)
{
#if defined(MBEDTLS_PKCS5_C)
    int ret;

    if (pwdlen > (size_t)INT_MAX) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    ret = wc_DecryptPKCS8Key(ctx->der, (word32)ctx->der_len,
        (const char*)pwd, (int)pwdlen);
    if (ret > 0) {
        mbedtls_platform_zeroize(ctx->der + ret, ctx->der_len - (size_t)ret);
        ctx->der_len = (size_t)ret;
        ret = PkCheck(ctx, 0);
        /* wolfCrypt does not check the padding: a wrong password can give a
         * SEQUENCE that is not a key */
        if (ret == MBEDTLS_ERR_PK_KEY_INVALID_FORMAT) {
            ret = MBEDTLS_ERR_PK_PASSWORD_MISMATCH;
        }
    }
    else if (ret == WC_NO_ERR_TRACE(ALGO_ID_E) ||
            ret == WC_NO_ERR_TRACE(NOT_COMPILED_IN)) {
        ret = MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE;
    }
    else {
        ret = wolfPSA_MbedRet(ret, MBEDTLS_ERR_PK_PASSWORD_MISMATCH);
    }
    return ret;
#else
    (void)ctx;
    (void)pwd;
    (void)pwdlen;
    return MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE;
#endif /* MBEDTLS_PKCS5_C */
}

/* An empty context and a key */
static int PkParseArgs(const mbedtls_pk_context* ctx, const unsigned char* key,
    size_t keylen)
{
    if (ctx == NULL || ctx->type != PK_TYPE_NONE || key == NULL ||
            keylen > (size_t)INT_MAX) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (keylen == 0) {
        return MBEDTLS_ERR_PK_KEY_INVALID_FORMAT;
    }
    return 0;
}

#if defined(WOLFSSL_PEM_TO_DER) && !defined(NO_CERTS)
/* The DER of an encrypted PKCS #8 PEM key, still encrypted, which wolfCrypt's
 * PEM code would decrypt with WOLFSSL_ENCRYPTED_KEYS */
static int PkEncryptedPemToDer(const unsigned char* key, size_t keylen,
    unsigned char* der)
{
    size_t begin = PkFindMark(key, keylen, PK_PEM_PKCS8_ENCRYPTED) +
        XSTRLEN(PK_PEM_PKCS8_ENCRYPTED);
    size_t end = begin + PkFindMark(key + begin, keylen - begin,
        PK_PEM_PKCS8_ENCRYPTED_END);
    word32 derLen = (word32)keylen;

    if (end == keylen || Base64_Decode(key + begin, (word32)(end - begin),
            der, &derLen) != 0 || derLen == 0) {
        return WC_NO_ERR_TRACE(ASN_PARSE_E);
    }
    return (int)derLen;
}
#endif /* WOLFSSL_PEM_TO_DER && !NO_CERTS */

/* PEM with a header of the wolfCrypt type, or DER, into a new buffer */
static int PkPemToDer(const unsigned char* key, size_t keylen, int type,
    int dynType, unsigned char** out, size_t* outLen)
{
    int ret;

    if (!wolfPSA_CryptoReady()) {
        return PSA_ERROR_BAD_STATE;
    }
    /* Big enough for the DER of a PEM key */
    *out = (unsigned char*)XMALLOC(keylen, NULL, dynType);
    if (*out == NULL) {
        return PSA_ERROR_INSUFFICIENT_MEMORY;
    }
#if defined(WOLFSSL_PEM_TO_DER) && !defined(NO_CERTS)
    if (type == PRIVATEKEY_TYPE &&
            PkFindMark(key, keylen, PK_PEM_PKCS8_ENCRYPTED) != keylen) {
        ret = PkEncryptedPemToDer(key, keylen, *out);
    }
    else if (type == PRIVATEKEY_TYPE) {
        /* Keeps a PKCS #8 header, which names the curve of an EC key */
        ret = wc_KeyPemToDer(key, (int)keylen, *out, (int)keylen, NULL);
    }
    else {
        DerBuffer* der = NULL;

        ret = wc_PemToDer(key, (long)keylen, type, &der, NULL, NULL, NULL);
        if (ret == 0) {
            XMEMCPY(*out, der->buffer, der->length);
            ret = (int)der->length;
        }
        wc_FreeDer(&der);
    }
#else
    (void)type;
    ret = WC_NO_ERR_TRACE(ASN_NO_PEM_HEADER);
#endif /* WOLFSSL_PEM_TO_DER && !NO_CERTS */
    if (ret > 0) {
        *outLen = (size_t)ret;
        ret = 0;
    }
    else if (ret == WC_NO_ERR_TRACE(ASN_NO_PEM_HEADER)) {
        XMEMCPY(*out, key, keylen);
        *outLen = keylen;
        ret = 0;
    }
    else {
        ret = wolfPSA_MbedRet(ret, MBEDTLS_ERR_PK_KEY_INVALID_FORMAT);
    }
    return ret;
}

/* PEM or DER, and PKCS #8 encrypted with a password. A traditional encrypted
 * PEM key is not supported. */
int mbedtls_pk_parse_key(mbedtls_pk_context* ctx, const unsigned char* key,
    size_t keylen, const unsigned char* pwd, size_t pwdlen)
{
    int ret;

    ret = PkParseArgs(ctx, key, keylen);
    if (ret != 0) {
        return ret;
    }
    if (PkFindMark(key, keylen, PK_PEM_ENCRYPTED) != keylen) {
        return MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE;
    }
    /* As in Mbed TLS: encrypted PEM needs a password, encrypted DER without
     * one is an invalid key */
    if (pwdlen == 0 &&
            PkFindMark(key, keylen, PK_PEM_PKCS8_ENCRYPTED) != keylen) {
        return MBEDTLS_ERR_PK_PASSWORD_REQUIRED;
    }
    ret = PkPemToDer(key, keylen, PRIVATEKEY_TYPE, DYNAMIC_TYPE_PRIVATE_KEY,
        &ctx->der, &ctx->der_len);
    if (ret == 0 && pwdlen != 0 &&
            PkIsEncryptedPkcs8(ctx->der, (word32)ctx->der_len)) {
        ret = PkDecrypt(ctx, pwd, pwdlen);
    }
    else if (ret == 0) {
        ret = PkCheck(ctx, 0);
    }
    if (ret != 0) {
        mbedtls_pk_free(ctx);
    }
    return ret;
}

/* PEM or DER. RSA keys can also be PKCS #1. */
int mbedtls_pk_parse_public_key(mbedtls_pk_context* ctx,
    const unsigned char* key, size_t keylen)
{
    int ret;

    ret = PkParseArgs(ctx, key, keylen);
    if (ret != 0) {
        return ret;
    }
    ret = PkPemToDer(key, keylen, PUBLICKEY_TYPE, DYNAMIC_TYPE_PUBLIC_KEY,
        &ctx->pub, &ctx->pub_len);
    if (ret == 0) {
        ret = PkCheck(ctx, 1);
    }
    if (ret != 0) {
        mbedtls_pk_free(ctx);
    }
    return ret;
}

#if defined(MBEDTLS_PK_WRITE_C)
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_TO_DER)
    #define PK_WRITE_RSA
#endif /* !NO_RSA && WOLFSSL_KEY_TO_DER */
#if defined(HAVE_ECC) && defined(HAVE_ECC_KEY_EXPORT)
    #define PK_WRITE_ECC
#endif /* HAVE_ECC && HAVE_ECC_KEY_EXPORT */
#if defined(HAVE_CURVE25519) && defined(HAVE_CURVE25519_KEY_IMPORT) && \
        defined(HAVE_CURVE25519_KEY_EXPORT)
    #define PK_WRITE_X25519
#endif /* HAVE_CURVE25519 && HAVE_CURVE25519_KEY_IMPORT &&
        * HAVE_CURVE25519_KEY_EXPORT */
#if defined(HAVE_CURVE448) && defined(HAVE_CURVE448_KEY_IMPORT) && \
        defined(HAVE_CURVE448_KEY_EXPORT)
    #define PK_WRITE_X448
#endif /* HAVE_CURVE448 && HAVE_CURVE448_KEY_IMPORT &&
        * HAVE_CURVE448_KEY_EXPORT */
/* tools/psa_want_probe.c must set MBEDTLS_PK_WRITE_C only with RSA or EC */
#if !defined(PK_WRITE_RSA) && !defined(PK_WRITE_ECC)
    #error "MBEDTLS_PK_WRITE_C needs RSA or EC key export"
#endif /* !PK_WRITE_RSA && !PK_WRITE_ECC */

/* A PEM header and footer, as Mbed TLS writes them */
#define PK_PEM_BEGIN(label) "-----BEGIN " label "-----\n"
#define PK_PEM_END(label)   "-----END " label "-----\n"

/* Encodes key as form, or with out NULL returns the length */
typedef int (*PkEncodeFn)(void* key, int form, byte* out, word32 outSz);

/* key as form, in a new buffer *der that PkFreeDer() frees */
static int PkEncode(void* key, int form, PkEncodeFn encode, byte** der,
    word32* derLen)
{
    int len = encode(key, form, NULL, 0);
    int ret = len;

    if (len > 0) {
        *der = (byte*)XMALLOC((size_t)len, NULL, DYNAMIC_TYPE_PRIVATE_KEY);
        *derLen = (word32)len;
        ret = (*der == NULL) ? MEMORY_E : encode(key, form, *der, *derLen);
    }
    /* The encoding has the length the encoder asked for */
    if (len > 0 && ret == len) {
        ret = 0;
    }
    else if (ret >= 0) {
        ret = WC_FAILURE;
    }
    return ret;
}

static void PkFreeDer(byte* der, word32 derLen)
{
    mbedtls_platform_zeroize(der, derLen);
    XFREE(der, NULL, DYNAMIC_TYPE_PRIVATE_KEY);
}

#ifdef PK_WRITE_RSA
static int PkRsaEncode(void* key, int form, byte* out, word32 outSz)
{
    RsaKey* rsa = (RsaKey*)key;

    if (form == PK_FORM_KEY) {
        return wc_RsaKeyToDer(rsa, out, outSz);
    }
    return wc_RsaKeyToPublicDer_ex(rsa, out, outSz, form == PK_FORM_SPKI);
}

static int PkRsaToDer(const mbedtls_pk_context* ctx, int form, byte** der,
    word32* derLen)
{
    RsaKey* rsa;
    word32 idx = 0;
    int ret;

    rsa = wc_NewRsaKey(NULL, INVALID_DEVID, NULL);
    if (rsa == NULL) {
        return MEMORY_E;
    }
    if (ctx->der != NULL) {
        ret = wc_RsaPrivateKeyDecode(ctx->der, &idx, rsa,
            (word32)ctx->der_len);
    }
    else {
        ret = wc_RsaPublicKeyDecode(ctx->pub, &idx, rsa,
            (word32)ctx->pub_len);
    }
    if (ret == 0) {
        ret = PkEncode(rsa, form, PkRsaEncode, der, derLen);
    }
    wc_DeleteRsaKey(rsa, &rsa);
    return ret;
}
#endif /* PK_WRITE_RSA */

#ifdef PK_WRITE_ECC
static int PkEccEncode(void* key, int form, byte* out, word32 outSz)
{
    ecc_key* ecc = (ecc_key*)key;

    if (form != PK_FORM_KEY) {
        return wc_EccPublicKeyToDer(ecc, out, outSz, form == PK_FORM_SPKI);
    }
    return (out == NULL) ? wc_EccKeyDerSize(ecc, 1) :
        wc_EccKeyToDer(ecc, out, outSz);
}

static int PkEccToDer(const mbedtls_pk_context* ctx, int form, byte** der,
    word32* derLen)
{
    ecc_key* ecc;
    word32 idx = 0;
    int ret;

    ecc = wc_ecc_key_new_ex(NULL, wolfPSA_GetDefaultDevID());
    if (ecc == NULL) {
        return MEMORY_E;
    }
    if (ctx->der != NULL) {
        ret = wc_EccPrivateKeyDecode(ctx->der, &idx, ecc,
            (word32)ctx->der_len);
        /* Mbed TLS derives a public key that the DER leaves out */
        if (ret == 0 && ecc->type == ECC_PRIVATEKEY_ONLY) {
            ret = wolfPSA_EccMakePub(ecc);
        }
    }
    else {
        ret = wc_EccPublicKeyDecode(ctx->pub, &idx, ecc,
            (word32)ctx->pub_len);
    }
    if (ret == 0) {
        ret = PkEncode(ecc, form, PkEccEncode, der, derLen);
    }
    wc_ecc_key_free(ecc);
    return ret;
}
#endif /* PK_WRITE_ECC */

#ifdef PK_WRITE_X25519
static int PkX25519Encode(void* key, int form, byte* out, word32 outSz)
{
    return wc_Curve25519PublicKeyToDer((curve25519_key*)key, out, outSz,
        form == PK_FORM_SPKI);
}

static int PkX25519ToDer(const mbedtls_pk_context* ctx, int form,
    byte** der, word32* derLen)
{
    curve25519_key* x25519;
    word32 idx = 0;
    int ret;

    x25519 = wc_curve25519_new(NULL, INVALID_DEVID, NULL);
    if (x25519 == NULL) {
        return MEMORY_E;
    }
    ret = wc_Curve25519PublicKeyDecode(ctx->pub, &idx, x25519,
        (word32)ctx->pub_len);
    if (ret == 0) {
        ret = PkEncode(x25519, form, PkX25519Encode, der, derLen);
    }
    wc_curve25519_delete(x25519, &x25519);
    return ret;
}
#endif /* PK_WRITE_X25519 */

#ifdef PK_WRITE_X448
static int PkX448Encode(void* key, int form, byte* out, word32 outSz)
{
    return wc_Curve448PublicKeyToDer((curve448_key*)key, out, outSz,
        form == PK_FORM_SPKI);
}

static int PkX448ToDer(const mbedtls_pk_context* ctx, int form, byte** der,
    word32* derLen)
{
    curve448_key* x448;
    word32 idx = 0;
    int ret;

    x448 = wc_curve448_new(NULL, INVALID_DEVID, NULL);
    if (x448 == NULL) {
        return MEMORY_E;
    }
    ret = wc_Curve448PublicKeyDecode(ctx->pub, &idx, x448,
        (word32)ctx->pub_len);
    if (ret == 0) {
        ret = PkEncode(x448, form, PkX448Encode, der, derLen);
    }
    wc_curve448_delete(x448, &x448);
    return ret;
}
#endif /* PK_WRITE_X448 */

#ifdef PK_MLDSA
/* The SubjectPublicKeyInfo that PkMlDsaDecode() checked */
static int PkMlDsaToDer(const mbedtls_pk_context* ctx, int form, byte** der,
    word32* derLen)
{
    if (form != PK_FORM_SPKI) {
        return NOT_COMPILED_IN;
    }
    *der = (byte*)XMALLOC(ctx->pub_len, NULL, DYNAMIC_TYPE_PRIVATE_KEY);
    if (*der == NULL) {
        return MEMORY_E;
    }
    XMEMCPY(*der, ctx->pub, ctx->pub_len);
    *derLen = (word32)ctx->pub_len;
    return 0;
}
#endif /* PK_MLDSA */

typedef struct {
    int type;
    size_t bits; /* 0 for any */
    int (*toDer)(const mbedtls_pk_context* ctx, int form, byte** der,
        word32* derLen);
    /* key_der without a private key, as TF-PSA-Crypto's psa_export_key() */
    int noKeyErr;
    const char* pemBegin;
    const char* pemEnd;
} PkWriter;

/* As Mbed TLS, private keys are PKCS #1 for RSA and SEC1 for EC */
static const PkWriter pkWriters[] = {
#ifdef PK_WRITE_RSA
    { PK_TYPE_RSA, 0, PkRsaToDer, MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE,
        PK_PEM_BEGIN("RSA PRIVATE KEY"), PK_PEM_END("RSA PRIVATE KEY") },
    { PK_TYPE_RSA_PUBLIC, 0, PkRsaToDer, PSA_ERROR_INVALID_HANDLE, NULL,
        NULL },
#endif /* PK_WRITE_RSA */
#ifdef PK_WRITE_ECC
    { PK_TYPE_ECC, 0, PkEccToDer, MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE,
        PK_PEM_BEGIN("EC PRIVATE KEY"), PK_PEM_END("EC PRIVATE KEY") },
    { PK_TYPE_ECC_PUBLIC, 0, PkEccToDer, PSA_ERROR_NOT_SUPPORTED, NULL,
        NULL },
#endif /* PK_WRITE_ECC */
#ifdef PK_WRITE_X25519
    { PK_TYPE_MONTGOMERY_PUBLIC, 255, PkX25519ToDer, PSA_ERROR_NOT_SUPPORTED,
        NULL, NULL },
#endif /* PK_WRITE_X25519 */
#ifdef PK_WRITE_X448
    { PK_TYPE_MONTGOMERY_PUBLIC, 448, PkX448ToDer, PSA_ERROR_NOT_SUPPORTED,
        NULL, NULL },
#endif /* PK_WRITE_X448 */
#ifdef PK_MLDSA
    { PK_TYPE_MLDSA_PUBLIC, 0, PkMlDsaToDer,
        MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE, NULL, NULL },
#endif /* PK_MLDSA */
};

/* ctx's key as form, in a new buffer *der that PkFreeDer() frees */
static int PkToDer(const mbedtls_pk_context* ctx, int form, byte** der,
    word32* derLen, const PkWriter** writer)
{
    const PkWriter* w = NULL;
    size_t i;

    for (i = 0; PkHasKey(ctx) && i < XELEM_CNT(pkWriters); i++) {
        if (pkWriters[i].type == ctx->type &&
                (pkWriters[i].bits == 0 || pkWriters[i].bits == ctx->bits)) {
            w = &pkWriters[i];
        }
    }
    *writer = w;
    if (w == NULL) {
        return MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE;
    }
    if (form == PK_FORM_KEY && ctx->der == NULL) {
        return w->noKeyErr;
    }
    if (!wolfPSA_CryptoReady()) {
        return PSA_ERROR_BAD_STATE;
    }
    return wolfPSA_MbedRet(w->toDer(ctx, form, der, derLen),
        MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE);
}

int wolfPSA_MbedPkWriteDer(const mbedtls_pk_context* ctx, int form,
    unsigned char* start, unsigned char* end)
{
    const PkWriter* writer;
    byte* der = NULL;
    word32 derLen = 0;
    int ret;

    ret = PkToDer(ctx, form, &der, &derLen, &writer);
    if (ret == 0 && (end < start || (size_t)(end - start) < derLen)) {
        ret = MBEDTLS_ERR_ASN1_BUF_TOO_SMALL;
    }
    if (ret == 0) {
        XMEMCPY(end - derLen, der, derLen);
        ret = (int)derLen;
    }
    PkFreeDer(der, derLen);
    return ret;
}

/* As TF-PSA-Crypto, an empty buffer is checked before the key */
static int PkWriteDerEnd(const mbedtls_pk_context* ctx, int form,
    unsigned char* buf, size_t size)
{
    if (size == 0) {
        return MBEDTLS_ERR_ASN1_BUF_TOO_SMALL;
    }
    if (buf == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    return wolfPSA_MbedPkWriteDer(ctx, form, buf, buf + size);
}

int mbedtls_pk_write_key_der(const mbedtls_pk_context* ctx,
    unsigned char* buf, size_t size)
{
    return PkWriteDerEnd(ctx, PK_FORM_KEY, buf, size);
}

int mbedtls_pk_write_pubkey_der(const mbedtls_pk_context* ctx,
    unsigned char* buf, size_t size)
{
    return PkWriteDerEnd(ctx, PK_FORM_SPKI, buf, size);
}

#if defined(MBEDTLS_BASE64_C)
static int PkWritePem(const mbedtls_pk_context* ctx, int form,
    unsigned char* buf, size_t size)
{
    const char* begin = PK_PEM_BEGIN("PUBLIC KEY");
    const char* end = PK_PEM_END("PUBLIC KEY");
    const PkWriter* writer;
    byte* der = NULL;
    word32 derLen = 0;
    size_t olen;
    int ret;

    ret = PkToDer(ctx, form, &der, &derLen, &writer);
    if (ret == 0 && form == PK_FORM_KEY) {
        begin = writer->pemBegin;
        end = writer->pemEnd;
    }
    if (ret == 0) {
        ret = wolfPSA_MbedPemWrite(begin, end, der, derLen, buf, size, &olen);
    }
    PkFreeDer(der, derLen);
    return ret;
}

int mbedtls_pk_write_pubkey_pem(const mbedtls_pk_context* ctx,
    unsigned char* buf, size_t size)
{
    return PkWritePem(ctx, PK_FORM_SPKI, buf, size);
}

int mbedtls_pk_write_key_pem(const mbedtls_pk_context* ctx,
    unsigned char* buf, size_t size)
{
    return PkWritePem(ctx, PK_FORM_KEY, buf, size);
}
#endif /* MBEDTLS_BASE64_C */
#endif /* MBEDTLS_PK_WRITE_C */

#if defined(HAVE_ECC) || \
    (defined(PK_MLDSA) && defined(WOLFSSL_MLDSA_CHECK_KEY))
/* A pair that wolfCrypt cannot check in this build is not a mismatch */
static int PkCheckPairRet(int wcRet)
{
    if (wcRet == WC_NO_ERR_TRACE(NOT_COMPILED_IN) ||
            wcRet == WC_NO_ERR_TRACE(NO_VALID_DEVID)) {
        return MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE;
    }
    return wolfPSA_MbedRet(wcRet, MBEDTLS_ERR_PK_TYPE_MISMATCH);
}
#endif /* HAVE_ECC || (PK_MLDSA && WOLFSSL_MLDSA_CHECK_KEY) */

#if defined(PK_MLDSA) && defined(WOLFSSL_MLDSA_CHECK_KEY)
/* prv may have no public key, so check pub against its private values */
static int PkMlDsaCheckPair(const mbedtls_pk_context* pub,
    const mbedtls_pk_context* prv)
{
    wc_MlDsaKey* mldsa;
    word32 idx = 0;
    int ret;

    mldsa = wc_MlDsaKey_New(NULL, wolfPSA_GetDefaultDevID());
    if (mldsa == NULL) {
        return PSA_ERROR_INSUFFICIENT_MEMORY;
    }
    PRIVATE_KEY_UNLOCK();
    ret = wc_MlDsaKey_PrivateKeyDecode(mldsa, prv->der, (word32)prv->der_len,
        &idx);
    PRIVATE_KEY_LOCK();
    if (ret == 0) {
        idx = 0;
        ret = wc_MlDsaKey_PublicKeyDecode(mldsa, pub->pub,
            (word32)pub->pub_len, &idx);
    }
    if (ret == 0) {
        ret = wc_MlDsaKey_CheckKey(mldsa);
    }
    wc_MlDsaKey_Delete(mldsa, &mldsa);
    return PkCheckPairRet(ret);
}
#endif /* PK_MLDSA && WOLFSSL_MLDSA_CHECK_KEY */

#ifdef HAVE_ECC
/* prv's DER can have another key's public key, so derive it */
static int PkEccCheckPair(const mbedtls_pk_context* pub,
    const mbedtls_pk_context* prv)
{
    ecc_key* pubKey = wc_ecc_key_new(NULL);
    ecc_key* prvKey = wc_ecc_key_new_ex(NULL, wolfPSA_GetDefaultDevID());
    word32 pubIdx = 0;
    word32 prvIdx = 0;
    int ret = WC_NO_ERR_TRACE(MEMORY_E);

    if (pubKey != NULL && prvKey != NULL) {
        ret = wc_EccPublicKeyDecode(pub->pub, &pubIdx, pubKey,
            (word32)pub->pub_len);
    }
    if (ret == 0) {
        ret = wc_EccPrivateKeyDecode(prv->der, &prvIdx, prvKey,
            (word32)prv->der_len);
    }
    if (ret == 0) {
        ret = wolfPSA_EccMakePub(prvKey);
    }
    if (ret == 0 &&
            wc_ecc_cmp_point(&pubKey->pubkey, &prvKey->pubkey) != MP_EQ) {
        ret = WC_NO_ERR_TRACE(ECC_PRIV_KEY_E);
    }
    wc_ecc_key_free(pubKey);
    wc_ecc_key_free(prvKey);
    return PkCheckPairRet(ret);
}
#endif /* HAVE_ECC */

/* Compares the SubjectPublicKeyInfo of each */
static int PkSpkiCheckPair(const mbedtls_pk_context* pub,
    const mbedtls_pk_context* prv)
{
#if defined(MBEDTLS_PK_WRITE_C)
    const PkWriter* writer;
    byte* pubDer = NULL;
    byte* prvDer = NULL;
    word32 pubLen = 0;
    word32 prvLen = 0;
    int ret;

    ret = PkToDer(pub, PK_FORM_SPKI, &pubDer, &pubLen, &writer);
    if (ret == 0) {
        ret = PkToDer(prv, PK_FORM_SPKI, &prvDer, &prvLen, &writer);
    }
    if (ret == 0 && (pubLen != prvLen ||
            XMEMCMP(pubDer, prvDer, pubLen) != 0)) {
        ret = MBEDTLS_ERR_PK_TYPE_MISMATCH;
    }
    PkFreeDer(pubDer, pubLen);
    PkFreeDer(prvDer, prvLen);
    return ret;
#else
    (void)pub;
    (void)prv;
    return MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE;
#endif /* MBEDTLS_PK_WRITE_C */
}

int mbedtls_pk_check_pair(const mbedtls_pk_context* pub,
    const mbedtls_pk_context* prv)
{
    if (!PkHasKey(pub) || !PkHasKey(prv)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (!PSA_KEY_TYPE_IS_KEY_PAIR(prv->psa_type) || pub->psa_type !=
            PSA_KEY_TYPE_PUBLIC_KEY_OF_KEY_PAIR(prv->psa_type) ||
            pub->bits != prv->bits) {
        return MBEDTLS_ERR_PK_TYPE_MISMATCH;
    }
#if defined(PK_MLDSA) && defined(WOLFSSL_MLDSA_CHECK_KEY)
    if (prv->type == PK_TYPE_MLDSA) {
        return PkMlDsaCheckPair(pub, prv);
    }
#endif /* PK_MLDSA && WOLFSSL_MLDSA_CHECK_KEY */
#ifdef HAVE_ECC
    if (prv->type == PK_TYPE_ECC) {
        return PkEccCheckPair(pub, prv);
    }
#endif /* HAVE_ECC */
    return PkSpkiCheckPair(pub, prv);
}
#else
/* Key parsing decodes ASN.1 */
int mbedtls_pk_parse_key(mbedtls_pk_context* ctx, const unsigned char* key,
    size_t keylen, const unsigned char* pwd, size_t pwdlen)
{
    (void)ctx;
    (void)key;
    (void)keylen;
    (void)pwd;
    (void)pwdlen;
    return MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE;
}

int mbedtls_pk_parse_public_key(mbedtls_pk_context* ctx,
    const unsigned char* key, size_t keylen)
{
    (void)ctx;
    (void)key;
    (void)keylen;
    return MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE;
}

int mbedtls_pk_check_pair(const mbedtls_pk_context* pub,
    const mbedtls_pk_context* prv)
{
    (void)pub;
    (void)prv;
    return MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE;
}
#endif /* !NO_ASN */

/* The usage and algorithm pairs mbedtls_pk_can_do_psa() allows per key type */
static const struct {
    int type;
    psa_key_usage_t usage;
    psa_algorithm_t alg;
} pkPolicy[] = {
    { PK_TYPE_RSA, PSA_KEY_USAGE_SIGN_HASH,
        PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_ANY_HASH) },
    { PK_TYPE_RSA, PSA_KEY_USAGE_SIGN_HASH,
        PSA_ALG_RSA_PSS(PSA_ALG_ANY_HASH) },
    { PK_TYPE_RSA, PSA_KEY_USAGE_VERIFY_HASH,
        PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_ANY_HASH) },
    { PK_TYPE_RSA, PSA_KEY_USAGE_VERIFY_HASH,
        PSA_ALG_RSA_PSS(PSA_ALG_ANY_HASH) },
    { PK_TYPE_ECC, PSA_KEY_USAGE_SIGN_HASH,
        MBEDTLS_PK_ALG_ECDSA(PSA_ALG_ANY_HASH) },
    { PK_TYPE_ECC, PSA_KEY_USAGE_DERIVE_PUBLIC, PSA_ALG_ECDH },
    { PK_TYPE_RSA_PUBLIC, PSA_KEY_USAGE_VERIFY_HASH,
        PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_ANY_HASH) },
    { PK_TYPE_RSA_PUBLIC, PSA_KEY_USAGE_VERIFY_HASH,
        PSA_ALG_RSA_PSS(PSA_ALG_ANY_HASH) },
    { PK_TYPE_RSA_PUBLIC, PSA_KEY_USAGE_VERIFY_HASH,
        PSA_ALG_RSA_PSS_ANY_SALT(PSA_ALG_ANY_HASH) },
    { PK_TYPE_RSA_PUBLIC, PSA_KEY_USAGE_ENCRYPT, PSA_ALG_RSA_PKCS1V15_CRYPT },
    { PK_TYPE_RSA_PUBLIC, PSA_KEY_USAGE_ENCRYPT,
        PSA_ALG_RSA_OAEP(PSA_ALG_ANY_HASH) },
    { PK_TYPE_ECC_PUBLIC, PSA_KEY_USAGE_VERIFY_HASH,
        PSA_ALG_ECDSA(PSA_ALG_ANY_HASH) },
    { PK_TYPE_ECC_PUBLIC, PSA_KEY_USAGE_VERIFY_HASH,
        PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_ANY_HASH) },
    { PK_TYPE_ECC_PUBLIC, PSA_KEY_USAGE_DERIVE_PUBLIC, PSA_ALG_ECDH },
    { PK_TYPE_MONTGOMERY_PUBLIC, PSA_KEY_USAGE_DERIVE_PUBLIC, PSA_ALG_ECDH }
};

/* alg is policyAlg, or policyAlg with its PSA_ALG_ANY_HASH set to a hash */
static int PkAlgMatches(psa_algorithm_t alg, psa_algorithm_t policyAlg)
{
    return alg == policyAlg ||
        (PSA_ALG_GET_HASH(policyAlg) == PSA_ALG_ANY_HASH &&
        (alg & ~PSA_ALG_HASH_MASK) == (policyAlg & ~PSA_ALG_HASH_MASK));
}

int mbedtls_pk_can_do_psa(const mbedtls_pk_context* pk, psa_algorithm_t alg,
    psa_key_usage_t usage)
{
    size_t i;

    if (!PkHasKey(pk)) {
        return 0;
    }
    /* A public key can also do ECDH with a KDF */
    if (pk->pub != NULL && PSA_ALG_IS_KEY_AGREEMENT(alg)) {
        alg = PSA_ALG_KEY_AGREEMENT_GET_BASE(alg);
    }
    for (i = 0; i < XELEM_CNT(pkPolicy); i++) {
        if (pkPolicy[i].type == pk->type && pkPolicy[i].usage == usage &&
                PkAlgMatches(alg, pkPolicy[i].alg)) {
            return 1;
        }
    }
    return 0;
}

#if defined(MBEDTLS_MD_C)
struct mbedtls_md_info_t {
    mbedtls_md_type_t type;
};

static const mbedtls_md_info_t mdInfo[] = {
#if defined(PSA_WANT_ALG_MD5)
    { MBEDTLS_MD_MD5 },
#endif /* PSA_WANT_ALG_MD5 */
#if defined(PSA_WANT_ALG_RIPEMD160)
    { MBEDTLS_MD_RIPEMD160 },
#endif /* PSA_WANT_ALG_RIPEMD160 */
#if defined(PSA_WANT_ALG_SHA_1)
    { MBEDTLS_MD_SHA1 },
#endif /* PSA_WANT_ALG_SHA_1 */
#if defined(PSA_WANT_ALG_SHA_224)
    { MBEDTLS_MD_SHA224 },
#endif /* PSA_WANT_ALG_SHA_224 */
#if defined(PSA_WANT_ALG_SHA_256)
    { MBEDTLS_MD_SHA256 },
#endif /* PSA_WANT_ALG_SHA_256 */
#if defined(PSA_WANT_ALG_SHA_384)
    { MBEDTLS_MD_SHA384 },
#endif /* PSA_WANT_ALG_SHA_384 */
#if defined(PSA_WANT_ALG_SHA_512)
    { MBEDTLS_MD_SHA512 },
#endif /* PSA_WANT_ALG_SHA_512 */
#if defined(PSA_WANT_ALG_SHA3_224)
    { MBEDTLS_MD_SHA3_224 },
#endif /* PSA_WANT_ALG_SHA3_224 */
#if defined(PSA_WANT_ALG_SHA3_256)
    { MBEDTLS_MD_SHA3_256 },
#endif /* PSA_WANT_ALG_SHA3_256 */
#if defined(PSA_WANT_ALG_SHA3_384)
    { MBEDTLS_MD_SHA3_384 },
#endif /* PSA_WANT_ALG_SHA3_384 */
#if defined(PSA_WANT_ALG_SHA3_512)
    { MBEDTLS_MD_SHA3_512 },
#endif /* PSA_WANT_ALG_SHA3_512 */
};

/* As TF-PSA-Crypto's md maps PSA statuses */
static int MdRet(psa_status_t status)
{
    switch (status) {
        case PSA_SUCCESS:
        case PSA_ERROR_INVALID_ARGUMENT:
        case PSA_ERROR_INSUFFICIENT_MEMORY:
        case PSA_ERROR_CORRUPTION_DETECTED:
        case PSA_ERROR_HARDWARE_FAILURE:
            return status;
        case PSA_ERROR_NOT_SUPPORTED:
            return MBEDTLS_ERR_MD_FEATURE_UNAVAILABLE;
        case PSA_ERROR_COMMUNICATION_FAILURE:
            return PSA_ERROR_HARDWARE_FAILURE;
        default:
            return PSA_ERROR_GENERIC_ERROR;
    }
}

/* NULL until mbedtls_md_setup */
static psa_hash_operation_t* MdOp(mbedtls_md_context_t* ctx)
{
    return (ctx == NULL || ctx->md_info == NULL) ? NULL : &ctx->md_ctx;
}

static psa_algorithm_t MdAlg(const mbedtls_md_info_t* md_info)
{
    return mbedtls_md_psa_alg_from_type(md_info->type);
}

const mbedtls_md_info_t* mbedtls_md_info_from_type(mbedtls_md_type_t md_type)
{
    size_t i;

    for (i = 0; i < XELEM_CNT(mdInfo); i++) {
        if (mdInfo[i].type == md_type) {
            return &mdInfo[i];
        }
    }
    return NULL;
}

void mbedtls_md_init(mbedtls_md_context_t* ctx)
{
    if (ctx != NULL) {
        XMEMSET(ctx, 0, sizeof(*ctx));
    }
}

void mbedtls_md_free(mbedtls_md_context_t* ctx)
{
    if (ctx != NULL) {
        (void)psa_hash_abort(&ctx->md_ctx);
        XMEMSET(ctx, 0, sizeof(*ctx));
    }
}

int mbedtls_md_setup(mbedtls_md_context_t* ctx,
    const mbedtls_md_info_t* md_info, int hmac)
{
    if (ctx == NULL || md_info == NULL || hmac != 0) {
        return MBEDTLS_ERR_MD_BAD_INPUT_DATA;
    }
    ctx->md_info = md_info;
    ctx->md_ctx = psa_hash_operation_init();
    return 0;
}

int mbedtls_md_clone(mbedtls_md_context_t* dst,
    const mbedtls_md_context_t* src)
{
    psa_hash_operation_t* op = MdOp(dst);
    psa_hash_operation_t copy = psa_hash_operation_init();
    psa_status_t status;

    if (op == NULL || src == NULL || dst->md_info != src->md_info) {
        return MBEDTLS_ERR_MD_BAD_INPUT_DATA;
    }
    /* dst may be in use, as Mbed TLS's own hashes allow, or be src */
    status = psa_hash_clone(&src->md_ctx, &copy);
    if (status == PSA_SUCCESS) {
        (void)psa_hash_abort(op);
        /* A wolfPSA operation is a handle, so it can be moved */
        *op = copy;
    }
    return MdRet(status);
}

unsigned char mbedtls_md_get_size(const mbedtls_md_info_t* md_info)
{
    return (md_info == NULL) ? 0 :
        (unsigned char)PSA_HASH_LENGTH(MdAlg(md_info));
}

mbedtls_md_type_t mbedtls_md_get_type(const mbedtls_md_info_t* md_info)
{
    return (md_info == NULL) ? MBEDTLS_MD_NONE : md_info->type;
}

int mbedtls_md_starts(mbedtls_md_context_t* ctx)
{
    psa_hash_operation_t* op = MdOp(ctx);

    if (op == NULL) {
        return MBEDTLS_ERR_MD_BAD_INPUT_DATA;
    }
    (void)psa_hash_abort(op);
    return MdRet(psa_hash_setup(op, MdAlg(ctx->md_info)));
}

int mbedtls_md_update(mbedtls_md_context_t* ctx, const unsigned char* input,
    size_t ilen)
{
    psa_hash_operation_t* op = MdOp(ctx);

    if (op == NULL) {
        return MBEDTLS_ERR_MD_BAD_INPUT_DATA;
    }
    return MdRet(psa_hash_update(op, input, ilen));
}

int mbedtls_md_finish(mbedtls_md_context_t* ctx, unsigned char* output)
{
    psa_hash_operation_t* op = MdOp(ctx);
    size_t len;

    if (op == NULL) {
        return MBEDTLS_ERR_MD_BAD_INPUT_DATA;
    }
    return MdRet(psa_hash_finish(op, output,
        mbedtls_md_get_size(ctx->md_info), &len));
}

int mbedtls_md(const mbedtls_md_info_t* md_info, const unsigned char* input,
    size_t ilen, unsigned char* output)
{
    size_t len;

    if (md_info == NULL) {
        return MBEDTLS_ERR_MD_BAD_INPUT_DATA;
    }
    return MdRet(psa_hash_compute(MdAlg(md_info), input, ilen, output,
        mbedtls_md_get_size(md_info), &len));
}
#endif /* MBEDTLS_MD_C */

#if defined(MBEDTLS_FS_IO)
int wolfPSA_MbedLoadFile(const char* path, unsigned char** buf, size_t* len)
{
    *buf = NULL;
    *len = 0;
    if (!wolfPSA_CryptoReady()) {
        return PSA_ERROR_BAD_STATE;
    }
    return wolfPSA_MbedRet(wc_FileLoad(path, buf, len, NULL),
        MBEDTLS_ERR_PK_FILE_IO_ERROR);
}

/* wc_FileLoad() can fail with buf allocated. The file can be a key. */
void wolfPSA_MbedFreeFile(unsigned char* buf, size_t len)
{
    mbedtls_platform_zeroize(buf, len);
    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
}

int mbedtls_pk_parse_keyfile(mbedtls_pk_context* ctx, const char* path,
    const char* password)
{
    unsigned char* buf;
    size_t len;
    int ret;

    ret = wolfPSA_MbedLoadFile(path, &buf, &len);
    if (ret == 0) {
        ret = mbedtls_pk_parse_key(ctx, buf, len,
            (const unsigned char*)password,
            (password == NULL) ? 0 : XSTRLEN(password));
    }
    wolfPSA_MbedFreeFile(buf, len);
    return ret;
}

int mbedtls_pk_parse_public_keyfile(mbedtls_pk_context* ctx, const char* path)
{
    unsigned char* buf;
    size_t len;
    int ret;

    ret = wolfPSA_MbedLoadFile(path, &buf, &len);
    if (ret == 0) {
        ret = mbedtls_pk_parse_public_key(ctx, buf, len);
    }
    wolfPSA_MbedFreeFile(buf, len);
    return ret;
}
#endif /* MBEDTLS_FS_IO */

#if defined(MBEDTLS_BASE64_C)
/* Base64 digits by range of values */
static const struct {
    byte first;
    byte last;
    byte digit; /* digit of first */
} base64Ranges[] = {
    {  0, 25, 'A' },
    { 26, 51, 'a' },
    { 52, 61, '0' },
    { 62, 62, '+' },
    { 63, 63, '/' }
};

#define BASE64_RANGES (sizeof(base64Ranges) / sizeof(base64Ranges[0]))

/* Digit of a 6-bit value, in constant time */
static byte Base64Digit(byte v)
{
    byte c = 0;
    size_t i;

    for (i = 0; i < BASE64_RANGES; i++) {
        c |= ctMaskGTE(v, base64Ranges[i].first) &
            ctMaskLTE(v, base64Ranges[i].last) &
            (byte)(v - base64Ranges[i].first + base64Ranges[i].digit);
    }
    return c;
}

/* Value of a digit, or 0xff when c is not one, in constant time */
static byte Base64Value(byte c)
{
    byte v = 0;
    int lo;
    size_t i;

    for (i = 0; i < BASE64_RANGES; i++) {
        lo = base64Ranges[i].digit;
        v |= ctMaskGTE(c, lo) &
            ctMaskLTE(c, lo + base64Ranges[i].last - base64Ranges[i].first) &
            (byte)(c - lo + base64Ranges[i].first + 1);
    }
    return (byte)(v - 1);
}

/* Decodes as Mbed TLS. With dst NULL, checks and counts only. */
static int Base64DecodeBlocks(const unsigned char* src, size_t slen,
    unsigned char* dst, size_t* olen)
{
    word32 x = 0;
    word32 digits = 0;
    word32 equals = 0;
    word32 j;
    byte v;
    size_t n = 0;
    size_t i = 0;
    int spaces;
    int ret = 0;

    while (ret == 0 && i < slen) {
        spaces = 0;
        while (i < slen && src[i] == ' ') {
            spaces = 1;
            i++;
        }
        if (i == slen) {
            break;
        }
        if (src[i] == '\n') {
            i++;
            continue;
        }
        if (src[i] == '\r' && i + 1 < slen && src[i + 1] == '\n') {
            i += 2;
            continue;
        }
        if (spaces || (equals > 0 && src[i] != '=') ||
                (src[i] == '=' && ++equals > 2)) {
            ret = MBEDTLS_ERR_BASE64_INVALID_CHARACTER;
            break;
        }
        v = (src[i] == '=') ? 0 : Base64Value(src[i]);
        if (v > 63) {
            ret = MBEDTLS_ERR_BASE64_INVALID_CHARACTER;
            break;
        }
        i++;
        x = (x << 6) | v;
        if (++digits < 4) {
            continue;
        }
        /* Any '=' is in this block, the last one */
        for (j = 0; dst != NULL && j < 3 - equals; j++) {
            dst[n + j] = (byte)(x >> (16 - 8 * j));
        }
        n += 3 - equals;
        digits = 0;
    }
    if (ret == 0 && digits != 0) {
        ret = MBEDTLS_ERR_BASE64_INVALID_CHARACTER;
    }
    wc_ForceZero(&x, sizeof(x));
    *olen = n;
    return ret;
}

int mbedtls_base64_decode(unsigned char* dst, size_t dlen, size_t* olen,
    const unsigned char* src, size_t slen)
{
    size_t n;
    int ret;

    if (olen == NULL || (src == NULL && slen > 0)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    ret = Base64DecodeBlocks(src, slen, NULL, &n);
    if (ret == 0) {
        *olen = n;
        /* As in Mbed TLS, an empty result needs no buffer */
        if ((n != 0 && dst == NULL) || dlen < n) {
            ret = MBEDTLS_ERR_BASE64_BUFFER_TOO_SMALL;
        }
    }
    if (ret == 0 && n != 0) {
        ret = Base64DecodeBlocks(src, slen, dst, &n);
    }
    return ret;
}

int mbedtls_base64_encode(unsigned char* dst, size_t dlen, size_t* olen,
    const unsigned char* src, size_t slen)
{
    word32 x = 0;
    size_t left;
    size_t n;
    size_t i;
    size_t j;

    if (olen == NULL || (src == NULL && slen > 0)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (slen == 0) {
        *olen = 0;
        return 0;
    }
    n = slen / 3 + (slen % 3 != 0);
    if (n > (SIZE_MAX - 1) / 4) {
        *olen = SIZE_MAX;
        return MBEDTLS_ERR_BASE64_BUFFER_TOO_SMALL;
    }
    n *= 4;
    if (dst == NULL || dlen <= n) {
        *olen = n + 1;
        return MBEDTLS_ERR_BASE64_BUFFER_TOO_SMALL;
    }
    for (i = 0, n = 0; i < slen; i += 3, n += 4) {
        left = slen - i;
        x = (word32)src[i] << 16;
        if (left > 1) {
            x |= (word32)src[i + 1] << 8;
        }
        if (left > 2) {
            x |= src[i + 2];
        }
        /* With 1 or 2 bytes left, '=' pads the block */
        for (j = 0; j < 4; j++) {
            dst[n + j] = (j <= left) ?
                Base64Digit((byte)((x >> (18 - 6 * j)) & 0x3f)) : '=';
        }
    }
    dst[n] = '\0';
    *olen = n;
    wc_ForceZero(&x, sizeof(x));
    return 0;
}

/* DER bytes in a line of 64 Base64 digits */
#define PEM_LINE_BYTES 48

int wolfPSA_MbedPemWrite(const char* begin, const char* end,
    const unsigned char* der, size_t derLen, unsigned char* buf, size_t size,
    size_t* olen)
{
    const size_t beginLen = XSTRLEN(begin);
    const size_t endLen = XSTRLEN(end);
    const size_t lines = derLen / PEM_LINE_BYTES +
        (derLen % PEM_LINE_BYTES != 0);
    const size_t blocks = derLen / 3 + (derLen % 3 != 0);
    const size_t extra = beginLen + lines + endLen + 1;
    unsigned char* p = buf;
    size_t len;
    size_t n;
    size_t i;
    int ret = 0;

    if (blocks > (SIZE_MAX - extra) / 4) {
        *olen = SIZE_MAX;
        return MBEDTLS_ERR_BASE64_BUFFER_TOO_SMALL;
    }
    *olen = blocks * 4 + extra;
    if (size < *olen) {
        return MBEDTLS_ERR_BASE64_BUFFER_TOO_SMALL;
    }
    if (buf == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    XMEMCPY(p, begin, beginLen);
    p += beginLen;
    for (i = 0; ret == 0 && i < derLen; i += n) {
        n = (derLen - i < PEM_LINE_BYTES) ? derLen - i : PEM_LINE_BYTES;
        ret = mbedtls_base64_encode(p, size - (size_t)(p - buf), &len,
            der + i, n);
        if (ret == 0) {
            p += len;
            *p++ = '\n';
        }
    }
    if (ret == 0) {
        XMEMCPY(p, end, endLen);
        p += endLen;
        XMEMSET(p, 0, size - (size_t)(p - buf));
    }
    else {
        mbedtls_platform_zeroize(buf, size);
    }
    return ret;
}
#endif /* MBEDTLS_BASE64_C */

#if defined(MBEDTLS_THREADING_PTHREAD)
static int ThreadingRet(int posixRet)
{
    return (posixRet == 0) ? 0 : MBEDTLS_ERR_THREADING_USAGE_ERROR;
}

void mbedtls_mutex_init(mbedtls_threading_mutex_t* mutex)
{
    if (mutex != NULL) {
        mutex->initialized =
            (char)(pthread_mutex_init(&mutex->mutex, NULL) == 0);
    }
}

/* Does nothing for a zeroed or freed mutex, as in TF-PSA-Crypto */
void mbedtls_mutex_free(mbedtls_threading_mutex_t* mutex)
{
    if (mutex != NULL && mutex->initialized) {
        (void)pthread_mutex_destroy(&mutex->mutex);
        mutex->initialized = 0;
    }
}

int mbedtls_mutex_lock(mbedtls_threading_mutex_t* mutex)
{
    if (mutex == NULL || !mutex->initialized) {
        return MBEDTLS_ERR_THREADING_USAGE_ERROR;
    }
    return ThreadingRet(pthread_mutex_lock(&mutex->mutex));
}

int mbedtls_mutex_unlock(mbedtls_threading_mutex_t* mutex)
{
    if (mutex == NULL || !mutex->initialized) {
        return MBEDTLS_ERR_THREADING_USAGE_ERROR;
    }
    return ThreadingRet(pthread_mutex_unlock(&mutex->mutex));
}

int mbedtls_condition_variable_init(
    mbedtls_threading_condition_variable_t* cond)
{
    if (cond == NULL) {
        return MBEDTLS_ERR_THREADING_USAGE_ERROR;
    }
    return ThreadingRet(pthread_cond_init(&cond->cond, NULL));
}

void mbedtls_condition_variable_free(
    mbedtls_threading_condition_variable_t* cond)
{
    if (cond != NULL) {
        (void)pthread_cond_destroy(&cond->cond);
    }
}

int mbedtls_condition_variable_signal(
    mbedtls_threading_condition_variable_t* cond)
{
    if (cond == NULL) {
        return MBEDTLS_ERR_THREADING_USAGE_ERROR;
    }
    return ThreadingRet(pthread_cond_signal(&cond->cond));
}

int mbedtls_condition_variable_broadcast(
    mbedtls_threading_condition_variable_t* cond)
{
    if (cond == NULL) {
        return MBEDTLS_ERR_THREADING_USAGE_ERROR;
    }
    return ThreadingRet(pthread_cond_broadcast(&cond->cond));
}

int mbedtls_condition_variable_wait(
    mbedtls_threading_condition_variable_t* cond,
    mbedtls_threading_mutex_t* mutex)
{
    if (cond == NULL || mutex == NULL || !mutex->initialized) {
        return MBEDTLS_ERR_THREADING_USAGE_ERROR;
    }
    return ThreadingRet(pthread_cond_wait(&cond->cond, &mutex->mutex));
}
#endif /* MBEDTLS_THREADING_PTHREAD */

#endif /* WOLFSSL_PSA_ENGINE */
