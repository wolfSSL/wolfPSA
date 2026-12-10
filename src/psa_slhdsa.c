/* psa_slhdsa.c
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

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include "psa_config.h"

#if defined(WOLFSSL_PSA_ENGINE) && defined(WOLFSSL_HAVE_SLHDSA)

#include <psa/crypto.h>
#include <wolfpsa/psa_engine.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/mem_track.h>
#include <wolfssl/wolfcrypt/wc_slhdsa.h>
#include "psa_hash_internal.h"
#include "psa_pqc_internal.h"
#include "psa_size.h"
#include <psa_key_storage.h>

static psa_status_t slhdsa_param(psa_key_type_t type, size_t bits,
                                 enum SlhDsaParam *param)
{
    static const struct {
        psa_slh_dsa_family_t family;
        size_t bits;
        enum SlhDsaParam param;
    } supported[] = {
#ifdef WOLFSSL_SLHDSA_PARAM_128S
        { PSA_SLH_DSA_FAMILY_SHAKE_S, 128, SLHDSA_SHAKE128S },
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_192S
        { PSA_SLH_DSA_FAMILY_SHAKE_S, 192, SLHDSA_SHAKE192S },
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_256S
        { PSA_SLH_DSA_FAMILY_SHAKE_S, 256, SLHDSA_SHAKE256S },
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_128F
        { PSA_SLH_DSA_FAMILY_SHAKE_F, 128, SLHDSA_SHAKE128F },
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_192F
        { PSA_SLH_DSA_FAMILY_SHAKE_F, 192, SLHDSA_SHAKE192F },
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_256F
        { PSA_SLH_DSA_FAMILY_SHAKE_F, 256, SLHDSA_SHAKE256F },
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_128S
        { PSA_SLH_DSA_FAMILY_SHA2_S, 128, SLHDSA_SHA2_128S },
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_192S
        { PSA_SLH_DSA_FAMILY_SHA2_S, 192, SLHDSA_SHA2_192S },
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_256S
        { PSA_SLH_DSA_FAMILY_SHA2_S, 256, SLHDSA_SHA2_256S },
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_128F
        { PSA_SLH_DSA_FAMILY_SHA2_F, 128, SLHDSA_SHA2_128F },
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_192F
        { PSA_SLH_DSA_FAMILY_SHA2_F, 192, SLHDSA_SHA2_192F },
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_256F
        { PSA_SLH_DSA_FAMILY_SHA2_F, 256, SLHDSA_SHA2_256F },
#endif
    };
    psa_slh_dsa_family_t family = PSA_KEY_TYPE_SLH_DSA_GET_FAMILY(type);
    size_t i;

    if (bits != 128 && bits != 192 && bits != 256) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
#ifdef WOLFSSL_SLHDSA_VERIFY_ONLY
    if (PSA_KEY_TYPE_IS_SLH_DSA_KEY_PAIR(type)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
#endif
    for (i = 0; i < sizeof(supported) / sizeof(supported[0]); i++) {
        if (supported[i].family == family && supported[i].bits == bits) {
            *param = supported[i].param;
            return PSA_SUCCESS;
        }
    }
    return PSA_ERROR_NOT_SUPPORTED;
}

psa_status_t wolfpsa_slhdsa_check(psa_key_type_t type, size_t bits)
{
    enum SlhDsaParam param;
    return slhdsa_param(type, bits, &param);
}

static psa_status_t slhdsa_init(const psa_key_attributes_t *attributes,
                                SlhDsaKey **key)
{
    enum SlhDsaParam param;
    int ret;
    psa_status_t status = slhdsa_param(attributes->type, attributes->bits,
                                       &param);
    if (status != PSA_SUCCESS) {
        return status;
    }
    *key = (SlhDsaKey *)XMALLOC(sizeof(**key), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (*key == NULL) {
        return PSA_ERROR_INSUFFICIENT_MEMORY;
    }
    ret = wc_SlhDsaKey_Init(*key, param, NULL, wolfPSA_GetDefaultDevID());
    if (ret != 0) {
        wc_SlhDsaKey_Free(*key);
        XFREE(*key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        *key = NULL;
    }
    return wc_error_to_psa_status(ret);
}

static void slhdsa_free(SlhDsaKey *key)
{
    wc_SlhDsaKey_Free(key);
    XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
}

#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
psa_status_t wolfpsa_slhdsa_make_key(const psa_key_attributes_t *attributes,
    const uint8_t *seed, psa_key_id_t *id)
{
    SlhDsaKey *key;
    typedef struct {
        uint8_t random[WOLFPSA_SLHDSA_MAX_SEED_SIZE];
        uint8_t encoded[WOLFPSA_SLHDSA_MAX_KEY_PAIR_SIZE];
    } slhdsa_key_buffers_t;
    WC_DECLARE_VAR(scratch, slhdsa_key_buffers_t, 1, NULL);
    word32 encoded_length = WOLFPSA_SLHDSA_MAX_KEY_PAIR_SIZE;
    word32 n = (word32)(attributes->bits / 8u);
    int ret;
    psa_status_t status = slhdsa_init(attributes, &key);

    if (status != PSA_SUCCESS) {
        return status;
    }
    WC_ALLOC_VAR_EX(scratch, slhdsa_key_buffers_t, 1, NULL,
        DYNAMIC_TYPE_TMP_BUFFER, {
            slhdsa_free(key);
            return PSA_ERROR_INSUFFICIENT_MEMORY;
        });
    if (seed == NULL) {
        status = psa_generate_random(scratch->random, 3u * n);
        seed = scratch->random;
    }
    if (status == PSA_SUCCESS) {
        ret = wc_SlhDsaKey_MakeKeyWithRandom(key, seed, n, seed + n, n,
                                             seed + 2u * n, n);
        if (ret == 0) {
            ret = wc_SlhDsaKey_ExportPrivate(key, scratch->encoded, &encoded_length);
        }
        status = wc_error_to_psa_status(ret);
    }
    if (status == PSA_SUCCESS) {
        status = psa_import_key(attributes, scratch->encoded, encoded_length, id);
    }
    wc_ForceZero(scratch, sizeof(*scratch));
    WC_FREE_VAR_EX(scratch, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    slhdsa_free(key);
    return status;
}
#endif

static psa_status_t slhdsa_load(const psa_key_attributes_t *attributes,
    const uint8_t *data, size_t length, SlhDsaKey **key)
{
    int ret;
    psa_status_t status;

    if (length != PSA_EXPORT_KEY_OUTPUT_SIZE(attributes->type,
                                            attributes->bits)) {
        return PSA_ERROR_DATA_INVALID;
    }
    status = slhdsa_init(attributes, key);
    if (status != PSA_SUCCESS) {
        return status;
    }
#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    if (PSA_KEY_TYPE_IS_SLH_DSA_KEY_PAIR(attributes->type)) {
        ret = wc_SlhDsaKey_ImportPrivate(*key, data, (word32)length);
    }
    else
#endif
    {
        ret = wc_SlhDsaKey_ImportPublic(*key, data, (word32)length);
    }
    if (ret != 0) {
        slhdsa_free(*key);
        *key = NULL;
    }
    return wc_error_to_psa_status(ret);
}

#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
psa_status_t wolfpsa_slhdsa_validate_pair(const psa_key_attributes_t *attributes,
    const uint8_t *data, size_t length)
{
    SlhDsaKey *key;
    psa_status_t status = slhdsa_load(attributes, data, length, &key);

    if (status == PSA_SUCCESS) {
        int ret = wc_SlhDsaKey_CheckKey(key);
        status = ret == WC_KEY_MISMATCH_E ? PSA_ERROR_INVALID_ARGUMENT :
                 wc_error_to_psa_status(ret);
        slhdsa_free(key);
    }
    return status;
}
#endif

static enum wc_HashType slhdsa_hash_type(psa_algorithm_t hash_alg)
{
    switch (hash_alg) {
        case PSA_ALG_SHA_256: return WC_HASH_TYPE_SHA256;
        case PSA_ALG_SHA_512_256: return WC_HASH_TYPE_SHA512_256;
        case PSA_ALG_SHA_384: return WC_HASH_TYPE_SHA384;
        case PSA_ALG_SHA_512: return WC_HASH_TYPE_SHA512;
        case PSA_ALG_SHA3_256: return WC_HASH_TYPE_SHA3_256;
        case PSA_ALG_SHA3_384: return WC_HASH_TYPE_SHA3_384;
        case PSA_ALG_SHA3_512: return WC_HASH_TYPE_SHA3_512;
        case PSA_ALG_SHAKE128_256: return WC_HASH_TYPE_SHAKE128;
        case PSA_ALG_SHAKE256_512: return WC_HASH_TYPE_SHAKE256;
        default: return WC_HASH_TYPE_NONE;
    }
}

psa_status_t wolfpsa_slhdsa_check_usage(const psa_key_attributes_t *attributes,
    psa_algorithm_t alg, psa_key_usage_t usage)
{
    const psa_key_usage_t sign = PSA_KEY_USAGE_SIGN_HASH |
                                 PSA_KEY_USAGE_SIGN_MESSAGE;
    const psa_key_usage_t verify = PSA_KEY_USAGE_VERIFY_HASH |
                                   PSA_KEY_USAGE_VERIFY_MESSAGE;
    const psa_key_usage_t hash = PSA_KEY_USAGE_SIGN_HASH |
                                 PSA_KEY_USAGE_VERIFY_HASH;
    psa_algorithm_t hash_alg;

    if ((usage & (sign | verify)) == 0 || (usage & ~(sign | verify)) != 0 ||
        ((usage & sign) != 0 &&
         !PSA_KEY_TYPE_IS_SLH_DSA_KEY_PAIR(attributes->type))) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (!wolfpsa_sign_alg_permitted(psa_get_key_algorithm(attributes), alg,
                                    usage) &&
        !wolfpsa_sign_alg_permitted(psa_get_key_enrollment_algorithm(attributes),
                                    alg, usage)) {
        return PSA_ERROR_NOT_PERMITTED;
    }
    if (PSA_ALG_IS_SLH_DSA(alg)) {
        return (usage & hash) == 0 ? PSA_SUCCESS : PSA_ERROR_INVALID_ARGUMENT;
    }
    if (!PSA_ALG_IS_HASH_SLH_DSA(alg)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    hash_alg = PSA_ALG_GET_HASH(alg);
    if (hash_alg == PSA_ALG_ANY_HASH) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (slhdsa_hash_type(hash_alg) == WC_HASH_TYPE_NONE) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (PSA_HASH_LENGTH(hash_alg) * 4u < attributes->bits) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    return psa_hash_check_alg_supported(hash_alg);
}

static psa_status_t slhdsa_prepare_input(psa_algorithm_t alg, int is_hash,
    const uint8_t **input, size_t *length, uint8_t *digest,
    enum wc_HashType *hash_type)
{
    psa_algorithm_t hash_alg;
    size_t digest_length;
    psa_status_t status;

    *hash_type = WC_HASH_TYPE_NONE;
    if (wolfpsa_check_word32_length(*length) != PSA_SUCCESS) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (PSA_ALG_IS_SLH_DSA(alg)) {
        return is_hash ? PSA_ERROR_INVALID_ARGUMENT : PSA_SUCCESS;
    }
    if (!PSA_ALG_IS_HASH_SLH_DSA(alg)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    hash_alg = PSA_ALG_GET_HASH(alg);
    *hash_type = slhdsa_hash_type(hash_alg);
    if (*hash_type == WC_HASH_TYPE_NONE) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    digest_length = PSA_HASH_LENGTH(hash_alg);
    if (is_hash && *length != digest_length) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (is_hash) {
        return PSA_SUCCESS;
    }
    status = psa_hash_compute(hash_alg, *input, *length, digest,
                              WOLFPSA_HASH_MAX_SIZE, length);
    *input = digest;
    return status;
}

#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
psa_status_t wolfpsa_slhdsa_sign(const psa_key_attributes_t *attributes,
    const uint8_t *key_data, size_t key_length, psa_algorithm_t alg,
    const uint8_t *context, size_t context_length, const uint8_t *input,
    size_t input_length, int is_hash, uint8_t *sig, size_t sig_size,
    size_t *sig_length)
{
    SlhDsaKey *key;
    enum wc_HashType hash_type;
    uint8_t digest[WOLFPSA_HASH_MAX_SIZE];
    uint8_t random[WOLFPSA_SLHDSA_MAX_N];
    word32 length;
    int ret;
    psa_status_t status;

    if (!PSA_KEY_TYPE_IS_SLH_DSA_KEY_PAIR(attributes->type)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    status = slhdsa_prepare_input(alg, is_hash, &input, &input_length,
                                  digest, &hash_type);
    if (status != PSA_SUCCESS) {
        return status;
    }
    status = slhdsa_load(attributes, key_data, key_length, &key);
    if (status != PSA_SUCCESS) {
        return status;
    }
    length = (word32)wc_SlhDsaKey_SigSize(key);
    if (sig_size < length) {
        status = PSA_ERROR_BUFFER_TOO_SMALL;
    }
    else if (alg == PSA_ALG_DETERMINISTIC_SLH_DSA) {
        ret = wc_SlhDsaKey_SignDeterministic(key, context, (byte)context_length,
            input, (word32)input_length, sig, &length);
        status = wc_error_to_psa_status(ret);
    }
    else if (PSA_ALG_IS_DETERMINISTIC_HASH_SLH_DSA(alg)) {
        ret = wc_SlhDsaKey_SignHashDeterministic(key, context,
            (byte)context_length, input, (word32)input_length, hash_type,
            sig, &length);
        status = wc_error_to_psa_status(ret);
    }
    else {
        status = psa_generate_random(random, attributes->bits / 8u);
        if (status == PSA_SUCCESS) {
            if (hash_type == WC_HASH_TYPE_NONE) {
                ret = wc_SlhDsaKey_SignWithRandom(key, context,
                    (byte)context_length, input, (word32)input_length,
                    sig, &length, random);
            }
            else {
                ret = wc_SlhDsaKey_SignHashWithRandom(key, context,
                    (byte)context_length, input, (word32)input_length,
                    hash_type, sig, &length, random);
            }
            status = wc_error_to_psa_status(ret);
        }
        wc_ForceZero(random, sizeof(random));
    }
    if (status == PSA_SUCCESS) {
        *sig_length = length;
    }
    slhdsa_free(key);
    return status;
}
#endif

psa_status_t wolfpsa_slhdsa_verify(const psa_key_attributes_t *attributes,
    const uint8_t *key_data, size_t key_length, psa_algorithm_t alg,
    const uint8_t *context, size_t context_length, const uint8_t *input,
    size_t input_length, int is_hash, const uint8_t *sig, size_t sig_length)
{
    SlhDsaKey *key;
    enum wc_HashType hash_type;
    uint8_t digest[WOLFPSA_HASH_MAX_SIZE];
    int ret;
    psa_status_t status = slhdsa_prepare_input(alg, is_hash, &input,
        &input_length, digest, &hash_type);

    if (status != PSA_SUCCESS) {
        return status;
    }
    status = slhdsa_load(attributes, key_data, key_length, &key);
    if (status != PSA_SUCCESS) {
        return status;
    }
    if (sig_length != (size_t)wc_SlhDsaKey_SigSize(key)) {
        status = PSA_ERROR_INVALID_SIGNATURE;
    }
    else {
        if (hash_type == WC_HASH_TYPE_NONE) {
            ret = wc_SlhDsaKey_Verify(key, context, (byte)context_length,
                input, (word32)input_length, sig, (word32)sig_length);
        }
        else {
            ret = wc_SlhDsaKey_VerifyHash(key, context, (byte)context_length,
                input, (word32)input_length, hash_type, sig, (word32)sig_length);
        }
        status = wc_error_to_psa_status(ret);
    }
    slhdsa_free(key);
    return status;
}
#endif
