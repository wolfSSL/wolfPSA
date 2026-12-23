/* psa_lms_xmss.c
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

#if defined(WOLFSSL_PSA_ENGINE) && \
    (defined(WOLFSSL_HAVE_LMS) || defined(WOLFSSL_HAVE_XMSS))

#include <psa/crypto.h>
#include "psa_size.h"
#include "psa_pqc_internal.h"
#include <wolfpsa/psa_engine.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/types.h>

#ifdef WOLFSSL_HAVE_LMS
#include <wolfssl/wolfcrypt/wc_lms.h>

#define WOLFPSA_HSS_COUNT_LEN 4u

/*
 * Verify an HSS signature.
 *
 * pub     - raw HSS public key blob (RFC 8554 §6.1: u32str(L) || pub[0])
 * pub_len - byte length of pub
 * msg     - message that was signed
 * msg_len - byte length of msg
 * sig     - raw HSS signature blob
 * sig_len - byte length of sig
 *
 * The parameter set (levels/height/winternitz) is auto-derived from the
 * leading type fields in the public key by wc_LmsKey_ImportPubRaw when
 * the key is in INITED state (no SetParameters call required).
 *
 * wc_LmsKey_Verify() return convention: 0 = success, SIG_VERIFY_E = bad
 * signature, other negative values = internal/argument error.  There is
 * no separate *res out-parameter in the current wc_lms.h API.
 */
psa_status_t wolfpsa_hss_verify(const uint8_t *pub, size_t pub_len,
        const uint8_t *msg, size_t msg_len, const uint8_t *sig, size_t sig_len)
{
    int     ret;
    LmsKey  key;

    if (wolfpsa_check_word32_length(pub_len) != PSA_SUCCESS ||
        wolfpsa_check_word32_length(msg_len) != PSA_SUCCESS ||
        wolfpsa_check_word32_length(sig_len) != PSA_SUCCESS) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    ret = wc_LmsKey_Init(&key, NULL, wolfPSA_GetDefaultDevID());
    if (ret != 0) {
        return wc_error_to_psa_status(ret);
    }

    /* Import the raw public key; parameters are auto-derived from the
     * L/lmsType/lmOtsType fields encoded in the blob. */
    ret = wc_LmsKey_ImportPubRaw(&key, pub, (word32)pub_len);
    if (ret != 0) {
        wc_LmsKey_Free(&key);
        return wc_error_to_psa_status(ret);
    }

    ret = wc_LmsKey_Verify(&key, sig, (word32)sig_len,
                           msg, (int)msg_len);

    wc_LmsKey_Free(&key);

    /* BUFFER_E: the signature length does not fit the parameter set. */
    if (ret == WC_NO_ERR_TRACE(SIG_VERIFY_E) || ret == -1 ||
        ret == WC_NO_ERR_TRACE(BUFFER_E)) {
        return PSA_ERROR_INVALID_SIGNATURE;
    }
    if (ret != 0) {
        return wc_error_to_psa_status(ret);
    }

    return PSA_SUCCESS;
}

/* wolfCrypt only takes the HSS format, which is an LMS key behind a level count
 * of 1 and an LMS signature behind a signed-key count of 0. */
psa_status_t wolfpsa_lms_verify(const uint8_t *pub, size_t pub_len,
        const uint8_t *msg, size_t msg_len, const uint8_t *sig, size_t sig_len)
{
    uint8_t hss_pub[HSS_MAX_PUBLIC_KEY_LEN] = { 0, 0, 0, 1 };
    uint8_t *hss_sig;
    psa_status_t status;

    if (pub_len > sizeof(hss_pub) - WOLFPSA_HSS_COUNT_LEN) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (sig_len > HSS_MAX_SIG_LEN - WOLFPSA_HSS_COUNT_LEN) {
        return PSA_ERROR_INVALID_SIGNATURE;
    }
    hss_sig = (uint8_t *)XMALLOC(WOLFPSA_HSS_COUNT_LEN + sig_len, NULL,
                                 DYNAMIC_TYPE_TMP_BUFFER);
    if (hss_sig == NULL) {
        return PSA_ERROR_INSUFFICIENT_MEMORY;
    }
    XMEMCPY(hss_pub + WOLFPSA_HSS_COUNT_LEN, pub, pub_len);
    XMEMSET(hss_sig, 0, WOLFPSA_HSS_COUNT_LEN);
    XMEMCPY(hss_sig + WOLFPSA_HSS_COUNT_LEN, sig, sig_len);

    status = wolfpsa_hss_verify(hss_pub, WOLFPSA_HSS_COUNT_LEN + pub_len, msg,
                                msg_len, hss_sig,
                                WOLFPSA_HSS_COUNT_LEN + sig_len);
    XFREE(hss_sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return status;
}

#endif /* WOLFSSL_HAVE_LMS */

#ifdef WOLFSSL_HAVE_XMSS
#include <wolfssl/wolfcrypt/wc_xmss.h>

/*
 * Verify an XMSS or XMSS^MT signature.
 *
 * pub     - raw XMSS/XMSS^MT public key blob (RFC 8391: OID || root || SEED)
 * pub_len - byte length of pub
 * msg     - message that was signed
 * msg_len - byte length of msg
 * sig     - raw XMSS/XMSS^MT signature blob
 * sig_len - byte length of sig
 *
 * The parameter set is auto-derived from the 4-byte OID prefix in the public
 * key by wc_XmssKey_ImportPubRaw_ex when the key is in INITED state.
 * Because XMSS and XMSS^MT OID spaces overlap we try XMSS (is_xmssmt=0)
 * first; if the OID is not found in the XMSS table we retry with
 * is_xmssmt=1.  A second Init/Free pair is used for the retry so that
 * partial state from the first attempt does not carry over.
 *
 * wc_XmssKey_Verify() return convention: 0 = success, SIG_VERIFY_E / -1 =
 * bad signature, other negative values = internal/argument error.  There is
 * no separate *res out-parameter in the current wc_xmss.h API.
 */
psa_status_t wolfpsa_xmss_verify(const uint8_t *pub, size_t pub_len,
        const uint8_t *msg, size_t msg_len, const uint8_t *sig, size_t sig_len)
{
    int      ret;
    XmssKey  key;
    int      is_xmssmt;

    if (wolfpsa_check_word32_length(pub_len) != PSA_SUCCESS ||
        wolfpsa_check_word32_length(msg_len) != PSA_SUCCESS ||
        wolfpsa_check_word32_length(sig_len) != PSA_SUCCESS) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    /* Try XMSS first (is_xmssmt = 0).  On OID lookup failure
     * (NOT_COMPILED_IN or BUFFER_E from a size mismatch) retry as
     * XMSS^MT (is_xmssmt = 1). */
    for (is_xmssmt = 0; is_xmssmt <= 1; is_xmssmt++) {
        ret = wc_XmssKey_Init(&key, NULL, wolfPSA_GetDefaultDevID());
        if (ret != 0) {
            return wc_error_to_psa_status(ret);
        }

        ret = wc_XmssKey_ImportPubRaw_ex(&key, pub, (word32)pub_len,
                                         is_xmssmt);
        if (ret == WC_NO_ERR_TRACE(NOT_COMPILED_IN) ||
            ret == WC_NO_ERR_TRACE(BUFFER_E)) {
            /* OID not found in this family's table; try the other. */
            wc_XmssKey_Free(&key);
            continue;
        }
        if (ret != 0) {
            /* Genuine import error (bad length, bad state, etc.). */
            wc_XmssKey_Free(&key);
            return wc_error_to_psa_status(ret);
        }

        /* Import succeeded; proceed to verify. */
        break;
    }

    if (ret != 0) {
        /* Neither XMSS nor XMSS^MT table recognised the OID. */
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    ret = wc_XmssKey_Verify(&key, sig, (word32)sig_len,
                            msg, (int)msg_len);

    wc_XmssKey_Free(&key);

    if (ret == WC_NO_ERR_TRACE(SIG_VERIFY_E) || ret == -1 ||
        ret == WC_NO_ERR_TRACE(BUFFER_E)) {
        return PSA_ERROR_INVALID_SIGNATURE;
    }
    if (ret != 0) {
        return wc_error_to_psa_status(ret);
    }

    return PSA_SUCCESS;
}

#endif /* WOLFSSL_HAVE_XMSS */

#endif /* WOLFSSL_PSA_ENGINE && (WOLFSSL_HAVE_LMS || WOLFSSL_HAVE_XMSS) */
