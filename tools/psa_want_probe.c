/* psa_want_probe.c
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

/*
 * NOT a compiled translation unit. This file is *preprocessed* at build time
 * (gcc -E -P) with the same wolfCrypt configuration as the rest of the build,
 * and gen-crypto-config.py extracts the surviving `__WPSA_EMIT__<symbol>`
 * lines to generate wolfpsa/psa/crypto_config_zephyr.h (Zephyr) or
 * crypto_config_generated.h (Makefile) -- the consumer-visible
 * PSA_WANT_ surface. Each block below maps an enabled wolfCrypt feature to the
 * PSA_WANT_ symbol(s) wolfPSA exposes for it, so the advertised PSA surface is
 * exactly "what wolfCrypt compiled" intersected with "what wolfPSA implements".
 *
 * Excluded on purpose (wolfPSA has no PSA binding): finite-field DH, PAKE,
 * Camellia, ARIA. Keep this in sync with src/ when a feature graduates.
 */

/* The wolfCrypt configuration as src/ sees it. The Zephyr build defines
 * __ASSEMBLER__ so settings.h skips the Zephyr kernel headers. */
#ifdef HAVE_CONFIG_H
#include <config.h>
#endif /* HAVE_CONFIG_H */
#include <wolfssl/wolfcrypt/settings.h>

/* ----- Hashes ----- */
#if !defined(NO_SHA)
__WPSA_EMIT__PSA_WANT_ALG_SHA_1
#endif
#if defined(WOLFSSL_SHA224)
__WPSA_EMIT__PSA_WANT_ALG_SHA_224
#endif
#if !defined(NO_SHA256)
__WPSA_EMIT__PSA_WANT_ALG_SHA_256
#endif
#if defined(WOLFSSL_SHA384)
__WPSA_EMIT__PSA_WANT_ALG_SHA_384
#endif
#if defined(WOLFSSL_SHA512)
__WPSA_EMIT__PSA_WANT_ALG_SHA_512
#endif
#if defined(WOLFSSL_SHA3)
__WPSA_EMIT__PSA_WANT_ALG_SHA3_224
__WPSA_EMIT__PSA_WANT_ALG_SHA3_256
__WPSA_EMIT__PSA_WANT_ALG_SHA3_384
__WPSA_EMIT__PSA_WANT_ALG_SHA3_512
#endif
#if defined(WOLFSSL_SHAKE128)
__WPSA_EMIT__PSA_WANT_ALG_SHAKE128
#endif
#if defined(WOLFSSL_SHAKE256)
__WPSA_EMIT__PSA_WANT_ALG_SHAKE256
#endif
#if !defined(NO_MD5)
__WPSA_EMIT__PSA_WANT_ALG_MD5
#endif
#if defined(WOLFSSL_RIPEMD)
__WPSA_EMIT__PSA_WANT_ALG_RIPEMD160
#endif

/* ----- MAC ----- */
__WPSA_EMIT__PSA_WANT_ALG_HMAC
__WPSA_EMIT__PSA_WANT_KEY_TYPE_HMAC
#if defined(WOLFSSL_CMAC)
__WPSA_EMIT__PSA_WANT_ALG_CMAC
#endif

/* ----- AES + modes ----- */
#if !defined(NO_AES)
__WPSA_EMIT__PSA_WANT_KEY_TYPE_AES
/* AES-CBC is present in wolfCrypt unless explicitly removed. */
#if !defined(NO_AES_CBC)
__WPSA_EMIT__PSA_WANT_ALG_CBC_NO_PADDING
__WPSA_EMIT__PSA_WANT_ALG_CBC_PKCS7
#endif
#if defined(HAVE_AES_ECB)
__WPSA_EMIT__PSA_WANT_ALG_ECB_NO_PADDING
#endif
#if defined(WOLFSSL_AES_COUNTER)
__WPSA_EMIT__PSA_WANT_ALG_CTR
#endif
#if defined(WOLFSSL_AES_CFB)
__WPSA_EMIT__PSA_WANT_ALG_CFB
#endif
#if defined(WOLFSSL_AES_OFB)
__WPSA_EMIT__PSA_WANT_ALG_OFB
#endif
#if defined(HAVE_AESGCM)
__WPSA_EMIT__PSA_WANT_ALG_GCM
#endif
#if defined(HAVE_AESCCM)
__WPSA_EMIT__PSA_WANT_ALG_CCM
#endif
/* CCM* without a tag is a CTR cipher in psa_cipher.c, with no CCM code */
#if defined(WOLFSSL_AES_COUNTER)
__WPSA_EMIT__PSA_WANT_ALG_CCM_STAR_NO_TAG
#endif
#endif /* !NO_AES */

/* ----- ChaCha20 / Poly1305 ----- */
#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
__WPSA_EMIT__PSA_WANT_KEY_TYPE_CHACHA20
__WPSA_EMIT__PSA_WANT_ALG_CHACHA20_POLY1305
__WPSA_EMIT__PSA_WANT_ALG_STREAM_CIPHER
#endif

/* ----- RSA ----- */
#if !defined(NO_RSA)
__WPSA_EMIT__PSA_WANT_KEY_TYPE_RSA_PUBLIC_KEY
__WPSA_EMIT__PSA_WANT_KEY_TYPE_RSA_KEY_PAIR_BASIC
__WPSA_EMIT__PSA_WANT_KEY_TYPE_RSA_KEY_PAIR_IMPORT
__WPSA_EMIT__PSA_WANT_KEY_TYPE_RSA_KEY_PAIR_EXPORT
__WPSA_EMIT__PSA_WANT_ALG_RSA_PKCS1V15_SIGN
__WPSA_EMIT__PSA_WANT_ALG_RSA_PKCS1V15_SIGN_RAW
__WPSA_EMIT__PSA_WANT_ALG_RSA_PKCS1V15_CRYPT
#if defined(WOLFSSL_KEY_GEN)
__WPSA_EMIT__PSA_WANT_KEY_TYPE_RSA_KEY_PAIR_GENERATE
#endif
#if defined(WC_RSA_PSS)
__WPSA_EMIT__PSA_WANT_ALG_RSA_PSS
#if defined(WOLFSSL_PSS_SALT_LEN_DISCOVER)
__WPSA_EMIT__PSA_WANT_ALG_RSA_PSS_ANY_SALT
#endif
#endif
#if defined(WOLFSSL_RSA_OAEP) || defined(WC_RSA_OAEP)
__WPSA_EMIT__PSA_WANT_ALG_RSA_OAEP
#endif
#endif /* !NO_RSA */

/* ----- ECC key types, for every curve family ----- */
#if defined(HAVE_ECC) || defined(HAVE_CURVE25519) || defined(HAVE_CURVE448) || \
    defined(HAVE_ED25519) || defined(HAVE_ED448)
__WPSA_EMIT__PSA_WANT_KEY_TYPE_ECC_PUBLIC_KEY
__WPSA_EMIT__PSA_WANT_KEY_TYPE_ECC_KEY_PAIR_BASIC
__WPSA_EMIT__PSA_WANT_KEY_TYPE_ECC_KEY_PAIR_IMPORT
__WPSA_EMIT__PSA_WANT_KEY_TYPE_ECC_KEY_PAIR_EXPORT
__WPSA_EMIT__PSA_WANT_KEY_TYPE_ECC_KEY_PAIR_GENERATE
#endif
#if defined(HAVE_ECC) || defined(HAVE_CURVE25519) || defined(HAVE_CURVE448)
__WPSA_EMIT__PSA_WANT_ALG_ECDH
#endif

/* ----- ECC (secp, Koblitz, Brainpool) ----- */
#if defined(HAVE_ECC)
__WPSA_EMIT__PSA_WANT_KEY_TYPE_ECC_KEY_PAIR_DERIVE
__WPSA_EMIT__PSA_WANT_ALG_ECDSA
__WPSA_EMIT__PSA_WANT_ALG_ECDSA_ANY
#if defined(WOLFSSL_ECDSA_DETERMINISTIC_K)
__WPSA_EMIT__PSA_WANT_ALG_DETERMINISTIC_ECDSA
#endif
/* The curve sizes as wolfCrypt's ecc.c enables them */
#if (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 256
#define WPSA_ECC256
#endif
#if (defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 384
#define WPSA_ECC384
#endif
#if (defined(HAVE_ECC512) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 512
#define WPSA_ECC512
#endif
#if (defined(HAVE_ECC521) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 521
#define WPSA_ECC521
#endif
#if !defined(NO_ECC_SECP)
#if defined(WPSA_ECC256)
__WPSA_EMIT__PSA_WANT_ECC_SECP_R1_256
#endif
#if defined(WPSA_ECC384)
__WPSA_EMIT__PSA_WANT_ECC_SECP_R1_384
#endif
#if defined(WPSA_ECC521)
__WPSA_EMIT__PSA_WANT_ECC_SECP_R1_521
#endif
#endif /* !NO_ECC_SECP */
#if defined(HAVE_ECC_KOBLITZ) && defined(WPSA_ECC256)
__WPSA_EMIT__PSA_WANT_ECC_SECP_K1_256
#endif
#if defined(HAVE_ECC_BRAINPOOL)
#if defined(WPSA_ECC256)
__WPSA_EMIT__PSA_WANT_ECC_BRAINPOOL_P_R1_256
#endif
#if defined(WPSA_ECC384)
__WPSA_EMIT__PSA_WANT_ECC_BRAINPOOL_P_R1_384
#endif
#if defined(WPSA_ECC512)
__WPSA_EMIT__PSA_WANT_ECC_BRAINPOOL_P_R1_512
#endif
#endif /* HAVE_ECC_BRAINPOOL */
#endif /* HAVE_ECC */

/* ----- Montgomery curves ----- */
#if defined(HAVE_CURVE25519)
__WPSA_EMIT__PSA_WANT_ECC_MONTGOMERY_255
#endif
#if defined(HAVE_CURVE448)
__WPSA_EMIT__PSA_WANT_ECC_MONTGOMERY_448
#endif

/* ----- Edwards curves ----- */
#if defined(HAVE_ED25519)
__WPSA_EMIT__PSA_WANT_ECC_TWISTED_EDWARDS_255
__WPSA_EMIT__PSA_WANT_ALG_ED25519PH
#endif
#if defined(HAVE_ED448)
__WPSA_EMIT__PSA_WANT_ECC_TWISTED_EDWARDS_448
__WPSA_EMIT__PSA_WANT_ALG_ED448PH
#endif
#if defined(HAVE_ED25519) || defined(HAVE_ED448)
__WPSA_EMIT__PSA_WANT_ALG_PURE_EDDSA
#endif

/* ----- KDFs ----- */
#if defined(HAVE_HKDF)
__WPSA_EMIT__PSA_WANT_ALG_HKDF
__WPSA_EMIT__PSA_WANT_ALG_HKDF_EXTRACT
__WPSA_EMIT__PSA_WANT_ALG_HKDF_EXPAND
#endif
/* Keep in sync with src/psa_key_derivation.c. */
#if defined(HAVE_PBKDF2) && !defined(NO_PWDBASED)
#define WPSA_PBKDF2
__WPSA_EMIT__PSA_WANT_ALG_PBKDF2_HMAC
#if defined(WOLFSSL_CMAC) && !defined(NO_AES)
__WPSA_EMIT__PSA_WANT_ALG_PBKDF2_AES_CMAC_PRF_128
#endif
#endif /* HAVE_PBKDF2 && !NO_PWDBASED */
__WPSA_EMIT__PSA_WANT_ALG_SP800_108_COUNTER_HMAC
#if defined(WOLFSSL_CMAC) && !defined(NO_AES)
__WPSA_EMIT__PSA_WANT_ALG_SP800_108_COUNTER_CMAC
#endif
#if defined(WOLFSSL_HAVE_PRF)
__WPSA_EMIT__PSA_WANT_ALG_TLS12_PRF
__WPSA_EMIT__PSA_WANT_ALG_TLS12_PSK_TO_MS
#endif

/* ----- Key-derivation input key types ----- */
__WPSA_EMIT__PSA_WANT_KEY_TYPE_RAW_DATA
__WPSA_EMIT__PSA_WANT_KEY_TYPE_DERIVE
#if defined(WPSA_PBKDF2)
__WPSA_EMIT__PSA_WANT_KEY_TYPE_PASSWORD
__WPSA_EMIT__PSA_WANT_KEY_TYPE_PASSWORD_HASH
#endif

/* ----- PQC ----- */
#if defined(WOLFSSL_HAVE_MLKEM)
__WPSA_EMIT__PSA_WANT_KEY_TYPE_ML_KEM
#endif
#if defined(WOLFSSL_HAVE_MLDSA)
__WPSA_EMIT__PSA_WANT_KEY_TYPE_ML_DSA
#endif

#if defined(WOLFSSL_HAVE_SLHDSA)
#include <wolfssl/wolfcrypt/wc_slhdsa.h>
__WPSA_EMIT__PSA_WANT_KEY_TYPE_SLH_DSA_PUBLIC_KEY
#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
__WPSA_EMIT__PSA_WANT_KEY_TYPE_SLH_DSA_KEY_PAIR
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_128S
__WPSA_EMIT__PSA_WANT_SLH_DSA_SHAKE_128S
#endif
#if defined(WOLFSSL_SLHDSA_PARAM_128S) || defined(WOLFSSL_SLHDSA_PARAM_SHA2_128S)
__WPSA_EMIT__PSA_WANT_SLH_DSA_128S
#endif
#if defined(WOLFSSL_SLHDSA_PARAM_128F) || defined(WOLFSSL_SLHDSA_PARAM_SHA2_128F)
__WPSA_EMIT__PSA_WANT_SLH_DSA_128F
#endif
#if defined(WOLFSSL_SLHDSA_PARAM_192S) || defined(WOLFSSL_SLHDSA_PARAM_SHA2_192S)
__WPSA_EMIT__PSA_WANT_SLH_DSA_192S
#endif
#if defined(WOLFSSL_SLHDSA_PARAM_192F) || defined(WOLFSSL_SLHDSA_PARAM_SHA2_192F)
__WPSA_EMIT__PSA_WANT_SLH_DSA_192F
#endif
#if defined(WOLFSSL_SLHDSA_PARAM_256S) || defined(WOLFSSL_SLHDSA_PARAM_SHA2_256S)
__WPSA_EMIT__PSA_WANT_SLH_DSA_256S
#endif
#if defined(WOLFSSL_SLHDSA_PARAM_256F) || defined(WOLFSSL_SLHDSA_PARAM_SHA2_256F)
__WPSA_EMIT__PSA_WANT_SLH_DSA_256F
#endif
#if defined(WOLFSSL_SLHDSA_PARAM_128S) && \
    defined(WOLFSSL_SLHDSA_PARAM_128F) && \
    defined(WOLFSSL_SLHDSA_PARAM_192S) && \
    defined(WOLFSSL_SLHDSA_PARAM_192F) && \
    defined(WOLFSSL_SLHDSA_PARAM_256S) && \
    defined(WOLFSSL_SLHDSA_PARAM_256F) && \
    defined(WOLFSSL_SLHDSA_PARAM_SHA2_128S) && \
    defined(WOLFSSL_SLHDSA_PARAM_SHA2_128F) && \
    defined(WOLFSSL_SLHDSA_PARAM_SHA2_192S) && \
    defined(WOLFSSL_SLHDSA_PARAM_SHA2_192F) && \
    defined(WOLFSSL_SLHDSA_PARAM_SHA2_256S) && \
    defined(WOLFSSL_SLHDSA_PARAM_SHA2_256F)
__WPSA_EMIT__PSA_WANT_SLH_DSA_ALL_PARAMETER_SETS
#endif
#endif

/* ----- TF-PSA-Crypto options ----- */
#if !defined(NO_FILESYSTEM)
__WPSA_EMIT__MBEDTLS_FS_IO
#endif
/* The PSA RNG, wolfCrypt's DRBG. No public API in TF-PSA-Crypto 1.x. */
#if !defined(WC_NO_RNG) && !defined(NO_HASH_WRAPPER) && \
    (!defined(NO_SHA256) || defined(WOLFSSL_SHA512))
__WPSA_EMIT__MBEDTLS_ENTROPY_C
#endif
/* ctr_drbg needs the Hash DRBG: a custom generator or RDRAND bypasses it */
#if !defined(WC_NO_RNG) && !defined(WC_NO_HASHDRBG) && \
    !defined(CUSTOM_RAND_GENERATE_BLOCK) && !defined(HAVE_INTEL_RDRAND)
__WPSA_EMIT__MBEDTLS_CTR_DRBG_C
#endif
/* wolfPSA's own Base64, off with wolfCrypt's NO_CODING */
#if !defined(NO_CODING)
__WPSA_EMIT__MBEDTLS_BASE64_C
#endif /* !NO_CODING */
/* pk decrypts PKCS #8 keys with wolfCrypt. Keep in sync with
 * src/psa_tf_psa.c. */
#if defined(HAVE_PKCS8) && !defined(NO_PWDBASED)
__WPSA_EMIT__MBEDTLS_PKCS5_C
#endif /* HAVE_PKCS8 && !NO_PWDBASED */
/* pk writing encodes RSA or EC keys with wolfCrypt. Keep in sync with
 * src/psa_tf_psa.c. */
#if !defined(NO_ASN) && \
    ((!defined(NO_RSA) && defined(WOLFSSL_KEY_TO_DER)) || \
     (defined(HAVE_ECC) && defined(HAVE_ECC_KEY_EXPORT)))
__WPSA_EMIT__MBEDTLS_PK_WRITE_C
#endif /* !NO_ASN && (RSA or EC key export) */

/* ----- Mbed TLS options, MBEDTLS_COMPAT=1 ----- */
#if defined(WOLFPSA_MBEDTLS_COMPAT)
__WPSA_EMIT__MBEDTLS_ERROR_C
__WPSA_EMIT__MBEDTLS_VERSION_C
#endif /* WOLFPSA_MBEDTLS_COMPAT */
/* PEM needs MBEDTLS_BASE64_C, and pk parses PEM keys with wolfCrypt's PEM and
 * certificate code. Keep in sync with src/psa_tf_psa.c. */
#if defined(WOLFPSA_MBEDTLS_COMPAT) && !defined(NO_CODING) && \
    defined(WOLFSSL_PEM_TO_DER) && !defined(NO_CERTS)
__WPSA_EMIT__MBEDTLS_PEM_PARSE_C
#endif /* WOLFPSA_MBEDTLS_COMPAT && Base64 && PEM keys */
#if defined(WOLFPSA_MBEDTLS_COMPAT) && !defined(NO_CODING)
__WPSA_EMIT__MBEDTLS_PEM_WRITE_C
#endif /* WOLFPSA_MBEDTLS_COMPAT && Base64 */
#if defined(WOLFPSA_MBEDTLS_COMPAT) && !defined(NO_ASN) && !defined(NO_CERTS)
__WPSA_EMIT__MBEDTLS_X509_CRT_PARSE_C
__WPSA_EMIT__MBEDTLS_X509_CRL_PARSE_C
#if !defined(WOLFCRYPT_ONLY) && defined(HAVE_SNI)
/* USE_WOLFSSL_IO, when wolfSSL has socket I/O */
#include <wolfssl/wolfio.h>
#if defined(USE_WOLFSSL_IO)
__WPSA_EMIT__MBEDTLS_NET_C
#endif
__WPSA_EMIT__MBEDTLS_SSL_TLS_C
__WPSA_EMIT__MBEDTLS_SSL_KEEP_PEER_CERTIFICATE
#if !defined(NO_WOLFSSL_CLIENT)
__WPSA_EMIT__MBEDTLS_SSL_CLI_C
#endif
#if !defined(NO_WOLFSSL_SERVER)
__WPSA_EMIT__MBEDTLS_SSL_SRV_C
#endif
#if !defined(WOLFSSL_NO_TLS12)
__WPSA_EMIT__MBEDTLS_SSL_PROTO_TLS1_2
#endif
#if defined(WOLFSSL_TLS13)
__WPSA_EMIT__MBEDTLS_SSL_PROTO_TLS1_3
#endif
#if defined(HAVE_MAX_FRAGMENT)
__WPSA_EMIT__MBEDTLS_SSL_MAX_FRAGMENT_LENGTH
#endif /* HAVE_MAX_FRAGMENT */
#if defined(HAVE_KEYING_MATERIAL)
__WPSA_EMIT__MBEDTLS_SSL_KEYING_MATERIAL_EXPORT
#endif /* HAVE_KEYING_MATERIAL */
#if defined(HAVE_ALPN)
__WPSA_EMIT__MBEDTLS_SSL_ALPN
#endif /* HAVE_ALPN */
/* TLS 1.3 PSK uses WOLFSSL_DEF_PSK_CIPHER, which internal.h sets by default */
#if !defined(NO_PSK) && defined(WOLFSSL_TLS13) && \
    defined(WOLFSSL_DEF_PSK_CIPHER)
__WPSA_EMIT__MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK_ENABLED
#endif /* !NO_PSK && WOLFSSL_TLS13 && WOLFSSL_DEF_PSK_CIPHER */
/* BUILD_TLS_*, the suites wolfSSL offers */
#include <wolfssl/internal.h>
#if !defined(NO_PSK) && defined(BUILD_TLS_AES_128_GCM_SHA256)
__WPSA_EMIT__MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK_ENABLED
#endif /* !NO_PSK && BUILD_TLS_AES_128_GCM_SHA256 */
#if !defined(WOLFSSL_NO_TLS12)
#if defined(BUILD_TLS_PSK_WITH_AES_128_CBC_SHA) || \
    defined(BUILD_TLS_PSK_WITH_AES_256_CBC_SHA) || \
    defined(BUILD_TLS_PSK_WITH_AES_128_CBC_SHA256) || \
    defined(BUILD_TLS_PSK_WITH_AES_256_CBC_SHA384) || \
    defined(BUILD_TLS_PSK_WITH_AES_128_GCM_SHA256) || \
    defined(BUILD_TLS_PSK_WITH_AES_256_GCM_SHA384) || \
    defined(BUILD_TLS_PSK_WITH_AES_128_CCM) || \
    defined(BUILD_TLS_PSK_WITH_AES_256_CCM) || \
    defined(BUILD_TLS_PSK_WITH_AES_128_CCM_8) || \
    defined(BUILD_TLS_PSK_WITH_AES_256_CCM_8) || \
    defined(BUILD_TLS_PSK_WITH_CHACHA20_POLY1305_SHA256) || \
    defined(BUILD_TLS_PSK_WITH_NULL_SHA) || \
    defined(BUILD_TLS_PSK_WITH_NULL_SHA256) || \
    defined(BUILD_TLS_PSK_WITH_NULL_SHA384)
__WPSA_EMIT__MBEDTLS_KEY_EXCHANGE_PSK_ENABLED
#endif /* a TLS_PSK_WITH_* suite */
#if defined(BUILD_TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256) || \
    defined(BUILD_TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256) || \
    defined(BUILD_TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256) || \
    defined(BUILD_TLS_ECDHE_PSK_WITH_NULL_SHA256)
__WPSA_EMIT__MBEDTLS_KEY_EXCHANGE_ECDHE_PSK_ENABLED
#endif /* a TLS_ECDHE_PSK_WITH_* suite */
#endif /* !WOLFSSL_NO_TLS12 */
/* TLS 1.2 only, with peers that have RFC 5746 */
#if defined(HAVE_SECURE_RENEGOTIATION) && !defined(WOLFSSL_NO_TLS12)
__WPSA_EMIT__MBEDTLS_SSL_RENEGOTIATION
#endif /* HAVE_SECURE_RENEGOTIATION && !WOLFSSL_NO_TLS12 */
/* A TLS 1.3 ticket is signaled from wolfSSL's session cache callback */
#if defined(HAVE_SESSION_TICKET) && defined(HAVE_EXT_CACHE) && \
    !defined(NO_SESSION_CACHE)
__WPSA_EMIT__MBEDTLS_SSL_SESSION_TICKETS
/* A server's tickets, from wolfSSL's ticket encryption callback */
#if !defined(NO_WOLFSSL_SERVER)
__WPSA_EMIT__MBEDTLS_SSL_TICKET_C
#endif /* !NO_WOLFSSL_SERVER */
#endif /* HAVE_SESSION_TICKET && HAVE_EXT_CACHE && !NO_SESSION_CACHE */
/* Saved sessions, which a server reaches through wolfSSL's callbacks */
#if defined(HAVE_EXT_CACHE) && !defined(NO_SESSION_CACHE)
__WPSA_EMIT__MBEDTLS_SSL_CACHE_C
#endif /* HAVE_EXT_CACHE && !NO_SESSION_CACHE */
#endif
#endif
/* A monotonic clock, on Windows and Unix-like systems */
#if defined(WOLFPSA_MBEDTLS_COMPAT) && (defined(USE_WINDOWS_API) || \
    defined(__unix__) || defined(__APPLE__))
__WPSA_EMIT__MBEDTLS_HAVE_TIME
__WPSA_EMIT__MBEDTLS_TIMING_C
#endif /* WOLFPSA_MBEDTLS_COMPAT && a monotonic clock */
/* mbedtls/sha256.h needs the SHA-256 state in software, on no device. The
 * ports are those of WOLFSSL_HAVE_SHA256_HASH_BLOCK in wolfCrypt's sha256.h. */
#if defined(WOLFPSA_MBEDTLS_COMPAT) && !defined(NO_SHA256) && \
    !defined(WOLFSSL_NO_HASH_RAW) && \
    !defined(WOLF_CRYPTO_CB_ONLY_SHA256) && !defined(WOLF_CRYPTO_CB_FIND) && \
    !defined(WOLFSSL_TI_HASH) && \
    !defined(WOLFSSL_CRYPTOCELL) && \
    !defined(WOLFSSL_MAX3266X) && \
    !defined(WOLFSSL_MAX3266X_OLD) && \
    !defined(FREESCALE_LTC_SHA) && \
    !defined(WOLFSSL_PIC32MZ_HASH) && \
    !defined(STM32_HASH_SHA2) && \
    !(defined(WOLFSSL_IMX6_CAAM) && !defined(NO_IMX6_CAAM_HASH) && \
      !defined(WOLFSSL_QNX_CAAM)) && \
    !(defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_HASH)) && \
    !defined(WOLFSSL_AFALG_HASH) && \
    !defined(WOLFSSL_DEVCRYPTO_HASH) && \
    !(defined(WOLFSSL_ESP32_CRYPT) && \
      !defined(NO_WOLFSSL_ESP32_CRYPT_HASH)) && \
    !((defined(WOLFSSL_RENESAS_TSIP_TLS) || \
       defined(WOLFSSL_RENESAS_TSIP_CRYPTONLY)) && \
      !defined(NO_WOLFSSL_RENESAS_TSIP_CRYPT_HASH)) && \
    !((defined(WOLFSSL_RENESAS_SCEPROTECT) || \
       defined(WOLFSSL_RENESAS_RSIP)) && \
      !defined(NO_WOLFSSL_RENESAS_FSPSM_HASH)) && \
    !defined(WOLFSSL_RENESAS_RX64_HASH) && \
    !defined(PSOC6_HASH_SHA2) && \
    !defined(WOLFSSL_IMXRT_DCP) && \
    !defined(WOLFSSL_NXP_HASHCRYPT_SHA) && \
    !defined(WOLFSSL_SILABS_SE_ACCEL) && \
    !defined(WOLFSSL_KCAPI_HASH)
__WPSA_EMIT__MBEDTLS_SHA256_C
#if defined(WOLFSSL_SHA224)
__WPSA_EMIT__MBEDTLS_SHA224_C
#endif /* WOLFSSL_SHA224 */
#endif /* WOLFPSA_MBEDTLS_COMPAT && SHA-256 state in software */
