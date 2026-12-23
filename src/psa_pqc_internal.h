/* psa_pqc_internal.h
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

/* Internal interfaces between the PQC backends (psa_mldsa.c, psa_mlkem.c,
 * psa_slhdsa.c, psa_lms_xmss.c) and the PSA front-end dispatch.
 * Not part of the public API.
 *
 * Key material conventions (PSA Crypto API 1.4 PQC extension):
 *  - ML-DSA key pair  = 32-byte seed xi (FIPS 204 ML-DSA.KeyGen_internal),
 *    bits in {128, 192, 256} for ML-DSA-44/65/87.
 *  - ML-DSA public key = raw FIPS 204 pk bytes (1312/1952/2592).
 *  - ML-KEM key pair  = 64-byte seed d||z (FIPS 203 ML-KEM.KeyGen_internal),
 *    bits in {512, 768, 1024}.
 *  - ML-KEM public key = raw FIPS 203 ek bytes (800/1184/1568).
 *  - SLH-DSA key pairs contain SK.seed || SK.prf || PK.seed || PK.root (4n).
 *    Public keys contain PK.seed || PK.root (2n).
 *  - LMS/HSS and XMSS/XMSS^MT: raw public keys, verify only.
 */

#ifndef PSA_PQC_INTERNAL_H
#define PSA_PQC_INTERNAL_H

#include <psa/crypto.h>

#define WOLFPSA_MLDSA_SEED_SIZE 32
#define WOLFPSA_MLKEM_SEED_SIZE 64
#define WOLFPSA_MLKEM_SS_SIZE   32

/* psa_mldsa.c -- bits in {128, 192, 256} */
psa_status_t wolfpsa_mldsa_generate_seed(size_t bits, uint8_t *seed);
psa_status_t wolfpsa_mldsa_export_public(size_t bits, const uint8_t *seed,
        uint8_t *out, size_t out_size, size_t *out_length);
psa_status_t wolfpsa_mldsa_sign(size_t bits, const uint8_t *key_data,
        size_t key_data_length, psa_algorithm_t alg,
        const uint8_t *context, size_t context_length,
        const uint8_t *input, size_t input_length, int input_is_hash,
        uint8_t *signature, size_t signature_size, size_t *signature_length);
psa_status_t wolfpsa_mldsa_verify(size_t bits, psa_key_type_t key_type,
        const uint8_t *key_data, size_t key_data_length, psa_algorithm_t alg,
        const uint8_t *context, size_t context_length,
        const uint8_t *input, size_t input_length, int input_is_hash,
        const uint8_t *signature, size_t signature_length);
size_t wolfpsa_mldsa_level_to_bits(int level); /* 0 for an unknown level */

/* psa_mlkem.c -- bits in {512, 768, 1024} */
psa_status_t wolfpsa_mlkem_generate_seed(size_t bits, uint8_t *seed);
psa_status_t wolfpsa_mlkem_export_public(size_t bits, const uint8_t *seed,
        uint8_t *out, size_t out_size, size_t *out_length);
psa_status_t wolfpsa_mlkem_encapsulate(size_t bits, psa_key_type_t key_type,
        const uint8_t *key_data, size_t key_data_length,
        uint8_t *ciphertext, size_t ciphertext_size, size_t *ciphertext_length,
        uint8_t *shared_secret);
psa_status_t wolfpsa_mlkem_decapsulate(size_t bits, const uint8_t *seed,
        const uint8_t *ciphertext, size_t ciphertext_length,
        uint8_t *shared_secret);

/* psa_lms_xmss.c -- verify only, raw public keys */
psa_status_t wolfpsa_hss_verify(const uint8_t *pub, size_t pub_len,
        const uint8_t *msg, size_t msg_len, const uint8_t *sig, size_t sig_len);
psa_status_t wolfpsa_lms_verify(const uint8_t *pub, size_t pub_len,
        const uint8_t *msg, size_t msg_len, const uint8_t *sig, size_t sig_len);
psa_status_t wolfpsa_xmss_verify(const uint8_t *pub, size_t pub_len,
        const uint8_t *msg, size_t msg_len, const uint8_t *sig, size_t sig_len);

#ifdef WOLFSSL_HAVE_SLHDSA
#define WOLFPSA_SLHDSA_MAX_N 32u
#define WOLFPSA_SLHDSA_MAX_SEED_SIZE (3u * WOLFPSA_SLHDSA_MAX_N)
#define WOLFPSA_SLHDSA_MAX_KEY_PAIR_SIZE (4u * WOLFPSA_SLHDSA_MAX_N)

psa_status_t wolfpsa_slhdsa_check_usage(const psa_key_attributes_t *attributes,
    psa_algorithm_t alg, psa_key_usage_t usage);
psa_status_t wolfpsa_slhdsa_check(psa_key_type_t type, size_t bits);
#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
psa_status_t wolfpsa_slhdsa_validate_pair(const psa_key_attributes_t *attributes,
    const uint8_t *data, size_t length);
psa_status_t wolfpsa_slhdsa_make_key(const psa_key_attributes_t *attributes,
    const uint8_t *seed, psa_key_id_t *id);
psa_status_t wolfpsa_slhdsa_sign(const psa_key_attributes_t *attributes,
    const uint8_t *key_data, size_t key_length, psa_algorithm_t alg,
    const uint8_t *context, size_t context_length, const uint8_t *input,
    size_t input_length, int is_hash, uint8_t *sig, size_t sig_size,
    size_t *sig_length);
#endif
psa_status_t wolfpsa_slhdsa_verify(const psa_key_attributes_t *attributes,
    const uint8_t *key_data, size_t key_length, psa_algorithm_t alg,
    const uint8_t *context, size_t context_length, const uint8_t *input,
    size_t input_length, int is_hash, const uint8_t *sig, size_t sig_length);
#endif

#endif /* PSA_PQC_INTERNAL_H */
