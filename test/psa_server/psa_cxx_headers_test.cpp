/* psa_cxx_headers_test.cpp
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
 *
 * The public headers in C++. test/Makefile links the library without its
 * store backend: the backend below and the calls in main() link only if the
 * headers declare their functions extern "C".
 */

#include <psa/crypto-pqc.h>
#include <psa/crypto.h>
#include <psa/crypto_compat.h>
#include <psa/crypto_config.h>
#include <psa/crypto_extra.h>
#include <psa/crypto_sizes.h>
#include <psa/crypto_struct.h>
#include <psa/crypto_types.h>
#include <psa/crypto_values.h>
#include <psa/error.h>
#include <psa/initial_attestation.h>
#include <mbedtls/base64.h>
#include <mbedtls/constant_time.h>
#include <mbedtls/md.h>
#include <mbedtls/pk.h>
#include <mbedtls/platform.h>
#include <mbedtls/platform_time.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/private_access.h>
#include <mbedtls/psa_util.h>
#include <mbedtls/threading.h>
#include <tf-psa-crypto/build_info.h>
#include <psa_store.h>
#include <wolfpsa_version.h>

#include <stdio.h>

int wolfPSA_Store_Open(int, unsigned long, unsigned long, int, void** store)
{
    *store = NULL;
    return WOLFPSA_STORE_NOT_AVAILABLE;
}

int wolfPSA_Store_OpenSz(int, unsigned long, unsigned long, int, int,
    void** store)
{
    *store = NULL;
    return WOLFPSA_STORE_NOT_AVAILABLE;
}

int wolfPSA_Store_Remove(int, unsigned long, unsigned long)
{
    return WOLFPSA_STORE_NOT_AVAILABLE;
}

int wolfPSA_Store_Close(void*)
{
    return WOLFPSA_STORE_OK;
}

int wolfPSA_Store_Read(void*, unsigned char*, int)
{
    return WOLFPSA_STORE_IO_ERROR;
}

int wolfPSA_Store_Write(void*, unsigned char*, int)
{
    return WOLFPSA_STORE_IO_ERROR;
}

int main()
{
    static const unsigned char in[] = { 'w', 'o', 'l', 'f' };
    unsigned char out[16];
    size_t len = 0;
    mbedtls_pk_context pk;
    int ok = psa_crypto_init() == PSA_SUCCESS;

    ok = ok && psa_generate_random(out, sizeof(out)) == PSA_SUCCESS;
    ok = ok && mbedtls_base64_encode(out, sizeof(out), &len, in,
        sizeof(in)) == 0 && len == 8;
    ok = ok && mbedtls_md_info_from_type(MBEDTLS_MD_SHA256) != NULL;
    ok = ok && mbedtls_ct_memcmp(in, in, sizeof(in)) == 0;
    (void)psa_initial_attest_get_token_size(
        PSA_INITIAL_ATTEST_CHALLENGE_SIZE_32, &len);
    mbedtls_pk_init(&pk);
    mbedtls_pk_free(&pk);
    mbedtls_platform_zeroize(out, sizeof(out));
    mbedtls_psa_crypto_free();

    printf("%s: public headers in C++\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
