/* psa_kdf_error_state_test.c
 *
 * Regression test: a failed call on a key-derivation operation must put that
 * operation into an error state, after which every call except
 * psa_key_derivation_abort() reports PSA_ERROR_BAD_STATE. wolfPSA previously
 * returned the validator status and left the operation fully usable, so a
 * caller could ignore a rejected input and keep deriving.
 *
 * Three statuses are deliberately not treated as entering the error state:
 *
 *   PSA_ERROR_INSUFFICIENT_DATA  the request exceeded the capacity, which is
 *                                now zero.
 *   PSA_ERROR_INVALID_SIGNATURE  the verify step ran to completion and
 *                                reported a mismatch.
 *   PSA_ERROR_INVALID_HANDLE     the key argument was rejected before the
 *                                operation was touched. The PSA API test
 *                                suite depends on this (arch test c019).
 *
 * psa_key_derivation_get_capacity() stays callable in the error state: it is
 * a read-only query.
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

#include <psa/crypto.h>
#include <stdio.h>
#include <string.h>

static int failures;

static int expect_status(const char *label, psa_status_t status,
                         psa_status_t expected)
{
    if (status != expected) {
        printf("FAIL %s: status 0x%08x want 0x%08x\n", label,
               (unsigned)status, (unsigned)expected);
        failures++;
        return 1;
    }
    return 0;
}

/* HKDF-SHA256 PRK, RFC 5869 test case 1. */
static const uint8_t prk[32] = {
    0x07, 0x77, 0x09, 0x36, 0x2c, 0x2e, 0x32, 0xdf,
    0x0d, 0xdc, 0x3f, 0x0d, 0xc4, 0x7b, 0xba, 0x63,
    0x90, 0xb6, 0xc7, 0x3b, 0xb5, 0x0f, 0x9c, 0x31,
    0x22, 0xec, 0x84, 0x4a, 0xd7, 0xc2, 0xb3, 0xe5
};
static const uint8_t info[10] = {
    0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9
};

/* Bring an HKDF-Expand operation up to the point where SECRET is set. */
static int setup_expand(psa_key_derivation_operation_t *op)
{
    if (psa_key_derivation_setup(op, PSA_ALG_HKDF_EXPAND(PSA_ALG_SHA_256)) !=
        PSA_SUCCESS) {
        return 1;
    }
    return psa_key_derivation_input_bytes(op, PSA_KEY_DERIVATION_INPUT_SECRET,
                                          prk, sizeof(prk)) != PSA_SUCCESS;
}

/* A rejected input poisons the operation for every later call. */
static void test_rejected_input_poisons(void)
{
    psa_key_derivation_operation_t op = psa_key_derivation_operation_init();
    uint8_t out[16];
    int ret = 0;

    if (setup_expand(&op) != 0) {
        printf("FAIL poison: setup\n");
        failures++;
        return;
    }

    /* CONTEXT is not consumed by HKDF-Expand. */
    ret |= expect_status("rejected input",
                         psa_key_derivation_input_bytes(
                             &op, PSA_KEY_DERIVATION_INPUT_CONTEXT,
                             info, sizeof(info)),
                         PSA_ERROR_INVALID_ARGUMENT);

    /* Everything after it must report BAD_STATE. */
    ret |= expect_status("input after error",
                         psa_key_derivation_input_bytes(
                             &op, PSA_KEY_DERIVATION_INPUT_INFO,
                             info, sizeof(info)),
                         PSA_ERROR_BAD_STATE);
    ret |= expect_status("output after error",
                         psa_key_derivation_output_bytes(&op, out,
                                                         sizeof(out)),
                         PSA_ERROR_BAD_STATE);
    ret |= expect_status("set_capacity after error",
                         psa_key_derivation_set_capacity(&op, 16),
                         PSA_ERROR_BAD_STATE);

    /* abort() is the one call that must still work, and it must release the
     * operation so a fresh setup succeeds on it. */
    ret |= expect_status("abort after error",
                         psa_key_derivation_abort(&op), PSA_SUCCESS);
    ret |= expect_status("reuse after abort",
                         psa_key_derivation_setup(
                             &op, PSA_ALG_HKDF_EXPAND(PSA_ALG_SHA_256)),
                         PSA_SUCCESS);
    (void)psa_key_derivation_abort(&op);

    if (ret == 0) {
        printf("PASS rejected input poisons the operation\n");
    }
}

/* get_capacity is a read-only query and stays callable in the error state. */
static void test_get_capacity_exempt(void)
{
    psa_key_derivation_operation_t op = psa_key_derivation_operation_init();
    size_t capacity = 0;
    int ret = 0;

    if (setup_expand(&op) != 0) {
        printf("FAIL capacity: setup\n");
        failures++;
        return;
    }

    ret |= expect_status("rejected input",
                         psa_key_derivation_input_bytes(
                             &op, PSA_KEY_DERIVATION_INPUT_CONTEXT,
                             info, sizeof(info)),
                         PSA_ERROR_INVALID_ARGUMENT);
    ret |= expect_status("get_capacity in error state",
                         psa_key_derivation_get_capacity(&op, &capacity),
                         PSA_SUCCESS);
    (void)psa_key_derivation_abort(&op);

    if (ret == 0) {
        printf("PASS get_capacity stays callable in the error state\n");
    }
}

/* A verify mismatch is a completed operation reporting "did not match", not
 * a failure of the operation, so it must not poison it. */
static void test_verify_mismatch_does_not_poison(void)
{
    psa_key_derivation_operation_t op = psa_key_derivation_operation_init();
    uint8_t wrong[16];
    psa_status_t status;
    int ret = 0;

    memset(wrong, 0xa5, sizeof(wrong));

    if (setup_expand(&op) != 0 ||
        psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_INFO,
                                       info, sizeof(info)) != PSA_SUCCESS) {
        printf("FAIL verify: setup\n");
        failures++;
        return;
    }

    ret |= expect_status("verify mismatch",
                         psa_key_derivation_verify_bytes(&op, wrong,
                                                         sizeof(wrong)),
                         PSA_ERROR_INVALID_SIGNATURE);

    /* The operation is not in an error state: the next call is answered on
     * its merits rather than with BAD_STATE. */
    status = psa_key_derivation_output_bytes(&op, wrong, sizeof(wrong));
    if (status == PSA_ERROR_BAD_STATE) {
        printf("FAIL verify mismatch poisoned the operation\n");
        failures++;
        ret = 1;
    }
    (void)psa_key_derivation_abort(&op);

    if (ret == 0) {
        printf("PASS verify mismatch leaves the operation usable\n");
    }
}

/* A rejected key handle is refused before the operation is touched, so the
 * operation stays usable. Mirrors arch test c019, which calls key_agreement
 * twice on one operation with a bad handle and expects the same status. */
static void test_bad_handle_does_not_poison(void)
{
    psa_key_derivation_operation_t op = psa_key_derivation_operation_init();
    static const uint8_t peer[65] = { 0x04 };
    psa_status_t first;
    psa_status_t second;
    int ret = 0;

    if (psa_key_derivation_setup(&op, PSA_ALG_KEY_AGREEMENT(
                                     PSA_ALG_ECDH,
                                     PSA_ALG_HKDF(PSA_ALG_SHA_256))) !=
        PSA_SUCCESS) {
        printf("SKIP bad handle: ECDH+HKDF setup unsupported\n");
        return;
    }

    first = psa_key_derivation_key_agreement(
        &op, PSA_KEY_DERIVATION_INPUT_SECRET, 0xdeadu, peer, sizeof(peer));
    second = psa_key_derivation_key_agreement(
        &op, PSA_KEY_DERIVATION_INPUT_SECRET, 0u, peer, sizeof(peer));

    if (first == PSA_SUCCESS || second == PSA_SUCCESS) {
        printf("FAIL bad handle: key agreement unexpectedly succeeded\n");
        failures++;
        ret = 1;
    }
    else if (second == PSA_ERROR_BAD_STATE && first != PSA_ERROR_BAD_STATE) {
        printf("FAIL bad handle poisoned the operation "
               "(first 0x%08x, second 0x%08x)\n",
               (unsigned)first, (unsigned)second);
        failures++;
        ret = 1;
    }
    (void)psa_key_derivation_abort(&op);

    if (ret == 0) {
        printf("PASS a rejected key handle leaves the operation usable\n");
    }
}

/* PSA leaves the operation valid when set_capacity rejects the capacity, so
 * the operation must still derive afterwards. */
static void test_set_capacity_reject_does_not_poison(void)
{
    psa_key_derivation_operation_t op = psa_key_derivation_operation_init();
    uint8_t out[16];
    size_t capacity = 0;
    size_t before = 0;
    int ret = 0;

    if (setup_expand(&op) != 0) {
        printf("FAIL set_capacity reject: setup\n");
        failures++;
        return;
    }

    if (psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_INFO,
                                       info, sizeof(info)) != PSA_SUCCESS) {
        printf("FAIL set_capacity reject: info\n");
        failures++;
        (void)psa_key_derivation_abort(&op);
        return;
    }

    /* Larger than the current capacity: rejected, operation untouched. */
    ret |= expect_status("capacity before reject",
                         psa_key_derivation_get_capacity(&op, &before),
                         PSA_SUCCESS);
    ret |= expect_status("set_capacity reject",
                         psa_key_derivation_set_capacity(&op, (size_t)-1),
                         PSA_ERROR_INVALID_ARGUMENT);
    ret |= expect_status("capacity readable after reject",
                         psa_key_derivation_get_capacity(&op, &capacity),
                         PSA_SUCCESS);
    if (capacity != before) {
        printf("FAIL set_capacity reject changed capacity: %u -> %u\n",
               (unsigned)before, (unsigned)capacity);
        failures++;
        ret = 1;
    }
    ret |= expect_status("output after rejected set_capacity",
                         psa_key_derivation_output_bytes(&op, out, sizeof(out)),
                         PSA_SUCCESS);

    (void)psa_key_derivation_abort(&op);

    if (ret == 0) {
        printf("PASS a rejected capacity leaves the operation usable\n");
    }
}

/* A verify before all inputs are set fails, also for no bytes at all, and the
 * operation then refuses the missing input. */
static void test_early_verify_poisons(void)
{
    static const size_t lengths[] = { 16, 0 };
    psa_key_derivation_operation_t op = psa_key_derivation_operation_init();
    uint8_t expected[16] = { 0 };
    size_t i;
    int ret = 0;

    for (i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
        if (setup_expand(&op) != 0) {
            printf("FAIL early verify: setup\n");
            failures++;
            return;
        }
        ret |= expect_status("early verify",
                             psa_key_derivation_verify_bytes(&op, expected,
                                                             lengths[i]),
                             PSA_ERROR_BAD_STATE);
        ret |= expect_status("input after early verify",
                             psa_key_derivation_input_bytes(
                                 &op, PSA_KEY_DERIVATION_INPUT_INFO,
                                 info, sizeof(info)),
                             PSA_ERROR_BAD_STATE);
        (void)psa_key_derivation_abort(&op);
    }

    if (ret == 0) {
        printf("PASS early verify poisons the operation\n");
    }
}

/* Out of capacity: only an empty output succeeds, and input is refused. */
static int check_exhausted(psa_key_derivation_operation_t *op)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key = PSA_KEY_ID_NULL;
    uint8_t out[1] = { 0 };
    size_t capacity = 1;
    int ret = 0;

    ret |= expect_status("exhausted get_capacity",
                         psa_key_derivation_get_capacity(op, &capacity),
                         PSA_SUCCESS);
    if (capacity != 0) {
        printf("FAIL exhausted capacity is %u\n", (unsigned)capacity);
        failures++;
        ret = 1;
    }
    ret |= expect_status("exhausted output",
                         psa_key_derivation_output_bytes(op, out, sizeof(out)),
                         PSA_ERROR_INSUFFICIENT_DATA);
    ret |= expect_status("exhausted verify",
                         psa_key_derivation_verify_bytes(op, out, sizeof(out)),
                         PSA_ERROR_INSUFFICIENT_DATA);
    psa_set_key_type(&attr, PSA_KEY_TYPE_RAW_DATA);
    psa_set_key_bits(&attr, 8);
    ret |= expect_status("exhausted output_key",
                         psa_key_derivation_output_key(&attr, op, &key),
                         PSA_ERROR_INSUFFICIENT_DATA);
    ret |= expect_status("exhausted empty output",
                         psa_key_derivation_output_bytes(op, out, 0),
                         PSA_SUCCESS);
    ret |= expect_status("exhausted raise capacity",
                         psa_key_derivation_set_capacity(op, 1),
                         PSA_ERROR_INVALID_ARGUMENT);
    ret |= expect_status("exhausted input",
                         psa_key_derivation_input_bytes(
                             op, PSA_KEY_DERIVATION_INPUT_SECRET,
                             prk, sizeof(prk)),
                         PSA_ERROR_BAD_STATE);
    return ret;
}

static void test_insufficient_data_does_not_poison(void)
{
    /* Bytes read before the request that exceeds the capacity */
    static const size_t before[] = { 0, 10 };
    psa_key_derivation_operation_t op = psa_key_derivation_operation_init();
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key = PSA_KEY_ID_NULL;
    uint8_t out[17];
    size_t i;
    int ret = 0;

    psa_set_key_type(&attr, PSA_KEY_TYPE_DERIVE);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attr, PSA_ALG_HKDF_EXPAND(PSA_ALG_SHA_256));
    if (psa_import_key(&attr, prk, sizeof(prk), &key) != PSA_SUCCESS) {
        printf("FAIL insufficient data: import\n");
        failures++;
        return;
    }

    for (i = 0; i < sizeof(before) / sizeof(before[0]); i++) {
        ret |= expect_status("insufficient data setup",
                             psa_key_derivation_setup(
                                 &op, PSA_ALG_HKDF_EXPAND(PSA_ALG_SHA_256)),
                             PSA_SUCCESS);
        ret |= expect_status("insufficient data secret",
                             psa_key_derivation_input_key(
                                 &op, PSA_KEY_DERIVATION_INPUT_SECRET, key),
                             PSA_SUCCESS);
        ret |= expect_status("insufficient data info",
                             psa_key_derivation_input_bytes(
                                 &op, PSA_KEY_DERIVATION_INPUT_INFO,
                                 info, sizeof(info)),
                             PSA_SUCCESS);
        ret |= expect_status("insufficient data set_capacity",
                             psa_key_derivation_set_capacity(
                                 &op, sizeof(out) - 1),
                             PSA_SUCCESS);
        ret |= expect_status("output in capacity",
                             psa_key_derivation_output_bytes(&op, out,
                                                             before[i]),
                             PSA_SUCCESS);
        ret |= expect_status("output over capacity",
                             psa_key_derivation_output_bytes(
                                 &op, out, sizeof(out) - before[i]),
                             PSA_ERROR_INSUFFICIENT_DATA);
        ret |= check_exhausted(&op);
        (void)psa_key_derivation_abort(&op);
    }
    (void)psa_destroy_key(key);

    if (ret == 0) {
        printf("PASS insufficient data leaves the operation usable\n");
    }
}

/* With no KDF, the output is limited to the length of the shared secret. */
static void test_raw_agreement_insufficient_data(void)
{
    psa_key_derivation_operation_t op = psa_key_derivation_operation_init();
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key = PSA_KEY_ID_NULL;
    uint8_t peer[65];
    uint8_t out[33];
    size_t peer_len = 0;
    int i;
    int ret = 0;

    psa_set_key_type(&attr,
                     PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDH);
    if (psa_generate_key(&attr, &key) != PSA_SUCCESS ||
        psa_export_public_key(key, peer, sizeof(peer), &peer_len) !=
            PSA_SUCCESS) {
        printf("FAIL raw agreement: key\n");
        failures++;
        (void)psa_destroy_key(key);
        return;
    }

    ret |= expect_status("raw setup",
                         psa_key_derivation_setup(&op, PSA_ALG_ECDH),
                         PSA_SUCCESS);
    ret |= expect_status("raw output before agreement",
                         psa_key_derivation_output_bytes(&op, out, 1),
                         PSA_ERROR_BAD_STATE);
    ret |= expect_status("raw agreement after error",
                         psa_key_derivation_key_agreement(
                             &op, PSA_KEY_DERIVATION_INPUT_SECRET, key,
                             peer, peer_len),
                         PSA_ERROR_BAD_STATE);
    (void)psa_key_derivation_abort(&op);

    /* Both checks end in the error state, so each needs its own operation. */
    for (i = 0; i < 2; i++) {
        ret |= expect_status("raw setup",
                             psa_key_derivation_setup(&op, PSA_ALG_ECDH),
                             PSA_SUCCESS);
        ret |= expect_status("raw agreement",
                             psa_key_derivation_key_agreement(
                                 &op, PSA_KEY_DERIVATION_INPUT_SECRET, key,
                                 peer, peer_len),
                             PSA_SUCCESS);
        ret |= expect_status("raw output over the secret",
                             psa_key_derivation_output_bytes(&op, out,
                                                             sizeof(out)),
                             PSA_ERROR_INSUFFICIENT_DATA);
        if (i == 0) {
            ret |= check_exhausted(&op);
        }
        else {
            ret |= expect_status("exhausted agreement, bad handle",
                                 psa_key_derivation_key_agreement(
                                     &op, PSA_KEY_DERIVATION_INPUT_SECRET,
                                     PSA_KEY_ID_NULL, peer, peer_len),
                                 PSA_ERROR_BAD_STATE);
        }
        (void)psa_key_derivation_abort(&op);
    }
    (void)psa_destroy_key(key);

    if (ret == 0) {
        printf("PASS raw agreement stops at the end of the secret\n");
    }
}

static void test_null_output(void)
{
    psa_key_derivation_operation_t op = psa_key_derivation_operation_init();
    uint8_t out[16];
    int ret = 0;

    if (setup_expand(&op) != 0 ||
        psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_INFO,
                                       info, sizeof(info)) != PSA_SUCCESS) {
        printf("FAIL null output: setup\n");
        failures++;
        (void)psa_key_derivation_abort(&op);
        return;
    }
    ret |= expect_status("null empty output",
                         psa_key_derivation_output_bytes(&op, NULL, 0),
                         PSA_SUCCESS);
    ret |= expect_status("null output",
                         psa_key_derivation_output_bytes(&op, NULL,
                                                         sizeof(out)),
                         PSA_ERROR_INVALID_ARGUMENT);
    ret |= expect_status("output after null output",
                         psa_key_derivation_output_bytes(&op, out,
                                                         sizeof(out)),
                         PSA_ERROR_BAD_STATE);
    (void)psa_key_derivation_abort(&op);

    ret |= expect_status("null output, inactive operation",
                         psa_key_derivation_output_bytes(&op, NULL,
                                                         sizeof(out)),
                         PSA_ERROR_BAD_STATE);

    if (ret == 0) {
        printf("PASS a NULL output buffer is an invalid argument\n");
    }
}

int main(void)
{
    if (psa_crypto_init() != PSA_SUCCESS) {
        printf("PSA KDF error state test: psa_crypto_init failed\n");
        return 1;
    }

    test_rejected_input_poisons();
    test_get_capacity_exempt();
    test_verify_mismatch_does_not_poison();
    test_bad_handle_does_not_poison();
    test_set_capacity_reject_does_not_poison();
    test_early_verify_poisons();
    test_insufficient_data_does_not_poison();
    test_raw_agreement_insufficient_data();
    test_null_output();

    if (failures != 0) {
        printf("PSA KDF error state test: FAIL (%d)\n", failures);
        return 1;
    }

    printf("PSA KDF error state test: OK\n");
    return 0;
}
