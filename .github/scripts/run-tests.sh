#!/usr/bin/env bash
#
# Copyright (C) 2026 wolfSSL Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Build and run every wolfPSA Zephyr sample and test on native_sim, reporting a
# pass/fail summary and exiting non-zero on any failure. Used by CI
# (.github/workflows/zephyr-4.x.yml, in the image built from docker/zephyr-ci)
# and handy locally.
#
# Must be invoked from inside a west workspace that has the Zephyr RTOS, the
# wolfSSL module, and the mbedtls module (the latter defines the
# PSA_CRYPTO_PROVIDER choice wolfPSA plugs into). The wolfPSA module itself is
# added via EXTRA_ZEPHYR_MODULES, so no manifest entry is required.
#
# Env:
#   BOARD             board/qualifier (default native_sim/native/64)
#   BUILD_ROOT        where build dirs go (default: $PWD/build-wolfpsa-ci)
#   EXTRA_MODULE_ARG  CMake arg to locate the wolfPSA module. Defaults to
#                     -DEXTRA_ZEPHYR_MODULES=<repo root> (for workspaces where
#                     wolfPSA is NOT in the west manifest). Set it to "" when
#                     wolfPSA is already a manifest module, to avoid
#                     registering it twice.
#   JOBS              targets to build and run at once (default: number of CPUs,
#                     at most 4, as each build also runs parallel compiles)

set -u

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
# repo root is two levels up: .github/scripts/ -> repo root
WOLFPSA_ROOT=$(CDPATH= cd -- "${script_dir}/../.." && pwd)
BOARD="${BOARD:-native_sim/native/64}"
BUILD_ROOT="${BUILD_ROOT:-${PWD}/build-wolfpsa-ci}"
EXTRA_MODULE_ARG="${EXTRA_MODULE_ARG--DEXTRA_ZEPHYR_MODULES=${WOLFPSA_ROOT}}"
cpus=$(nproc)
JOBS="${JOBS:-$((cpus < 4 ? cpus : 4))}"
FAILED_LOGS="${BUILD_ROOT}/failed-logs.txt"

# name | app path | mode(ztest|sample) | extra west-build args (optional)
#
# psa_consumer_st reruns the consumer with CONFIG_WOLFPSA_THREAD_SAFE=n so the
# single-threaded baseline path (SINGLE_THREADED, no-op lock macros) is built
# and run in CI, not just the default thread-safe (=y) path.
# psa_consumer_mod reruns it on the wolfSSL module's own config.
TARGETS="
psa_smoke|${WOLFPSA_ROOT}/zephyr/samples/psa_smoke|sample
psa_consumer|${WOLFPSA_ROOT}/zephyr/tests/psa_consumer|ztest
psa_consumer_st|${WOLFPSA_ROOT}/zephyr/tests/psa_consumer|ztest|-DCONFIG_WOLFPSA_THREAD_SAFE=n
psa_consumer_mod|${WOLFPSA_ROOT}/zephyr/tests/psa_consumer|ztest|-DEXTRA_CONF_FILE=module_config.conf
psa_concurrency|${WOLFPSA_ROOT}/zephyr/tests/psa_concurrency|ztest
psa_entropy|${WOLFPSA_ROOT}/zephyr/tests/psa_entropy|ztest
psa_transform|${WOLFPSA_ROOT}/zephyr/tests/psa_transform|ztest
psa_purge|${WOLFPSA_ROOT}/zephyr/tests/psa_purge|ztest
psa_secure_storage|${WOLFPSA_ROOT}/zephyr/tests/psa_secure_storage|ztest
psa_store_unavailable|${WOLFPSA_ROOT}/zephyr/tests/psa_store_unavailable|ztest
psa_tls_coexist|${WOLFPSA_ROOT}/zephyr/tests/psa_tls_coexist|ztest
psa_its|${WOLFPSA_ROOT}/zephyr/tests/psa_its|sample
psa_persistent_key|${WOLFPSA_ROOT}/zephyr/tests/psa_persistent_key|sample
"

# Build and run one line of TARGETS
run_target() {
    local name app mode extra bdir run_args
    IFS='|' read -r name app mode extra <<< "$1"
    bdir="${BUILD_ROOT}/${name}"
    if ! west build -p always -b "${BOARD}" -d "${bdir}" "${app}" \
            -- ${EXTRA_MODULE_ARG} ${extra} \
            > "${bdir}.build.log" 2>&1; then
        printf '%-21s %-8s %s\n' "${name}" "FAIL" "(build failed; see ${bdir}.build.log)"
        echo "${bdir}.build.log" >> "${FAILED_LOGS}"
        return 1
    fi
    # Samples idle after main() returns; --no-rt skips that idle time, so
    # stop_at ends the run almost immediately instead of waiting on timeout.
    run_args=""
    [ "${mode}" = sample ] && run_args="--no-rt --stop_at=60"
    # native_sim keeps its flash in ./flash.bin, so run each target in its own
    # directory. It block-buffers piped stdout; stdbuf forces line buffering.
    (cd "${bdir}" && timeout 120 stdbuf -oL -eL ./zephyr/zephyr.exe ${run_args}) \
        > "${bdir}.run.log" 2>&1
    if [ "${mode}" = ztest ]; then
        grep -q "PROJECT EXECUTION SUCCESSFUL" "${bdir}.run.log" && \
            ! grep -q "PROJECT EXECUTION FAILED" "${bdir}.run.log"
    else
        grep -q -e "ALL PSA SMOKE TESTS PASSED" \
            -e "Sample finished successfully." "${bdir}.run.log"
    fi
    if [ $? -ne 0 ]; then
        printf '%-21s %-8s %s\n' "${name}" "ok" "FAIL (see ${bdir}.run.log)"
        echo "${bdir}.run.log" >> "${FAILED_LOGS}"
        return 1
    fi
    printf '%-21s %-8s %s\n' "${name}" "ok" "PASS"
}
export -f run_target
export BOARD BUILD_ROOT EXTRA_MODULE_ARG FAILED_LOGS

mkdir -p "${BUILD_ROOT}"
: > "${FAILED_LOGS}"

rc=0
printf '%-21s %-8s %s\n' "TARGET" "BUILD" "RESULT"
printf '%-21s %-8s %s\n' "------" "-----" "------"

# Results print as targets finish, not in list order.
grep . <<< "${TARGETS}" | \
    xargs -d '\n' -n 1 -P "${JOBS}" bash -uc 'run_target "$1"' _ || rc=1

while read -r log; do
    printf '\n==> last 100 lines of %s\n' "${log}"
    tail -n 100 "${log}"
done < "${FAILED_LOGS}"

echo ""
[ "${rc}" -eq 0 ] && echo "ALL wolfPSA ZEPHYR TARGETS PASSED" || echo "SOME wolfPSA ZEPHYR TARGETS FAILED"
exit "${rc}"
