#!/bin/sh
# Runs OpenLDAP's TLS tests in <build>: StartTLS and ldaps with certificate
# checks, a minimum TLS version and key pins, then replication over each.
# A test fails if it skips a step or a sanitizer reports an error. Each
# test's files are in <build>/testrun/<test>, its output in <test>.log there,
# and ASan's reports in <test>.reports, which the test's steps cannot rewrite.
set -u

build=${1:?usage: run.sh <build>}
FAILS=0

for t in test067-tls test069-delta-multiprovider-starttls \
        test070-delta-multiprovider-ldaps; do
    dir=$build/testrun/$t
    log=$dir.log
    reports=$dir.reports
    rm -rf "$dir" "$reports"
    mkdir -p "$reports"
    (cd "$build/tests" && USER_TESTDIR=$dir \
        ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}log_path=$reports/asan" \
        ./run -b mdb "$t") > "$log" 2>&1
    rc=$?
    if [ $rc -eq 0 ] && grep -q 'skipped' "$log"; then
        echo "$t skipped a step"
        rc=1
    fi
    if grep -rlq 'Sanitizer' "$dir" "$log" "$reports"; then
        grep -rl 'Sanitizer' "$dir" "$log" "$reports"
        rc=1
    fi
    if [ $rc -eq 0 ]; then
        echo "PASS: $t"
    else
        cat "$log"
        echo "FAIL: $t"
        FAILS=$((FAILS + 1))
    fi
done

[ $FAILS -eq 0 ]
