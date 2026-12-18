#!/bin/sh
# Runs mongoose's unit tests, <dir>/*/unit_test, in <dir>/src/test: HTTPS on
# localhost, MQTT over TLS to mosquitto on localhost, and HTTPS to
# cesanta.com. When only the tests that use cesanta.com fail, they run up to 3
# times, then fail only if curl, on the system's TLS library, can connect.
set -u

dir=${1:?usage: run.sh <dir>}
src=$dir/src/test
site=cesanta.com
tries=3
FAILS=0
broker=
trap 'kill $broker 2>/dev/null' EXIT

for c in mosquitto curl; do
    if ! command -v $c > /dev/null; then
        echo "$c not found"
        exit 1
    fi
done

# Prints a message, also as a warning on GitHub Actions
warn() {
    echo "$1"
    if [ -n "${GITHUB_ACTIONS:-}" ]; then
        echo "::warning::$1"
    fi
}

# Prints the names of the sections that failed in <log>
failed() {
    sed -n 's/^HEALTH_DASHBOARD.*"\(.*\)": false.*/\1/p' "$1"
}

# Fails unless the tests in <log> ran to the end and only the section that
# uses $site failed
only_site_failed() {
    ! grep -q Sanitizer "$1" && grep -q '"poll": ' "$1" &&
        [ "$(failed "$1")" = http_client ]
}

# run <unit_test> <log>
run() {
    try=1
    until (cd "$src" && timeout 300 "$1") > "$2" 2>&1; do
        only_site_failed "$2" || return 1
        if [ $try -eq $tries ]; then
            curl -sS -o /dev/null --max-time 20 "https://$site" && return 1
            warn "$site is down, its tests do not count"
            return 0
        fi
        try=$((try + 1))
        warn "The $site tests failed, try $try of $tries"
        sleep 2
    done
    grep -q '^SUCCESS' "$2"
}

# mongoose's configuration, with its certificates where they are
{
    printf 'user %s\n' "$(id -un)"
    sed "s,/etc/mosquitto/certs,$src/certs," "$src/mosquitto.conf"
} > "$dir/mosquitto.conf"
mosquitto -c "$dir/mosquitto.conf" > "$dir/mosquitto.log" 2>&1 &
broker=$!
i=0
until grep -q 'mosquitto version .* running' "$dir/mosquitto.log"; do
    i=$((i + 1))
    if [ $i -gt 50 ] || ! kill -0 $broker 2>/dev/null; then
        cat "$dir/mosquitto.log"
        echo "mosquitto did not start"
        exit 1
    fi
    sleep 0.1
done

for t in "$dir"/*/unit_test; do
    name=$(basename "$(dirname "$t")")
    log=$t.log
    if run "$t" "$log"; then
        echo "PASS: mongoose, $name API"
    else
        tail -n 50 "$log"
        grep -E '^FAILURE|Sanitizer' "$log"
        echo "FAIL: mongoose, $name API, log: $log"
        FAILS=$((FAILS + 1))
    fi
done

[ $FAILS -eq 0 ]
