#!/bin/sh
# Runs FreeRTOS's MQTT Basic TLS demo, built in <dir>, against mosquitto with
# TLS on localhost:8883: with the broker's default TLS versions, TLS 1.2 only
# and TLS 1.3 only, then with a server certificate from another CA, which the
# demo must reject. certs.sh makes <dir>/certs and <dir>/other/certs.
set -u

dir=${1:?usage: run.sh <dir>}
if ! command -v mosquitto > /dev/null; then
    echo "mosquitto not found"
    exit 1
fi
FAILS=0
broker=
demo=
trap 'kill $broker $demo 2>/dev/null' EXIT

# Waits up to <tenths> tenths of a second for <text> in <file>, while <pid>
# runs
wait_for() {
    i=0
    while ! grep -q "$1" "$2"; do
        i=$((i + 1))
        if [ $i -gt "$3" ] || ! kill -0 "$4" 2>/dev/null; then
            grep -q "$1" "$2"
            return
        fi
        sleep 0.1
    done
}

# Fails unless openssl s_client <version option> makes a TLS session
connects() {
    openssl s_client -connect localhost:8883 "$1" < /dev/null 2>&1 |
        grep -q '^New, TLS'
}

# Fails unless the broker accepts <tlsv1.2|tlsv1.3> and not the other
only_version() {
    case $1 in
        tlsv1.2) this=-tls1_2 other=-tls1_3 ;;
        tlsv1.3) this=-tls1_3 other=-tls1_2 ;;
        *) return 0 ;;
    esac
    if ! connects $this; then
        echo "broker refuses $this"
        return 1
    fi
    if connects $other; then
        echo "broker accepts $other, not only $1"
        return 1
    fi
}

# run_case <name> <certs dir> <only TLS version, or empty> <text the demo
# prints>
run_case() {
    log=$dir/$1
    {
        printf 'listener 8883 localhost\n'
        printf 'allow_anonymous true\n'
        printf 'user %s\n' "$(id -un)"
        printf 'cafile %s\ncertfile %s\nkeyfile %s\n' \
            "$2/ca.pem" "$2/server.pem" "$2/server.key"
        if [ -n "$3" ]; then
            printf 'tls_version %s\n' "$3"
        fi
        printf 'log_type all\n'
    } > "$log-mosquitto.conf"
    : > "$log-broker.log"
    : > "$log-demo.log"

    # tls_version is only the minimum, so OpenSSL sets the maximum
    (
        if [ -n "$3" ]; then
            printf '%s\n' 'openssl_conf = init' '[init]' 'ssl_conf = ssl' \
                '[ssl]' 'system_default = tls' '[tls]' \
                "MaxProtocol = TLSv${3#tlsv}" > "$log-openssl.cnf"
            OPENSSL_CONF=$log-openssl.cnf
            export OPENSSL_CONF
        fi
        exec mosquitto -c "$log-mosquitto.conf"
    ) > "$log-broker.log" 2>&1 &
    broker=$!
    ok=0
    if wait_for 'mosquitto version .* running' "$log-broker.log" 50 \
            $broker && only_version "$3" > "$log-demo.log"; then
        "$dir/mqtt_basic_tls" > "$log-demo.log" 2>&1 &
        demo=$!
        if wait_for "$4" "$log-demo.log" 600 $demo; then
            ok=1
        fi
        kill $demo 2>/dev/null
        wait $demo 2>/dev/null
        demo=
    fi
    kill $broker 2>/dev/null
    wait $broker 2>/dev/null
    broker=

    if [ $ok -eq 1 ]; then
        echo "PASS: $1"
    else
        cat "$log-broker.log" "$log-demo.log" 2>/dev/null
        echo "FAIL: $1, no \"$4\""
        FAILS=$((FAILS + 1))
    fi
}

ok_text='Demo completed successfully'
run_case default "$dir/certs" "" "$ok_text"
run_case tlsv1.2 "$dir/certs" tlsv1.2 "$ok_text"
run_case tlsv1.3 "$dir/certs" tlsv1.3 "$ok_text"
run_case other-ca "$dir/other/certs" "" \
    'X509 - Certificate verification failed'

[ $FAILS -eq 0 ]
