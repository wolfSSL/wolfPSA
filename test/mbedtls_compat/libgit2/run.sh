#!/bin/sh
# Runs libgit2's online tests, <libgit2_tests>, as libgit2's CI does: the
# online suites, then online::customcert alone, as it changes global state,
# each run tried up to 5 times. First curl, on the system's TLS library,
# checks the servers in servers.txt. A suite with a server curl cannot
# connect to is skipped, so that a server that is down does not fail the run.
set -u

tests=${1:?usage: run.sh <libgit2_tests>}
tries=5

# Prints a message, also as a warning on GitHub Actions
warn() {
    echo "$1"
    if [ -n "${GITHUB_ACTIONS:-}" ]; then
        echo "::warning::$1"
    fi
}

# Runs the tests with the options given, up to $tries times
run() {
    try=1
    until "$tests" -v "$@"; do
        if [ $try -eq $tries ]; then
            return 1
        fi
        try=$((try + 1))
        warn "libgit2_tests $* failed, try $try of $tries"
        sleep 2
    done
}

if ! command -v curl > /dev/null; then
    echo "curl not found"
    exit 1
fi
suites=
skip=
while read -r suite url; do
    case $suite in
        ''|'#'*) continue ;;
    esac
    case " $suites " in
        *" $suite "*) ;;
        *) suites="$suites $suite" ;;
    esac
    case " $skip " in
        *" -x$suite "*) continue ;;
    esac
    # -k: the test.libgit2.org servers have self-signed certificates.
    # Without -f, an HTTP error, such as 403 or 429, shows the server is up.
    if ! curl -k -s -S -o /dev/null --max-time 30 "$url"; then
        warn "Skipping $suite, curl cannot connect to $url"
        skip="$skip -x$suite"
    fi
done < "$(dirname "$0")/servers.txt"
if [ "$(echo $skip | wc -w)" -eq "$(echo $suites | wc -w)" ]; then
    echo "Every suite skipped, no server reachable"
    exit 1
fi

fails=0
# badssl.com resets connections from CI runners for hours at a time
run -sonline -xonline::customcert -xonline::badssl $skip ||
    fails=$((fails + 1))
case " $skip " in
    *" -xonline::customcert "*) ;;
    *) run -sonline::customcert || fails=$((fails + 1)) ;;
esac
[ $fails -eq 0 ]
