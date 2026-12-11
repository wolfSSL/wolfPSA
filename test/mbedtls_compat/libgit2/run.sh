#!/bin/sh
# Runs libgit2's online tests, <libgit2_tests>, as libgit2's CI does: the
# online suites, then online::customcert alone, as it changes global state,
# each run tried up to 5 times. online::badssl also runs alone, so that a
# retry for its servers, which drop some connections, runs only it. First
# curl, on the system's TLS library, checks each server in servers.txt 3
# times. A suite with a server that fails a check is skipped, so that a
# server that is down or unreliable does not fail the run.
set -u

tests=${1:?usage: run.sh <libgit2_tests>}
tries=5
checks=3
alone="online::customcert online::badssl"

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

# Succeeds when curl connects to the URL given $checks times
reachable() {
    check=0
    while [ $check -lt $checks ]; do
        # -k: the badssl.com servers have bad certificates on purpose.
        # Without -f, an HTTP error, such as 403 or 429, shows the server
        # is up.
        curl -k -s -S -o /dev/null --max-time 30 "$1" || return 1
        check=$((check + 1))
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
    if ! reachable "$url"; then
        warn "Skipping $suite, curl cannot connect to $url"
        skip="$skip -x$suite"
    fi
done < "$(dirname "$0")/servers.txt"
if [ "$(echo $skip | wc -w)" -eq "$(echo $suites | wc -w)" ]; then
    echo "Every suite skipped, no server reachable"
    exit 1
fi

exclude=
for suite in $alone; do
    exclude="$exclude -x$suite"
done
fails=0
run -sonline $exclude $skip || fails=$((fails + 1))
for suite in $alone; do
    case " $skip " in
        *" -x$suite "*) ;;
        *) run -s"$suite" || fails=$((fails + 1)) ;;
    esac
done
[ $fails -eq 0 ]
