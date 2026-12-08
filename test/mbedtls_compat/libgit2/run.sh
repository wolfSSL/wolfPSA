#!/bin/sh
# Runs libgit2's online tests, <libgit2_tests>, as libgit2's CI does: the
# online suites, then online::customcert alone, as it changes global state.
# First curl, on the system's TLS library, checks the servers in servers.txt.
# A suite with a server curl cannot reach is skipped, so that a server that
# is down does not fail the run.
set -u

tests=${1:?usage: run.sh <libgit2_tests>}
if ! command -v curl > /dev/null; then
    echo "curl not found"
    exit 1
fi
skip=
while read -r suite url; do
    case $suite in
        ''|'#'*) continue ;;
    esac
    case " $skip " in
        *" -x$suite "*) continue ;;
    esac
    # -k: the badssl.com servers have bad certificates on purpose
    if ! curl -k -f -s -S -o /dev/null --max-time 30 "$url"; then
        msg="Skipping $suite, curl cannot reach $url"
        echo "$msg"
        if [ -n "${GITHUB_ACTIONS:-}" ]; then
            echo "::warning::$msg"
        fi
        skip="$skip -x$suite"
    fi
done < "$(dirname "$0")/servers.txt"

fails=0
"$tests" -v -sonline -xonline::customcert $skip || fails=$((fails + 1))
case " $skip " in
    *" -xonline::customcert "*) ;;
    *) "$tests" -v -sonline::customcert || fails=$((fails + 1)) ;;
esac
[ $fails -eq 0 ]
