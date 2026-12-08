#!/bin/sh
# platform: host-agnostic
#   usage: sh tests/i386-readiness-test.sh
#          Asks shipyard whether it can build i386 yet: cc-env.sh --arch i386 is the executable answer.
#          While it refuses i386 for want of an sdk-pins.sh rule, this skips (77), printing the refusal.
#          Once cc-env.sh gives an i386 environment and ARCHES (build/arches.sh) still lacks i386, it
#          fails, telling the reader to add i386 to ARCHES; with i386 in ARCHES it passes. Any other
#          cc-env.sh failure is a failure, not a skip.
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d "${TMPDIR:-/tmp}/i386-readiness-test.XXXXXX")"; trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $1"; exit 1; }
. "$R/build/msc.sh"
. "$R/build/arches.sh"
[ -f "$SHIPYARD/cc-env.sh" ] || fail "shipyard at $SHIPYARD has no cc-env.sh"
openssl_target i386 > /dev/null || fail "build/arches.sh's table has no i386 row, which adding i386 needs"
case " $ARCHES " in
  *" i386 "*) echo "i386-readiness-test: ok: ARCHES holds i386"; exit 0 ;;
esac
if sh "$SHIPYARD/cc-env.sh" --sh --arch i386 "$R/components/clang22" > "$T/env" 2> "$T/err"; then
  fail "cc-env.sh now gives an i386 environment: add i386 to ARCHES in build/arches.sh (and the guest's i386 test step)"
fi
if grep -q 'has no i386 rule' "$T/err"; then
  echo "i386-readiness-test: skipped: shipyard cannot build i386 yet: $(cat "$T/err")"
  exit 77
fi
fail "cc-env.sh --arch i386 failed for a reason other than a missing i386 rule: $(cat "$T/err")"
