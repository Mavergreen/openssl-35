#!/bin/sh
# platform: host-agnostic
#   usage: sh tests/trust-core-test.sh
#          Unit tests of the keychain union's platform-independent core, the files
#          patches/0001-x509-keychain-union-core.patch adds (crypto/x509/keychain_union_core.[ch]),
#          applied to an empty directory and built with this host's C compiler (HOST_CC, else cc;
#          on a Darwin host whose cc does not work, clang22 through cc-env.sh) together with
#          tests/fixtures/trust-core-driver.c. The core holds no Apple call, so this runs anywhere.
#          The cases: the union of the keychain's anchors and a bundle, a bundle certificate going
#          only to a Deny; Deny removing an anchor and entering the deny set; user over admin over
#          system; TrustRoot anchoring only a self-signed certificate and TrustAsRoot only one that
#          is not; Unspecified and Invalid ignored; a skipped domain leaving the other domains'
#          denies; and the DER reading behind self-signedness.
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d "${TMPDIR:-/tmp}/trust-core-test.XXXXXX")"; trap 'rm -rf "$T"' EXIT; T="$(cd "$T" && pwd)"
fail() { echo "FAIL: $1"; exit 1; }
CORE="$R/patches/0001-x509-keychain-union-core.patch"
DRIVER="$R/tests/fixtures/trust-core-driver.c"

[ -f "$CORE" ] || fail "no core patch at $CORE"
mkdir -p "$T/src"
(cd "$T/src" && patch -p1 -s < "$CORE") > "$T/log" 2>&1 || fail "$CORE does not apply to an empty tree: $(cat "$T/log")"
for f in keychain_union_core.c keychain_union_core.h; do
  [ -f "$T/src/crypto/x509/$f" ] || fail "$CORE adds no crypto/x509/$f"
done
if grep -n 'Security/\|CoreFoundation/\|<openssl/\|"internal/\|"crypto/' "$T/src/crypto/x509/keychain_union_core.c" "$T/src/crypto/x509/keychain_union_core.h"; then
  fail "the core includes an Apple or OpenSSL header; it must build on its own"
fi

printf 'int main(void) { return 0; }\n' > "$T/probe.c"
works() { "$@" -o "$T/probe" "$T/probe.c" > /dev/null 2>&1 && "$T/probe"; }
CCCMD="${HOST_CC:-cc}"
if ! works $CCCMD; then
  # platform: a Mac without the Command Line Tools has a cc that only asks for them; the family's
  #           clang22 builds for this host instead.
  [ "$(uname -s)" = Darwin ] || fail "no working C compiler ('$CCCMD'); set HOST_CC"
  . "$R/build/msc.sh"
  . "$SHIPYARD/lib/host-arch.sh"
  HA="$(mavergreen_host_arch)" || fail "cannot tell this host's arch"
  ENVSH="$(sh "$SHIPYARD/cc-env.sh" --sh --arch "$HA" "$R/components/clang22")" || fail "'$CCCMD' does not work, and cc-env.sh gave no $HA compiler"
  eval "$ENVSH"
  CCCMD="$CC $CFLAGS"
  works $CCCMD || fail "neither cc nor clang22 ($CC) builds a program here"
fi

$CCCMD -std=c99 -Wall -Wextra -Werror -I"$T/src/crypto/x509" -o "$T/driver" \
  "$DRIVER" "$T/src/crypto/x509/keychain_union_core.c" > "$T/log" 2>&1 \
  || fail "the core and its driver do not build: $(cat "$T/log")"
"$T/driver" > "$T/out" 2>&1 || { cat "$T/out"; fail "the core's unit tests failed"; }
cat "$T/out"
for c in 'self-issued' 'union of entries and bundle' 'Deny removes an anchor and enters the deny set' \
  'user over admin over system precedence' 'TrustAsRoot vs TrustRoot' 'Unspecified ignored' \
  "a skipped domain still leaves the other domains' denies"; do
  grep -qxF "ok: $c" "$T/out" || fail "the driver did not report '$c'"
done
echo "trust-core-test: ok"
