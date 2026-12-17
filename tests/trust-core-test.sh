#!/bin/sh
# platform: host-agnostic
#   usage: sh tests/trust-core-test.sh
#          Unit tests of the compiled-trust reader's platform-independent core, the files
#          patches/0001-mavergreen-trust-core.patch adds (crypto/x509/mavergreen_trust_core.[ch]),
#          applied to an empty directory and built with this host's C compiler (HOST_CC, else cc;
#          on a Darwin host whose cc does not work, clang22 through cc-env.sh) together with
#          tests/fixtures/trust-core-driver.c. The core holds no Apple or OpenSSL call, so this runs
#          anywhere. The cases, from ca-certs' CONSUMER.md: the format line is exactly
#          `mavergreen-trust 1`, `2` or `3`; a deny line is blank, a # comment, `sha256 <64 lowercase hex>`,
#          `sha1 <40 lowercase hex>` or, from format 2, `tbs-sha256 <64 lowercase hex>`. Format 3 permits
#          host prefixes. Anything else makes the whole file malformed. The build read is
#          uid/<uid>/current over system/current, resolved; no var/trust is absent, and a
#          var/trust that cannot be read, or that has no build, is broken.
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d "${TMPDIR:-/tmp}/trust-core-test.XXXXXX")"; trap 'rm -rf "$T"' EXIT; T="$(cd "$T" && pwd)"
fail() { echo "FAIL: $1"; exit 1; }
CORE="$R/patches/0001-mavergreen-trust-core.patch"
DRIVER="$R/tests/fixtures/trust-core-driver.c"

[ -f "$CORE" ] || fail "no core patch at $CORE"
mkdir -p "$T/src"
(cd "$T/src" && patch -p1 -s < "$CORE") > "$T/log" 2>&1 || fail "$CORE does not apply to an empty tree: $(cat "$T/log")"
for f in mavergreen_trust_core.c mavergreen_trust_core.h; do
  [ -f "$T/src/crypto/x509/$f" ] || fail "$CORE adds no crypto/x509/$f"
done
if grep -En 'Security/|CoreFoundation/|<openssl/|"internal/|"crypto/' "$T/src/crypto/x509/mavergreen_trust_core.c" "$T/src/crypto/x509/mavergreen_trust_core.h"; then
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

$CCCMD -std=c99 -D_XOPEN_SOURCE=700 -D_DARWIN_C_SOURCE -Wall -Wextra -Werror -I"$T/src/crypto/x509" -o "$T/driver" \
  "$DRIVER" "$T/src/crypto/x509/mavergreen_trust_core.c" > "$T/log" 2>&1 \
  || fail "the core and its driver do not build: $(cat "$T/log")"
mkdir "$T/scratch"
"$T/driver" "$T/scratch" > "$T/out" 2>&1 || { cat "$T/out"; fail "the core's unit tests failed"; }
cat "$T/out"
for c in 'format line' 'deny: empty and comments' 'deny: entries found' 'deny: tbs-sha256 in format 2' 'deny: host rules in format 3' 'deny: malformed' \
  'dir: uid over system' 'dir: system when the uid has none' 'dir: no var/trust is absent' \
  'dir: no system build is broken'; do
  grep -qxF "ok: $c" "$T/out" || fail "the driver did not report '$c'"
done
echo "trust-core-test: ok"
