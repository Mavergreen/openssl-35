#!/bin/sh
# platform: host-agnostic
#   usage: sh build/build-slice.sh ARCH
#          Builds and installs one arch of OpenSSL and prints its absolute install root,
#          $MAVERICKS_BUILD_ROOT/openssl35/install-ARCH, which holds usr/local/mavergreen/openssl35.
#          The compiler, tools, SDK and floor are cc-env.sh --arch ARCH's (clang22 from
#          components/clang22); SOURCE_DATE_EPOCH is source-date-epoch.sh's. Configure runs out of
#          tree in a fresh $MAVERICKS_BUILD_ROOT/openssl35/ARCH with PATH reduced to clang22's bin
#          plus /usr/bin:/bin; make and perl are resolved before that: $MAKE and $PERL when set, else
#          make is the family's /usr/local/mavergreen/bin/make on Darwin when present, else the
#          PATH's, and perl is the one in /usr/bin or /bin. BUILD_SLICE_FAMILY_MAKE replaces that
#          family make path (test-only).
#          No host path reaches the shipped bytes: the compiler string OpenSSL bakes into libcrypto
#          (crypto/buildinf.h) is regenerated with $CC, $SDKROOT, $CLANG22 and $MAVERICKS_BUILD_ROOT
#          in place of their values; a path that survives, or a make that regenerates the file,
#          fails the build.
#          It builds from OPENSSL_SRC when that names an unpacked source (build.sh extracts one for
#          every slice), else from one build/fetch-source.sh extracts afresh.
#          The source gets every patches/*.patch, through shipyard's apply_patches.sh,
#          before Configure; libcrypto links Security and CoreFoundation for the keychain union those
#          patches add (LDLIBS), and every image is linked -dead_strip_dylibs so that only libcrypto,
#          the one that calls them, loads them.
#          Static archives are not installed. Build output goes to stderr. Exit 2 on a usage error
#          or an arch arches.sh does not know; 1 when cc-env.sh refuses the arch here, or on failure.
set -eu
SELF="$(cd "$(dirname "$0")" && pwd)"
usage() { echo "usage: build-slice.sh ARCH" >&2; exit 2; }
die() { echo "build-slice.sh: $*" >&2; exit 1; }
[ $# -eq 1 ] || usage
ARCH=$1
. "$SELF/arches.sh"
TARGET="$(openssl_target "$ARCH")" || { echo "build-slice.sh: no OpenSSL Configure target for arch '$ARCH' (build/arches.sh)" >&2; exit 2; }
: "${MAVERICKS_BUILD_ROOT:?build-slice.sh: MAVERICKS_BUILD_ROOT must name a build root outside the repo}"
. "$SELF/lib.sh"

# platform: Mavericks' /usr/bin/make is a stub that asks for the Command Line Tools.
if [ -n "${MAKE:-}" ]; then :
elif FAMILY_MAKE="${BUILD_SLICE_FAMILY_MAKE:-/usr/local/mavergreen/bin/make}" \
  && [ "$(uname -s)" = Darwin ] && [ -x "$FAMILY_MAKE" ]; then MAKE="$FAMILY_MAKE"
else MAKE=make
fi
MAKE="$(command -v "$MAKE")" || die "no make (set MAKE, or install the family's make)"
# platform: Configure writes the perl that runs it into the Makefile, and the first one on a
#           developer's PATH can be pkgsrc's or Homebrew's; the system's suffices.
if [ -z "${PERL:-}" ]; then PERL="$(PATH=/usr/bin:/bin; command -v perl)" || die "no perl in /usr/bin or /bin (set PERL)"; fi
PERL="$(command -v "$PERL")" || die "PERL=$PERL is not a command"

ENVSH="$(sh "$SHIPYARD/cc-env.sh" --sh --arch "$ARCH" "$MAVERICKS_ROOT/components/clang22")" \
  || die "cc-env.sh gave no $ARCH environment (see above)"
eval "$ENVSH"
# platform: an environment CFLAGS replaces Configure's own for the target, which is where its
#           release optimization lives, so it is restored here.
CFLAGS="$CFLAGS -O3"; export CFLAGS
SOURCE_DATE_EPOCH="$(sh "$SHIPYARD/source-date-epoch.sh")" || die "no SOURCE_DATE_EPOCH (see above)"
export SOURCE_DATE_EPOCH

# spec: release.yml on-target -- build.sh extracts and patches the source once and hands it to every
#       slice in OPENSSL_SRC: a slice that re-extracted it would leave an earlier slice's build tree
#       older than its source, and make there would reconfigure. Alone, a slice fetches its own.
if [ -n "${OPENSSL_SRC:-}" ]; then
  [ -f "$OPENSSL_SRC/Configure" ] || die "OPENSSL_SRC=$OPENSSL_SRC holds no Configure"
  SRC="$(cd "$OPENSSL_SRC" && pwd)"
else
  SRC="$(sh "$SELF/fetch-source.sh")" || die "no verified OpenSSL source (see above)"
fi
sh "$SHIPYARD/apply_patches.sh" "$SRC" "$MAVERICKS_ROOT/patches" >&2 || die "the patches do not apply to $SRC (see above)"
# spec: INGREDIENTS.md "Patches to OpenSSL" -- libcrypto reads the keychain through Security and
#       CoreFoundation. LDLIBS reaches every link, the static libcrypto's test programs included,
#       and -dead_strip_dylibs keeps the two out of every image that does not call them (clang22's
#       clang.cfg already passes it for x86_64, and arm64 is not left to rely on that).
LDLIBS="-framework Security -framework CoreFoundation"; export LDLIBS
LDFLAGS="$LDFLAGS -Wl,-dead_strip_dylibs"; export LDFLAGS
work="$MAVERICKS_BUILD_ROOT/openssl35"
bdir="$work/$ARCH"
inst="$work/install-$ARCH"
rm -rf "$bdir" "$inst"
mkdir -p "$bdir" "$inst"
JOBS="$(getconf _NPROCESSORS_ONLN 2>/dev/null)" || JOBS=1

PATH="$(dirname "$CC"):/usr/bin:/bin"; export PATH
cd "$bdir"
"$PERL" "$SRC/Configure" "$TARGET" shared --prefix=/usr/local/mavergreen/openssl35 \
  --openssldir=/usr/local/mavergreen/openssl35/etc/ssl --libdir=lib >&2 \
  || die "Configure $TARGET failed"
# spec: crypto/build.info -- buildinf.h holds "$(CC) $(LIB_CFLAGS)" verbatim, one char per array
#       element, and OpenSSL offers no knob to leave it out; so it is decoded, its host paths
#       replaced, and written again by upstream's own util/mkbuildinf.pl.
"$MAKE" crypto/buildinf.h >&2 || die "make crypto/buildinf.h failed for $ARCH"
SAN_CC="$CC" SAN_SDK="$SDKROOT" SAN_CL="$(dirname "$(dirname "$CC")")" SAN_ROOT="$MAVERICKS_BUILD_ROOT" \
  "$PERL" -e '
    local $/; my $h = <STDIN>;
    my ($plat) = $h =~ /^#define PLATFORM "platform: (.*)"$/m or die "no PLATFORM line\n";
    my ($arr) = $h =~ /compiler_flags\[\] = \{(.*)\x27\\0\x27/s or die "no compiler_flags array\n";
    my $f = ""; while ($arr =~ /\x27(\\.|[^\\])\x27,/g) { my $c = $1; $c =~ s/^\\//; $f .= $c }
    $f =~ s/\\\\/\\/g;
    $f =~ s/^compiler: // or die "no compiler: prefix\n";
    for my $v ([SAN_CC => q($CC)], [SAN_SDK => q($SDKROOT)], [SAN_ROOT => q($MAVERICKS_BUILD_ROOT)], [SAN_CL => q($CLANG22)]) {
      my $p = quotemeta $ENV{$v->[0]}; $f =~ s/$p/$v->[1]/g;
    }
    die "a host path survives in: $f\n" if $f =~ m{(?:^|[\s=]|\s-[A-Za-z])/};
    print "$f\n$plat\n";
  ' < crypto/buildinf.h > crypto/buildinf.args || die "cannot read the compiler string in crypto/buildinf.h"
"$PERL" "$SRC/util/mkbuildinf.pl" "$(sed -n 1p crypto/buildinf.args)" "$(sed -n 2p crypto/buildinf.args)" \
  > crypto/buildinf.h.new || die "util/mkbuildinf.pl failed"
mv crypto/buildinf.h.new crypto/buildinf.h
cp crypto/buildinf.h crypto/buildinf.h.sanitized
"$MAKE" -j"$JOBS" >&2 || die "make failed for $ARCH"
cmp -s crypto/buildinf.h crypto/buildinf.h.sanitized || die "make regenerated crypto/buildinf.h, host paths and all"
"$MAKE" install_sw install_ssldirs install_man_docs DESTDIR="$inst" >&2 || die "make install failed for $ARCH"
find "$inst" -name '*.a' -exec rm -f {} + || die "cannot remove static archives from $inst"
printf '%s\n' "$inst"
