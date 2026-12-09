#!/bin/sh
# platform: host-agnostic
#   usage: sh build/build.sh
#          Builds every arch this host makes (build_arches in build/arches.sh: ARCHES everywhere but
#          on Mavericks, ARCHES_ON_MAVERICKS there, as mavericks_mode.sh says; BUILD_SH_MODE
#          replaces its answer, test-only) with build-slice.sh, one slice after another, and merges
#          them into $MAVERICKS_BUILD_ROOT/openssl35/universal, whose path it prints; the tree there
#          holds usr/local/mavergreen/openssl35. On Mavericks it says on stderr which arches it leaves to
#          Linux or a modern Mac; anywhere else a slice that cannot be built fails the build. Build
#          output goes to stderr. Between the slices and the merge, in each slice's install root:
#          include/openssl/configuration.h, and every other header under include/ that is not the
#          same in all slices, is dispatched (dispatch-headers.sh, BUILT_ARCHES the arches built), and
#          each slice gains every other slice's <name>-<arch>.h; every lib/pkgconfig/*.pc gets
#          prefix=${pcfiledir}/../.. and may name no /usr/local path after it; and
#          fix-install-names.sh makes the Mach-O files relocatable. The merge is shipyard's
#          lipo-merge-tree.sh --require-archs with the arches built, which refuses any other
#          non-Mach-O difference. Then the compat guard, assert_binary_compatible.sh, reads each
#          slice's Mach-O files with MAVERICKS_ALLOW_ARCHS set to that slice's arch,
#          MAVERICKS_REQUIRE_DEFINED_SYMBOLS empty, and clang22's OTOOL, LIPO, NM and STRINGS
#          (cc-env.sh for the first arch built). The whole build sits between
#          assert-tree-clean.sh --record and a bare assert-tree-clean.sh. On success it also writes
#          $MAVERICKS_BUILD_ROOT/openssl35/built-arches, outside the shipped prefix: "mode <mode>" and
#          "arches <arches built>", which tests/macho-contract-test.sh reads the tree by. On any
#          failure neither the merged tree nor that stamp is left. Exit 1 on failure, 2 on a usage error.
set -eu
SELF="$(cd "$(dirname "$0")" && pwd)"
die() { echo "build.sh: $*" >&2; exit 1; }
[ $# -eq 0 ] || { echo "usage: build.sh" >&2; exit 2; }
. "$SELF/arches.sh"
: "${MAVERICKS_BUILD_ROOT:?build.sh: MAVERICKS_BUILD_ROOT must name a build root outside the repo}"
. "$SELF/lib.sh"
cd "$MAVERICKS_ROOT"
MODE="${BUILD_SH_MODE:-}"
[ -n "$MODE" ] || MODE="$(sh "$SHIPYARD/mavericks_mode.sh")" || die "mavericks_mode.sh could not name this host"
BUILT="$(build_arches "$MODE")" || die "no arches for host mode '$MODE' in build/arches.sh"
BUILT_ARCHES="$BUILT"; export BUILT_ARCHES
left=""
for a in $ARCHES; do case " $BUILT " in *" $a "*) ;; *) left="$left $a" ;; esac; done
if [ -n "$left" ]; then
  . "$SHIPYARD/sdk-pins.sh"
  set -- $ARCHES_ON_MAVERICKS
  # platform: Mavericks is the floor of the arches it builds, so sdk-pins.sh names its version.
  osv="$(shipyard_sdk_floor "$1")" || die "no floor for $1 in sdk-pins.sh"
  echo "build.sh:$left is not built on Mac OS X $osv; the universal tree is assembled on Linux or a modern Mac" >&2
fi
PFX=usr/local/mavergreen/openssl35
CONF="$PFX/include/openssl/configuration.h"
work="$MAVERICKS_BUILD_ROOT/openssl35"
out="$work/universal"
stamp="$work/built-arches"
done=""
mkdir -p "$work" || die "cannot create $work"
tmp="$(mktemp -d "$work/build.XXXXXX")" || die "cannot create a scratch directory in $work"
trap 'rm -rf "$tmp"; [ -n "$done" ] || rm -rf "$out" "$stamp"' EXIT
rm -rf "$out" "$stamp" || die "cannot remove the previous $out and $stamp"

sh "$SHIPYARD/assert-tree-clean.sh" --record >&2 || die "cannot record the source tree before the build"

# spec: build/build-slice.sh OPENSSL_SRC -- the source is extracted once, and each slice builds
#       from it in turn (the first patches it; the rest find it patched and leave it be).
OPENSSL_SRC="$(sh "$SELF/fetch-source.sh")" || die "no verified OpenSSL source (see above)"
export OPENSSL_SRC
for a in $BUILT; do
  root="$(sh "$SELF/build-slice.sh" "$a")" || die "the $a slice failed (see above)"
  [ "$root" = "$work/install-$a" ] || die "build-slice.sh $a printed '$root', not $work/install-$a"
  [ -d "$root/$PFX" ] || die "the $a slice installed nothing under $PFX"
done

set -- $BUILT
first=$1
ENVSH="$(sh "$SHIPYARD/cc-env.sh" --sh --arch "$first" "$MAVERICKS_ROOT/components/clang22")" \
  || die "cc-env.sh gave no $first environment for clang22's Mach-O tools (see above)"
eval "$ENVSH"

find "$work/install-$first/$PFX/include" -type f -name '*.h' > "$tmp/headers" || die "cannot list the $first slice's headers"
sort -o "$tmp/headers" "$tmp/headers"
: > "$tmp/dispatch"
while IFS= read -r h; do
  rel="${h#"$work/install-$first/"}"
  for a in $BUILT; do
    if ! cmp -s "$h" "$work/install-$a/$rel"; then
      printf '%s\n' "$rel" >> "$tmp/dispatch"
      break
    fi
  done
done < "$tmp/headers"
# platform: the dispatcher's #error is what stops a consumer compiling for an arch this tree does
#           not carry; without it, an identical LP64 configuration.h would hand i386 the wrong word
#           size.
if ! grep -qxF "$CONF" "$tmp/dispatch"; then
  [ -f "$work/install-$first/$CONF" ] || die "the $first slice has no $CONF"
  echo "build.sh: $CONF is the same in every slice; dispatching it anyway" >&2
  printf '%s\n' "$CONF" >> "$tmp/dispatch"
fi
if [ -s "$tmp/dispatch" ]; then
  set --
  while IFS= read -r rel; do
    [ "$rel" = "$CONF" ] || echo "build.sh: $rel differs between the slices; dispatching it" >&2
    set -- "$@" "$rel"
  done < "$tmp/dispatch"
  for a in $BUILT; do
    sh "$SELF/dispatch-headers.sh" "$work/install-$a" "$a" "$@" || die "cannot dispatch the $a slice's headers (see above)"
  done
  for a in $BUILT; do
    for b in $BUILT; do
      [ "$a" != "$b" ] || continue
      for rel in "$@"; do
        cp "$work/install-$b/${rel%.h}-$b.h" "$work/install-$a/${rel%.h}-$b.h" \
          || die "cannot give the $a slice the $b slice's ${rel%.h}-$b.h"
      done
    done
  done
fi

for a in $BUILT; do
  for pc in "$work/install-$a/$PFX"/lib/pkgconfig/*.pc; do
    [ -f "$pc" ] || continue
    sed "s|^prefix=/$PFX\$|prefix=\${pcfiledir}/../..|" "$pc" > "$pc.new" || die "cannot rewrite $pc"
    mv "$pc.new" "$pc" || die "cannot rewrite $pc"
    grep -qx 'prefix=${pcfiledir}/../..' "$pc" || die "$pc has no prefix=/$PFX line to make relative"
    if grep -n '/usr/local' "$pc" >&2; then die "$pc still names /usr/local (above)"; fi
  done
  sh "$SELF/fix-install-names.sh" "$work/install-$a" || die "fix-install-names.sh failed on the $a slice"
done

set -- $BUILT
acc="$work/install-$1"
[ $# -eq 1 ] || shift
i=0
for b in "$@"; do
  i=$((i + 1))
  dest="$tmp/merge-$i"; req=""
  if [ "$i" -eq $# ]; then dest="$out"; req="$BUILT"; fi
  sh "$SHIPYARD/lipo-merge-tree.sh" --a "$acc" --b "$work/install-$b" --out "$dest" --require-archs "$req" >&2 \
    || die "lipo-merge-tree.sh refused the slices (above): only Mach-O files and dispatched headers may differ"
  acc="$dest"
done

for a in $BUILT; do
  find "$work/install-$a/$PFX" -type f > "$tmp/files" || die "cannot list the $a slice"
  set --
  while IFS= read -r f; do
    if "$LIPO" -info "$f" > /dev/null 2>&1; then set -- "$@" "$f"; fi
  done < "$tmp/files"
  [ $# -gt 0 ] || die "the $a slice holds no Mach-O file"
  MAVERICKS_ALLOW_ARCHS="$a" MAVERICKS_REQUIRE_DEFINED_SYMBOLS="" MAVERICKS_DEVIATIONS_ROOT="$MAVERICKS_ROOT" \
    sh "$SHIPYARD/assert_binary_compatible.sh" "$@" >&2 || die "the compat guard refused the $a slice (above)"
done

sh "$SHIPYARD/assert-tree-clean.sh" >&2 || die "the build wrote into the source tree (above)"
printf 'mode %s\narches %s\n' "$MODE" "$(printf '%s\n' $BUILT | xargs)" > "$stamp" || die "cannot write $stamp"
done=1
printf '%s\n' "$out"
