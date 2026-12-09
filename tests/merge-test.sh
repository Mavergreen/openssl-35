#!/bin/sh
# platform: host-agnostic
#   usage: sh tests/merge-test.sh
#          build/build.sh against fixture slices: a stub build-slice.sh copies a small install tree
#          per arch (a header-only Mach-O as bin/openssl, a configuration.h that differs per arch,
#          OpenSSL's pkg-config files), a stub fix-install-names.sh and a stub compat guard log their
#          calls, and everything else is real: arches.sh, dispatch-headers.sh, shipyard's
#          lipo-merge-tree.sh and assert-tree-clean.sh, and cc-env.sh's clang22. Checks that equal
#          files merge and a differing plain file fails, that clang22 preprocessing the merged
#          dispatcher for each arch sees that arch's configuration and no other, that an arch outside
#          ARCHES hits the dispatcher's #error and an arch with no guard fails the build, that no .pc
#          names /usr/local, that slices are built one after another, and that a build writing into
#          the source tree fails. configuration.h is dispatched even when every slice has the same
#          one, so i386 hits its #error. With BUILD_SH_MODE=mavericks only ARCHES_ON_MAVERICKS is
#          built, merged and guarded, and build.sh says what it leaves out; with modern, a slice that
#          is refused fails the build. Then fix-install-names.sh on a small x86_64 tree clang22 links.
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d "${TMPDIR:-/tmp}/merge-test.XXXXXX")"; trap 'rm -rf "$T"' EXIT; T="$(cd "$T" && pwd)"
fail() { echo "FAIL: $1"; exit 1; }
. "$R/build/msc.sh"
REAL_SHIPYARD="$SHIPYARD"
. "$R/build/arches.sh"
ENVSH="$(sh "$REAL_SHIPYARD/cc-env.sh" --sh --arch x86_64 "$R/components/clang22")" || fail "cc-env.sh gave no x86_64 environment"
eval "$ENVSH"
PFX=usr/local/mavergreen/openssl35

macho() {
  case "$1" in
    x86_64) cpu='\007\000\000\001\003\000\000\000' ;;
    arm64|ppc) cpu='\014\000\000\001\000\000\000\000' ;;
    *) fail "no fixture Mach-O for $1" ;;
  esac
  printf "\\317\\372\\355\\376$cpu\\002\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000" > "$2"
}

ship="$T/shipyard"
mkdir -p "$ship" "$T/log"
for f in "$REAL_SHIPYARD"/*; do ln -s "$f" "$ship/$(basename "$f")"; done
rm -f "$ship/assert_binary_compatible.sh"
cat > "$ship/assert_binary_compatible.sh" <<'EOF'
#!/bin/sh
{
  printf 'ALLOW_ARCHS=%s\n' "${MAVERICKS_ALLOW_ARCHS-unset}"
  printf 'REQUIRE_DEFINED=%s\n' "${MAVERICKS_REQUIRE_DEFINED_SYMBOLS-unset}"
  printf 'DEVIATIONS_ROOT=%s\n' "${MAVERICKS_DEVIATIONS_ROOT-unset}"
  printf 'tools=%s %s %s %s\n' "${OTOOL##*/}" "${LIPO##*/}" "${NM##*/}" "${STRINGS##*/}"
  for b in "$@"; do printf 'bin=%s\n' "$b"; done
} >> "$LOG/guard"
EOF
chmod +x "$ship/assert_binary_compatible.sh"

mkrepo() {
  mkdir -p "$1/build" "$1/components/clang22"
  for f in arches.sh build.sh dispatch-headers.sh lib.sh msc.sh; do
    [ ! -f "$R/build/$f" ] || cp "$R/build/$f" "$1/build/"
  done
  sed "s/^ARCHES=.*/ARCHES=\"$2\"/" "$R/build/arches.sh" > "$1/build/arches.sh"
  cp "$R/components/clang22/version" "$1/components/clang22/"
  cp "$R/UPSTREAM_VERSION" "$1/"
  cat > "$1/build/fetch-source.sh" <<'EOF'
#!/bin/sh
set -eu
s="$MAVERICKS_BUILD_ROOT/openssl35/src/openssl-stub"
mkdir -p "$s"
echo fetched >> "$LOG/fetches"
printf '%s\n' "$s"
EOF
  cat > "$1/build/build-slice.sh" <<'EOF'
#!/bin/sh
set -eu
[ "${OPENSSL_SRC:-}" = "$MAVERICKS_BUILD_ROOT/openssl35/src/openssl-stub" ] \
  || { echo "build.sh handed the slice OPENSSL_SRC='${OPENSSL_SRC:-}'" >&2; exit 8; }
busy="$MAVERICKS_BUILD_ROOT/slice-busy"
[ ! -e "$busy" ] || { echo "two slices at once" >&2; exit 9; }
: > "$busy"
d="$MAVERICKS_BUILD_ROOT/openssl35/install-$1"
rm -rf "$d"; mkdir -p "$d"
[ "${STUB_REFUSE:-}" != "$1" ] || { rm -f "$busy"; echo "cc-env: $1 refused here" >&2; exit 1; }
cp -R "$FIXTURE/$1/." "$d/"
[ -z "${STUB_DIRTY:-}" ] || : > "$(dirname "$0")/../stray-output"
echo "$1" >> "$LOG/slices"
rm -f "$busy"
printf '%s\n' "$d"
EOF
  cat > "$1/build/fix-install-names.sh" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$LOG/fix"
EOF
  git -C "$1" init -q || fail "git init $1"
  git -C "$1" add -A || fail "git add in $1"
  git -C "$1" -c user.name=t -c user.email=t@example.invalid commit -q -m fixture || fail "git commit in $1"
}

mkslice() {
  d="$1/$2/$PFX"
  mkdir -p "$d/bin" "$d/include/openssl" "$d/lib/pkgconfig" "$d/etc/ssl"
  macho "$2" "$d/bin/openssl"
  printf '#define HEADER_SSL_H\n' > "$d/include/openssl/ssl.h"
  if [ "${3:-}" = same ]; then printf '#define OPENSSL_CONFIGURATION_H\nint mark_same;\n' > "$d/include/openssl/configuration.h"
  else printf '#define OPENSSL_CONFIGURATION_H\nint mark_%s;\n' "$2" > "$d/include/openssl/configuration.h"; fi
  printf '# openssl.cnf\n' > "$d/etc/ssl/openssl.cnf"
  for n in libcrypto libssl openssl; do
    printf '%s\n' "prefix=/$PFX" 'exec_prefix=${prefix}' 'libdir=${exec_prefix}/lib' \
      'includedir=${prefix}/include ' 'enginesdir=${libdir}/engines-3' 'modulesdir=${libdir}/ossl-modules' '' \
      "Name: OpenSSL-$n" 'Libs: -L${libdir} -lcrypto' 'Cflags: -I${includedir}' > "$d/lib/pkgconfig/$n.pc"
  done
}

run() {
  repo="$T/$1/repo"; mbr="$T/$1/mbr"; out="$T/$1/out"; err="$T/$1/err"
  mkdir -p "$mbr" "$T/$1/log"
  mkrepo "$repo" "$2"
  rc=0
  env SHIPYARD_SCRIPTS="$ship" MAVERICKS_BUILD_ROOT="$mbr" FIXTURE="$T/$1/fx" LOG="$T/$1/log" BUILD_SH_MODE="${RUN_MODE:-modern}" \
    sh "$repo/build/build.sh" > "$out" 2> "$err" || rc=$?
}

cpp_for() {
  printf '#include <openssl/configuration.h>\n' > "$T/inc.c"
  crc=0
  "$CC" --no-default-config --target="$2" -E -P -I "$1/$PFX/include" "$T/inc.c" > "$T/cpp.out" 2> "$T/cpp.err" || crc=$?
}

test_equal_files_merge() {
  for a in $ARCHES; do mkslice "$T/equal/fx" "$a"; done
  run equal "$ARCHES"
  [ "$rc" -eq 0 ] || { cat "$err"; fail "build.sh exited $rc on mergeable slices"; }
  [ "$(wc -l < "$out" | tr -d ' ')" -eq 1 ] || fail "build.sh printed more than the merged root: $(cat "$out")"
  merged="$(cat "$out")"
  [ "$merged" = "$mbr/openssl35/universal" ] || fail "merged root is $merged, not $mbr/openssl35/universal"
  cmp -s "$T/equal/fx/x86_64/$PFX/include/openssl/ssl.h" "$merged/$PFX/include/openssl/ssl.h" || fail "ssl.h not merged as is"
  cmp -s "$T/equal/fx/x86_64/$PFX/etc/ssl/openssl.cnf" "$merged/$PFX/etc/ssl/openssl.cnf" || fail "openssl.cnf not merged as is"
  got="$("$LIPO" -archs "$merged/$PFX/bin/openssl")" || fail "merged bin/openssl is not Mach-O"
  [ "$(printf '%s\n' $got | sort | xargs)" = "$(printf '%s\n' $ARCHES | sort | xargs)" ] || fail "bin/openssl carries '$got', not '$ARCHES'"
  for a in $ARCHES; do
    cmp -s "$T/equal/fx/$a/$PFX/include/openssl/configuration.h" "$merged/$PFX/include/openssl/configuration-$a.h" \
      || fail "configuration-$a.h is not the $a slice's configuration.h"
  done
  [ "$(xargs < "$T/equal/log/slices")" = "$ARCHES" ] || fail "slices built: $(xargs < "$T/equal/log/slices"), want $ARCHES in order"
  [ "$(wc -l < "$T/equal/log/fetches" | tr -d ' ')" = 1 ] || fail "the source was not fetched exactly once for all the slices"
  [ "$(xargs < "$T/equal/log/fix")" = "$(for a in $ARCHES; do printf '%s ' "$mbr/openssl35/install-$a"; done | sed 's/ $//')" ] \
    || fail "fix-install-names.sh ran on: $(xargs < "$T/equal/log/fix")"
  for a in $ARCHES; do
    grep -qx "ALLOW_ARCHS=$a" "$T/equal/log/guard" || fail "compat guard never ran with MAVERICKS_ALLOW_ARCHS=$a"
    grep -qx "bin=$mbr/openssl35/install-$a/$PFX/bin/openssl" "$T/equal/log/guard" || fail "compat guard never read the $a slice's bin/openssl"
  done
  grep -q "^ALLOW_ARCHS=.* " "$T/equal/log/guard" && fail "compat guard ran with more than one arch allowed"
  grep -v -x 'REQUIRE_DEFINED=' "$T/equal/log/guard" | grep -q '^REQUIRE_DEFINED' && fail "MAVERICKS_REQUIRE_DEFINED_SYMBOLS was not empty"
  grep -v -x 'tools=llvm-otool llvm-lipo llvm-nm llvm-strings' "$T/equal/log/guard" | grep -q '^tools=' \
    && fail "compat guard did not get clang22's readers: $(grep '^tools=' "$T/equal/log/guard" | sort -u)"
  grep -v -x "DEVIATIONS_ROOT=$repo" "$T/equal/log/guard" | grep -q '^DEVIATIONS_ROOT=' && fail "compat guard read deviations from elsewhere"
  [ ! -e "$repo/stray-output" ] || fail "fixture wrote into the repo"
  [ "$(cat "$mbr/openssl35/built-arches")" = "$(printf 'mode modern\narches %s' "$ARCHES")" ] \
    || fail "built-arches stamp reads: $(cat "$mbr/openssl35/built-arches" 2>&1)"
  return 0
}

test_differing_plain_file_fails() {
  for a in $ARCHES; do mkslice "$T/plain/fx" "$a"; done
  set -- $ARCHES
  printf '# differs\n' >> "$T/plain/fx/$2/$PFX/etc/ssl/openssl.cnf"
  run plain "$ARCHES"
  [ "$rc" -ne 0 ] || fail "build.sh merged slices whose openssl.cnf differs"
  grep -q 'etc/ssl/openssl.cnf' "$err" || { cat "$err"; fail "the failure does not name etc/ssl/openssl.cnf"; }
  [ ! -s "$out" ] || fail "build.sh printed a merged root after failing: $(cat "$out")"
  [ ! -e "$mbr/openssl35/universal" ] || fail "a failed merge left $mbr/openssl35/universal behind"
  [ ! -e "$mbr/openssl35/built-arches" ] || fail "a failed merge left a built-arches stamp"
}

test_dispatch_per_target() {
  merged="$T/equal/mbr/openssl35/universal"
  [ -d "$merged" ] || fail "no merged tree from test_equal_files_merge"
  for a in $ARCHES; do
    cpp_for "$merged" "$a-apple-macos"
    [ "$crc" -eq 0 ] || { cat "$T/cpp.err"; fail "preprocessing the dispatcher for $a failed"; }
    grep -qx "int mark_$a;" "$T/cpp.out" || fail "the dispatcher did not include configuration-$a.h for $a: $(cat "$T/cpp.out")"
    [ "$(grep -c 'mark_' "$T/cpp.out")" -eq 1 ] || fail "the dispatcher included more than $a's copy for $a: $(cat "$T/cpp.out")"
  done
  case " $ARCHES " in
    *" arm64 "*)
      cpp_for "$merged" aarch64-unknown-linux-gnu
      [ "$crc" -eq 0 ] && grep -qx "int mark_arm64;" "$T/cpp.out" \
        || { cat "$T/cpp.err"; fail "a target defining only __aarch64__ did not get configuration-arm64.h"; } ;;
  esac
}

test_unknown_arch_header_fails() {
  merged="$T/equal/mbr/openssl35/universal"
  for a in $(table_arches); do
    case " $ARCHES " in *" $a "*) continue ;; esac
    cpp_for "$merged" "$a-apple-macos"
    [ "$crc" -ne 0 ] || fail "preprocessing for $a, outside ARCHES, succeeded: $(cat "$T/cpp.out")"
    grep -q "error: .*$a" "$T/cpp.err" || { cat "$T/cpp.err"; fail "the #error for $a does not name it"; }
  done
  cpp_for "$merged" riscv64-unknown-elf
  [ "$crc" -ne 0 ] || fail "preprocessing for riscv64 succeeded: $(cat "$T/cpp.out")"
  grep -q '#error' "$T/cpp.err" || { cat "$T/cpp.err"; fail "riscv64 did not hit the dispatcher's #error"; }

  for a in $ARCHES ppc; do mkslice "$T/unknown/fx" "$a"; done
  run unknown "$ARCHES ppc"
  [ "$rc" -ne 0 ] || fail "build.sh dispatched a header for ppc, which has no guard"
  grep -q 'ppc' "$err" || { cat "$err"; fail "the failure does not name ppc"; }
  [ ! -s "$out" ] || fail "build.sh printed a merged root after failing: $(cat "$out")"
  [ ! -e "$mbr/openssl35/universal" ] || fail "an undispatchable header left a merged tree"

  d="$T/direct"; mkdir -p "$d/inc"; printf 'int x;\n' > "$d/inc/c.h"
  drc=0; sh "$R/build/dispatch-headers.sh" "$d" riscv64 inc/c.h 2> "$T/direct.err" || drc=$?
  [ "$drc" -eq 2 ] || fail "dispatch-headers.sh for an arch outside ARCHES exited $drc, want 2"
  [ "$(cat "$d/inc/c.h")" = 'int x;' ] && [ ! -e "$d/inc/c-riscv64.h" ] || fail "a refused dispatch touched the header"
}

test_pc_relative() {
  merged="$T/equal/mbr/openssl35/universal"
  n=0
  for pc in "$merged/$PFX"/lib/pkgconfig/*.pc; do
    [ -f "$pc" ] || continue
    n=$((n + 1))
    ! grep -n '/usr/local' "$pc" || fail "${pc##*/} still names /usr/local"
    grep -qx 'prefix=${pcfiledir}/../..' "$pc" || fail "${pc##*/} has no prefix=\${pcfiledir}/../.."
  done
  [ "$n" -eq 3 ] || fail "merged tree has $n .pc files, want 3"
}

test_configuration_always_dispatched() {
  for a in $ARCHES; do mkslice "$T/same/fx" "$a" same; done
  run same "$ARCHES"
  [ "$rc" -eq 0 ] || { cat "$err"; fail "build.sh exited $rc on slices with one configuration.h"; }
  merged="$(cat "$out")"
  grep -q 'configuration.h is the same in every slice; dispatching it anyway' "$err" || fail "build.sh did not say it dispatched an identical configuration.h"
  grep -q '^#include "configuration-' "$merged/$PFX/include/openssl/configuration.h" || fail "an identical configuration.h was not dispatched"
  for a in $ARCHES; do
    [ -f "$merged/$PFX/include/openssl/configuration-$a.h" ] || fail "no configuration-$a.h"
    cpp_for "$merged" "$a-apple-macos"
    [ "$crc" -eq 0 ] && grep -qx 'int mark_same;' "$T/cpp.out" || { cat "$T/cpp.err"; fail "$a did not get its configuration"; }
  done
  case " $ARCHES " in *" i386 "*) return 0 ;; esac
  cpp_for "$merged" i386-apple-macos10.9
  [ "$crc" -ne 0 ] || fail "preprocessing for i386, outside ARCHES, got a configuration: $(cat "$T/cpp.out")"
  grep -q 'error: .*i386' "$T/cpp.err" || { cat "$T/cpp.err"; fail "i386 did not hit the #error naming it"; }
}

test_mavericks_builds_its_arches_only() {
  for a in $ARCHES; do mkslice "$T/mav/fx" "$a" same; done
  RUN_MODE=mavericks; run mav "$ARCHES"; RUN_MODE=""
  [ "$rc" -eq 0 ] || { cat "$err"; fail "build.sh exited $rc in mavericks mode"; }
  [ "$(xargs < "$T/mav/log/slices")" = "$ARCHES_ON_MAVERICKS" ] || fail "mavericks mode built: $(xargs < "$T/mav/log/slices")"
  left=""
  for a in $ARCHES; do case " $ARCHES_ON_MAVERICKS " in *" $a "*) ;; *) left="$left $a" ;; esac; done
  grep -qxF "build.sh:$left is not built on Mac OS X 10.9; the universal tree is assembled on Linux or a modern Mac" "$err" \
    || { cat "$err"; fail "mavericks mode did not say which arches it leaves out"; }
  merged="$(cat "$out")"
  got="$("$LIPO" -archs "$merged/$PFX/bin/openssl")" || fail "merged bin/openssl is not Mach-O"
  [ "$(printf '%s\n' $got | sort | xargs)" = "$(printf '%s\n' $ARCHES_ON_MAVERICKS | sort | xargs)" ] || fail "mavericks bin/openssl carries '$got'"
  [ "$(grep '^ALLOW_ARCHS=' "$T/mav/log/guard" | xargs)" = "$(for a in $ARCHES_ON_MAVERICKS; do printf 'ALLOW_ARCHS=%s ' "$a"; done | sed 's/ $//')" ] \
    || fail "mavericks compat guard ran for: $(grep '^ALLOW_ARCHS=' "$T/mav/log/guard" | xargs)"
  grep -q '^assert-tree-clean: ok' "$err" || { cat "$err"; fail "mavericks mode skipped the tree-clean check"; }
  [ "$(cat "$T/mav/mbr/openssl35/built-arches")" = "$(printf 'mode mavericks\narches %s' "$ARCHES_ON_MAVERICKS")" ] \
    || fail "mavericks built-arches stamp reads: $(cat "$T/mav/mbr/openssl35/built-arches" 2>&1)"
  for a in $left; do
    [ ! -e "$merged/$PFX/include/openssl/configuration-$a.h" ] || fail "mavericks tree carries configuration-$a.h"
    cpp_for "$merged" "$a-apple-macos"
    [ "$crc" -ne 0 ] && grep -q "error: .*$a" "$T/cpp.err" || { cat "$T/cpp.err"; fail "$a on the mavericks tree did not hit the #error naming it"; }
  done
  for a in $ARCHES_ON_MAVERICKS; do
    cpp_for "$merged" "$a-apple-macos"
    [ "$crc" -eq 0 ] && grep -qx 'int mark_same;' "$T/cpp.out" || { cat "$T/cpp.err"; fail "$a on the mavericks tree did not get its configuration"; }
  done
}

test_modern_refusal_fails() {
  for a in $ARCHES; do mkslice "$T/refuse/fx" "$a"; done
  set -- $ARCHES
  STUB_REFUSE=$2; export STUB_REFUSE
  run refuse "$ARCHES"
  unset STUB_REFUSE
  [ "$rc" -ne 0 ] || fail "build.sh passed in modern mode with the $2 slice refused"
  grep -q "the $2 slice failed" "$err" || { cat "$err"; fail "the failure does not name the $2 slice"; }
  [ ! -s "$out" ] && [ ! -e "$mbr/openssl35/universal" ] || fail "a refused slice left a merged tree"
}

test_tree_dirty_fails() {
  for a in $ARCHES; do mkslice "$T/dirty/fx" "$a"; done
  STUB_DIRTY=1; export STUB_DIRTY
  run dirty "$ARCHES"
  unset STUB_DIRTY
  [ "$rc" -ne 0 ] || fail "build.sh passed although the build wrote into the source tree"
  grep -q 'stray-output' "$err" || { cat "$err"; fail "the failure does not name the stray file"; }
  [ ! -s "$out" ] || fail "build.sh printed a merged root after failing: $(cat "$out")"
}

test_fix_install_names() {
  fx="$T/fix/root"; p="$fx/$PFX"
  mkdir -p "$p/bin" "$p/lib/ossl-modules" "$p/lib/engines-3" "$T/fix/src"
  printf 'int c(void) { return 1; }\n' > "$T/fix/src/c.c"
  printf 'int c(void); int s(void) { return c(); }\n' > "$T/fix/src/s.c"
  printf 'int s(void); int c(void); int main(void) { return s() + c(); }\n' > "$T/fix/src/m.c"
  printf 'int c(void); int m(void) { return c(); }\n' > "$T/fix/src/p.c"
  for d in "$p/bin" "$p/lib" "$p/lib/ossl-modules" "$p/lib/engines-3"; do mkdir -p "$d"; done
  set -- $CFLAGS $LDFLAGS
  "$CC" "$@" -dynamiclib -install_name "/$PFX/lib/libcrypto.3.dylib" -o "$p/lib/libcrypto.3.dylib" "$T/fix/src/c.c" || fail "link libcrypto"
  "$CC" "$@" -dynamiclib -install_name "/$PFX/lib/libssl.3.dylib" -o "$p/lib/libssl.3.dylib" "$T/fix/src/s.c" "$p/lib/libcrypto.3.dylib" || fail "link libssl"
  "$CC" "$@" -o "$p/bin/openssl" "$T/fix/src/m.c" "$p/lib/libssl.3.dylib" "$p/lib/libcrypto.3.dylib" || fail "link openssl"
  "$CC" "$@" -bundle -o "$p/lib/ossl-modules/legacy.dylib" "$T/fix/src/p.c" "$p/lib/libcrypto.3.dylib" || fail "link legacy"
  "$CC" "$@" -bundle -o "$p/lib/engines-3/padlock.dylib" "$T/fix/src/p.c" "$p/lib/libcrypto.3.dylib" || fail "link padlock"
  ln -s libcrypto.3.dylib "$p/lib/libcrypto.dylib"
  frc=0; sh "$R/build/fix-install-names.sh" "$fx" > "$T/fix/out" 2>&1 || frc=$?
  [ "$frc" -eq 0 ] || { cat "$T/fix/out"; fail "fix-install-names.sh exited $frc"; }
  lcs() {
    "$OTOOL" -l "$1" > "$T/fix/l" || fail "$OTOOL -l $1"
    awk '$1 == "cmd" { c = $2 } ($1 == "name" || $1 == "path") && c != "LC_LOAD_DYLINKER" { print c, $2 }' "$T/fix/l" | grep -v ' /usr/lib/' | sort
  }
  [ "$(lcs "$p/lib/libcrypto.3.dylib")" = 'LC_ID_DYLIB @rpath/libcrypto.3.dylib' ] || fail "libcrypto: $(lcs "$p/lib/libcrypto.3.dylib")"
  [ "$(lcs "$p/lib/libssl.3.dylib" | xargs)" = 'LC_ID_DYLIB @rpath/libssl.3.dylib LC_LOAD_DYLIB @rpath/libcrypto.3.dylib' ] \
    || fail "libssl: $(lcs "$p/lib/libssl.3.dylib" | xargs)"
  [ "$(lcs "$p/bin/openssl" | xargs)" = 'LC_LOAD_DYLIB @rpath/libcrypto.3.dylib LC_LOAD_DYLIB @rpath/libssl.3.dylib LC_RPATH @executable_path/../lib' ] \
    || fail "bin/openssl: $(lcs "$p/bin/openssl" | xargs)"
  for m in ossl-modules/legacy engines-3/padlock; do
    [ "$(lcs "$p/lib/$m.dylib" | xargs)" = 'LC_LOAD_DYLIB @rpath/libcrypto.3.dylib LC_RPATH @loader_path/..' ] \
      || fail "lib/$m.dylib: $(lcs "$p/lib/$m.dylib" | xargs)"
  done
  [ "$(readlink "$p/lib/libcrypto.dylib")" = libcrypto.3.dylib ] || fail "the libcrypto.dylib symlink changed"
  frc=0; sh "$R/build/fix-install-names.sh" "$fx" > "$T/fix/out" 2>&1 || frc=$?
  [ "$frc" -eq 0 ] || { cat "$T/fix/out"; fail "a second fix-install-names.sh run exited $frc"; }
  [ "$(lcs "$p/bin/openssl" | grep -c LC_RPATH)" -eq 1 ] || fail "a second run added a second rpath"

  mkdir -p "$p/libexec"
  "$CC" "$@" -dynamiclib -install_name "/$PFX/libexec/libx.dylib" -o "$p/libexec/libx.dylib" "$T/fix/src/p.c" "$p/lib/libcrypto.3.dylib" || fail "link libx"
  "$CC" "$@" -o "$p/bin/other" "$T/fix/src/m.c" "$p/lib/libssl.3.dylib" "$p/lib/libcrypto.3.dylib" "$p/libexec/libx.dylib" || fail "link other"
  frc=0; sh "$R/build/fix-install-names.sh" "$fx" > "$T/fix/out" 2>&1 || frc=$?
  [ "$frc" -eq 1 ] || { cat "$T/fix/out"; fail "fix-install-names.sh exited $frc with a load into $PFX/libexec left, want 1"; }
  grep -q "/$PFX/libexec/libx.dylib" "$T/fix/out" || { cat "$T/fix/out"; fail "the failure does not name the absolute load"; }
}

test_equal_files_merge
test_differing_plain_file_fails
test_dispatch_per_target
test_unknown_arch_header_fails
test_pc_relative
test_configuration_always_dispatched
test_mavericks_builds_its_arches_only
test_modern_refusal_fails
test_tree_dirty_fails
test_fix_install_names
echo "merge-test: ok"
