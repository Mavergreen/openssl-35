#!/bin/sh
# platform: host-agnostic
#   usage: sh tests/macho-contract-fixture-test.sh
#          tests/macho-contract-test.sh against small trees made here: per slice, libcrypto, libssl,
#          bin/openssl and the legacy provider linked with absolute install names (x86_64 by
#          clang22 against the 10.9 SDK; arm64 by ld64.lld, which signs it, from an object written
#          byte by byte, so no AArch64 backend is needed), each slice fixed by fix-install-names.sh,
#          then lipo'd together, with build.sh's built-arches stamp beside the tree. The contract test
#          runs with a shipyard whose mavericks_mode.sh says mavericks and BUILD_SH_MODE=mavericks,
#          so the host's mode cannot be what it reads by. Checks that a universal tree stamped modern
#          passes and that its arm64 signatures are read (one flipped byte fails); that an x86_64
#          tree stamped modern fails and one stamped mavericks passes; that a libcrypto naming a
#          /usr/local path outside the declared directories fails, while the declared ones pass; that
#          libcrypto, which links Security and CoreFoundation, must load both, and that another image
#          loading either fails; and that a tree with no stamp fails. Exits 77, naming the reason on stderr, when a prerequisite is missing: cc-env.sh's
#          x86_64 environment, ld64.lld beside its clang, python3, or the arm64 SDK (cached or
#          fetchable); past those, any failure is the test's.
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d "${TMPDIR:-/tmp}/macho-contract-fixture-test.XXXXXX")"; trap 'rm -rf "$T"' EXIT; T="$(cd "$T" && pwd)"
fail() { echo "FAIL: $1"; exit 1; }
. "$R/build/msc.sh"
REAL_SHIPYARD="$SHIPYARD"
skip() { echo "macho-contract-fixture-test: skipped: $1" >&2; exit 77; }
ENVSH="$(sh "$REAL_SHIPYARD/cc-env.sh" --sh --arch x86_64 "$R/components/clang22")" || skip "cc-env.sh gave no x86_64 environment"
eval "$ENVSH"
export LIPO OTOOL INSTALL_NAME_TOOL
LLD="$(dirname "$CC")/ld64.lld"
[ -x "$LLD" ] || skip "no ld64.lld beside $CC to link the arm64 slice"
command -v python3 > /dev/null 2>&1 || skip "no python3 for the contract test to read arm64 signatures with"
SDK11="$(sh "$REAL_SHIPYARD/fetch_sdk.sh" --arch arm64)" || skip "the arm64 SDK is neither cached nor fetchable"
PFX=usr/local/mavergreen/openssl35

ship="$T/shipyard"
mkdir -p "$ship"
for f in "$REAL_SHIPYARD"/*; do ln -s "$f" "$ship/$(basename "$f")"; done
rm -f "$ship/mavericks_mode.sh"
printf '#!/bin/sh\necho mavericks\n' > "$ship/mavericks_mode.sh"

le32() { printf '%08x' "$1" | sed 's/\(..\)\(..\)\(..\)\(..\)/\4\3\2\1/'; }
le64() { printf '%s00000000' "$(le32 "$1")"; }
name16() {
  printf '%s' "$1" | od -An -tx1 | tr -d ' \n'
  n=${#1}; while [ "$n" -lt 16 ]; do printf 00; n=$((n + 1)); done
}
arm64_obj() {
  strsz=$(( (${#1} + 2 + 7) / 8 * 8 ))
  hex="cffaedfe0c000001000000000100000003000000c80000000020000000000000"
  hex="$hex$(le32 25)$(le32 152)$(name16 '')$(le64 0)$(le64 4)$(le64 232)$(le64 4)$(le32 7)$(le32 7)$(le32 1)$(le32 0)"
  hex="$hex$(name16 __text)$(name16 __TEXT)$(le64 0)$(le64 4)$(le32 232)$(le32 2)$(le32 0)$(le32 0)$(le32 2147484672)$(le32 0)$(le32 0)$(le32 0)"
  hex="$hex$(le32 50)$(le32 24)$(le32 1)$(le32 720896)$(le32 721664)$(le32 0)"
  hex="$hex$(le32 2)$(le32 24)$(le32 240)$(le32 1)$(le32 256)$(le32 "$strsz")"
  hex="${hex}c0035fd600000000$(le32 1)0f010000$(le64 0)"
  s="00$(printf '%s' "$1" | od -An -tx1 | tr -d ' \n')00"
  while [ ${#s} -lt $((strsz * 2)) ]; do s="${s}00"; done
  fmt="$(printf '%s\n' "$hex$s" | awk '{ h = "0123456789abcdef"; for (i = 1; i < length($0); i += 2) printf "\\%03o", (index(h, substr($0, i, 1)) - 1) * 16 + index(h, substr($0, i + 1, 1)) - 1 }')"
  printf "$fmt" > "$2"
}

slice_x86_64() {
  p="$1/$PFX"; mkdir -p "$p/bin" "$p/lib/ossl-modules" "$T/src"
  # spec: the contract allows /usr/local strings only under the declared OPENSSLDIR, ENGINESDIR and
  #       MODULESDIR, which libcrypto names alone, in its own strings and in buildinf's compiler line,
  #       and ca-certs' registered bundle, which is libcrypto's alone.
  cat > "$T/src/c.c" << EOF
int c(void) { return 1; }
const char *d(int i) {
  static const char *s[] = { "/$PFX/etc/ssl", "/$PFX/etc/ssl/cert.pem", "/$PFX/lib/engines-3",
    "/$PFX/lib/ossl-modules", "/usr/local/mavergreen/ca-certs/etc/openssl/certs/ca-certificates.crt", "compiler: cc -DOPENSSLDIR=\\\\\"/$PFX/etc/ssl\\\\\" -DMODULESDIR=\\\\\"/$PFX/lib/ossl-modules\\\\\"" };
  return s[i];
}
EOF
  sed "s|\"/$PFX/lib/engines-3\"|\"/usr/local/lib/engines-3\"|" "$T/src/c.c" > "$T/src/c-stray.c"
  printf 'int c(void); int s(void) { return c(); }\n' > "$T/src/s.c"
  printf 'int s(void); int c(void); int main(void) { return s() + c(); }\n' > "$T/src/m.c"
  printf 'int c(void); int m(void) { return c(); }\n' > "$T/src/p.c"
  set -- $CFLAGS $LDFLAGS
  "$CC" "$@" -dynamiclib -install_name "/$PFX/lib/libcrypto.3.dylib" -o "$p/lib/libcrypto.3.dylib" "$T/src/c.c" $FW_NEEDED || fail "x86_64 libcrypto"
  "$CC" "$@" -dynamiclib -install_name "/$PFX/lib/libssl.3.dylib" -o "$p/lib/libssl.3.dylib" "$T/src/s.c" "$p/lib/libcrypto.3.dylib" || fail "x86_64 libssl"
  "$CC" "$@" -o "$p/bin/openssl" "$T/src/m.c" "$p/lib/libssl.3.dylib" "$p/lib/libcrypto.3.dylib" || fail "x86_64 openssl"
  "$CC" "$@" -bundle -o "$p/lib/ossl-modules/legacy.dylib" "$T/src/p.c" "$p/lib/libcrypto.3.dylib" || fail "x86_64 legacy"
  "$CC" "$@" -dynamiclib -install_name @rpath/libcrypto.3.dylib -o "$T/stray-libcrypto.3.dylib" "$T/src/c-stray.c" $FW_NEEDED \
    || fail "x86_64 libcrypto naming a stray /usr/local path"
}

slice_arm64() {
  p="$1/$PFX"; mkdir -p "$p/bin" "$p/lib/ossl-modules" "$T/obj"
  for s in c s main m; do arm64_obj "_$s" "$T/obj/$s.o"; done
  set -- -arch arm64 -platform_version macos 11.0 11.3 -syslibroot "$SDK11" -lSystem
  "$LLD" "$@" -dylib -install_name "/$PFX/lib/libcrypto.3.dylib" -o "$p/lib/libcrypto.3.dylib" "$T/obj/c.o" $FW || fail "arm64 libcrypto"
  "$LLD" "$@" -dylib -install_name "/$PFX/lib/libssl.3.dylib" -o "$p/lib/libssl.3.dylib" "$T/obj/s.o" "$p/lib/libcrypto.3.dylib" || fail "arm64 libssl"
  "$LLD" "$@" -o "$p/bin/openssl" "$T/obj/main.o" "$p/lib/libssl.3.dylib" "$p/lib/libcrypto.3.dylib" || fail "arm64 openssl"
  "$LLD" "$@" -bundle -o "$p/lib/ossl-modules/legacy.dylib" "$T/obj/m.o" "$p/lib/libcrypto.3.dylib" || fail "arm64 legacy"
}

# spec: INGREDIENTS.md "Patches to OpenSSL" -- libcrypto links the two frameworks the keychain
#       union calls.
FW="-framework Security -framework CoreFoundation"
# platform: clang22's clang.cfg links x86_64 with -dead_strip_dylibs, and these fixtures call nothing.
FW_NEEDED="-Wl,-needed_framework,Security -Wl,-needed_framework,CoreFoundation"
slice_x86_64 "$T/x86_64"
slice_arm64 "$T/arm64"
for a in x86_64 arm64; do
  sh "$R/build/fix-install-names.sh" "$T/$a" > "$T/fix.$a" 2>&1 || { cat "$T/fix.$a"; fail "fix-install-names.sh on the $a slice"; }
done
# spec: INGREDIENTS.md "Patches to OpenSSL" -- libcrypto alone loads the two: a libcrypto loading
#       neither fails, and so does a libssl loading Security.
"$CC" $CFLAGS $LDFLAGS -dynamiclib -install_name @rpath/libcrypto.3.dylib -o "$T/nofw-libcrypto.3.dylib" "$T/src/c.c" \
  || fail "x86_64 libcrypto without the frameworks"
"$CC" $CFLAGS $LDFLAGS -dynamiclib -install_name @rpath/libssl.3.dylib -o "$T/fw-libssl.3.dylib" "$T/src/s.c" \
  "$T/x86_64/$PFX/lib/libcrypto.3.dylib" -Wl,-needed_framework,Security || fail "x86_64 libssl loading Security"

tree() {
  m="$T/$1/openssl35/universal/$PFX"
  for rel in bin/openssl lib/libcrypto.3.dylib lib/libssl.3.dylib lib/ossl-modules/legacy.dylib; do
    mkdir -p "$(dirname "$m/$rel")"
    case "$2" in
      universal) "$LIPO" -create "$T/x86_64/$PFX/$rel" "$T/arm64/$PFX/$rel" -output "$m/$rel" || fail "lipo $rel" ;;
      x86_64) cp "$T/x86_64/$PFX/$rel" "$m/$rel" || fail "copy $rel" ;;
    esac
  done
  [ -z "$3" ] || printf '%s\n' "$3" > "$T/$1/openssl35/built-arches"
}

contract() {
  crc=0
  env SHIPYARD_SCRIPTS="$ship" MAVERICKS_BUILD_ROOT="$T/$1" BUILD_SH_MODE=mavericks \
    sh "$R/tests/macho-contract-test.sh" > "$T/$1.out" 2>&1 || crc=$?
}

test_universal_modern_stamp_passes_on_mavericks() {
  tree uni universal "mode modern
arches x86_64 arm64"
  contract uni
  [ "$crc" -eq 0 ] || { cat "$T/uni.out"; fail "a universal tree stamped modern failed when read in mavericks mode"; }
}

test_arm64_signature_is_read() {
  tree badsig universal "mode modern
arches x86_64 arm64"
  f="$T/badsig/openssl35/universal/$PFX/lib/libcrypto.3.dylib"
  off="$("$OTOOL" -f "$f" | awk '/cputype 16777228/ { a = 1 } a && $1 == "offset" { print $2; exit }')"
  [ -n "$off" ] || fail "no arm64 slice offset in the fat libcrypto"
  printf 'X' | dd of="$f" bs=1 seek=$((off + 2048)) conv=notrunc 2> /dev/null || fail "cannot flip a byte"
  contract badsig
  [ "$crc" -eq 1 ] || { cat "$T/badsig.out"; fail "a damaged arm64 signature passed (exit $crc)"; }
  grep -q 'lib/libcrypto.3.dylib (arm64) signature: ' "$T/badsig.out" || { cat "$T/badsig.out"; fail "the failure is not the arm64 signature"; }
}

test_x86_64_tree_modern_stamp_fails() {
  tree thin x86_64 "mode modern
arches x86_64 arm64"
  contract thin
  [ "$crc" -eq 1 ] || { cat "$T/thin.out"; fail "an x86_64-only tree stamped modern passed (exit $crc)"; }
  grep -q "bin/openssl carries 'x86_64', not 'arm64 x86_64'" "$T/thin.out" || { cat "$T/thin.out"; fail "the failure does not name the missing arch"; }
}

test_x86_64_tree_mavericks_stamp_passes() {
  tree mav x86_64 "mode mavericks
arches x86_64"
  contract mav
  [ "$crc" -eq 0 ] || { cat "$T/mav.out"; fail "an x86_64 tree stamped mavericks failed"; }
}

test_stray_usr_local_string_fails() {
  tree stray x86_64 "mode mavericks
arches x86_64"
  cp "$T/stray-libcrypto.3.dylib" "$T/stray/openssl35/universal/$PFX/lib/libcrypto.3.dylib" || fail "copy the stray libcrypto"
  contract stray
  [ "$crc" -eq 1 ] || { cat "$T/stray.out"; fail "a libcrypto naming /usr/local/lib/engines-3 passed (exit $crc)"; }
  grep -q 'lib/libcrypto.3.dylib names /usr/local/lib/engines-3' "$T/stray.out" \
    || { cat "$T/stray.out"; fail "the failure does not name the stray path"; }
}

test_libcrypto_without_frameworks_fails() {
  tree nofw x86_64 "mode mavericks
arches x86_64"
  cp "$T/nofw-libcrypto.3.dylib" "$T/nofw/openssl35/universal/$PFX/lib/libcrypto.3.dylib" || fail "copy the libcrypto without frameworks"
  contract nofw
  [ "$crc" -eq 1 ] || { cat "$T/nofw.out"; fail "a libcrypto loading neither framework passed (exit $crc)"; }
  grep -q 'lib/libcrypto.3.dylib (x86_64) does not load /System/Library/Frameworks/Security.framework/' "$T/nofw.out" \
    || { cat "$T/nofw.out"; fail "the failure does not name Security"; }
}

test_framework_outside_libcrypto_fails() {
  tree fwssl x86_64 "mode mavericks
arches x86_64"
  cp "$T/fw-libssl.3.dylib" "$T/fwssl/openssl35/universal/$PFX/lib/libssl.3.dylib" || fail "copy the libssl loading Security"
  contract fwssl
  [ "$crc" -eq 1 ] || { cat "$T/fwssl.out"; fail "a libssl loading Security passed (exit $crc)"; }
  grep -q 'lib/libssl.3.dylib (x86_64) loads /System/Library/Frameworks/Security.framework/' "$T/fwssl.out" \
    || { cat "$T/fwssl.out"; fail "the failure does not name libssl's Security load"; }
}

test_no_stamp_fails() {
  tree nostamp universal ""
  contract nostamp
  [ "$crc" -eq 1 ] || { cat "$T/nostamp.out"; fail "a tree with no stamp exited $crc"; }
  grep -q 'built-arches' "$T/nostamp.out" || { cat "$T/nostamp.out"; fail "the failure does not name the stamp"; }
}

test_universal_modern_stamp_passes_on_mavericks
test_arm64_signature_is_read
test_x86_64_tree_modern_stamp_fails
test_x86_64_tree_mavericks_stamp_passes
test_stray_usr_local_string_fails
test_libcrypto_without_frameworks_fails
test_framework_outside_libcrypto_fails
test_no_stamp_fails
echo "macho-contract-fixture-test: ok"
