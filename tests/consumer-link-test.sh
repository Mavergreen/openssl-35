#!/bin/sh
# platform: host-agnostic
#   usage: sh tests/consumer-link-test.sh [PREFIX]
#          Builds tests/fixtures/consumer.c against the openssl35 tree at PREFIX (the installed
#          /usr/local/mavergreen/openssl35 in the guest; default: the tree build/build.sh merged under
#          $MAVERICKS_BUILD_ROOT, and a skip (77) when there is none) with clang22's cc-env.sh
#          environment, the way a family consumer does, in two halves. The family ships no pkg-config
#          yet, and the 10.9 guest has none, so the half that runs there needs none:
#            on-target   where this host executes an arch the tree holds (Darwin only; arm64 exactly
#                        when hw.optional.arm64 is 1, else x86_64, never by trying): consumer.c built
#                        for that arch with -IPREFIX/include -LPREFIX/lib -lssl -lcrypto, once per
#                        rpath form, and run. It never skips: on such a host it passes or fails.
#            pkg-config  where pkg-config is found (PKG_CONFIG names one): in a relocated copy of
#                        PREFIX's include and lib, `pkg-config --cflags --libs libssl libcrypto`, with
#                        PKG_CONFIG_PATH and PKG_CONFIG_LIBDIR its lib/pkgconfig, must give -I and -L
#                        inside that copy, and libssl and libcrypto (upstream's libssl.pc names libcrypto
#                        only in Requires.private, and consumer.c calls libcrypto's OpenSSL_version).
#                        consumer.c is built with those flags, once per rpath form, for every arch the
#                        tree holds that this host builds (build_arches for mavericks_mode.sh's mode),
#                        and run only for the arch this host executes.
#          The rpath forms:
#            absolute  -Wl,-rpath,<tree>/lib, as a pkg-only consumer links
#            relative  -Wl,-rpath,@loader_path/../../openssl35/lib, from consumer/bin/ beside a copy of
#                      the tree's lib at openssl35/lib, as a consumer shipping a standalone archive links
#          Each binary must carry exactly that rpath, load libssl and libcrypto through @rpath and
#          nothing else but /usr/lib and /System, and, run with every DYLD_* variable unset, print
#          "OpenSSL <UPSTREAM_VERSION> ". It skips (77) only when neither half can run.
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
fail() { echo "FAIL: $1"; exit 1; }
skip() { echo "consumer-link-test: skipped: $1"; exit 77; }
if [ $# -ge 1 ]; then
  [ -d "$1" ] || fail "no openssl35 tree at $1"
  P="$1"
else
  [ -n "${MAVERICKS_BUILD_ROOT:-}" ] || skip "no PREFIX, and MAVERICKS_BUILD_ROOT is unset"
  P="$MAVERICKS_BUILD_ROOT/openssl35/universal/usr/local/mavergreen/openssl35"
  [ -d "$P" ] || skip "no PREFIX, and no merged tree at $P (run build/build.sh)"
fi
P="$(cd "$P" && pwd -P)"
T="$(mktemp -d "${TMPDIR:-/tmp}/consumer-link-test.XXXXXX")"; trap 'rm -rf "$T"' EXIT; T="$(cd "$T" && pwd -P)"
. "$R/build/msc.sh"
. "$R/build/arches.sh"
. "$SHIPYARD/lib/host-arch.sh"
UPV="$(cat "$R/UPSTREAM_VERSION")"
for v in $(env | sed -n 's/^\(DYLD_[A-Za-z0-9_]*\)=.*/\1/p'); do unset "$v"; done
unset CPATH C_INCLUDE_PATH LIBRARY_PATH SDKROOT MACOSX_DEPLOYMENT_TARGET

MODE="$(sh "$SHIPYARD/mavericks_mode.sh")" || fail "mavericks_mode.sh could not name this host"
CANBUILD="$(build_arches "$MODE")" || fail "build_arches knows no mode '$MODE'"
CANBUILD="$(echo $CANBUILD)"
set -- $CANBUILD
ENVSH="$(sh "$SHIPYARD/cc-env.sh" --sh --arch "$1" "$R/components/clang22")" || fail "cc-env.sh gave no $1 environment"
eval "$ENVSH"
TREE_ARCHES="$("$LIPO" -archs "$P/lib/libssl.3.dylib")" || fail "$LIPO cannot read $P/lib/libssl.3.dylib"
TREE_ARCHES="$(echo $TREE_ARCHES)"
EXEC=""
if [ "$(uname -s)" = Darwin ]; then
  HA="$(mavergreen_host_arch)" || fail "cannot tell this host's arch"
  case " $TREE_ARCHES " in *" $HA "*) EXEC="$HA" ;; esac
  case " $CANBUILD " in *" $HA "*) ;; *) EXEC="" ;; esac
fi
PKGC="${PKG_CONFIG:-pkg-config}"
HAVE_PC=""
if command -v "$PKGC" > /dev/null 2>&1; then HAVE_PC=1; fi
echo "tree arches: $TREE_ARCHES; this host builds: $CANBUILD; executes: ${EXEC:-none}; pkg-config: ${HAVE_PC:+$PKGC}"
[ -n "$EXEC" ] || [ -n "$HAVE_PC" ] \
  || skip "this host executes none of the tree's arches ($TREE_ARCHES), and has no $PKGC"

check_binary() {
  _b="$1"; _rp="$2"
  "$OTOOL" -l "$_b" > "$T/lc" || fail "$OTOOL -l cannot read $_b"
  _got="$(awk '$1 == "cmd" { c = $2 } c == "LC_RPATH" && $1 == "path" { print $2 }' "$T/lc")"
  [ "$_got" = "$_rp" ] || fail "$_b's rpaths are '$(echo $_got)', not $_rp"
  "$OTOOL" -L "$_b" > "$T/loads" || fail "$OTOOL -L cannot read $_b"
  sed -n '2,$ s/^[[:space:]]*\([^ ]*\) (.*/\1/p' "$T/loads" > "$T/names"
  for l in @rpath/libssl.3.dylib @rpath/libcrypto.3.dylib; do
    grep -qx "$l" "$T/names" || fail "$_b does not load $l: $(cat "$T/names" | xargs)"
  done
  _odd="$(grep -v -x -e '@rpath/libssl.3.dylib' -e '@rpath/libcrypto.3.dylib' -e '/usr/lib/.*' -e '/System/.*' "$T/names" || true)"
  [ -z "$_odd" ] || fail "$_b loads more than libssl, libcrypto and the system: $(echo $_odd)"
}

run_binary() {
  _out="$("$1")" || fail "$1 exited non-zero: $_out"
  _first="$(printf '%s\n' "$_out" | sed -n 1p)"
  case "$_first" in
    "OpenSSL $UPV "*) echo "ok: $2: ran: $_first" ;;
    *) fail "$1 printed '$_first', not OpenSSL $UPV" ;;
  esac
}

build_forms() {
  _half="$1"; _a="$2"; _lib="$3"; _root="$4"; _flags="$5"
  ENVSH="$(sh "$SHIPYARD/cc-env.sh" --sh --arch "$_a" "$R/components/clang22")" || fail "cc-env.sh gave no $_a environment"
  eval "$ENVSH"
  mkdir -p "$_root/abs" "$_root/mavergreen/consumer/bin" || fail "cannot lay out $_root"
  "$CC" $CFLAGS $_flags "$R/tests/fixtures/consumer.c" $LDFLAGS "-Wl,-rpath,$_lib" -o "$_root/abs/consumer-$_a" \
    || fail "$_half: $_a: consumer.c does not build with the absolute rpath $_lib"
  check_binary "$_root/abs/consumer-$_a" "$_lib"
  echo "ok: $_half: $_a absolute rpath $_lib: linked; loads libssl and libcrypto through @rpath"
  "$CC" $CFLAGS $_flags "$R/tests/fixtures/consumer.c" $LDFLAGS "-Wl,-rpath,@loader_path/../../openssl35/lib" \
    -o "$_root/mavergreen/consumer/bin/consumer-$_a" || fail "$_half: $_a: consumer.c does not build with the relative rpath"
  check_binary "$_root/mavergreen/consumer/bin/consumer-$_a" "@loader_path/../../openssl35/lib"
  echo "ok: $_half: $_a relative rpath @loader_path/../../openssl35/lib: linked; loads libssl and libcrypto through @rpath"
  if [ "$_a" = "$EXEC" ]; then
    run_binary "$_root/abs/consumer-$_a" "$_half: $_a absolute rpath"
    run_binary "$_root/mavergreen/consumer/bin/consumer-$_a" "$_half: $_a relative rpath"
  fi
}

HALVES=""
if [ -n "$EXEC" ]; then
  OT="$T/on-target"
  mkdir -p "$OT/mavergreen/openssl35" || fail "cannot create $OT"
  cp -R "$P/lib" "$OT/mavergreen/openssl35/lib" || fail "cannot copy $P/lib for the relative form"
  build_forms on-target "$EXEC" "$P/lib" "$OT" "-I$P/include -L$P/lib -lssl -lcrypto"
  HALVES="on-target ($EXEC, built and run)"
fi

if [ -n "$HAVE_PC" ]; then
  PC="$T/pkg-config"
  C="$PC/mavergreen/openssl35"
  mkdir -p "$C" || fail "cannot create $C"
  for d in include lib; do cp -R "$P/$d" "$C/$d" || fail "cannot copy $P/$d to $C"; done
  PCF="$(PKG_CONFIG_PATH="$C/lib/pkgconfig" PKG_CONFIG_LIBDIR="$C/lib/pkgconfig" PKG_CONFIG_SYSROOT_DIR='' \
    "$PKGC" --cflags --libs libssl libcrypto)" \
    || fail "$PKGC --cflags --libs libssl libcrypto found no libssl or libcrypto in $C/lib/pkgconfig"
  echo "pkg-config: $PCF"
  incs=""; libdirs=""; libs=""
  for w in $PCF; do
    case "$w" in
      -I*) d="$(cd "${w#-I}" 2> /dev/null && pwd -P)" || fail "pkg-config names -I${w#-I}, which is not a directory"; incs="$incs $d" ;;
      -L*) d="$(cd "${w#-L}" 2> /dev/null && pwd -P)" || fail "pkg-config names -L${w#-L}, which is not a directory"; libdirs="$libdirs $d" ;;
      -l*) libs="$libs ${w#-l}" ;;
    esac
  done
  [ "$(echo $incs)" = "$C/include" ] || fail "pkg-config's include dirs are '$(echo $incs)', not the relocated copy's $C/include"
  [ "$(echo $libdirs)" = "$C/lib" ] || fail "pkg-config's library dirs are '$(echo $libdirs)', not the relocated copy's $C/lib"
  case " $libs " in *" ssl "*) ;; *) fail "pkg-config's libraries ($(echo $libs)) lack ssl" ;; esac
  case " $libs " in *" crypto "*) ;; *) fail "pkg-config's libraries ($(echo $libs)) lack crypto, which consumer.c calls" ;; esac
  echo "ok: pkg-config: -I and -L resolve inside the relocated copy $C; -lssl -lcrypto"
  built=""
  for a in $TREE_ARCHES; do
    case " $CANBUILD " in *" $a "*) ;; *) echo "pkg-config: not built here: $a (this host does not build it)"; continue ;; esac
    build_forms pkg-config "$a" "$C/lib" "$PC" "$PCF"
    built="$built $a"
  done
  [ -n "$built" ] || fail "pkg-config: built no arch: the tree holds '$TREE_ARCHES', this host builds '$CANBUILD'"
  HALVES="${HALVES:+$HALVES; }pkg-config (built$built; ran ${EXEC:-none})"
fi
echo "consumer-link-test: ok: $HALVES, against $P"
