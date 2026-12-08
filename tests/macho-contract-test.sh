#!/bin/sh
# platform: host-agnostic
#   usage: sh tests/macho-contract-test.sh
#          Reads the universal tree build/build.sh leaves at $MAVERICKS_BUILD_ROOT/openssl35/universal
#          through clang22's llvm-otool, llvm-lipo and llvm-strings (cc-env.sh), one thinned slice at
#          a time, whatever host reads it. Every Mach-O carries exactly the arches the tree was built
#          for, which the stamp build.sh writes beside it ($MAVERICKS_BUILD_ROOT/openssl35/built-arches)
#          says: ARCHES, unless the stamp's mode is mavericks (build_arches in build/arches.sh); a tree
#          with no stamp, or a stamp that disagrees with build_arches, fails. The dylib IDs are
#          @rpath/libssl.3.dylib and @rpath/libcrypto.3.dylib; libssl loads @rpath/libcrypto.3.dylib;
#          bin/openssl loads both through @rpath and its one rpath is @executable_path/../lib; the
#          legacy provider loads libcrypto through @rpath, and each provider or engine module that does
#          (a linker may drop an unused libcrypto, as x86_64's does for capi) has the one rpath
#          @loader_path/..; libcrypto, and nothing else, loads Security and CoreFoundation, the two
#          frameworks the keychain union calls; nothing else is loaded but /usr/lib. Each slice records
#          shipyard_sdk_floor's minos and its pinned SDK (sdk-pins.sh); every arm64 slice it holds carries an
#          intact ad-hoc signature (macho-pure-go.py). No load, rpath, Mach-O string or other file
#          names $MAVERICKS_BUILD_ROOT or the SDK cache, and no Mach-O string names a /usr/local path
#          but the compiled-in etc/ssl, lib/engines-3 and lib/ossl-modules under the prefix, or a path
#          beneath them, and in libcrypto alone ca-certs' registered bundle; libcrypto carries each of
#          the three directories exactly (the values it falls back to when it does not find itself in
#          a tree of its own: patches/0004) and the bundle. Skips (77) when MAVERICKS_BUILD_ROOT is
#          unset or the merged tree is absent.
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
[ -n "${MAVERICKS_BUILD_ROOT:-}" ] || { echo "macho-contract-test: MAVERICKS_BUILD_ROOT unset; nothing to read"; exit 77; }
MERGED="$MAVERICKS_BUILD_ROOT/openssl35/universal"
PFX=usr/local/mavergreen/openssl35
P="$MERGED/$PFX"
[ -d "$P" ] || { echo "macho-contract-test: no merged tree at $MERGED (run build/build.sh)"; exit 77; }
T="$(mktemp -d "${TMPDIR:-/tmp}/macho-contract-test.XXXXXX")"; trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $1"; exit 1; }
. "$R/build/msc.sh"
. "$R/build/arches.sh"
. "$SHIPYARD/sdk-pins.sh"
ENVSH="$(sh "$SHIPYARD/cc-env.sh" --sh --arch x86_64 "$R/components/clang22")" || fail "cc-env.sh gave no x86_64 environment"
eval "$ENVSH"
export OTOOL LIPO
command -v python3 > /dev/null 2>&1 || fail "no python3 to read the arm64 signatures with"
SDKCACHE="$(dirname "$SDKROOT")"
STAMP="$MAVERICKS_BUILD_ROOT/openssl35/built-arches"
[ -f "$STAMP" ] || fail "no $STAMP beside the merged tree: build/build.sh did not finish it"
MODE="$(awk '$1 == "mode" { print $2 }' "$STAMP")"
BUILT="$(build_arches "$MODE")" || fail "$STAMP names no known mode: '$MODE'"
[ "$(awk '$1 == "arches" { $1 = ""; print }' "$STAMP" | xargs)" = "$(printf '%s\n' $BUILT | xargs)" ] \
  || fail "$STAMP says arches '$(awk '$1 == "arches"' "$STAMP")', but mode $MODE builds '$(printf '%s\n' $BUILT | xargs)'"
want_archs="$(printf '%s\n' $BUILT | sort | xargs)"

# spec: INGREDIENTS.md "Patches to OpenSSL" -- libcrypto reads the keychain through these two,
#       and no other image may load them.
SECURITY=/System/Library/Frameworks/Security.framework/Versions/A/Security
COREFOUNDATION=/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation
bad=0
complain() { echo "FAIL: $1"; bad=1; }
find "$P" -type f > "$T/files" || fail "cannot list $P"
sort -o "$T/files" "$T/files"
: > "$T/machos"
while IFS= read -r f; do
  "$LIPO" -info "$f" > /dev/null 2>&1 && printf '%s\n' "$f" >> "$T/machos"
  if grep -qF "$MAVERICKS_BUILD_ROOT" "$f"; then complain "${f#$P/} names the build root $MAVERICKS_BUILD_ROOT"; fi
  if grep -qF "$SDKCACHE" "$f"; then complain "${f#$P/} names the SDK cache $SDKCACHE"; fi
done < "$T/files"

for need in bin/openssl lib/libcrypto.3.dylib lib/libssl.3.dylib; do
  grep -qxF "$P/$need" "$T/machos" || complain "no Mach-O $need"
done
grep -q "^$P/lib/ossl-modules/.*\\.dylib\$" "$T/machos" || complain "no provider module in lib/ossl-modules"

while IFS= read -r f; do
  rel="${f#$P/}"
  got="$("$LIPO" -archs "$f")" || fail "$LIPO -archs $rel"
  got="$(printf '%s\n' $got | sort | xargs)"
  [ "$got" = "$want_archs" ] || complain "$rel carries '$got', not '$want_archs'"
  case "$rel" in
    lib/libcrypto.3.dylib) want_id=@rpath/libcrypto.3.dylib; want_rpaths= ;;
    lib/libssl.3.dylib) want_id=@rpath/libssl.3.dylib; want_rpaths= ;;
    bin/*) want_id=; want_rpaths=@executable_path/../lib ;;
    lib/ossl-modules/*.dylib|lib/engines-3/*.dylib) want_id=; want_rpaths=@loader_path/.. ;;
    *) complain "$rel is a Mach-O with no contract"; continue ;;
  esac
  for a in $got; do
    # platform: llvm-otool reads only one slice of a fat file whatever -arch says, so each slice is
    #           thinned out and read on its own.
    if [ "$got" = "$a" ]; then cp "$f" "$T/thin" || fail "cannot copy $rel"
    else "$LIPO" -thin "$a" "$f" -output "$T/thin" || fail "$LIPO -thin $a $rel"; fi
    "$OTOOL" -l "$T/thin" > "$T/l" || fail "$OTOOL -l $rel ($a)"
    awk '$1 == "cmd" { c = $2 } ($1 == "name" || $1 == "path") && c != "LC_LOAD_DYLINKER" { print c, $2 }' "$T/l" > "$T/lc"
    id="$(awk '$1 == "LC_ID_DYLIB" { print $2 }' "$T/lc")"
    [ "$id" = "$want_id" ] || complain "$rel ($a) has ID '$id', want '$want_id'"
    awk '$1 != "LC_ID_DYLIB" && $1 != "LC_RPATH" { print $2 }' "$T/lc" > "$T/loads"
    want_here="$want_rpaths"
    case "$rel" in
      lib/ossl-modules/*|lib/engines-3/*) grep -q '^@rpath/' "$T/loads" || want_here= ;;
    esac
    rpaths="$(awk '$1 == "LC_RPATH" { print $2 }' "$T/lc" | xargs)"
    [ "$rpaths" = "$want_here" ] || complain "$rel ($a) has rpaths '$rpaths', want '$want_here'"
    while IFS= read -r l; do
      case "$rel:$l" in
        *:/usr/lib/*) ;;
        lib/libcrypto.3.dylib:"$SECURITY"|lib/libcrypto.3.dylib:"$COREFOUNDATION") ;;
        lib/libcrypto.3.dylib:*) complain "$rel ($a) loads $l" ;;
        *:@rpath/libcrypto.3.dylib) ;;
        bin/*:@rpath/libssl.3.dylib) ;;
        *) complain "$rel ($a) loads $l" ;;
      esac
      case "$l" in *"$MAVERICKS_BUILD_ROOT"*) complain "$rel ($a) loads from the build root: $l" ;; esac
    done < "$T/loads"
    case "$rel" in
      lib/libcrypto.3.dylib)
        for l in "$SECURITY" "$COREFOUNDATION"; do grep -qxF "$l" "$T/loads" || complain "$rel ($a) does not load $l"; done ;;
      bin/*) for n in libssl libcrypto; do grep -qx "@rpath/$n.3.dylib" "$T/loads" || complain "$rel ($a) does not load @rpath/$n.3.dylib"; done ;;
      lib/libssl.3.dylib|lib/ossl-modules/legacy.dylib)
        grep -qx '@rpath/libcrypto.3.dylib' "$T/loads" || complain "$rel ($a) does not load @rpath/libcrypto.3.dylib" ;;
    esac
  done
  sh "$SHIPYARD/macho-slices.sh" "$f" > "$T/slices" || fail "macho-slices.sh $rel"
  while read -r a ftype minos sdk; do
    floor="$(shipyard_sdk_floor "$a")" || { complain "$rel has an arch with no floor: $a"; continue; }
    pin="$(shipyard_sdk_pin "$a")" || { complain "$rel has an arch with no SDK pin: $a"; continue; }
    pin_sdk="${pin##* }"; pin_sdk="${pin_sdk#MacOSX}"; pin_sdk="${pin_sdk%.sdk}"
    [ "$minos" = "$floor" ] || complain "$rel ($a, $ftype) records minos $minos, want $floor"
    [ "$sdk" = "$pin_sdk" ] || complain "$rel ($a, $ftype) records SDK $sdk, want $pin_sdk"
  done < "$T/slices"
  "$STRINGS" -a "$f" > "$T/strings" || fail "$STRINGS $rel"
  if grep -qF "$MAVERICKS_BUILD_ROOT" "$T/strings"; then complain "$rel has a string naming $MAVERICKS_BUILD_ROOT"; fi
  # spec: no /usr/local path beyond the declared ones -- OPENSSLDIR, ENGINESDIR and MODULESDIR are
  #       compiled in (and libcrypto finds its own tree at run time, patches/0004: these are what it
  #       falls back to); any other (a pkgsrc or Homebrew path, a stray *DIR) would be read at run time.
  #       The one other is ca-certs' registered bundle, libcrypto's default cert file when the
  #       directory it settled on has no cert.pem, and only libcrypto's.
  CA=/usr/local/mavergreen/ca-certs/etc/openssl/certs/ca-certificates.crt
  { grep -o '/usr/local[^"[:space:]\\]*' "$T/strings" || :; } | LC_ALL=C sort -u > "$T/usrlocal-all"
  awk -v p="/$PFX" -v ca="$CA" -v lc="$rel" '
    { for (i = 1; i <= 3; i++) { d = p "/" (i == 1 ? "etc/ssl" : i == 2 ? "lib/engines-3" : "lib/ossl-modules")
        if ($0 == d || index($0, d "/") == 1) next }
      if ($0 == ca && lc == "lib/libcrypto.3.dylib") next
      print }' "$T/usrlocal-all" > "$T/usrlocal"
  if [ "$rel" = lib/libcrypto.3.dylib ]; then
    for d in etc/ssl lib/engines-3 lib/ossl-modules; do
      grep -qxF "/$PFX/$d" "$T/usrlocal-all" || complain "$rel has no compiled-in /$PFX/$d"
    done
    grep -qxF "$CA" "$T/usrlocal-all" || complain "$rel does not name ca-certs' bundle $CA"
  fi
  while IFS= read -r u; do complain "$rel names $u, outside the declared /$PFX/{etc/ssl,lib/engines-3,lib/ossl-modules}"; done < "$T/usrlocal"
  case " $got " in
    *" arm64 "*)
      python3 "$SHIPYARD/macho-pure-go.py" "$f" > "$T/sig" || fail "macho-pure-go.py $rel"
      while read -r a _cgo _linker _loads _platform _minos sig; do
        [ "$sig" = ok ] || complain "$rel ($a) signature: $sig"
      done < "$T/sig" ;;
  esac
done < "$T/machos"
[ "$bad" -eq 0 ] || exit 1
echo "macho-contract-test: ok ($(wc -l < "$T/machos" | tr -d ' ') Mach-O files)"
