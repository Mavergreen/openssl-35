#!/bin/sh
# platform: host-agnostic
#   usage: sh build/fix-install-names.sh ROOT
#          In ROOT, one slice's install root, makes every Mach-O under usr/local/mavergreen/openssl35
#          relocatable: lib/libssl.3.dylib and lib/libcrypto.3.dylib get the IDs @rpath/libssl.3.dylib
#          and @rpath/libcrypto.3.dylib; a load of a library directly in the prefix's lib/ becomes
#          @rpath/<name>; an rpath into the prefix is dropped; a program in bin/ that loads through
#          @rpath gets the rpath @executable_path/../lib, and a module in lib/<dir>/ (ossl-modules,
#          engines-3) @loader_path/..; a run on an already fixed root changes nothing. The editor is
#          clang22's llvm-install-name-tool (INSTALL_NAME_TOOL, else shipyard_mach_tool), which
#          writes an arm64 image's ad-hoc signature afresh. Exit 1 naming each ID, load or rpath that
#          still names the prefix, or a Mach-O loading through @rpath with no rpath rule for its
#          place; 2 on a usage error.
set -eu
SELF="$(cd "$(dirname "$0")" && pwd)"
usage() { echo "usage: fix-install-names.sh ROOT" >&2; exit 2; }
die() { echo "fix-install-names.sh: $*" >&2; exit 1; }
[ $# -eq 1 ] || usage
ROOT=$1
. "$SELF/lib.sh"
. "$SHIPYARD/lib/mach-nm.sh"
OTOOL="$(shipyard_mach_tool otool)"; LIPO="$(shipyard_mach_tool lipo)"
INT="$(shipyard_mach_tool install-name-tool)"
PFX=/usr/local/mavergreen/openssl35
P="$ROOT$PFX"
for l in libcrypto.3.dylib libssl.3.dylib; do [ -f "$P/lib/$l" ] || die "no $PFX/lib/$l in $ROOT"; done
work="$(mktemp -d "${TMPDIR:-/tmp}/fix-install-names.XXXXXX")"; trap 'rm -rf "$work"' EXIT

lcs() {
  "$OTOOL" -l "$1" > "$work/l" || die "$OTOOL -l cannot read $1"
  awk '$1 == "cmd" { c = $2 } ($1 == "name" || $1 == "path") && c != "LC_LOAD_DYLINKER" { print c, $2 }' "$work/l" > "$work/lc" \
    || die "cannot read the load commands of $1"
}

find "$P" -type f > "$work/files" || die "cannot list $P"
: > "$work/machos"
while IFS= read -r f; do
  if "$LIPO" -info "$f" > /dev/null 2>&1; then printf '%s\n' "$f" >> "$work/machos"; fi
done < "$work/files"

bad=0
while IFS= read -r f; do
  rel="${f#"$P"/}"
  set --
  lcs "$f"
  case "$rel" in
    lib/libcrypto.3.dylib|lib/libssl.3.dylib)
      grep -qx "LC_ID_DYLIB @rpath/${rel#lib/}" "$work/lc" || set -- -id "@rpath/${rel#lib/}" ;;
  esac
  rp=""; uses_rpath=""
  while read -r c v; do
    case "$c:$v" in
      LC_ID_DYLIB:*) ;;
      LC_RPATH:"$PFX"/*) set -- "$@" -delete_rpath "$v" ;;
      LC_RPATH:*) rp="$rp $v" ;;
      *:"$PFX"/lib/*)
        n="${v#"$PFX"/lib/}"
        case "$n" in */*) ;; *) set -- "$@" -change "$v" "@rpath/$n"; uses_rpath=1 ;; esac ;;
      *:@rpath/*) uses_rpath=1 ;;
    esac
  done < "$work/lc"
  if [ -n "$uses_rpath" ]; then
    case "$rel" in
      bin/*) want=@executable_path/../lib ;;
      lib/*/*) want=@loader_path/.. ;;
      lib/*) want="" ;;
      *) echo "fix-install-names.sh: $rel loads through @rpath, and there is no rpath rule for its place" >&2
         want=""; bad=1 ;;
    esac
    case " $rp " in *" $want "*) ;; *) [ -z "$want" ] || set -- "$@" -add_rpath "$want" ;; esac
  fi
  if [ $# -gt 0 ]; then
    "$INT" "$@" "$f" || die "$INT $* failed on $rel"
    echo "fix-install-names.sh: $rel: $*" >&2
  fi
done < "$work/machos"

while IFS= read -r f; do
  lcs "$f"
  while read -r c v; do
    case "$v" in "$PFX"/*) echo "fix-install-names.sh: ${f#"$P"/} still names the prefix: $c $v" >&2; bad=1 ;; esac
  done < "$work/lc"
done < "$work/machos"
[ "$bad" -eq 0 ] || exit 1
