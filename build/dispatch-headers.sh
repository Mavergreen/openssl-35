#!/bin/sh
# platform: host-agnostic
#   usage: [BUILT_ARCHES="ARCH..."] sh build/dispatch-headers.sh ROOT ARCH HEADER...
#          In ROOT, the install root of ARCH's slice, renames each HEADER (a path relative to ROOT,
#          ending .h) to <name>-ARCH.h beside it and writes at HEADER a dispatcher generated from
#          BUILT_ARCHES (default: ARCHES; the arches of the tree being assembled, each in ARCHES) and
#          the arch table (build/arches.sh), so the same for every slice: under each table arch's
#          preprocessor test, an arch in BUILT_ARCHES includes its own "<name>-<arch>.h" and any other
#          is an #error naming it; a target the table does not know is an #error too. Every HEADER
#          is checked before any is touched. Exit 2 on a usage error, an ARCH not in BUILT_ARCHES, or
#          a BUILT_ARCHES arch not in ARCHES; 1 when a BUILT_ARCHES arch has no preprocessor test in
#          the table, or a HEADER is missing, is not a .h, or already has its <name>-ARCH.h.
set -eu
SELF="$(cd "$(dirname "$0")" && pwd)"
usage() { echo "usage: dispatch-headers.sh ROOT ARCH HEADER..." >&2; exit 2; }
die() { echo "dispatch-headers.sh: $*" >&2; exit 1; }
[ $# -ge 3 ] || usage
ROOT=$1; ARCH=$2; shift 2
. "$SELF/arches.sh"
BUILT="${BUILT_ARCHES:-$ARCHES}"
for a in $BUILT; do
  case " $ARCHES " in
    *" $a "*) ;;
    *) echo "dispatch-headers.sh: BUILT_ARCHES names '$a', which is not in ARCHES ($ARCHES)" >&2; exit 2 ;;
  esac
done
case " $BUILT " in
  *" $ARCH "*) ;;
  *) echo "dispatch-headers.sh: '$ARCH' is not one of the arches built ($BUILT)" >&2; exit 2 ;;
esac
[ -d "$ROOT" ] || die "no install root $ROOT"
for a in $BUILT; do
  arch_guard "$a" > /dev/null || die "no preprocessor test for arch '$a' in build/arches.sh, so a header that differs for it cannot be dispatched"
done
TABLE="$(table_arches)" || die "cannot read the arch table in build/arches.sh"

for h in "$@"; do
  case "$h" in
    /*|*/../*|../*) die "$h is not a path inside the install root" ;;
    *.h) ;;
    *) die "$h is not a .h header" ;;
  esac
  [ -f "$ROOT/$h" ] && [ ! -L "$ROOT/$h" ] || die "no header $h in $ROOT"
  [ ! -e "$ROOT/${h%.h}-$ARCH.h" ] || die "$ROOT already has ${h%.h}-$ARCH.h"
done

dispatcher() {
  _name="$(basename "$1" .h)"
  _kw=if
  for _a in $TABLE; do
    _g="$(arch_guard "$_a")" || die "no preprocessor test for arch '$_a'"
    printf '#%s %s\n' "$_kw" "$_g"
    _kw=elif
    case " $BUILT " in
      *" $_a "*) printf '#include "%s-%s.h"\n' "$_name" "$_a" ;;
      *) printf '#error "openssl35 carries %s.h for %s only, not %s"\n' "$_name" "$BUILT" "$_a" ;;
    esac
  done
  printf '#else\n#error "openssl35 carries %s.h for %s only, and this target is none of them"\n#endif\n' "$_name" "$BUILT"
}

for h in "$@"; do
  dispatcher "$h" > "$ROOT/$h.dispatch" || die "cannot write the dispatcher for $h"
  mv "$ROOT/$h" "$ROOT/${h%.h}-$ARCH.h" || die "cannot rename $h"
  mv "$ROOT/$h.dispatch" "$ROOT/$h" || die "cannot put the dispatcher at $h"
done
