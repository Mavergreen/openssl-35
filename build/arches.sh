#!/bin/sh
# platform: host-agnostic
#   usage: . build/arches.sh
#          Defines ARCHES, the one list of arches this product ships, and the one table of the arches
#          it knows: per arch, its OpenSSL Configure target and the preprocessor test that is true
#          when compiling for it. openssl_target ARCH and arch_guard ARCH print those, and return 1
#          for an arch the table does not know; table_arches prints the table's arches, in order.
#          ARCHES_ON_MAVERICKS is the part of ARCHES a native build on Mavericks makes (clang22
#          there has no AArch64 backend); build_arches MODE prints the arches a build makes in
#          mavericks_mode.sh's MODE, mavericks or modern, and returns 1 for any other.
ARCHES="x86_64 arm64"
ARCHES_ON_MAVERICKS="x86_64"
ARCH_TABLE='i386 darwin-i386-cc defined(__i386__)
x86_64 darwin64-x86_64-cc defined(__x86_64__)
arm64 darwin64-arm64-cc defined(__arm64__) || defined(__aarch64__)'
openssl_target() {
  _at="$(printf '%s\n' "$ARCH_TABLE" | awk -v a="${1:-}" '$1 == a { print $2 }')"
  [ -n "$_at" ] || return 1
  printf '%s\n' "$_at"
}
arch_guard() {
  _at="$(printf '%s\n' "$ARCH_TABLE" | awk -v a="${1:-}" '$1 == a { sub(/^[^ ]+ [^ ]+ /, ""); print }')"
  [ -n "$_at" ] || return 1
  printf '%s\n' "$_at"
}
table_arches() { printf '%s\n' "$ARCH_TABLE" | awk '{ print $1 }'; }
build_arches() {
  case "${1:-}" in
    mavericks) printf '%s\n' "$ARCHES_ON_MAVERICKS" ;;
    modern) printf '%s\n' "$ARCHES" ;;
    *) return 1 ;;
  esac
}
