#!/bin/sh
# platform: host-agnostic
#   usage: . build/arches.sh
#          Defines ARCHES, the one list of arches this product ships, and openssl_target ARCH, which
#          prints the OpenSSL Configure target for ARCH and returns 1 for an arch it does not know.
ARCHES="x86_64 arm64"
openssl_target() {
  case "${1:-}" in
    i386) echo darwin-i386-cc ;;
    x86_64) echo darwin64-x86_64-cc ;;
    arm64) echo darwin64-arm64-cc ;;
    *) return 1 ;;
  esac
}
