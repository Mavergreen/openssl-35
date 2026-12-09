#!/bin/sh
# platform: host-agnostic
#   usage: sh build/fetch-source.sh ARCH
#          Prints the absolute path of a freshly extracted, verified OpenSSL source tree under
#          $MAVERICKS_BUILD_ROOT/openssl35/src-ARCH, one per slice: a slice's build tree is packed
#          with its own source, which no other slice's extract or patch touches. Reads only
#          UPSTREAM_VERSION. The tarball is checked
#          against upstream's own openssl-<v>.tar.gz.sha256 release asset, fetched afresh every run;
#          an absent asset is a failure, never a skip. OPENSSL_RELEASES replaces
#          https://github.com/openssl/openssl/releases/download (tests use file://).
set -eu
SELF="$(cd "$(dirname "$0")" && pwd)"
[ $# -eq 1 ] && [ -n "$1" ] || { echo "usage: fetch-source.sh ARCH" >&2; exit 2; }
case "$1" in */*|.*) echo "fetch-source.sh: '$1' is not an arch" >&2; exit 2 ;; esac
ARCH=$1
. "$SELF/lib.sh"
. "$SHIPYARD/mavericks_fetch.sh"

: "${MAVERICKS_BUILD_ROOT:?fetch-source.sh: MAVERICKS_BUILD_ROOT must name a build root outside the repo}"
V="$(upstream_version)"
name="openssl-$V.tar.gz"
base="${OPENSSL_RELEASES:-https://github.com/openssl/openssl/releases/download}/openssl-$V"
work="$MAVERICKS_BUILD_ROOT/openssl35"
cache="$work/cache"
src="$work/src-$ARCH"
mkdir -p "$cache"

sumfile="$(mktemp "$cache/.$name.sha256.XXXXXX")"
trap 'rm -f "$sumfile"' EXIT
shipyard_curl --quiet "$base/$name.sha256" "$sumfile" \
  || { echo "fetch-source.sh: cannot fetch upstream's $name.sha256 ($base/$name.sha256): ${shipyard_curl_why:-failed}; refusing to trust an unverified tarball" >&2; exit 1; }
sum="$(awk 'NR==1 {print $1}' "$sumfile")"
case "$sum" in
  *[!0-9a-fA-F]*|'') echo "fetch-source.sh: $name.sha256 does not start with a SHA-256" >&2; exit 1 ;;
esac
[ "${#sum}" -eq 64 ] || { echo "fetch-source.sh: $name.sha256 does not start with a SHA-256" >&2; exit 1; }
sum="$(printf '%s' "$sum" | tr 'A-F' 'a-f')"

# spec: INGREDIENTS.md "How each ingredient is verified" -- upstream's checksum, fetched afresh, is
#       authoritative: never trust a cached tarball under a different one
rm -f "$cache/$name"
shipyard_fetch_verified "$base/$name" "$sum" "$cache" "$name" \
  || { echo "fetch-source.sh: $name failed verification or download: ${shipyard_fetch_why:-see above}" >&2; exit 1; }

rm -rf "$src"
mkdir -p "$src"
tar xf "$cache/$name" -C "$src" || { rm -rf "$src"; echo "fetch-source.sh: cannot extract $name" >&2; exit 1; }
[ -d "$src/openssl-$V" ] || { rm -rf "$src"; echo "fetch-source.sh: $name holds no openssl-$V/" >&2; exit 1; }
printf '%s\n' "$src/openssl-$V"
