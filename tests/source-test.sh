#!/bin/sh
# platform: host-agnostic
#   usage: sh tests/source-test.sh
#          build/fetch-source.sh against a file:// OPENSSL_RELEASES fixture mirroring upstream's
#          release layout: a good checksum extracts, a bad or missing one refuses, a second run
#          extracts afresh, and the version comes from UPSTREAM_VERSION alone.
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d "${TMPDIR:-/tmp}/source-test.XXXXXX")"; trap 'rm -rf "$T"' EXIT; T="$(cd "$T" && pwd)"
fail() { echo "FAIL: $1"; exit 1; }
sha() { if command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1"; else sha256sum "$1"; fi | awk '{print $1}'; }

V=9.8.7
repo="$T/repo"
mkdir -p "$repo/build"
cp "$R/build/fetch-source.sh" "$R/build/msc.sh" "$R/build/lib.sh" "$repo/build/"
echo "$V" > "$repo/UPSTREAM_VERSION"

mkdir -p "$T/pkg/openssl-$V"
echo 'int main(void){return 0;}' > "$T/pkg/openssl-$V/x.c"
rel="$T/rel/openssl/openssl/releases/download/openssl-$V"
mkdir -p "$rel"
(cd "$T/pkg" && tar -cf - "openssl-$V") | gzip -n > "$rel/openssl-$V.tar.gz"
good="$(sha "$rel/openssl-$V.tar.gz")"

run() { OPENSSL_RELEASES="file://$T/rel/openssl/openssl/releases/download" \
  MAVERICKS_BUILD_ROOT="$T/mbr" sh "$repo/build/fetch-source.sh" "${1:-x86_64}"; }
src="$T/mbr/openssl35/src-x86_64"

test_good_checksum_extracts() {
  printf '%s  openssl-%s.tar.gz\n' "$good" "$V" > "$rel/openssl-$V.tar.gz.sha256"
  out="$(run 2>"$T/err")" || { cat "$T/err"; fail "a tarball with a matching .sha256 was refused"; }
  [ "$out" = "$src/openssl-$V" ] || fail "printed '$out', want $src/openssl-$V"
  [ -f "$out/x.c" ] || fail "$out holds no x.c: the tarball was not extracted"
}

test_bad_checksum_refuses() {
  rm -rf "$T/mbr"
  printf '%s  openssl-%s.tar.gz\n' "$(printf 0 | awk '{while(length(s)<64)s=s "0"; print s}')" "$V" > "$rel/openssl-$V.tar.gz.sha256"
  if run >"$T/out" 2>"$T/err"; then fail "a wrong checksum was accepted"; fi
  [ ! -e "$src" ] || fail "a refused checksum left $src behind"
  [ ! -s "$T/out" ] || fail "a refused checksum still printed a path"
}

test_missing_sha256_refuses() {
  rm -rf "$T/mbr"; rm -f "$rel/openssl-$V.tar.gz.sha256"
  if run >"$T/out" 2>"$T/err"; then fail "a release with no .sha256 asset was accepted"; fi
  grep -q "openssl-$V.tar.gz.sha256" "$T/err" || { cat "$T/err"; fail "the message does not name the missing .sha256 asset"; }
  [ ! -e "$src" ] || fail "a missing .sha256 left $src behind"
}

test_reextracts_fresh() {
  rm -rf "$T/mbr"
  printf '%s\n' "$good" > "$rel/openssl-$V.tar.gz.sha256"
  out="$(run 2>"$T/err")" || { cat "$T/err"; fail "a bare-hash .sha256 was refused"; }
  touch "$out/stray"
  out="$(run 2>"$T/err")" || { cat "$T/err"; fail "a second run was refused"; }
  [ ! -e "$out/stray" ] || fail "a second run kept a file the tarball does not hold"
  [ -f "$out/x.c" ] || fail "the second run did not extract"
}

# spec: release.yml on-target -- the guest runs make test in the x86_64 build tree, packed with its
#       source; were the source shared, the arm64 slice's fresh extract and patch would leave files
#       newer than x86_64's configdata.pm, and make would reconfigure and stop.
test_each_arch_its_own_tree() {
  rm -rf "$T/mbr"
  printf '%s\n' "$good" > "$rel/openssl-$V.tar.gz.sha256"
  a="$(run x86_64 2>"$T/err")" || { cat "$T/err"; fail "the x86_64 extract was refused"; }
  touch "$a/kept"
  b="$(run arm64 2>"$T/err")" || { cat "$T/err"; fail "the arm64 extract was refused"; }
  [ "$b" = "$T/mbr/openssl35/src-arm64/openssl-$V" ] || fail "arm64 printed '$b'"
  [ -e "$a/kept" ] || fail "extracting arm64's source replaced x86_64's"
}

test_arch_required() {
  if MAVERICKS_BUILD_ROOT="$T/mbr" sh "$repo/build/fetch-source.sh" >/dev/null 2>&1; then fail "no ARCH was accepted"; fi
}

test_version_from_file() {
  if grep -Eq '[0-9]+\.[0-9]+\.[0-9]+' "$R/build/fetch-source.sh"; then fail "build/fetch-source.sh holds a version literal"; fi
  grep -q UPSTREAM_VERSION "$R/build/fetch-source.sh" || fail "build/fetch-source.sh does not read UPSTREAM_VERSION"
}

test_good_checksum_extracts
test_bad_checksum_refuses
test_missing_sha256_refuses
test_reextracts_fresh
test_each_arch_its_own_tree
test_arch_required
test_version_from_file
echo "source-test: ok"
