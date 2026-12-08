#!/bin/sh
# platform: host-agnostic
#   usage: sh tests/package-test.sh
#          Reads what build/package.sh left in $DIST (default dist/ in the repo) through shipyard's
#          pkg_read.sh and tar alone: one openssl35-<v>.pkg and one openssl35-<v>-macos-<arch>.tar.gz.
#          The archive carries no etc/ssl/cert.pem; the pkg's is a symlink to exactly ca-certs'
#          registered bundle. The manifest names product openssl35, group openssl, line 35, requires
#          ca-certs and slim-host bin/*, and its exports-exclude is exactly the one directory entry
#          share/man/man3/ (the pkg carries man3 pages), with no per-page entry. dev.mavergreen.base
#          is the first component and the floor is 10.9.5. Neither form carries a static archive.
#          The pkg installs nothing outside the prefix but the updater and its LaunchAgent. The
#          conformance output package.sh captured ($MAVERICKS_BUILD_ROOT/openssl35/conformance.txt)
#          ends with its "conformance: ok" line. Skips (77) when $DIST is absent.
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
DIST="${DIST:-$R/dist}"
[ -d "$DIST" ] || { echo "package-test: no $DIST (run build/package.sh)"; exit 77; }
. "$R/build/msc.sh"
T="$(mktemp -d "${TMPDIR:-/tmp}/package-test.XXXXXX")"; trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $1"; exit 1; }
bad=0; failed=0
complain() { echo "FAIL: $1"; bad=1; }
PFX=usr/local/mavergreen/openssl35
CA=/usr/local/mavergreen/ca-certs/etc/openssl/certs/ca-certificates.crt
ID="$(sh "$SHIPYARD/product-name.sh" identifier openssl35)" || fail "openssl35 is not in shipyard's registry"
UPD="$(sh "$SHIPYARD/product-name.sh" updater-app openssl35)" || fail "no updater-app for openssl35"
AGENT="Library/LaunchAgents/$(sh "$SHIPYARD/product-name.sh" agent-label openssl35).plist" || fail "no agent-label for openssl35"

set -- "$DIST"/openssl35-*.pkg
[ $# -eq 1 ] && [ -f "$1" ] || fail "want exactly one openssl35-<v>.pkg in $DIST, found: $*"
PKG=$1
V="${PKG##*/openssl35-}"; V="${V%.pkg}"
set -- "$DIST"/openssl35-"$V"-macos-*.tar.gz
[ $# -eq 1 ] && [ -f "$1" ] || fail "want exactly one openssl35-$V-macos-<arch>.tar.gz in $DIST, found: $*"
ARCHIVE=$1
TOP="openssl35-$V"

sh "$SHIPYARD/pkg_read.sh" expand "$PKG" "$T/x" > /dev/null || fail "pkg_read.sh cannot expand $PKG"
sh "$SHIPYARD/pkg_read.sh" list "$T/x" "$ID" > "$T/list" || fail "pkg_read.sh cannot list $ID in $PKG"
tar -tzf "$ARCHIVE" > "$T/tar" || fail "tar cannot list $ARCHIVE"
sed 's|^\./||; s|/$||' "$T/tar" > "$T/tarpaths"

test_archive_has_no_cert_pem() {
  if grep -qx "$TOP/etc/ssl/cert.pem" "$T/tarpaths"; then complain "the archive carries $TOP/etc/ssl/cert.pem"; fi
  grep -qx "$TOP/etc/ssl/openssl.cnf" "$T/tarpaths" || complain "the archive has no $TOP/etc/ssl/openssl.cnf"
}

test_pkg_cert_pem_is_link() {
  grep -q "^\./$PFX/etc/ssl/cert\.pem	120" "$T/list" || { complain "the pkg's $PFX/etc/ssl/cert.pem is not a symlink"; return 0; }
  sh "$SHIPYARD/pkg_read.sh" payload "$T/x" "$ID" "$T/p" "./$PFX/etc/ssl/cert.pem" > /dev/null \
    || { complain "pkg_read.sh cannot unpack $PFX/etc/ssl/cert.pem"; return 0; }
  [ -L "$T/p/$PFX/etc/ssl/cert.pem" ] || { complain "the unpacked cert.pem is not a symlink"; return 0; }
  got="$(readlink "$T/p/$PFX/etc/ssl/cert.pem")"
  [ "$got" = "$CA" ] || complain "cert.pem points at '$got', not $CA"
}

test_manifest() {
  sh "$SHIPYARD/pkg_read.sh" payload "$T/x" "$ID" "$T/m" "./$PFX/mavergreen.plist" > /dev/null \
    || { complain "pkg_read.sh cannot unpack $PFX/mavergreen.plist"; return 0; }
  M="$T/m/$PFX/mavergreen.plist"
  [ -f "$M" ] || { complain "the pkg has no $PFX/mavergreen.plist"; return 0; }
  for kv in product=openssl35 group=openssl line=35; do
    got="$(sh "$SHIPYARD/pkg_read.sh" plist "$T/x" "${kv%%=*}")" || { complain "no ${kv%%=*} in the manifest"; continue; }
    [ "$got" = "${kv#*=}" ] || complain "manifest ${kv%%=*} is '$got', not '${kv#*=}'"
  done
  arr() {
    awk -v k="$1" '
      $0 ~ "<key>" k "</key>" { on = 1; next }
      on && /<\/array>/ { exit }
      on && /<string>/ { s = $0; sub(/.*<string>/, "", s); sub(/<\/string>.*/, "", s); print s }' "$M"
  }
  [ "$(arr requires | xargs)" = ca-certs ] || complain "manifest requires is '$(arr requires | xargs)', not ca-certs"
  [ "$(arr slim-host | xargs)" = 'bin/*' ] || complain "manifest slim-host is '$(arr slim-host | xargs)', not bin/*"
  arr exports-exclude | LC_ALL=C sort > "$T/excl"
  sed -n "s|^\./$PFX/\(share/man/man3/[^	]*\)	.*|\1|p" "$T/list" | LC_ALL=C sort > "$T/man3"
  [ -s "$T/man3" ] || complain "the pkg carries no share/man/man3 page"
  [ -n "$(sed -n "s|^\./$PFX/\(share/man/man1/[^	]*\)	.*|\1|p" "$T/list")" ] || complain "the pkg carries no share/man/man1 page"
  [ "$(cat "$T/excl")" = share/man/man3/ ] \
    || complain "manifest exports-exclude has $(wc -l < "$T/excl" | xargs) entries, e.g. '$(head -3 "$T/excl" | xargs)', not exactly share/man/man3/"
}

test_base_first_and_floor() {
  [ -f "$T/x/Distribution" ] || { complain "the pkg has no Distribution"; return 0; }
  order="$(awk '/<choices-outline>/ { on = 1 } /<\/choices-outline>/ { on = 0 }
    on && /<line choice="/ { s = $0; sub(/.*choice="/, "", s); sub(/".*/, "", s); if (s != "default") print s }' "$T/x/Distribution" | xargs)"
  [ "$order" = "dev.mavergreen.base $ID" ] || complain "the Distribution's components are '$order', not dev.mavergreen.base then $ID"
  sh "$SHIPYARD/pkg_read.sh" facts "$T/x" > "$T/facts" || { complain "pkg_read.sh facts failed"; return 0; }
  grep -qx 'distribution os-version-min 10.9.5' "$T/facts" || complain "the floor is not 10.9.5: $(grep os-version "$T/facts" | xargs)"
  grep -q '^component dev\.mavergreen\.base ' "$T/facts" || complain "no dev.mavergreen.base component"
}

test_no_static() {
  if grep -q '\.a	' "$T/list"; then complain "the pkg carries a static archive: $(grep '\.a	' "$T/list" | head -1)"; fi
  if grep -q '\.a$' "$T/tarpaths"; then complain "the archive carries a static archive: $(grep '\.a$' "$T/tarpaths" | head -1)"; fi
}

test_no_path_outside_prefix() {
  cut -f1 "$T/list" | sed 's|^\./||' > "$T/paths"
  out="$(awk -v p="$PFX" -v u="$UPD" -v a="$AGENT" '
    $0 == "." || $0 == "" { next }
    $0 == p || index($0, p "/") == 1 { next }
    $0 == u || index($0, u "/") == 1 || $0 == a { next }
    index(p, $0 "/") == 1 || index(u, $0 "/") == 1 || index(a, $0 "/") == 1 { next }
    { print }' "$T/paths" | head -3)"
  [ -z "$out" ] || complain "the pkg installs outside $PFX and the updater: $(echo $out)"
  grep -qx "$UPD" "$T/paths" || complain "the pkg carries no $UPD"
  grep -qx "$AGENT" "$T/paths" || complain "the pkg carries no $AGENT"
}

test_conformance_ok() {
  C="${MAVERICKS_BUILD_ROOT:-}/openssl35/conformance.txt"
  [ -n "${MAVERICKS_BUILD_ROOT:-}" ] && [ -f "$C" ] || { complain "no captured conformance output at $C"; return 0; }
  last="$(awk 'NF { l = $0 } END { print l }' "$C")"
  case "$last" in
    "conformance: ok"*) ;;
    *) complain "conformance did not end ok: $last" ;;
  esac
}

for t in test_archive_has_no_cert_pem test_pkg_cert_pem_is_link test_manifest test_base_first_and_floor \
  test_no_static test_no_path_outside_prefix test_conformance_ok; do
  bad=0
  "$t"
  if [ "$bad" -eq 0 ]; then echo "ok: $t"; else echo "not ok: $t"; failed=1; fi
done
[ "$failed" -eq 0 ] || exit 1
echo "package-test: ok ($V)"
