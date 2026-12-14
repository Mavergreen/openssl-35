#!/bin/sh
# platform: host-agnostic
#   usage: sh tests/package-test.sh
#          Reads what build/package.sh left in $DIST (default dist/ in the repo) through shipyard's
#          pkg_read.sh and tar alone: one openssl35-<v>.pkg and one openssl35-<v>-macos-<arch>.tar.gz.
#          Neither holds two paths that differ only by case. The archive carries no etc/ssl/cert.pem; the pkg's is a relative symlink that, from
#          $PFX/etc/ssl, names exactly ca-certs' registered bundle. The manifest names product openssl35, group openssl, line 35, requires
#          ca-certs and slim-host bin/*, and its exports-exclude is exactly the one directory entry
#          share/man/man3/ (the pkg carries man3 pages), with no per-page entry. dev.mavergreen.base
#          is the first component and the floor is 10.9.5. Neither form carries a static archive.
#          The helper dev.mavergreen.base carries, run with --root on a scratch copy of both payloads,
#          links openssl35's bin/openssl-35 and man1 pages into the farm and no man3 page (on Linux it
#          reads the manifest with stevedore: STEVEDORE, else fetch_stevedore.sh's).
#          The archive's and the pkg's etc/ssl/openssl.cnf both end, as their last non-blank line, with
#          the family drop-in include (.include /usr/local/mavergreen/etc/openssl35/openssl.cnf.d).
#          The pkg's postinstall, run on a scratch copy of both payloads as the target volume, creates
#          that directory (mode 755) when absent, and run again over a directory holding a user's file
#          leaves the file and the directory as they were.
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
# spec: shipyard ruling 2026-12-14 (inter-product --pkg-only links are relative) -- from openssl35/etc/ssl to
#       ca-certs' registered bundle, /usr/local/mavergreen/ca-certs/etc/openssl/certs/ca-certificates.crt.
CA_REL=../../../ca-certs/etc/openssl/certs/ca-certificates.crt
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

# spec: cmake's report 2026-12-14 -- upstream installs man3 links that differ only by case
#       (OPENSSL_VERSION_MAJOR.3ossl and OPENSSL_version_major.3ossl); on a case-insensitive volume, the
#       default on macOS, the second collides with the first, and product-tar.py refuses the archive.
test_no_case_only_duplicates() {
  d="$(LC_ALL=C tr '[:upper:]' '[:lower:]' < "$T/tarpaths" | LC_ALL=C sort | uniq -d)"
  [ -z "$d" ] || complain "the archive holds paths that differ only by case: $(echo $d | cut -c1-200)"
  d="$(cut -f1 "$T/list" | LC_ALL=C tr '[:upper:]' '[:lower:]' | LC_ALL=C sort | uniq -d)"
  [ -z "$d" ] || complain "the pkg holds paths that differ only by case: $(echo $d | cut -c1-200)"
}

test_pkg_cert_pem_is_link() {
  grep -q "^\./$PFX/etc/ssl/cert\.pem	120" "$T/list" || { complain "the pkg's $PFX/etc/ssl/cert.pem is not a symlink"; return 0; }
  sh "$SHIPYARD/pkg_read.sh" payload "$T/x" "$ID" "$T/p" "./$PFX/etc/ssl/cert.pem" > /dev/null \
    || { complain "pkg_read.sh cannot unpack $PFX/etc/ssl/cert.pem"; return 0; }
  [ -L "$T/p/$PFX/etc/ssl/cert.pem" ] || { complain "the unpacked cert.pem is not a symlink"; return 0; }
  got="$(readlink "$T/p/$PFX/etc/ssl/cert.pem")"
  [ "$got" = "$CA_REL" ] || complain "cert.pem points at '$got', not $CA_REL"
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

# spec: build/package.sh --exclude share/man/man3/ -- the entry keeps man3 out of the farm only in a
#       helper that reads a trailing / as a whole directory; an older one reads it as one literal path
#       and links every page, minutes per install on 10.9, while the manifest still reads the same. So
#       the pkg's own helper links the pkg's own payload.
test_farm_leaves_out_man3() {
  F="$T/farm"
  sh "$SHIPYARD/pkg_read.sh" payload "$T/x" dev.mavergreen.base "$F" > /dev/null \
    || { complain "pkg_read.sh cannot unpack dev.mavergreen.base"; return 0; }
  set -- "$F"/usr/local/mavergreen/.base/*/mavergreen
  [ $# -eq 1 ] && [ -f "$1" ] || { complain "dev.mavergreen.base carries no one helper: $*"; return 0; }
  H=$1
  sh "$SHIPYARD/pkg_read.sh" payload "$T/x" "$ID" "$F" > /dev/null || { complain "pkg_read.sh cannot unpack $ID"; return 0; }
  # platform: the helper reads manifests with PlistBuddy where there is one, else with stevedore,
  #           which off macOS it can find only through STEVEDORE.
  if [ ! -x /usr/libexec/PlistBuddy ] && [ -z "${STEVEDORE:-}" ]; then
    STEVEDORE="$(sh "$SHIPYARD/fetch_stevedore.sh")" || { complain "fetch_stevedore.sh gave no stevedore"; return 0; }
    export STEVEDORE
  fi
  sh "$H" --root "$F" link openssl35 > "$T/link.out" 2>&1 \
    || { complain "the pkg's helper cannot link openssl35: $(head -3 "$T/link.out" | xargs)"; return 0; }
  FM="$F/usr/local/mavergreen"
  n3="$(find "$FM/share/man/man3" -type l 2> /dev/null | wc -l | xargs)"
  [ "$n3" -eq 0 ] || complain "the pkg's helper linked $n3 man3 pages into the farm, e.g. $(find "$FM/share/man/man3" -type l | head -1)"
  [ -L "$FM/bin/openssl-35" ] || complain "the pkg's helper linked no bin/openssl-35"
  [ -n "$(find "$FM/share/man/man1" -type l 2> /dev/null | head -1)" ] || complain "the pkg's helper linked no man1 page"
}

INC='.include /usr/local/mavergreen/etc/openssl35/openssl.cnf.d'
last_line() { awk 'NF { l = $0 } END { print l }' "$1"; }

# spec: patches/0003-openssl-cnf-mavergreen-dropin.patch -- the file is ours and replaced on every
#       update; the user's settings are the drop-in directory's, read after it.
test_cnf_ends_with_include() {
  m="$(grep -x "\(\./\)\{0,1\}$TOP/etc/ssl/openssl\.cnf" "$T/tar" | head -1)"
  [ -n "$m" ] || { complain "the archive has no $TOP/etc/ssl/openssl.cnf"; return 0; }
  tar -xzOf "$ARCHIVE" "$m" > "$T/ar.cnf" || { complain "tar cannot read $m"; return 0; }
  [ "$(last_line "$T/ar.cnf")" = "$INC" ] || complain "the archive's openssl.cnf ends '$(last_line "$T/ar.cnf")', not '$INC'"
  sh "$SHIPYARD/pkg_read.sh" payload "$T/x" "$ID" "$T/c" "./$PFX/etc/ssl/openssl.cnf" > /dev/null \
    || { complain "pkg_read.sh cannot unpack $PFX/etc/ssl/openssl.cnf"; return 0; }
  [ "$(last_line "$T/c/$PFX/etc/ssl/openssl.cnf")" = "$INC" ] \
    || complain "the pkg's openssl.cnf ends '$(last_line "$T/c/$PFX/etc/ssl/openssl.cnf")', not '$INC'"
}

# spec: build/postinstall-hook.sh -- the postinstall is run as Installer runs it, with the scratch
#       volume as $3; on a volume other than / it loads no agent and does not slim.
test_postinstall_makes_dropin() {
  Z="$T/vol"
  sh "$SHIPYARD/pkg_read.sh" payload "$T/x" dev.mavergreen.base "$Z" > /dev/null || { complain "pkg_read.sh cannot unpack dev.mavergreen.base"; return 0; }
  sh "$SHIPYARD/pkg_read.sh" payload "$T/x" "$ID" "$Z" > /dev/null || { complain "pkg_read.sh cannot unpack $ID"; return 0; }
  post=""
  for pi in "$T"/x/PackageInfo "$T"/x/*/PackageInfo; do
    [ -f "$pi" ] && grep -q "identifier=.$ID[\"']" "$pi" && [ -f "${pi%/PackageInfo}/Scripts/postinstall" ] \
      && post="${pi%/PackageInfo}/Scripts/postinstall"
  done
  [ -n "$post" ] || { complain "the pkg has no openssl35 postinstall"; return 0; }
  if [ ! -x /usr/libexec/PlistBuddy ] && [ -z "${STEVEDORE:-}" ]; then
    STEVEDORE="$(sh "$SHIPYARD/fetch_stevedore.sh")" || { complain "fetch_stevedore.sh gave no stevedore"; return 0; }
    export STEVEDORE
  fi
  D="$Z/usr/local/mavergreen/etc/openssl35/openssl.cnf.d"
  [ ! -e "$D" ] || { complain "the payloads already carry $D"; return 0; }
  sh "$post" "$PKG" "$Z" "$Z" > "$T/post1.out" 2>&1 || { complain "the postinstall failed: $(head -3 "$T/post1.out" | xargs)"; return 0; }
  [ -d "$D" ] || { complain "the postinstall left no $D"; return 0; }
  [ ! -L "$D" ] || complain "$D is a link"
  mode="$(ls -ld "$D" | cut -c1-10)"
  [ "$mode" = drwxr-xr-x ] || complain "$D is $mode, not drwxr-xr-x"
  printf '[openssl_init]\n# the user'"'"'s\n' > "$D/10-mine.cnf"
  cp -p "$D/10-mine.cnf" "$T/mine.before"
  sh "$post" "$PKG" "$Z" "$Z/" > "$T/post2.out" 2>&1 || { complain "the postinstall failed on an upgrade: $(head -3 "$T/post2.out" | xargs)"; return 0; }
  cmp -s "$D/10-mine.cnf" "$T/mine.before" || complain "the upgrade changed the user's file in $D"
  [ "$(ls -A "$D" | xargs)" = 10-mine.cnf ] || complain "the upgrade left $D holding: $(ls -A "$D" | xargs)"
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

for t in test_archive_has_no_cert_pem test_no_case_only_duplicates test_pkg_cert_pem_is_link test_manifest test_base_first_and_floor \
  test_no_static test_no_path_outside_prefix test_farm_leaves_out_man3 test_cnf_ends_with_include \
  test_postinstall_makes_dropin test_conformance_ok; do
  bad=0
  "$t"
  if [ "$bad" -eq 0 ]; then echo "ok: $t"; else echo "not ok: $t"; failed=1; fi
done
[ "$failed" -eq 0 ] || exit 1
echo "package-test: ok ($V)"
