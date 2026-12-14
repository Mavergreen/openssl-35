#!/bin/sh
# platform: host-agnostic
#   usage: sh build/package.sh
#          Packages the tree build/build.sh merged at $MAVERICKS_BUILD_ROOT/openssl35/universal, archive
#          first, into $DIST (default dist/ in the repo; emptied on every run, and refused if it holds
#          anything but the files below), at VERSION
#          (resolve-version.sh):
#            openssl35-VERSION-macos-ARCH.tar.gz  the standalone archive (stage_standalone.sh); ARCH is
#                                                 universal for a tree of several arches, else its one
#                                                 arch, as build.sh's stamp, openssl35/built-arches, says
#            openssl35-VERSION.pkg                derived from the archive (stage_pkg_from_archive.sh,
#                                                 --requires ca-certs), plus the pkg-only etc/ssl/cert.pem:
#                                                 a relative link to ca-certs' registered bundle; staged
#                                                 by stage_product.sh (group openssl, line 35, slim-host
#                                                 bin/*, share/man/man3/ kept out of the farm as one dir)
#                                                 with the Sparkle updater build_updater.sh builds for the
#                                                 stamp's arches; build_component_pkg.sh, then
#                                                 set_install_floor.sh (its default floor, the stamp's host
#                                                 arches), whose floor the notes and the feed then state
#                                                 The pkg's postinstall (build/postinstall-hook.sh, via
#                                                 stage_product.sh --postinstall-hook) creates the user-owned
#                                                 /usr/local/mavergreen/etc/openssl35/openssl.cnf.d if absent, which
#                                                 openssl.cnf (patches/0003) includes
#            build-info-openssl35.txt             what the release was built from (build-info.sh)
#            RELEASE_NOTES.md                     release-notes.sh --standalone, then its declared-state
#                                                 marker (release-state-record.sh), before any signing
#            openssl35.xml                        sign_and_appcast.sh's signed feed when SPARKLE_PRIVATE_KEY
#                                                 is set, else stand-in-feeds.sh's unsigned stand-in
#          In the staged tree bin/c_rehash finds its prefix from its own location (FindBin) instead of
#          naming /usr/local/mavergreen/openssl35, so the one script runs from the archive and the pkg
#          alike. Last, artifact-facts.sh's stream is captured and checked for end-of-facts before
#          check-artifact-conformance.sh reads it; the checker's output is kept at
#          $MAVERICKS_BUILD_ROOT/openssl35/conformance.txt, outside $DIST, whose every file is an asset.
#          Mach-O is read with the pinned clang22's llvm tools (fetch_clang22.sh). Logs go to stderr;
#          stdout is $DIST. Exit 1 on failure, 2 on a usage error.
set -eu
SELF="$(cd "$(dirname "$0")" && pwd)"
die() { echo "package.sh: $*" >&2; exit 1; }
[ $# -eq 0 ] || { echo "usage: package.sh" >&2; exit 2; }
: "${MAVERICKS_BUILD_ROOT:?package.sh: MAVERICKS_BUILD_ROOT must name the build root build.sh used}"
. "$SELF/lib.sh"
cd "$MAVERICKS_ROOT"
P=openssl35
PFX=usr/local/mavergreen/$P
NAME="OpenSSL 3.5 for Mavericks"
# spec: shipyard ruling 2026-12-14 (inter-product --pkg-only links are relative) -- ca-certs' registered bundle,
#       /usr/local/mavergreen/ca-certs/etc/openssl/certs/ca-certificates.crt, named from openssl35/etc/ssl.
CA_REL=../../../ca-certs/etc/openssl/certs/ca-certificates.crt
work="$MAVERICKS_BUILD_ROOT/$P"
TREE="$work/universal/$PFX"
STAMP="$work/built-arches"
CONF="$work/conformance.txt"
DIST="${DIST:-$MAVERICKS_ROOT/dist}"
[ -d "$TREE" ] || die "no merged tree at $TREE (run build/build.sh)"
[ -f "$STAMP" ] || die "no $STAMP beside the merged tree: build/build.sh did not finish it"
BUILT="$(awk '$1 == "arches" { $1 = ""; print }' "$STAMP")" || die "cannot read $STAMP"
BUILT="$(echo $BUILT)"
[ -n "$BUILT" ] || die "$STAMP names no arches"
set -- $BUILT
if [ $# -gt 1 ]; then ARCH=universal; else ARCH=$1; fi
HOSTARCH="$(echo $BUILT | tr " " ,)"

# spec: tests/package-dist-test.sh -- DIST is a generic name a caller's environment may already hold,
#       so it is emptied only of files a run of this script writes, and refused if it holds anything else.
own_file() {
  case "$1" in
    openssl35-*|build-info-*|RELEASE_NOTES.md|openssl35.xml) [ -f "$DIST/$1" ] && [ ! -L "$DIST/$1" ] ;;
    *) return 1 ;;
  esac
}
if [ -e "$DIST" ] || [ -L "$DIST" ]; then
  [ -d "$DIST" ] && [ ! -L "$DIST" ] || die "refusing to clear $DIST: it is not a directory"
  entries="$(ls -A "$DIST")" || die "cannot list $DIST"
  foreign=""
  while IFS= read -r f; do
    [ -z "$f" ] || own_file "$f" || foreign="$foreign $f"
  done <<EOF
$entries
EOF
  [ -z "$foreign" ] || die "refusing to clear $DIST: it holds$foreign, which package.sh does not write"
  while IFS= read -r f; do
    [ -z "$f" ] || rm -f "${DIST:?}/${f:?}" || die "cannot clear $DIST/$f"
  done <<EOF
$entries
EOF
fi
rm -f "$CONF" || die "cannot remove $CONF"
mkdir -p "$DIST" || die "cannot create $DIST"
DIST="$(cd "$DIST" && pwd)"

V="$(sh "$SHIPYARD/resolve-version.sh")" || die "resolve-version.sh gave no version"
[ -n "$V" ] || die "resolve-version.sh gave an empty version"
ID="$(sh "$SHIPYARD/product-name.sh" identifier "$P")" || die "$P is not in shipyard's registry"
REPO="$(sh "$SHIPYARD/product-name.sh" repo "$P")" || die "$P names no repo in shipyard's registry"
CL="$(sh "$SHIPYARD/fetch_clang22.sh" "$MAVERICKS_ROOT/components/clang22")" || die "fetch_clang22.sh gave no clang22"
LIPO="$CL/bin/llvm-lipo"; OTOOL="$CL/bin/llvm-otool"; NM="$CL/bin/llvm-nm"; STRINGS="$CL/bin/llvm-strings"
export LIPO OTOOL NM STRINGS

tmp="$(mktemp -d "$work/package.XXXXXX")" || die "cannot create a scratch directory in $work"
trap 'chmod -R u+w "$tmp" 2>/dev/null; rm -rf "$tmp"' EXIT

sa_root="$tmp/standalone"
mkdir -p "$sa_root/${PFX%/*}" || die "cannot create $sa_root"
cp -pR "$TREE" "$sa_root/$PFX" || die "cannot copy $TREE"
# spec: cmake's report 2026-12-14 -- upstream installs man3 links that differ only by case
#       (OPENSSL_VERSION_MAJOR.3ossl beside OPENSSL_version_major.3ossl, each to the same page). A
#       case-insensitive volume, macOS's default, holds one of them, and product-tar.py refuses the
#       archive. Of each set, the name that sorts last in C order stays (the function's spelling); on
#       such a volume it answers to the others' names too.
(cd "$sa_root/$PFX" && find . -print) | LC_ALL=C sort -r \
  | awk '{ k = tolower($0); if (k in seen) print; else seen[k] = 1 }' > "$tmp/casedups" \
  || die "cannot list $sa_root/$PFX"
while IFS= read -r f; do
  rm -f "$sa_root/$PFX/$f" || die "cannot remove $f, a case-only duplicate"
done < "$tmp/casedups"
(cd "$sa_root/$PFX" && find . -type l -print) > "$tmp/links" || die "cannot list links in $sa_root/$PFX"
while IFS= read -r f; do
  [ -e "$sa_root/$PFX/$f" ] || die "$f dangles once case-only duplicates are gone"
done < "$tmp/links"
# spec: SKILL.md "Standalone archive" -- a script in the archive finds its own files from its own
#       location; upstream's c_rehash names its install prefix and OPENSSLDIR as literals. The prefix
#       becomes the script's own tree, and OPENSSLDIR is asked of that tree's openssl, so c_rehash
#       uses whichever directory libcrypto settled on (patches/0004: the tree's own only when it
#       passes libcrypto's ownership checks, else the compiled-in one).
cr="$sa_root/$PFX/bin/c_rehash"
[ -f "$cr" ] || die "the tree has no bin/c_rehash"
[ "$(grep -c -x "my \$dir = \"/$PFX/etc/ssl\";" "$cr")" -eq 1 ] \
  && [ "$(grep -c -x "my \$prefix = \"/$PFX\";" "$cr")" -eq 1 ] \
  || die "bin/c_rehash does not set \$dir and \$prefix to /$PFX as upstream's 3.5 does; look at it again"
CR_HEAD="$(cat << 'EOF'
use FindBin;
my $prefix = "$FindBin::RealBin/..";
my $dir = do {
    open(my $v, "-|", "$prefix/bin/openssl", "version", "-d")
        or die "c_rehash: cannot run $prefix/bin/openssl: $!\n";
    my $out = join("", <$v>);
    close($v);
    $out =~ /^OPENSSLDIR: "(.*)"$/m
        or die "c_rehash: $prefix/bin/openssl version -d named no OPENSSLDIR\n";
    $1;
};
EOF
)"
CR_HEAD="$CR_HEAD" awk -v d="my \$dir = \"/$PFX/etc/ssl\";" -v p="my \$prefix = \"/$PFX\";" '
  $0 == d { print ENVIRON["CR_HEAD"]; next }
  $0 == p { next }
  { print }' "$cr" > "$cr.new" || die "cannot rewrite bin/c_rehash"
mv "$cr.new" "$cr" && chmod 755 "$cr" || die "cannot rewrite bin/c_rehash"
if grep -n "/usr/local/mavergreen" "$cr" >&2; then die "bin/c_rehash still names /usr/local/mavergreen (above)"; fi

ARCHIVE="$DIST/$P-$V-macos-$ARCH.tar.gz"
sh "$SHIPYARD/stage_standalone.sh" "$sa_root" "$P" "$V" "$ARCH" "$ARCHIVE" >&2 \
  || die "stage_standalone.sh refused the tree (above)"

pkg_root="$tmp/pkg"
ln -s "$CA_REL" "$tmp/cert.pem" || die "cannot make the cert.pem link"
sh "$SHIPYARD/stage_pkg_from_archive.sh" --repo "$MAVERICKS_ROOT" --requires ca-certs \
  --pkg-only "$tmp/cert.pem=etc/ssl/cert.pem" \
  "$ARCHIVE" "$MAVERICKS_ROOT/packaging/$P.standalone-bundled" "$pkg_root" >&2 \
  || die "stage_pkg_from_archive.sh refused the archive (above)"

set --
for a in $BUILT; do set -- "$@" --arch "$a"; done
APP="$(sh "$SHIPYARD/build_updater.sh" --product "$P" --display-name "$NAME" \
  --confirm-title "OpenSSL updated" --confirm-body "Programs will load the updated OpenSSL libraries the next time they start." \
  --pubkey "$MAVERICKS_ROOT/updater/ed25519_key.pub" --version "$V" \
  --clang22-pin "$MAVERICKS_ROOT/components/clang22" "$@" --generic-icon --out-dir "$tmp/updater")" \
  || die "build_updater.sh failed (above)"
[ -d "$APP" ] || die "build_updater.sh printed '$APP', which is not an app"

set -- "$pkg_root/$PFX"/share/man/man3/*
[ -e "$1" ] || die "the tree has no share/man/man3 page to keep out of the farm"
sh "$SHIPYARD/stage_product.sh" --stage "$pkg_root" --product "$P" --name "$NAME" --group openssl \
  --line 35 --version "$V" --requires ca-certs --slim-host 'bin/*' --exclude share/man/man3/ --updater-app "$APP" \
  --postinstall-hook "$MAVERICKS_ROOT/build/postinstall-hook.sh" --scripts-out "$tmp/scripts" >&2 || die "stage_product.sh failed (above)"

comp="$(sh "$SHIPYARD/build_component_pkg.sh" --root "$pkg_root" --identifier "$ID" --version "$V" \
  --install-location / --scripts "$tmp/scripts" --out "$tmp/$P-component.pkg")" \
  || die "build_component_pkg.sh failed (above)"
PKG="$DIST/$P-$V.pkg"
sh "$SHIPYARD/set_install_floor.sh" --identifier "$ID" --title "$NAME" --component "$comp" \
  --out "$PKG" --require-scripts --host-arch "$HOSTARCH" > /dev/null \
  || die "set_install_floor.sh failed (above)"
pkgfacts="$(sh "$SHIPYARD/pkg_read.sh" facts "$PKG")" || die "pkg_read.sh cannot read $PKG"
FLOOR="$(printf '%s\n' "$pkgfacts" | awk '$1 == "distribution" && $2 == "os-version-min" { print $3 }')"
[ -n "$FLOOR" ] || die "$PKG declares no install floor"

UP="$(upstream_version)" && [ -n "$UP" ] || die "no UPSTREAM_VERSION"
MODE="$(awk '$1 == "mode" { print $2 }' "$STAMP")" && [ -n "$MODE" ] || die "$STAMP names no mode"
CLV="$(tr -d '[:space:]' < "$MAVERICKS_ROOT/components/clang22/version")" && [ -n "$CLV" ] \
  || die "no clang22 version in components/clang22/version"
sh "$SHIPYARD/build-info.sh" "$DIST/build-info-$P.txt" variant="$P" arch="$ARCH" version="$V" \
  upstream="$UP" arches="$HOSTARCH" mode="$MODE" clang22="$CLV" >&2 || die "build-info.sh failed"

NOTES="$DIST/RELEASE_NOTES.md"
sh "$SHIPYARD/release-notes.sh" --tag "$V" --version "$V" --product OpenSSL --line 3.5 --min-os "$FLOOR" \
  --standalone "$ARCHIVE" --out "$NOTES" >&2 || die "release-notes.sh failed (above)"
digest="$(sh "$SHIPYARD/release-state.sh")" || die "release-state.sh gave no digest"
[ -n "$digest" ] || die "release-state.sh gave an empty digest"
sh "$SHIPYARD/release-state-record.sh" --notes-file "$NOTES" --digest "$digest" >&2 \
  || die "release-state-record.sh failed (above)"

if printenv SPARKLE_PRIVATE_KEY | grep -q .; then
  sh "$SHIPYARD/sign_and_appcast.sh" --product "$P" --feed-dir "$DIST" --channel-title "$NAME" \
    --version "$V" --pkg-url "https://github.com/Mavergreen/$REPO/releases/download/$V/${PKG##*/}" \
    --notes-file "$NOTES" --pkg "$PKG" --min-os "$FLOOR" >&2 || die "sign_and_appcast.sh refused (above)"
else
  echo "package.sh: no SPARKLE_PRIVATE_KEY; writing an unsigned stand-in feed, never to be published" >&2
  sh "$SHIPYARD/stand-in-feeds.sh" "$DIST" "$V" >&2 || die "stand-in-feeds.sh failed (above)"
fi
[ -f "$DIST/$P.xml" ] || die "no $DIST/$P.xml"

facts="$(sh "$SHIPYARD/artifact-facts.sh" "$DIST" "$V" "$MAVERICKS_ROOT")" || die "artifact-facts.sh failed (above)"
printf '%s\n' "$facts" | grep -qx end-of-facts || die "artifact-facts.sh's stream has no end-of-facts"
rc=0
printf '%s\n' "$facts" | sh "$SHIPYARD/check-artifact-conformance.sh" > "$CONF" 2>&1 || rc=$?
cat "$CONF" >&2
[ "$rc" -eq 0 ] || die "check-artifact-conformance.sh refused $DIST (above, and in $CONF)"
printf '%s\n' "$DIST"
