#!/bin/sh
# platform: host-agnostic
#   usage: sh tests/package-dist-test.sh
#          build/package.sh clears $DIST before it writes a release there, and DIST is a generic name a
#          caller's environment may already hold, so the clearing must never take what package.sh did not
#          write. Against a stand-in merged tree and stamp, with shipyard's resolve-version.sh stubbed to
#          fail so package.sh stops at its first step after the clearing:
#            a DIST that does not exist is made;
#            a DIST holding only openssl35-*, build-info-*, RELEASE_NOTES.md and openssl35.xml files is
#            emptied;
#            a DIST holding anything else (another file, a hidden file, a directory, even one named
#            openssl35-*), or a DIST that is a file, is refused before anything is removed, naming
#            what it holds.
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/build/msc.sh"
T="$(mktemp -d "${TMPDIR:-/tmp}/package-dist-test.XXXXXX")"; trap 'rm -rf "$T"' EXIT; T="$(cd "$T" && pwd)"
fail() { echo "FAIL: $1"; exit 1; }

mkdir -p "$T/mbr/openssl35/universal/usr/local/mavergreen/openssl35" "$T/stub"
printf 'arches x86_64\nmode mavericks\n' > "$T/mbr/openssl35/built-arches"
for f in "$SHIPYARD"/*; do ln -s "$f" "$T/stub/${f##*/}"; done
rm -f "$T/stub/resolve-version.sh"
printf '#!/bin/sh\nexit 1\n' > "$T/stub/resolve-version.sh"
run() { DIST="$1" MAVERICKS_BUILD_ROOT="$T/mbr" SHIPYARD_SCRIPTS="$T/stub" sh "$R/build/package.sh" > "$T/out" 2> "$T/err"; }
release_files() {
  mkdir -p "$1"
  u="$(cat "$R/UPSTREAM_VERSION")"
  for f in "openssl35-$u-mavericks.1.pkg" "openssl35-$u-mavericks.1-macos-universal.tar.gz" \
    build-info-openssl35.txt RELEASE_NOTES.md openssl35.xml; do echo old > "$1/$f"; done
}
stopped_after_clearing() {
  if run "$1"; then fail "package.sh succeeded against a stubbed shipyard"; fi
  grep -q 'resolve-version.sh gave no version' "$T/err" || { cat "$T/err"; fail "package.sh stopped before it reached resolve-version.sh"; }
}
refused() {
  if run "$1"; then fail "package.sh succeeded against a stubbed shipyard"; fi
  grep -q "refusing to clear $1" "$T/err" || { cat "$T/err"; fail "package.sh did not refuse $1"; }
  if grep -q 'resolve-version.sh gave no version' "$T/err"; then fail "package.sh went on past refusing $1"; fi
}

test_missing_dist_is_made() {
  stopped_after_clearing "$T/new"
  [ -d "$T/new" ] || fail "package.sh did not make a missing DIST"
}

test_own_files_are_cleared() {
  release_files "$T/own"
  stopped_after_clearing "$T/own"
  [ -d "$T/own" ] || fail "package.sh removed DIST itself"
  [ -z "$(ls -A "$T/own")" ] || fail "package.sh left $(ls -A "$T/own" | xargs) in DIST"
}

test_foreign_file_is_refused() {
  release_files "$T/foreign"; echo keep > "$T/foreign/precious.txt"
  refused "$T/foreign"
  grep -q precious.txt "$T/err" || fail "the refusal does not name precious.txt"
  [ "$(cat "$T/foreign/precious.txt")" = keep ] || fail "precious.txt was touched"
  [ -f "$T/foreign/RELEASE_NOTES.md" ] || fail "package.sh removed its own files before refusing"
}

test_hidden_file_is_refused() {
  release_files "$T/hidden"; echo keep > "$T/hidden/.precious"
  refused "$T/hidden"
  [ -f "$T/hidden/.precious" ] || fail ".precious was removed"
}

test_directory_is_refused() {
  release_files "$T/dir"; mkdir -p "$T/dir/openssl35-tree/keep"; echo keep > "$T/dir/openssl35-tree/keep/f"
  refused "$T/dir"
  [ -f "$T/dir/openssl35-tree/keep/f" ] || fail "a directory in DIST was removed"
}

test_file_dist_is_refused() {
  echo keep > "$T/afile"
  refused "$T/afile"
  [ "$(cat "$T/afile")" = keep ] || fail "a DIST that is a file was touched"
}

for t in test_missing_dist_is_made test_own_files_are_cleared test_foreign_file_is_refused \
  test_hidden_file_is_refused test_directory_is_refused test_file_dist_is_refused; do
  "$t"
  echo "ok: $t"
done
echo "package-dist-test: ok"
