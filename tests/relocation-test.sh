#!/bin/sh
# platform: host-agnostic
#   usage: sh tests/relocation-test.sh [PREFIX]
#          libcrypto finds its tree from its own location (patches/0004-darwin-relocatable-dirs.patch).
#          PREFIX is the openssl35 tree (default: the tree build/build.sh merged under
#          $MAVERICKS_BUILD_ROOT, and a skip (77) when there is none). On any host: libcrypto still
#          carries, as compiled-in strings, exactly /usr/local/mavergreen/openssl35/etc/ssl,
#          .../lib/ossl-modules and .../lib/engines-3, and no other directory of those kinds. Then,
#          on a host that executes an arch the tree holds (Darwin only; arm64 exactly when
#          hw.optional.arm64 is 1, else x86_64, never by trying; elsewhere it skips, 77), with every
#          DYLD_*, OPENSSL_* and SSL_CERT_* variable unset, in a disposable copy of the tree's bin,
#          lib and etc at a scratch path (and again through a symlink to it):
#            - `openssl version -d -m -e` and tests/fixtures/relocation-driver.c (built with clang22
#              against the copy) report <copy>/etc/ssl, <copy>/lib/ossl-modules and
#              <copy>/lib/engines-3, and the x509 defaults derive from the first;
#            - with no cert.pem in the copy the default cert file is ca-certs' registered bundle, and
#              with one it is the copy's;
#            - the copy's own openssl.cnf is the one read (its req default countryName_default is
#              edited, and `openssl req` takes the edit) and its legacy provider loads from the copy
#              (`-provider legacy`, and the cnf activating it; dyld lists the copy's legacy.dylib),
#              while OPENSSL_MODULES still wins over the derived directory;
#            - the default CT log list is the copy's etc/ssl/ct_log_list.cnf, and a copy unpacked by
#              tar -xzf under umask 022, 002 and 077 finds itself;
#            - when PREFIX is the home prefix, a driver run against it reports the compiled-in values;
#            - each of these, a copy with one defect, reports the compiled-in directories (all three): a
#              libcrypto in a directory not named lib, an etc/ssl that is group-writable, a lib/ossl-modules
#              that is other-writable, an openssl.cnf that is a symlink, an etc that is a symlink (a
#              tree owned by another user cannot be made without root, so that rule is not tested);
#            - a node-like start (tests/fixtures/sandbox-config-driver.c) succeeds when the copy's
#              openssl.cnf cannot be read (mode 000), and fails when OPENSSL_CONF names that file;
#            - a libcrypto.3.dylib copied alone, or into a tree with etc/ssl but no openssl.cnf,
#              reports the compiled-in directories, and the default cert file is then the
#              compiled-in cert.pem when the host has one, else ca-certs' bundle.
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
fail() { echo "FAIL: $1"; exit 1; }
skip() { echo "relocation-test: skipped: $1"; exit 77; }
if [ $# -ge 1 ]; then
  [ -d "$1" ] || fail "no openssl35 tree at $1"
  P="$1"
else
  [ -n "${MAVERICKS_BUILD_ROOT:-}" ] || skip "no PREFIX, and MAVERICKS_BUILD_ROOT is unset"
  P="$MAVERICKS_BUILD_ROOT/openssl35/universal/usr/local/mavergreen/openssl35"
  [ -d "$P" ] || skip "no PREFIX, and no merged tree at $P (run build/build.sh)"
fi
P="$(cd "$P" && pwd -P)"
HOME_PFX=/usr/local/mavergreen/openssl35
CA=/usr/local/mavergreen/ca-certs/etc/openssl/certs/ca-certificates.crt
T="$(mktemp -d "${TMPDIR:-/tmp}/relocation-test.XXXXXX")"; trap 'rm -rf "$T"' EXIT; T="$(cd "$T" && pwd -P)"

[ -f "$P/lib/libcrypto.3.dylib" ] || fail "$P has no lib/libcrypto.3.dylib"
# spec: patches/0004-darwin-relocatable-dirs.patch -- the compiled-in directories are bare strings in
#       libcrypto (OPENSSLDIR, MODULESDIR, ENGINESDIR).
LC_ALL=C tr -c '[:print:]' '\n' < "$P/lib/libcrypto.3.dylib" > "$T/strings"
for d in etc/ssl lib/ossl-modules lib/engines-3; do
  grep -x -F "$HOME_PFX/$d" "$T/strings" > /dev/null || fail "libcrypto has no compiled-in $HOME_PFX/$d"
  got="$(grep -E "^/.*/${d}\$" "$T/strings" | LC_ALL=C sort -u | xargs)"
  [ "$got" = "$HOME_PFX/$d" ] || fail "libcrypto's compiled-in /$d is '$got', not $HOME_PFX/$d"
done
echo "ok: libcrypto's compiled-in directories are $HOME_PFX/{etc/ssl,lib/ossl-modules,lib/engines-3}"

[ "$(uname -s)" = Darwin ] || skip "$(uname -s) executes no Mach-O"
. "$R/build/msc.sh"
. "$SHIPYARD/lib/host-arch.sh"
HA="$(mavergreen_host_arch)" || fail "cannot tell this host's arch"
ENVSH="$(sh "$SHIPYARD/cc-env.sh" --sh --arch x86_64 "$R/components/clang22")" || fail "cc-env.sh gave no environment to read Mach-O with"
eval "$ENVSH"
TREE_ARCHES="$("$LIPO" -archs "$P/bin/openssl")" || fail "$LIPO cannot read $P/bin/openssl"
TREE_ARCHES="$(echo $TREE_ARCHES)"
case " $TREE_ARCHES " in *" $HA "*) ;; *) skip "this $HA host executes none of the tree's arches ($TREE_ARCHES)" ;; esac
ENVSH="$(sh "$SHIPYARD/cc-env.sh" --sh --arch "$HA" "$R/components/clang22")" || fail "cc-env.sh gave no $HA environment"
eval "$ENVSH"

for v in $(env | sed -n -e 's/^\(DYLD_[A-Za-z0-9_]*\)=.*/\1/p' -e 's/^\(OPENSSL_[A-Za-z0-9_]*\)=.*/\1/p'); do unset "$v"; done
unset SSL_CERT_FILE SSL_CERT_DIR CTLOG_FILE || :

C="$T/copy/openssl35"
mkdir -p "$C" || fail "cannot create $C"
for d in bin lib etc; do cp -R "$P/$d" "$C/$d" || fail "cannot copy $P/$d"; done
rm -f "$C/etc/ssl/cert.pem"
# spec: patches/0004-darwin-relocatable-dirs.patch -- what a user gets from the archive (root:wheel, 755 and
#       644) unpacked by themselves: their own, and writable by no one else. A dev tree built under
#       umask 002 would otherwise fail libcrypto's check.
chmod -R go-w "$C" || fail "cannot chmod $C"
[ -f "$C/etc/ssl/openssl.cnf" ] || fail "the tree has no etc/ssl/openssl.cnf"
[ -f "$C/lib/ossl-modules/legacy.dylib" ] || fail "the tree has no lib/ossl-modules/legacy.dylib"
ln -s "$C" "$T/link" || fail "cannot link $T/link"
O="$C/bin/openssl"

"$CC" $CFLAGS -I"$P/include" "$R/tests/fixtures/relocation-driver.c" $LDFLAGS -L"$C/lib" -lcrypto -Wl,-rpath,"$C/lib" -o "$T/driver" > "$T/log" 2>&1 \
  || fail "relocation-driver.c does not build against the tree: $(cat "$T/log")"
build_driver() { # NAME LIBDIR: the same driver, with another rpath
  "$CC" $CFLAGS -I"$P/include" "$R/tests/fixtures/relocation-driver.c" $LDFLAGS -L"$C/lib" -lcrypto -Wl,-rpath,"$2" -o "$T/$1" > "$T/log" 2>&1 \
    || fail "relocation-driver.c does not build for $1: $(cat "$T/log")"
}
getv() { sed -n "s/^$1=//p" "$T/out"; }
expect() { # LABEL NAME WANT
  got="$(getv "$2")"
  [ "$got" = "$3" ] || fail "$1: $2 is '$got', not '$3'"
}
run_driver() { "$1" > "$T/out" 2>&1 || { cat "$T/out"; fail "$2: the driver failed"; }; }

run_driver "$T/driver" "the copy"
expect "the copy" dir "$C/etc/ssl"
expect "the copy" modules "$C/lib/ossl-modules"
expect "the copy" engines "$C/lib/engines-3"
expect "the copy" version_dir "OPENSSLDIR: \"$C/etc/ssl\""
expect "the copy" version_modules "MODULESDIR: \"$C/lib/ossl-modules\""
expect "the copy" version_engines "ENGINESDIR: \"$C/lib/engines-3\""
expect "the copy" cert_area "$C/etc/ssl"
expect "the copy" cert_dir "$C/etc/ssl/certs"
expect "the copy" private_dir "$C/etc/ssl/private"
expect "the copy, no cert.pem" cert_file "$CA"
echo "ok: the copy at $C reports its own directories through libcrypto, and ca-certs' bundle as the default cert file"
: > "$C/etc/ssl/cert.pem"
run_driver "$T/driver" "the copy with a cert.pem"
expect "the copy with a cert.pem" cert_file "$C/etc/ssl/cert.pem"
rm -f "$C/etc/ssl/cert.pem"
echo "ok: a cert.pem in the copy is the default cert file"
expect "the copy" ctlog 0
printf 'enabled_logs=\n' > "$C/etc/ssl/ct_log_list.cnf"
run_driver "$T/driver" "the copy with a ct_log_list.cnf"
expect "the copy with a ct_log_list.cnf" ctlog 1
rm -f "$C/etc/ssl/ct_log_list.cnf"
echo "ok: the default CT log list is the copy's etc/ssl/ct_log_list.cnf"

# spec: patches/0004-darwin-relocatable-dirs.patch -- a normal `tar -xzf` of the tree by a user, under any
#       umask, still passes libcrypto's ownership and permission checks: the archive's modes are 755
#       and 644, and extracted by a user it is theirs.
tar -czf "$T/tree.tar.gz" -C "$T/copy" openssl35 || fail "cannot tar the copy"
for um in 022 002 077; do
  X="$T/untar-$um"; mkdir "$X" || fail "cannot create $X"
  ( umask "$um"; tar -xzf "$T/tree.tar.gz" -C "$X" ) || fail "cannot extract the tree under umask $um"
  "$X/openssl35/bin/openssl" version -d > "$T/out" 2>&1 || { cat "$T/out"; fail "the extracted copy's openssl version -d failed"; }
  [ "$(cat "$T/out")" = "OPENSSLDIR: \"$X/openssl35/etc/ssl\"" ] || fail "a tar -xzf under umask $um is not found as its own tree: $(cat "$T/out")"
done
echo "ok: the tree unpacked by tar -xzf (umask 022, 002, 077) finds itself"

# spec: patches/0004-darwin-relocatable-dirs.patch -- the tree at its own prefix, when that is the home
#       prefix (CI runs this on the installed pkg): the derived directories are the compiled-in ones.
if [ "$P" = "$HOME_PFX" ]; then
  build_driver driver-home "$P/lib"
  home_only=1
fi

"$O" version -d -m -e > "$T/out" 2>&1 || { cat "$T/out"; fail "the copy's openssl version -d -m -e failed"; }
want="$(printf 'OPENSSLDIR: "%s/etc/ssl"\nENGINESDIR: "%s/lib/engines-3"\nMODULESDIR: "%s/lib/ossl-modules"' "$C" "$C" "$C")"
[ "$(cat "$T/out")" = "$want" ] || fail "openssl version -d -m -e printed: $(cat "$T/out")"
"$T/link/bin/openssl" version -d > "$T/out" 2>&1 || { cat "$T/out"; fail "openssl version -d through a symlink failed"; }
[ "$(cat "$T/out")" = "OPENSSLDIR: \"$C/etc/ssl\"" ] || fail "through a symlink to the copy, openssl version -d printed: $(cat "$T/out")"
echo "ok: openssl version -d -m -e names the copy (also reached through a symlink)"

country() {
  "$O" req -new -batch -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$T/k.pem" -out "$T/r.pem" > "$T/log" 2>&1 \
    || { echo "FAIL: openssl req failed: $(cat "$T/log")" >&2; return 1; }
  "$O" req -in "$T/r.pem" -noout -subject -nameopt multiline > "$T/subj" 2>&1 \
    || { echo "FAIL: openssl req -subject failed: $(cat "$T/subj")" >&2; return 1; }
  sed -n 's/^ *countryName *= *//p' "$T/subj"
}
got="$(country)" || exit 1
[ "$got" = AU ] || fail "the unedited copy's req country is '$got', not upstream's AU"
CNF="$C/etc/ssl/openssl.cnf"
grep -q '^countryName_default[[:space:]]*= AU$' "$CNF" || fail "the copy's openssl.cnf has no 'countryName_default = AU' to edit"
sed 's/^\(countryName_default[[:space:]]*=\) AU$/\1 ZZ/' "$CNF" > "$T/cnf" || fail "cannot edit the copy's cnf"
cat "$T/cnf" > "$CNF" || fail "cannot write $CNF"
got="$(country)" || exit 1
[ "$got" = ZZ ] || fail "with its cnf edited, the copy's req country is '$got', not ZZ: the copy's openssl.cnf is not the one read"
echo "ok: the copy's own openssl.cnf is read (countryName_default AU -> ZZ), with OPENSSL_CONF unset"

"$O" list -providers -provider legacy > "$T/out" 2>&1 || { cat "$T/out"; fail "the copy's openssl list -providers -provider legacy failed"; }
grep -q '^  legacy$' "$T/out" || fail "-provider legacy did not load legacy: $(cat "$T/out")"
DYLD_PRINT_LIBRARIES=1 "$O" list -providers -provider legacy > /dev/null 2> "$T/dyld" || fail "openssl list failed under DYLD_PRINT_LIBRARIES"
grep -F "$C/lib/ossl-modules/legacy.dylib" "$T/dyld" > /dev/null || fail "dyld did not load $C/lib/ossl-modules/legacy.dylib: $(grep legacy "$T/dyld")"
if OPENSSL_MODULES="$T/no-such-dir" "$O" list -providers -provider legacy > "$T/out" 2>&1; then
  fail "with OPENSSL_MODULES at a missing directory, legacy still loaded: the environment no longer wins"
fi
echo "ok: -provider legacy loads $C/lib/ossl-modules/legacy.dylib; OPENSSL_MODULES still wins over it"
printf '[provider_sect]\nlegacy = legacy_sect\n[default_sect]\nactivate = 1\n[legacy_sect]\nactivate = 1\n' >> "$CNF" || fail "cannot extend $CNF"
"$O" list -providers > "$T/out" 2>&1 || { cat "$T/out"; fail "the copy's openssl list -providers failed"; }
grep -q '^  legacy$' "$T/out" || fail "the copy's cnf activates legacy, but list -providers shows: $(cat "$T/out")"
echo "ok: the copy's cnf activating legacy is honoured with no -provider and no environment"

if [ -e "$HOME_PFX/etc/ssl/cert.pem" ]; then COMPILED_FILE="$HOME_PFX/etc/ssl/cert.pem"; else COMPILED_FILE="$CA"; fi
check_compiled() { # LABEL BIN
  run_driver "$2" "$1"
  expect "$1" dir "$HOME_PFX/etc/ssl"
  expect "$1" modules "$HOME_PFX/lib/ossl-modules"
  expect "$1" engines "$HOME_PFX/lib/engines-3"
  expect "$1" version_dir "OPENSSLDIR: \"$HOME_PFX/etc/ssl\""
  expect "$1" version_modules "MODULESDIR: \"$HOME_PFX/lib/ossl-modules\""
  expect "$1" version_engines "ENGINESDIR: \"$HOME_PFX/lib/engines-3\""
  expect "$1" cert_area "$HOME_PFX/etc/ssl"
  expect "$1" cert_dir "$HOME_PFX/etc/ssl/certs"
  expect "$1" private_dir "$HOME_PFX/etc/ssl/private"
  expect "$1" cert_file "$COMPILED_FILE"
}
mkdir "$T/lone" || fail "cannot create $T/lone"
cp "$C/lib/libcrypto.3.dylib" "$T/lone/" || fail "cannot copy libcrypto.3.dylib"
build_driver driver-lone "$T/lone"
DYLD_PRINT_LIBRARIES=1 "$T/driver-lone" 2>&1 > /dev/null | grep -F "$T/lone/libcrypto.3.dylib" > /dev/null || fail "the lone-copy driver did not load $T/lone/libcrypto.3.dylib"
check_compiled "a libcrypto copied alone" "$T/driver-lone"
mkdir -p "$T/half/lib" "$T/half/etc/ssl" || fail "cannot create $T/half"
cp "$C/lib/libcrypto.3.dylib" "$T/half/lib/" || fail "cannot copy libcrypto.3.dylib"
: > "$T/half/etc/ssl/cert.pem"
build_driver driver-half "$T/half/lib"
check_compiled "a libcrypto beside etc/ssl with no openssl.cnf" "$T/driver-half"
echo "ok: a libcrypto alone, or beside an etc/ssl with no openssl.cnf, keeps the compiled-in $HOME_PFX directories (all three together)"
if [ "${home_only:-}" = 1 ]; then
  check_compiled "the tree at its home prefix" "$T/driver-home"
  echo "ok: at $HOME_PFX the derived directories are the compiled-in ones"
fi

# spec: patches/0004-darwin-relocatable-dirs.patch -- a tree ours in shape that libcrypto must not trust
#       leaves all three directories compiled-in. Copying libcrypto next to a planted openssl.cnf,
#       provider or engine must not load them: the checks that pass above fail when the layout is odd,
#       or the tree is writable by others or holds a link. Each case is the copy above with one
#       defect. (A tree owned by neither root nor libcrypto's owner also fails; that needs a second
#       user, so it is not tested here.)
fresh() { # NAME: a pristine copy at $T/NAME/openssl35
  mkdir -p "$T/$1" || fail "cannot create $T/$1"
  tar -xzf "$T/tree.tar.gz" -C "$T/$1" || fail "cannot extract the tree for $1"
}
fresh badname
mv "$T/badname/openssl35/lib" "$T/badname/openssl35/lib2" || fail "cannot rename lib"
build_driver driver-badname "$T/badname/openssl35/lib2"
check_compiled "a libcrypto in a directory not named lib" "$T/driver-badname"
fresh gw
chmod g+w "$T/gw/openssl35/etc/ssl" || fail "cannot chmod"
build_driver driver-gw "$T/gw/openssl35/lib"
check_compiled "a tree whose etc/ssl is group-writable" "$T/driver-gw"
fresh ow
chmod o+w "$T/ow/openssl35/lib/ossl-modules" || fail "cannot chmod"
build_driver driver-ow "$T/ow/openssl35/lib"
check_compiled "a tree whose lib/ossl-modules is other-writable" "$T/driver-ow"
fresh sl
mv "$T/sl/openssl35/etc/ssl/openssl.cnf" "$T/sl/real.cnf" || fail "cannot move openssl.cnf"
ln -s "$T/sl/real.cnf" "$T/sl/openssl35/etc/ssl/openssl.cnf" || fail "cannot link openssl.cnf"
build_driver driver-sl "$T/sl/openssl35/lib"
check_compiled "a tree whose openssl.cnf is a symlink" "$T/driver-sl"
fresh sd
mv "$T/sd/openssl35/etc" "$T/sd/real-etc" || fail "cannot move etc"
ln -s "$T/sd/real-etc" "$T/sd/openssl35/etc" || fail "cannot link etc"
build_driver driver-sd "$T/sd/openssl35/lib"
check_compiled "a tree whose etc is a symlink" "$T/driver-sd"
echo "ok: a libcrypto not in a lib directory, or beside a group- or other-writable directory, or a symlinked openssl.cnf or etc, keeps the compiled-in directories"

# spec: patches/0005-unreadable-default-config-is-missing.patch -- shipyard's ruling (QUEUE 286, sandbox
#       addendum): a default openssl.cnf this process may not read is a missing one, so a sandboxed
#       program starts (the App Sandbox gives EPERM; mode 000 gives EACCES, the same branch); one named
#       by OPENSSL_CONF stays fatal. The copy still relocates: lstat, not a read, decides that.
fresh nr
chmod 000 "$T/nr/openssl35/etc/ssl/openssl.cnf" || fail "cannot chmod openssl.cnf"
build_driver driver-nr "$T/nr/openssl35/lib"
run_driver "$T/driver-nr" "a copy whose openssl.cnf is unreadable"
expect "a copy whose openssl.cnf is unreadable" dir "$T/nr/openssl35/etc/ssl"
SB="$CC $CFLAGS -I$P/include $R/tests/fixtures/sandbox-config-driver.c $LDFLAGS -L$C/lib -lssl -lcrypto"
$SB -Wl,-rpath,"$T/nr/openssl35/lib" -o "$T/sandbox-nr" > "$T/log" 2>&1 \
  || fail "sandbox-config-driver.c does not build: $(cat "$T/log")"
got="$("$T/sandbox-nr" 2> "$T/err")" || :
[ "$got" = started ] || fail "an unreadable default openssl.cnf stopped the start: $got $(cat "$T/err")"
got="$(OPENSSL_CONF="$T/nr/openssl35/etc/ssl/openssl.cnf" "$T/sandbox-nr" 2> /dev/null)" || :
[ "$got" = config-error ] || fail "an unreadable OPENSSL_CONF gave '$got', not config-error"
chmod 644 "$T/nr/openssl35/etc/ssl/openssl.cnf" || fail "cannot chmod openssl.cnf back"
got="$("$T/sandbox-nr" 2> "$T/err")" || :
[ "$got" = started ] || fail "the readable copy did not start: $got $(cat "$T/err")"
echo "ok: an unreadable default openssl.cnf is skipped and the program starts; an unreadable OPENSSL_CONF stays fatal"
echo "relocation-test: ok ($HA, against $P)"
