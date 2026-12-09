#!/bin/sh
# platform: host-agnostic
#   usage: sh tests/config-dropin-test.sh [PREFIX]
#          The openssl.cnf drop-in directory (patches/0003-openssl-cnf-mavergreen-dropin.patch).
#          PREFIX is the openssl35 tree (default: the tree build/build.sh merged under
#          $MAVERICKS_BUILD_ROOT, and a skip (77) when there is none). On any host: the tree's
#          etc/ssl/openssl.cnf ends, as its last non-blank line, with
#          `.include /usr/local/mavergreen/etc/openssl35/openssl.cnf.d`. Then, on a host that executes
#          an arch the tree holds (Darwin only; arm64 exactly when hw.optional.arm64 is 1, else x86_64,
#          never by trying; elsewhere it skips, 77), in a disposable copy of the tree's bin, lib and
#          etc with every DYLD_* variable unset and OPENSSL_CONF the copy's openssl.cnf, whose include
#          is rewritten to name a scratch directory (the original's include line is asserted first):
#          with that directory absent the config still loads (`openssl req` exits 0 and takes
#          upstream's countryName_default, AU); with a drop-in there that re-opens
#          [req_distinguished_name] and sets countryName_default, the copy's openssl reads it (the
#          request's country is the drop-in's). Last, tests/fixtures/config-dropin-driver.c, built
#          against the copy with clang22 and run with the directory absent, then holding a drop-in:
#          libcrypto's automatic config load (OPENSSL_init_crypto with OPENSSL_INIT_LOAD_CONFIG)
#          returns 1 with an empty error queue when the directory is
#          absent (the standalone archive has no install step to create it), NCONF_load of the file
#          reads the drop-in's value, and a drop-in that adds the legacy provider makes it available
#          to that load, so the absent case cannot pass by never reading the directory.
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
fail() { echo "FAIL: $1"; exit 1; }
skip() { echo "config-dropin-test: skipped: $1"; exit 77; }
if [ $# -ge 1 ]; then
  [ -d "$1" ] || fail "no openssl35 tree at $1"
  P="$1"
else
  [ -n "${MAVERICKS_BUILD_ROOT:-}" ] || skip "no PREFIX, and MAVERICKS_BUILD_ROOT is unset"
  P="$MAVERICKS_BUILD_ROOT/openssl35/universal/usr/local/mavergreen/openssl35"
  [ -d "$P" ] || skip "no PREFIX, and no merged tree at $P (run build/build.sh)"
fi
P="$(cd "$P" && pwd -P)"
INC='.include /usr/local/mavergreen/etc/openssl35/openssl.cnf.d'
T="$(mktemp -d "${TMPDIR:-/tmp}/config-dropin-test.XXXXXX")"; trap 'rm -rf "$T"' EXIT; T="$(cd "$T" && pwd -P)"

[ -f "$P/etc/ssl/openssl.cnf" ] || fail "$P has no etc/ssl/openssl.cnf"
got="$(awk 'NF { l = $0 } END { print l }' "$P/etc/ssl/openssl.cnf")"
[ "$got" = "$INC" ] || fail "$P/etc/ssl/openssl.cnf ends '$got', not '$INC'"
[ "$(grep -c -x -F "$INC" "$P/etc/ssl/openssl.cnf")" -eq 1 ] || fail "$P/etc/ssl/openssl.cnf names the drop-in directory other than once"
echo "ok: openssl.cnf ends with $INC"

[ "$(uname -s)" = Darwin ] || skip "$(uname -s) executes no Mach-O"
. "$R/build/msc.sh"
. "$SHIPYARD/lib/host-arch.sh"
HA="$(mavergreen_host_arch)" || fail "cannot tell this host's arch"
ENVSH="$(sh "$SHIPYARD/cc-env.sh" --sh --arch x86_64 "$R/components/clang22")" || fail "cc-env.sh gave no environment to read Mach-O with"
eval "$ENVSH"
TREE_ARCHES="$("$LIPO" -archs "$P/bin/openssl")" || fail "$LIPO cannot read $P/bin/openssl"
TREE_ARCHES="$(echo $TREE_ARCHES)"
case " $TREE_ARCHES " in *" $HA "*) ;; *) skip "this $HA host executes none of the tree's arches ($TREE_ARCHES)" ;; esac

for v in $(env | sed -n 's/^\(DYLD_[A-Za-z0-9_]*\)=.*/\1/p'); do unset "$v"; done
C="$T/openssl35"
mkdir -p "$C" || fail "cannot create $C"
for d in bin lib etc; do cp -R "$P/$d" "$C/$d" || fail "cannot copy $P/$d"; done
rm -f "$C/etc/ssl/cert.pem"
D="$T/openssl.cnf.d"
CNF="$C/etc/ssl/openssl.cnf"
grep -q -x -F "$INC" "$CNF" || fail "the copy's openssl.cnf has no '$INC' to point at the scratch directory"
awk -v inc="$INC" -v to=".include $D" '$0 == inc { print to; next } { print }' "$CNF" > "$T/cnf" || fail "cannot rewrite the include"
cat "$T/cnf" > "$CNF" || fail "cannot write $CNF"
grep -q -x -F ".include $D" "$CNF" || fail "the rewritten include is not in $CNF"
OPENSSL_CONF="$CNF"; export OPENSSL_CONF
unset SSL_CERT_FILE SSL_CERT_DIR || :
O="$C/bin/openssl"

country() { # LABEL: the copy's request country; 1 (why on stderr) when it cannot, so callers fail outside $()
  "$O" req -new -batch -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$T/k.pem" -out "$T/r.pem" > "$T/log" 2>&1 \
    || { echo "FAIL: $1: openssl req failed: $(cat "$T/log")" >&2; return 1; }
  "$O" req -in "$T/r.pem" -noout -subject -nameopt multiline > "$T/subj" 2>&1 \
    || { echo "FAIL: $1: openssl req -subject failed: $(cat "$T/subj")" >&2; return 1; }
  sed -n 's/^ *countryName *= *//p' "$T/subj"
}
want_country() {
  got="$(country "$1")" || exit 1
  [ "$got" = "$2" ] || fail "$1: the country is '$got', not $2"
}

[ ! -e "$D" ] || fail "$D exists before the test made it"
want_country "drop-in directory absent" AU
echo "ok: drop-in directory absent: the config loads and upstream's countryName_default (AU) holds"

mkdir "$D" || fail "cannot create $D"
want_country "drop-in directory empty" AU
printf '[req_distinguished_name]\ncountryName_default = ZZ\n' > "$D/10-test.cnf" || fail "cannot write the drop-in"
want_country "drop-in present" ZZ
echo "ok: a drop-in re-opening [req_distinguished_name] changes what openssl reads (AU -> ZZ)"
rm -rf "$D"

# spec: patches/0003-openssl-cnf-mavergreen-dropin.patch -- the standalone archive has no install
#       step, so nothing creates the drop-in directory for it: a program that loads the config through
#       libcrypto (OPENSSL_init_crypto with OPENSSL_INIT_LOAD_CONFIG, which is also the automatic load)
#       must still get success and an empty error queue (conf_mod.c's CONF_modules_load_file_ex sets
#       an error mark and pops it on success).
ENVSH="$(sh "$SHIPYARD/cc-env.sh" --sh --arch "$HA" "$R/components/clang22")" || fail "cc-env.sh gave no $HA environment"
eval "$ENVSH"
"$CC" $CFLAGS -I"$P/include" "$R/tests/fixtures/config-dropin-driver.c" $LDFLAGS -L"$C/lib" -lcrypto -Wl,-rpath,"$C/lib" -o "$T/driver" > "$T/log" 2>&1 \
  || fail "config-dropin-driver.c does not build against the tree: $(cat "$T/log")"
OPENSSL_MODULES="$C/lib/ossl-modules"; export OPENSSL_MODULES
[ -f "$OPENSSL_MODULES/legacy.dylib" ] || fail "the tree has no lib/ossl-modules/legacy.dylib"
run_driver() {
  "$T/driver" "$1" > "$T/out" 2>&1 || { cat "$T/out"; fail "config-dropin-driver $1 failed"; }
  sed 's/^/  /' "$T/out"
}
run_driver absent
mkdir "$D" || fail "cannot create $D"
printf '[req_distinguished_name]\ncountryName_default = ZZ\n[provider_sect]\nlegacy = legacy_sect\n[default_sect]\nactivate = 1\n[legacy_sect]\nactivate = 1\n' \
  > "$D/10-test.cnf" || fail "cannot write the drop-in"
run_driver present
echo "config-dropin-test: ok ($HA, against $P)"
