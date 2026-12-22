#!/bin/sh
# platform: macOS-only -- it runs the tree's Mach-O, relocated so that libcrypto reads a ca-certs
#   beside it (patches/0002-mavergreen-trust-libcrypto.patch)
#   usage: sh tests/trust-consumer-test.sh [PREFIX [TRUST_CASES]]
#          openssl35 against ca-certs' consumer table (CONSUMER.md, formats `mavergreen-trust 1`, `2` and `3`).
#          PREFIX is the openssl35 tree (the installed /usr/local/mavergreen/openssl35 in CI; empty
#          or absent: the tree build/build.sh merged under $MAVERICKS_BUILD_ROOT, and a skip (77)
#          when there is none). TRUST_CASES is the table (default: the installed
#          /usr/local/mavergreen/ca-certs/share/ca-certs/trust-cases; a skip (77) when it is absent).
#          In a disposable copy of the tree's bin, lib and etc at $W/openssl35, with every DYLD_*,
#          OPENSSL_* and SSL_CERT_* variable unset, libcrypto reads the trust at $W/ca-certs (the
#          relocated tree's sibling), and tests/fixtures/trust-consumer-driver.c (built with clang22
#          against the copy) verifies each case's chain.pem for trust-case.test with
#          $W/ca-certs/var/trust/system/current naming a copy of the case's outputs/ ($STORE, mode
#          000 for unreadable=outputs, which is not run as root). Every case gives its verdict and
#          its expect-stderr, by default and under a verify callback that lets every error pass (as
#          node's does), and at least 17 run. Then its own cases:
#            - SSL_CERT_FILE, or SSL_CERT_DIR, naming 001's anchors adds nothing to 031's store;
#            - a format-2 store reads as format 1 does, and its deny can name 001's leaf by tbs-sha256;
#              that line in a format-1 store is malformed;
#            - an anchor file that is a directory is a broken store; a non-self-signed anchor the
#              caller already loaded with -CAfile still anchors once the defaults load;
#            - -CAfile counts: 001's anchors with 031's store accept, 041's anchors with 041's store
#              are denied, and with 050's broken store nothing is trusted, with one line naming it;
#            - a DANE-EE 3 1 1 match on 041's leaf is denied, and on 001's leaf accepted;
#            - uid/<uid>/current wins over system/current, and system/current serves without it;
#            - a sibling ca-certs is not read when it, its var/trust or the directory holding the
#              copy is group-writable, or when it is a symlink (0004's rule for the tree itself);
#            - an empty $W/ca-certs (no var/trust) gives OpenSSL's default trust, SSL_CERT_FILE
#              included, and one stderr line saying ca-certs is not installed;
#            - one process keeps the build it first read: relinking current between two
#              verifications does not change the second verdict.
#            - over TLS, a denied leaf (041's rule) under a callback that lets every error pass, as
#              node's does, is refused at once, client and server, with SSL_get_verify_result
#              X509_V_ERR_CERT_REJECTED and an error that reads "denied by ca-certs"; every other
#              denied TLS mode is held to the same text. A broken store under that callback is
#              refused the same way with X509_V_ERR_UNSPECIFIED and "ca-certs store is broken", and
#              a resumption after the policy changed with "ca-certs trust changed". A denied
#              intermediate names depth 1 and its sha256, a host-scoped deny is refused the same
#              way, and an untrusted leaf, or an application's own X509_V_ERR_UNSPECIFIED on a
#              sound store, carries none of ca-certs' words. Each refusal's first queued error
#              carries its words too (node reports only that one), and a server refuses a client's
#              resumption after the policy changed with "ca-certs trust changed". A deny behind a
#              signature that does not verify, whose upstream error is queued first, is still
#              refused with only "denied by ca-certs" queued, client and server.
#            - a session, in this process or as bytes and back (node's session API, a server's
#              ticket or external cache), resumes, client and server, verified or not, only once
#              its chain, rebuilt from what the peer sent (0007), denies nothing under the deny
#              list held now: in a fresh process, a denied intermediate, leaf or root is refused,
#              and damaged, absent or out-of-bounds certificates take a full handshake.
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
fail() { echo "FAIL: $1"; exit 1; }
skip() { echo "trust-consumer-test: skipped: $1"; exit 77; }
[ "$(uname -s)" = Darwin ] || skip "$(uname -s) executes no Mach-O"
if [ -n "${1:-}" ]; then
  [ -d "$1" ] || fail "no openssl35 tree at $1"
  P="$1"
else
  [ -n "${MAVERICKS_BUILD_ROOT:-}" ] || skip "no PREFIX, and MAVERICKS_BUILD_ROOT is unset"
  P="$MAVERICKS_BUILD_ROOT/openssl35/universal/usr/local/mavergreen/openssl35"
  [ -d "$P" ] || skip "no PREFIX, and no merged tree at $P (run build/build.sh)"
fi
P="$(cd "$P" && pwd -P)"
TC="${2:-/usr/local/mavergreen/ca-certs/share/ca-certs/trust-cases}"
[ -d "$TC/consumer" ] || skip "no consumer table at $TC"
TC="$(cd "$TC" && pwd -P)"

. "$R/build/msc.sh"
. "$SHIPYARD/lib/host-arch.sh"
HA="$(mavergreen_host_arch)" || fail "cannot tell this host's arch"
ENVSH="$(sh "$SHIPYARD/cc-env.sh" --sh --arch "$HA" "$R/components/clang22")" || fail "cc-env.sh gave no $HA environment"
eval "$ENVSH"
TREE_ARCHES="$("$LIPO" -archs "$P/bin/openssl")" || fail "$LIPO cannot read $P/bin/openssl"
case " $(echo $TREE_ARCHES) " in *" $HA "*) ;; *) skip "this $HA host executes none of the tree's arches ($TREE_ARCHES)" ;; esac

for v in $(env | sed -n -e 's/^\(DYLD_[A-Za-z0-9_]*\)=.*/\1/p' -e 's/^\(OPENSSL_[A-Za-z0-9_]*\)=.*/\1/p'); do unset "$v"; done
unset SSL_CERT_FILE SSL_CERT_DIR || :

W="$(mktemp -d "${TMPDIR:-/tmp}/trust-consumer-test.XXXXXX")"
cleanup() { chmod -R u+rwx "$W" 2> /dev/null || :; rm -rf "$W"; }
trap cleanup EXIT
W="$(cd "$W" && pwd -P)"
C="$W/openssl35"
mkdir -p "$C" "$W/ca-certs/var/trust/system" "$W/stores" || fail "cannot create $W"
# spec: patches/0002-mavergreen-trust-libcrypto.patch -- a sibling ca-certs is read only when no one
#       else can write it (0004's rule), whatever umask this runs under.
chmod -R go-w "$W/ca-certs" || fail "cannot chmod $W/ca-certs"
for d in bin lib etc; do cp -R "$P/$d" "$C/$d" || fail "cannot copy $P/$d"; done
# spec: patches/0004-darwin-relocatable-dirs.patch -- the copy finds itself only when no one else can write it.
chmod -R go-w "$C" || fail "cannot chmod $C"
got="$("$C/bin/openssl" version -d)" || fail "the copy's openssl does not run"
[ "$got" = "OPENSSLDIR: \"$C/etc/ssl\"" ] || fail "the copy did not relocate: $got"

D="$W/driver"
"$CC" $CFLAGS -I"$P/include" "$R/tests/fixtures/trust-consumer-driver.c" $LDFLAGS -L"$C/lib" -lssl -lcrypto -Wl,-rpath,"$C/lib" -o "$D" > "$W/log" 2>&1 \
  || fail "trust-consumer-driver.c does not build against the tree: $(cat "$W/log")"

n=0
store() { # OUTPUTS [uid]: a fresh copy of OUTPUTS as the build current names (the system's, or this uid's); sets STORE
  n=$((n + 1))
  cp -R "$1" "$W/stores/$n" || fail "cannot copy $1"
  STORE="$W/stores/$n"
  if [ "${2:-}" = uid ]; then
    mkdir -p "$W/ca-certs/var/trust/uid/$(id -u)"
    ln -sfn "$STORE" "$W/ca-certs/var/trust/uid/$(id -u)/current"
  else
    ln -sfn "$STORE" "$W/ca-certs/var/trust/system/current"
  fi
}
run() { # ARGS...: the driver's verdict in $GOT, its stderr in $W/err
  GOT="$("$D" "$@" 2> "$W/err")" || fail "the driver failed ($*): $(cat "$W/err")"
}
want() { # LABEL VERDICT STDERR(empty|contains:TEXT)
  [ "$GOT" = "$2" ] || fail "$1: '$GOT', not '$2' (stderr: $(cat "$W/err"))"
  case "$3" in
    empty) [ ! -s "$W/err" ] || fail "$1: expected no stderr, got: $(cat "$W/err")" ;;
    contains:*)
      [ "$(wc -l < "$W/err" | tr -d ' ')" = 1 ] || fail "$1: expected one stderr line, got: $(cat "$W/err")"
      grep -qF "${3#contains:}" "$W/err" || fail "$1: stderr does not contain '${3#contains:}': $(cat "$W/err")" ;;
    *) fail "$1: unknown expect-stderr '$3'" ;;
  esac
  echo "ok: $1"
}
key() { sed -n "s/^$2=//p" "$1/case" | head -n 1; }

ran=0
for d in "$TC"/consumer/*/; do
  d="${d%/}"; name="$(basename "$d")"
  exp="$(key "$d" expect)"; [ "$exp" = accept ] || exp="$(key "$d" reason)"
  es="$(key "$d" expect-stderr)"
  store "$d/outputs"
  if [ "$(key "$d" unreadable)" = outputs ]; then
    [ "$(id -u)" != 0 ] || { echo "not run (root): $name"; continue; }
    chmod 000 "$STORE"
  fi
  run "$d/chain.pem"
  want "$name" "$exp" "$(echo "$es" | sed "s|\\\$STORE|$STORE|")"
  # spec: CONSUMER.md rule 5 -- the verdict holds under a callback that lets every error pass, as
  #       node's TLS client's does: SSL_get_verify_result reports the last error set.
  run -always-ok "$d/chain.pem"
  chmod 755 "$STORE"
  want "$name (a callback that lets every error pass)" "$exp" "$(echo "$es" | sed "s|\\\$STORE|$STORE|")"
  ran=$((ran + 1))
done
[ "$ran" -ge 17 ] || fail "only $ran consumer cases ran"

K="$TC/consumer"
store "$K/031-empty-keychain-anchors/outputs"
SSL_CERT_FILE="$K/001-bundle-root-accepts/outputs/bundle-anchors.pem" run "$K/001-bundle-root-accepts/chain.pem"
want "SSL_CERT_FILE adds nothing to the store" untrusted empty
mkdir "$W/certdir"; cp "$K/001-bundle-root-accepts/outputs/bundle-anchors.pem" "$W/certdir/a.pem"
"$C/bin/openssl" rehash "$W/certdir" > /dev/null 2>&1 || fail "openssl rehash failed on $W/certdir"
SSL_CERT_DIR="$W/certdir" run "$K/001-bundle-root-accepts/chain.pem"
want "SSL_CERT_DIR adds nothing to the store" untrusted empty

run -CAfile "$K/001-bundle-root-accepts/outputs/bundle-anchors.pem" "$K/001-bundle-root-accepts/chain.pem"
want "-CAfile counts" accept empty
store "$K/041-denied-leaf/outputs"
cat "$K/041-denied-leaf/outputs/keychain-anchors.pem" "$K/041-denied-leaf/outputs/bundle-anchors.pem" > "$W/041-anchors.pem"
run -CAfile "$W/041-anchors.pem" "$K/041-denied-leaf/chain.pem"
want "-CAfile still gets the veto" denied empty
store "$K/050-unknown-format/outputs"
run -CAfile "$K/001-bundle-root-accepts/outputs/bundle-anchors.pem" "$K/001-bundle-root-accepts/chain.pem"
want "-CAfile trusts nothing with a broken store" store-broken "contains:$STORE/format"

# spec: CONSUMER.md rule 3 -- an anchor file that cannot be read is a broken store, a read error
#       included (here: a directory where the file should be).
store "$K/001-bundle-root-accepts/outputs"
rm "$STORE/bundle-anchors.pem"; mkdir "$STORE/bundle-anchors.pem"
run "$K/001-bundle-root-accepts/chain.pem"
want "an anchor file that is a directory is a broken store" store-broken "contains:$STORE/bundle-anchors.pem"

# spec: CONSUMER.md rules 2, 3 and 5 -- a format-2 store's deny may name a certificate by tbs-sha256,
#       the SHA-256 of its tbsCertificate as its bytes hold it; that line in a format-1 store is
#       malformed.
"$C/bin/openssl" x509 -in "$K/001-bundle-root-accepts/chain.pem" -outform DER -out "$W/leaf.der" 2> "$W/log" \
  || fail "cannot read 001's leaf: $(cat "$W/log")"
tbs="$("$C/bin/openssl" asn1parse -inform DER -in "$W/leaf.der" 2> "$W/log" | sed -n 's/^ *4:d=1 *hl= *\([0-9]*\) *l= *\([0-9]*\) *cons: *SEQUENCE.*/\1 \2/p')"
[ -n "$tbs" ] || fail "cannot find 001's leaf's tbsCertificate: $(cat "$W/log")"
dd if="$W/leaf.der" of="$W/tbs.der" bs=1 skip=4 count=$((${tbs% *} + ${tbs#* })) 2> /dev/null || fail "cannot cut the tbsCertificate"
TBS256="$("$C/bin/openssl" dgst -sha256 -r "$W/tbs.der" | cut -d' ' -f1)"
[ ${#TBS256} = 64 ] || fail "no tbs-sha256 for 001's leaf"
store "$K/001-bundle-root-accepts/outputs"
echo 'mavergreen-trust 2' > "$STORE/format"
run "$K/001-bundle-root-accepts/chain.pem"
want "a format-2 store with no tbs-sha256 lines reads as format 1 does" accept empty
echo "tbs-sha256 $TBS256" > "$STORE/deny"
run "$K/001-bundle-root-accepts/chain.pem"
want "a format-2 store denies by tbs-sha256" denied empty
store "$K/001-bundle-root-accepts/outputs"
echo "tbs-sha256 $TBS256" > "$STORE/deny"
run "$K/001-bundle-root-accepts/chain.pem"
want "a tbs-sha256 line in a format-1 store is malformed" store-broken "contains:$STORE/deny"

# spec: ca-certs trust-cases/CONSUMER.md rules 2 and 5 -- format 3 keeps the global rules and scopes only the prefixed rows.
echo 'mavergreen-trust 3' > "$STORE/format"
echo "host other.test tbs-sha256 $TBS256" > "$STORE/deny"
run "$K/001-bundle-root-accepts/chain.pem"
want "same certificate for another name" accept empty
run -no-host "$K/001-bundle-root-accepts/chain.pem"
want "a matching certificate without an identity" denied empty
run -add-host OTHER.test. "$K/001-bundle-root-accepts/chain.pem"
want "another reference name matches" denied empty
echo "host 127.0.0.1 tbs-sha256 $TBS256" > "$STORE/deny"
run -ip 127.0.0.1 "$K/001-bundle-root-accepts/chain.pem"
want "matching IP reference" denied empty
echo "host trust-case.test tbs-sha256 $TBS256" > "$STORE/deny"
run -always-ok -CAfile "$STORE/bundle-anchors.pem" "$K/001-bundle-root-accepts/chain.pem"
want "scoped denial survives explicit trust and a permissive callback" denied empty

"$CC" $CFLAGS -I"$P/include" "$R/tests/fixtures/trust-tls-driver.c" $LDFLAGS -L"$C/lib" -lssl -lcrypto -Wl,-rpath,"$C/lib" -o "$W/tls" > "$W/log" 2>&1 \
  || fail "trust-tls-driver.c does not build: $(cat "$W/log")"
"$C/bin/openssl" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=allowed.test \
  -addext 'subjectAltName=DNS:allowed.test,DNS:denied.test' -keyout "$W/key" -out "$W/cert" > "$W/log" 2>&1 \
  || fail "cannot generate TLS fixture: $(cat "$W/log")"
hash="$("$C/bin/openssl" x509 -in "$W/cert" -outform DER | "$C/bin/openssl" dgst -sha256 -r | cut -d' ' -f1)"
printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n' > "$W/ca.ext"
printf 'subjectAltName=DNS:allowed.test\n' > "$W/leaf.ext"
{ "$C/bin/openssl" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=deny-root \
    -addext 'basicConstraints=critical,CA:TRUE' -keyout "$W/rkey" -out "$W/root" \
  && "$C/bin/openssl" req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=deny-intermediate \
    -keyout "$W/ikey" -out "$W/icsr" \
  && "$C/bin/openssl" x509 -req -in "$W/icsr" -CA "$W/root" -CAkey "$W/rkey" -set_serial 2 -days 1 \
    -extfile "$W/ca.ext" -out "$W/inter" \
  && "$C/bin/openssl" req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=allowed.test \
    -keyout "$W/lkey" -out "$W/lcsr" \
  && "$C/bin/openssl" x509 -req -in "$W/lcsr" -CA "$W/inter" -CAkey "$W/ikey" -set_serial 3 -days 1 \
    -extfile "$W/leaf.ext" -out "$W/leaf"; } > "$W/log" 2>&1 || fail "cannot generate the chain fixture: $(cat "$W/log")"
cat "$W/leaf" "$W/inter" > "$W/chain"
{ "$C/bin/openssl" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=deny-cross-root \
    -addext 'basicConstraints=critical,CA:TRUE' -keyout "$W/ykey" -out "$W/xroot" \
  && "$C/bin/openssl" req -new -key "$W/rkey" -subj /CN=deny-root -out "$W/rcsr" \
  && "$C/bin/openssl" x509 -req -in "$W/rcsr" -CA "$W/xroot" -CAkey "$W/ykey" -set_serial 4 -days 1 \
    -extfile "$W/ca.ext" -out "$W/xcross" \
  && "$C/bin/openssl" x509 -req -in "$W/icsr" -CA "$W/xroot" -CAkey "$W/ykey" -set_serial 5 -days 1 \
    -extfile "$W/ca.ext" -out "$W/xinter"; } > "$W/log" 2>&1 || fail "cannot generate the cross fixtures: $(cat "$W/log")"
{ printf 'subjectAltName=@alt\n[alt]\n'; i=1; while [ $i -le 2400 ]; do echo "DNS.$i=name$i.big-certificate.test"; i=$((i + 1)); done; } > "$W/big.ext"
{ "$C/bin/openssl" req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=big -keyout "$W/bkey" \
    -out "$W/bcsr" \
  && "$C/bin/openssl" x509 -req -in "$W/bcsr" -key "$W/bkey" -days 1 -extfile "$W/big.ext" -out "$W/big"; } \
  > "$W/log" 2>&1 || fail "cannot generate the big certificate: $(cat "$W/log")"
[ "$("$C/bin/openssl" x509 -in "$W/big" -outform DER | wc -c)" -gt 65536 ] || fail "the big certificate is not past 64 KB"
{ printf 'subjectAltName=@alt\n[alt]\n'; i=1; while [ $i -le 2110 ]; do echo "DNS.$i=name$i.big-certificate.test"; i=$((i + 1)); done; } > "$W/near.ext"
{ "$C/bin/openssl" req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=near -keyout "$W/nkey" \
    -out "$W/ncsr" \
  && "$C/bin/openssl" x509 -req -in "$W/ncsr" -key "$W/nkey" -days 1 -extfile "$W/near.ext" -out "$W/near"; } \
  > "$W/log" 2>&1 || fail "cannot generate the near certificate: $(cat "$W/log")"
der_size() { "$C/bin/openssl" x509 -in "$1" -outform DER | wc -c; }
nl=$(der_size "$W/leaf"); ni=$(der_size "$W/inter"); nn=$(der_size "$W/near")
[ $((ni + nn)) -le 65536 ] && [ $((nl + ni + nn)) -gt 65280 ] \
  || fail "the near certificate ($nn bytes) is not within 64 KB with I, and past 0xFF00 with L and I"
export MGT_XROOT="$W/xroot" MGT_XCROSS="$W/xcross" MGT_XINTER="$W/xinter" MGT_BIG="$W/big" MGT_NEAR="$W/near"
export MGT_CA_ROOT="$W/ca-certs"
ihash="$("$C/bin/openssl" x509 -in "$W/inter" -outform DER | "$C/bin/openssl" dgst -sha256 -r | cut -d' ' -f1)"
lhash="$("$C/bin/openssl" x509 -in "$W/leaf" -outform DER | "$C/bin/openssl" dgst -sha256 -r | cut -d' ' -f1)"
rhash="$("$C/bin/openssl" x509 -in "$W/root" -outform DER | "$C/bin/openssl" dgst -sha256 -r | cut -d' ' -f1)"
yhash="$("$C/bin/openssl" x509 -in "$W/xroot" -outform DER | "$C/bin/openssl" dgst -sha256 -r | cut -d' ' -f1)"
ihash1="$("$C/bin/openssl" x509 -in "$W/inter" -outform DER | "$C/bin/openssl" dgst -sha1 -r | cut -d' ' -f1)"
"$C/bin/openssl" x509 -in "$W/inter" -outform DER -out "$W/inter.der" 2> "$W/log" || fail "cannot read the intermediate: $(cat "$W/log")"
tbs="$("$C/bin/openssl" asn1parse -inform DER -in "$W/inter.der" 2> "$W/log" | sed -n 's/^ *4:d=1 *hl= *\([0-9]*\) *l= *\([0-9]*\) *cons: *SEQUENCE.*/\1 \2/p')"
[ -n "$tbs" ] || fail "cannot find the intermediate's tbsCertificate: $(cat "$W/log")"
dd if="$W/inter.der" of="$W/itbs.der" bs=1 skip=4 count=$((${tbs% *} + ${tbs#* })) 2> /dev/null || fail "cannot cut the tbsCertificate"
itbs="$("$C/bin/openssl" dgst -sha256 -r "$W/itbs.der" | cut -d' ' -f1)"
[ ${#ihash1} = 40 ] && [ ${#itbs} = 64 ] || fail "no sha1 or tbs-sha256 for the intermediate"
for version in 1.2 1.3; do
  echo 'mavergreen-trust 2' > "$STORE/format"
  echo "sha1 0123456789abcdef0123456789abcdef01234567" > "$STORE/deny"
  "$W/tls" "$version" control "$W/cert" "$W/key" || fail "TLS $version cannot resume the control session"
  "$W/tls" "$version" import "$W/cert" "$W/key" || fail "TLS $version a verified session, as bytes and back, did not resume"
  "$W/tls" "$version" pin-import "$W/cert" "$W/key" || fail "TLS $version an application-verified session, as bytes and back, did not resume"
  "$W/tls" "$version" clean-import "$W/cert" "$W/key" || fail "TLS $version callback could not resume clean leaf"
  # spec: ca-certs CONSUMER.md, "Resuming a TLS session is a verification" -- under global rules that
  #       deny nothing here, a session accepted unverified (self-signed, a callback that lets every
  #       error pass, as node's) resumes, client and server, as does one an application verifier
  #       passed, clean or with an error: its chain, rebuilt on resuming, denies nothing. One whose
  #       rebuild stops on an internal error takes a full handshake. As bytes and back (-import,
  #       and a server's -ticket), each has the same outcome.
  for mode in unverified unverified-app unverified-app-error unverified-app-internal server-unverified \
    server-unverified-app server-unverified-app-error unverified-app-error-import \
    unverified-app-internal-import server-unverified-ticket server-unverified-app-ticket \
    server-unverified-app-error-ticket; do
    "$W/tls" "$version" "$mode" "$W/cert" "$W/key" || fail "TLS $version $mode: wrong resumption"
    echo "ok: TLS $version $mode: resumption as upstream's unless ca-certs could not check"
  done
  for policy in identical changed; do
    next="$W/stores/$version-$policy"
    cp -R "$STORE" "$next"
    if [ "$policy" = changed ]; then echo "sha256 $hash" > "$next/deny"; fi
    "$W/tls" "$version" "$policy" "$W/cert" "$W/key" "$W/ca-certs/var/trust/system/current" "$next" \
      || fail "TLS $version after $policy publication"
    STORE="$next"
    echo "ok: TLS $version after $policy publication"
  done
  # spec: ca-certs CONSUMER.md rule 5 -- the server's side of a resumption after the policy changed:
  #       the server checked the client's certificate, so it refuses the resumption with the restart.
  prev="$W/stores/$version-server-before"; next="$W/stores/$version-server-changed"
  cp -R "$STORE" "$prev"; cp -R "$STORE" "$next"
  echo "sha1 0123456789abcdef0123456789abcdef01234567" > "$prev/deny"
  ln -sfn "$prev" "$W/ca-certs/var/trust/system/current"
  "$W/tls" "$version" server-changed "$W/cert" "$W/key" "$W/ca-certs/var/trust/system/current" "$next" \
    || fail "TLS $version server resumed a client session after the policy changed"
  STORE="$next"
  echo "ok: TLS $version server after changed publication"
  # spec: ca-certs CONSUMER.md, "Resuming a TLS session is a verification" -- an unverified session
  #       checked under the old deny list does not resume under a new one, client or server.
  for mode in unverified-changed server-unverified-changed; do
    prev="$W/stores/$version-$mode-before"; next="$W/stores/$version-$mode"
    cp -R "$STORE" "$prev"; cp -R "$STORE" "$next"
    echo "sha1 0123456789abcdef0123456789abcdef01234567" > "$prev/deny"
    ln -sfn "$prev" "$W/ca-certs/var/trust/system/current"
    "$W/tls" "$version" "$mode" "$W/cert" "$W/key" "$W/ca-certs/var/trust/system/current" "$next" \
      || fail "TLS $version $mode: resumed an unverified session after the policy changed"
    STORE="$next"
    echo "ok: TLS $version $mode: refused after the policy changed"
  done
  "$W/tls" "$version" denied-import "$W/cert" "$W/key" || fail "TLS $version callback resumed denied leaf"
  echo "ok: TLS $version global leaf veto with SSL_VERIFY_NONE and ordinary callback on import"
  # spec: ca-certs CONSUMER.md, "Resuming a TLS session is a verification" -- a session that leaves
  #       the process as bytes (node's session API: i2d, then d2i and SSL_set_session) carries the
  #       certificates the peer sent after its leaf, and resuming rebuilds the chain from them with
  #       the store and the deny list held now. It resumes, client and server, verified or not
  #       (a partial chain [L,I] included), and the client in node's mode (SSL_VERIFY_NONE with a
  #       callback that returns 1) too, in a fresh process under the same deny list or one naming
  #       nothing in the chain; under one naming the intermediate by sha256, sha1 or tbs-sha256,
  #       or the leaf, it is refused; a host-scoped rule takes a full handshake, and a broken store
  #       refuses it as broken. Bytes without the certificates, or with them cut short, changed, in
  #       another format (format 1 included), miscounted, past the bounds or not certificates, take
  #       a full handshake (or do not decode); under a list with no rule at all, a session without
  #       them still resumes. A client with SSL_VERIFY_NONE and no callback resumes even a denied
  #       chain, as its full handshake accepts one.
  base="$W/stores/$version-serial"
  for s in "" -other -host -leaf -root -sha256 -sha1 -tbs-sha256 -y -empty -broken; do
    cp -R "$STORE" "$base$s"
    echo 'mavergreen-trust 2' > "$base$s/format"
  done
  echo "sha1 0123456789abcdef0123456789abcdef01234567" > "$base/deny"
  echo "sha1 fedcba9876543210fedcba9876543210fedcba98" > "$base-other/deny"
  echo 'mavergreen-trust 3' > "$base-host/format"
  echo "host elsewhere.test sha1 fedcba9876543210fedcba9876543210fedcba98" > "$base-host/deny"
  echo "sha256 $lhash" > "$base-leaf/deny"
  echo "sha256 $rhash" > "$base-root/deny"
  echo "sha256 $ihash" > "$base-sha256/deny"
  echo "sha1 $ihash1" > "$base-sha1/deny"
  echo "tbs-sha256 $itbs" > "$base-tbs-sha256/deny"
  echo "sha256 $yhash" > "$base-y/deny"
  : > "$base-empty/deny"
  echo 'mavergreen-trust 9' > "$base-broken/format"
  for mode in serial-client serial-client-unverified serial-client-node serial-client-node-unverified \
    serial-server serial-server-unverified; do
    serial() { "$W/tls" "$version" "$mode" "$W/chain" "$W/lkey" "$W/root" "$W/session" "$@"; }
    ln -sfn "$base" "$W/ca-certs/var/trust/system/current"
    serial save || fail "TLS $version $mode: no session to save"
    serial resume || fail "TLS $version $mode: a session as bytes did not resume in a fresh process"
    for phase in cache strip truncate flip version format1 empty count-more count-less count-over \
      garbage trail der-over cut; do
      serial "$phase" || fail "TLS $version $mode $phase: wrong outcome for a session as bytes"
    done
    ln -sfn "$base-other" "$W/ca-certs/var/trust/system/current"
    serial resume || fail "TLS $version $mode: a session did not resume under a deny list naming nothing in its chain"
    ln -sfn "$base-host" "$W/ca-certs/var/trust/system/current"
    serial full || fail "TLS $version $mode: a session as bytes resumed under a host-scoped rule"
    ln -sfn "$base-leaf" "$W/ca-certs/var/trust/system/current"
    serial refuse-leaf || fail "TLS $version $mode: a session resumed with its leaf denied"
    for key in sha256 sha1 tbs-sha256; do
      ln -sfn "$base-$key" "$W/ca-certs/var/trust/system/current"
      serial refuse || fail "TLS $version $mode: a session resumed with its intermediate denied by $key"
    done
    ln -sfn "$base-broken" "$W/ca-certs/var/trust/system/current"
    serial broken || fail "TLS $version $mode: a session as bytes was not refused under a broken store"
    ln -sfn "$base-empty" "$W/ca-certs/var/trust/system/current"
    serial strip-ok || fail "TLS $version $mode: a session without its certificates did not resume under a list with no rule"
    echo "ok: TLS $version $mode: a session as bytes resumes only after its chain is rebuilt"
  done
  mode=serial-client-none
  serial() { "$W/tls" "$version" "$mode" "$W/chain" "$W/lkey" "$W/root" "$W/session" "$@"; }
  ln -sfn "$base" "$W/ca-certs/var/trust/system/current"
  serial save || fail "TLS $version $mode: no session to save"
  ln -sfn "$base-sha256" "$W/ca-certs/var/trust/system/current"
  serial resume || fail "TLS $version $mode: a client that refuses nothing did not resume"
  echo "ok: TLS $version $mode: a client with SSL_VERIFY_NONE and no callback resumes as upstream's"
  # spec: ca-certs CONSUMER.md, "Resuming a TLS session is a verification" -- a session resumes
  #       only where a full handshake now would not refuse its chain as denied, client and server.
  #       It is refused once the store completes the chain past a denied certificate: R reaching
  #       the store by X509_STORE_add_cert (also under X509_V_FLAG_PARTIAL_CHAIN, and after the
  #       session has resumed once), a CApath file or another SSL_CTX; a cross-certificate R' for
  #       a complete chain's self-signed top, or I' for a verified chain's intermediate, issued by
  #       a denied Y; or an anchor session (I trusted, or under X509_V_FLAG_PARTIAL_CHAIN) moved
  #       to another SSL_CTX, or a fresh process, whose store holds R alone. After post-handshake
  #       auth (TLS 1.3) the server's new ticket carries the client's chain. A complete chain, an
  #       anchor, a partial anchor, ten certificates after the leaf, and a DANE-EE match (which
  #       checks the leaf alone, as a full handshake does) still resume; eleven, or past 64 KB,
  #       are not kept, and take a full handshake.
  ln -sfn "$base-root" "$W/ca-certs/var/trust/system/current"
  for side in client server; do
    for route in add capath ctx add-flag twice anchor-ctx partial-anchor-ctx; do
      "$W/tls" "$version" "chain-$side-$route" "$W/chain" "$W/lkey" "$W/root" "$W/inter" \
        || fail "TLS $version $side resumed after the store completed its chain past a denied root ($route)"
    done
  done
  if [ "$version" = 1.3 ]; then
    "$W/tls" "$version" chain-server-pha "$W/chain" "$W/lkey" "$W/root" "$W/inter" \
      || fail "TLS $version a post-handshake-auth ticket did not carry the client's chain"
  fi
  # spec: ca-certs CONSUMER.md, "Resuming a TLS session is a verification" -- every route a
  #       resumption takes is checked: through a HelloRetryRequest and with early data (TLS 1.3),
  #       through a server's external cache, and after a servername callback switches the server
  #       to an SSL_CTX whose store completes the chain past a denied root (refused, at TLS 1.2 and
  #       1.3); early data never reaches a server whose session was declined, on either side.
  for side in client server; do
    routes="cache cache-resume"; [ $side = client ] && routes=""
    [ "$version" = 1.3 ] && routes="$routes hrr hrr-resume early early-resume"
    [ $side = server ] && routes="$routes sni sni-clean"
    for route in $routes; do
      "$W/tls" "$version" "chain-$side-$route" "$W/chain" "$W/lkey" "$W/root" "$W/inter" \
        || fail "TLS $version $side: wrong outcome for a resumption by $route"
    done
  done
  for mode in serial-client-node-partial serial-server-partial serial-client-node-anchor serial-server-anchor \
    serial-client-node-partial-anchor serial-server-partial-anchor; do
    serial() { "$W/tls" "$version" "$mode" "$W/chain" "$W/lkey" "$W/root" "$W/session" "$@"; }
    serial save || fail "TLS $version $mode: no session to save"
    serial refuse-root || fail "TLS $version $mode: a session resumed in a process whose store completes it past a denied root"
  done
  ln -sfn "$base-y" "$W/ca-certs/var/trust/system/current"
  for side in client server; do
    for route in cross verified; do
      "$W/tls" "$version" "chain-$side-$route" "$W/chain" "$W/lkey" "$W/root" "$W/inter" \
        || fail "TLS $version $side resumed after the store gained a cross path to a denied root ($route)"
    done
  done
  ln -sfn "$base-sha256" "$W/ca-certs/var/trust/system/current"
  "$W/tls" "$version" chain-client-dane "$W/chain" "$W/lkey" "$W/root" "$W/inter" \
    || fail "TLS $version a DANE-EE session did not resume as its full handshake verifies"
  ln -sfn "$base" "$W/ca-certs/var/trust/system/current"
  for side in client server; do
    for control in complete anchor partial-anchor ten long big; do
      "$W/tls" "$version" "chain-$side-$control" "$W/chain" "$W/lkey" "$W/root" "$W/inter" \
        || fail "TLS $version $side: wrong outcome for a $control chain"
    done
  done
  # spec: ca-certs CONSUMER.md, "Resuming a TLS session is a verification" -- a process that can
  #       no longer read ca-certs after its first load (a chroot moves the path away; a uid drop
  #       makes it unreadable) takes full handshakes on its snapshot and is never refused; a client
  #       with SSL_VERIFY_NONE and no callback resumes after a new generation, as nothing is asked
  #       of ca-certs; a session too big for a ticket is ticketed without its chain.
  for side in client server; do
    for case in moved unreadable; do
      if [ $case = unreadable ] && [ "$(id -u)" = 0 ]; then
        echo "trust-consumer-test: TLS $version $side unreadable: not run as root, which reads anything"
        continue
      fi
      "$W/tls" "$version" "chain-$side-$case" "$W/chain" "$W/lkey" "$W/root" "$W/inter" \
        || fail "TLS $version $side: a process whose ca-certs became $case was refused, not given a full handshake"
    done
  done
  export MGT_CURRENT="$W/ca-certs/var/trust/system/current" MGT_NEXT="$base-sha256"
  "$W/tls" "$version" chain-client-none-changed "$W/chain" "$W/lkey" "$W/root" "$W/inter" \
    || fail "TLS $version a client that asks nothing of ca-certs did not resume after a new generation"
  export MGT_NEXT="$base-other"
  "$W/tls" "$version" chain-server-context-changed "$W/chain" "$W/lkey" "$W/root" "$W/inter" \
    || fail "TLS $version a session out of its context was refused for a new generation, not missed"
  if [ "$(id -u)" = 0 ]; then
    echo "trust-consumer-test: TLS $version next-unreadable: not run as root, which reads anything"
  else
    for locked in format deny; do
      rm -rf "$base-locked"; cp -R "$base-other" "$base-locked"; chmod 000 "$base-locked/$locked"
      export MGT_NEXT="$base-locked"
      "$W/tls" "$version" chain-client-next-unreadable "$W/chain" "$W/lkey" "$W/root" "$W/inter" \
        || fail "TLS $version a generation whose $locked this process cannot read was refused, not given a full handshake"
      chmod 644 "$base-locked/$locked"
    done
  fi
  unset MGT_CURRENT MGT_NEXT
  "$W/tls" "$version" chain-server-near "$W/chain" "$W/lkey" "$W/root" "$W/inter" \
    || fail "TLS $version a session too big for a ticket with its chain failed, or resumed under a global rule"
  ln -sfn "$base-empty" "$W/ca-certs/var/trust/system/current"
  "$W/tls" "$version" chain-server-near-empty "$W/chain" "$W/lkey" "$W/root" "$W/inter" \
    || fail "TLS $version a ticket without its chain did not resume under a list with no rule"
  echo "ok: TLS $version a session resumes only where its chain, rebuilt, denies nothing"
  ln -sfn "$STORE" "$W/ca-certs/var/trust/system/current"
  # spec: ca-certs CONSUMER.md rule 5 ("Denied is the last word") -- 041-denied-leaf under a callback
  #       that lets every error pass (node's TLS client): refused at once, SSL_get_verify_result is
  #       X509_V_ERR_CERT_REJECTED, and the error reads denied. Each case below sets its own store.
  echo 'mavergreen-trust 2' > "$STORE/format"
  echo "sha256 $hash" > "$STORE/deny"
  "$W/tls" "$version" permissive "$W/cert" "$W/key" || fail "TLS $version permissive callback: a denied leaf is not refused as denied"
  echo "ok: TLS $version a denied leaf under a callback that lets every error pass is refused as denied"
  "$W/tls" "$version" client-cert "$W/cert" "$W/key" || fail "TLS $version permissive server: a denied client leaf is not refused as denied"
  echo "ok: TLS $version a server under a callback that lets every error pass refuses a denied client leaf as denied"
  echo "sha256 $ihash" > "$STORE/deny"
  "$W/tls" "$version" permissive-depth "$W/chain" "$W/lkey" "$ihash" \
    || fail "TLS $version permissive callback: a denied intermediate is not refused as denied at depth 1"
  echo "ok: TLS $version a denied intermediate is refused as denied, naming depth 1 and its sha256"
  # spec: ca-certs CONSUMER.md, row 066 -- upstream's own error, queued first, does not hide the deny
  #       (a leaf's bad signature standing in for 066's intermediate's).
  for mode in badsig badsig-client-cert; do
    "$W/tls" "$version" "$mode" "$W/chain" "$W/lkey" "$ihash" \
      || fail "TLS $version $mode: a deny behind a signature that does not verify is not refused as denied"
    echo "ok: TLS $version $mode: a deny behind a signature that does not verify is refused as denied"
  done
  echo 'mavergreen-trust 3' > "$STORE/format"
  echo "host allowed.test sha256 $hash" > "$STORE/deny"
  "$W/tls" "$version" permissive "$W/cert" "$W/key" || fail "TLS $version permissive callback: a host-scoped deny is not refused as denied"
  echo "ok: TLS $version a host-scoped deny under a callback that lets every error pass is refused as denied"
  # spec: ca-certs CONSUMER.md rule 3 -- 050-unknown-format's broken store under the same callback:
  #       refused at once, X509_V_ERR_UNSPECIFIED, and the error says the store is broken, and why.
  echo junk > "$STORE/format"
  "$W/tls" "$version" broken "$W/cert" "$W/key" || fail "TLS $version permissive callback: a broken store is not refused as broken"
  echo "ok: TLS $version a broken store under a callback that lets every error pass is refused as broken"
  "$W/tls" "$version" broken-client-cert "$W/cert" "$W/key" || fail "TLS $version permissive server: a broken store is not refused as broken"
  echo "ok: TLS $version a server under a callback that lets every error pass refuses a client leaf as broken"
  echo 'mavergreen-trust 2' > "$STORE/format"
  echo "sha1 0123456789abcdef0123456789abcdef01234567" > "$STORE/deny"
  "$W/tls" "$version" untrusted "$W/cert" "$W/key" || fail "TLS $version an untrusted leaf's refusal names ca-certs"
  echo "ok: TLS $version an untrusted leaf's refusal says nothing of ca-certs"
  "$W/tls" "$version" app-unspecified "$W/cert" "$W/key" || fail "TLS $version an application's X509_V_ERR_UNSPECIFIED names ca-certs"
  echo "ok: TLS $version an application's X509_V_ERR_UNSPECIFIED on a sound store says nothing of ca-certs"
  echo 'mavergreen-trust 3' > "$STORE/format"
  echo "host denied.test sha256 $hash" > "$STORE/deny"
  "$W/tls" "$version" substitute "$W/cert" "$W/key" "$K/001-bundle-root-accepts/chain.pem" \
    || fail "TLS $version replacement chain hid original peer"
  for mode in sni name missing callback clear replace rewrite pin; do
    "$W/tls" "$version" "$mode" "$W/cert" "$W/key" || fail "TLS $version $mode"
    echo "ok: TLS $version with explicit CA, session and $mode"
  done
done

# spec: CONSUMER.md rule 4 -- a non-self-signed anchor is trusted where it sits, even when the caller
#       loaded the same certificate, without that trust, before the defaults.
store "$K/003-trustasroot-intermediate-accepts/outputs"
run -CAfile "$K/003-trustasroot-intermediate-accepts/outputs/keychain-anchors.pem" -defaults "$K/003-trustasroot-intermediate-accepts/chain.pem"
want "a non-self-signed anchor already loaded explicitly still anchors" accept empty

store "$K/041-denied-leaf/outputs"
run -dane-ee "$K/041-denied-leaf/chain.pem"
want "a DANE-EE match on a denied leaf is refused" denied empty
store "$K/001-bundle-root-accepts/outputs"
run -dane-ee "$K/001-bundle-root-accepts/chain.pem"
want "a DANE-EE match on a leaf not denied is accepted" accept empty

store "$K/001-bundle-root-accepts/outputs"
store "$K/031-empty-keychain-anchors/outputs" uid
run "$K/001-bundle-root-accepts/chain.pem"
want "the uid's build wins over the system's" untrusted empty
rm -rf "$W/ca-certs/var/trust/uid"
run "$K/001-bundle-root-accepts/chain.pem"
want "the system's build serves a uid with none" accept empty

# spec: patches/0002-mavergreen-trust-libcrypto.patch -- the sibling is read only when no one else
#       can write it or what holds it (0004's rule for the tree): otherwise ca-certs is the host's.
store "$K/050-unknown-format/outputs"
for unsafe in "$W" "$W/ca-certs" "$W/ca-certs/var/trust"; do
  chmod g+w "$unsafe"
  run "$K/001-bundle-root-accepts/chain.pem"
  chmod g-w "$unsafe"
  if grep -qF "$W/" "$W/err"; then fail "a sibling ca-certs under a group-writable $unsafe was read: $(cat "$W/err")"; fi
  where="${unsafe#$W/}"; [ "$unsafe" != "$W" ] || where="directory holding the copy"
  echo "ok: a group-writable $where keeps the sibling ca-certs from being read"
done
rm -rf "$W/ca-certs/var/trust/system/current"; mkdir -p "$W/elsewhere"; mv "$W/ca-certs" "$W/elsewhere/ca-certs"
ln -s "$W/elsewhere/ca-certs" "$W/ca-certs"
store "$K/050-unknown-format/outputs"
run "$K/001-bundle-root-accepts/chain.pem"
if grep -qF "$W/" "$W/err"; then fail "a sibling ca-certs that is a symlink was read: $(cat "$W/err")"; fi
echo "ok: a sibling ca-certs that is a symlink is not read"
rm "$W/ca-certs"; mv "$W/elsewhere/ca-certs" "$W/ca-certs"

store "$K/001-bundle-root-accepts/outputs"
mkfifo "$W/go"
"$D" -twice "$K/001-bundle-root-accepts/chain.pem" < "$W/go" > "$W/twice" 2> "$W/err" &
pid=$!
exec 3> "$W/go"
i=0; until [ -s "$W/twice" ] || [ "$i" -ge 100 ]; do sleep 0.1; i=$((i + 1)); done
[ -s "$W/twice" ] || { exec 3>&-; kill "$pid" 2> /dev/null || :; fail "the driver gave no first verdict"; }
store "$K/041-denied-leaf/outputs"
echo go >&3; exec 3>&-
wait "$pid" || fail "the driver failed (-twice): $(cat "$W/err")"
GOT="$(cat "$W/twice" | xargs)"
want "one process keeps the build it first read" "accept accept" empty

rm -rf "$W/ca-certs/var"
SSL_CERT_FILE="$K/001-bundle-root-accepts/outputs/bundle-anchors.pem" run "$K/001-bundle-root-accepts/chain.pem"
want "with no var/trust, OpenSSL's default trust" accept "contains:ca-certs is not installed"

echo "trust-consumer-test: ok ($ran table cases)"
