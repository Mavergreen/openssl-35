#!/bin/sh
# platform: macOS-only -- it writes admin-domain trust settings to this Mac's System keychain
#   usage: sh tests/trust-keychain-test.sh [PREFIX]
#          ca-certs' compiled trust on a real Mac (10.9 in the guest, arm64 macOS on the modern
#          runner), end to end: a keychain trust setting reaches libcrypto through ca-certs'
#          LaunchDaemon, which recompiles var/trust; libcrypto's default trust is the compiled
#          anchors alone (SSL_CERT_FILE adds nothing), and a Deny vetoes every chain, whatever
#          store. It skips (77) when ca-certs' compiled trust (/usr/local/mavergreen/ca-certs/var/trust)
#          is not installed. After each trust write it waits, at most TRUST_COMPILE_SECONDS
#          (test-only; default 30), for the build this process reads (var/trust/uid/<uid>/current,
#          else var/trust/system/current) to change and then hold for two seconds. PREFIX is the openssl35 tree (the
#          installed /usr/local/mavergreen/openssl35 in CI; default: the tree build/build.sh merged
#          under $MAVERICKS_BUILD_ROOT, and a skip (77) when there is none). It needs root through
#          `sudo -n` and skips (77) without it, never prompting. In a disposable copy of the tree's
#          bin, lib and etc, with every DYLD_* variable unset and OPENSSL_CONF and SSL_CERT_DIR its
#          own, the copy's openssl makes a throwaway root, an intermediate and a server certificate,
#          and serves the last two from a local `openssl s_server`. Trust settings go in the admin
#          domain with `security add-trusted-cert -d` (scripted user-domain writes wedge
#          SecurityAgent). macOS 11 and later want a password for admin trust writes, so there it
#          writes nothing and needs no root: it proves only that a system anchor verifies with no
#          bundle, that -no-CAstore drops it, that a root only in SSL_CERT_FILE's bundle is not
#          trusted while the system's anchors stay, and the OneCRL check below, then skips (77) with
#          a reason naming admin trust writes.
#          Every `security` write runs as root under a watchdog that is root too, so a macOS that
#          prompts fails fast instead of hanging; a signal waits for the write in flight to end
#          (at most the watchdog). On EXIT, INT, TERM and HUP it removes every trust setting and
#          certificate it added, by the fingerprints it recorded, then checks that none is left and
#          that the admin domain's settings are as it found them; anything left over is named, with
#          the command that removes it, and the test exits nonzero.
#          On every Mac: an intermediate ca-certs blocks (OneCRL) and installs only as an admin
#          Deny, its certificate in no keychain, is refused (error 28 at depth 0; QUEUE 8).
#          On Mac OS X 10.x it proves, each against a baseline that fails without the keychain:
#            a TrustAsRoot intermediate anchors without -partial_chain;
#            a keychain-only root verifies (verify and s_client, SSL_CERT_FILE naming no file);
#            SSL_CERT_FILE naming another bundle changes nothing;
#            `verify -CAfile X -no-CApath -no-CAstore` gets no keychain anchors;
#            a Deny on an intermediate the server sends vetoes (error 28 at depth 1);
#            a Deny on the root takes it out of the anchors (error 20 at depth 1: no copy to veto);
#            `verify -CAfile <that root> -no-CApath -no-CAstore` supplies a copy, and the veto names it;
#            a root only in SSL_CERT_FILE's bundle is not trusted (error 20 at depth 1);
#            and a DANE-EE (3 1 1) match, which needs no anchor at all, is vetoed by a Deny on the
#            leaf (s_client).
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
fail() { echo "FAIL: $1"; exit 1; }
skip() { echo "trust-keychain-test: skipped: $1"; exit 77; }
[ "$(uname -s)" = Darwin ] || skip "$(uname -s) has no keychain"
if [ $# -ge 1 ]; then
  [ -d "$1" ] || fail "no openssl35 tree at $1"
  P="$1"
else
  [ -n "${MAVERICKS_BUILD_ROOT:-}" ] || skip "no PREFIX, and MAVERICKS_BUILD_ROOT is unset"
  P="$MAVERICKS_BUILD_ROOT/openssl35/universal/usr/local/mavergreen/openssl35"
  [ -d "$P" ] || skip "no PREFIX, and no merged tree at $P (run build/build.sh)"
fi
P="$(cd "$P" && pwd -P)"
. "$R/build/msc.sh"
. "$SHIPYARD/lib/host-arch.sh"
HA="$(mavergreen_host_arch)" || fail "cannot tell this host's arch"
ENVSH="$(sh "$SHIPYARD/cc-env.sh" --sh --arch "$HA" "$R/components/clang22")" || fail "cc-env.sh gave no $HA environment to read Mach-O with"
eval "$ENVSH"
TREE_ARCHES="$("$LIPO" -archs "$P/bin/openssl")" || fail "$LIPO cannot read $P/bin/openssl"
TREE_ARCHES="$(echo $TREE_ARCHES)"
case " $TREE_ARCHES " in *" $HA "*) ;; *) skip "this $HA host executes none of the tree's arches ($TREE_ARCHES)" ;; esac
MGCA=/usr/local/mavergreen/ca-certs
[ -d "$MGCA/var/trust" ] || skip "ca-certs' compiled trust is not installed (no $MGCA/var/trust)"
# spec: ca-certs docs/TRUST-POLICY.md #10 -- from macOS 11 (Darwin 20) an unattended admin trust
#       change needs a password, which a test never gives.
MODERN=""; [ "$(uname -r | cut -d. -f1)" -lt 20 ] || MODERN=1
# platform: admin-domain trust settings need root; a test never asks for a password.
[ -n "$MODERN" ] || sudo -n true 2> /dev/null || skip "it needs root through sudo -n, and sudo -n is refused here"

KC=/Library/Keychains/System.keychain
T="$(mktemp -d "${TMPDIR:-/tmp}/trust-keychain-test.XXXXXX")"; T="$(cd "$T" && pwd -P)"
added=""; server=""; restored=""; stamp="$(date +%Y%m%d%H%M%S).$$"
# platform: a `security` write that asks for a user would hang a CI job; give each one this long
#           (TRUST_KEYCHAIN_WATCHDOG seconds, test-only; default 60).
WATCHDOG="${TRUST_KEYCHAIN_WATCHDOG:-60}"
# platform: sudo is setuid root, so this shell may not signal it or the write it runs; the timer
#           and the kill run as root, in the one sh sudo starts. Its sleep is waited on with the
#           builtin wait, which a TERM interrupts, so stopping the timer takes the sleep along; a
#           write that ignores TERM gets KILL 2s later. The write reads the caller's stdin through 3,
#           since a background command's stdin is otherwise /dev/null.
WATCH_SH='t=$1; shift; exec 3<&0
"$@" <&3 & p=$!
( trap "kill \$s 2> /dev/null; exit 0" TERM; sleep "$t" & s=$!; wait $s
  kill $p 2> /dev/null; sleep 2 & s=$!; wait $s; kill -9 $p 2> /dev/null ) > /dev/null 2>&1 &
w=$!; r=0; wait $p || r=$?
kill $w 2> /dev/null; wait $w 2> /dev/null
exit $r'
# platform: the write runs in the foreground, and a shell runs a signal's trap only once its
#           foreground child has exited, so on_exit never starts while a write is in flight: a TERM
#           or HUP waits at most $WATCHDOG seconds, and no write can land after restore's check.
watch() { # security-args...: one `security` write as root, killed after $WATCHDOG s
  sudo -n /bin/sh -c "$WATCH_SH" sh "$WATCHDOG" security "$@" < /dev/null
}
# spec: tests/trust-keychain-test.sh usage -- what undoing a leftover by hand needs is kept outside
#       $T, which on_exit removes.
keep=""
keepdir() {
  if [ -z "$keep" ]; then
    keep="${HOME:-/var/tmp}/trust-keychain-test-leftover.$stamp"
    mkdir -p "$keep" 2> /dev/null || { keep="/var/tmp/trust-keychain-test-leftover.$stamp"; mkdir -p "$keep"; }
  fi
}
# platform: dump-trust-settings names each certificate by its common name, not a fingerprint.
cn_of() { case "$1" in inter) echo "trust-keychain-test intermediate $stamp" ;; *) echo "trust-keychain-test $1 $stamp" ;; esac; }
# spec: tests/trust-keychain-test.sh usage -- removes what the run added and puts the right back,
#       then checks; returns 1, having said what is left and how to remove it, if anything is.
restore() {
  restored=1
  bad=0
  [ -z "$server" ] || kill "$server" 2> /dev/null || :
  for c in $added; do
    watch remove-trusted-cert -d "$T/$c.pem" > /dev/null 2>&1 || :
    watch delete-certificate -Z "$(cat "$T/$c.sha1")" "$KC" > /dev/null 2>&1 || :
  done
  if [ -n "$added" ]; then
    security dump-trust-settings -d > "$T/ts-after" 2>&1 || :
    security find-certificate -a -Z "$KC" > "$T/kc-after" 2> /dev/null \
      || { echo "LEFT OVER?: cannot list $KC to check for: $added"; bad=1; }
    for c in $added; do
      if grep -qF "$(cn_of "$c")" "$T/ts-after"; then
        keepdir; cp "$T/$c.pem" "$keep/$c.pem" 2> /dev/null || :
        echo "LEFT OVER: an admin-domain trust setting for $c ($(cn_of "$c")); remove it with:"
        echo "           sudo security remove-trusted-cert -d $keep/$c.pem"
        bad=1
      fi
      if grep -qi "SHA-1 hash: $(cat "$T/$c.sha1")" "$T/kc-after"; then
        echo "LEFT OVER: $c is still in $KC; remove it with:"
        echo "           sudo security delete-certificate -Z $(cat "$T/$c.sha1") $KC"
        bad=1
      fi
    done
    if [ "$bad" -eq 0 ] && ! cmp -s "$T/ts-before" "$T/ts-after"; then
      echo "LEFT OVER: the admin domain's trust settings differ from before the run:"
      diff "$T/ts-before" "$T/ts-after" || :
      bad=1
    fi
  fi
  return "$bad"
}
on_exit() {
  rc=$?
  set +e
  trap '' INT TERM HUP
  # platform: a signal's trap runs inside whatever redirection the interrupted command had (a
  #           write's output goes to $T/log), so the report goes back to the run's own stdout and
  #           stderr, kept on 3 and 4.
  exec 1>&3 2>&4
  if [ -z "$restored" ]; then restore || { echo "trust-keychain-test: FAIL: the run left the keychain changed (see above)"; [ "$rc" -ne 0 ] || rc=1; }; fi
  rm -rf "$T"
  exit "$rc"
}
exec 3>&1 4>&2
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

for v in $(env | sed -n 's/^\(DYLD_[A-Za-z0-9_]*\)=.*/\1/p'); do unset "$v"; done
C="$T/openssl35"
mkdir -p "$C" "$T/nocerts" || fail "cannot create $C"
for d in bin lib etc; do cp -R "$P/$d" "$C/$d" || fail "cannot copy $P/$d"; done
rm -f "$C/etc/ssl/cert.pem"
OPENSSL_CONF="$C/etc/ssl/openssl.cnf"; SSL_CERT_DIR="$T/nocerts"
export OPENSSL_CONF SSL_CERT_DIR
O="$C/bin/openssl"

cat > "$T/req.cnf" << 'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
CN = openssl35 trust-keychain-test
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[leaf]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.1
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
mk() { # name subject extensions [issuer]
  if [ $# -ge 4 ]; then set -- "$1" "$2" "$3" -CA "$T/$4.pem" -CAkey "$T/$4.key"; fi
  n="$1" s="$2" x="$3"; shift 3
  "$O" req -config "$T/req.cnf" -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj "$s" -extensions "$x" "$@" -keyout "$T/$n.key" -out "$T/$n.pem" > "$T/log" 2>&1 \
    || fail "the copy's openssl cannot make the $n certificate: $(cat "$T/log")"
  "$O" x509 -in "$T/$n.pem" -noout -fingerprint -sha1 | sed 's/^.*=//; s/://g' > "$T/$n.sha1" \
    || fail "cannot fingerprint $n"
}
mk root "/CN=openssl35 trust-keychain-test root $stamp" ca
mk inter "/CN=openssl35 trust-keychain-test intermediate $stamp" ca root
mk leaf "/CN=openssl35 trust-keychain-test leaf $stamp" leaf inter
mk other "/CN=openssl35 trust-keychain-test other root $stamp" ca

# spec: tests/trust-keychain-test.sh usage -- fingerprints first: nothing this run adds may already
#       be in the System keychain, so its cleanup never touches a setting it found.
security find-certificate -a -Z "$KC" > "$T/kc-before" 2> /dev/null || fail "cannot list $KC"
for c in root inter leaf; do
  if grep -qi "SHA-1 hash: $(cat "$T/$c.sha1")" "$T/kc-before"; then fail "$c is already in $KC"; fi
done
security dump-trust-settings -d > "$T/ts-before" 2>&1 || :

# spec: ca-certs CONSUMER.md rules 1 and 7 -- the LaunchDaemon recompiles on a trust change, and a
#       process reads its uid's build when there is one, else the system's.
build_read() {
  b="$MGCA/var/trust/uid/$(id -u)/current"
  [ -e "$b" ] || b="$MGCA/var/trust/system/current"
  readlink "$b" 2> /dev/null || echo none
}
compiled() { # what: waits for the build read to change from $before, then to hold for 2s
  # platform: the LaunchDaemon may publish more than once for one write; a build that has held
  #           for two polls is the one this write produced.
  i=0; last="$before"; held=0
  while :; do
    now="$(build_read)"
    if [ "$now" != "$before" ] && [ "$now" = "$last" ]; then held=$((held + 1)); else held=0; fi
    [ "$held" -lt 2 ] || break
    last="$now"
    [ "$i" -lt "${TRUST_COMPILE_SECONDS:-30}" ] || fail "ca-certs did not recompile and settle within ${TRUST_COMPILE_SECONDS:-30}s of $1"
    sleep 1; i=$((i + 1))
  done
}
trust() { # result cert
  case " $added " in *" $2 "*) ;; *) added="$added $2" ;; esac
  before="$(build_read)"
  watch add-trusted-cert -d -r "$1" -k "$KC" "$T/$2.pem" > "$T/log" 2>&1 \
    || fail "security add-trusted-cert -d -r $1 $2 (refused, or no answer in ${WATCHDOG}s): $(cat "$T/log")"
  compiled "add-trusted-cert -r $1 $2"
}
untrust() {
  before="$(build_read)"
  watch remove-trusted-cert -d "$T/$1.pem" > "$T/log" 2>&1 \
    || fail "security remove-trusted-cert -d $1 (refused, or no answer in ${WATCHDOG}s): $(cat "$T/log")"
  compiled "remove-trusted-cert $1"
}

cat "$T/leaf.pem" "$T/inter.pem" > "$T/served.pem"
"$O" s_server -accept 127.0.0.1:0 -cert "$T/leaf.pem" -key "$T/leaf.key" -cert_chain "$T/inter.pem" \
  -www > "$T/server.log" 2>&1 < /dev/null &
server=$!
port=""; i=0
while [ -z "$port" ] && [ "$i" -lt 30 ]; do
  port="$(sed -n 's/^ACCEPT .*:\([0-9][0-9]*\)$/\1/p' "$T/server.log" | head -n 1)"
  [ -n "$port" ] || { kill -0 "$server" 2> /dev/null || fail "s_server died: $(cat "$T/server.log")"; sleep 1; i=$((i + 1)); }
done
[ -n "$port" ] || fail "s_server named no port: $(cat "$T/server.log")"

vfy() { "$O" verify -untrusted "$T/inter.pem" "$@" "$T/leaf.pem" > "$T/out" 2>&1; }
cli() {
  "$O" s_client -connect "127.0.0.1:$port" -servername localhost -verify_hostname localhost \
    -verify_return_error "$@" < /dev/null > "$T/out" 2>&1
}
ok() { echo "ok: $1"; }
want_ok() { # what
  # platform: 10.9's grep reads \| in a basic regex as a literal |, so alternation is -E.
  grep -Eq '\.pem: OK$|Verify return code: 0 \(ok\)' "$T/out" || fail "$1: $(cat "$T/out")"
  ok "$1"
}
want_err() { # what pattern
  grep -q "$2" "$T/out" || fail "$1, but not with '$2': $(cat "$T/out")"
  ok "$1: $(grep "$2" "$T/out" | head -n 1)"
}

export SSL_CERT_FILE="$T/ca-certs-absent.pem"
if vfy; then fail "with no bundle and nothing in the keychain, the chain verified: $(cat "$T/out")"; fi
want_err "baseline: nothing in the keychain, no bundle: verify fails" '^error 20 at 1 depth'

# spec: .superpowers/QUEUE.md 8 -- ca-certs installs OneCRL's blocked intermediates as admin Deny
#       settings without adding them to a keychain; the compiled deny list holds them all.
BLK="$MGCA/share/ca-certs/blocked/004517C469AE2ED067D29F67597844612D3A2E4E.pem"
[ -f "$BLK" ] || fail "ca-certs has no blocked intermediate at $BLK"
if "$O" verify -purpose any "$BLK" > "$T/out" 2>&1; then
  fail "an intermediate ca-certs blocks verified: $(cat "$T/out")"
fi
want_err "an intermediate ca-certs blocks, in no keychain, is refused (QUEUE 8)" '^error 28 at 0 depth'

if [ -n "$MODERN" ]; then
  # spec: tests/trust-keychain-test.sh usage -- with no admin writes, what remains provable is the
  #       read side: macOS's own anchors reach libcrypto, and the bundle still joins them.
  SR=/System/Library/Keychains/SystemRootCertificates.keychain
  security find-certificate -a -c "Apple Root CA" -p "$SR" > "$T/sysall.pem" 2> "$T/log" \
    || fail "cannot read Apple Root CA from $SR: $(cat "$T/log")"
  awk '{ print } /^-----END CERTIFICATE-----/ { exit }' "$T/sysall.pem" > "$T/sys.pem"
  grep -q '^-----END CERTIFICATE-----' "$T/sys.pem" || fail "$SR holds no Apple Root CA"
  "$O" verify "$T/sys.pem" > "$T/out" 2>&1 || fail "a system anchor did not verify with no bundle: $(cat "$T/out")"
  want_ok "a system anchor (Apple Root CA) verifies with no bundle"
  if "$O" verify -CAfile "$T/other.pem" -no-CApath -no-CAstore "$T/sys.pem" > "$T/out" 2>&1; then
    fail "verify -CAfile X -no-CApath -no-CAstore used the keychain's anchors: $(cat "$T/out")"
  fi
  want_err "verify -CAfile X -no-CApath -no-CAstore gets no keychain anchors" '^error 18 at 0 depth'
  export SSL_CERT_FILE="$T/root.pem"
  if vfy; then fail "a root only in SSL_CERT_FILE's bundle was trusted: $(cat "$T/out")"; fi
  want_err "a root only in SSL_CERT_FILE's bundle is not trusted" '^error 20 at 1 depth'
  "$O" verify "$T/sys.pem" > "$T/out" 2>&1 || fail "SSL_CERT_FILE naming a bundle dropped the system's anchors: $(cat "$T/out")"
  want_ok "SSL_CERT_FILE naming a bundle changes nothing for the system's anchors"
  skip "admin trust writes: macOS $(sw_vers -productVersion) wants a password for them, so TrustAsRoot, keychain-only roots and the Deny veto are proven in the 10.9 guest"
fi

trust trustAsRoot inter
"$O" verify "$T/leaf.pem" > "$T/out" 2>&1 || fail "a TrustAsRoot intermediate did not anchor the leaf without -partial_chain: $(cat "$T/out")"
want_ok "a TrustAsRoot intermediate anchors without -partial_chain"
untrust inter

trust trustRoot root
vfy || fail "a keychain-only root did not verify: $(cat "$T/out")"
want_ok "a keychain-only root verifies (openssl verify, SSL_CERT_FILE names no file)"
cli || fail "s_client did not verify against a keychain-only root: $(cat "$T/out")"
want_ok "a keychain-only root verifies (s_client)"
SSL_CERT_FILE="$T/other.pem" vfy || fail "SSL_CERT_FILE naming another bundle dropped the keychain's anchors: $(cat "$T/out")"
want_ok "SSL_CERT_FILE naming another bundle changes nothing"
if vfy -CAfile "$T/other.pem" -no-CApath -no-CAstore; then
  fail "verify -CAfile <another root> -no-CApath -no-CAstore used the keychain's anchors: $(cat "$T/out")"
fi
want_err "verify -CAfile X -no-CApath -no-CAstore gets no keychain anchors" '^error 20 at 1 depth'

export SSL_CERT_FILE="$T/root.pem"
cli || fail "baseline: s_client with the root in SSL_CERT_FILE did not verify: $(cat "$T/out")"
trust deny inter
if cli; then fail "s_client verified through an intermediate the keychain denies: $(cat "$T/out")"; fi
want_err "a Deny on the intermediate the server sends vetoes (s_client)" 'verify error:num=28:'
if vfy; then fail "verify passed an intermediate the keychain denies: $(cat "$T/out")"; fi
want_err "a Deny on the intermediate vetoes (verify)" '^error 28 at 1 depth'
untrust inter

vfy || fail "baseline: the keychain-only root did not verify: $(cat "$T/out")"
trust deny root
# spec: CONSUMER.md rules 4-5 -- a denied root is in no anchors file, and the server does not send
#       it, so the chain stops at the intermediate: refused as untrusted, since there is no copy of
#       the root to veto. Given a copy (-CAfile, below), the veto names it.
if vfy; then fail "a root the keychain denies verified: $(cat "$T/out")"; fi
want_err "a Deny on the root takes it out of the anchors" '^error 20 at 1 depth'
if vfy -CAfile "$T/root.pem" -no-CApath -no-CAstore; then
  fail "verify -CAfile <denied root> -no-CApath -no-CAstore escaped the veto: $(cat "$T/out")"
fi
want_err "verify -CAfile X -no-CApath -no-CAstore still gets the veto" '^error 28 at 2 depth'

# spec: INGREDIENTS.md "Patches to OpenSSL" -- a DANE-EE leaf match skips chain building and still
#       gets the veto. SSL_CERT_FILE names no file and the keychain anchors none of this chain, so
#       only the TLSA record can verify it.
untrust root
if vfy; then fail "a root only in SSL_CERT_FILE's bundle was trusted: $(cat "$T/out")"; fi
want_err "a root only in SSL_CERT_FILE's bundle is not trusted" '^error 20 at 1 depth'
export SSL_CERT_FILE="$T/ca-certs-absent.pem"
spki="$("$O" x509 -in "$T/leaf.pem" -noout -pubkey | "$O" pkey -pubin -outform DER | "$O" dgst -sha256 -hex | sed 's/^.*= *//')"
[ -n "$spki" ] || fail "cannot hash the leaf's public key"
dane() { cli -dane_tlsa_domain localhost -dane_tlsa_rrdata "3 1 1 $spki"; }
dane || fail "baseline: s_client with a DANE-EE record for the leaf did not verify: $(cat "$T/out")"
want_ok "baseline: a DANE-EE (3 1 1) record verifies the leaf with no anchor"
trust deny leaf
if dane; then fail "a DANE-EE match passed a leaf the keychain denies: $(cat "$T/out")"; fi
want_err "a Deny on the leaf vetoes a DANE-EE match (s_client)" 'verify error:num=28:'

restore || fail "the run left the keychain changed (see above)"
ok "every trust setting and certificate it added is gone"
echo "trust-keychain-test: ok ($HA, against $P)"
