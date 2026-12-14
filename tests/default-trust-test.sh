#!/bin/sh
# platform: host-agnostic
#   usage: sh tests/default-trust-test.sh [PREFIX]
#          With ca-certs absent (an empty ca-certs beside the copy: no compiled trust), default
#          verification fails closed while -CAfile still works. PREFIX
#          is the openssl35 tree (the installed /usr/local/mavergreen/openssl35 in the guest;
#          default: the tree build/build.sh merged under $MAVERICKS_BUILD_ROOT, and a skip (77) when
#          there is none). On any host: libcrypto's compiled-in OPENSSLDIR is the product's own
#          /usr/local/mavergreen/openssl35/etc/ssl and nothing else, and a cert.pem the tree holds is a
#          relative link that, from that directory, names exactly ca-certs' registered bundle. Then, on a host that executes an arch the
#          tree holds (Darwin only; arm64 exactly when hw.optional.arm64 is 1, else x86_64, never by
#          trying; elsewhere it skips, 77), in a disposable copy of the tree's bin, lib and etc, with
#          every DYLD_* variable unset, OPENSSL_CONF its own openssl.cnf and the default locations
#          (SSL_CERT_FILE, SSL_CERT_DIR) its own etc/ssl/cert.pem and etc/ssl/certs, so nothing
#          installed at the prefix is read: the copy's openssl makes a root and a leaf it signs
#          (generated here; no fixture PEM is committed). With cert.pem linked to that root, a
#          default `openssl verify` of the leaf succeeds; with cert.pem linked to a file that does not
#          exist, it fails with error 20 (unable to get local issuer certificate), and
#          `openssl verify -CAfile <root>` still succeeds. SSL_CERT_FILE names the copy's cert.pem, so
#          these show that verification with no -CAfile reads the file the default location names and
#          fails closed when it is missing; that the compiled-in default is the product's own cert.pem
#          rests on the OPENSSLDIR check above (with SSL_CERT_FILE unset, the default location is
#          X509_get_default_cert_file(), OPENSSLDIR/cert.pem) and on smoke-mavericks.sh's s_client,
#          which runs with SSL_CERT_FILE unset through the installed link.
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
fail() { echo "FAIL: $1"; exit 1; }
skip() { echo "default-trust-test: skipped: $1"; exit 77; }
if [ $# -ge 1 ]; then
  [ -d "$1" ] || fail "no openssl35 tree at $1"
  P="$1"
else
  [ -n "${MAVERICKS_BUILD_ROOT:-}" ] || skip "no PREFIX, and MAVERICKS_BUILD_ROOT is unset"
  P="$MAVERICKS_BUILD_ROOT/openssl35/universal/usr/local/mavergreen/openssl35"
  [ -d "$P" ] || skip "no PREFIX, and no merged tree at $P (run build/build.sh)"
fi
P="$(cd "$P" && pwd -P)"
DIR=/usr/local/mavergreen/openssl35/etc/ssl
# spec: shipyard ruling 2026-12-14 (inter-product --pkg-only links are relative) -- ca-certs' registered bundle,
#       /usr/local/mavergreen/ca-certs/etc/openssl/certs/ca-certificates.crt, from $DIR.
CA_REL=../../../ca-certs/etc/openssl/certs/ca-certificates.crt
T="$(mktemp -d "${TMPDIR:-/tmp}/default-trust-test.XXXXXX")"; trap 'rm -rf "$T"' EXIT; T="$(cd "$T" && pwd -P)"

[ -f "$P/lib/libcrypto.3.dylib" ] || fail "$P has no lib/libcrypto.3.dylib"
[ -f "$P/etc/ssl/openssl.cnf" ] || fail "$P has no etc/ssl/openssl.cnf"
# spec: patches/0004-darwin-relocatable-dirs.patch -- libcrypto carries OPENSSLDIR as a bare string: the
#       version text is built at run time from the directory libcrypto settled on, and this one is
#       what it falls back to.
LC_ALL=C tr -c '[:print:]' '\n' < "$P/lib/libcrypto.3.dylib" | grep -E '^/.*/etc/ssl$' | LC_ALL=C sort -u > "$T/dirs"
[ "$(cat "$T/dirs")" = "$DIR" ] || fail "libcrypto's compiled-in OPENSSLDIR is '$(cat "$T/dirs" | xargs)', not $DIR"
echo "ok: libcrypto's OPENSSLDIR is $DIR"
if [ -e "$P/etc/ssl/cert.pem" ] || [ -L "$P/etc/ssl/cert.pem" ]; then
  [ -L "$P/etc/ssl/cert.pem" ] || fail "$P/etc/ssl/cert.pem is not a link"
  got="$(readlink "$P/etc/ssl/cert.pem")"
  [ "$got" = "$CA_REL" ] || fail "$P/etc/ssl/cert.pem points at '$got', not $CA_REL"
  echo "ok: cert.pem links to $CA_REL"
else
  echo "ok: the tree holds no cert.pem (a build tree or the standalone archive)"
fi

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
# spec: patches/0002-mavergreen-trust-libcrypto.patch -- a tree libcrypto finds itself in reads the
#       ca-certs beside it when there is one, else /usr/local/mavergreen/ca-certs. An empty sibling
#       (no var/trust) gives OpenSSL's default trust, which is what this test is about, whatever the
#       host has installed, provided no one else can write it (0002 applies 0004's rule);
#       libcrypto says so in one stderr line on macOS.
mkdir -p "$T/ca-certs" && chmod go-w "$T/ca-certs" || fail "cannot create $T/ca-certs, writable by no one else"
for d in bin lib etc; do cp -R "$P/$d" "$C/$d" || fail "cannot copy $P/$d"; done
rm -f "$C/etc/ssl/cert.pem"
OPENSSL_CONF="$C/etc/ssl/openssl.cnf"; SSL_CERT_FILE="$C/etc/ssl/cert.pem"; SSL_CERT_DIR="$C/etc/ssl/certs"
export OPENSSL_CONF SSL_CERT_FILE SSL_CERT_DIR
O="$C/bin/openssl"
F="$T/fixture"
mkdir -p "$F" || fail "cannot create $F"
cat > "$F/req.cnf" << 'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
CN = openssl35 default-trust-test
[root]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[leaf]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:leaf.invalid
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
"$O" req -config "$F/req.cnf" -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
  -subj "/CN=openssl35 default-trust-test root" -extensions root -keyout "$F/root.key" -out "$F/root.pem" > "$T/log" 2>&1 \
  || fail "the copy's openssl cannot make the fixture root: $(cat "$T/log")"
"$O" req -config "$F/req.cnf" -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
  -subj "/CN=leaf.invalid" -extensions leaf -CA "$F/root.pem" -CAkey "$F/root.key" \
  -keyout "$F/leaf.key" -out "$F/leaf.pem" > "$T/log" 2>&1 \
  || fail "the copy's openssl cannot make the fixture leaf: $(cat "$T/log")"

ln -s "$F/root.pem" "$C/etc/ssl/cert.pem" || fail "cannot link cert.pem to the fixture root"
"$O" verify "$F/leaf.pem" > "$T/out" 2>&1 \
  || fail "with cert.pem linked to the fixture root, default verification failed, so it does not read cert.pem: $(cat "$T/out")"
echo "ok: cert.pem linked to the fixture root: default verify: $(cat "$T/out")"

rm -f "$C/etc/ssl/cert.pem"
ln -s "$T/ca-certs-absent/ca-certificates.crt" "$C/etc/ssl/cert.pem" || fail "cannot link cert.pem to a missing file"
[ ! -e "$C/etc/ssl/cert.pem" ] || fail "cert.pem resolves, but must point at a missing file"
if "$O" verify "$F/leaf.pem" > "$T/out" 2>&1; then
  fail "with cert.pem pointing at a missing file, default verification still succeeded: $(cat "$T/out")"
fi
grep -q '^error 20 at 0 depth lookup' "$T/out" || fail "default verification failed, but not with error 20: $(cat "$T/out")"
echo "ok: cert.pem pointing at a missing file: default verify fails closed: $(grep '^error 20' "$T/out")"
"$O" verify -CAfile "$F/root.pem" "$F/leaf.pem" > "$T/out" 2>&1 \
  || fail "with cert.pem pointing at a missing file, -CAfile <fixture root> failed: $(cat "$T/out")"
echo "ok: cert.pem pointing at a missing file: verify -CAfile <fixture root>: $(cat "$T/out")"
echo "default-trust-test: ok ($HA, against $P)"
