#!/bin/sh
# platform: macOS-only -- runs the installed pkg and the unpacked standalone archive on two hosts: 10.9 x86_64,
#           in the on-mavericks job's guest, and macos-26 arm64, in the modern-smoke job
#   usage: sh tests/smoke-mavericks.sh VERSION
#          The on-mavericks and modern-smoke jobs' smoke, after each installs ca-certs and this run's
#          openssl35-VERSION.pkg. Nothing here may assume 10.9 or x86_64: the same checks prove the arm64
#          slice.
#          Each check reports ok or not ok, and any not ok exits 1:
#            every_bin_runs     every entry in /usr/local/mavergreen/openssl35/bin runs (openssl
#                               version, c_rehash -help); an entry with no smoke here fails
#            manifest_version   the installed manifest's version is VERSION
#            installed_version  /usr/local/mavergreen/bin/openssl-35 version prints "OpenSSL <upstream> ",
#                               the upstream part of VERSION
#            relocated_cli      the one $DIST/openssl35-VERSION-macos-*.tar.gz (DIST default: dist/ in
#                               the repo), unpacked in a fresh temp dir, runs bin/openssl version with every
#                               DYLD_* variable unset, and loads libssl and libcrypto from that dir alone
#            s_client           openssl-35 s_client -connect github.com:443 -servername github.com
#                               -verify_return_error </dev/null exits 0 within 30 s (network; ca-certs'
#                               bundle through the installed cert.pem); one still running then is killed
#                               and fails
#          Every DYLD_* and OPENSSL_* variable, SSL_CERT_FILE and SSL_CERT_DIR are unset first, so the
#          checks read the installed defaults and the unpacked tree, never the job's environment.
#          It never skips once given VERSION: in the guest a skip is a failure. With no VERSION, as
#          run-repo-tests.sh runs every test bare, it skips (77), since only the job knows the version.
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
[ $# -le 1 ] || { echo "usage: smoke-mavericks.sh VERSION" >&2; exit 2; }
[ $# -eq 1 ] || { echo "smoke-mavericks: skipped: no VERSION; the on-mavericks job passes the one it installed"; exit 77; }
V="$1"
case "$V" in
  *-mavericks.*) UPV="${V%-mavericks.*}" ;;
  *) echo "smoke-mavericks: VERSION '$V' is not <upstream>-mavericks.<n>" >&2; exit 2 ;;
esac
MG=/usr/local/mavergreen
S_CLIENT_SECONDS=30
PFX="$MG/openssl35"
DIST="${DIST:-$R/dist}"
T="$(mktemp -d "${TMPDIR:-/tmp}/smoke-mavericks.XXXXXX")"; trap 'rm -rf "$T"' EXIT; T="$(cd "$T" && pwd -P)"
for v in $(env | sed -n -e 's/^\(DYLD_[A-Za-z0-9_]*\)=.*/\1/p' -e 's/^\(OPENSSL_[A-Za-z0-9_]*\)=.*/\1/p'); do unset "$v"; done
unset SSL_CERT_FILE SSL_CERT_DIR
bad=0; failed=0
complain() { echo "FAIL: $1"; bad=1; }

test_every_bin_runs() {
  [ -d "$PFX/bin" ] || { complain "no $PFX/bin: the pkg is not installed"; return 0; }
  n=0
  for f in "$PFX"/bin/*; do
    [ -e "$f" ] || continue
    n=$((n + 1))
    case "${f##*/}" in
      openssl) set -- version ;;
      c_rehash) set -- -help ;;
      *) complain "bin/${f##*/} has no smoke here: add one"; continue ;;
    esac
    if "$f" "$@" > "$T/bin.out" 2>&1; then
      echo "  bin/${f##*/} $*: $(sed -n 1p "$T/bin.out")"
    else
      complain "bin/${f##*/} $* exited non-zero: $(cat "$T/bin.out")"
    fi
  done
  [ "$n" -gt 0 ] || complain "$PFX/bin is empty"
}

test_manifest_version() {
  M="$PFX/mavergreen.plist"
  [ -f "$M" ] || { complain "no $M: the pkg is not installed"; return 0; }
  got="$(awk '/<key>version<\/key>/ { on = 1; next } on { s = $0; sub(/.*<string>/, "", s); sub(/<\/string>.*/, "", s); print s; exit }' "$M")"
  [ "$got" = "$V" ] || complain "the installed manifest's version is '$got', not $V"
}

test_installed_version() {
  [ -x "$MG/bin/openssl-35" ] || { complain "no $MG/bin/openssl-35 in the link farm"; return 0; }
  out="$("$MG/bin/openssl-35" version 2>&1)" || { complain "openssl-35 version exited non-zero: $out"; return 0; }
  case "$out" in
    "OpenSSL $UPV "*) echo "  openssl-35 version: $out" ;;
    *) complain "openssl-35 version printed '$out', not OpenSSL $UPV" ;;
  esac
}

test_relocated_cli() {
  set -- "$DIST"/openssl35-"$V"-macos-*.tar.gz
  [ $# -eq 1 ] && [ -f "$1" ] || { complain "want exactly one openssl35-$V-macos-<arch>.tar.gz in $DIST, found: $*"; return 0; }
  U="$(mktemp -d "$T/relocated.XXXXXX")" || { complain "cannot make a fresh temp dir"; return 0; }
  tar -xzf "$1" -C "$U" || { complain "tar cannot unpack $1"; return 0; }
  O="$U/openssl35-$V/bin/openssl"
  [ -x "$O" ] || { complain "the archive has no openssl35-$V/bin/openssl"; return 0; }
  out="$("$O" version 2>&1)" || { complain "the unpacked bin/openssl version exited non-zero: $out"; return 0; }
  case "$out" in
    "OpenSSL $UPV "*) echo "  unpacked at $U: bin/openssl version: $out" ;;
    *) complain "the unpacked bin/openssl version printed '$out', not OpenSSL $UPV"; return 0 ;;
  esac
  DYLD_PRINT_LIBRARIES=1 "$O" version > /dev/null 2> "$T/dyld" || { complain "bin/openssl version failed when dyld listed its loads: $(cat "$T/dyld")"; return 0; }
  for l in libssl.3.dylib libcrypto.3.dylib; do
    grep "/$l\$" "$T/dyld" > "$T/lib" || { complain "dyld loaded no $l: $(cat "$T/dyld")"; continue; }
    if grep -v -F "$U/openssl35-$V/" "$T/lib" > "$T/odd"; then complain "$l was loaded from outside $U: $(cat "$T/odd")"; fi
  done
  [ "$bad" -ne 0 ] || echo "  libssl and libcrypto loaded from $U/openssl35-$V"
  # spec: build/package.sh c_rehash -- the archive's c_rehash takes OPENSSLDIR from its own tree's
  #       openssl, so unpacked by its user it rehashes that tree's etc/ssl/certs, not the pkg's.
  Q="$(cd "$U/openssl35-$V" && pwd -P)"
  d="$("$O" version -d 2>&1 | sed -n 's/^OPENSSLDIR: "\(.*\)"$/\1/p')"
  [ "$d" = "$Q/etc/ssl" ] || { complain "the unpacked openssl's OPENSSLDIR is '$d', not $Q/etc/ssl"; return 0; }
  mkdir -p "$d/certs" || { complain "cannot create $d/certs"; return 0; }
  "$O" req -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=c_rehash-smoke \
    -keyout "$T/cr.key" -out "$d/certs/smoke.pem" > "$T/cr.log" 2>&1 || { complain "cannot make a certificate: $(cat "$T/cr.log")"; return 0; }
  (unset SSL_CERT_DIR OPENSSL; "$U/openssl35-$V/bin/c_rehash") > "$T/cr.log" 2>&1 \
    || { complain "the unpacked c_rehash failed: $(cat "$T/cr.log")"; return 0; }
  grep -qxF "Doing $d/certs" "$T/cr.log" || { complain "the unpacked c_rehash did not rehash $d/certs: $(cat "$T/cr.log")"; return 0; }
  set -- "$d"/certs/*.0
  [ -L "$1" ] || { complain "the unpacked c_rehash made no hash link in $d/certs: $(ls -l "$d/certs")"; return 0; }
  echo "  c_rehash unpacked at $U rehashed its own $d/certs"
}

test_s_client() {
  [ -x "$MG/bin/openssl-35" ] || { complain "no $MG/bin/openssl-35 in the link farm"; return 0; }
  "$MG/bin/openssl-35" s_client -connect github.com:443 -servername github.com -verify_return_error < /dev/null > "$T/s_client" 2>&1 &
  pid=$!
  waited=0
  while kill -0 "$pid" 2> /dev/null; do
    if [ "$waited" -ge "$S_CLIENT_SECONDS" ]; then kill "$pid" 2> /dev/null || true; break; fi
    sleep 1
    waited=$((waited + 1))
  done
  if wait "$pid"; then st=0; else st=$?; fi
  if [ "$waited" -ge "$S_CLIENT_SECONDS" ]; then
    complain "openssl-35 s_client to github.com did not finish in ${S_CLIENT_SECONDS}s (status $st); its last lines: $(tail -n 15 "$T/s_client")"
  elif [ "$st" -eq 0 ]; then
    echo "  s_client: $(grep -m 1 'Verify return code' "$T/s_client" || echo 'exit 0')"
  else
    complain "openssl-35 s_client to github.com exited $st; its last lines: $(tail -n 15 "$T/s_client")"
  fi
}

for t in test_every_bin_runs test_manifest_version test_installed_version test_relocated_cli test_s_client; do
  bad=0
  "$t"
  if [ "$bad" -eq 0 ]; then echo "ok: $t"; else echo "not ok: $t"; failed=1; fi
done
[ "$failed" -eq 0 ] || exit 1
echo "smoke-mavericks: ok ($V)"
