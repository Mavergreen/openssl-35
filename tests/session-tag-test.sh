#!/bin/sh
# platform: host-agnostic
#   usage: sh tests/session-tag-test.sh
#          patches/0008-mavergreen-trust-resume-digests.patch adds a field to a serialized TLS session
#          (SSL_SESSION_ASN1 in ssl/ssl_asn1.c) at a context tag of its own. This fails if the
#          upstream OpenSSL that UPSTREAM_VERSION names, fetched and verified by build/fetch-source.sh
#          into a build root of its own, already tags a field of SSL_SESSION_ASN1 with that number,
#          or with any number above it, so that an OpenSSL bump that takes the tag is caught before
#          the patch reads upstream's field as ours. A field's tag is the last number on its
#          ASN1_EXP_OPT* or ASN1_IMP_OPT* line; 0008's is the one on a line it adds and not on a line
#          it removes (it also re-adds upstream's last field, with a comma).
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d "${TMPDIR:-/tmp}/session-tag-test.XXXXXX")"; trap 'rm -rf "$T"' EXIT; T="$(cd "$T" && pwd)"
fail() { echo "FAIL: $1"; exit 1; }
PATCH="$R/patches/0008-mavergreen-trust-resume-digests.patch"
[ -f "$PATCH" ] || fail "no patch at $PATCH"

tags() { sed -n 's/^[-+ ]*ASN1_[EI][XM]P_OPT[A-Z_]*(SSL_SESSION_ASN1, *[a-z_0-9]*, *[A-Za-z0-9_]*, *\([0-9][0-9]*\)).*/\1/p'; }

grep '^-' "$PATCH" | tags | sort > "$T/removed"
ours="$(grep '^+' "$PATCH" | tags | sort | comm -23 - "$T/removed")"
[ -n "$ours" ] && [ "$(printf '%s\n' "$ours" | wc -l | tr -d ' ')" = 1 ] \
  || fail "$PATCH adds no single tagged SSL_SESSION_ASN1 field (found: '$ours')"

src="$(MAVERICKS_BUILD_ROOT="$T/mbr" sh "$R/build/fetch-source.sh")" || fail "no verified upstream source"
[ -f "$src/ssl/ssl_asn1.c" ] || fail "upstream $src holds no ssl/ssl_asn1.c"
theirs="$(tags < "$src/ssl/ssl_asn1.c" | sort -n)"
[ -n "$theirs" ] || fail "found no tagged field in upstream's SSL_SESSION_ASN1: this test's reading of ssl_asn1.c is stale"
highest="$(printf '%s\n' "$theirs" | tail -n 1)"
[ "$highest" -lt "$ours" ] \
  || fail "upstream $(cat "$R/UPSTREAM_VERSION") tags an SSL_SESSION_ASN1 field [$highest], at or above 0008's [$ours]: move 0008's tag clear of upstream's"
echo "ok: upstream's SSL_SESSION_ASN1 tags end at [$highest], clear of 0008's [$ours]"
