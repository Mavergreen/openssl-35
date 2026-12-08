/*
 * Unit tests of the keychain-union core (patches/0001-x509-keychain-union-core.patch), built by
 * tests/trust-core-test.sh with the host's C compiler. The certificates are synthetic DER, only as
 * deep as the core reads (the TBSCertificate's issuer and subject), and the digest is a stand-in:
 * the core takes its SHA-256 from the caller, and libcrypto hands it the real one.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "keychain_union_core.h"

static int failures = 0;

#define CHECK(cond, what) \
    do { if (!(cond)) { printf("FAIL: %s: %s\n", current, what); failures++; } } while (0)

static const char *current = "";

typedef struct { unsigned char b[1024]; size_t n; } buf;

static void put(buf *o, const unsigned char *p, size_t n) { memcpy(o->b + o->n, p, n); o->n += n; }

static void tlv(buf *o, unsigned char tag, const buf *v)
{
    unsigned char h[4];
    size_t hn = 0;

    h[hn++] = tag;
    if (v->n < 128) {
        h[hn++] = (unsigned char)v->n;
    } else if (v->n < 256) {
        h[hn++] = 0x81;
        h[hn++] = (unsigned char)v->n;
    } else {
        h[hn++] = 0x82;
        h[hn++] = (unsigned char)(v->n >> 8);
        h[hn++] = (unsigned char)v->n;
    }
    put(o, h, hn);
    put(o, v->b, v->n);
}

static void name(buf *o, const char *cn)
{
    static const unsigned char oid[] = { 0x06, 0x03, 0x55, 0x04, 0x03 };
    buf s, atv, rdn;

    memset(&s, 0, sizeof(s));
    memset(&atv, 0, sizeof(atv));
    memset(&rdn, 0, sizeof(rdn));
    s.n = strlen(cn);
    memcpy(s.b, cn, s.n);
    put(&atv, oid, sizeof(oid));
    tlv(&atv, 0x0c, &s);
    tlv(&rdn, 0x30, &atv);
    { buf set; memset(&set, 0, sizeof(set)); tlv(&set, 0x31, &rdn); tlv(o, 0x30, &set); }
}

/* A certificate named subject, issued by issuer; serial tells two certificates apart. */
static buf *cert(const char *issuer, const char *subject, unsigned char serial)
{
    static const unsigned char version[] = { 0xa0, 0x03, 0x02, 0x01, 0x02 };
    static const unsigned char empty_seq[] = { 0x30, 0x00 };
    buf tbs, outer;
    buf *c = calloc(1, sizeof(*c));
    unsigned char ser[] = { 0x02, 0x01, 0 };

    ser[2] = serial;
    memset(&tbs, 0, sizeof(tbs));
    memset(&outer, 0, sizeof(outer));
    put(&tbs, version, sizeof(version));
    put(&tbs, ser, sizeof(ser));
    put(&tbs, empty_seq, sizeof(empty_seq));
    name(&tbs, issuer);
    put(&tbs, empty_seq, sizeof(empty_seq));
    name(&tbs, subject);
    put(&tbs, empty_seq, sizeof(empty_seq));
    tlv(&outer, 0x30, &tbs);
    put(&outer, empty_seq, sizeof(empty_seq));
    { static const unsigned char sig[] = { 0x03, 0x01, 0x00 }; put(&outer, sig, sizeof(sig)); }
    tlv(c, 0x30, &outer);
    return c;
}

static int fake_sha256(const unsigned char *d, size_t n, unsigned char md[32])
{
    unsigned long h = 2166136261UL;
    size_t i;

    for (i = 0; i < n; i++)
        h = ((h ^ d[i]) * 16777619UL) & 0xffffffffUL;
    for (i = 0; i < 32; i++) {
        h = ((h ^ (unsigned long)i) * 16777619UL) & 0xffffffffUL;
        md[i] = (unsigned char)(h >> 8);
    }
    return 1;
}

static OSSL_KCU_ENTRY e(const buf *c, int domain, int result)
{
    OSSL_KCU_ENTRY x;

    x.der = c->b;
    x.der_len = c->n;
    x.domain = domain;
    x.result = result;
    return x;
}

static int denied(const OSSL_KCU_TRUST *t, const buf *c)
{
    unsigned char md[32];

    fake_sha256(c->b, c->n, md);
    return ossl_kcu_denied(t, md);
}

/* 1 if c is an anchor, 2 if a TrustAsRoot one, 0 if not. */
static int anchored(const OSSL_KCU_TRUST *t, const OSSL_KCU_ENTRY *es, const buf *c)
{
    size_t i;

    for (i = 0; i < t->n_anchors; i++) {
        const OSSL_KCU_ENTRY *a = &es[t->anchors[i].entry];

        if (a->der_len == c->n && memcmp(a->der, c->b, c->n) == 0)
            return t->anchors[i].as_root ? 2 : 1;
    }
    return 0;
}

static int resolve(const OSSL_KCU_ENTRY *es, size_t n, OSSL_KCU_TRUST *t)
{
    memset(t, 0, sizeof(*t));
    if (!ossl_kcu_resolve(es, n, fake_sha256, t)) {
        printf("FAIL: %s: ossl_kcu_resolve failed\n", current);
        failures++;
        return 0;
    }
    return 1;
}

static void test_self_issued(void)
{
    buf *root = cert("Root", "Root", 1), *inter = cert("Root", "Inter", 2);
    char longcn[201];
    buf *big;
    int f0 = failures;

    current = "self-issued";
    memset(longcn, 'x', 200);
    longcn[200] = '\0';
    big = cert(longcn, longcn, 3);
    CHECK(ossl_kcu_self_issued(root->b, root->n) == 1, "a root is self-issued");
    CHECK(ossl_kcu_self_issued(inter->b, inter->n) == 0, "an intermediate is not");
    CHECK(ossl_kcu_self_issued(big->b, big->n) == 1, "long-form lengths are read");
    CHECK(ossl_kcu_self_issued(root->b, root->n - 3) == -1, "a truncated certificate is an error");
    CHECK(ossl_kcu_self_issued((const unsigned char *)"\x30\x84\xff\xff\xff\xff", 6) == -1,
        "a length past the end is an error");
    if (failures == f0) printf("ok: self-issued\n");
    free(root); free(inter); free(big);
}

/* The keychain's anchors and the bundle's together; a bundle certificate is dropped only by a Deny. */
static void test_union_with_bundle(void)
{
    buf *k1 = cert("K1", "K1", 1), *k2 = cert("K2", "K2", 2);
    buf *b1 = cert("B1", "B1", 3), *b2 = cert("B2", "B2", 4);
    const buf *bundle[3];
    OSSL_KCU_ENTRY es[3];
    OSSL_KCU_TRUST t;
    int f0 = failures, i, n = 0, have_k1 = 0, have_k2 = 0, have_b1 = 0, have_b2 = 0;

    current = "union of entries and bundle";
    bundle[0] = b1; bundle[1] = b2; bundle[2] = k1;
    es[0] = e(k1, OSSL_KCU_DOMAIN_SYSTEM, OSSL_KCU_TRUST_ROOT);
    es[1] = e(k2, OSSL_KCU_DOMAIN_ADMIN, OSSL_KCU_TRUST_ROOT);
    es[2] = e(b2, OSSL_KCU_DOMAIN_USER, OSSL_KCU_DENY);
    if (!resolve(es, 3, &t)) return;
    /* libcrypto's store holds both halves; the veto removes a denied one wherever it came from */
    for (i = 0; i < 2; i++)
        if (anchored(&t, es, i == 0 ? k1 : k2)) { n++; if (i == 0) have_k1 = 1; else have_k2 = 1; }
    for (i = 0; i < 3; i++)
        if (!denied(&t, bundle[i])) {
            n++;
            if (bundle[i] == b1) have_b1 = 1;
            if (bundle[i] == b2) have_b2 = 1;
        }
    CHECK(have_k1 && have_k2, "both keychain anchors are in the union");
    CHECK(have_b1, "a bundle-only certificate stays in the union");
    CHECK(!have_b2, "a bundle certificate the keychain denies is vetoed");
    CHECK(n == 4, "the union counts K1 (keychain and bundle), K2 and B1");
    CHECK(t.n_anchors == 2, "only keychain-trusted certificates come back as anchors");
    if (failures == f0) printf("ok: union of entries and bundle\n");
    ossl_kcu_trust_free(&t);
    free(k1); free(k2); free(b1); free(b2);
}

static void test_deny(void)
{
    buf *root = cert("Root", "Root", 1), *other = cert("Other", "Other", 2);
    OSSL_KCU_ENTRY es[3];
    OSSL_KCU_TRUST t;
    int f0 = failures;

    current = "Deny removes an anchor";
    es[0] = e(root, OSSL_KCU_DOMAIN_SYSTEM, OSSL_KCU_TRUST_ROOT);
    es[1] = e(root, OSSL_KCU_DOMAIN_USER, OSSL_KCU_DENY);
    es[2] = e(other, OSSL_KCU_DOMAIN_SYSTEM, OSSL_KCU_TRUST_ROOT);
    if (!resolve(es, 3, &t)) return;
    CHECK(!anchored(&t, es, root), "a denied system root is not an anchor");
    CHECK(denied(&t, root), "a denied root is in the deny set");
    CHECK(anchored(&t, es, other) == 1, "another system root stays an anchor");
    CHECK(!denied(&t, other), "another system root is not denied");
    CHECK(t.n_deny == 1, "the deny set holds one digest");
    if (failures == f0) printf("ok: Deny removes an anchor and enters the deny set\n");
    ossl_kcu_trust_free(&t);
    free(root); free(other);
}

static void test_precedence(void)
{
    buf *a = cert("A", "A", 1), *b = cert("B", "B", 2), *c = cert("C", "C", 3), *d = cert("D", "D", 4);
    OSSL_KCU_ENTRY es[9];
    OSSL_KCU_TRUST t;
    int f0 = failures;

    current = "user over admin over system";
    /* A: the user's TrustRoot beats the admin's Deny */
    es[0] = e(a, OSSL_KCU_DOMAIN_ADMIN, OSSL_KCU_DENY);
    es[1] = e(a, OSSL_KCU_DOMAIN_USER, OSSL_KCU_TRUST_ROOT);
    /* B: the user's Deny beats the admin's TrustRoot and the system's */
    es[2] = e(b, OSSL_KCU_DOMAIN_SYSTEM, OSSL_KCU_TRUST_ROOT);
    es[3] = e(b, OSSL_KCU_DOMAIN_ADMIN, OSSL_KCU_TRUST_ROOT);
    es[4] = e(b, OSSL_KCU_DOMAIN_USER, OSSL_KCU_DENY);
    /* C: the admin's Deny beats the system */
    es[5] = e(c, OSSL_KCU_DOMAIN_SYSTEM, OSSL_KCU_TRUST_ROOT);
    es[6] = e(c, OSSL_KCU_DOMAIN_ADMIN, OSSL_KCU_DENY);
    /* D: a user setting with no SSL result falls through to the admin's Deny */
    es[7] = e(d, OSSL_KCU_DOMAIN_USER, OSSL_KCU_UNSPECIFIED);
    es[8] = e(d, OSSL_KCU_DOMAIN_ADMIN, OSSL_KCU_DENY);
    if (!resolve(es, 9, &t)) return;
    CHECK(anchored(&t, es, a) == 1 && !denied(&t, a), "user TrustRoot over admin Deny");
    CHECK(!anchored(&t, es, b) && denied(&t, b), "user Deny over admin and system TrustRoot");
    CHECK(!anchored(&t, es, c) && denied(&t, c), "admin Deny over system");
    CHECK(!anchored(&t, es, d) && denied(&t, d), "user Unspecified falls through to admin Deny");
    if (failures == f0) printf("ok: user over admin over system precedence\n");
    ossl_kcu_trust_free(&t);
    free(a); free(b); free(c); free(d);
}

static void test_root_vs_as_root(void)
{
    buf *root = cert("Root", "Root", 1), *inter = cert("Root", "Inter", 2);
    buf *root2 = cert("Root2", "Root2", 3), *inter2 = cert("Root2", "Inter2", 4);
    OSSL_KCU_ENTRY es[4];
    OSSL_KCU_TRUST t;
    int f0 = failures;

    current = "TrustRoot and TrustAsRoot";
    es[0] = e(root, OSSL_KCU_DOMAIN_ADMIN, OSSL_KCU_TRUST_ROOT);
    es[1] = e(inter, OSSL_KCU_DOMAIN_ADMIN, OSSL_KCU_TRUST_AS_ROOT);
    es[2] = e(root2, OSSL_KCU_DOMAIN_USER, OSSL_KCU_TRUST_AS_ROOT);
    es[3] = e(inter2, OSSL_KCU_DOMAIN_USER, OSSL_KCU_TRUST_ROOT);
    if (!resolve(es, 4, &t)) return;
    CHECK(anchored(&t, es, root) == 1, "TrustRoot anchors a self-signed certificate");
    CHECK(anchored(&t, es, inter) == 2, "TrustAsRoot anchors a non-self-signed one, marked as such");
    CHECK(!anchored(&t, es, root2), "TrustAsRoot does not anchor a self-signed certificate");
    CHECK(!anchored(&t, es, inter2), "TrustRoot does not anchor a non-self-signed certificate");
    CHECK(t.n_deny == 0, "nothing is denied");
    if (failures == f0) printf("ok: TrustAsRoot vs TrustRoot\n");
    ossl_kcu_trust_free(&t);
    free(root); free(inter); free(root2); free(inter2);
}

static void test_unspecified(void)
{
    buf *a = cert("A", "A", 1), *b = cert("B", "B", 2), *junk = cert("J", "J", 3);
    OSSL_KCU_ENTRY es[4];
    OSSL_KCU_TRUST t;
    int f0 = failures;

    current = "Unspecified ignored";
    es[0] = e(a, OSSL_KCU_DOMAIN_USER, OSSL_KCU_UNSPECIFIED);
    es[1] = e(b, OSSL_KCU_DOMAIN_ADMIN, OSSL_KCU_INVALID);
    es[2] = e(junk, OSSL_KCU_DOMAIN_ADMIN, OSSL_KCU_TRUST_ROOT);
    es[2].der_len = 7; /* unparseable: no anchor */
    es[3] = e(a, OSSL_KCU_DOMAIN_ADMIN, OSSL_KCU_UNSPECIFIED);
    if (!resolve(es, 4, &t)) return;
    CHECK(t.n_anchors == 0, "Unspecified, Invalid and an unparseable certificate anchor nothing");
    CHECK(t.n_deny == 0, "nor are they denied");
    if (failures == f0) printf("ok: Unspecified ignored\n");
    ossl_kcu_trust_free(&t);
    free(a); free(b); free(junk);
}

static void test_skipped_domain(void)
{
    buf *sys = cert("Sys", "Sys", 1), *bad = cert("Bad", "Bad", 2), *bad2 = cert("Bad2", "Bad2", 3);
    OSSL_KCU_ENTRY es[3];
    OSSL_KCU_TRUST t;
    int f0 = failures;

    current = "a skipped domain";
    /* the user domain failed to enumerate, so none of its entries are here */
    es[0] = e(sys, OSSL_KCU_DOMAIN_SYSTEM, OSSL_KCU_TRUST_ROOT);
    es[1] = e(bad, OSSL_KCU_DOMAIN_ADMIN, OSSL_KCU_DENY);
    es[2] = e(bad2, OSSL_KCU_DOMAIN_ADMIN, OSSL_KCU_DENY);
    es[2].der_len = 7; /* a Deny needs no parse: its digest is enough */
    if (!resolve(es, 3, &t)) return;
    CHECK(anchored(&t, es, sys) == 1, "the system domain's anchors remain");
    CHECK(denied(&t, bad), "the admin domain's Deny still vetoes");
    CHECK(t.n_deny == 2, "an unparseable Deny is denied too");
    if (failures == f0) printf("ok: a skipped domain still leaves the other domains' denies\n");
    ossl_kcu_trust_free(&t);
    memset(&t, 0, sizeof(t));
    current = "no entries";
    f0 = failures;
    if (!resolve(es, 0, &t)) return;
    CHECK(t.n_anchors == 0 && t.n_deny == 0, "no entries, no anchors and no denies");
    CHECK(!denied(&t, sys), "an empty deny set denies nothing");
    if (failures == f0) printf("ok: no entries (off a Mac, or every domain skipped)\n");
    ossl_kcu_trust_free(&t);
    free(sys); free(bad); free(bad2);
}

static void test_duplicates(void)
{
    buf *root = cert("Root", "Root", 1), *bad = cert("Bad", "Bad", 2);
    OSSL_KCU_ENTRY es[5];
    OSSL_KCU_TRUST t;
    int f0 = failures;

    current = "duplicates";
    es[0] = e(root, OSSL_KCU_DOMAIN_SYSTEM, OSSL_KCU_TRUST_ROOT);
    es[1] = e(root, OSSL_KCU_DOMAIN_ADMIN, OSSL_KCU_TRUST_ROOT);
    es[2] = e(root, OSSL_KCU_DOMAIN_USER, OSSL_KCU_TRUST_ROOT);
    es[3] = e(bad, OSSL_KCU_DOMAIN_USER, OSSL_KCU_DENY);
    es[4] = e(bad, OSSL_KCU_DOMAIN_ADMIN, OSSL_KCU_DENY);
    if (!resolve(es, 5, &t)) return;
    CHECK(t.n_anchors == 1, "a certificate trusted in three domains is one anchor");
    CHECK(t.n_deny == 1, "a certificate denied in two domains is one digest");
    if (failures == f0) printf("ok: duplicates\n");
    ossl_kcu_trust_free(&t);
    free(root); free(bad);
}

int main(void)
{
    test_self_issued();
    test_union_with_bundle();
    test_deny();
    test_precedence();
    test_root_vs_as_root();
    test_unspecified();
    test_skipped_domain();
    test_duplicates();
    if (failures != 0) {
        printf("%d check(s) failed\n", failures);
        return 1;
    }
    return 0;
}
