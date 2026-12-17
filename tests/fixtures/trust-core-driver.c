/*
 * Unit tests of the compiled-trust core (patches/0001-mavergreen-trust-core.patch), built by
 * tests/trust-core-test.sh with the host's C compiler: the format line, the deny file, and which
 * build directory a process reads. argv[1] is an empty scratch directory for the directory cases.
 * Each case prints "ok: <name>" or "FAIL: <name>: <what>".
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <unistd.h>
#include <sys/stat.h>
#include "mavergreen_trust_core.h"

static int failures = 0;
static const char *current = "";
static int case_failed = 0;

#define CHECK(cond, what) \
    do { if (!(cond)) { printf("FAIL: %s: %s\n", current, what); failures++; case_failed = 1; } } while (0)

static void begin(const char *name) { current = name; case_failed = 0; }
static void end(void) { if (!case_failed) printf("ok: %s\n", current); }

static int fmt(const char *s) { return ossl_mgt_format(s, strlen(s)); }

static int deny_v(const char *s, int format, OSSL_MGT_DENY *d) { return ossl_mgt_deny_parse(s, strlen(s), format, d); }

static int deny(const char *s, OSSL_MGT_DENY *d) { return deny_v(s, 1, d); }

static const char H64[] = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
static const char H40[] = "0123456789abcdef0123456789abcdef01234567";

static void unhex(const char *h, unsigned char *out, size_t n)
{
    size_t i;
    unsigned int v;

    for (i = 0; i < n; i++) {
        sscanf(h + 2 * i, "%2x", &v);
        out[i] = (unsigned char)v;
    }
}

static int malformed_v(const char *s, int format)
{
    OSSL_MGT_DENY d;
    int r = deny_v(s, format, &d);

    if (r)
        ossl_mgt_deny_free(&d);
    return r == 0;
}

static int malformed(const char *s) { return malformed_v(s, 1) && malformed_v(s, 2); }

static void mk(const char *path) { mkdir(path, 0755); }

static void link_to(const char *target, const char *linkpath) { unlink(linkpath); symlink(target, linkpath); }

int main(int argc, char **argv)
{
    char root[PATH_MAX], p[2 * PATH_MAX], q[2 * PATH_MAX], got[2 * PATH_MAX], want[2 * PATH_MAX];
    unsigned long uid = (unsigned long)getuid();
    OSSL_MGT_DENY d;
    unsigned char s256[OSSL_MGT_SHA256_LEN], s1[OSSL_MGT_SHA1_LEN], other256[OSSL_MGT_SHA256_LEN];
    char line[512];

    if (argc != 2 || realpath(argv[1], root) == NULL) {
        printf("FAIL: usage: trust-core-driver SCRATCHDIR\n");
        return 2;
    }

    begin("format line");
    CHECK(fmt("mavergreen-trust 1\n") == 1, "with LF");
    CHECK(fmt("mavergreen-trust 1") == 1, "at EOF");
    CHECK(fmt("mavergreen-trust 1\nanything\n") == 1, "later lines are not the format's");
    CHECK(fmt("mavergreen-trust 2\n") == 2, "version 2");
    CHECK(fmt("mavergreen-trust 2") == 2, "version 2 at EOF");
    CHECK(fmt("mavergreen-trust 3\n") == 3, "version 3");
    CHECK(fmt("mavergreen-trust 4\n") == 0, "version 4");
    CHECK(fmt("mavergreen-trust 0\n") == 0, "version 0");
    CHECK(fmt("mavergreen-trust 20\n") == 0, "version 20");
    CHECK(fmt("mavergreen-trust 1 \n") == 0, "trailing space");
    CHECK(fmt("mavergreen-trust 1\r\n") == 0, "CRLF");
    CHECK(fmt("mavergreen-trust 10\n") == 0, "version 10");
    CHECK(fmt("") == 0, "empty");
    end();

    begin("deny: empty and comments");
    CHECK(deny("", &d) == 1 && d.count == 0, "an empty deny is well-formed and empty");
    ossl_mgt_deny_free(&d);
    CHECK(deny("# only a comment\n\n\n", &d) == 1 && d.count == 0, "comments and blanks");
    ossl_mgt_deny_free(&d);
    end();

    begin("deny: entries found");
    snprintf(line, sizeof(line), "# c\n\nsha256 %s\nsha1 %s\n", H64, H40);
    unhex(H64, s256, sizeof(s256));
    unhex(H40, s1, sizeof(s1));
    memset(other256, 0x5a, sizeof(other256));
    CHECK(deny(line, &d) == 1, "parses");
    CHECK(d.count == 2, "one of each");
    CHECK(ossl_mgt_deny_has(&d, s256, NULL, NULL, NULL) == 1, "the sha256 is denied");
    CHECK(ossl_mgt_deny_has(&d, NULL, s1, NULL, NULL) == 1, "the sha1 is denied");
    CHECK(ossl_mgt_deny_has(&d, other256, NULL, NULL, NULL) == 0, "another digest is not");
    CHECK(ossl_mgt_deny_has(&d, NULL, NULL, s256, NULL) == 0, "a sha256 line does not deny that tbs-sha256");
    ossl_mgt_deny_free(&d);
    snprintf(line, sizeof(line), "sha1 %s", H40);
    CHECK(deny(line, &d) == 1 && d.count == 1, "a last line without LF");
    ossl_mgt_deny_free(&d);
    end();

    begin("deny: tbs-sha256 in format 2");
    snprintf(line, sizeof(line), "sha256 %s\ntbs-sha256 %s\n", H64, "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a");
    CHECK(deny_v(line, 2, &d) == 1, "parses");
    CHECK(d.count == 2 && d.has_tbs, "one sha256, one tbs-sha256");
    CHECK(ossl_mgt_deny_has(&d, NULL, NULL, other256, NULL) == 1, "the tbs-sha256 is denied");
    CHECK(ossl_mgt_deny_has(&d, NULL, NULL, s256, NULL) == 0, "a sha256 line does not deny that tbs-sha256");
    CHECK(ossl_mgt_deny_has(&d, other256, NULL, NULL, NULL) == 0, "a tbs-sha256 line does not deny that sha256");
    ossl_mgt_deny_free(&d);
    snprintf(line, sizeof(line), "sha256 %s\nsha1 %s\n", H64, H40);
    CHECK(deny_v(line, 2, &d) == 1 && !d.has_tbs, "format 2 without tbs lines");
    ossl_mgt_deny_free(&d);
    snprintf(line, sizeof(line), "tbs-sha256 %s\n", H64);
    CHECK(malformed_v(line, 1), "a tbs-sha256 line in a format-1 store");
    snprintf(line, sizeof(line), "tbs-sha256 %.63s\n", H64);
    CHECK(malformed_v(line, 2), "tbs-sha256 with 63 digits");
    snprintf(line, sizeof(line), "tbs-sha256 %s\n", "00112233445566778899AABBCCDDEEFF00112233445566778899aabbccddeeff");
    CHECK(malformed_v(line, 2), "tbs-sha256 uppercase hex");
    snprintf(line, sizeof(line), "tbs-sha1 %s\n", H40);
    CHECK(malformed_v(line, 2), "tbs-sha1");
    end();

    begin("deny: host rules in format 3");
    snprintf(line, sizeof(line), "host a-b_1.test sha256 %s\nhost other.test sha1 %s\nhost tbs.test tbs-sha256 %s", H64, H40, H64);
    CHECK(malformed_v(line, 1) && malformed_v(line, 2), "no scope before format 3");
    CHECK(deny_v(line, 3, &d) == 1, "parses");
    CHECK(ossl_mgt_deny_has(&d, s256, NULL, NULL, "A-B_1.TeSt."), "case and terminal dot");
    CHECK(ossl_mgt_deny_has(&d, NULL, s1, NULL, "other.test"), "sha1");
    CHECK(ossl_mgt_deny_has(&d, NULL, NULL, s256, "tbs.test"), "tbs-sha256");
    CHECK(!ossl_mgt_deny_has(&d, s256, s1, s256, "sub.other.test"), "no suffix match");
    CHECK(!ossl_mgt_deny_has(&d, s256, NULL, NULL, "tbs.test"), "no digest type confusion");
    CHECK(ossl_mgt_deny_has(&d, s256, NULL, NULL, NULL), "unknown peer");
    CHECK(!ossl_mgt_deny_has(&d, other256, NULL, NULL, NULL), "unknown peer with unrelated hash");
    ossl_mgt_deny_free(&d);
    {
        const char *bad[] = {"", "A", "trailing.", "*.test", "a:b", "a/b", "a b", "a\t", "a\377"};
        size_t i;

        for (i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
            snprintf(line, sizeof(line), "host %s sha1 %s", bad[i], H40);
            CHECK(malformed_v(line, 3), "invalid host");
        }
    }
    snprintf(line, sizeof(line), "host %0253d sha1 %s", 1, H40);
    CHECK(deny_v(line, 3, &d) == 1, "253 bytes");
    ossl_mgt_deny_free(&d);
    snprintf(line, sizeof(line), "host %0254d sha1 %s", 1, H40);
    CHECK(malformed_v(line, 3), "254 bytes");
    snprintf(line, sizeof(line), "host other.test sha1 %s\nsha256 %s", H40, H64);
    CHECK(deny_v(line, 3, &d) == 1 && ossl_mgt_deny_has(&d, s256, NULL, NULL, "a.test"), "global denial");
    ossl_mgt_deny_free(&d);
    end();

    begin("deny: malformed");
    snprintf(line, sizeof(line), "sha256 %s\n", "00112233445566778899AABBCCDDEEFF00112233445566778899aabbccddeeff");
    CHECK(malformed(line), "uppercase hex");
    snprintf(line, sizeof(line), "sha256 %s \n", H64);
    CHECK(malformed(line), "trailing space");
    snprintf(line, sizeof(line), "sha256 %s\r\n", H64);
    CHECK(malformed(line), "CRLF");
    snprintf(line, sizeof(line), "sha256 %.63s\n", H64);
    CHECK(malformed(line), "63 hex digits");
    snprintf(line, sizeof(line), "sha1 %s\n", H64);
    CHECK(malformed(line), "sha1 with 64 digits");
    snprintf(line, sizeof(line), "md5 %.32s\n", H64);
    CHECK(malformed(line), "md5");
    snprintf(line, sizeof(line), " sha1 %s\n", H40);
    CHECK(malformed(line), "leading space");
    CHECK(malformed("bogus\n"), "a word");
    end();

    begin("dir: uid over system");
    snprintf(p, sizeof(p), "%s/a", root); mk(p);
    snprintf(p, sizeof(p), "%s/a/var", root); mk(p);
    snprintf(p, sizeof(p), "%s/a/var/trust", root); mk(p);
    snprintf(p, sizeof(p), "%s/a/var/trust/system", root); mk(p);
    snprintf(p, sizeof(p), "%s/a/var/trust/system/b1", root); mk(p);
    snprintf(q, sizeof(q), "%s/a/var/trust/system/current", root); link_to("b1", q);
    snprintf(p, sizeof(p), "%s/a/var/trust/uid", root); mk(p);
    snprintf(p, sizeof(p), "%s/a/var/trust/uid/%lu", root, uid); mk(p);
    snprintf(p, sizeof(p), "%s/a/var/trust/uid/%lu/b2", root, uid); mk(p);
    snprintf(q, sizeof(q), "%s/a/var/trust/uid/%lu/current", root, uid); link_to("b2", q);
    snprintf(p, sizeof(p), "%s/a", root);
    CHECK(ossl_mgt_choose_dir(p, uid, got, sizeof(got)) == OSSL_MGT_PRESENT, "present");
    snprintf(want, sizeof(want), "%s/a/var/trust/uid/%lu/b2", root, uid);
    CHECK(strcmp(got, want) == 0, "the uid's build, resolved");
    end();

    begin("dir: system when the uid has none");
    snprintf(q, sizeof(q), "%s/a/var/trust/uid/%lu/current", root, uid); unlink(q);
    snprintf(p, sizeof(p), "%s/a/var/trust/uid/%lu/b2", root, uid); rmdir(p);
    snprintf(p, sizeof(p), "%s/a/var/trust/uid/%lu", root, uid); rmdir(p);
    snprintf(p, sizeof(p), "%s/a", root);
    CHECK(ossl_mgt_choose_dir(p, uid, got, sizeof(got)) == OSSL_MGT_PRESENT, "present");
    snprintf(want, sizeof(want), "%s/a/var/trust/system/b1", root);
    CHECK(strcmp(got, want) == 0, "the system build, resolved");
    end();

    begin("dir: no var/trust is absent");
    snprintf(p, sizeof(p), "%s/none", root); mk(p);
    CHECK(ossl_mgt_choose_dir(p, uid, got, sizeof(got)) == OSSL_MGT_ABSENT, "absent");
    snprintf(p, sizeof(p), "%s/does-not-exist", root);
    CHECK(ossl_mgt_choose_dir(p, uid, got, sizeof(got)) == OSSL_MGT_ABSENT, "no root at all is absent");
    end();

    begin("dir: no system build is broken");
    snprintf(q, sizeof(q), "%s/a/var/trust/system/current", root); unlink(q);
    snprintf(p, sizeof(p), "%s/a", root);
    CHECK(ossl_mgt_choose_dir(p, uid, got, sizeof(got)) == OSSL_MGT_BROKEN, "broken");
    snprintf(want, sizeof(want), "%s/a/var/trust/system/current", root);
    CHECK(strcmp(got, want) == 0, "names the missing current");
    end();

    if (getuid() != 0) {
        begin("dir: an unreadable var/trust is broken");
        snprintf(p, sizeof(p), "%s/a/var/trust", root);
        chmod(p, 0);
        snprintf(q, sizeof(q), "%s/a", root);
        CHECK(ossl_mgt_choose_dir(q, uid, got, sizeof(got)) == OSSL_MGT_BROKEN, "broken");
        chmod(p, 0755);
        end();
    } else {
        printf("not run (root): dir: an unreadable var/trust is broken\n");
    }

    return failures != 0;
}
