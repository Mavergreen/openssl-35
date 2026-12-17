/*
 * The consumer side of ca-certs' trust table, for tests/trust-consumer-test.sh: verifies a chain
 * (leaf first, then intermediates) for trust-case.test as a TLS server certificate, and prints
 * exactly one verdict line on stdout: accept, untrusted, denied or store-broken. It writes nothing
 * to stderr itself, so whatever is there came from libcrypto.
 *
 *   trust-consumer-driver [-CAfile FILE [-defaults]] [-dane-ee] [-always-ok] [-twice] CHAIN.pem
 *
 * The store is libcrypto's default (X509_STORE_set_default_paths), or with -CAfile only that file,
 * or with -CAfile and -defaults that file first and then the defaults.
 * -dane-ee verifies through an SSL whose only TLSA record is DANE-EE 3 1 1 for the leaf's key.
 * -always-ok verifies with a callback that lets every error pass, as node's TLS client does, and
 * takes the verdict from the last error alone, as SSL_get_verify_result reports it.
 * -twice verifies, prints, waits for a line on stdin, then verifies again with a fresh store.
 */
#include <stdio.h>
#include <string.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

static const char *cafile = NULL;
static const char *extra_host = NULL;
static const char *ip = NULL;
static int no_host = 0;
static int dane_ee = 0;
static int defaults_too = 0;
static int always_ok = 0;

static int let_pass(int ok, X509_STORE_CTX *ctx)
{
    (void)ok;
    (void)ctx;
    return 1;
}

static const char *verdict(int ok, int err)
{
    if (ok > 0)
        return "accept";
    if (err == X509_V_ERR_CERT_REJECTED)
        return "denied";
    if (err == X509_V_ERR_UNSPECIFIED)
        return "store-broken";
    return "untrusted";
}

static const char *verify_once(X509 *leaf, STACK_OF(X509) *rest)
{
    X509_STORE *store = X509_STORE_new();
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    SSL_CTX *sctx = NULL;
    SSL *ssl = NULL;
    const char *v = "untrusted";
    int ok;

    if (store == NULL || ctx == NULL)
        goto done;
    if (cafile != NULL)
        (void)X509_STORE_load_file(store, cafile);
    if (cafile == NULL || defaults_too)
        (void)X509_STORE_set_default_paths(store);
    if (!X509_STORE_CTX_init(ctx, store, leaf, rest))
        goto done;
    X509_STORE_CTX_set_purpose(ctx, X509_PURPOSE_SSL_SERVER);
    if (always_ok)
        X509_STORE_CTX_set_verify_cb(ctx, let_pass);
    if (dane_ee) {
        unsigned char *spki = NULL, md[EVP_MAX_MD_SIZE];
        unsigned int mdlen = 0;
        int n = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(leaf), &spki);

        if (n <= 0 || !EVP_Digest(spki, (size_t)n, md, &mdlen, EVP_sha256(), NULL)) {
            OPENSSL_free(spki);
            goto done;
        }
        OPENSSL_free(spki);
        if ((sctx = SSL_CTX_new(TLS_client_method())) == NULL || SSL_CTX_dane_enable(sctx) <= 0
            || (ssl = SSL_new(sctx)) == NULL || SSL_dane_enable(ssl, "trust-case.test") <= 0
            || SSL_dane_tlsa_add(ssl, 3, 1, 1, md, mdlen) <= 0)
            goto done;
        X509_STORE_CTX_set0_dane(ctx, SSL_get0_dane(ssl));
    } else if (!no_host && !X509_VERIFY_PARAM_set1_host(X509_STORE_CTX_get0_param(ctx), "trust-case.test", 0)) {
        goto done;
    }
    if (extra_host != NULL && !X509_VERIFY_PARAM_add1_host(X509_STORE_CTX_get0_param(ctx), extra_host, 0))
        goto done;
    if (ip != NULL && !X509_VERIFY_PARAM_set1_ip_asc(X509_STORE_CTX_get0_param(ctx), ip))
        goto done;
    ok = X509_verify_cert(ctx);
    if (always_ok && ok > 0)
        ok = X509_STORE_CTX_get_error(ctx) == X509_V_OK;
    v = verdict(ok, X509_STORE_CTX_get_error(ctx));
 done:
    ERR_clear_error();
    SSL_free(ssl);
    SSL_CTX_free(sctx);
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    return v;
}

int main(int argc, char **argv)
{
    int i, twice = 0;
    FILE *f;
    X509 *x, *leaf = NULL;
    STACK_OF(X509) *rest = sk_X509_new_null();
    char line[16];

    for (i = 1; i < argc - 1; i++) {
        if (strcmp(argv[i], "-CAfile") == 0 && i + 1 < argc - 1)
            cafile = argv[++i];
        else if (strcmp(argv[i], "-no-host") == 0)
            no_host = 1;
        else if (strcmp(argv[i], "-add-host") == 0 && i + 1 < argc - 1)
            extra_host = argv[++i];
        else if (strcmp(argv[i], "-ip") == 0 && i + 1 < argc - 1)
            ip = argv[++i];
        else if (strcmp(argv[i], "-defaults") == 0)
            defaults_too = 1;
        else if (strcmp(argv[i], "-dane-ee") == 0)
            dane_ee = 1;
        else if (strcmp(argv[i], "-always-ok") == 0)
            always_ok = 1;
        else if (strcmp(argv[i], "-twice") == 0)
            twice = 1;
        else
            return 2;
    }
    if (i != argc - 1 || rest == NULL || (f = fopen(argv[i], "r")) == NULL)
        return 2;
    while ((x = PEM_read_X509(f, NULL, NULL, NULL)) != NULL) {
        if (leaf == NULL)
            leaf = x;
        else
            sk_X509_push(rest, x);
    }
    fclose(f);
    ERR_clear_error();
    if (leaf == NULL)
        return 2;
    printf("%s\n", verify_once(leaf, rest));
    fflush(stdout);
    if (twice) {
        if (fgets(line, sizeof(line), stdin) == NULL)
            return 2;
        printf("%s\n", verify_once(leaf, rest));
    }
    X509_free(leaf);
    sk_X509_pop_free(rest, X509_free);
    return 0;
}
