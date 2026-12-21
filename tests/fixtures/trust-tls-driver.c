/* Two in-memory TLS clients share a session, with explicit trust. */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

static const char *mode;
static X509 *substitute;
/* permissive-depth: the exact words its refusal must carry */
static char expect_text[256];

static int let_pass(int ok, X509_STORE_CTX *ctx)
{
    (void)ok;
    (void)ctx;
    return 1;
}

/* An application's own verifier failing with X509_V_ERR_UNSPECIFIED, on a store that is not broken. */
static int fail_unspecified(X509_STORE_CTX *ctx, void *arg)
{
    (void)arg;
    X509_STORE_CTX_set_error(ctx, X509_V_ERR_UNSPECIFIED);
    return 0;
}

static int rewrite_name(int ok, X509_STORE_CTX *ctx)
{
    (void)ok;
    return X509_VERIFY_PARAM_set1_host(X509_STORE_CTX_get0_param(ctx), "allowed.test", 0);
}

static int accept_all(X509_STORE_CTX *ctx, void *arg)
{
    (void)arg;

    if (substitute != NULL) {
        STACK_OF(X509) *chain = sk_X509_new_null();

        if (chain == NULL || !sk_X509_push(chain, substitute) || !X509_up_ref(substitute)) {
            sk_X509_free(chain);
            return 0;
        }
        X509_STORE_CTX_set0_verified_chain(ctx, chain);
    }
    if (strcmp(mode, "clear") == 0)
        X509_STORE_CTX_set0_param(ctx, NULL);
    if (strcmp(mode, "replace") == 0) {
        X509_VERIFY_PARAM *param = X509_VERIFY_PARAM_new();

        if (param == NULL || !X509_VERIFY_PARAM_set1_host(param, "allowed.test", 0)) {
            X509_VERIFY_PARAM_free(param);
            return 0;
        }
        X509_STORE_CTX_set0_param(ctx, param);
    }
    return 1;
}

/*
 * spec: ca-certs CONSUMER.md 3 and 5 ("the refusal reads 'denied'", "Denied is the last word") --
 * every refusal ca-certs makes says why: a deny with X509_V_ERR_CERT_REJECTED, a broken store with
 * X509_V_ERR_UNSPECIFIED and mgt_say's words, a resumption after the policy changed with a restart.
 */
#define DENIED "denied by ca-certs: certificate at depth 0, sha256 "
#define BROKEN "ca-certs store is broken: "
#define CHANGED "ca-certs trust changed since this process read it: restart the program to use it"

static int names_refusal(const char *why)
{
    const char *data = NULL;
    int flags = 0;

    return ERR_GET_REASON(ERR_peek_last_error_data(&data, &flags)) == SSL_R_CERTIFICATE_VERIFY_FAILED
        && (flags & ERR_TXT_STRING) != 0 && data != NULL && strstr(data, why) != NULL;
}

/* Whether the last error carries any of ca-certs' words. */
static int mentions_ca_certs(void)
{
    const char *data = NULL;
    int flags = 0;

    ERR_peek_last_error_data(&data, &flags);
    return (flags & ERR_TXT_STRING) != 0 && data != NULL && strstr(data, "ca-certs") != NULL;
}

/* The verify result and words this mode's refusal must have. */
static int refused_as_expected(SSL *ssl)
{
    long v = SSL_get_verify_result(ssl);

    /* A refusal ca-certs did not make keeps upstream's bare error. */
    if (strcmp(mode, "untrusted") == 0)
        return v != X509_V_OK && v != X509_V_ERR_CERT_REJECTED && v != X509_V_ERR_UNSPECIFIED
            && !mentions_ca_certs();
    if (strcmp(mode, "app-unspecified") == 0)
        return v == X509_V_ERR_UNSPECIFIED && !mentions_ca_certs();
    if (expect_text[0] != '\0')
        return v == X509_V_ERR_CERT_REJECTED && names_refusal(expect_text);
    if (strcmp(mode, "changed") == 0)
        return names_refusal(CHANGED);
    if (strncmp(mode, "broken", 6) == 0)
        return SSL_get_verify_result(ssl) == X509_V_ERR_UNSPECIFIED && names_refusal(BROKEN);
    return SSL_get_verify_result(ssl) == X509_V_ERR_CERT_REJECTED && names_refusal(DENIED);
}

static int step(SSL *ssl)
{
    int rc = SSL_do_handshake(ssl);

    return rc == 1 || SSL_get_error(ssl, rc) == SSL_ERROR_WANT_READ;
}

static int connect_pair(SSL_CTX *client, SSL_CTX *server, SSL_SESSION **session,
    const char *host, int denied, int reused)
{
    BIO *a = NULL, *b = NULL;
    SSL *c = SSL_new(client), *s = SSL_new(server);
    int i, ok = 0;
    char byte;

    if (c == NULL || s == NULL || !BIO_new_bio_pair(&a, 0, &b, 0))
        goto end;
    SSL_set_bio(c, a, a);
    SSL_set_bio(s, b, b);
    SSL_set_connect_state(c);
    SSL_set_accept_state(s);
    if ((*session != NULL && !SSL_set_session(c, *session))
        || (host != NULL && ((strcmp(mode, "name") == 0 || strcmp(mode, "rewrite") == 0
                    || strcmp(mode, "replace") == 0)
                ? !SSL_set1_host(c, host) : !SSL_set_tlsext_host_name(c, host))))
        goto end;
    for (i = 0; i < 32; i++) {
        if (!step(c)) {
            ok = denied && refused_as_expected(c) && !SSL_session_reused(c);
            goto end;
        }
        if (!step(s))
            goto end;
        if (SSL_is_init_finished(c) && SSL_is_init_finished(s))
            break;
    }
    /* Read past any TLS 1.3 NewSessionTicket messages. */
    if (i == 32 || denied || SSL_session_reused(c) != reused
        || SSL_get_verify_result(c) != (strcmp(mode, "denied-import") == 0
                ? X509_V_ERR_CERT_REJECTED : X509_V_OK)
        || SSL_write(s, "x", 1) != 1 || SSL_read(c, &byte, 1) != 1)
        goto end;
    if (*session == NULL) {
        *session = SSL_get1_session(c);
        if (*session == NULL || !SSL_SESSION_is_resumable(*session))
            goto end;
    }
    SSL_shutdown(c);
    SSL_shutdown(s);
    ok = 1;
 end:
    if (!ok) {
        fprintf(stderr, "host %s: verify %ld, reused %d\n", host ? host : "(none)",
            c ? SSL_get_verify_result(c) : -1L, c ? SSL_session_reused(c) : -1);
        ERR_print_errors_fp(stderr);
    }
    SSL_free(c);
    SSL_free(s);
    return ok;
}

/*
 * The server's side: a server that requests a client certificate under a callback that lets every
 * error pass refuses a denied one (client-cert), or any under a broken store (broken-client-cert),
 * and says why.
 */
static int client_cert(SSL_CTX *client, SSL_CTX *server, const char *cert, const char *key)
{
    BIO *a = NULL, *b = NULL;
    SSL *c = NULL, *s = NULL;
    int i, ok = 0;

    /* An SSL takes its context's verify settings when it is made. */
    SSL_CTX_set_verify(server, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, let_pass);
    SSL_CTX_set_verify(client, SSL_VERIFY_NONE, NULL);
    if (!SSL_CTX_load_verify_locations(server, cert, NULL)
        || (c = SSL_new(client)) == NULL || (s = SSL_new(server)) == NULL
        || !BIO_new_bio_pair(&a, 0, &b, 0)
        || !SSL_use_certificate_file(c, cert, SSL_FILETYPE_PEM)
        || !SSL_use_PrivateKey_file(c, key, SSL_FILETYPE_PEM))
        goto end;
    SSL_set_bio(c, a, a);
    SSL_set_bio(s, b, b);
    SSL_set_connect_state(c);
    SSL_set_accept_state(s);
    for (i = 0; i < 32; i++) {
        if (!step(s)) {
            ok = refused_as_expected(s);
            goto end;
        }
        if (!step(c))
            goto end;
    }
 end:
    if (!ok) {
        fprintf(stderr, "client-cert: server verify %ld\n", s ? SSL_get_verify_result(s) : -1L);
        ERR_print_errors_fp(stderr);
    }
    SSL_free(c);
    SSL_free(s);
    return ok;
}

int main(int argc, char **argv)
{
    SSL_CTX *client = SSL_CTX_new(TLS_client_method());
    SSL_CTX *server = SSL_CTX_new(TLS_server_method());
    SSL_SESSION *session = NULL;
    int version, control, ok, ordinary, full;

    if ((argc < 5 || argc > 7) || client == NULL || server == NULL)
        return 2;
    version = strcmp(argv[1], "1.2") == 0 ? TLS1_2_VERSION : TLS1_3_VERSION;
    mode = argv[2];
    ordinary = strcmp(mode, "clean-import") == 0 || strcmp(mode, "denied-import") == 0;
    full = strcmp(mode, "import") == 0 || strcmp(mode, "pin-import") == 0;
    control = strcmp(mode, "control") == 0 || strcmp(mode, "identical") == 0
        || strcmp(mode, "clean-import") == 0;
    SSL_CTX_set_verify(client, SSL_VERIFY_PEER, NULL);
    if (strcmp(mode, "rewrite") == 0)
        SSL_CTX_set_verify(client, SSL_VERIFY_PEER, rewrite_name);
    if (ordinary || strcmp(mode, "pin") == 0 || strcmp(mode, "pin-import") == 0)
        SSL_CTX_set_verify(client, SSL_VERIFY_NONE, NULL);
    if (strcmp(mode, "permissive-depth") == 0) {
        if (argc != 6)
            return 2;
        BIO_snprintf(expect_text, sizeof(expect_text),
            "denied by ca-certs: certificate at depth 1, sha256 %s, subject ", argv[5]);
    } else if (argc == 6) {
        FILE *file = fopen(argv[5], "r");

        if (file == NULL || (substitute = PEM_read_X509(file, NULL, NULL, NULL)) == NULL)
            return 2;
        fclose(file);
    }
    if (substitute != NULL || strcmp(mode, "callback") == 0 || strcmp(mode, "clear") == 0
        || strcmp(mode, "replace") == 0 || strcmp(mode, "pin") == 0
        || strcmp(mode, "pin-import") == 0)
        SSL_CTX_set_cert_verify_callback(client, accept_all, NULL);
    if (!SSL_CTX_set_max_proto_version(client, version)
        || !SSL_CTX_set_min_proto_version(client, version)
        || !SSL_CTX_load_verify_locations(client, argv[3], NULL)
        || !SSL_CTX_use_certificate_chain_file(server, argv[3])
        || !SSL_CTX_use_PrivateKey_file(server, argv[4], SSL_FILETYPE_PEM))
        return 2;
    /*
     * spec: ca-certs trust-cases/consumer/041-denied-leaf and 050-unknown-format, under node's TLS
     * client: SSL_VERIFY_PEER with a callback that lets every error pass. The first handshake is
     * refused, at once, as denied (permissive) or as a broken store (broken).
     */
    if (strcmp(mode, "permissive") == 0 || strcmp(mode, "client-cert") == 0
        || strcmp(mode, "broken") == 0 || strcmp(mode, "broken-client-cert") == 0
        || strcmp(mode, "permissive-depth") == 0 || strcmp(mode, "untrusted") == 0
        || strcmp(mode, "app-unspecified") == 0) {
        /* untrusted: the default callback and no anchors; app-unspecified: the application's verifier */
        SSL_CTX_set_verify(client, SSL_VERIFY_PEER, strcmp(mode, "untrusted") == 0 ? NULL : let_pass);
        if (strcmp(mode, "untrusted") == 0)
            SSL_CTX_set_cert_store(client, X509_STORE_new());
        if (strcmp(mode, "app-unspecified") == 0)
            SSL_CTX_set_cert_verify_callback(client, fail_unspecified, NULL);
        ok = strcmp(mode, "client-cert") != 0 && strcmp(mode, "broken-client-cert") != 0
            ? connect_pair(client, server, &session, "allowed.test", 1, 0)
            : client_cert(client, server, argv[3], argv[4]);
        SSL_SESSION_free(session);
        SSL_CTX_free(client);
        SSL_CTX_free(server);
        return !ok;
    }
    ok = connect_pair(client, server, &session, "allowed.test", 0, 0);
    if (ordinary)
        SSL_CTX_set_verify(client, SSL_VERIFY_NONE, let_pass);
    if (ok && (ordinary || full)) {
        unsigned char *data = NULL;
        const unsigned char *in;
        int len = i2d_SSL_SESSION(session, &data);

        SSL_SESSION_free(session);
        in = data;
        session = len > 0 ? d2i_SSL_SESSION(NULL, &in, len) : NULL;
        OPENSSL_free(data);
        ok = session != NULL && SSL_SESSION_is_resumable(session);
    }
    if (ok && argc == 7)
        ok = unlink(argv[5]) == 0 && symlink(argv[6], argv[5]) == 0;
    ok = ok && connect_pair(client, server, &session,
            control ? "allowed.test" : strcmp(mode, "missing") == 0 ? NULL : "DeNiEd.Test",
            !control && !full, control);
    SSL_SESSION_free(session);
    SSL_CTX_free(client);
    SSL_CTX_free(server);
    X509_free(substitute);
    return !ok;
}
