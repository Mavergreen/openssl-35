/* Two in-memory TLS clients share a session, with explicit trust. */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

static const char *mode;
/* server-changed: this program and its TLS version, to run resume-client */
static const char *self, *version_arg;
static X509 *substitute;
/* The client's verify result a completed handshake must report (denied-import aside). */
static long expect_verify = X509_V_OK;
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

/*
 * unverified-app-internal: a store whose issuer lookup fails with an internal error, so that the
 * chain build stops (build_chain < 0), and an application verifier that runs X509_verify_cert,
 * ignores that failure and accepts with an error. internal_error records that the build did fail.
 */
static int internal_error;

static int fail_issuer(X509 **issuer, X509_STORE_CTX *ctx, X509 *x)
{
    (void)ctx;
    (void)x;
    *issuer = NULL;
    return -1;
}

static int accept_after_internal_error(X509_STORE_CTX *ctx, void *arg)
{
    (void)arg;
    if (X509_verify_cert(ctx) < 0)
        internal_error = 1;
    X509_STORE_CTX_set_error(ctx, X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT);
    return 1;
}

/* An application verifier that runs no X509_verify_cert, and reports the leaf self-signed. */
static int accept_with_error(X509_STORE_CTX *ctx, void *arg)
{
    (void)arg;
    X509_STORE_CTX_set_error(ctx, X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT);
    return 1;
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

/*
 * The refusal's words, on the last queued error (the SSL one) and on the first: node's TLS error
 * carries only the first queued error (nodejs-24's tests/fixtures/trust-case-verdict.js).
 */
static int names_refusal(const char *why)
{
    const char *data = NULL, *first = NULL;
    int flags = 0, first_flags = 0;

    ERR_peek_error_data(&first, &first_flags);
    return ERR_GET_REASON(ERR_peek_last_error_data(&data, &flags)) == SSL_R_CERTIFICATE_VERIFY_FAILED
        && (flags & ERR_TXT_STRING) != 0 && data != NULL && strstr(data, why) != NULL
        && (first_flags & ERR_TXT_STRING) != 0 && first != NULL && strstr(first, why) != NULL;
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
    if (strcmp(mode, "changed") == 0 || strcmp(mode, "server-changed") == 0
        || strcmp(mode, "unverified-changed") == 0 || strcmp(mode, "server-unverified-changed") == 0)
        return names_refusal(CHANGED);
    if (strncmp(mode, "broken", 6) == 0)
        return SSL_get_verify_result(ssl) == X509_V_ERR_UNSPECIFIED && names_refusal(BROKEN);
    return SSL_get_verify_result(ssl) == X509_V_ERR_CERT_REJECTED && names_refusal(DENIED);
}

/*
 * badsig modes: flip the last byte of the leaf's signature, so that upstream's own check of it
 * fails and queues an error (ASN1_item_verify_ctx's EVP lib) ahead of ca-certs' refusal of the
 * denied intermediate. A leaf's bad signature stands in for an intermediate's: the intermediate is a
 * trust anchor here, whose own signature is not checked.
 * spec: ca-certs CONSUMER.md, row 066 -- a denied intermediate whose signature does not verify is
 *       refused as denied under node's callback.
 */
static int corrupt_signature(X509 *x)
{
    const ASN1_BIT_STRING *sig = NULL;

    if (x == NULL)
        return 0;
    X509_get0_signature(&sig, NULL, x);
    if (sig == NULL || sig->length < 1)
        return 0;
    ((ASN1_BIT_STRING *)sig)->data[sig->length - 1] ^= 1;
    return 1;
}

/*
 * badsig modes' precondition, so that they cannot pass vacuously: verified directly under a callback
 * that lets every error pass, LEAF's chain in STORE queues upstream's own error (EVP or ASN1) first.
 */
static int upstream_queues_first(X509_STORE *store, X509 *leaf)
{
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    unsigned long e;
    int ok = 0;

    ERR_clear_error();
    if (ctx != NULL && X509_STORE_CTX_init(ctx, store, leaf, NULL)) {
        X509_STORE_CTX_set_verify_cb(ctx, let_pass);
        X509_verify_cert(ctx);
        e = ERR_peek_error();
        ok = ERR_GET_LIB(e) == ERR_LIB_EVP || ERR_GET_LIB(e) == ERR_LIB_ASN1;
    }
    X509_STORE_CTX_free(ctx);
    if (!ok) {
        fprintf(stderr, "badsig: upstream queued no error of its own first\n");
        ERR_print_errors_fp(stderr);
    }
    ERR_clear_error();
    return ok;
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
                ? X509_V_ERR_CERT_REJECTED : expect_verify)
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
        || !SSL_use_PrivateKey_file(c, key, SSL_FILETYPE_PEM)
        || (strcmp(mode, "badsig-client-cert") == 0
            && (!corrupt_signature(SSL_get_certificate(c))
                || !upstream_queues_first(SSL_CTX_get_cert_store(server), SSL_get_certificate(c)))))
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

/*
 * The server's side of a resumption after the policy changed (server-changed): the server checks
 * the client's certificate, a new generation is published (PUBLISHED is relinked to NEXT), and a
 * client offers the session again. That client is a fresh process (resume-client), which reads the
 * new generation as its first: in this process the client's own check would refuse first. Only the
 * server, still holding the old generation, can refuse, and it refuses with the restart.
 */
static int server_changed(SSL_CTX *client, SSL_CTX *server, const char *cert, const char *key,
    const char *published, const char *next)
{
    SSL_SESSION *session = NULL;
    SSL *c = NULL, *s = NULL;
    BIO *a = NULL, *b = NULL;
    unsigned char *der = NULL;
    char *hex = NULL, fd[16], byte;
    int sv[2] = { -1, -1 }, i, len = 0, ok = 0, status;
    pid_t pid = -1;

    int unverified = strcmp(mode, "server-unverified-changed") == 0;

    SSL_CTX_set_verify(server, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
        unverified ? let_pass : NULL);
    SSL_CTX_set_verify(client, SSL_VERIFY_NONE, NULL);
    /* server-unverified-changed: the client's certificate accepted, not verified, kept in the cache */
    if (unverified) {
        SSL_CTX_set_cert_store(server, X509_STORE_new());
        SSL_CTX_set_options(server, SSL_OP_NO_TICKET);
    }
    if ((!unverified && !SSL_CTX_load_verify_locations(server, cert, NULL))
        || !SSL_CTX_set_session_id_context(server, (const unsigned char *)"t", 1)
        || !SSL_CTX_use_certificate_file(client, cert, SSL_FILETYPE_PEM)
        || !SSL_CTX_use_PrivateKey_file(client, key, SSL_FILETYPE_PEM)
        || (c = SSL_new(client)) == NULL || (s = SSL_new(server)) == NULL
        || !BIO_new_bio_pair(&a, 0, &b, 0))
        goto end;
    SSL_set_bio(c, a, a);
    SSL_set_bio(s, b, b);
    SSL_set_connect_state(c);
    SSL_set_accept_state(s);
    for (i = 0; i < 32 && !(SSL_is_init_finished(c) && SSL_is_init_finished(s)); i++)
        if (!step(c) || !step(s))
            goto end;
    /* The first handshake finishes with the client's certificate verified, its session kept. */
    if (i == 32
        || SSL_get_verify_result(s) != (unverified ? X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT : X509_V_OK)
        || SSL_write(s, "x", 1) != 1 || SSL_read(c, &byte, 1) != 1
        || (session = SSL_get1_session(c)) == NULL || !SSL_SESSION_is_resumable(session))
        goto end;
    SSL_shutdown(c);
    SSL_shutdown(s);
    SSL_free(c);
    SSL_free(s);
    c = s = NULL;
    if ((len = i2d_SSL_SESSION(session, &der)) <= 0
        || (hex = OPENSSL_malloc(2 * (size_t)len + 1)) == NULL)
        goto end;
    for (i = 0; i < len; i++)
        BIO_snprintf(hex + 2 * i, 3, "%02x", der[i]);
    if (unlink(published) != 0 || symlink(next, published) != 0
        || socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0 || (pid = fork()) < 0)
        goto end;
    if (pid == 0) {
        close(sv[0]);
        BIO_snprintf(fd, sizeof(fd), "%d", sv[1]);
        execl(self, self, version_arg, "resume-client", cert, key, fd, hex, (char *)NULL);
        _exit(127);
    }
    close(sv[1]);
    sv[1] = -1;
    if ((s = SSL_new(server)) == NULL || !SSL_set_fd(s, sv[0]))
        goto end;
    ok = SSL_accept(s) != 1 && refused_as_expected(s) && !SSL_session_reused(s);
 end:
    if (!ok) {
        fprintf(stderr, "server-changed: server verify %ld, reused %d\n",
            s ? SSL_get_verify_result(s) : -1L, s ? SSL_session_reused(s) : -1);
        ERR_print_errors_fp(stderr);
    }
    SSL_free(c);
    SSL_free(s);
    if (sv[0] >= 0)
        close(sv[0]);
    if (sv[1] >= 0)
        close(sv[1]);
    if (pid > 0)
        waitpid(pid, &status, 0);
    OPENSSL_free(der);
    OPENSSL_free(hex);
    SSL_SESSION_free(session);
    return ok;
}

/*
 * The server's side of resuming a client certificate it accepted without verifying it (self-signed,
 * nothing trusted, a callback that lets every error pass), under global rules that deny nothing
 * here: server-unverified resumes, as upstream does (ca-certs checked the chain); so does
 * server-unverified-app, whose application verifier leaves a clean result (APP 1); but
 * server-unverified-app-error's verifier runs no check and leaves an error (APP 2), so it takes a
 * full handshake. The session stays in the server's cache (SSL_OP_NO_TICKET), or, with TICKETS
 * (the -ticket modes), goes out as a ticket, a serialized session, with the same outcome (0008).
 */
static int server_resume(SSL_CTX *client, SSL_CTX *server, const char *cert, const char *key,
    int app, int tickets)
{
    SSL_SESSION *session = NULL;
    SSL *c = NULL, *s = NULL;
    int round, i, ok = 0;
    char byte;

    SSL_CTX_set_verify(server, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, let_pass);
    SSL_CTX_set_cert_store(server, X509_STORE_new());
    if (app)
        SSL_CTX_set_cert_verify_callback(server, app == 1 ? accept_all : accept_with_error, NULL);
    if (!tickets)
        SSL_CTX_set_options(server, SSL_OP_NO_TICKET);
    SSL_CTX_set_verify(client, SSL_VERIFY_NONE, NULL);
    if (!SSL_CTX_set_session_id_context(server, (const unsigned char *)"t", 1)
        || !SSL_CTX_use_certificate_file(client, cert, SSL_FILETYPE_PEM)
        || !SSL_CTX_use_PrivateKey_file(client, key, SSL_FILETYPE_PEM))
        goto end;
    for (round = 0; round < 2; round++) {
        BIO *a = NULL, *b = NULL;

        if ((c = SSL_new(client)) == NULL || (s = SSL_new(server)) == NULL
            || !BIO_new_bio_pair(&a, 0, &b, 0)
            || (session != NULL && !SSL_set_session(c, session)))
            goto end;
        SSL_set_bio(c, a, a);
        SSL_set_bio(s, b, b);
        SSL_set_connect_state(c);
        SSL_set_accept_state(s);
        for (i = 0; i < 32 && !(SSL_is_init_finished(c) && SSL_is_init_finished(s)); i++)
            if (!step(c) || !step(s))
                goto end;
        if (i == 32
            || SSL_get_verify_result(s) != (app == 1 ? X509_V_OK : X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT)
            || SSL_write(s, "x", 1) != 1 || SSL_read(c, &byte, 1) != 1)
            goto end;
        if (round == 1) {
            ok = SSL_session_reused(s) == (app != 2);
            break;
        }
        if ((session = SSL_get1_session(c)) == NULL || !SSL_SESSION_is_resumable(session))
            goto end;
        SSL_shutdown(c);
        SSL_shutdown(s);
        SSL_free(c);
        SSL_free(s);
        c = s = NULL;
    }
 end:
    if (!ok) {
        fprintf(stderr, "%s: server verify %ld, reused %d\n", mode,
            s ? SSL_get_verify_result(s) : -1L, s ? SSL_session_reused(s) : -1);
        ERR_print_errors_fp(stderr);
    }
    SSL_SESSION_free(session);
    SSL_free(c);
    SSL_free(s);
    return ok;
}

/* resume-client: offer the session HEX (DER) over the socket FD, checking no certificate. */
static int resume_client(SSL_CTX *client, const char *fd, const char *hex)
{
    size_t n = strlen(hex) / 2, i;
    unsigned char *der = OPENSSL_malloc(n + 1);
    const unsigned char *in = der;
    SSL_SESSION *session = NULL;
    SSL *c = NULL;
    unsigned int x;

    if (der == NULL)
        return 0;
    for (i = 0; i < n; i++) {
        if (sscanf(hex + 2 * i, "%2x", &x) != 1) {
            OPENSSL_free(der);
            return 0;
        }
        der[i] = (unsigned char)x;
    }
    session = d2i_SSL_SESSION(NULL, &in, (long)n);
    OPENSSL_free(der);
    SSL_CTX_set_verify(client, SSL_VERIFY_NONE, NULL);
    if (session != NULL && (c = SSL_new(client)) != NULL && SSL_set_fd(c, atoi(fd))
        && SSL_set_session(c, session))
        SSL_connect(c);
    SSL_free(c);
    SSL_SESSION_free(session);
    return 1;
}

static X509 *read_pem(const char *path)
{
    FILE *f = fopen(path, "r");
    X509 *x = f != NULL ? PEM_read_X509(f, NULL, NULL, NULL) : NULL;

    if (f != NULL)
        fclose(f);
    return x;
}

/*
 * serial-*: a session that leaves the process as bytes and comes back, the way node's TLS API
 * gives an application its session (i2d) and takes it back (d2i, then SSL_set_session).
 * spec: ca-certs CONSUMER.md, "Resuming a TLS session is a verification" -- the bytes carry the
 * identity of each certificate ca-certs checked in the peer's chain (0008). A resumption re-checks
 * those identities against the deny list the process holds now.
 * serial-client and serial-client-unverified: the client verifies the server's CHAIN against ROOT
 * (SSL_VERIFY_PEER), or, unverified, trusts nothing and runs a callback that lets every error pass;
 * then the peer sends ROOT after CHAIN, so that the chain is complete (0009). The -partial modes are
 * unverified with no ROOT sent, and the fresh process's store gains ROOT.
 * serial-client-node and serial-client-node-unverified: node's own client, SSL_VERIFY_NONE with a
 * callback that returns 1 and no application verifier (node v24 crypto_tls.cc), with ROOT trusted
 * or nothing trusted (rejectUnauthorized: false). The client's session is the bytes.
 * serial-server and serial-server-unverified: the server verifies the client's CHAIN the same way.
 * The server's session is the bytes: a ticket in save and its fresh-process phases (the keys are
 * the same in every process), or its external cache in the one-process phases (node's newSession
 * and resumeSession events).
 * PHASE: save writes the client's session to FILE. resume, full, refuse and refuse-leaf read FILE in
 * a fresh process and expect a resumption, a full handshake, or a refusal naming the denied
 * intermediate (depth 1) or leaf (depth 0).
 * The one-process phases: cache keeps the bytes as they are and expects a resumption. Each of these
 * expects a full handshake: strip (no field, as an openssl35 before 0008 writes); flip (a digest's
 * byte changed); and, with the field's SHA-256 recomputed so that only its shape is wrong,
 * truncate (a certificate one byte short), version (a format 0008 does not know) and empty (no
 * certificate). cut (the bytes end inside the field) expects bytes that do not decode. A client
 * decodes each into the session object it had, field and all (d2i's reuse of *a).
 */
static const char *serial_phase;
static unsigned char *cache_der;
static long cache_len;
static int cache_undecodable;

/* The DER element at p, n bytes left: the size of its tag and length (hdr) and its length (len). */
static int der_header(const unsigned char *p, long n, long *hdr, long *len)
{
    long i = 1, l = 0;
    int k;

    if (n < 2)
        return 0;
    if ((p[0] & 0x1f) == 0x1f)
        while (i < n && (p[i++] & 0x80) != 0)
            continue;
    if (i >= n)
        return 0;
    if (p[i] < 0x80) {
        l = p[i++];
    } else {
        k = p[i++] & 0x7f;
        if (k == 0 || k > 3 || i + k > n)
            return 0;
        for (; k > 0; k--)
            l = (l << 8) | p[i++];
    }
    if (l > n - i)
        return 0;
    *hdr = i;
    *len = l;
    return 1;
}

static long der_put_len(unsigned char *out, long len)
{
    if (len < 0x80) {
        out[0] = (unsigned char)len;
        return 1;
    }
    if (len < 0x100) {
        out[0] = 0x81;
        out[1] = (unsigned char)len;
        return 2;
    }
    out[0] = 0x82;
    out[1] = (unsigned char)(len >> 8);
    out[2] = (unsigned char)len;
    return 3;
}

/*
 * The session DER with 0008's field ([100], an OCTET STRING) edited as PHASE says, or NULL when it
 * holds no such field. The field's contents are a format byte, 84 bytes per certificate (sha256,
 * sha1, tbs-sha256) and a SHA-256 of what precedes it; flip changes the last certificate's last byte.
 */
static unsigned char *edit_session(const unsigned char *der, long n, long *outlen)
{
    long hdr, len, ohdr, olen, at, field = -1, fhdr = 0, flen = 0, ihdr, ilen, dlen, m = 0, flen2;
    unsigned char *out, *data;
    unsigned char lb[4];

    if (n < 1 || der[0] != 0x30 || !der_header(der, n, &ohdr, &olen))
        return NULL;
    for (at = ohdr; at < ohdr + olen; at += hdr + len) {
        if (!der_header(der + at, ohdr + olen - at, &hdr, &len))
            return NULL;
        if (hdr >= 3 && der[at] == 0xbf && der[at + 1] == 0x64) {
            field = at;
            fhdr = hdr;
            flen = len;
        }
    }
    if (field < 0 || der[field + fhdr] != 0x04
        || !der_header(der + field + fhdr, flen, &ihdr, &ilen) || ilen < 34)
        return NULL;
    if ((out = OPENSSL_malloc((size_t)n + 16)) == NULL)
        return NULL;
    if (strcmp(serial_phase, "cut") == 0) {
        memcpy(out, der, (size_t)field + 3);
        *outlen = field + 3;
        return out;
    }
    if ((data = OPENSSL_memdup(der + field + fhdr + ihdr, (size_t)ilen)) == NULL) {
        OPENSSL_free(out);
        return NULL;
    }
    dlen = ilen;
    if (strcmp(serial_phase, "flip") == 0) {
        data[dlen - 33] ^= 1;
    } else if (strcmp(serial_phase, "strip") != 0) {
        if (strcmp(serial_phase, "truncate") == 0)
            memmove(data + dlen - 33, data + dlen - 32, 32);
        dlen = strcmp(serial_phase, "truncate") == 0 ? dlen - 1
            : strcmp(serial_phase, "empty") == 0 ? 33 : dlen;
        if (strcmp(serial_phase, "version") == 0)
            data[0] = 2;
        if (!EVP_Digest(data, (size_t)dlen - 32, data + dlen - 32, NULL, EVP_sha256(), NULL)) {
            OPENSSL_free(data);
            OPENSSL_free(out);
            return NULL;
        }
    }
    /* The children before the field, the field rebuilt (none for strip), the children after it. */
    m = 0;
    memcpy(out + 8, der + ohdr, (size_t)(field - ohdr));
    m = field - ohdr;
    if (strcmp(serial_phase, "strip") != 0) {
        flen2 = 1 + der_put_len(lb, dlen) + dlen;
        out[8 + m++] = 0xbf;
        out[8 + m++] = 0x64;
        m += der_put_len(out + 8 + m, flen2);
        out[8 + m++] = 0x04;
        m += der_put_len(out + 8 + m, dlen);
        memcpy(out + 8 + m, data, (size_t)dlen);
        m += dlen;
    }
    memcpy(out + 8 + m, der + field + fhdr + flen, (size_t)(ohdr + olen - field - fhdr - flen));
    m += ohdr + olen - field - fhdr - flen;
    OPENSSL_free(data);
    /* The outer SEQUENCE's header, moved up against its children. */
    hdr = 1 + der_put_len(lb, m);
    out[8 - hdr] = 0x30;
    der_put_len(out + 9 - hdr, m);
    memmove(out, out + 8 - hdr, (size_t)(hdr + m));
    *outlen = hdr + m;
    return out;
}

static int new_session(SSL *ssl, SSL_SESSION *session)
{
    unsigned char *der = NULL;
    long len = i2d_SSL_SESSION(session, &der);

    (void)ssl;
    OPENSSL_free(cache_der);
    cache_der = NULL;
    if (len > 0 && strcmp(serial_phase, "cache") == 0) {
        cache_der = der;
        cache_len = len;
        return 0;
    }
    if (len > 0)
        cache_der = edit_session(der, len, &cache_len);
    OPENSSL_free(der);
    return 0;
}

static SSL_SESSION *get_session(SSL *ssl, const unsigned char *id, int idlen, int *copy)
{
    const unsigned char *in = cache_der;
    SSL_SESSION *session;

    (void)ssl;
    (void)id;
    (void)idlen;
    *copy = 0;
    if (cache_der == NULL)
        return NULL;
    session = d2i_SSL_SESSION(NULL, &in, cache_len);
    if (session == NULL) {
        cache_undecodable = 1;
        ERR_clear_error();
    }
    return session;
}

/* One handshake: EXPECT 1 resumes, 0 is a full handshake, -1 is refused as denied (refuse's depth). */
static int serial_pair(SSL_CTX *client, SSL_CTX *server, SSL_SESSION **session, int expect)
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
    if (*session != NULL && !SSL_set_session(c, *session))
        goto end;
    for (i = 0; i < 32 && !(SSL_is_init_finished(c) && SSL_is_init_finished(s)); i++) {
        if (!step(c) || !step(s)) {
            ok = expect < 0 && names_refusal(strcmp(serial_phase, "refuse-leaf") == 0
                    ? "denied by ca-certs: certificate at depth 0, sha256 "
                    : strcmp(serial_phase, "refuse-root") == 0
                    ? "denied by ca-certs: certificate at depth 2, sha256 "
                    : "denied by ca-certs: certificate at depth 1, sha256 ")
                && !SSL_session_reused(c) && !SSL_session_reused(s);
            goto end;
        }
    }
    if (i == 32 || expect < 0 || SSL_session_reused(c) != expect || SSL_session_reused(s) != expect
        || SSL_write(s, "x", 1) != 1 || SSL_read(c, &byte, 1) != 1)
        goto end;
    SSL_SESSION_free(*session);
    *session = SSL_get1_session(c);
    if (*session == NULL || !SSL_SESSION_is_resumable(*session))
        goto end;
    SSL_shutdown(c);
    SSL_shutdown(s);
    ok = 1;
 end:
    if (!ok) {
        fprintf(stderr, "%s %s: expected %d, client reused %d, server reused %d\n", mode, serial_phase,
            expect, c ? SSL_session_reused(c) : -1, s ? SSL_session_reused(s) : -1);
        ERR_print_errors_fp(stderr);
    }
    SSL_free(c);
    SSL_free(s);
    return ok;
}

static int serial(SSL_CTX *client, SSL_CTX *server, char **argv)
{
    const char *chain = argv[3], *key = argv[4], *root = argv[5], *file = argv[6];
    int verifier_is_server = strncmp(mode, "serial-server", 13) == 0;
    /* -partial: unverified, and the store gains ROOT, I's issuer, in the fresh process (0009) */
    int partial = strstr(mode, "-partial") != NULL;
    int unverified = strstr(mode, "-unverified") != NULL || partial;
    int fresh = strcmp(serial_phase, "resume") == 0 || strcmp(serial_phase, "full") == 0
        || strncmp(serial_phase, "refuse", 6) == 0;
    int one = !fresh && strcmp(serial_phase, "save") != 0;
    int ok = 0, expect;
    unsigned char keys[80];
    SSL_CTX *v = verifier_is_server ? server : client;
    SSL_SESSION *session = NULL;
    unsigned char *der = NULL, *edited = NULL;
    const unsigned char *in;
    long len = 0, i;
    unsigned int x;
    FILE *f = NULL;
    char *hex = NULL;

    for (i = 0; i < 80; i++)
        keys[i] = (unsigned char)(i * 7 + 1);
    SSL_CTX_set_verify(client, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_verify(v, SSL_VERIFY_PEER | (verifier_is_server ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0),
        unverified ? let_pass : NULL);
    if (strstr(mode, "-node") != NULL)
        SSL_CTX_set_verify(client, SSL_VERIFY_NONE, let_pass);
    if (unverified)
        SSL_CTX_set_cert_store(v, X509_STORE_new());
    if ((!unverified && !SSL_CTX_load_verify_locations(v, root, NULL))
        || !SSL_CTX_set_session_id_context(server, (const unsigned char *)"t", 1)
        || !SSL_CTX_set_tlsext_ticket_keys(server, keys, sizeof(keys))
        || !SSL_CTX_use_certificate_chain_file(server, chain)
        || !SSL_CTX_use_PrivateKey_file(server, key, SSL_FILETYPE_PEM)
        || (verifier_is_server && (!SSL_CTX_use_certificate_chain_file(client, chain)
                || !SSL_CTX_use_PrivateKey_file(client, key, SSL_FILETYPE_PEM))))
        return 0;
    if (unverified && !partial) {
        X509 *top = read_pem(root);

        ok = top != NULL && SSL_CTX_add1_chain_cert(verifier_is_server ? client : server, top);
        X509_free(top);
        if (!ok)
            return 0;
        ok = 0;
    }
    if (verifier_is_server && one) {
        SSL_CTX_set_options(server, SSL_OP_NO_TICKET);
        SSL_CTX_set_session_cache_mode(server, SSL_SESS_CACHE_SERVER | SSL_SESS_CACHE_NO_INTERNAL);
        SSL_CTX_sess_set_new_cb(server, new_session);
        SSL_CTX_sess_set_get_cb(server, get_session);
    }
    if (fresh) {
        if ((f = fopen(file, "r")) == NULL || (hex = OPENSSL_zalloc(65536)) == NULL
            || fgets(hex, 65536, f) == NULL || (der = OPENSSL_malloc(32768)) == NULL)
            goto end;
        for (len = 0; len < 32768 && sscanf(hex + 2 * len, "%2x", &x) == 1; len++)
            der[len] = (unsigned char)x;
        in = der;
        if ((session = d2i_SSL_SESSION(NULL, &in, len)) == NULL)
            goto end;
        if (partial) {
            X509 *issuer = read_pem(root);

            ok = issuer != NULL && X509_STORE_add_cert(SSL_CTX_get_cert_store(v), issuer);
            X509_free(issuer);
            if (!ok)
                goto end;
            ok = 0;
        }
        expect = strcmp(serial_phase, "resume") == 0 ? 1 : strcmp(serial_phase, "full") == 0 ? 0 : -1;
        ok = serial_pair(client, server, &session, expect);
        goto end;
    }
    if (!serial_pair(client, server, &session, 0))
        goto end;
    if (strcmp(serial_phase, "save") == 0) {
        if ((len = i2d_SSL_SESSION(session, &der)) <= 0 || (f = fopen(file, "w")) == NULL)
            goto end;
        for (i = 0; i < len; i++)
            fprintf(f, "%02x", der[i]);
        ok = fprintf(f, "\n") > 0;
        goto end;
    }
    if (!verifier_is_server) {
        SSL_SESSION *got;

        if ((len = i2d_SSL_SESSION(session, &der)) <= 0)
            goto end;
        if (strcmp(serial_phase, "cache") != 0) {
            if ((edited = edit_session(der, len, &len)) == NULL) {
                fprintf(stderr, "%s %s: the session holds no [100] field\n", mode, serial_phase);
                goto end;
            }
            OPENSSL_free(der);
            der = edited;
        }
        in = der;
        got = d2i_SSL_SESSION(&session, &in, len);
        if (strcmp(serial_phase, "cut") == 0) {
            ok = got == NULL;
            goto end;
        }
        if (got == NULL)
            goto end;
    } else if (cache_der == NULL) {
        fprintf(stderr, "%s %s: no session, or no [100] field, reached the cache\n", mode, serial_phase);
        goto end;
    }
    ok = serial_pair(client, server, &session, strcmp(serial_phase, "cache") == 0)
        && (!verifier_is_server || cache_undecodable == (strcmp(serial_phase, "cut") == 0));
 end:
    if (f != NULL)
        fclose(f);
    OPENSSL_free(hex);
    OPENSSL_free(der);
    OPENSSL_free(cache_der);
    SSL_SESSION_free(session);
    return ok;
}

/*
 * chain-client-CASE and chain-server-CASE: spec: ca-certs CONSUMER.md, "Resuming a TLS session is a
 * verification" -- a session counts as checked by ca-certs, beside an error the verifier let pass
 * (0007, and so 0008's identities), only when its chain is complete (0009). A partial chain [L,I]
 * (the peer sends no root, the store trusts nothing) is not: once the store gains I's issuer X,
 * which the deny list names, a full handshake builds [L,I,X] and refuses it, so a resumption must
 * too. The routes by which X arrives in this process: add (X509_STORE_add_cert), capath (a hashed
 * file appears in the store's CApath directory) and ctx (another SSL_CTX, whose store holds X,
 * takes the session: a client's SSL_set_session, a server's ticket under the same keys); and
 * add-flag, add under X509_V_FLAG_PARTIAL_CHAIN, whose I came from the peer and so anchors nothing.
 * Each expects no resumption, and a refusal naming depth 2.
 * Controls that still resume, under a list naming nothing in the chain, each verified for a host
 * the leaf does not name, so the verify result is an error and only 0007 counts the chain: complete
 * (the peer sends [L,I,R], R self-signed), anchor (I in the store, explicitly trusted, as ca-certs
 * anchors a certificate that is not self-signed) and partial-anchor (I in the store, plain, under
 * X509_V_FLAG_PARTIAL_CHAIN).
 * The verifier is a client in node's mode, or a server under a callback that lets every error pass.
 */
static int chain_verifier(SSL_CTX *ctx, int on_server, const char *chain, const char *key,
    const unsigned char *keys)
{
    if (on_server) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, let_pass);
        return SSL_CTX_set_session_id_context(ctx, (const unsigned char *)"t", 1)
            && SSL_CTX_set_tlsext_ticket_keys(ctx, (unsigned char *)keys, 80)
            && SSL_CTX_use_certificate_chain_file(ctx, chain)
            && SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM);
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, let_pass);
    return SSL_CTX_set_min_proto_version(ctx, strcmp(version_arg, "1.2") == 0 ? TLS1_2_VERSION
               : TLS1_3_VERSION)
        && SSL_CTX_set_max_proto_version(ctx, strcmp(version_arg, "1.2") == 0 ? TLS1_2_VERSION
               : TLS1_3_VERSION);
}

static int store_change(SSL_CTX *client, SSL_CTX *server, char **argv)
{
    const char *chain = argv[3], *key = argv[4];
    int on_server = strncmp(mode, "chain-server-", 13) == 0;
    const char *c = mode + 13;
    int flag = strcmp(c, "add-flag") == 0, add = flag || strcmp(c, "add") == 0, capath = strcmp(c, "capath") == 0, other = strcmp(c, "ctx") == 0;
    int control = !add && !capath && !other, ok = 0, i, hashed = 0;
    X509 *root = read_pem(argv[5]), *inter = read_pem(argv[6]);
    SSL_CTX *v = on_server ? server : client, *peer = on_server ? client : server, *v2 = NULL;
    X509_STORE *store = X509_STORE_new(), *store2 = NULL;
    char dir[] = "/tmp/chain-capath.XXXXXX", path[64] = "";
    unsigned char keys[80];
    SSL_SESSION *session = NULL;
    unsigned long hash;
    FILE *f;

    for (i = 0; i < 80; i++)
        keys[i] = (unsigned char)(i * 7 + 1);
    if (root == NULL || inter == NULL || store == NULL)
        goto end;
    SSL_CTX_set_cert_store(v, store);
    if (!chain_verifier(v, on_server, chain, key, keys)
        || (on_server ? !SSL_CTX_use_certificate_chain_file(client, chain)
                || !SSL_CTX_use_PrivateKey_file(client, key, SSL_FILETYPE_PEM)
                : !chain_verifier(server, 1, chain, key, keys))
        || (strcmp(c, "complete") == 0 && !SSL_CTX_add1_chain_cert(peer, root))
        || (strcmp(c, "anchor") == 0
            && (!X509_add1_trust_object(inter, OBJ_nid2obj(NID_anyExtendedKeyUsage))
                || !X509_STORE_add_cert(store, inter)))
        || ((flag || strcmp(c, "partial-anchor") == 0)
            && ((!flag && !X509_STORE_add_cert(store, inter))
                || !X509_VERIFY_PARAM_set_flags(SSL_CTX_get0_param(v), X509_V_FLAG_PARTIAL_CHAIN)))
        || (control && !X509_VERIFY_PARAM_set1_host(SSL_CTX_get0_param(v), "elsewhere.test", 0))
        || (capath && (mkdtemp(dir) == NULL || !X509_STORE_load_path(store, dir))))
        goto end;
    /* the other side checks nothing (the server asks the client for no certificate) */
    SSL_CTX_set_verify(peer, SSL_VERIFY_NONE, NULL);
    /* server: its cache holds the session in this process, but for ctx, whose route is a ticket */
    if (on_server && !other)
        SSL_CTX_set_options(server, SSL_OP_NO_TICKET);
    serial_phase = "first";
    if (!serial_pair(client, server, &session, 0))
        goto end;
    if (add && !X509_STORE_add_cert(store, root))
        goto end;
    if (capath) {
        hash = X509_NAME_hash_ex(X509_get_subject_name(root), NULL, NULL, &hashed);
        BIO_snprintf(path, sizeof(path), "%s/%08lx.0", dir, hash);
        if (!hashed || (f = fopen(path, "w")) == NULL)
            goto end;
        hashed = PEM_write_X509(f, root);
        fclose(f);
        if (!hashed)
            goto end;
    }
    if (other) {
        if ((v2 = SSL_CTX_new(on_server ? TLS_server_method() : TLS_client_method())) == NULL
            || (store2 = X509_STORE_new()) == NULL || !X509_STORE_add_cert(store2, root))
            goto end;
        SSL_CTX_set_cert_store(v2, store2);
        store2 = NULL;
        if (!chain_verifier(v2, on_server, chain, key, keys))
            goto end;
    }
    serial_phase = control ? "resume" : "refuse-root";
    ok = serial_pair(other && !on_server ? v2 : client, other && on_server ? v2 : server, &session,
        control ? 1 : -1);
 end:
    if (path[0] != '\0')
        unlink(path);
    if (capath)
        rmdir(dir);
    X509_STORE_free(store2);
    SSL_CTX_free(v2);
    SSL_SESSION_free(session);
    X509_free(root);
    X509_free(inter);
    return ok;
}

int main(int argc, char **argv)
{
    SSL_CTX *client = SSL_CTX_new(TLS_client_method());
    SSL_CTX *server = SSL_CTX_new(TLS_server_method());
    SSL_SESSION *session = NULL;
    int version, control, ok, ordinary, imported, unverified, app, roundtrip;

    if (argc < 5 || client == NULL || server == NULL)
        return 2;
    version = strcmp(argv[1], "1.2") == 0 ? TLS1_2_VERSION : TLS1_3_VERSION;
    mode = argv[2];
    self = argv[0];
    version_arg = argv[1];
    signal(SIGPIPE, SIG_IGN);
    if (strncmp(mode, "serial-", 7) == 0) {
        if (argc != 8)
            return 2;
        serial_phase = argv[7];
        ok = SSL_CTX_set_max_proto_version(client, version)
            && SSL_CTX_set_min_proto_version(client, version)
            && serial(client, server, argv);
        SSL_CTX_free(client);
        SSL_CTX_free(server);
        return !ok;
    }
    if (strncmp(mode, "chain-", 6) == 0) {
        ok = argc == 7 && store_change(client, server, argv);
        SSL_CTX_free(client);
        SSL_CTX_free(server);
        return !ok;
    }
    if (argc > 7)
        return 2;
    ordinary = strcmp(mode, "clean-import") == 0 || strcmp(mode, "denied-import") == 0;
    /* import and pin-import: a session ca-certs checked, as bytes and back, resumes (0008) */
    imported = strcmp(mode, "import") == 0 || strcmp(mode, "pin-import") == 0;
    control = strcmp(mode, "control") == 0 || strcmp(mode, "identical") == 0
        || strcmp(mode, "clean-import") == 0;
    /*
     * spec: ca-certs CONSUMER.md, "Resuming a TLS session is a verification" -- a session whose chain
     * ca-certs checked in this process, and denied nothing in, resumes under the same deny list even
     * when the application accepted it unverified (node's rejectUnauthorized: false): unverified, but
     * not unverified-changed, after a new deny list. An application verifier (no ca-certs check)
     * resumes on a clean result, as before 0007 (unverified-app), not on an error
     * (unverified-app-error), nor after a chain build stopped by an internal error, whose ca-certs
     * check is no evidence (unverified-app-internal).
     */
    unverified = strcmp(mode, "unverified") == 0 || strcmp(mode, "unverified-changed") == 0;
    app = strcmp(mode, "unverified-app") == 0 ? 1 : strncmp(mode, "unverified-app-error", 20) == 0 ? 2
        : strncmp(mode, "unverified-app-internal", 23) == 0 ? 3 : 0;
    /*
     * 0008: a session that does not count as checked carries no identities, so as bytes and back
     * (-import) it takes a full handshake, as it does in this process.
     */
    roundtrip = ordinary || imported || (app > 1 && strstr(mode, "-import") != NULL);
    SSL_CTX_set_verify(client, SSL_VERIFY_PEER, NULL);
    if (strcmp(mode, "rewrite") == 0)
        SSL_CTX_set_verify(client, SSL_VERIFY_PEER, rewrite_name);
    if (ordinary || strcmp(mode, "pin") == 0 || strcmp(mode, "pin-import") == 0)
        SSL_CTX_set_verify(client, SSL_VERIFY_NONE, NULL);
    if (strcmp(mode, "permissive-depth") == 0 || strcmp(mode, "badsig") == 0
        || strcmp(mode, "badsig-client-cert") == 0) {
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
    if (unverified || app) {
        SSL_CTX_set_verify(client, SSL_VERIFY_PEER, let_pass);
        SSL_CTX_set_cert_store(client, X509_STORE_new());
        if (app)
            SSL_CTX_set_cert_verify_callback(client, app == 1 ? accept_all
                    : app == 2 ? accept_with_error : accept_after_internal_error, NULL);
        if (app == 3)
            X509_STORE_set_get_issuer(SSL_CTX_get_cert_store(client), fail_issuer);
        if (app != 1)
            expect_verify = X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT;
    }
    if (strncmp(mode, "server-unverified", 17) == 0 && strstr(mode, "-changed") == NULL) {
        int tickets = strstr(mode, "-ticket") != NULL;

        ok = server_resume(client, server, argv[3], argv[4],
            strncmp(mode, "server-unverified-app-error", 27) == 0 ? 2
                : strncmp(mode, "server-unverified-app", 21) == 0 ? 1 : 0, tickets);
        SSL_CTX_free(client);
        SSL_CTX_free(server);
        return !ok;
    }
    if (strcmp(mode, "resume-client") == 0) {
        ok = argc == 7 && resume_client(client, argv[5], argv[6]);
        SSL_CTX_free(client);
        SSL_CTX_free(server);
        return !ok;
    }
    if (strcmp(mode, "server-changed") == 0 || strcmp(mode, "server-unverified-changed") == 0) {
        if (argc != 7)
            return 2;
        ok = server_changed(client, server, argv[3], argv[4], argv[5], argv[6]);
        SSL_CTX_free(client);
        SSL_CTX_free(server);
        return !ok;
    }
    /*
     * spec: ca-certs trust-cases/consumer/041-denied-leaf and 050-unknown-format, under node's TLS
     * client: SSL_VERIFY_PEER with a callback that lets every error pass. The first handshake is
     * refused, at once, as denied (permissive) or as a broken store (broken).
     */
    if (strcmp(mode, "permissive") == 0 || strcmp(mode, "client-cert") == 0
        || strcmp(mode, "broken") == 0 || strcmp(mode, "broken-client-cert") == 0
        || strcmp(mode, "permissive-depth") == 0 || strcmp(mode, "untrusted") == 0
        || strcmp(mode, "app-unspecified") == 0 || strcmp(mode, "badsig") == 0
        || strcmp(mode, "badsig-client-cert") == 0) {
        /* untrusted: the default callback and no anchors; app-unspecified: the application's verifier */
        SSL_CTX_set_verify(client, SSL_VERIFY_PEER, strcmp(mode, "untrusted") == 0 ? NULL : let_pass);
        if (strcmp(mode, "untrusted") == 0)
            SSL_CTX_set_cert_store(client, X509_STORE_new());
        if (strcmp(mode, "app-unspecified") == 0)
            SSL_CTX_set_cert_verify_callback(client, fail_unspecified, NULL);
        if (strcmp(mode, "badsig") == 0
            && (!corrupt_signature(SSL_CTX_get0_certificate(server))
                || !upstream_queues_first(SSL_CTX_get_cert_store(client),
                    SSL_CTX_get0_certificate(server))))
            return 2;
        ok = strcmp(mode, "client-cert") != 0 && strcmp(mode, "broken-client-cert") != 0
            && strcmp(mode, "badsig-client-cert") != 0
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
    if (ok && roundtrip) {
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
    if (app == 3 && !internal_error) {
        fprintf(stderr, "unverified-app-internal: the chain build did not fail internally\n");
        ok = 0;
    }
    ok = ok && connect_pair(client, server, &session,
            control || unverified || app ? "allowed.test"
                : strcmp(mode, "missing") == 0 ? NULL : "DeNiEd.Test",
            strcmp(mode, "unverified-changed") == 0 || (!control && !imported && !unverified && !app),
            control || imported || strcmp(mode, "unverified") == 0 || app == 1);
    SSL_SESSION_free(session);
    SSL_CTX_free(client);
    SSL_CTX_free(server);
    X509_free(substitute);
    return !ok;
}
