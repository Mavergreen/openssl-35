/* usage: relocation-driver
 * Prints, one per line as NAME=VALUE, the directories the libcrypto this program loads has
 * settled on (built and run by tests/relocation-test.sh, which also reads them off the same
 * library through other doors, so a door that disagrees fails the test):
 *   dir, modules, engines   OPENSSL_info(OPENSSL_INFO_CONFIG_DIR / _MODULES_DIR / _ENGINES_DIR)
 *   version_dir, version_modules, version_engines
 *                           OpenSSL_version(OPENSSL_DIR / OPENSSL_MODULES_DIR / OPENSSL_ENGINES_DIR)
 *   cert_area, cert_dir, cert_file, private_dir
 *                           X509_get_default_cert_area / _cert_dir / _cert_file / _private_dir
 *   ctlog                   1 when CTLOG_STORE_load_default_file succeeds, which it does only when
 *                           the default CT log list, <dir>/ct_log_list.cnf, exists and parses
 * It reads nothing from the environment (CTLOG_FILE must be unset: the test unsets it). */
#include <stdio.h>
#include <openssl/crypto.h>
#include <openssl/ct.h>
#include <openssl/err.h>
#include <openssl/x509.h>

static const char *s(const char *p) { return p != NULL ? p : "(null)"; }

int main(void)
{
    CTLOG_STORE *cs = CTLOG_STORE_new();

    printf("dir=%s\n", s(OPENSSL_info(OPENSSL_INFO_CONFIG_DIR)));
    printf("modules=%s\n", s(OPENSSL_info(OPENSSL_INFO_MODULES_DIR)));
    printf("engines=%s\n", s(OPENSSL_info(OPENSSL_INFO_ENGINES_DIR)));
    printf("version_dir=%s\n", s(OpenSSL_version(OPENSSL_DIR)));
    printf("version_modules=%s\n", s(OpenSSL_version(OPENSSL_MODULES_DIR)));
    printf("version_engines=%s\n", s(OpenSSL_version(OPENSSL_ENGINES_DIR)));
    printf("cert_area=%s\n", s(X509_get_default_cert_area()));
    printf("cert_dir=%s\n", s(X509_get_default_cert_dir()));
    printf("cert_file=%s\n", s(X509_get_default_cert_file()));
    printf("private_dir=%s\n", s(X509_get_default_private_dir()));
    printf("ctlog=%d\n", cs != NULL && CTLOG_STORE_load_default_file(cs) == 1);
    CTLOG_STORE_free(cs);
    ERR_clear_error();
    return 0;
}
