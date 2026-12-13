/* usage: sandbox-config-driver
 * Starts libssl the way node 24 does (crypto_util.cc InitCryptoOnce): the default configuration,
 * appname nodejs_conf, CONF_MFLAGS_IGNORE_MISSING_FILE, and a fatal "configuration error" when the
 * load leaves anything on the error queue. Prints "started" (exit 0), or "config-error" after the
 * queue on stderr (exit 1). Built and run by tests/relocation-test.sh. */
#include <stdio.h>
#include <openssl/conf.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

int main(void)
{
    OPENSSL_INIT_SETTINGS *s = OPENSSL_INIT_new();

    if (s == NULL)
        return 2;
    OPENSSL_INIT_set_config_appname(s, "nodejs_conf");
    OPENSSL_INIT_set_config_file_flags(s, CONF_MFLAGS_IGNORE_MISSING_FILE);
    if (!OPENSSL_init_ssl(OPENSSL_INIT_LOAD_CONFIG, s) || ERR_peek_error() != 0) {
        ERR_print_errors_fp(stderr);
        puts("config-error");
        return 1;
    }
    OPENSSL_INIT_free(s);
    puts("started");
    return 0;
}
