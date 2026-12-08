/* usage: config-dropin-driver absent|present
 * OPENSSL_CONF names a config whose last line includes a drop-in directory; OPENSSL_MODULES the
 * tree's lib/ossl-modules.
 *   absent   the directory does not exist: loading the config as libcrypto's automatic load does
 *            (OPENSSL_init_crypto with OPENSSL_INIT_LOAD_CONFIG) returns 1 and leaves nothing on the
 *            error queue; NCONF_load of the same file, which sets no error mark, does leave the
 *            include's "calling stat" error, so the clean queue is the mark's doing. The legacy
 *            provider is not available.
 *   present  the directory holds a drop-in that re-opens [provider_sect] to add the legacy provider
 *            and sets [req_distinguished_name] countryName_default = ZZ: the same load returns 1 with
 *            a clean queue and the legacy provider is available, so OPENSSL_init_crypto reads the
 *            directory; NCONF_load of the file reads ZZ. */
#include <stdio.h>
#include <string.h>
#include <openssl/conf.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/provider.h>

static int fail(const char *m)
{
    fprintf(stderr, "config-dropin-driver: %s\n", m);
    ERR_print_errors_fp(stderr);
    return 1;
}

int main(int argc, char **argv)
{
    const char *mode = argc == 2 ? argv[1] : "";
    int init;

    if (strcmp(mode, "absent") && strcmp(mode, "present"))
        return fail("usage: config-dropin-driver absent|present");
    init = OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, NULL);
    if (init != 1)
        return fail("OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG) did not return 1");
    if (ERR_peek_error() != 0)
        return fail("OPENSSL_init_crypto left an error on the queue");
    printf("ok: %s: OPENSSL_init_crypto returns 1 and the error queue is empty\n", mode);
    if (OSSL_PROVIDER_available(NULL, "legacy") != (strcmp(mode, "present") == 0))
        return fail("the legacy provider's availability is not what the drop-in's presence says: OPENSSL_init_crypto does not read the directory");
    printf("ok: %s: the legacy provider is %s\n", mode, strcmp(mode, "present") == 0 ? "available" : "not available");

    {
        char *file = CONF_get1_default_config_file();
        CONF *c = NCONF_new(NULL);
        long eline = 0;
        int ok;
        const char *v;

        if (file == NULL || c == NULL)
            return fail("no default config file name");
        ok = NCONF_load(c, file, &eline);
        if (strcmp(mode, "absent") == 0) {
            if (ERR_peek_error() == 0)
                return fail("NCONF_load of the config with the directory absent left no error: the include is not being read");
            ERR_clear_error();
            printf("ok: absent: NCONF_load itself leaves the include's error, which the automatic load's mark removes\n");
        } else {
            if (!ok)
                return fail("NCONF_load of the config failed");
            v = NCONF_get_string(c, "req_distinguished_name", "countryName_default");
            if (v == NULL || strcmp(v, "ZZ") != 0)
                return fail("the drop-in's countryName_default is not read");
            printf("ok: present: the drop-in's countryName_default (ZZ) is read\n");
        }
        NCONF_free(c);
        OPENSSL_free(file);
    }
    return 0;
}
