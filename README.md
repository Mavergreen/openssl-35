# openssl-35

[OpenSSL](https://www.openssl.org/) 3.5 LTS for Mac OS X 10.9 Mavericks.

## How to use

Given source code:

```sh
cc -I/usr/local/mavergreen/openssl35/include \
   -L/usr/local/mavergreen/openssl35/lib -Wl,-rpath,/usr/local/mavergreen/openssl35/lib \
   myprogram.c -lssl -lcrypto
```

Or set `PKG_CONFIG_PATH` to `/usr/local/mavergreen/openssl35/lib/pkgconfig` and ask for `libssl libcrypto`.

## Certificates and configuration

Trusted roots come from [ca-certs](https://github.com/Mavergreen/ca-certs) and the Keychain, with Never Trust honored.

Updates replace `etc/ssl/openssl.cnf`, so don't edit it.
Put your own settings in a `.cnf` file in `/usr/local/mavergreen/etc/openssl35/openssl.cnf.d/`.
Start it with a `[section]` header.

The standalone tarball works wherever you unpack it, in a folder only you (or root) can write to.
