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

Resuming a TLS session counts as a verification against ca-certs' deny list.
A session kept in the program resumes if ca-certs checked its peer's chain and the deny list hasn't changed since; after a change, the program must restart.
A session saved as bytes and handed back (`i2d_SSL_SESSION`, then `d2i_SSL_SESSION` and `SSL_set_session`, as node's session API and every server ticket do) carries the SHA-256, SHA-1 and tbs-SHA-256 of each certificate ca-certs checked.
It resumes only if the deny list the program holds now denies none of them.
A session without them, or with them damaged, takes a full handshake, as does every session under a host-scoped rule or a broken store.
OpenSSL builds that don't know this field, openssl35 before 3.5.10-mavericks.21 included, can't decode such a session: `d2i_SSL_SESSION` returns NULL, and node then does a full handshake.

Updates replace `etc/ssl/openssl.cnf`, so don't edit it.
Put your own settings in a `.cnf` file in `/usr/local/mavergreen/etc/openssl35/openssl.cnf.d/`.
Start it with a `[section]` header.

The standalone tarball works wherever you unpack it, in a folder only you (or root) can write to.
