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
A session keeps the certificates its peer sent, and resumes only if the chain rebuilt from them, with the program's trust as it is now, holds nothing ca-certs denies; otherwise it takes a full handshake, which refuses a denied chain.
That holds for a session saved as bytes and handed back too (`i2d_SSL_SESSION`, then `d2i_SSL_SESSION` and `SSL_set_session`, as node's session API and every server ticket do).
A client that verifies nothing (`SSL_VERIFY_NONE` and no callback) resumes as upstream's does, as its full handshake accepts a denied chain too.
A session saved without its peer's certificates (by an earlier openssl35) or with them damaged takes a full handshake under any deny rule, as does every session under a host-scoped rule or a broken store.
If ca-certs' deny list has changed since the program started, resuming fails until the program restarts.
A program that can no longer read ca-certs after it started (it chrooted, or dropped privileges) takes full handshakes instead.
OpenSSL builds that don't know the field, openssl35 3.5.10-mavericks.20 and earlier included, can't decode such a session: `d2i_SSL_SESSION` returns NULL, and node then does a full handshake.

Updates replace `etc/ssl/openssl.cnf`, so don't edit it.
Put your own settings in a `.cnf` file in `/usr/local/mavergreen/etc/openssl35/openssl.cnf.d/`.
Start it with a `[section]` header.

The standalone tarball works wherever you unpack it, in a folder only you (or root) can write to.
