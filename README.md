# openssl-35

**This README has not been read or edited by a human yet.** Until it has, this project cannot cut
its first release.

OpenSSL 3.5 (an LTS line) for Mac OS X 10.9 Mavericks and later, built with the family's clang22
and installed under `/usr/local/mavergreen/openssl35`.

## Trust

- `OPENSSLDIR` is the product's own `etc/ssl/`, holding upstream's `openssl.cnf`. It is never
  `/System/Library/OpenSSL`.
- The pkg requires the family's `ca-certs` and links `etc/ssl/cert.pem` to its bundle. If ca-certs
  is absent, default verification fails; `-CAfile` still works.
- There is no keychain fallback: a root trusted only in the macOS keychain is not trusted here.
- The source is verified against upstream's own `openssl-<version>.tar.gz.sha256` release asset;
  a release without one fails the build.

## Standalone archive limitation

The standalone archive carries no `cert.pem`: set `SSL_CERT_FILE` or pass `-CAfile`. The module and
engine directories are compiled in as absolute paths, so an archive unpacked outside the pkg prefix
needs `OPENSSL_MODULES` set to load the legacy provider.
