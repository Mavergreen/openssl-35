# Build ingredients

Everything baked into the shipped artifacts, and how a change to it reaches a release. An
*ingredient* is an input to the product; the *own upstream* is the thing this repo exists to port.

| Ingredient | Pinned in | Renovate | On a bump |
|---|---|---|---|
| OpenSSL 3.5 (own upstream) | `UPSTREAM_VERSION` | ✅ `github-releases` on `openssl/openssl` (`^openssl-(?<version>.+)$`), capped to `<3.6` | `release.yml` on push to main cuts `-mavericks.1` |
| clang22 (the compiler, which ships: its `clang.cfg` supplies the 10.9 target and floor, and the build links Recaulk) | `components/clang22/version` | ✅ `github-releases` on `Mavergreen/clang-22`, `-mavericks.N` versioning | repackage |
| Sparkle framework (in the updater), the updater's sources and the packaging scripts | shipyard (`Mavergreen/shipyard@v1`) | ✅ the github-actions manager tracks the tag, once the workflows land | `@v1` moves without a pin change, so nothing repackages by itself |
| ca-certs (CI only: the on-target job installs it in the 10.9 guest before this pkg, which `--requires ca-certs`, so `tests/smoke-mavericks.sh`'s `s_client` verifies against its bundle; nothing of it ships) | `components/ca-certs/version` | ✅ `github-releases` on `Mavergreen/ca-certs`, `-mavericks.N` versioning | no release: nothing shipped changes |
| make (CI only: the on-target job installs it in the 10.9 guest, which has no Command Line Tools and so no working make, for upstream's `make test`; nothing of it ships) | `components/make/version` | ✅ `github-releases` on `Mavergreen/make`, `-mavericks.N` versioning | no release: nothing shipped changes |
| longboat (CI only: the on-target job installs it in the 10.9 guest and runs `longboat sdk install 10.9`, which clang22's pkg requires for `tests/consumer-link-test.sh`; nothing of it ships) | `components/longboat/version` | ✅ `github-releases` on `Mavergreen/longboat`, `YYYYMMDD.N` versioning | no release: nothing shipped changes |

The three CI-only pins stay out of the repackage caller's `paths:`, so a bump re-runs CI and
releases nothing.

## Versioning

- port

## How each ingredient is verified

- **OpenSSL:** the tarball against `openssl-<version>.tar.gz.sha256`, the checksum upstream attaches
  to the same GitHub release, fetched afresh on every run (`build/fetch-source.sh`). A release with
  no such asset fails; it is never skipped.
- **clang22:** shipyard's `fetch_product_pkg.sh`, against the release's `SHA256SUMS`.

## Declared state

- upstream: UPSTREAM_VERSION
- clang22: components/clang22/version

## Conformance deviations

- arm64:usr/local/mavergreen/openssl35/*: python-315's arm64 slice links it for _ssl and _hashlib, on Apple Silicon developers' Macs that build and test Mavericks artifacts
- artifact-conformance: build/package.sh pipes artifact-facts.sh into check-artifact-conformance.sh itself and fails on any finding, so a package run on Linux, a modern Mac or 10.9 checks what the build job's does; retire when the gate reads the scripts a workflow runs
- macos-runner:release.yml:modern-smoke: runs the arm64 slice natively on Apple Silicon; exit: the static proof covers non-Go arm64 slices

## Standalone archive

`build/package.sh` makes the archive first (`openssl35-<version>-macos-<arch>.tar.gz`) and derives the
pkg from it; `packaging/openssl35.standalone-bundled` is empty, since the archive bundles nothing.

- **`etc/ssl/cert.pem` is pkg-only:** an absolute link to ca-certs' registered bundle,
  `/usr/local/mavergreen/ca-certs/etc/openssl/certs/ca-certificates.crt`, added by
  `stage_pkg_from_archive.sh --pkg-only`; the pkg `--requires ca-certs`. The archive has none:
  its users set `SSL_CERT_FILE` or pass `-CAfile`.
- **`bin/c_rehash` is made relative, not declared:** upstream's script sets its install prefix and
  `OPENSSLDIR` as literals. The staged tree finds both from the script's own location instead
  (Perl's `FindBin`), which is the same place in the pkg and anywhere the archive is unpacked, so no
  `standalone-text` deviation is needed. `package.sh` refuses a `c_rehash` that does not set them the
  way upstream's 3.5 does.
- **Compiled-in directories stay absolute:** `OPENSSLDIR`, `ENGINESDIR` and `MODULESDIR` are strings in
  libcrypto, which `check-standalone-archive.sh` reports only as warnings. An archive unpacked away from
  the prefix reads the prefix's `openssl.cnf` (none, without the pkg) unless `OPENSSL_CONF` names its
  own, and loads the legacy provider only with `OPENSSL_MODULES` set to its `lib/ossl-modules`; the
  README says so. Changing either needs a
  patch to OpenSSL, which this repo does not carry.
- **`etc/ssl/openssl.cnf` and the `misc/` scripts** name no prefix and ship as upstream installs them.
