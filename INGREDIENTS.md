# Build ingredients

Everything baked into the shipped artifacts, and how a change to it reaches a release. An
*ingredient* is an input to the product; the *own upstream* is the thing this repo exists to port.

| Ingredient | Pinned in | Renovate | On a bump |
|---|---|---|---|
| OpenSSL 3.5 (own upstream) | `UPSTREAM_VERSION` | ✅ `github-releases` on `openssl/openssl` (`^openssl-(?<version>.+)$`), capped to `<3.6` | `release.yml` on push to main cuts `-mavericks.1` |
| clang22 (the compiler, which ships: its `clang.cfg` supplies the 10.9 target and floor, and the build links Recaulk) | `components/clang22/version` | ✅ `github-releases` on `Mavergreen/clang-22`, `-mavericks.N` versioning | repackage |

Planned, CI only (nothing of them ships; each gets a Renovate manager and no repackage): ca-certs,
make and longboat, pinned under `components/` when the on-target job lands.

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
