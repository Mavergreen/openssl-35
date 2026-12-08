# Build ingredients

Everything baked into the shipped artifacts, and how a change to it reaches a release. An
*ingredient* is an input to the product; the *own upstream* is the thing this repo exists to port.

| Ingredient | Pinned in | Renovate | On a bump |
|---|---|---|---|
| OpenSSL 3.5 (own upstream) | `UPSTREAM_VERSION` | ✅ `github-releases` on `openssl/openssl` (`^openssl-(?<version>.+)$`), capped to `<3.6` | `release.yml` on push to main cuts `-mavericks.1` |
| clang22 (the compiler: shipyard's `cc-env.sh` gives each slice its `--target`, floor and SDK; on x86_64 clang22's `clang.cfg` links Recaulk into what ships, and arm64 links with clang22's `ld64.lld`) | `components/clang22/version` | ✅ `github-releases` on `Mavergreen/clang-22`, `-mavericks.N` versioning | repackage |
| Sparkle framework (in the updater), the updater's sources and the packaging scripts | shipyard (`Mavergreen/shipyard@v1`) | ✅ the github-actions manager tracks the `@v1` uses in the workflows | `@v1` moves without a pin change, so nothing repackages by itself |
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
  patch to OpenSSL, which this repo does not carry (its patches, below, are the keychain union's and the
  `openssl.cnf` drop-in).
- **`etc/ssl/openssl.cnf`** is upstream's, plus what `patches/0003-openssl-cnf-mavergreen-dropin.patch`
  appends: a comment and, as its last line, `.include /usr/local/mavergreen/etc/openssl35/openssl.cnf.d`.
  The product owns the file and every upgrade replaces it. The user owns that directory: their `*.cnf`
  and `*.conf` files there are read after ours, so they override keys and re-open sections (`[openssl_init]`,
  say). The pkg's postinstall (`build/postinstall-hook.sh`) creates the directory, mode 755, when it is
  absent and never touches what it holds; OpenSSL 3.5 survives a missing include target but leaves a
  "calling stat" error on the thread's error queue, so every install leaves it present. The include is
  absolute in the standalone archive too: a relocated tree reads the family's drop-in directory when
  it exists and nothing otherwise. (The pilot of shipyard's QUEUE 260; uninstall support lives there.)
  The `misc/` scripts name no prefix and ship as upstream installs them.

## Patches to OpenSSL

`patches/*.patch` change OpenSSL's own source. `build/build-slice.sh` applies them in name order,
through shipyard's `apply_patches.sh`, to the verified and freshly extracted tree before Configure; a
patch that does not apply fails the build, naming it. On an OpenSSL bump, refresh any that no longer
apply against the new source. 0001 and 0002 implement the spec's "Trust": libcrypto's default trust is
the family's **keychain union**, as golang-126/127's is (golang-127 `PORT.md`, "Trust invariants").

- **Why:** every consumer reaches the keychain's verdict, and the bundle serves those that cannot read
  it. Default trust is whatever the default locations load (the `cert.pem` link, `SSL_CERT_FILE`,
  `SSL_CERT_DIR`, `openssl.cnf`) **plus** the anchors the user, admin and system trust domains hold
  for SSL; a certificate the keychain denies vetoes every chain it is in, through any store. No
  variable turns it off, and `OPENSSL_X509_TEA_DISABLE` (Apple's 0.9.8 fallback switch) is not
  honoured.
- **`0001-x509-keychain-union-core.patch`** adds `crypto/x509/keychain_union_core.[ch]`, the
  platform-independent core: from the enumerated entries (DER, domain, that domain's SSL result) it
  resolves the anchors (user over admin over system; TrustRoot anchors only a self-signed certificate,
  TrustAsRoot only one that is not, as Go 1.17 resolved them) and the deny set (SHA-256 of each
  denied certificate). It calls neither Apple nor OpenSSL, so `tests/trust-core-test.sh` builds and
  runs it on any host.
- **`0002-x509-keychain-union-trust.patch`** adds the enumeration (`keychain_union_darwin.[ch]`:
  `SecTrustSettingsCopyCertificates`, `SecTrustSettingsCopyTrustSettings`, `SecCertificateCopyData`,
  and `SecPolicyCopyProperties` to recognise the SSL policy, all public on 10.9; only under
  `__APPLE__` and not iOS; a domain that fails to enumerate is skipped) and libcrypto's side
  (`x509_keychain.c`: read once per process with `CRYPTO_THREAD_run_once`, and held until it exits,
  so a keychain change reaches a running process only after it restarts). It hooks two upstream
  files. `by_file.c`: loading the default file (`X509_STORE_set_default_paths`,
  `SSL_CTX_set_default_verify_file` or `_paths`, and the `openssl` commands without `-CAfile`) first
  adds the keychain's anchors, whatever file `SSL_CERT_FILE` names and whether or not it loads; a
  TrustAsRoot anchor gets explicit `anyExtendedKeyUsage` trust so that it anchors without
  `X509_V_FLAG_PARTIAL_CHAIN`. `x509_vfy.c`: after the chain is built, a denied certificate in it
  fails verification with `X509_V_ERR_CERT_REJECTED` at its depth, through `verify_cb`; a DANE-EE
  leaf match, which skips chain building, gets the same check on the leaf. The rest is
  `build.info` and declarations.
- **Linking:** libcrypto links `-framework Security -framework CoreFoundation` (`LDLIBS`), and every
  image links `-dead_strip_dylibs`, so libcrypto alone loads the two; `tests/macho-contract-test.sh`
  holds it to that.
- **Credit:** the core and the enumeration port golang-port's
  `overlay/src/crypto/x509/root_keychainunion*.go`, which adapt Go 1.16/1.17's
  `crypto/x509/root_darwin.go` (Copyright 2020 The Go Authors; BSD-style licence). Each added file
  says so and lists its changes from golang-port's.
- **Tests:** `tests/trust-core-test.sh` (any host) unit-tests the core; `tests/trust-keychain-test.sh`
  (on-target, in the 10.9 guest and on the Apple Silicon runner) writes admin-domain trust settings
  and proves the union and the veto through `openssl verify` and `s_client`.
- **Upward:** a candidate for upstream OpenSSL as an `org.openssl.keychain` store beside winstore;
  not blocking.
- **`0003-openssl-cnf-mavergreen-dropin.patch`** appends the drop-in `.include` to upstream's
  `apps/openssl.cnf`, the file `make install_ssldirs` installs as `openssl.cnf` and `openssl.cnf.dist`
  (see `etc/ssl/openssl.cnf`, above). `tests/config-dropin-test.sh` shows a drop-in changing what the
  built `openssl` reads, and the config loading with the directory absent.
