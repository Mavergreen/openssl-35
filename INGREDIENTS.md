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

## Trust

- trust: keychain-union: tests/trust-keychain-test.sh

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
  libcrypto's default cert file is then ca-certs' bundle, when that is installed (below); `SSL_CERT_FILE` and `-CAfile` override it.
- **`bin/c_rehash` is made relative, not declared:** upstream's script sets its install prefix and
  `OPENSSLDIR` as literals. The staged tree finds its prefix from the script's own location (Perl's
  `FindBin::RealBin`) and asks that prefix's `bin/openssl version -d` for `OPENSSLDIR`. So it
  uses the directory libcrypto settled on, in the pkg and anywhere the archive is unpacked, and no
  `standalone-text` deviation is needed. `package.sh` refuses a `c_rehash` that does not set them the
  way upstream's 3.5 does.
- **libcrypto finds its tree from its own location** (`patches/0004-darwin-relocatable-dirs.patch`,
  below), so an unpacked archive works anywhere with no `OPENSSL_CONF`, `OPENSSL_MODULES` or
  `SSL_CERT_FILE`: its `openssl.cnf`, its `lib/ossl-modules` and `lib/engines-3` are the ones used. The
  compiled-in `OPENSSLDIR`, `ENGINESDIR` and `MODULESDIR` stay the absolute prefix paths (they are what
  libcrypto falls back to, and `check-standalone-archive.sh` still reports them as warnings). A
  relocated tree has no `cert.pem`, so its default cert file is ca-certs' bundle (the pkg's `cert.pem`
  link names the same file); `SSL_CERT_FILE` and `-CAfile` still win.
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
- **`0004-darwin-relocatable-dirs.patch`** (`__APPLE__` only; every other platform is unchanged) makes
  `ossl_get_openssldir`, `ossl_get_enginesdir` and `ossl_get_modulesdir` (`crypto/defaults.c`, where
  upstream does the same on Windows from the registry) and the `X509_get_default_*` getters
  (`crypto/x509/x509_def.c`) compute their answers once per process, and `OpenSSL_version(OPENSSL_DIR)`
  and its siblings (`crypto/cversion.c`, what `openssl version -d -m -e` prints) report them. libcrypto
  asks `dladdr` for its own file and resolves it with `realpath`; the tree is the directory above the
  one named `lib` holding it. **Looks like ours, and safe:** libcrypto's file can sit anywhere (`/tmp`,
  `/usr/local/lib`), and a tree anyone else can write to would let them plant an `openssl.cnf`, a provider
  or an engine for this process to load, which the root-owned compiled-in directories cannot be made to
  do. So the tree is used only if `<tree>/etc/ssl/openssl.cnf` is a regular file and each of `<tree>`,
  `lib`, `etc`, `etc/ssl` and `openssl.cnf`, and `lib/ossl-modules` and `lib/engines-3` when present,
  passes `lstat` as not a symlink, owned by root or by the owner of libcrypto's file, and neither group-
  nor other-writable (an archive unpacked by a user is theirs, and 755/644, so it passes). Then
  `OPENSSLDIR` is `<tree>/etc/ssl`, `MODULESDIR` `<tree>/lib/ossl-modules` and
  `ENGINESDIR` `<tree>/lib/engines-3`, and the x509 defaults and the default CT log list
  (`ct_log_list.cnf`, `crypto/ct/ct_log.c`) take upstream's suffixes from the first.
  **Fallback:** if any step fails, the test fails, or a path would not fit in a `PATH_MAX` buffer, all
  three keep their compiled-in values and are never mixed; so an app that copies `libcrypto.3.dylib`
  alone into its bundle behaves as before, and the pkg at its home path derives exactly its compiled-in
  values. **Cert file:** if the chosen `<OPENSSLDIR>/cert.pem` does not exist, the default cert file is
  `/usr/local/mavergreen/ca-certs/etc/openssl/certs/ca-certificates.crt` (the family's trust invariant
  puts that contract path first among bundles), whether the directories were derived or compiled in;
  the check is made once per process. Environment variables keep their upstream precedence
  (`OPENSSL_CONF`, `OPENSSL_MODULES`, `OPENSSL_ENGINES`, `SSL_CERT_FILE`, `SSL_CERT_DIR`), and nothing
  new is read. The keychain union (0001, 0002) is untouched: it hooks the default-file load, so its
  anchors and its Deny veto apply whatever that resolves to, a missing file included.
  `tests/relocation-test.sh` runs a relocated copy with the environment unset, and copies with one
  defect each (a directory not named `lib`, group- or other-writable, a symlink), and
  `tests/macho-contract-test.sh` holds libcrypto to the three compiled-in strings.
- **`0005-unreadable-default-config-is-missing.patch`** (`crypto/conf/conf_mod.c`, every platform)
  treats a default `openssl.cnf` that `fopen` refuses with `EACCES` or `EPERM` (the macOS App Sandbox)
  as a missing one, when the caller asked for missing files to be ignored
  (`CONF_MFLAGS_IGNORE_MISSING_FILE`, as node and upstream's own default init do) and `OPENSSL_CONF` is
  unset. So a sandboxed program starts with no configuration, where upstream stops it with a
  configuration error; a file named by the caller or by `OPENSSL_CONF` that cannot be read stays an
  error. Trust is not loosened: the keychain union and the default cert file are as before. Shipyard's
  ruling (QUEUE 286, sandbox addendum, 2026-12-13); found by nodejs-24's
  `parallel/test-macos-app-sandbox` on 10.9. `tests/relocation-test.sh` starts a node-like driver
  against a copy whose `openssl.cnf` is mode 000, and with `OPENSSL_CONF` naming it.
  **Upward:** a candidate for upstream, which tolerates `ENOENT` alone.
