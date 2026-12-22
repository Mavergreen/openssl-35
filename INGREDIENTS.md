# Build ingredients

Everything baked into the shipped artifacts, and how a change to it reaches a release. An
*ingredient* is an input to the product; the *own upstream* is the thing this repo exists to port.

| Ingredient | Pinned in | Renovate | On a bump |
|---|---|---|---|
| OpenSSL 3.5 (own upstream) | `UPSTREAM_VERSION` | ✅ `github-releases` on `openssl/openssl` (`^openssl-(?<version>.+)$`), capped to `<3.6` | `release.yml` on push to main cuts `-mavericks.1` |
| clang22 (the compiler: shipyard's `cc-env.sh` gives each slice its `--target`, floor and SDK; on x86_64 clang22's `clang.cfg` links Recaulk into what ships, and arm64 links with clang22's `ld64.lld`) | `components/clang22/version` | ✅ `github-releases` on `Mavergreen/clang-22`, `-mavericks.N` versioning | repackage |
| Sparkle framework (in the updater), the updater's sources and the packaging scripts | shipyard (`Mavergreen/shipyard@v1`) | ✅ the github-actions manager tracks the `@v1` uses in the workflows | `@v1` moves without a pin change, so nothing repackages by itself |
| ca-certs (CI only: the on-mavericks job installs it in the 10.9 guest before this pkg, which `--requires ca-certs`, so `tests/smoke-mavericks.sh`'s `s_client` verifies against its bundle; nothing of it ships) | `components/ca-certs/version` | ✅ `github-releases` on `Mavergreen/ca-certs`, `-mavericks.N` versioning | no release: nothing shipped changes |
| make (CI only: the on-mavericks job installs it in the 10.9 guest, which has no Command Line Tools and so no working make, for upstream's `make test`; nothing of it ships) | `components/make/version` | ✅ `github-releases` on `Mavergreen/make`, `-mavericks.N` versioning | no release: nothing shipped changes |
| longboat (CI only: the on-mavericks job installs it in the 10.9 guest and runs `longboat sdk install 10.9`, which clang22's pkg requires for `tests/consumer-link-test.sh`; nothing of it ships) | `components/longboat/version` | ✅ `github-releases` on `Mavergreen/longboat`, `YYYYMMDD.N` versioning | no release: nothing shipped changes |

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

- trust: mavergreen-trust 1 and 2: tests/trust-consumer-test.sh

## Conformance deviations

- arm64:usr/local/mavergreen/openssl35/*: python-315's arm64 slice links it for _ssl and _hashlib, on Apple Silicon developers' Macs that build and test Mavericks artifacts
- artifact-conformance: build/package.sh pipes artifact-facts.sh into check-artifact-conformance.sh itself and fails on any finding, so a package run on Linux, a modern Mac or 10.9 checks what the build job's does; retire when the gate reads the scripts a workflow runs
- macos-runner:release.yml:modern-smoke: runs the arm64 slice natively on Apple Silicon; exit: the static proof covers non-Go arm64 slices

## Standalone archive

`build/package.sh` makes the archive first (`openssl35-<version>-macos-<arch>.tar.gz`) and derives the
pkg from it; `packaging/openssl35.standalone-bundled` is empty, since the archive bundles nothing.

- **`etc/ssl/cert.pem` is pkg-only:** a relative link (`../../../ca-certs/etc/openssl/certs/ca-certificates.crt`,
  as shipyard rules for inter-product links) to ca-certs' registered bundle,
  `/usr/local/mavergreen/ca-certs/etc/openssl/certs/ca-certificates.crt`, added by
  `stage_pkg_from_archive.sh --pkg-only`; the pkg `--requires ca-certs`. The archive has none:
  libcrypto's default cert file is then ca-certs' bundle, when that is installed (below); `SSL_CERT_FILE` and `-CAfile` override it.
  With ca-certs' compiled trust installed, the default cert file is not read at all (0002, below).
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
  link names the same file); `SSL_CERT_FILE` and `-CAfile` still win. Both matter only without
  ca-certs' compiled trust; with it, a relocated tree reads the `ca-certs` beside it when there is one,
  else `/usr/local/mavergreen/ca-certs` (0002, below).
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
the trust **ca-certs compiles** (ca-certs' `share/ca-certs/trust-cases/CONSUMER.md`).
This reader also supports format 3 for hostname-specific denials.

- **Why:** one compiler turns the keychain's user, admin and system trust settings and ca-certs' own
  bundle, withdrawn roots and blocked intermediates into one store, and every consumer reaches its
  verdict. It replaces the keychain union, which read the keychain itself and missed admin denies whose
  certificate is in no keychain (QUEUE 8: ca-certs' OneCRL blocked intermediates). Maintainer
  decisions (ca-certs' trust-compiler spec, 2026-12-13): ca-certs is required, `SSL_CERT_FILE` and
  `SSL_CERT_DIR` are dropped, a root is removed by marking it Never Trust, other bundles are not inputs.
- **`0001-mavergreen-trust-core.patch`** adds `crypto/x509/mavergreen_trust_core.[ch]`, the
  platform-independent core. It parses the format line and deny file. Format 1 allows blank lines,
  `#` comments, `sha256 <64 lowercase hex>` and `sha1 <40 lowercase hex>`. Format 2 adds
  `tbs-sha256 <64 lowercase hex>`. Format 3 lets any digest carry a `host <name> ` prefix.
  The core selects the build a process reads (`var/trust/uid/<uid>/current` if it exists, else
  `var/trust/system/current`, resolved once). It uses libc only, so `tests/trust-core-test.sh` builds
  and runs it on any host.
- **`0002-mavergreen-trust-libcrypto.patch`** adds libcrypto's side (`x509_mavergreen_trust.c`), read
  once per process with `CRYPTO_THREAD_run_once` and held until it exits, so a trust change reaches a
  running process only after it restarts. **Where:** ca-certs is `/usr/local/mavergreen/ca-certs`,
  except that a tree libcrypto found itself in (0004: `T/etc/ssl`) uses `T`'s sibling `ca-certs` when
  that exists and passes 0004's rule for the tree: the directory holding `T`, `ca-certs`, and its
  `var` and `var/trust` when present, are each a directory and not a symlink, owned by root or by
  `T`'s owner, and writable by neither group nor others (so another user cannot plant trust beside a
  tree unpacked in a shared directory); otherwise ca-certs is the host's. For the pkg both are the
  same directory, and the tests use the sibling. **States:**
  *present*: the default load (`by_file.c`: `X509_STORE_set_default_paths`,
  `SSL_CTX_set_default_verify_file` or `_paths`, the `openssl` commands without `-CAfile`) adds
  `keychain-anchors.pem` and `bundle-anchors.pem` and nothing else: `SSL_CERT_FILE`, the default file,
  `SSL_CERT_DIR` and the default directory (`by_dir.c`) are not read; an anchor that is not
  self-signed gets explicit `anyExtendedKeyUsage` trust, so it anchors where it sits without
  `X509_V_FLAG_PARTIAL_CHAIN`. *Broken* (an unknown format; a deny, or an anchor file, that is
  missing, unreadable or malformed; outputs the process cannot read, as in the App Sandbox): one
  stderr line, `openssl35: <path>: <reason>; trusting nothing`, no anchors, and every verification
  fails with `X509_V_ERR_UNSPECIFIED`, explicit stores included; the process still starts. *Absent*
  (no `var/trust`): upstream's default trust, and on macOS one stderr line saying ca-certs is not
  installed. **Veto:** `x509_vfy.c` rejects a chain holding a certificate whose digest matches a rule in
  `deny`, with `X509_V_ERR_CERT_REJECTED` at its depth through `verify_cb`, whatever store the caller
  built (`-CAfile` included), also when the chain did not build (the veto is then the reason given),
  and on a DANE-EE leaf match, which skips chain building.
  Scoped rules compare the exact reference names, IP address and client SNI, folding ASCII case and
  ignoring one final dot. With no identity a matching digest still vetoes the chain.
  A broken store or any scoped rule requires a full handshake. With only global rules, a
  verified client or a server checking a cached client certificate can resume a session checked
  in this process (0007 says what counts as checked). A serialized session loses that marker. It
  resumes only by the identities 0008 records in it, re-checked against the deny list held now,
  and with none it needs a fresh chain. Under global rules, a client using `SSL_VERIFY_NONE` with an
  ordinary verification callback rechecks the cached leaf before resuming a session checked in this
  process; a serialized one, like a verified client's, resumes only through 0008. Behind an application
  certificate verifier, 0007 says when a session may resume, and 0008 when a serialized one may.
  A new generation with a different format or deny file blocks attempted resumption until restart.
  Ordinary full handshakes still use the process snapshot.
  `by_store.c` needs no hook: 3.5 has no default store URI.
- **Linking:** libcrypto links no framework, and nothing else is loaded but `/usr/lib`;
  `tests/macho-contract-test.sh` holds every image to that, and libcrypto to naming
  `/usr/local/mavergreen/ca-certs`.
- **Tests:** `tests/trust-core-test.sh` (any host) unit-tests the core. `tests/trust-consumer-test.sh`
  (macOS, in the 10.9 guest and on the modern runner) runs ca-certs' consumer table, from the installed
  `share/ca-certs/trust-cases`, through a relocated copy whose sibling `ca-certs` names each case, plus
  `SSL_CERT_FILE`/`SSL_CERT_DIR` adding nothing, `-CAfile`, DANE-EE, uid over system, ca-certs absent,
  and one process keeping its first build. `tests/trust-keychain-test.sh` (on-mavericks) writes
  admin-domain trust settings, waits for ca-certs' LaunchDaemon to recompile, and proves anchors and
  the veto through `openssl verify` and `s_client`; on every Mac it also refuses a OneCRL
  intermediate ca-certs blocks (QUEUE 8).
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
  new is read. With ca-certs' compiled trust installed (0001, 0002) the default cert file is not read
  at all; its anchors and its veto apply whatever the directories resolve to.
  `tests/relocation-test.sh` runs a relocated copy with the environment unset, and copies with one
  defect each (a directory not named `lib`, group- or other-writable, a symlink), and
  `tests/macho-contract-test.sh` holds libcrypto to the three compiled-in strings.
- **`0005-unreadable-default-config-is-missing.patch`** (`crypto/conf/conf_mod.c`, every platform)
  treats a default `openssl.cnf` that `fopen` refuses with `EACCES` or `EPERM` (the macOS App Sandbox)
  as a missing one, when the caller asked for missing files to be ignored
  (`CONF_MFLAGS_IGNORE_MISSING_FILE`, as node and upstream's own default init do) and `OPENSSL_CONF` is
  unset. So a sandboxed program starts with no configuration, where upstream stops it with a
  configuration error; a file named by the caller or by `OPENSSL_CONF` that cannot be read stays an
  error. Trust is not loosened: ca-certs' compiled trust and the default cert file are as before. Shipyard's
  ruling (QUEUE 286, sandbox addendum, 2026-12-13); found by nodejs-24's
  `parallel/test-macos-app-sandbox` on 10.9. `tests/relocation-test.sh` starts a node-like driver
  against a copy whose `openssl.cnf` is mode 000, and with `OPENSSL_CONF` naming it.
  **Upward:** a candidate for upstream, which tolerates `ENOENT` alone.
- **`0006-mavergreen-trust-deny-named.patch`** (`ssl/`, `crypto/x509/`, every platform) makes every TLS
  refusal ca-certs causes say why. 0002 aborts a handshake whose chain ca-certs denies, or any chain
  under a broken store, even under a verification callback that lets every error pass (node's), and
  refuses a resumption after a new generation changed the policy; each raised upstream's bare
  `SSL_R_CERTIFICATE_VERIFY_FAILED`, like any other verify failure, and a client that aborts never
  stores the peer, so node could read nothing (nodejs-24#38: its probe waited 15 s on a handshake that
  had failed in 9 ms). Now, where a client refuses a server's chain or a server a client's, the error
  carries `denied by ca-certs: certificate at depth N, sha256 HEX, subject /...` for a deny the store
  context marked (`mgt_denied`), or `ca-certs store is broken: <path>: <reason>` (`mgt_say`'s words,
  kept once inside `mgt_load`'s `RUN_ONCE` and read only after it) when the store really is broken,
  never for another `X509_V_ERR_UNSPECIFIED`; a refused resumption, client or server, carries `ca-certs trust changed since
  this process read it: restart the program to use it`. `SSL_get_verify_result` still reads
  `X509_V_ERR_CERT_REJECTED` or `X509_V_ERR_UNSPECIFIED`, and the alerts are unchanged. A rejection
  ca-certs did not make is unchanged. The broken store's own X509 error carries the same words, for a
  direct `X509_verify_cert` caller, whose first queued error it is: a program may report only the
  first queued error, and node does (nodejs-24#38); over TLS it is dropped with the rest, below.
  Where ca-certs refuses a peer's chain, the errors the verification queued before the refusal (upstream's own, such as `ASN1_item_verify_ctx`'s on a signature that does not verify,
  which the callback let pass) are dropped, so the refusal is the only error queued; a refusal
  ca-certs did not make keeps them, as upstream. These are all the aborts 0001-0005 add (`statem_clnt.c` twice,
  `statem_srvr.c` through `ssl_cert.c`, `ssl_sess.c`). CONSUMER.md 3 and 5: "the refusal reads
  'denied'", "Denied is the last word". `tests/trust-consumer-test.sh` holds every refusing TLS mode to
  its words and verify result, and runs 041's and 050's rules under node's callback, client and
  server, each on its own store, plus a denied intermediate (depth 1 and its sha256) and a
  host-scoped deny; an untrusted leaf, and an application's own `X509_V_ERR_UNSPECIFIED` on a sound
  store, carry none of these words. Every refusal's first queued error must carry its words too,
  at TLS 1.2 and 1.3, the server's refused resumption included (its client a fresh process, which
  reads the new generation as its first, so only the server can refuse), and a denied intermediate
  behind a leaf's bad signature, standing in for CONSUMER.md row 066 (whose intermediate's own
  signature is not checked here, being a trust anchor), client and server, is refused as denied
  with nothing queued ahead of it, once a direct verification shows upstream queues its error first.
  **Upward:** none; the trust is ours.
- **`0007-mavergreen-trust-resume-checked.patch`** (`ssl/`, `crypto/x509/`, every platform) widens what
  counts as "checked" for 0002's resumption rule. 0002 counted only a verify result of `X509_V_OK`,
  so a session an application accepted unverified (node's `rejectUnauthorized: false`: a self-signed
  or untrusted peer under a callback that lets every error pass) never resumed under ca-certs'
  global deny list, unlike upstream, and node's own resumption tests failed (nodejs-24#38). Since
  0006 a deny aborts the handshake under any callback, so a session whose chain ca-certs checked,
  denying nothing, is as safe to resume. `check_mavergreen_deny` records that on the store context
  (`mgt_clean`) when it finishes, over whatever chain was built. From 0009 a partial chain no
  longer counts: a store that later gains its issuer lets a full handshake build past it. An internal error
  in the chain build (`build_chain` < 0) may stop it anywhere, so it clears `mgt_clean`.
  `ssl_cert.c` copies the flag to the connection (`mgt_chain_checked`) for a certificate chain
  when the connection's verify result `i` is success: `X509_verify_cert`'s, or an application
  verifier's return (which may run `X509_verify_cert` on that context, or not). The client and the
  server set the session's `mgt_checked` to 0002's condition (`X509_V_OK`) or that. The widening
  adds nothing for a raw public key, an application verifier (`SSL_CTX_set_cert_verify_callback`)
  that runs no `X509_verify_cert` on the handshake's context (it still counts, as before, when it
  leaves `X509_V_OK`), a verification that failed, stopped before the check finished, or stopped
  on an internal error, or a broken store; a serialized session (a ticket included) resumes only
  through 0008, a new generation still refuses resumption until restart, and scoped rules
  still require a full handshake. A session that resumes keeps the verify result of its full
  handshake, as upstream's does: an unverified session set on a connection with `SSL_VERIFY_PEER`
  and no callback resumes, and `SSL_get_verify_result` reports the stored error, which that
  connection must check (0002 and 0007 add no verification on resuming, only the deny list).
  CONSUMER.md: "Resuming a TLS session is a verification".
  `tests/trust-consumer-test.sh` resumes an unverified session under a global deny that does not
  match it, client and server (`unverified`, `server-unverified`); refuses it after the deny list
  changed (`unverified-changed`, `server-unverified-changed`); resumes behind an application
  verifier that leaves `X509_V_OK` (`unverified-app`, `server-unverified-app`), and takes a full
  handshake behind one that leaves an error and runs no check (`unverified-app-error`,
  `server-unverified-app-error`), or that ignores a chain build stopped by an internal error (a
  store whose issuer lookup fails; `unverified-app-internal`, client side), at TLS 1.2 and 1.3.
  **Upward:** none; the trust is ours.
- **`0008-mavergreen-trust-resume-digests.patch`** (`ssl/`, `crypto/x509/`, every platform) lets a
  serialized session resume once its chain is re-checked. 0007's marker lives only in the process,
  and `d2i_SSL_SESSION` clears it, so a session that left as bytes (`i2d_SSL_SESSION`, then `d2i` and
  `SSL_set_session`: node's whole session API, and every server ticket) took a full handshake under
  any global deny list, unlike upstream; 16 of node's resumption tests failed (nodejs-24#38). Where a
  verification ends with the session counted as checked (0002's `X509_V_OK` or 0007's
  `mgt_chain_checked`) and a peer certificate, the session keeps the identities of every
  certificate `ossl_x509_mavergreen_tls_check` checked (the leaf, then the chain the store context
  holds), with the keys a global rule matches (`mgt_denied`): sha256, sha1 and tbs-sha256. Nothing is
  kept otherwise. They are serialized as an optional field, `[100] EXPLICIT OCTET STRING`, after
  upstream 3.5's `[0]` to `[20]`: a format byte, 84 bytes per certificate, then their SHA-256. On
  resuming, client or server, a session without 0007's marker that carries them resumes when the
  store is sound, no scoped rule exists (scoped rules still need a full handshake), and no global
  rule now matches any of them. Otherwise it takes a full handshake, which refuses a denied chain.
  That holds for a client under a verification callback with `SSL_VERIFY_NONE` too (node's own
  mode, `crypto_tls.cc`), whose serialized session 0002 let resume on its cached leaf alone (a
  check 0002 added in 3.5.10-mavericks.15; before it, nothing): a new list denying its intermediate
  did not stop it, measured on .20. A client with `SSL_VERIFY_NONE` and no callback still resumes
  unchecked, as its full handshake accepts a denied chain too.
  `d2i_SSL_SESSION` drops the field when its format, length or SHA-256 is wrong, so damaged bytes
  read as none. A decoder without the field refuses the whole session: stock OpenSSL 3.5.5 and
  openssl35 3.5.10-mavericks.20, measured, fail `d2i_SSL_SESSION` with `wrong tag`. node then sets
  no session (`TLSWrap::SetSession`), and a server's undecodable ticket counts as none, so either
  way that is a full handshake. The identities are no more to be trusted than the peer certificate
  the session already holds: a client's saved session is the application's own data, and a ticket is
  encrypted and authenticated under the server's key. A patch of its own, not more of 0007: 0007 is
  the in-process marker, and this is a session format, which an OpenSSL bump may reach on its own.
  CONSUMER.md: "re-checks the session's peer chain against the deny list it holds now".
  `tests/trust-consumer-test.sh`, at TLS 1.2 and 1.3, client and server, verified or not, and
  the client in node's mode as well (`serial-*`), saves a session and resumes it in a fresh process under the same deny list and
  under one naming nothing in the chain. It refuses one whose intermediate a new list denies by
  sha256, sha1 or tbs-sha256, or whose leaf is denied, and takes a full handshake under a scoped
  rule. In one process it resumes through a server's external cache, and takes a full handshake
  with the field stripped (as before 0008), truncated, changed, empty or in an unknown format. Bytes
  cut inside the field do not decode. `import` and `pin-import` now resume, and a session that does
  not count as checked still takes a full handshake as bytes (`-import`, `-ticket`).
  `tests/session-tag-test.sh` fails if the upstream OpenSSL that `UPSTREAM_VERSION` names tags an
  `SSL_SESSION_ASN1` field at or above `[100]`.
  **Upward:** none; the trust is ours.
- **`0009-mavergreen-trust-chain-complete.patch`** (`ssl/`, `crypto/x509/`, every platform) counts a
  chain as checked for 0007's marker, and so for 0008's identities, only when it is complete. An
  unverified session's chain may stop short: the peer sends [L,I] and the store trusts nothing, so
  the build ends at I. Once the store gains I's issuer X (`X509_STORE_add_cert`, a CApath file,
  another `SSL_CTX`, or a fresh process: routes closed for a partial chain only, see below), a full handshake builds [L,I,X] and refuses it when the
  deny list names X, but 3.5.10-mavericks.21 resumed the session, measured at TLS 1.2 and 1.3,
  client and server. `ossl_x509_mavergreen_chain_complete` calls a chain complete when its top is
  one `build_chain` stops at by itself (`X509_self_signed(top, 0)`: its names self-issued, its key
  identifiers matching and signing allowed, its signature not checked), or a trust anchor
  from the store: `num_untrusted < n` (the chain's certificates from index `num_untrusted` up came
  from the store), and either `X509_V_FLAG_PARTIAL_CHAIN` is set, so that any store certificate
  is an anchor, or `X509_check_trust` trusts it for the context's trust setting, as ca-certs'
  explicit anchors are. Under `X509_V_FLAG_PARTIAL_CHAIN`, then, a store anchor that is not
  self-signed counts as complete. A store certificate that is no anchor does not, nor a top the
  peer sent. 0002's condition is unchanged: a verify result of `X509_V_OK` counts as before. A
  DANE-EE match leaves only the leaf in the chain, so beside an error let pass it now takes a full
  handshake unless the leaf is self-signed. The cost is not only a full handshake: a server that
  requires session reuse (vsftpd's `require_ssl_reuse`) refuses the data connection of a client that
  lets errors pass on a partial [L,I] chain, as it did before 0007.
  Not closed: a store issuer found at any level, on an alternate or a longer path. Complete does
  not mean final: under trusted-first, a peer's [L,I,R], R self-signed and untrusted, is complete,
  and a store that later gains R', R's subject and key issued by a denied Y, lets a full handshake
  build [L,I,R',Y] and refuse it, while the session resumes. And whether a top is an anchor
  depends on the store and its flags: an `anchor` or `partial-anchor` session set on another
  `SSL_CTX`, or decoded in another process, where I is not trusted or `X509_V_FLAG_PARTIAL_CHAIN`
  is off and the store holds a denied X, resumes where a full handshake refuses. The fix for both
  is to rebuild the chain on resuming (QUEUE 340). CONSUMER.md: "Resuming a TLS session is a verification".
  `tests/trust-consumer-test.sh`, at TLS 1.2 and 1.3, client and server, refuses to resume a
  partial chain once the store gains its denied issuer, by `X509_STORE_add_cert` (also under
  `X509_V_FLAG_PARTIAL_CHAIN`, when I came from the peer), a CApath file or another `SSL_CTX`
  (`chain-*-add`, `-add-flag`, `-capath`, `-ctx`), and as bytes in a fresh process whose store
  holds it (`serial-client-node-partial`, `serial-server-partial`). A complete chain, an
  explicitly trusted anchor and a store anchor under `X509_V_FLAG_PARTIAL_CHAIN` still resume
  (`chain-*-complete`, `-anchor`, `-partial-anchor`). The `unverified` serialized cases now send
  their root, so that their chains are complete.
  **Upward:** none; the trust is ours.
