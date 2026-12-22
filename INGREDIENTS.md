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
  Whether a TLS session may resume is 0007's: 0001-0006 change only full handshakes.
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
  under a broken store, even under a verification callback that lets every error pass (node's); each
  raised upstream's bare
  `SSL_R_CERTIFICATE_VERIFY_FAILED`, like any other verify failure, and a client that aborts never
  stores the peer, so node could read nothing (nodejs-24#38: its probe waited 15 s on a handshake that
  had failed in 9 ms). Now, where a client refuses a server's chain or a server a client's, the error
  carries `denied by ca-certs: certificate at depth N, sha256 HEX, subject /...` for a deny the store
  context marked (`mgt_denied`), or `ca-certs store is broken: <path>: <reason>` (`mgt_say`'s words,
  kept once inside `mgt_load`'s `RUN_ONCE` and read only after it) when the store really is broken,
  never for another `X509_V_ERR_UNSPECIFIED`. `SSL_get_verify_result` still reads
  `X509_V_ERR_CERT_REJECTED` or `X509_V_ERR_UNSPECIFIED`, and the alerts are unchanged. A rejection
  ca-certs did not make is unchanged. The broken store's own X509 error carries the same words, for a
  direct `X509_verify_cert` caller, whose first queued error it is: a program may report only the
  first queued error, and node does (nodejs-24#38); over TLS it is dropped with the rest, below.
  Where ca-certs refuses a peer's chain, the errors the verification queued before the refusal (upstream's own, such as `ASN1_item_verify_ctx`'s on a signature that does not verify,
  which the callback let pass) are dropped, so the refusal is the only error queued; a refusal
  ca-certs did not make keeps them, as upstream. These are all the aborts 0001-0005 add (`statem_clnt.c` twice,
  `statem_srvr.c` through `ssl_cert.c`). CONSUMER.md 3 and 5: "the refusal reads
  'denied'", "Denied is the last word". `tests/trust-consumer-test.sh` holds every refusing TLS mode to
  its words and verify result, and runs 041's and 050's rules under node's callback, client and
  server, each on its own store, plus a denied intermediate (depth 1 and its sha256) and a
  host-scoped deny; an untrusted leaf, and an application's own `X509_V_ERR_UNSPECIFIED` on a sound
  store, carry none of these words. Every refusal's first queued error must carry its words too,
  at TLS 1.2 and 1.3, and a denied intermediate
  behind a leaf's bad signature, standing in for CONSUMER.md row 066 (whose intermediate's own
  signature is not checked here, being a trust anchor), client and server, is refused as denied
  with nothing queued ahead of it, once a direct verification shows upstream queues its error first.
  **Upward:** none; the trust is ours.
- **`0007-mavergreen-trust-resume.patch`** (`ssl/`, `crypto/x509/`, every platform) decides whether
  a TLS session may resume. CONSUMER.md: "Resuming a TLS session is a verification": a session
  resumes only where a full handshake now would not refuse its peer's chain as denied.
  **Policy** (`ossl_x509_mavergreen_resume_policy`), asked only where a rebuild would be (below),
  decided before anything about the session is read, in this order: a broken store needs a full
  handshake; ca-certs is read again at the root and for the uid the snapshot was chosen for (a
  ca-certs moved away is not replaced by `/usr/local/mavergreen/ca-certs`, another installation,
  where the prefix would now fall back), and if it now reads
  absent, broken or unreadable after a present load (a process that chrooted, entered a sandbox or
  dropped its uid, as Postfix's smtp(8) does) nothing proves a change, so the session takes a full
  handshake on the snapshot, never a refusal (after an absent load it resumes, as there is nothing
  to deny); if it reads present with another format or deny file than the process read (or
  present after an absent load), the connection is refused, client or server, with `ca-certs trust
  changed since this process read it: restart the program to use it` (a full handshake would still
  use the snapshot; a recompilation that changed neither is no change; a file that does not read is
  no proof); with ca-certs absent the session resumes, as upstream's; any scoped rule needs a full
  handshake (its match depends on the names a full handshake checks); a deny list with no rule at
  all resumes, as upstream's; otherwise, with global rules only, the chain is rebuilt.
  3.5.10-mavericks.21 refused every resumption in such a chrooted or uid-dropped process, whatever
  its verify mode, until it restarted (measured).
  **Evidence:** a full handshake keeps, beside the peer, the certificates the peer sent after its
  leaf (`SSL_SESSION.mgt_chain`, in the order sent; `SSL_get_peer_cert_chain` holds the leaf on a
  client and not on a server, and this holds it on neither), at most 10 certificates and 64 KB of
  DER; past that none is kept. A session copy (`ssl_session_dup`: a TLS 1.3 ticket, post-handshake
  auth) keeps them, and after post-handshake auth the new client chain replaces the old. A resumed
  session's next ticket carries the chain first sent.
  **Rebuild** (`ssl_mgt_resume`): from the session's leaf and those certificates, with the
  connection's current store and parameters, through `ssl_verify_internal` itself, the function a
  full handshake verifies with, so the store context is set up the same way (store, purpose,
  `s->param`, security level, Suite B flags, DANE) and `X509_verify_cert` runs the same
  `build_chain`, trusted-first or not as the parameters say. In a full handshake `verify_chain` runs
  `build_chain`, then ca-certs' deny check (`check_mavergreen_deny`), then the extension, name and
  revocation checks, and `internal_verify` (signatures) after all of them; the rebuild
  (`mgt_resume`) stops right after the deny check, and `dane_verify`'s DANE-EE path stops the same
  way after its veto. Its callback lets every error pass, so the application's callback and
  verifier are not called; the chain is the one a full handshake builds whatever its verdict. The
  session resumes when the check ran over the whole chain and denied nothing (`mgt_clean`); a
  denial, an internal error, a session without its sent certificates, or a DANE verification that
  ended before the check takes a full handshake, which then refuses a denied chain. Nothing on the
  connection or the session changes: the session keeps its stored verify result, as upstream's,
  the connection's DANE state is put back, and no error is left queued.
  **Who:** a client, building its ClientHello, for any session but a raw public key's, when its
  full handshake refuses a denied chain: `SSL_VERIFY_PEER`, or a verification callback or verifier
  (node's mode, `crypto_tls.cc`: `SSL_VERIFY_NONE` with a callback that lets every error pass). One
  with `SSL_VERIFY_NONE` and neither asks nothing of ca-certs and resumes as upstream's, a new
  generation included, as its full handshake accepts a denied chain too. A client that calls
  `SSL_write_early_data` has the same check first: a session that would not resume fails there,
  before anything is sent, with the refusal's words (the ClientHello would otherwise carry a new
  session, with no early data, which upstream meets as an internal error), and `SSL_connect` can
  still run a full handshake. An application verifier (`SSL_CTX_set_cert_verify_callback`) that runs no
  `X509_verify_cert` gets the rebuild anyway, which is stricter than its full handshake: a denied
  chain takes a full handshake, which then accepts it. A server, in `ssl_get_prev_session` (TLS
  1.2's cache, external cache and tickets, TLS 1.3's PSK), for a session with a client
  certificate, after the checks that make it a cache miss (version, session ID context, timeout,
  extended master secret), so none of those is refused or rebuilt. That runs after the client hello
  callback and before the servername callback. A servername callback that switches the `SSL_CTX`
  brings another store, which may build the chain past a denied root, and upstream resumes across
  the switch; so `final_server_name` rebuilds again under the new `SSL_CTX` and refuses a chain
  that is not clean, with the words a full handshake's refusal would carry. It cannot turn the hit
  into a full handshake there: the server keeps the client's signature algorithms and EC point
  formats only for a new session, and by then they are parsed and gone. A full handshake under the
  new `SSL_CTX` would refuse the same chain.
  **Serialized:** `[100] EXPLICIT OCTET STRING`, after upstream 3.5's `[0]` to `[20]`, format 2:
  the byte 2, the count, per certificate a 3-byte big-endian length and its DER, then the SHA-256
  of all that, fetched from the library context the session's certificates were made in (the
  global default may have no SHA-256: upstream's `80-test_ssl_old`). A chain that does not encode
  fails `i2d_SSL_SESSION` rather than be left out, so the two calls a caller sizes and writes with
  agree. A server's ticket whose session would pass what a ticket carries (0xFF00 bytes; the chain
  may be 64 KB) is written without the chain, decided once for both encodings, so that session
  alone resumes without evidence (a full handshake under a global rule) where upstream's ticket
  fits. `d2i_SSL_SESSION` reads it only beside a
  peer, which then takes the library context and property query the chain was read in (upstream
  leaves a decoded peer in the default, so a server's ticket, encoded again from a decoded copy,
  failed under upstream's `80-test_ssl_new` client-auth tests), and anything else as no certificates, never as an error: another format (format 1, the
  digests 3.5.10-mavericks.21 wrote, included), a wrong checksum, a count over 10, a length
  past the bytes or past 64 KB in all, a certificate `d2i_X509` refuses or that does not fill its
  length, or bytes left over. No evidence under a global rule is one full handshake. A decoder
  without the field refuses the whole session (stock OpenSSL 3.5.5 and openssl35
  3.5.10-mavericks.20, measured: `wrong tag`); node then sets no session
  (`TLSWrap::SetSession`), and a server's undecodable ticket counts as none, so either way that is a
  full handshake. The certificates are no more to be trusted than the peer certificate the session
  already holds: a client's saved session is the application's own data, and a ticket is encrypted
  and authenticated under the server's key.
  **Cost**, measured on Linux x86_64 (one pinned core, CPU time, medians of 3 interleaved runs of
  20000 each), rebuilding a 3-certificate chain (leaf, intermediate, trusted root): a client's
  first flight offering the session under a global rule, less the same under a list with no rule,
  is 32 µs at TLS 1.2 and 31 µs at 1.3 with an in-memory `X509_STORE`, and 36 µs and 37 µs with a
  CApath directory. A whole resumption there took about 400 µs (1.2) and 900 µs (1.3), and a full
  handshake 1100 to 1600 µs.
  **Tests:** `tests/trust-consumer-test.sh`, at TLS 1.2 and 1.3. In one process, client and server:
  an unverified session resumes under a global rule that names nothing in it (`unverified`,
  `server-unverified`); a new generation that changed the deny list is refused with the words
  above (`changed`, `server-changed`, whose refusal is the server's first queued error,
  `unverified-changed`, `server-unverified-changed`), and one that changed nothing is no change
  (`identical`); a session an application verifier accepted resumes (`unverified-app`,
  `unverified-app-error`), and one whose rebuild stops on an internal error takes a full handshake
  (`unverified-app-internal`). As bytes in a fresh process
  (`serial-*`: client and server, verified or not, the client in node's mode too): the session
  resumes under the same list and under one naming nothing in its chain; is refused when a new list
  denies its intermediate (by sha256, sha1 or tbs-sha256), leaf or root; takes a full handshake
  under a scoped rule and is refused under a broken store; resumes through a server's external
  cache; and takes a full handshake with the field stripped (as before 3.5.10-mavericks.21),
  truncated, changed, in format 3 or format 1, empty, with a count one off or of 11, with a
  certificate's DER damaged or one byte short of its length, or past 64 KB; stripped, it resumes
  under a list with no rule. Bytes cut inside the field do not decode. A client with
  `SSL_VERIFY_NONE` and no callback resumes under a list denying its intermediate
  (`serial-client-none`). `chain-*`, client and server: a store that has come to complete the chain
  past a denied certificate since the session was made is refused, as a full handshake would be,
  whether the certificate reached it by `X509_STORE_add_cert`, a CApath directory, another
  `SSL_CTX` taking the session, under `X509_V_FLAG_PARTIAL_CHAIN`, after a first resumption, through
  a cross-signed path to a second root, or past a session verified clean or to an intermediate
  anchor; a complete chain, an anchor, a partial-chain anchor and ten certificates resume; eleven
  certificates, or 64 KB, take a full handshake; a DANE-EE client resumes under a list naming the
  intermediate, as its full handshake checks the leaf alone; and a TLS 1.3 server's ticket after
  post-handshake auth resumes with that client's certificate, and the next one takes a full
  handshake once the denied root is in the store. Each route a resumption takes is checked:
  through a HelloRetryRequest (TLS 1.3) and a server's external cache (`SSL_CTX_sess_set_get_cb`),
  each refused and resumed; with early data (TLS 1.3), which reaches a server only where the
  session resumes, the client's own check failing `SSL_write_early_data` before anything is sent;
  and a servername callback switching to an `SSL_CTX` whose store reaches the denied root is
  refused, one whose store does not resumes, at TLS 1.2 and 1.3. A process whose ca-certs path is
  moved away or made unreadable after its first load, client and server, and one whose new
  generation's format or deny file it cannot read, take full handshakes and are not refused; a client with
  `SSL_VERIFY_NONE` and no callback resumes after a new generation; a server's session out of its
  session ID context after a new generation is a cache miss, not a refusal; and a client chain
  that takes its session past 0xFF00 gets a ticket without it, a full handshake under a global
  rule and a resumption under a list with none. Upstream's TLS tests (`make test`, on-mavericks) pass on 10.9 under ca-certs'
  real deny list. `tests/session-tag-test.sh` fails if the upstream OpenSSL that `UPSTREAM_VERSION`
  names tags an `SSL_SESSION_ASN1` field at or above `[100]`.
  **History:** 3.5.10-mavericks.15 to .21 decided this by other rules: the cached leaf alone, a
  "checked" marker held in the process, and serialized identities (format 1). Their patches and
  release notes say how.
  **Upward:** none; the trust is ours.
