# Changelog

All notable changes to Nocturne-KX are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Versioning: [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Error code integer values (src/core/error.hpp) are a SIEM-stable contract and are never renumbered within a major version.

---

## [Unreleased]

### Security

- **Double Ratchet rewritten to the Signal specification (Critical):** both peers derived the *same* "send" and "recv" chain keys from the shared root, so message *n* in each direction used the same key and the same deterministic nonce (two-time pad + Poly1305 key reuse). The receive loop was also off by one, the DH ratchet derived both chains after a DH the sender could not compute, skipped keys were indexed by message number only, forged messages mutated state before authentication, and `ciphertext.size() - ABYTES` underflowed for short inputs. `src/double_ratchet.hpp` now implements the Signal Double Ratchet ("NocturneDR-v2"): explicit `initiator()` / `responder()` roles, per-direction chains, keyed-BLAKE2b `KDF_RK` / `KDF_CK`, XChaCha20-Poly1305 with a fresh random nonce per message, header + caller AD bound into every tag, skipped keys indexed by (ratchet key, n) with `MAX_SKIP` = 1000 and a 1000-entry FIFO store, **transactional decryption** (state is committed only after the tag verifies), RAII wiping of every key copy, and a strict versioned `NDR2` state format (session files now use the `DRS2` magic; older files are rejected). The old `DoubleRatchet(shared_secret)` constructor and `set_remote_public_key()` are removed. `dr-demo` used to swallow decryption errors and print success; it now exchanges 9 messages across several ratchet steps, verifies every plaintext and exits non-zero on failure.
- **Packet header authenticated by the AEAD — wire version 3 → 4 (High):** the AEAD associated data was only the caller's AAD, so `rotation_id`, `counter`, flags and version of unsigned packets could be changed undetected. `aead_associated_data()` now binds version, flags (signature bits masked), rotation_id, eph_pk, nonce, counter, ratchet_pk and the KEM type/ciphertext, length-prefixed. v3 packets are rejected with `PacketUnknownVersion`.
- **Replay counters advanced only after authentication (High):** `decrypt_packet` / `decrypt_packet_kem` wrote the incoming counter to the ReplayDB before decrypting, so one forged packet with `counter = 2^64-1` permanently locked out the receiver. The counter is now checked read-only first and committed with the new atomic `ReplayDB::advance_scoped()` only after the tag verifies (two concurrent decrypts of one packet can no longer both succeed). Because an anonymous sender can mint AEAD-valid packets with any counter, replay tracking now **fails closed** with the new `ErrorCode::ReplaySenderUnauthenticated` (505) unless a signer is pinned (`--expect-signer` / `--expect-pqc-signer`). Counters are scoped per (receiver, signer, session id); session ids are hex-encoded in the DB key.
- **Signer identity bound into the packet (High):** the signer was not bound to the ciphertext, so a correspondent the receiver also trusted could strip a sender's signature and re-sign the packet as their own. Wire v4 adds two flag bits, `HasSignerEd` (0x10, the 32-byte Ed25519 signer public key) and `HasSignerPqc` (0x20, a 32-byte BLAKE2b key id of the PQC signer, `pqc_signer_id()`). The encrypt path sets them whenever a signer is configured, and they are covered by the AEAD associated data and by every signature. A receiver that pins a signer rejects packets bound to anyone else with the new `ErrorCode::SignerBindingMismatch` (305). The binding is the replay scope's sender component, so independent senders no longer share one counter per receiver. The encrypt path verifies its own signatures against the bound keys and refuses a signer whose public key does not match its signing key. `PqcSignerConfig` gains a required `public_key`, and the CLI requires `--pqc-sign-pk` next to `--pqc-sign-key`. The deserializer now rejects unknown flag bits, as the header comment always claimed.

### Fixed

- **Packets carrying both a classical and a PQC signature failed the classical verify (Medium):** the classical signature is created before the PQC block is attached, but the verifier's classical signing region included that block, so the Ed25519 signature of a dual-signed packet never verified. Both signers now sign the same signature-free region, as `packet.hpp` documents.

- **ReplayDB unreadable after the second reopen (High):** `load()` kept the on-disk "encrypted" MSB marker in the in-memory version, so the next `persist()` authenticated the wrong version and the following open failed with `db decrypt failed` — replay protection silently broke after two CLI runs. Also rejects stored ciphertexts shorter than the Poly1305 tag instead of underflowing.

### Tests

- New `double-ratchet-test` (22 cases: bidirectional, out-of-order across ratchet steps, replay, exhaustive tampering with state-unchanged checks, forged ratchet keys, low-order points, skip limits and eviction, counter exhaustion, state round-trip and malformed blobs, 5-seed randomized lossy/reordering/duplicating network, session-manager persistence).
- New `packet-security-test` (26 cases: AAD coverage, every single-bit flip of unsigned and signed packets, header tampering for X25519 and hybrid KEM, fail-closed replay, forged/corrupted packets never burning the counter, signer binding (classical, PQC and dual-signed re-sign attempts, unbound packets, lying HSM / mismatched PQC key at encrypt, independent per-signer counters, PQC key-id known-answer vector), session scoping, concurrent decrypts, ReplayDB reopen/corruption/rollback).
- New `cli-e2e-test` driving the real binary (keys, round trips, header tampering, signatures, replay DB across processes, hybrid KEM, demos). All three are must-pass steps in `cmake.yml`; `comprehensive-test.yml` TEST 9 now uses a pinned signer and fails hard.

- **HSM concurrent audit log — heap-use-after-free (Critical):** `MockHSM::log_audit()` was called from multiple threads without synchronization. Concurrent `vector::push_back()` calls triggered a reallocation on one thread while another thread read the freed memory (confirmed by AddressSanitizer). Fixed by adding `std::mutex` around `audit_trail_` and changing `sign_count_` / `verify_count_` to `std::atomic<uint64_t>`.

- **Protocol integration — wrong crypto_kx session keys (High):** `derive_shared_secret()` called `crypto_kx_client_session_keys` for both Alice and Bob. The `crypto_kx` API is directional: `client.tx == server.rx`. Both sides using the client TX key produced unrelated secrets; every encrypt/decrypt round-trip returned `nullopt`. Fixed by adding `derive_client_keys()` and `derive_server_keys()` that call the correct libsodium role functions and expose both `rx` and `tx` directions.

- **TLS transport — SIGPIPE kills process on peer disconnect (High):** `SSL_shutdown()` (called in `TcpTlsTransport::close()`) writes a TLS close_notify to the underlying socket fd. If the peer has already closed its end, the kernel delivers SIGPIPE, which by default terminates the process before any C++ exception handler can run. Fixed by calling `signal(SIGPIPE, SIG_IGN)` once inside `ensure_openssl_initialized()` on POSIX; `SSL_write` now returns `SSL_ERROR_SYSCALL/EPIPE` instead, which the existing error path handles correctly. Windows is unaffected (no SIGPIPE).

- **Hybrid KEM ciphertext size assertion (Low):** Test expected `32 + 1568 = 1600` bytes but the implementation correctly produces `1 + 32 + 1568 = 1601` bytes (1-byte version prefix documented in `hybrid_kem.hpp`). The code was correct; the test assertion was wrong.

- **Timing test instability in CI (Low):** Constant-time comparison timing test measured all scenarios sequentially, allowing branch-predictor training on the first scenario to bias subsequent measurements. On a VM/CI environment this exceeded the 30% variance threshold. Fixed by: interleaving all three scenarios per iteration, adding a warm-up phase, using trimmed mean (drop top 5% outlier samples from scheduler preemption), and raising the threshold to 50% (still catches a broken early-exit implementation which would show 90%+ divergence). Random delay max ceiling raised from 600 µs to 5000 µs to account for hypervisor scheduling overhead.

- **Double Ratchet nonce derivation, undefined behavior shift (Medium):** `double_ratchet.hpp:330` extracted 8 bytes from `m.message_count` (which is `uint32_t`) using `message_count >> (8 * i)` for `i` up to 7. Shifting a 32-bit value by 56 bits is undefined behavior per C++17 §8.8 [expr.shift]. Fixed by casting to `uint64_t` before the shift: the upper 4 bytes are always zero (message counter fits in 32 bits), preserving the existing nonce derivation output for all valid counter values while eliminating UB.

- **ReplayDB legacy path, dead branch (Low):** `replay_db.cpp` line 83 checked `raw.size() < 8 + 4` (i.e., `< 12`) inside the legacy unencrypted branch. The entry guard at line 61 already asserts `raw.size() >= 16`, making the inner check always false: dead code that cppcheck correctly flagged. Removed the redundant check; the subsequent `raw.size() < 8 + 4 + json_len + crypto_generichash_BYTES` check on the following line is sufficient.

- **Secret zeroization across modules (Medium):** Long-lived secrets persisted in process memory after use. Added destructor and RAII wiping for the SIGMA handshake (ephemeral X25519 secret, derived tx/rx session keys, the local copy of the Ed25519 identity secret, and every intermediate key-derivation buffer), the audit logger's Ed25519 signing key (wiped on teardown plus the transient load buffer), and the ReplayDB MAC and metadata-encryption keys. The packet encrypt/decrypt paths (classical and KEM) now use a `SecretGuard` RAII type that wipes the per-message AEAD key, the ephemeral DH secret, and the ratchet-mixed key on every exit path, including the error and exception returns that previously leaked them.

### Security

Internal sanitizer run (AddressSanitizer + UndefinedBehaviorSanitizer) on sanitizer build. 5 findings, all resolved. **9/9 tests pass** under `-fsanitize=address,undefined` with `-DENABLE_HARDENING=ON`. No independent external audit has been conducted.

### Documentation

Claims that the code did not back were corrected (NKX-AUD-027). Entries in the 1.0.0-alpha section below were corrected in place where they described behaviour the code never had.

- **No FIPS mode (NKX-AUD-023):** `-DENABLE_FIPS=ON` only defined `NOCTURNE_FIPS_MODE`, which no code read, while the build summary printed "FIPS mode: ON". The option is gone; passing it now prints a CMake warning, and the Dockerfile no longer sets it. PKCS11HSM's `require_fips` (and `NOCTURNE_HSM_FIPS`) is documented as what it is: a label that `get_status()` reports, never enforced. PKCS#11 v2.40 has no standard FIPS token flag to check.
- **Hybrid KEM combiner (NKX-AUD-008):** the docs called it an "SP 800-56C R2" (HKDF-SHA-256) combiner. It is a project-specific keyed-BLAKE2b hash over both shared secrets that does not bind the KEM ciphertexts or public keys; packets bind the ciphertext through the AEAD associated data, stand-alone `HybridKEM` users must do it themselves. The docs now give the real construction and labels, the 1601-byte hybrid ciphertext, and the real CLI defaults (`--kem x25519`, no PQC signature; hybrid is recommended, not default). A hybrid PQC signature does not satisfy a receiver that pins only `--expect-signer`.
- **`--ratchet` gives no forward secrecy (NKX-AUD-007):** the docs and `EncryptOptions::use_ratchet` promised forward secrecy, and the root SECURITY.md listed "forward secrecy via Double Ratchet". The extra DH is with the receiver's same long-term key, and the Double Ratchet is not wired to packets, so packets have no forward secrecy. The docs say so; the flag itself is unchanged.
- **Audit log (NKX-AUD-020):** the README said every encrypt and decrypt writes a record and the docs promised "every CLI invocation" is logged, a WORM mirror, a `<seq>.json` mirror layout, sorted-key JSON canonicalisation and an output format `audit-verify` never had. The CLI logs only replay-DB rollback / counter-file failures and an optional anchor; the mirror only clears the owner-write bit; `audit-verify` prints line-numbered errors, exits 3 on failure, and does not detect tail truncation, an emptied log, or a rewritten unsigned log. The audit guide and the `audit-verify` page now describe the real format, behaviour and limits (including that a bare file name such as `--audit-log audit.jsonl` is silently not written, and that rotating a log needs its `.chain` file moved with it). PKCS11HSM's audit trail is in memory only; the CLI does not mirror it.
- **Replay DB and the "TPM" counter:** the docs called `--tpm-counter` TPM-backed (with a `/dev/tpm0/counter-7` example) and the DB writes crash-atomic, and documented an API (`has_seen` / `record`), a recreate-on-delete workflow, a "no management command" statement and error messages that no longer exist. The counter is a plain file; writes are temp file + rename without fsync (NKX-AUD-005); replay protection is opt-in and needs `replay-db-init`, `--mac-key` and a pinned signer; the sender needs its own DB or it sends random counters. README, quickstart and CodeShowcase examples now include `replay-db-init`, `--mac-key` and the pinned signer, so they run as written.
- **HSM (NKX-AUD-022):** the README's example used a `pkcs11:` URI that the CLI rejects ("unsupported HSM URI scheme") and called the adapter a full PKCS#11 implementation for production key storage. The HSM guide listed Thales, Utimaco, YubiHSM2 and AWS CloudHSM as production providers (one example used an `rsa-key-01` label), a configurable four-session pool, a recipe that signs with a key it never creates, a call flow and CI coverage the code does not have, and several pages promised dual-control rotation. Only the Ed25519 signing key can live on a token; only SoftHSM2 is tested, and only through the `PKCS11HSM` class, not the CLI's `hsm://` path; the CLI can neither create nor export HSM keys; the pool is a fixed two sessions; `KeyRotationManager`'s approvals are unauthenticated names and only the tests use it.
- **Security policy, side channels and CI (NKX-AUD-018, NKX-AUD-026):** the root SECURITY.md still listed random timing delays (removed), cache-line flushing and memory barriers as protection against timing, cache and speculative-execution attacks, quantum resistance without saying the default KEM is classical, an SP 800-90A "compliance" claim for libsodium's RNG, an audit "in progress" whose `AUDIT_REPORT.md` does not exist, and placeholder contact addresses. The README listed MSan and "four workflows on every push"; the security checklist asked for HSM-only keys, an offline audit signing key, daily replay-DB backups and SIEM forwarding of events the CLI never logs; the threat model treated `rotation_id` as a way to retire keys; `file_io.hpp` called its truncate-then-write helpers atomic with strong exception safety. They now describe what the code and CI do, and the 1.0.0-alpha handshake, Double Ratchet, rotation, side-channel and CI entries are corrected in place.
- **Wire format:** the wire-format page, the interactive diagram and the home page still described packet version 3: no signer-binding flags or fields, a nonce "derived deterministically per session" (it is random per packet), a "per-receiver" counter, a 1600 B hybrid KEM ciphertext (1601 B), the Ed25519 signature before the PQC block (it comes last), a 16 MiB packet cap and a 2 KiB KEM cap (the code caps each field at 1 MiB, the AAD at 64 KiB and the KEM ciphertext at 4 KiB), and signatures over "every byte that precedes" them (they cover the packet with the signature fields removed). They now follow `packet.hpp`, `flags.hpp` and `aead_associated_data()`. The architecture diagram no longer calls the replay DB atomic.
- **CLI reference:** the CLI overview listed error codes 1-14 with names that do not exist (the real `ErrorCode` values are 100-1003), said global options may appear anywhere (before the subcommand they break `encrypt`, `decrypt`, `replay-db-init` and `tls-*`), described `audit-log` as printing log records (it prints a fixed text), `self-test` as checking the KEM and liboqs (classical path only) and `security-check` as an entropy check, and gave exit codes that the binary does not use. The `encrypt` page described a v3 packet and gave a classical size 16 bytes too small; `gen-receiver` promised `0600` key files, HSM-generated receiver keys and `NCHSM2` receiver keys. The pages now give the real codes, sizes and exit statuses, measured from the binary.
- **TLS transport (NKX-AUD-011, NKX-AUD-012, NKX-AUD-013):** the README's example passed `--rx-pk`, `--rx-sk` and `--kem` to `tls-recv` / `tls-send`, which reject them; the docs called `--sni` required with `--ca`, promised SNI host-name pinning and "the conservative end of every dial", gave `0.0.0.0` as the default listen address and exit code 1 for usage errors. In fact `tls-send` does not verify the server without `--ca` and checks the host name only with `--sni`; `tls-recv` serves one connection, ends on a failed handshake and has no timeouts; without `--bind` it listens on IPv6 only on Windows; every failure exits 2.
- **Deployment (NKX-AUD-025):** the Dockerfile called itself a production image with a read-only filesystem; the k8s manifest and the compose file described a daemon with a ConfigMap, `NOCTURNE_AUDIT_LOG` / `NOCTURNE_LOG_LEVEL` variables, Prometheus metrics, health probes, a Service on port 8443 and a SoftHSM container serving PKCS#11; the README and docs called the CLI a static binary. nocturne-kx is a one-shot, dynamically linked CLI that reads four environment variables; the image's default `--help` exits 1, and the musl-built binary is not expected to start on the glibc runtime. The manifests now say they are templates that do not work, drop the settings nothing reads and sketch a Kubernetes Job; `scripts/deploy.sh` carries a warning. The operations guide's systemd unit serialises instances with `flock`, takes the packet path through `%f`, can write its output, and keeps `EnvironmentFile` comments on their own lines (systemd reads a trailing comment as part of the value).

---

## [1.0.0-alpha] - 2026-06-13

First tagged release. The codebase is feature-complete for the hybrid PQC use case. **No independent security audit has been conducted.** This release is suitable for research, evaluation, and prototyping. Do not deploy in production without a formal security review.

### Added

**Post-quantum cryptography**
- ML-KEM-1024 KEM wrapper over liboqs (NIST FIPS 203). Three modes: `x25519`, `hybrid` (X25519 + ML-KEM-1024), `mlkem1024`.
- ML-DSA-87 signature wrapper over liboqs (NIST FIPS 204). Three modes: `ed25519`, `hybrid` (Ed25519 + ML-DSA-87), `mldsa`.
- Hybrid KEM combiner: keyed BLAKE2b-256 (key `"nocturne-hybrid-kem-v1"`) over both shared secrets and `NOCTURNE_PROTOCOL_VERSION=4`; bumping the combiner increments this constant without touching the wire format version. (Corrected: this entry used to call it an SP 800-56C R2 HKDF-SHA-256 combiner. It is project-specific and does not bind the KEM ciphertexts or public keys, NKX-AUD-008.)
- `KEMInterface` / `KEMFactory` / `SignatureScheme` / `SignatureFactory` — polymorphic PQC interfaces. All methods `[[nodiscard]]`, all return `Result<T>`.
- `FLAG_HAS_PQC_KEM` (0x04) and `FLAG_HAS_PQC_SIG` (0x08) wire flags. Receiver auto-detects mode from the flags byte.

**Replay protection**
- `ReplayDB`: per-session monotonic counter database. On-disk format: `[8B version|MSB=encryption-flag][24B nonce][4B ct_len][AEAD ct]`. AAD = plaintext version prevents downgrade. Writes go to `.tmp` then `rename(2)` (corrected: without fsync, and with a delete-then-rename fallback, so this is not crash-atomic).
- Bidirectional counter separation: sender→receiver and receiver→sender counters are independent key-spaces inside the same DB file. An attacker cannot exhaust one side by replaying the other.
- Optional external monotonic counter for rollback detection (`--tpm-counter`). Corrected: this entry called it TPM-backed; it is a plain file, in the same trust domain as the DB unless stored elsewhere.

**HSM integration**
- `nocturne::hsm::HSMInterface` — enterprise HSM abstract interface with `generate_key`, `rotate_key`, `delete_key`, `get_audit_trail` (in memory), key policy, and a `fips_mode` status label that is reported, never enforced.
- `nocturne::hsm::PKCS11HSM` — PKCS#11 v2.40 client for Ed25519 keys. `CK_FUNCTION_LIST` has the correct `CK_VERSION` prefix + 68 function pointer slots in spec order (P7.1). Validated in CI against SoftHSM2. (Corrected: this entry called it a full PKCS#11 implementation. It covers Ed25519 key generation, signing and verification with `CKM_EDDSA`, a PKCS#11 v3.0 mechanism, plus random generation; no other token has been tested.)
- `nocturne::hsm::FileHSM` — dev HSM storing Ed25519 keys in files. (Corrected: this entry said `NCHSM2`-encrypted files. It writes raw 64-byte keys; only the CLI's inline `FileHSM` reads `NCHSM2` files, and nothing in the toolkit writes them.)
- Inline CLI adapter (`PKCS11HSM` in `nocturne-kx.cpp`) forwards to the production `nocturne::hsm::PKCS11HSM` via `PKCS11_LIB` + `NOCTURNE_HSM_PIN` env vars.

**Protocol and transport**
- v3 wire format with v4 KDF combiner. Packet: version byte, flags byte, KEM ciphertext, AEAD ciphertext, optional PQ signature. All length fields little-endian u32.
- `encrypt_packet` / `decrypt_packet` and their `*_kem` siblings in `src/protocol/messaging.hpp`. Single point of policy; every step returns `Result<T>`.
- SIGMA 3-message handshake with Ed25519 identity and X25519 ephemeral, BLAKE2b transcript binding. `TrustStore` for peer pinning. (Corrected: this version did not bind the identities into the transcript and had no key confirmation, so it was not SIGMA, NKX-AUD-009; handshake v2 adds both.)
- Signal-style Double Ratchet: DH ratchet, send/receive chains, skipped-key cache capped at 128, `MAX_GAP=10000`, deterministic nonce. (Corrected: this implementation reused chain keys and nonces across the two directions; see the Double Ratchet rewrite under Unreleased.)
- Frame transport: `NEGOTIATE/DATA/ACK/NAK/CLOSE`, sequence numbers, retry queue, `MemoryTransport` loopback.
- TLS 1.3 transport (`TlsAcceptor` + `TcpTlsTransport`): OpenSSL, mTLS, SNI, 4-byte BE length prefix. CLI subcommands `tls-send` / `tls-recv`.

**Audit and observability**
- `AuditLogger`: JSONL records chained by BLAKE2b-256. Optional per-record Ed25519 signature. Optional mirror directory whose files have the owner-write bit cleared (corrected: this entry called it a WORM mirror; the owner can undo it).
- `audit-verify` CLI subcommand: walks the entire log, recomputes every hash, verifies signatures, reports the failing line numbers. (Corrected: it cannot detect records cut from the end or an emptied log.)
- `SIEMConnector`: wired sinks for SYSLOG_UDP (RFC 5424), SYSLOG_TCP (RFC 6587), SYSLOG_TLS (RFC 5425, TLS 1.3), CEF, LEEF. HTTP sinks (Splunk HEC, Elasticsearch, Kafka) are stubbed pending libcurl / librdkafka dependency decision.
- `KeyRotationManager`: dual-control rotation with `generate_initial_key` / `rotate`; drives `HSMInterface::generate_key`. (Corrected: its approvals are unauthenticated names that the requester may supply, so it is not dual control, NKX-AUD-022.)

**Side-channel mitigations**
- `sodium_memcmp` for all secret comparisons, `sodium_memzero` on key material.
- Branchless `ct_select`, random 100–500 µs delay on authentication failure, `clflush` + memory barrier. (Corrected: the delay ran on every call, not only on failures, and did nothing on Windows; it has since been removed. The `clflush` evicts a single cache line and is not a cache-attack defence, NKX-AUD-018.)
- `SecureAllocator` with `sodium_mlock` and guard pages.

**Error handling**
- `Result<T>` = `std::expected<T, Error>` throughout the entire call stack. Exceptions reserved for system faults (sodium_init failure, bad_alloc).
- 14 typed `ErrorCode` values with stable integers (SIEM contract). See `src/core/error.hpp`.

**Documentation**
- VitePress 1.5 documentation site deployed to GitHub Pages: guide, architecture, wire format, CLI reference, PQC reference, operations guide, security reference.
- Doxygen API reference auto-generated from `src/` on every push, served at `/doxygen/`.
- Lighthouse CI post-deploy: performance, accessibility, best-practices, SEO audits.

**CI**
- Four workflows: `cmake.yml` (sanitizers ASAN/UBSAN/MSAN + libFuzzer + cppcheck), `comprehensive-test.yml` (16 integration tests including hybrid PQC over localhost TLS), `security-audit.yml` (CodeQL, Trivy, Gitleaks), `docs.yml` (VitePress + Doxygen + Lighthouse). (Corrected: in this release the sanitizer jobs built without tests and ran nothing, the fuzzer and cppcheck steps were disabled, and `ctest` failures were ignored, NKX-AUD-026; CodeQL, Trivy and Gitleaks run in `security-scan.yml`. `cmake.yml` now gates on ASan, UBSan, TSan, Windows, fuzzing and cppcheck.)
- SoftHSM PKCS#11 integration: must-pass step generates a key in SoftHSM2, signs with it, verifies against the returned public key.

### Fixed

- Hybrid KDF version mismatch (`9b5c00b`): `HybridKEM::combine_secrets` bound the shared secret to `NOCTURNE_PROTOCOL_VERSION=4`, but `decrypt_packet_kem` was using the outer packet version (3). Sender and receiver derived different combined secrets; AEAD authentication failed silently. Fixed by importing `pqc_config.hpp` and using the constant on both sides. Caught by a live end-to-end demo, not CI.
- PKCS#11 struct misalignment (`c8f9767`): hand-rolled `CK_FUNCTION_LIST` was missing the `CK_VERSION` prefix and 51 of 68 function slots, causing a SIGSEGV inside SoftHSM2's dispatcher on first call.
- CLI prescan bug (`1811676`): `--audit-worm-dir` was silently routed into the `--audit-anchor` slot.

### Security

Every primitive is a libsodium or liboqs call. (Corrected: this entry used to say that no hand-rolled constant-time comparison exists in `src/`; `src/core/side_channel.cpp` has small hand-written constant-time helpers, and the hybrid KEM combiner and packet key schedule are project-specific constructions.) If a code review surfaces a hand-rolled cipher, hash or MAC, open an issue immediately.

---

## [Pre-release history]

Development history prior to v1.0.0-alpha is preserved in git log. Key milestones: P1 (PKCS#11 fix, DR impl), P2 (TLS, SIEM, audit verify, PQC KEM CLI), P3 (cleanup), P4 (PQ signatures), P5 (modularization), P6 (code quality, Result<T>), P7 (HSM CI, NOTICE, docs).
