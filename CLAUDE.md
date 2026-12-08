# Nocturne-KX — Notes for Claude

C++23 cryptographic communication toolkit. libsodium + optional liboqs (ML-KEM-1024). Author: Halil İbrahim Serdaroğlu. Patent-pending hybrid PQC KEM. Trademark Nocturne-KX™.

## Module map
- `nocturne-kx.cpp` — CLI + inline `audit_log`, `memory_protection::SecureAllocator`, `ReplayDB`, `FileHSM`, `PKCS11HSM`, `encrypt_packet`/`decrypt_packet`
- `src/handshake.hpp` — handshake v2 (SIGMA-I style, 3 msgs): Ed25519 IDs + roles bound into the BLAKE2b transcript, X25519 ephemerals, HMAC key confirmation, keys readable only after completion; `TrustStore`
- `src/double_ratchet.hpp` — header-only Signal DR "NocturneDR-v2" (`initiator()`/`responder()`, per-direction chains, random XChaCha nonce, skipped keys by (dh,n) MAX_SKIP=1000 / store 1000, transactional decrypt, `NDR2` state, `DRS2` session files)
- `src/transport.hpp` — Frame protocol (NEGOTIATE/DATA/ACK/NAK/CLOSE) + `MemoryTransport` loopback
- `src/tcp_tls_transport.hpp` — `TlsAcceptor` + `TcpTlsTransport` (OpenSSL, TLS 1.3 only, optional mTLS, 4B BE length-prefixed framing)
- `src/hsm/{hsm_interface,pkcs11_hsm,hsm_errors}.hpp` — canonical HSM hierarchy (PKCS#11 Ed25519 via CKM_EDDSA; tested only with SoftHSM2)
- `src/security/{audit_logger,key_rotation,siem_connector}.hpp` — hash-chained signed audit, rotation manager (its "dual control" is unauthenticated approver names — NKX-AUD-022), SIEM formatters; all three used only by tests
- `src/pqc/pqc_config.hpp`, `src/pqc/kem/{kem_interface,kem_factory,mlkem_wrapper,hybrid_kem}` — ML-KEM-1024 + X25519 hybrid KEM (project-specific keyed-BLAKE2b combiner; not SP 800-56C, does not bind ciphertexts/public keys — NKX-AUD-008; packets bind the KEM ct via the AEAD AD)
- `src/core/side_channel.{hpp,cpp}` — `constant_time_compare` (sodium_memcmp) and `secure_zero_memory` (sodium_memzero), nothing else

## Build
- Single canonical `CMakeLists.txt` (v4.0.0). Defaults: ENABLE_PQC=ON, ENABLE_TLS_TRANSPORT=ON, BUILD_TESTS=OFF. liboqs falls back to FetchContent 0.16.0 (URL + SHA-256 pin, `OQS_MINIMAL_BUILD` = ML-KEM-1024 + ML-DSA-87, `OQS_DIST_BUILD=ON`) when not system-installed or with `-DBUILD_LIBOQS=ON`. Configure refuses liboqs < 0.12.0 and libsodium < 1.0.18, and warns on liboqs < 0.16.0.
- Hardened build (used by `Dockerfile`): opt in via `-DENABLE_HARDENING=ON -DENABLE_LTO=ON` (and optionally `-DENABLE_SANITIZERS=ON` for dev). There is no FIPS mode: `ENABLE_FIPS` is ignored with a warning, and PKCS11HSM's `require_fips` / `NOCTURNE_HSM_FIPS` is a reported label, never enforced (NKX-AUD-023).
- Tests: `-DBUILD_TESTS=ON`, gated on Catch2 v3.
- 6 GH workflows: cmake.yml (Linux + Windows/MSYS2 build and ctest incl. SoftHSM, ASan/UBSan/TSan ctest, libFuzzer 2 min, cppcheck; all gating), comprehensive-test, security-{audit,scan} (several steps report only), docs, release.

## Conventions
- All cryptographic ops via libsodium (or liboqs for PQC). Never hand-roll.
- Sensitive memory: `nocturne::side_channel::secure_zero_memory` on every exit path (RAII guard). No cache flushes, fences or random delays: they protect nothing (NKX-AUD-018).
- Constant-time comparison: `nocturne::side_channel::constant_time_compare`.
- File-encrypted Ed25519 SK: `NCHSM2` magic header + Argon2id-derived AEAD; passphrase via `NOCTURNE_HSM_PASSPHRASE` env var.
- Audit log: JSONL, BLAKE2b-256 hash chain (head in `<logfile>.chain`), optional Ed25519 sig per record, optional mirror directory (owner-write bit cleared; not WORM). The CLI logs only ReplayDB rollback/counter failures + an optional anchor, and `audit-verify` misses tail truncation (NKX-AUD-020).
- ReplayDB on-disk format: `[8B version|MSB=encryption-flag][24B nonce][4B ct_len][AEAD ct]`. AAD = plaintext version.

## Active roadmap
See `~/.claude/projects/.../memory/roadmap.md` for the full P1/P2/P3 plan. Currently working P1.

## Quick commands
```bash
# Configure + build
cmake -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTS=ON
cmake --build build -j

# Run unit tests
cd build && ctest --output-on-failure

# CLI smoke
./build/nocturne-kx self-test
./build/nocturne-kx hs-demo
./build/nocturne-kx dr-demo
```

## Gotchas
- Two `HSMInterface` definitions exist (inline in `nocturne-kx.cpp` and `nocturne::hsm::HSMInterface` in `src/hsm/`). Don't conflate.
- Two `PKCS11HSM` classes too — the inline one in `nocturne-kx.cpp` is now a thin adapter that delegates to the production `nocturne::hsm::PKCS11HSM` via env vars (P1#4, commit `864d041`).
