---
title: Architecture
description: "How Nocturne-KX is organised: module map, packet flow, HSM hierarchy, replay database, and the strict libsodium boundary."
---

# Architecture

Nocturne-KX is intentionally small at the top and conservative at the
bottom. The CLI is a thin shell over a header-driven library; every
cryptographic operation lives behind a typed interface (`KEMInterface`,
`SignatureScheme`, `HSMInterface`) so the wire format, the audit log,
and the policy layer can be exercised independently.

## System overview

The CLI (`nocturne-kx.cpp`) is a thin dispatch layer. User input flows
into one of two high-level helpers (`encrypt_packet` or `decrypt_packet`),
which are the only places where all sub-systems meet. Each sub-system
is a leaf: `KEMInterface::encapsulate` does exactly what its name says,
returns `Result<T>` on failure, and never touches global state. The
policy layer (`messaging.cpp`) is the single point that sequences KEM,
AEAD, signing and the replay-DB update. It applies the sender policy
(a pinned signer by default, anonymous senders only when asked for)
before it parses the packet, authenticates the sender before any KEM
or AEAD work, and records the counter only after the packet
authenticates, or leaves that to the caller (`ReplayCommit::Deferred`):
the CLI records it once the plaintext is safely on disk. It writes no
audit-log entry.

## Module map

| Path                                 | Role                                                                              |
|--------------------------------------|-----------------------------------------------------------------------------------|
| `nocturne-kx.cpp`                    | CLI dispatch: argument parsing, `usage()`, one handler per subcommand.             |
| `src/hsm/inline/`                    | The CLI's `HSMInterface`, `FileHSM` (key file) and `PKCS11HSM` adapter.            |
| `src/core/result.hpp` · `error.hpp`  | `Result<T>` + typed `ErrorCode`; the integer codes are stable for scripts and log consumers. |
| `src/core/byte_span.hpp`             | `BytesView` / `MutableBytesView` (ptr+size collapsed via P6.3).                   |
| `src/protocol/packet.{hpp,cpp}`      | v4 wire format. Compile-time sanity checks via `static_assert`.                   |
| `src/protocol/messaging.{hpp,cpp}`   | `encrypt_packet`, `decrypt_packet`, `*_kem` siblings. Single point of policy.     |
| `src/protocol/{kdf,aead,signing}.hpp`| Tight wrappers over libsodium primitives. All return `Result<T>`.                  |
| `src/pqc/kem/`                       | `KEMInterface` + `KEMFactory` + `HybridKEM` + ML-KEM-1024 wrapper.                  |
| `src/pqc/sig/`                       | `SignatureScheme` + `SignatureFactory` + `HybridSig` + ML-DSA-87 wrapper.          |
| `src/hsm/hsm_interface.hpp`          | Enterprise `nocturne::hsm::HSMInterface`: rotation, audit, policy.                |
| `src/hsm/pkcs11_hsm.hpp`             | PKCS#11 v2.40 `CK_FUNCTION_LIST` layout (P7.1); Ed25519 keygen/sign via `CKM_EDDSA`. Tested with SoftHSM2 only. |
| `src/security/inline/replay_db.hpp`  | Encrypted, MAC-keyed on-disk counter store (flushed temp file + rename, directory sync on POSIX, inter-process lock). |
| `src/security/audit_logger.hpp`      | Experimental audit logger, used only by tests. `verify_chain()` checks each signature against the key stored in its own record, so it does not detect a re-signed log. |
| `src/security/key_rotation.hpp`      | Rotation manager (tests only); its two approvals are unauthenticated names, not dual control (NKX-AUD-022). |
| `src/security/siem_connector.hpp`    | Syslog/CEF/LEEF formatters and syslog senders over UDP/TCP/TLS, used only by tests; the TLS sender verifies the server only with a CA bundle. |
| `src/transport.hpp`                  | Frame protocol, `NEGOTIATE/DATA/ACK/NAK/CLOSE` + `MemoryTransport`.               |
| `src/tcp_tls_transport.hpp`          | OpenSSL TLS 1.3 sibling to `MemoryTransport`; optional mTLS.                       |
| `src/handshake.hpp`                  | Handshake v2 (SIGMA-I style): identities bound into the transcript, MAC key confirmation; `TrustStore`. |
| `src/double_ratchet.hpp`             | Signal-style DR (per-direction chains, MAX_SKIP=1000, transactional decrypt, NDR2 state). Used only by `dr-demo` and tests: not keyed from an authenticated handshake, plaintext session files, not reviewed (Phase 3). |
| `src/core/side_channel.{hpp,cpp}`    | `secure_zero_memory` (`sodium_memzero`), `constant_time_compare` (`sodium_memcmp`). |

## Packet flow, hybrid PQC mode

Sender side:

1. `KEMFactory::create(HYBRID_X25519_MLKEM1024)` → `encapsulate(receiver_pk)` returns a 1601 B ciphertext (1 B version, 32 B X25519 ephemeral key, 1568 B ML-KEM ciphertext) + 32 B shared secret.
2. Inside `encapsulate`, `HybridKEM::combine` derives that secret as `BLAKE2b-256(mlkem_ss || x25519_ss || x25519_eph_pk || x25519_receiver_pk || "NOCTURNE-HYBRID-KEM-v2")`: an X-Wing-style combiner, not an SP 800-56C R2 KDF.
3. The AEAD key is `BLAKE2b-256(key = "nocturne-kem-tx-v4", combined secret)`. XChaCha20-Poly1305 with a fresh random nonce encrypts the plaintext; the associated data covers the header fields, the signer binding, the KEM type and ciphertext, and the caller's AAD. Output carries a 16 B Poly1305 tag.
4. `SignatureFactory` signs the serialised packet with the signature fields cleared; the resulting signature lives in the packet's trailing block.
5. `packet.cpp::serialize` writes the v4 wire format. Every step returns `Result<T>`; the first typed error short-circuits the chain.

The receiver runs the dual in reverse: `deserialize` first, then `peek`
at the flags byte to pick the KEM mode, then `decapsulate` + `decrypt` +
`verify`, each step short-circuiting on the first typed error.

## Replay database

On-disk format: `[8B version|MSB=encryption-flag][24B nonce][4B ct_len][AEAD ct]`,
with the plaintext version as AAD. Every write goes to a new temporary
file (`<db>.tmp-<hex>`) that is flushed to disk and then renamed over
the DB in one step; on POSIX the directory is synced as well, and there
is no delete-then-rename fallback. A crash leaves the old DB or the new
one. A `ReplayDB` object holds `<db>.lock` for as long as it exists;
another process waits up to 5 seconds and then fails. A missing DB is
refused; an older copy is caught only with the `--tpm-counter` file.
The DB is bound only to its MAC key (the encryption key is derived from
it alone), so a DB sealed under the same key can replace it: use one
key per DB. See [replay protection](./guide/replay).

## HSM hierarchy

There are **two** `HSMInterface` types and that's not an accident:

- **Inline `HSMInterface`** (global namespace, declared in `src/hsm/inline/`).
  The CLI talks to this. Only the methods the CLI needs:
  `sign`, `get_public_key`, `has_key`, `generate_random`, `is_healthy`.
- **Enterprise `nocturne::hsm::HSMInterface`** (in `src/hsm/`).
  The full surface, `generate_key`, `rotate_key`, `delete_key`,
  `get_audit_trail` (in memory only), key policy, and a `fips_mode`
  status field that only repeats what the caller asserted.

The inline `PKCS11HSM` adapter is a thin shim that forwards to the
enterprise one via env vars (`PKCS11_LIB`, `NOCTURNE_HSM_PIN`,
`NOCTURNE_HSM_FIPS`; the last one is a label, not enforced). One side
handles CLI ergonomics; the other handles HSM policy.

After P7.1 the enterprise `nocturne::hsm::PKCS11HSM` is validated in
CI against SoftHSM2, see `.github/workflows/cmake.yml` step
"SoftHSM PKCS#11 integration".

## Threading

- `KEMInterface` and `SignatureScheme` are stateless and thread-safe.
- `FileHSM` and `PKCS11HSM` both use a `mutable std::mutex` to serialise
  state mutations; concurrent `sign()` is safe.
- `ReplayDB` takes an internal mutex on every call, so threads of one
  process can share an instance. Between processes, an instance holds
  the store's lock file for its whole lifetime: a second process (or a
  second instance) waits up to 5 seconds and then fails, so run them one
  after another.
- `AuditLogger` is single-writer; multi-writer mode is not supported
  (the chain head is global state).

## libsodium boundary

> Never roll your own primitives. Every cipher, hash, MAC, signature,
> KEM and RNG call in Nocturne-KX is a libsodium or liboqs call, except
> in the TLS layer (the TLS transport and the test-only syslog-over-TLS
> sender), which uses OpenSSL. The
> constructions built from them (the X-Wing-style hybrid KEM combiner,
> the packet key schedule and format, the replay DB store, the
> handshake) are this project's own and have not had an independent
> review.

In practice that means:

- AEAD: `crypto_aead_xchacha20poly1305_ietf_*`
- DH: `crypto_kx_*` and `crypto_scalarmult_*`
- Signatures: `crypto_sign_*` (Ed25519, RFC 8032 deterministic)
- Hash and KDF: `crypto_generichash_*` (BLAKE2b; most derivations use
  their label as the BLAKE2b key, while the hybrid KEM combiner and the
  PQC signer key id hash an unkeyed input that contains the label); the
  handshake also uses `crypto_kdf_derive_from_key`
- MAC: `crypto_auth` (HMAC-SHA-512-256, handshake key confirmation)
- Password hashing: `crypto_pwhash` (Argon2id, `NCHSM2` key envelopes)
- RNG: `randombytes_buf` (and `OQS_randombytes_*` inside liboqs)
- Memory: `sodium_memzero`, `sodium_memcmp`, `sodium_malloc`

If a code review surfaces a hand-rolled cipher, hash or MAC in `src/`,
treat it as a bug and open an issue. `src/core/side_channel.cpp` only
wraps `sodium_memcmp` and `sodium_memzero`.
