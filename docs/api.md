---
title: C++ API reference
description: Auto-generated Doxygen reference for all public headers in Nocturne-KX.
---

# C++ API reference

The full API reference is generated from source headers by Doxygen on pushes to `main` that touch the docs or the sources. It covers all public interfaces in `src/`: `KEMInterface`, `SignatureScheme`, `HSMInterface`, `ReplayDB`, `AuditLogger`, `Session`, `TrustStore`, and the protocol primitives.

<a href="/nocturne-kx/doxygen/index.html" target="_blank" rel="noopener" class="nx-api-link">
  Browse C++ API reference
</a>

## Key namespaces

| Namespace | Contents |
|---|---|
| `nocturne::pqc` | `KEMInterface`, `KEMFactory`, `HybridKEM`, `MLKEMWrapper`, `SignatureScheme`, `SignatureFactory`, `HybridSig`, `MLDSAWrapper` |
| `nocturne::hsm` | `HSMInterface`, `PKCS11HSM`, `FileHSM`, `HSMError`, `KeyPolicy` |
| `nocturne::security` | EXPERIMENTAL, used only by the tests: `AuditLogger`, `SIEMConnector`, `KeyRotationManager` |
| `nocturne::side_channel` | `secure_zero_memory`, `constant_time_compare` |
| `nocturne::transport` | `Session`, `MemoryTransport` |
| `nocturne::handshake` | `TrustStore` and the handshake v2 types |
| `nocturne` (root) | `Packet`, `encrypt_packet`, `decrypt_packet`, `EncryptOptions`, `DecryptOptions`, `SenderPolicy`, `DecryptedPacket`, `SenderIdentity`, `ReplayState`, `Result<T>`, `Error`, `ErrorCode`, `BytesView`, `MutableBytesView`, `StagedFile` |

## Important types

**`Result<T>`** (`src/core/result.hpp`) — every fallible operation returns this. It is an alias for `std::expected<T, Error>`. The `Error` struct carries an `ErrorCode` (a stable integer for scripts and log consumers), a human-readable message, and an optional nested cause.

**`decrypt_packet` / `decrypt_packet_kem`** (`src/protocol/messaging.hpp`) — return `Result<DecryptedPacket>`: the plaintext (a `SecretBytes`, wiped when destroyed), `sender` (the pinned signers that verified, or anonymous: `sender.authenticated()`), and `replay` (`ReplayStatus::NotChecked`, `Recorded` or `Pending`). `DecryptOptions{}` requires a pinned signer and pins none, so it is refused with `SenderPolicyInvalid` before the packet is parsed: set `expected_signer_ed25519_pk` and/or `pqc_verifier`, or `sender_policy = SenderPolicy::AllowAnonymous`. With `replay_commit = ReplayCommit::Deferred` the counter is recorded only by `replay.commit()`, after the caller stored the plaintext. See the [migration guide](./guide/migration).

**`BytesView` / `MutableBytesView`** (`src/core/byte_span.hpp`) — non-owning byte spans used across all interfaces instead of raw pointer + size pairs.

**`KEMInterface`** (`src/pqc/kem/kem_interface.hpp`) — abstract KEM. `encapsulate(pk)` returns ciphertext + shared secret; `decapsulate(sk, ct)` returns the shared secret. All methods are `[[nodiscard]]`.

**`SignatureScheme`** (`src/pqc/sig/sig_interface.hpp`) — abstract signer. `sign(sk, message)` returns a signature; `verify(pk, message, sig)` returns `Result<bool>`.

**`HSMInterface`** (both `src/hsm/hsm_interface.hpp` enterprise and `src/hsm/inline/hsm_interface.hpp` CLI) — abstract key store. The enterprise version adds rotation, audit trail, and policy; the CLI version is the subset the binary actually calls.

**`ReplayDB`** (`src/security/inline/replay_db.hpp`) — AEAD-encrypted on-disk counter store keyed from a MAC key file. Every write goes to a new temporary file that is flushed to disk and renamed over the store (on POSIX the directory is synced as well), and an object holds a lock on the store for its whole lifetime. A store is bound only to its MAC key, so give every store its own key. `get_scoped` (read-only check) and `advance_scoped` (commit) are the entry points; `ReplayDbOpen::CreateNew` creates a store.

<style scoped>
.nx-api-link {
  display: inline-block;
  margin: 24px 0;
  padding: 12px 24px;
  background: var(--vp-c-brand-soft);
  border: 1px solid var(--vp-c-brand-2);
  border-radius: 8px;
  color: var(--vp-c-brand-1);
  font-weight: 600;
  text-decoration: none;
  transition: background 150ms, border-color 150ms;
}
.nx-api-link:hover {
  background: var(--vp-c-brand-soft);
  border-color: var(--vp-c-brand-1);
}
</style>
