---
title: "ADR-004: Session security"
description: "Offline packet encryption and interactive sessions are separate modes; secure decrypt defaults; --ratchet deprecated; Phase 3 starts with a protocol design and a review gate."
---

# ADR-004: Session security

- Status: Proposed (items labelled "Owner decision" restate the decisions the owner made on 2026-12-08; everything else needs sign-off)
- Date: 2026-12-08

## Context

Nocturne-KX has (A) offline packet encryption (`encrypt`/`decrypt`, packet version 4) and parts of (B) an interactive session: handshake v2 (`src/handshake.hpp`) and a Signal-style Double Ratchet (DR, `src/double_ratchet.hpp`), used only by tests and the `hs-demo` and `dr-demo` commands (`nocturne-kx.cpp:1072`, `:1093`). Open internal findings: NKX-AUD-006 (partial), NKX-AUD-007 (documented), NKX-AUD-010 (open). Owner decisions: decrypt requires an authenticated sender by default; `--ratchet` stops being presented as forward secrecy; a real authenticated session with a DR is Phase 3, after a protocol design document and a review gate; no ML-KEM parameter set is preselected.

## Problem

The two modes give different guarantees, but names and defaults blur them: `--ratchet` suggests a ratchet (`src/protocol/kdf.hpp:195-196`), the DR is keyed from nothing authenticated (`nocturne-kx.cpp:1098-1103`) and persists its secrets in plaintext (`src/double_ratchet.hpp:1121-1131`), and default decrypt authenticates nobody (`src/protocol/messaging.hpp:131-134`).

## Current implementation

- (A) `DecryptOptions{}` checks the AEAD tag and nothing else (`src/protocol/messaging.hpp:131-134`); signatures are verified only against a pinned signer (`src/protocol/messaging.cpp:394-405`). Only the HAS_SIG and HAS_PQC_SIG flags are masked out of the AEAD associated data (`src/protocol/packet.cpp:154-155`); the signer flags, the Ed25519 signer key and the PQC signer id stay bound (`:166`, `:174-179`), and encrypt sets that binding whenever it signs (`src/protocol/messaging.cpp:123-124`, `:139-141`). Stripping a signature therefore leaves an authenticated binding without a signature, but nothing checks for that unless a signer is pinned. `--out` is written through a truncating `std::ofstream` (`nocturne-kx.cpp:821`, `src/core/file_io.cpp:377-383`): no staging, close not checked.
- `--ratchet` mixes a second ephemeral-static X25519 with the receiver's long-term key; nothing carries over between packets, so there is no forward secrecy and no ratchet (`messaging.hpp:66-71`). The usage text says so (`nocturne-kx.cpp:124-126`, `:365-367`), but `src/protocol/kdf.hpp:195-196` calls it "one symmetric ratchet step" and the KEM-mode warning says "DR uses its own key path" (`nocturne-kx.cpp:707`).
- (B) The handshake binds both Ed25519 identities and roles into a BLAKE2b transcript and confirms keys with HMAC (`src/handshake.hpp:13-24`, `:248`, `:335-347`); only `hs-demo` uses it (`nocturne-kx.cpp:1072`). `dr-demo` keys the DR from an unauthenticated `crypto_kx` exchange (`:1098-1103`). Nothing connects the handshake to the ratchet.
- DR persistence: `RatchetSessionManager` writes the NDR2 state, which holds the DH private key, root, chain and skipped keys (`src/double_ratchet.hpp:380`), in plaintext through `std::ofstream` on a fixed `.tmp` name (`:1121-1131`), with a remove-then-rename fallback (`:1156-1160`). The destructor saves every session (`:996-1001`). The loader returns the same `nullopt` for a missing, foreign or corrupt file (`:1176-1182`, `:1195-1197`).
- Only ML-KEM-1024 exists (`src/pqc/kem/kem_interface.hpp:28-32`; liboqs minimal build `CMakeLists.txt:234`). The default KEM is X25519 (`nocturne-kx.cpp:259`).

## Alternatives

1. Keep `--ratchet` and rely on the documentation. Rejected by the owner: the name implies forward secrecy.
2. Wire the handshake and DR into the default path now. Rejected: no design document, no review.
3. Encrypt DR files and keep the destructor save. Insufficient: no rollback statement, no migration, writes at the wrong time.
4. Adopt an analysed construction instead of extending our own: HPKE (RFC 9180) for packet mode; Noise, or PQXDH with a Double Ratchet, for sessions. Not decided here: replacing the packet format is a wire change, and the Phase 3 design document must weigh these constructions first, because proofs do not carry over to a modified protocol.
5. Chosen: separate A and B, fix A's defaults now, gate B behind a design document.

## Security implications

| Property | (A) offline packet | (B) interactive session (Phase 3, planned) |
|---|---|---|
| Confidentiality | to the receiver's static key; whoever gets that key reads all past and future packets: no forward secrecy | forward secrecy and post-compromise security against classical adversaries, if keyed from an authenticated handshake (DR design goal, not established) |
| Sender authentication | planned default: required; today opt-in | mutual, through handshake identities |
| Replay | opt-in ReplayDB (`--replay-db`, needs a pinned signer; `nocturne-kx.cpp:361-362`) | message numbers within a session |
| Post-quantum confidentiality | only with `--kem hybrid` or `mlkem` | the hybrid initial key agreement protects the initial secret |
| Post-quantum sender authentication | only when an ML-DSA or hybrid signer is pinned (`nocturne-kx.cpp:257`, `:262-265`); otherwise classical Ed25519 | decided by the Phase 3 design |

- A hybrid (X25519 + ML-KEM) initial key agreement alone does not give post-quantum post-compromise security. Without a state compromise, a recording quantum adversary lacks the initial secret and every key derived from it. After a compromise, healing comes from new X25519 ratchet steps, which that adversary can break. Continuous post-quantum healing needs post-quantum ratchet steps (for example periodic KEM-based steps); the Phase 3 design evaluates them. Classical DR guarantees and post-quantum ratchet guarantees are never described as one.
- Under `--allow-unauthenticated` the only claim is "sender anonymous". Because the signer binding is authenticated, a packet that carries a binding without a verifying signature, or a signature without a binding, is rejected under every policy; this detects signature stripping in packet v4 without a wire change.

## Performance implications

Staged decrypt output costs one fsync and one rename per decrypt. Sealed session state costs one AEAD seal and one fsync per message that changes state; fsync dominates.

## Maintenance cost

`double_ratchet.hpp` is a 1,433-line header; persistence and the session manager move out of the library path (ADR-005). The design document and its review are a one-time cost before Phase 3 code.

## Compatibility implications

Breaking: scripts that decrypt without `--expect-signer` or `--expect-pqc-signer` fail until they pin a signer or pass `--allow-unauthenticated`. Packet v4 files made with `--ratchet` keep decrypting. Packet v3, the format of the only release (`src/core/flags.hpp:38` at tag `v1.0.0-alpha`), is already rejected (`src/protocol/packet.cpp:305-307`). Plaintext `DRS2` files are refused once sealing lands; this touches library users only, since `nocturne-kx.cpp` never uses `RatchetSessionManager`. All of it goes into CHANGELOG and the migration guide (ADR-007).

## Decision

Owner decision (2026-12-08):
1. Two modes, documented separately: (A) offline packet encryption and (B) interactive authenticated session. B's properties are never claimed for A.
2. decrypt requires an authenticated sender by default. `--allow-unauthenticated` permits anonymous senders explicitly but never accepts a present-but-invalid signature. A failed check gives a non-zero exit and no usable or partial output.
3. `--ratchet` is no longer presented as forward secrecy, starting now.
4. An authenticated session with a DR is Phase 3. It starts with a protocol design document and a review gate; no new protocol enters the default path before the gate.
5. No ML-KEM parameter set is preselected.

Proposed:

6. Library: `DecryptOptions` gets a sender policy whose default requires a pinned signer; decrypt returns the verified sender (or "anonymous") with the plaintext. A present signature that cannot be verified, such as a PQC signature with no pinned key, is rejected under every policy, and so is a signer binding without a verifying signature or a signature without a binding.
7. CLI output: stage the plaintext in an owner-only temporary file, commit the replay counter, then rename; any failure removes the temporary file.
8. `--ratchet`: encrypt refuses it with a usage error; `EncryptOptions::use_ratchet` is deprecated and removed at the next packet version; decrypt keeps reading v4 packets that carry the flag (the extra DH cannot weaken the key) and prints a deprecation note; misleading comments and identifiers are renamed.
9. Storage of any persisted session state (NKX-AUD-010):
   - AEAD from libsodium: XChaCha20-Poly1305 with a random 24-byte nonce per write.
   - Storage key from a caller-supplied provider (passphrase with Argon2id as in NCHSM2, an OS keystore, or HSM wrapping), never a key file beside the state.
   - Key separation: a per-purpose subkey derived with a versioned label.
   - Versioned format: magic, format version and generation; the AAD binds them with the session id and both identities.
   - Atomic replace, in the file-store implementation outside the core (the core only seals and opens state blobs; ADR-005): unique `O_EXCL` temporary file, fsync, rename, directory fsync, reusing `TempSibling`, `write_durably` and `sync_parent_directory` (`src/security/inline/replay_db.cpp:163`, `:200`, `:340`) or `write_secret_file` (`src/core/file_io.hpp:116`); no remove-then-rename fallback.
   - Permissions, also in the file store: POSIX 0600 files in a 0700 directory with owner checks; on Windows a protected owner-only DACL set at creation (`src/core/file_io.cpp:131-135`), because mode bits mean nothing there.
   - No rollback-protection claim without trusted monotonic state (TPM NV index, HSM counter, remote witness); a counter file in the same directory adds nothing.
   - Explicit migration: plaintext `DRS2` files are refused with an error that names an opt-in migrate command; no silent fallback; the command never deletes the old file silently and warns that plaintext copies may remain.
   - Phase 2 minimum: no plaintext write path, `storage_path` without a key provider is an error, no save in the destructor, persistence marked EXPERIMENTAL.
10. The Phase 3 design document covers goals and non-goals, threat model, trust assumptions, identity authentication, the handshake state machine, transcript binding, key derivation and confirmation, algorithm negotiation and downgrade resistance (ADR-008), replay, resumption, termination, ordering, duplicates, out-of-order and skipped keys, state compromise, forward secrecy, post-compromise security, post-quantum assumptions, authentication limits and persistent state. Signal's Double Ratchet and PQXDH are references; their proofs do not transfer to a modified protocol automatically.
11. ML-KEM-768 versus ML-KEM-1024 is decided in that document against: security target (NIST category 3 or 5), bandwidth (encapsulation key and ciphertext: 1,184 and 1,088 bytes versus 1,568 and 1,568), computation, platform and token support, protocol limits and interoperability with other hybrids. Today's ML-KEM-1024 code does not decide it.

## Consequences

- Secure defaults apply to every library consumer, not only the CLI.
- No forward-secrecy wording remains for packet mode; session claims wait for Phase 3.

## Validation strategy

- CLI end-to-end: no pinned signer gives a non-zero exit and no output file; `--allow-unauthenticated` succeeds and prints that the sender is unauthenticated; a present but invalid signature fails even with that flag; an injected write failure leaves no partial output and does not consume the replay counter.
- `--ratchet` is refused by encrypt; a stored v4 golden packet with the flag still decrypts.
- Session storage: owner-only mode or ACL, swapped and torn files rejected, plaintext files refused with the migration hint, migration never deletes the source.
- Phase 3: the design document passes the review gate before code; test vectors from the reference specifications where they apply.

## Revisit criteria

- The Phase 3 design review concludes, or an external protocol review becomes available.
- A storage-key provider (OS keystore or HSM wrapping) is implemented.
- Standards or guidance on hybrid or post-quantum ratchets change.
