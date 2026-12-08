---
title: "ADR-001: Key lifecycle and authorization"
description: "Key lifecycle is kept and redesigned; authorization is separate; dual control is experimental and fail-closed."
---

# ADR-001: Key lifecycle and authorization

- Status: Proposed (items labelled "Owner decision" restate the decisions the owner made on 2026-12-08; everything else needs sign-off)
- Date: 2026-12-08

## Context

Key lifecycle management (generation, activation, rotation, expiry, revocation) is strategic for Nocturne-KX. `KeyRotationManager` (KRM, `src/security/key_rotation.hpp`) was written to provide it together with "dual control". The internal review found that this dual control is not dual control (NKX-AUD-022, open). The owner decided that the feature stays, that its implementation is redesigned rather than preserved, and that dual control becomes EXPERIMENTAL, out of the default build and fail-closed until real operator identity exists. The goal is a correct lifecycle foundation, not a key management service.

## Problem

KRM mixes lifecycle state, HSM calls, approval counting and event logging in one 539-line header (`src/security/key_rotation.hpp`), keeps its state only in memory (`:110-128`), and its approval gate authenticates nobody (`:358-363`). Key generation also switches the HSM's active signer (`src/hsm/file_hsm.hpp:130-136`), so the recorded state and the key that actually signs can differ. We need an explicit state machine, authorization separate from the lifecycle, crash-consistent persisted state, and a compromise path that does not trust the compromised key.

## Current implementation

- Only tests use KRM: `tests/test_main.cpp:539` includes it, the case at `:541` mixes `hsm::FileHSM` coverage with KRM and turns approval off (`:583`), and CI runs it as "HSM generate_key + KeyRotationManager (must pass)" (`.github/workflows/cmake.yml:85-92`). The CLI has no rotation command (`nocturne-kx.cpp:122-123`).
- Operators are free strings (`src/security/key_rotation.hpp:86-87`, `:340`). Only identical strings are de-duplicated, the requester is not excluded, and the quorum is fixed at 2 (`:308-309`, `:358-363`). `dual_control_satisfied` means "at least one name" (`:405`). Any caller can replace the policy (`:531`).
- A `COMPROMISE` rotation skips approval (`:301`), and `emergency_revoke` takes a free-string initiator and rotates at once (`:428-445`).
- The new key is generated before the approval branch (`:290` vs `:301`), and both backends make a generated key the active signer (`src/hsm/file_hsm.hpp:130-136`, `src/hsm/pkcs11_hsm.hpp:1053-1065`). A Pending key therefore signs before any approval.
- An approval completes against whatever key is active at that moment (`key_rotation.hpp:372-373`), so a request made before a compromise can complete after it.
- State lives only in memory (`:110-128`). Labels come from `keys_.size() + 1` (`:284`) and repeat after a restart; FileHSM then truncates the existing key file (`file_hsm.hpp:121`). `require_hsm_backup`, `archive_retention` and `allow_manual_rotation` are never read (`key_rotation.hpp:70-74`).
- Nothing destroys a key: `delete_key` returns false by default (`src/hsm/hsm_interface.hpp:230-233`) and the PKCS#11 `C_DestroyObject` slot is never called (`pkcs11_hsm.hpp:220`).
- The default-build HSM API carries an unread `KeyPolicy::require_dual_control` (`hsm_interface.hpp:26`) and an `authenticate()` that succeeds by default (`:323-326`). Comments claim more than exists (`key_rotation.hpp:93-102`, `src/hsm/inline/pkcs11_adapter.hpp:21`).
- `TrustStore` maps a label to a public key and nothing else (`src/handshake.hpp:113`), swallows load errors (`:92`), and has no user.

## Alternatives

1. Delete KRM. Rejected by the owner: lifecycle management is strategic.
2. Patch the string approvals (exclude the requester, fold case). Rejected: without authenticated operators it is still not dual control, and it would look like a security control.
3. Build an enterprise KMS now. Rejected: no consumer, large attack surface.
4. Chosen: a small lifecycle core per key slot that calls an authorization policy, with dual control as a separate experimental policy.

## Security implications

- Today no dual-control property holds. Implemented: none. Tested: only with approval switched off.
- Planned: a Pending key never signs; Revoked and Destroyed keys never come back; every transition is authorized, persisted atomically and audited (ADR-002); authorization fails closed.
- Compromise recovery cannot rest on the old key alone. Whoever holds `K_old` can sign "`K_old` endorses `K_new`" for a key of their choosing. After a compromise, trust in the successor must come from something the attacker lacks: out-of-band re-pinning by relying parties (fingerprint into the trust store), a recovery key whose hash was pinned at enrollment, or an organisational root kept apart from operational keys. Old-key endorsement is acceptable for routine rotation only.
- Rolling the state file back would resurrect a revoked key. No rollback protection is claimed without a trusted monotonic counter (same rule as ADR-004).

## Performance implications

Lifecycle operations are rare; one fsync per transition is negligible. Signers read an immutable snapshot of the slot state, so signing never waits behind HSM key generation.

## Maintenance cost

One 539-line header (`src/security/key_rotation.hpp`) becomes a small state machine, a policy interface and one persisted file per slot. The experimental dual-control module needs one CI job with its option on, or it will rot.

## Compatibility implications

KRM has no CLI or library consumer (its only includer is `tests/test_main.cpp:539`), so users see no change. Making generation stop activating keys does not change the CLI's `hsm://` signer: it reaches `PKCS11HSM` through the adapter (`pkcs11_adapter.hpp:67-71`), which never calls `generate_key` and loads its key by label (`src/hsm/pkcs11_hsm.hpp:662-678`). It changes the `[hsm]` and `[softhsm]` tests (`tests/test_main.cpp:541`, `:620`), which must select keys explicitly. The trust-store file gains fields and a version (ADR-007).

## Decision

Owner decision (2026-12-08):
1. The feature stays; the implementation is redesigned where needed, not preserved.
2. Key lifecycle and authorization are separate. The lifecycle asks a policy object for a decision and never counts approvals itself.
3. Dual control (M-of-N approval) is EXPERIMENTAL, outside the default build, and fail-closed: without the experimental module, a policy that needs more than one operator returns NOT_SUPPORTED and the operation is refused. No string-based approval ships in the default build.
4. FileHSM and PKCS11HSM tests do not depend on KRM.

Proposed:

5. One state machine per key slot (signing identity or KEM receiver). Nothing returns to Pending or Active, and a slot has at most one Active key.

| State | Next states | Allowed use |
|---|---|---|
| Pending | Active (authorized), Revoked, Destroyed (cancel, timeout) | none |
| Active | Retired (atomic with the successor's activation), Expired, Revoked | sign, encapsulate, decapsulate, verify |
| Retired, Expired | Revoked, Destroyed (after retention) | verify; decapsulate until retention ends |
| Revoked | Destroyed | none; verification rejects by default |
| Destroyed | none | none |

6. `key_id = BLAKE2b-256("nkx-keyid-v1" || alg || pk)` ties metadata to the HSM object; each slot has a monotonic u32 version; HSM labels are `<slot>.v<version>` and create-only.
7. HSM contract: `generate_key` only creates; an explicit `select_key` follows the persisted state; backends destroy keys where the token allows it.
8. Slot state is stored as versioned, authenticated records with atomic replacement, through a store interface that the core defines; the file implementation lives outside the core (ADR-005) and can reuse the `write_secret_file` pattern (`src/core/file_io.hpp:116`). Every operation names (slot, expected version, op_id), so a retry is idempotent and only one of two concurrent requests can win. How a crash between HSM generation and the state update is recovered (for example an intent record written first) is designed in P2.4-02, together with its first consumer.
9. Revocation has its own authorization, never a bypass; it cancels the slot's pending entries and emits a mandatory audit event.
10. Dual control leaves EXPERIMENTAL only with operator keys enrolled under an offline root; approvals signed over {op_id, slot, operation, new and predecessor key_id, policy version, expiry, nonce}; distinct operators counted with the requester excluded; single-use, expiring, persisted approvals; and explicit M-of-N policies with separate thresholds for activation and revocation.
11. Until the redesign lands, the current KRM builds only with the experimental option, because its approval path is the dual control the owner moved out of the default build.

## Consequences

- Operators get an explicit fail-closed error instead of an approval that means nothing.
- A Retired or Expired KEM key keeps old ciphertexts decryptable until retention ends; destroying it makes them unrecoverable, and the documentation says so.
- The "dual control" and "SP 800-57" claims leave the comments, and the CI step is renamed.

## Validation strategy

- Split `tests/test_main.cpp:541` into an HSM-only case and a `[krm-experimental]` case; add one CI job with the experimental options on.
- One HSM conformance suite over FileHSM and PKCS11HSM (SoftHSM): generate without activating, select, sign, destroy, refuse a duplicate label.
- State-machine tests: every forbidden transition fails; a revoked key never reactivates; of two concurrent rotations exactly one wins; a process killed at each rotation step recovers a consistent state.
- With the experimental option off, an M-of-N policy returns NOT_SUPPORTED.
- Before dual control leaves EXPERIMENTAL: negative tests for self-approval, a duplicate approver, an approval for another operation, an expired approval and a restart mid-quorum.

## Revisit criteria

- Operator identity infrastructure (enrolled operator keys under an offline root) exists.
- A CLI or library consumer needs rotation, or receiver (KEM) keys must rotate.
- A hardware token or a trusted monotonic counter becomes available.
