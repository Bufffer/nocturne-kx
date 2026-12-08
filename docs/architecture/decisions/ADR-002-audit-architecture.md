---
title: "ADR-002: Audit architecture"
description: "One audit module reached by a staged migration, with a trust anchor outside the log and an explicit failure policy."
---

# ADR-002: Audit architecture

- Status: Proposed (items labelled "Owner decision" restate the decisions the owner made on 2026-12-08; everything else needs sign-off)
- Date: 2026-12-08

## Context

Two audit loggers exist. The inline `audit_log` (`src/security/inline/audit_logger.hpp`) serves the CLI and ReplayDB; `nocturne::security::AuditLogger` (`src/security/audit_logger.hpp`) has no producer (table below). The internal review left NKX-AUD-020 (CLI audit log) and NKX-AUD-024 (`security::AuditLogger`) open. The owner decided that `security::AuditLogger` is not deleted, that the two loggers are merged over time into one trustworthy audit module, and that neither is moved onto the other before their behaviour and formats are understood. Target: independent of the CLI, usable as a library, one canonical event model, one verifier, a versioned record format, testable sinks, SIEM optional (ADR-003).

## Problem

Neither logger is an audit trail you could rely on: events are lost silently (`src/security/inline/audit_logger.hpp:276-279`), the CLI records almost nothing (`nocturne-kx.cpp:412`), a log can be verified against a key the log itself supplies (`src/security/audit_logger.hpp:1023-1027`), a cut tail goes unnoticed (`inline/audit_logger.hpp:30-37`), and the enterprise logger runs file, network and callback work under its mutex (`audit_logger.hpp:881-884`).

## Current implementation

| Aspect | Inline `audit_log` (`src/security/inline/`) | `security::AuditLogger` (`src/security/audit_logger.hpp`) |
|---|---|---|
| Users | CLI `--audit-log` and `audit-verify` (`nocturne-kx.cpp:412`, `:1312`, exit 3 at `:1322`); ReplayDB counter and rollback events (`replay_db.cpp:611-889`) | none; `siem_connector.hpp:3` uses its types |
| Events | no encrypt, decrypt, key-load or HSM events: the CLI's only calls are at `nocturne-kx.cpp:412` and `:1312` | structured record (seq, action, object, result); no producer |
| Format | JSONL, no version or sequence field, only `"` escaped (`audit_logger.hpp:16-28`, `:251-256`) | JSONL with seq; `err` and `src_ip` are written but not hashed (`:228-263` vs `:327-333`) |
| Failure | an unopenable log is skipped (`audit_logger.hpp:276-279`), the write is unchecked (`:315`), `initialize` cannot fail (`audit_logger.cpp:34-43`) | `log()` returns void; send errors reach only an optional callback (`:738-750`) |
| Chain head | `.chain` truncated and rewritten unchecked, no fsync (`audit_logger.hpp:207-213`), saved while the record is still buffered (`:342`) | `.chain` holds a host-order sequence number and the head, rewritten unchecked (`:663-675`), saved before the record is written (`:811` vs `:824`) |
| Trust anchor | pinned key only with `--expect-signer` (`:536-541`), which is optional (`nocturne-kx.cpp:311`) | the key stored in each record (`:944-946`, `:1023-1027`) |
| Truncation | not detected, documented (`audit_logger.hpp:30-37`); an empty log verifies (`:549`) | not detected: only load and save touch the `.chain` head (`:643-675`), never `verify_chain` |
| Concurrency | process-wide singleton (`audit_logger.cpp:23-24`) | SIEM send and callback under `mutex_` (`:881-884` to `:826-829`); the destructor locks and flushes (`:871-875`) |

The enterprise header advertises WORM storage, RFC 3161 anchoring, SOC 2 compliance, log rotation and "minimal lock contention" (`audit_logger.hpp:169-181`). The code delivers none of them: the WORM copy is best-effort with errors ignored (`:699-731`), the TSA and rotation fields are declared and never read (`:93`, `:146`, `:164-165`), and all work runs under one mutex. The inline `--audit-anchor` logs up to 64 KiB of a file's raw bytes as hex (`inline/audit_logger.hpp:169`, `:258-268`), so a key file given by mistake lands in the log.

## Alternatives

1. Delete `security::AuditLogger`, keep the inline logger. Rejected by the owner.
2. Move the CLI onto `security::AuditLogger` as it is. Rejected: its runtime model (I/O and callbacks under the lock, terminate risk, embedded trust key) is unsafe.
3. Keep both. Rejected: two formats and two verifiers that disagree.
4. Chosen: one module, reached in stages, each stage shippable and tested.
5. For record integrity, instead of a linear hash chain with per-record signatures: forward-secure sealing (the signing key evolves, so a later key compromise cannot re-sign old records; systemd-journald's Forward Secure Sealing is an example) or a Merkle-tree log with signed tree heads (as in Certificate Transparency, RFC 9162). Not chosen for Stages 0-2: both add key management or a second verifier, and signed external checkpoints (decision 8) address truncation first. Reconsidered in Stage 3.

## Security implications

- Implemented today: a BLAKE2b hash chain and optional per-record Ed25519 signatures (`inline/audit_logger.hpp:16-34`); pinned-key verification in `audit-verify --expect-signer` (`:536-541`). Tested: tampering and wrong-signer cases for the inline logger (`tests/test_main.cpp:803`). Not provided: authenticity without a pinned key, tail-truncation detection, delivery guarantees.
- Planned: authenticity relative to a pinned trust anchor; truncation detection up to the last external checkpoint.
- What checkpoints cannot guarantee, and the documentation must say so: records written after the last checkpoint; events a compromised host forges or never emits (signing is not forward-secure); deletion of both the log and the checkpoint store; ordering across hosts. A hash chain with sequence numbers alone never detects a cut tail.

## Performance implications

Synchronous writes. Mandatory events add one fsync each; they are rare (lifecycle, configuration). Best-effort per-message events need no fsync per record and are synced at exit. No background thread or queue in the core.

## Maintenance cost

Today 1,716 lines in two loggers (`src/security/audit_logger.hpp`, `src/security/inline/audit_logger.hpp` and `.cpp`) with two formats and two verifiers. One module, plus a legacy reader for v1 logs kept until users have migrated.

## Compatibility implications

v1 (inline) logs stay verifiable through a legacy path selected by the missing version field. v2 is a new format; versions never mix in one file. `audit-verify` exit codes change (integrity-only becomes non-zero): CHANGELOG and migration guide (ADR-007).

## Decision

Owner decision (2026-12-08):
1. One audit module is the target: CLI-independent, library API, one canonical event model, one verifier, versioned records, injectable sinks, SIEM optional. `security::AuditLogger` is not deleted; it is merged into that module.
2. The migration is staged; neither logger is moved onto the other wholesale.

Proposed:

3. Stage 0 (S): the inline logger stops failing open. `initialize` opens and test-writes the log and the command fails if it cannot; a malformed signing key is refused; every field gets RFC 8259 escaping; the record is durable before the chain head is replaced (temp file, rename, fsync); an empty log is not valid; verifying a signed log without a pinned key exits non-zero with "integrity only"; the anchor logs a hash, never file bytes. `security::AuditLogger` and SIEM build only with an experimental option.
4. Stage 1 (M): a canonical `AuditEvent` (type, outcome, severity, reason code, actor, object id) and record v2 in a CLI-independent unit; a sink interface that returns a status (file sink, memory sink for tests); ReplayDB receives an injected sink instead of the singleton.
5. Stage 2 (M): one verifier, `verify(path, pinned anchor, optional checkpoint)`, returning authentic, integrity-only or invalid. The anchor comes from the caller or a pinned trust store, never from the log; a `pub` field is only a hint.
6. Stage 3 (M-L): `security::AuditLogger` is rebuilt on that core. It keeps the sequence number, the action/object/result schema and range verification; it drops callbacks under the lock, buffering without a thread, the unimplemented compliance, TSA and rotation fields, and the embedded trust key.
7. Record v2 canonical bytes: the domain `nkx-audit-v2`, then every emitted field, length-prefixed, in a fixed order; nothing emitted is unhashed.
8. Truncation: signed checkpoints {seq, head hash, time} every N records and at exit, stored where the writer cannot rewrite them (a collector fed by a log shipper, separate WORM storage, or an RFC 3161 timestamp over the head). Without such a store, the documentation states that a cut tail is undetectable.
9. Failure policy: a static table classes each event MANDATORY, BEST_EFFORT or OFF. MANDATORY (key generation, activation, rotation and revocation; authorization decisions; configuration security errors; storage integrity failures) is write-ahead: if the event cannot be appended durably, the operation is refused. BEST_EFFORT (authentication success and failure, signature verification failures, replay rejections, other policy rejections, session establishment and termination, HSM failures) counts drops, reports them at exit, and fails the exit code under `--audit-required`. A failed append is never reported as success.
10. No secrets in logs: no private or session keys, shared secrets, PINs, passwords, plaintext, authentication secrets, sensitive intermediate values or exception text. `reason` is an enum; `object` holds only key ids or fingerprints. Peer identifiers are metadata; best-effort events may store a salted hash instead.

## Consequences

- The CLI gains real events and can fail because of its audit log; scripts must handle that.
- Library users get audit events only through a sink they pass in, never through a hidden global.
- The enterprise header's claims are cut to what exists.

## Validation strategy

- Regression tests that fail on today's code: a cut tail with a checkpoint present; an empty log; a re-signed log without a pinned key reports integrity-only; an unopenable path fails the command; an injected write failure (ENOSPC shim) is never reported as success; control characters in every field still give JSON that a standard parser accepts.
- Golden v1 and v2 logs with `.chain` files and signatures, verified by both the old and the new verifier during the migration.
- For the rebuilt `security::AuditLogger`: a re-entrant sink test and a stalled-SIEM test under TSan.
- Review check: the event API accepts no secret-holding type.

## Revisit criteria

- A checkpoint store becomes available (the truncation statement changes).
- Multi-host ordering or legal retention requirements appear.
- Measured audit overhead matters (measure before adding a queue or a thread).
