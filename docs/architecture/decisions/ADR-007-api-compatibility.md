---
title: "ADR-007: API and format compatibility"
description: "Pre-1.0 compatibility policy: semantic-versioning intent, recorded breaking changes, strict format versioning and a deprecation policy."
---

# ADR-007: API and format compatibility

- Status: Proposed (two constraints come from the owner and are marked)
- Date: 2026-12-08

## Context

Nocturne-KX is pre-1.0. The owner has accepted breaking changes (an authenticated sender by default, the end of `--ratchet`; ADR-004) and does not want an API freeze, a 1.0 stability declaration or an early ABI promise (ADR-005). Users still need to know what can change, how they will hear about it, and how persisted data and packets survive upgrades.

## Problem

Version identity is incoherent (four sources, listed below), the documentation promises a stability the project cannot keep (`docs/cli/index.md:161-171`), and formats treat unknown or old versions inconsistently: some reject them (`src/protocol/packet.cpp:305-311`), some migrate silently (`src/security/inline/replay_db.cpp:684-709`), some cannot tell them apart from a missing file (`src/double_ratchet.hpp:1176-1182`).

## Current implementation

- Four version sources: `project(nocturne-kx VERSION 4.0.0)` (`CMakeLists.txt:2`); `VERSION_STRING = "4.0.0-pqc"` and `PROTOCOL_VERSION = 4` (`src/pqc/pqc_config.hpp:174`, `:184`); the packet byte `0x04` (`src/core/flags.hpp:44`); and the only git tag, `v1.0.0-alpha`. `SECURITY.md:5-8` supports "4.0.x" and marks older versions deprecated, which includes the only release.
- Promises: SemVer (`CHANGELOG.md:5`); error-code values never renumbered (`CHANGELOG.md:7`); subcommands and flags stable "across the 4.x line" (`docs/cli/index.md:161-171`), which the accepted breaking changes contradict.
- Good patterns to keep: the packet parser rejects unknown versions and unknown flag bits (`src/protocol/packet.cpp:305-311`); the hybrid KEM ciphertext carries a version byte and older versions are rejected with no fallback (`src/pqc/kem/hybrid_kem.hpp:25`, `:28-29`); `SigType` values are wire identifiers that are never renumbered (`src/pqc/sig/sig_interface.hpp:29-31`); breaking wire changes are recorded in the changelog (`CHANGELOG.md:16`, `:19`); the NCHSM2 key envelope starts with a magic (`src/hsm/inline/secure_storage.hpp:51`).
- Gaps: ReplayDB still loads its legacy MAC-only format (`src/security/inline/replay_db.cpp:684-709`) and rewrites it in the AEAD format on the next write (`:852-858`), a silent migration; the Double Ratchet loader returns the same `nullopt` for an unknown magic as for a missing file (`src/double_ratchet.hpp:1176-1182`, `:1195-1197`).

## Alternatives

1. Declare 1.0 and freeze now. Rejected by the owner.
2. No policy. Rejected: users and packagers cannot plan, and silent format changes are a security risk.
3. Full SemVer with long deprecation cycles for everything. Rejected for pre-1.0: too heavy while the core is still being separated.
4. Chosen: a light pre-1.0 policy that is strict where data and security are involved.

## Security implications

- Rejecting unknown versions, flags and algorithm ids closes parser confusion and downgrade paths (implemented for packets and hybrid ciphertexts, `packet.cpp:305-311` and `hybrid_kem.hpp:28-29`; planned elsewhere).
- Silent migration and silent fallback hide tampering and make a rollback look like an upgrade; explicit migration makes both visible.
- Clear breaking-change notes stop users from keeping insecure behaviour without knowing it, for example unauthenticated decrypt.

## Performance implications

None worth measuring: a version check is a byte comparison.

## Maintenance cost

Changelog and migration-guide discipline in every pull request; golden vectors per supported format version; legacy readers that are time-boxed and then removed.

## Compatibility implications

This ADR is the policy itself. Immediate effects: `SECURITY.md:5-8` and `docs/cli/index.md:161-171` are rewritten to match it, and ReplayDB's legacy load becomes an explicit migration step.

## Decision

Owner constraints:
1. No API freeze and no 1.0 stability declaration yet.
2. No early ABI stability promise.

Proposed:

3. One product version, defined once in CMake `project(VERSION)` and exposed through a generated header; a release tag must equal it, and the release workflow refuses a mismatch. Choosing the version line (4.0.0 in CMake or the 1.0.0-alpha tag line) is an owner decision. Packet, KEM, audit and storage format versions are separate from the product version.
4. Semantic-versioning intent: before 1.0 any release may break the CLI, the C++ API or formats; after 1.0, breaking changes need a major version.
5. Every breaking change gets a CHANGELOG entry marked BREAKING and an entry in a migration guide (`MIGRATION.md`): what changed, why, how to migrate, and how to find affected data.
6. Wire and storage formats:
   - Every transmitted or persisted format starts with an explicit magic and version field.
   - A change to any byte covered by an AEAD associated data, signature, MAC or KDF label bumps the format version and the label.
   - Readers reject unknown versions, unknown flags and unknown algorithm ids with a typed error; "unknown format" is never reported as "not found".
   - No silent fallback to an older format and no silent rewrite. An old version stays readable for a stated period and is converted only by an explicit migrate command that never deletes the source silently.
   - Each supported version has golden test vectors.
7. Error codes: numeric values are never renumbered or reused (the existing commitment); codes are added, not changed; "SIEM contract" wording is dropped.
8. Deprecation: a feature deprecated in release N warns on use, is marked in the documentation, the changelog and with `[[deprecated]]` in C++, and is removed no earlier than release N+1. A feature that misrepresents a security property may be refused at once with an error that names the replacement, as `--ratchet` is (ADR-004).
9. Until 1.0: no ABI stability promise, no symbol versioning and no ABI checks. The library is static by default; a shared build for a binding (ADR-005) carries no ABI guarantee either. The C ABI gets its own compatibility policy when it exists.

## Consequences

- Users read the changelog and the migration guide before upgrading; scripts that relied on implicit defaults break loudly instead of quietly.
- Old ReplayDB stores and plaintext session files need a deliberate migration step.
- The stability text in the CLI documentation shrinks to what is actually kept: error-code values and versioned formats.

## Validation strategy

- A CI check compares the release tag with the CMake version.
- Per format (packet, hybrid ciphertext, ReplayDB, NCHSM2, audit log, session state): tests that an unknown version, an unknown flag and an unknown algorithm id are rejected with a typed error, and golden vectors for every supported version.
- A review checklist item: a BREAKING entry and a migration note accompany every incompatible change.

## Revisit criteria

- Preparing 1.0: API freeze, ABI policy and support windows.
- A second consumer (C ABI, binding, distribution package) starts depending on the API.
- A format needs a long-term read-only support window.
