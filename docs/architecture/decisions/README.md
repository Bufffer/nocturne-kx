---
title: Architecture decision records
description: Index of the Nocturne-KX architecture decision records (ADRs) and their status.
---

# Architecture decision records

Each record captures one decision: its context, the alternatives, its security and compatibility consequences, and how it will be validated. Statements about current code cite `file:line` at commit `1b70c23`. Security properties are labelled implemented, tested or planned; none of these records claims an external audit, formal verification or certification.

| ADR | Decision | Status |
|---|---|---|
| [ADR-001](./ADR-001-key-lifecycle.md) | Key lifecycle kept and redesigned; authorization separate; dual control experimental and fail-closed | Proposed |
| [ADR-002](./ADR-002-audit-architecture.md) | One audit module through a staged migration; trust anchor outside the log; explicit failure policy | Proposed |
| [ADR-003](./ADR-003-siem-integration.md) | SIEM is an optional adapter; external log shippers first; unwired backends return NOT_IMPLEMENTED | Proposed |
| [ADR-004](./ADR-004-session-security.md) | Packet mode and sessions separated; authenticated sender by default; `--ratchet` deprecated; Phase 3 gate | Proposed |
| [ADR-005](./ADR-005-library-boundaries.md) | `nocturne_core` library with the CLI as a consumer; rules for library code and a future C ABI | Proposed |
| [ADR-006](./ADR-006-deployment-model.md) | CLI-first; Docker for builds, distribution and CI; Kubernetes and Compose out of scope | Proposed |
| [ADR-007](./ADR-007-api-compatibility.md) | Pre-1.0 compatibility policy, format versioning and deprecation rules | Proposed |
| [ADR-008](./ADR-008-cryptographic-agility.md) | Versioned suites bound into formats, no silent downgrade, parameter-set criteria, no FIPS claim | Proposed |

Every record stays Proposed until the owner approves it. Items labelled "Owner decision (2026-12-08)" restate decisions the owner has already made; everything else is a proposal.

## Status legend

- **Proposed**: written for review; the project owner has not approved it yet.
- **Accepted**: approved by the project owner; work follows it.
- **Superseded**: replaced by a later record, which it names; kept unchanged for history.

## Adding a record

Use the next free number and never reuse one. Keep the headings of the existing records (Context, Problem, Current implementation, Alternatives, Security implications, Performance implications, Maintenance cost, Compatibility implications, Decision, Consequences, Validation strategy, Revisit criteria). To change an accepted decision, write a new record that supersedes it and mark the old one Superseded.
