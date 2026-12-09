---
title: "ADR-008: Cryptographic agility"
description: "Few versioned suites with identifiers bound into every format, no silent downgrade, criteria for parameter sets, pinned dependencies, and no FIPS claim."
---

# ADR-008: Cryptographic agility

- Status: Proposed (two constraints come from the owner and are marked)
- Date: 2026-12-08

## Context

Nocturne-KX combines classical and post-quantum algorithms, and the post-quantum field is still moving: parameter sets, hybrid combiners and standards will change. Agility is needed, but every negotiable choice is also a possible downgrade path and one more thing to test. The owner decided that no ML-KEM parameter set is preselected (ADR-004) and that no document claims certification: a standardized algorithm does not make the system certified.

## Problem

Decide how algorithms are identified, selected and changed without opening downgrade paths, how parameter sets are chosen, how dependencies are pinned, and what the project says about FIPS.

## Current implementation

- Identifiers: packets carry one-byte KEM and signature type fields (`src/protocol/packet.hpp:26`, `:36`, `:123-131`). The KEM type and ciphertext are inside the AEAD associated data (`src/protocol/packet.cpp:181-183`), and the PQC signer id hashes the signature type under a versioned label (`packet.hpp:289`). Values come from `KEMType` (0 X25519, 1 X25519 + ML-KEM-1024, 2 ML-KEM-1024) and `SigType` (0 Ed25519, 1 Ed25519 + ML-DSA-87, 2 ML-DSA-87) (`src/pqc/kem/kem_interface.hpp:28-32`, `src/pqc/sig/sig_interface.hpp:29-35`).
- Selection: packet mode has no negotiation. The sender chooses `--kem`, and the default is X25519, which is not post-quantum (`nocturne-kx.cpp:259`). Decrypt routes on the packet flag, and a classical packet needs a 32-byte X25519 receiver key (`nocturne-kx.cpp:789-805`). The handshake uses one fixed suite with versioned labels (`src/handshake.hpp:13-18`). The transport `NEGOTIATE` frame carries a version and two booleans, the session adopts the peer's values (`src/transport.hpp:24`, `:78-79`, `:328`), and it selects no cryptographic algorithm. TLS is pinned to 1.3 (`src/tcp_tls_transport.hpp:730-731`).
- Combiner: X-Wing-style with BLAKE2b-256, label `NOCTURNE-HYBRID-KEM-v2`, ciphertext version byte 5, older versions rejected with no fallback (`src/pqc/kem/hybrid_kem.hpp:9-12`, `:25`, `:28-29`); the header says it is neither X-Wing itself nor an SP 800-56Cr2 KDF (`:20-22`). Its known-answer values were computed outside the code base (`tests/pqc/test_pqc_vectors.cpp:252-261`).
- Leftovers: `NOCTURNE_ALLOW_PQC_FALLBACK` defaults to 1 (`src/pqc/pqc_config.hpp:145-153`) but nothing outside that header reads it; the same header lists FIPS 205 (SLH-DSA) (`:8-10`), which no code implements.
- Dependencies: liboqs built from source is pinned to 0.16.0 by URL and SHA-256, a system liboqs must be at least 0.12.0, and the source build contains only ML-KEM-1024 and ML-DSA-87 (`CMakeLists.txt:164-167`, `:219-221`, `:234`). libsodium is a system library, minimum 1.0.18, not pinned (`CMakeLists.txt:103-104`). Every `uses:` in `.github/workflows/` is pinned to a commit SHA.
- FIPS: `ENABLE_FIPS` is ignored with a warning (`CMakeLists.txt:55-62`). `HSMStatus::fips_mode` is a caller-asserted label (`src/hsm/hsm_interface.hpp:49`), and `PKCS11HSM` defaults `require_fips` to true (`src/hsm/pkcs11_hsm.hpp:318`, `:741`), so its status reports FIPS by default (NKX-AUD-023).

## Alternatives

1. A TLS-style cipher-suite negotiation for every format. Rejected: offline packets cannot negotiate, and each option is a downgrade path.
2. One fixed suite, no agility. Rejected: the post-quantum transition needs room to change.
3. Independent knobs (KEM, combiner, KDF, AEAD chosen separately). Rejected: the combinations multiply and are never all tested.
4. Adopt X-Wing exactly (draft-connolly-cfrg-xwing-kem: ML-KEM-768 with X25519 and a SHA3-256 combiner), which brings its security analysis and test vectors. Not chosen yet: today's combiner is X-Wing-style over ML-KEM-1024 with BLAKE2b (`src/pqc/kem/hybrid_kem.hpp:9-22`) and can reuse neither; adopting X-Wing means ML-KEM-768, the parameter question that ADR-004 leaves to the Phase 3 document. A suite identifier keeps the option open.
5. Chosen: a few complete, versioned suites with identifiers bound into every format.

## Security implications

- Implemented: the KEM type and ciphertext are authenticated by the AEAD, so an existing packet cannot be downgraded in transit; unknown packet versions and flags are rejected (`src/protocol/packet.cpp:305-311`); no runtime PQC-to-classical fallback exists in code, and a build without PQC refuses the PQC types instead of substituting X25519 (`src/pqc/kem/kem_factory.cpp:133-138`).
- Argued, not proven: the hybrid secret depends on both shared secrets by analogy to X-Wing's proof, with BLAKE2b-256 modelled as a random oracle (`hybrid_kem.hpp:5-7`).
- Planned: transcript-bound negotiation for sessions; receiver policies that reject weaker suites.
- Not claimed: FIPS validation, certification, external audit or formal verification of any part of Nocturne-KX.

## Performance implications

The suite fixes the size: a hybrid X25519 + ML-KEM-1024 encapsulation adds 1,601 bytes per packet (`hybrid_kem.hpp:25-26`), far more than X25519 alone. Identifier checks cost nothing measurable.

## Maintenance cost

Each suite multiplies golden vectors and test cases, so suites stay few. A registry of identifiers has to be kept append-only.

## Compatibility implications

Adding a suite is additive. Removing one follows ADR-007: a read-only period and explicit migration. Deleting the unread fallback macro (`src/pqc/pqc_config.hpp:145-153`) changes no runtime behaviour.

## Decision

Owner constraints:
1. No ML-KEM parameter set is preselected; today's ML-KEM-1024 code does not decide the Phase 3 choice.
2. No certification claim: a standardized algorithm does not make the system certified.

Proposed:

3. Suites, not knobs: each format names a small set of complete suites (KEM, combiner version, KDF and AEAD labels) through one-byte identifiers in an append-only registry. Identifiers are never renumbered or reused; unknown ones are rejected.
4. Binding: every algorithm identifier and version is covered by the AEAD associated data and by signatures; KDF labels carry the format or combiner version.
5. No silent downgrade: no runtime fallback from post-quantum to classical (the fallback macro is removed); a receiver can require a minimum suite and decrypt rejects anything weaker.
6. Negotiation exists only in Phase 3 sessions: offered and selected suites enter the authenticated transcript, each side enforces its local minimum, there is no fallback outside the transcript, and the transport `NEGOTIATE` features never drive a security decision.
7. Hybrid combiners are versioned: any change gets a new label and ciphertext version; old versions are rejected or read-only with explicit migration; a new combiner needs known-answer values computed outside the code base and a review gate.
8. Criteria for adopting a parameter set: security target (NIST category), bandwidth (key and ciphertext sizes), computation, platform and token support (liboqs build options, hardware support), protocol limits and interoperability with other hybrids, implementation maturity and available known-answer tests. A new parameter set means a new suite identifier, known-answer tests through Nocturne's wrappers and golden vectors.
9. Dependency pinning: liboqs by version and hash (exists); libsodium pinned in release and container builds (digest-pinned images plus pinned packages, or a hashed source build); workflow actions by SHA (exists); automated update pull requests for actions and container images; a per-release SBOM records exact versions.
10. FIPS position: Nocturne-KX has no FIPS 140-3 mode and claims no validation or certification. ML-KEM and ML-DSA are the FIPS 203 and FIPS 204 algorithms, but liboqs and libsodium are not validated modules, and X25519, XChaCha20-Poly1305, BLAKE2b and Argon2id are not FIPS-approved (`CMakeLists.txt:55-58`). `fips_mode` must not report true unless a caller asserts it explicitly. A real FIPS mode would need a validated module and an approved-only suite; it is out of scope.
11. Unread macros and unimplemented algorithm claims leave `pqc_config.hpp`.

## Consequences

- Choosing a suite is an explicit, reviewable act with vectors, not a build flag.
- Documentation states which suite gives which property; "post-quantum" is never used for the default X25519 suite.

## Validation strategy

- Golden packets for every suite; tests that reject an unknown identifier and detect a changed type byte through the AEAD.
- Known-answer tests: ML-KEM and ML-DSA vectors from NIST ACVP run through Nocturne's wrappers; combiner values computed outside the code base.
- A CI check that the liboqs build contains every algorithm a suite needs, and a configure-time check of minimum dependency versions.
- Phase 3: a transcript downgrade test; changing an offered suite breaks the handshake.

## Revisit criteria

- Standards or guidance on hybrid combiners or parameter sets change (for example a standardized X25519 + ML-KEM-1024 combiner).
- A weakness in a primitive, a parameter set or liboqs.
- A customer FIPS requirement, which needs a validated module and a separate decision.
- The Phase 3 parameter-set decision.
