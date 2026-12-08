---
title: "ADR-005: Library boundaries"
description: "A reusable C++ core library with the CLI as its consumer; rules for library code and a future C ABI; no stability promise yet."
---

# ADR-005: Library boundaries

- Status: Proposed (the direction comes from the owner; the concrete boundary needs owner sign-off)
- Date: 2026-12-08

## Context

The owner wants Nocturne-KX to become a small, auditable, reusable C++ core with one trusted implementation of the cryptography, so that a future C ABI and Python, Java or Node.js bindings never reimplement it. Nothing of that future is built now, but today's choices must not block it. The owner's target: CLI as a consumer, explicit public API, private implementation, a stable error model, clear ownership, explicit initialization and shutdown, and no process termination, mandatory console, hidden global state, mandatory network access or unneeded filesystem assumptions inside the library. Steps are small and behaviour-preserving; no API freeze, ABI promise or package publishing. Internal finding NKX-AUD-029 is open.

## Problem

There is no library to consume (`CMakeLists.txt` has no `add_library`). Library-side code has CLI habits (process globals, environment variables, console output, signal changes; evidence below), and part of the protocol logic lives in `main()` (`nocturne-kx.cpp:582-607`, `:789-793`), so every future consumer would have to copy it.

## Current implementation

- No `add_library` exists. The core source list includes the CLI translation unit (`CMakeLists.txt:273-289`), and `src/protocol/messaging.cpp` alone appears in five target source lists (`CMakeLists.txt:281`, `:367`, `:561`, `:731`; `tests/fuzz/fuzz_targets.cmake:84`). Tests and the fuzzer compile the whole CLI (`tests/test_main.cpp:17`, `tests/fuzzer_main.cpp:14`).
- Errors: `Result<T> = std::expected<T, Error>` (`src/core/result.hpp:56`) with a `uint16_t` `ErrorCode` (`src/core/error.hpp:44`) and a string message (`:204-206`). Yet `check_sodium` throws (`src/core/types.hpp:120-122`), and the CLI turns `Result` errors back into exceptions that end in exit code 2 (`nocturne-kx.cpp:182`, `:1353-1355`).
- Hidden global state: the audit singleton (`src/security/inline/audit_logger.cpp:23-24`) that ReplayDB writes to (`src/security/inline/replay_db.cpp:611`) and that drops events when nobody initialized it (`audit_logger.cpp:26-30`); an allocator that is never destroyed and whose first caller's configuration wins (`src/security/inline/memory_protection.cpp:30-42`); a mutable `pqc::Config` singleton (`src/pqc/pqc_config.hpp:216`).
- Process-level side effects: `std::abort()` on a foreign free (`memory_protection.cpp:56`); `signal(SIGPIPE, SIG_IGN)` (`src/tcp_tls_transport.hpp:294`); environment reads (`src/hsm/inline/secure_storage.hpp:99`; `src/hsm/inline/pkcs11_adapter.hpp:60`, `:67`, `:77`); `std::cerr` output (`src/pqc/kem/hybrid_kem.hpp:188`, `:255`).
- Build configuration leaks into headers: `pqc_config.hpp:32-34` defines `NOCTURNE_ENABLE_PQC` to 1 when the build did not.
- The core API takes a global-namespace `HSMInterface` (`src/hsm/inline/hsm_interface.hpp:39`; `src/protocol/messaging.hpp:80`), whose name also exists as `nocturne::hsm::HSMInterface`.
- Library logic in `main()`: KEM routing by peeking at the flags byte (`nocturne-kx.cpp:789-793`) and signer-URI parsing (`:582-607`).
- `install()` ships the `src/pqc` headers (`CMakeLists.txt:782-789`), which include core headers that are not installed (`src/pqc/kem/hybrid_kem.hpp:40-41`).
- STL types sit in every signature, for example `Bytes = std::vector<std::uint8_t>` (`src/core/byte_span.hpp:47`).

## Alternatives

1. Keep compiling sources into each target. Rejected: no reusable unit, and every consumer re-implements CLI logic.
2. A shared library with a stable ABI now. Rejected: a promise the code cannot keep yet.
3. Move everything to `include/` and `src/` in one change. Rejected: high risk; the owner asked for small, behaviour-preserving steps.
4. Chosen: a static core target first, then incremental clean-up behind it.

## Security implications

- Moving the sender policy and decrypt routing into the core makes the secure default (ADR-004) apply to every consumer, not only the CLI.
- Injected audit sinks replace the singleton, so library users can no longer lose security events silently.
- A library that aborts, ignores signals or reads the environment changes the host process's security posture without its knowledge.
- None of the rules below is implemented yet; each step gets a mechanical check (Validation strategy).

## Performance implications

A static archive changes no runtime behaviour. Build time drops because each source is compiled once instead of once per target list (five for `messaging.cpp`, see above).

## Maintenance cost

One source list instead of five. The duplicate types can then be removed one at a time: two `HSMInterface` (`src/hsm/inline/hsm_interface.hpp:39`, `src/hsm/hsm_interface.hpp:114`), two `FileHSM` (`src/hsm/inline/file_hsm.hpp:53`, `src/hsm/file_hsm.hpp:41`) and two `PKCS11HSM` (`src/hsm/inline/pkcs11_adapter.hpp:52`, `src/hsm/pkcs11_hsm.hpp:300`). The fuzz build must instrument the library, or fuzzing goes blind inside it.

## Compatibility implications

No external consumer exists, and the installed headers do not compile today (`src/pqc/kem/hybrid_kem.hpp:40-41`). Include paths change for in-tree code only. The CLI's behaviour and exit codes stay the same until ADR-004's decrypt change.

## Decision

Proposed:
1. A CMake static library `nocturne_core` (alias `nocturne::core`) built from the existing core, protocol, PQC, ReplayDB, audit and memory-protection sources, without `nocturne-kx.cpp`. The CLI, the tests and the fuzzers link it; fuzz builds compile it with the fuzzer and sanitizer instrumentation.
2. The CLI is a consumer. Argument parsing, environment variables, prompts, console output, signer URIs and exit codes live in the CLI; decrypt routing and the sender policy move into the core (ADR-004).
3. Public headers move to `include/nocturne/` (candidates: result, error, byte span and secret types; the messaging API; key generation; KEM and signature interfaces and factories; a `Signer` interface; a replay store interface; a generated configuration header). Everything else stays private in `src/`. PKCS#11, TLS and experimental code become separate optional targets once a second consumer needs them.
4. Error model: public functions return `Result<T>` or `Status` with a stable `ErrorCode`; no exception crosses the public API (internal exceptions are caught at the boundary and mapped); error messages never carry secrets; one CLI table maps `ErrorCode` to exit codes.
5. Library rules: no `exit`, `abort` or `terminate`, except a documented fail-stop on detected heap corruption as libsodium does; no console I/O; no mandatory network; no environment reads; no process-wide signal changes; no hidden global state (audit sink, allocator settings and policies are passed in); an explicit `init()`; files only at paths or through handles the caller supplies.
6. Rules a future C ABI must follow: opaque handles; explicit ownership; explicit buffer lengths; caller-provided output buffers or library-owned buffers with an explicit free function; defined allocation boundaries; stable integer error codes; no C++ exception and no STL type crosses the boundary; documented thread safety per handle; secrets go only into caller buffers or into library memory wiped on free, never into memory a language runtime manages.
7. No API or ABI stability promise (ADR-007), no installed headers until an example consumer builds in CI, and no package publishing.
8. Module categories (proposed). They decide what is gated, kept, rebuilt or deleted; deleting a strategic module still needs the owner.

| Module | Category | Note |
|---|---|---|
| `src/core`, `src/protocol`, PQC KEM and signature wrappers, ReplayDB | CORE | ReplayDB store binding is open (NKX-AUD-004) |
| `src/pqc/pqc_config.hpp` | REQUIRES_REDESIGN | forced PQC macro, mutable global configuration |
| Inline audit logger (`src/security/inline/audit_logger.*`) | REQUIRES_REDESIGN | production logger today; base of the audit module (ADR-002) |
| `security::AuditLogger`, `KeyRotationManager` | REQUIRES_REDESIGN | strategic; ADR-002, ADR-001 |
| Inline `::HSMInterface`, NCHSM2 `FileHSM`, PKCS#11 adapter (`src/hsm/inline/`) | REQUIRES_REDESIGN | global-namespace interface in the core API; environment reads |
| `nocturne::hsm::HSMInterface`, `nocturne::hsm::PKCS11HSM` | OPTIONAL | backend for `hsm://`; unused interface members are DEAD_CODE |
| `nocturne::hsm::FileHSM` (raw keys on disk) | EXPERIMENTAL | development and test backend only |
| `SIEMConnector`, dual-control approvals | EXPERIMENTAL | ADR-003, ADR-001 |
| Handshake v2, `DoubleRatchet`, `RatchetSessionManager` | EXPERIMENTAL | Phase 3 inputs (ADR-004) |
| `TrustStore` (`src/handshake.hpp`) | REQUIRES_REDESIGN | no consumer yet; Phase 3 needs one; known persistence defects |
| Transport, TLS transport, `memory_protection` | OPTIONAL | |
| `--ratchet` / `use_ratchet`, the `audit-log` subcommand | DEPRECATED | ADR-004, NKX-AUD-019 |
| MockHSM suite, toy protocol integration test | DEPRECATED | not evidence about production code (NKX-AUD-032) |
| `RatchetProtocol`, `RatchetSessionMeta`, `create_kem()`, test files that are never built | DEAD_CODE | revive or delete in P2.7-01 |
| CLI `nocturne-kx.cpp` | REQUIRES_REDESIGN | decrypt routing and the sender policy move into the core |

## Consequences

- The tests stop including the CLI and exercise the same library the CLI ships.
- Hidden globals become constructor parameters; some call sites get longer.
- The broken header install is removed rather than shipped.

## Validation strategy

- Every step keeps the same `ctest -N` count, the same `tests/e2e/cli_e2e.sh` results and the same CI target names.
- Fuzz coverage before and after linking the archive is comparable (`-print_final_stats`).
- A CI check lists the archive's undefined symbols (`nm -u`) and fails on `exit`, `abort`, `getenv`, `signal` or the standard streams outside an allow-list.
- An example consumer (`add_subdirectory`) builds and runs in CI before any header is installed; builds with `ENABLE_PQC=OFF` and `ENABLE_TLS_TRANSPORT=OFF` run in CI.

## Revisit criteria

- A second consumer (C ABI shim, binding or external application) exists: decide on a shared library, symbol visibility and an installed, exported package.
- Planning for 1.0: API freeze and ABI policy (ADR-007).
