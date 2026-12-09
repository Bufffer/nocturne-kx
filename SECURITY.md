# Security Policy

## Supported Versions

| Version | Support Status | Security Updates |
|---------|----------------|------------------|
| 4.0.x   | ✅ Active      | Yes              |
| < 4.0   | ❌ Deprecated  | No               |

## Security Features

Nocturne-KX is a research prototype without an independent security
audit. What it implements, and where it stops:

### Post-Quantum Cryptography
- **ML-KEM-1024** (NIST FIPS 203, via liboqs) - Quantum-resistant key encapsulation
- **Hybrid KEM** - X25519 + ML-KEM-1024 for defense-in-depth (`--kem hybrid`;
  the CLI default, `--kem x25519`, is not post-quantum)
- **ML-DSA-87** (NIST FIPS 204, via liboqs) signatures, alone or with Ed25519
- The liboqs implementations are not FIPS-validated, and there is no FIPS mode

### Side-Channel Protection
- Timing safety rests on the constant-time primitives in libsodium and
  liboqs; secret comparisons use `sodium_memcmp`
- No random timing delays, cache flushes or memory fences: they did not
  defend against timing, cache or speculative-execution attacks and were
  removed (NKX-AUD-018)

### Key Management
- PKCS#11 HSM support for the Ed25519 signing key only (tested with SoftHSM2
  only); KEM, PQC, replay MAC and audit keys are files
- Key zeroization with `sodium_memzero()`, though not every copy is wiped
  (NKX-AUD-017)
- A fixed pool of two PKCS#11 sessions per HSM instance
- The CLI audit log records only replay-DB rollback and counter-file
  failures, not operations (NKX-AUD-020)

### Protocol Security
- No forward secrecy for packets: every packet is encrypted to the receiver's
  long-term key, so whoever obtains that key can decrypt every recorded
  packet. `encrypt` refuses `--ratchet`, whose extra DH used that same key
  and so never changed this (NKX-AUD-007); `decrypt` still reads packets
  made with it.
- The Double Ratchet in `src/double_ratchet.hpp` implements the Double
  Ratchet algorithm, which is designed for forward secrecy. Here that is a
  design goal, not an established property: nothing keys it from an
  authenticated handshake (`dr-demo` uses an unauthenticated exchange),
  there are no conformance vectors, and it has not been reviewed. Packets
  do not use it. An authenticated session is planned for Phase 3.
- Double Ratchet session persistence is disabled (fail closed) until
  sealed storage lands (NKX-AUD-010). `RatchetSessionManager` used to
  write each session, including its ratchet private key, root and chain
  keys and skipped message keys, to `<id>.dr` in plaintext with default
  permissions, also from its destructor, and to load such files back
  without an integrity check: whoever could read a file had the session's
  keys, and whoever could replace it could substitute keys of their own.
  Sessions now stay in memory. A storage path is refused, nothing is
  written, and plaintext session files are refused, never read as state,
  changed or deleted. An opt-in migration to sealed storage is planned;
  until then, re-establish those sessions. Files left by earlier versions
  still hold key material until you remove them: `<id>.dr`, and any
  `<id>.dr.tmp` that an interrupted save left behind, which is refused as
  corrupt when torn and as plaintext when complete; remove such a
  `<id>.dr.tmp` either way. `RatchetSessionManager::inspect_session_file()`
  follows no link at the file's own path, but it follows links in the
  directories above it: on Windows, whoever may write an empty session
  directory can turn it into a junction, without any privilege, and lead
  the path elsewhere, and a named-pipe path is opened (its server learns
  the process id, though no token that identifies the user).
- Opt-in replay protection (`--replay-db`): per-signer monotonic counters in
  an encrypted on-disk DB; needs a pinned signer. Restoring an older DB copy
  is detected only with `--tpm-counter`, a plain counter file (not a TPM)
- Authenticated encryption with XChaCha20-Poly1305
- No built-in rate limiting: enforce DoS limits at the transport or service layer

## Reporting a Vulnerability

**Please DO NOT open public GitHub issues for security vulnerabilities.**

### How to Report

Send vulnerability reports to: **serdarogluibrahim@gmail.com**

Include:
- Description of the vulnerability
- Steps to reproduce
- Potential impact assessment
- Proof-of-concept (if available)

### Response Timeline

- **Initial Response**: Within 48 hours
- **Severity Assessment**: Within 7 days
- **Fix Development**: Based on severity (Critical: 14 days, High: 30 days)
- **Disclosure**: Coordinated disclosure after fix is available

### Severity Classification

- **Critical**: Remote code execution, authentication bypass
- **High**: Cryptographic weaknesses, key compromise
- **Medium**: DoS vulnerabilities, information disclosure
- **Low**: Non-exploitable bugs, documentation issues

## Security Audit Status

No independent security audit has been done. The `NKX-AUD-###` references
in this repository are findings of the project's own review.

What CI (GitHub Actions) runs on pushes and pull requests to `main`:
- ✅ The test suite on Linux and natively on Windows (MSYS2), and again under
  AddressSanitizer (with LeakSanitizer), UndefinedBehaviorSanitizer and
  ThreadSanitizer on Linux
- ✅ Two minutes of libFuzzer on the packet parser
- ✅ cppcheck (a finding fails the run); clang-tidy and CodeQL (reported)
- ✅ Dependency and container scans: Grype fails the run on a high or critical
  finding and Dockle on a FATAL one; Trivy only reports. A FOSSA analysis
  runs, and can fail the run, only when a FOSSA API key is configured
- ❌ No Valgrind runs and no coverage measurement

## Security Best Practices

### For Users

1. **Keep Dependencies Updated**
   - Use latest libsodium (≥1.0.18)
   - Use latest liboqs (≥0.16.0; the build refuses anything older than 0.12.0)

2. **HSM Configuration**
   - Keep the Ed25519 signing key on a hardware token (the only key an HSM
     can hold)
   - Nocturne-KX has no FIPS mode. If you need FIPS 140-3, run the HSM in its
     FIPS mode with the vendor's tools; only the Ed25519 signing key can live
     in an HSM
   - Regularly rotate HSM keys

3. **Deployment**
   - Enable all compiler security flags
   - Run with minimal privileges
   - Use SELinux/AppArmor policies

### For Developers

Current practice, as it is (`AI_USAGE.md` describes how AI tools are
used in this project):

1. **Code Review**
   - AI agents (Claude Code) write most changes under the maintainer's
     direction, and AI review agents check them; the maintainer decides
     and merges. No independent human review is on record, and no rule
     requires one.
   - Static analysis runs in CI: the cppcheck step in `cmake.yml` fails
     the run on a finding; clang-tidy and CodeQL only report
   - Run the fuzzer on new parsing code

2. **Testing**
   - Test coverage is not measured
   - CI runs the tests under AddressSanitizer, UndefinedBehaviorSanitizer
     and ThreadSanitizer
   - The PKCS#11 code is tested against SoftHSM2 only; no hardware token
     or other vendor is tested

3. **Dependencies**
   - Pin dependency versions
   - Monitor security advisories
   - Audit new dependencies

## Known Limitations

- **Quantum Computing**: Only `--kem hybrid` / `--kem mlkem` and ML-DSA-87
  signatures resist known quantum attacks (Shor). The default `--kem x25519`
  and Ed25519-only signatures do not.
- **Side-Channels**: No protection beyond the constant-time code in libsodium
  and liboqs (see above); physical attacks are out of scope
- **HSM Dependency**: Security level depends on HSM implementation quality
- **No forward secrecy for packets** (see Protocol Security)

## Cryptographic Algorithms

### Algorithms Used

| Purpose | Algorithm | Key Size | Reference |
|---------|-----------|----------|-----------|
| KEM | ML-KEM-1024 | NIST category 5 | NIST FIPS 203 (liboqs) |
| KEM | X25519 | 256-bit | RFC 7748 |
| AEAD | XChaCha20-Poly1305 | 256-bit | draft-irtf-cfrg-xchacha (libsodium) |
| Hash / KDF | BLAKE2b, 256-bit output (keyed for most KDFs; the X-Wing-style hybrid KEM combiner is unkeyed) | 256-bit | RFC 7693 |
| Signature | Ed25519 | 256-bit | RFC 8032 |
| Signature | ML-DSA-87 | NIST category 5 | NIST FIPS 204 (liboqs) |

None of these implementations is FIPS-validated.

### Not Post-Quantum

- ⚠ Pure X25519 (`--kem x25519`) is not post-quantum, yet it is the CLI
  default: pass `--kem hybrid`.

## Standards

- **NIST FIPS 203 / FIPS 204** - ML-KEM and ML-DSA as implemented by liboqs
  (no CAVP/CMVP validation)
- **PKCS#11 v2.40** - function list used for the HSM interface; Ed25519 signing
  uses `CKM_EDDSA` from PKCS#11 v3.0
- Random numbers come from libsodium's `randombytes_buf`, which uses the
  operating system's CSPRNG; no NIST SP 800-90A claim is made

## Security Contacts

- **Security Issues**: serdarogluibrahim@gmail.com
- **General Inquiries**: serdarogluibrahim@gmail.com

## Acknowledgments

We appreciate responsible disclosure and will acknowledge security researchers who report valid vulnerabilities.

---

Last Updated: 2026-12-08
