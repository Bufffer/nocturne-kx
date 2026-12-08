## Nocturne-KX v1.0.0-alpha

First tagged release of Nocturne-KX, a C++23 hybrid post-quantum cryptographic toolkit built on libsodium and liboqs.

> **This is an alpha release. No independent security audit has been conducted. Do not deploy in production without a formal security review.**

### What's included

- **Hybrid PQC KEM** — X25519 + ML-KEM-1024 (NIST FIPS 203), the two secrets combined with keyed BLAKE2b (a project-specific combiner, not SP 800-56C). Also supports classical-only and pure ML-KEM modes.
- **Hybrid PQC signatures** — Ed25519 + ML-DSA-87 (NIST FIPS 204). Both halves must verify.
- **Replay protection (opt-in)** — per-signer monotonic counters in an AEAD-encrypted on-disk DB, written via temp file + `rename(2)` (no fsync). Needs a pinned signer; rollback detection needs the `--tpm-counter` file, which is a plain file, not a TPM.
- **PKCS#11 HSM signing** — the Ed25519 signing key can stay on a token (`CKM_EDDSA` through the v2.40 `CK_FUNCTION_LIST`); KEM and PQC keys are files. Tested against SoftHSM2 in CI; written for any module with `CKM_EDDSA`, but no other token has been tried.
- **BLAKE2b hash-chained audit log** — optional per-record Ed25519 signatures, a mirror directory (owner-write bit cleared; not WORM), `audit-verify` CLI command. The CLI records only replay-DB rollback events and an optional anchor, and verification misses records cut from the end.
- **TLS 1.3 transport** — `tls-send` / `tls-recv` CLI subcommands, optional mTLS, SNI. `tls-send` verifies the server only with `--ca`, and the host name only with `--sni`; `tls-recv` serves one connection and has no timeouts.
- **SIGMA handshake + Double Ratchet** — library code with `hs-demo` / `dr-demo`; not wired to packets. Packets have no forward secrecy, with or without `--ratchet`.
- **Complete documentation site** — [bufffer.github.io/nocturne-kx](https://bufffer.github.io/nocturne-kx/)

### Linux binary

The attached `nocturne-kx-linux-x86_64` is built on Ubuntu 24.04 with `-DENABLE_HARDENING=ON -DENABLE_LTO=ON`. Runtime dependencies: `libsodium`, `libssl`, `libcrypto`. liboqs is statically linked via FetchContent.

Verify the download:
```bash
sha256sum -c nocturne-kx-linux-x86_64.sha256
```

Smoke test:
```bash
chmod +x nocturne-kx-linux-x86_64
./nocturne-kx-linux-x86_64 self-test
```

### Build from source

See the [Quickstart guide](https://bufffer.github.io/nocturne-kx/guide/quickstart) for full instructions.

```bash
git clone https://github.com/Bufffer/nocturne-kx.git
cd nocturne-kx
cmake -B build -DCMAKE_BUILD_TYPE=Release -DENABLE_PQC=ON -DENABLE_TLS_TRANSPORT=ON
cmake --build build -j
./build/nocturne-kx self-test
```

### Security notice

This software has **not undergone independent security audit or penetration testing**. It is provided for research, evaluation, and prototyping. Every primitive is a libsodium or liboqs call; the constructions that combine them (KEM combiner, packet format, replay DB, handshake) are this project's own and have not been reviewed independently.

To report a vulnerability: **serdarogluibrahim@gmail.com**. Do not open a public issue.

### What's next (v1.1)

- SIEM HTTP transports (Splunk HEC, Elasticsearch, Kafka)
- Independent security audit
- macOS and Windows pre-built binaries

---

Full changelog: [CHANGELOG.md](https://github.com/Bufffer/nocturne-kx/blob/main/CHANGELOG.md)
Documentation: [bufffer.github.io/nocturne-kx](https://bufffer.github.io/nocturne-kx/)
Author: Halil Ibrahim Serdaroglu
