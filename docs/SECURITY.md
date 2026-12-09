---
title: Security reference
description: Cryptographic assumptions, hardening checklist, and what Nocturne-KX does and does not protect against.
---

# Security reference

For the full adversary model and in-scope/out-of-scope decisions, read the [threat model](./guide/threat-model). This document covers what you need to verify in a deployment.

## Cryptographic assumptions

Nocturne-KX's security rests on these hardness assumptions holding simultaneously:

| Layer | Primitive | Assumption |
|---|---|---|
| Classical KEM | X25519 | CDH in Curve25519 |
| PQ KEM | ML-KEM-1024 (NIST FIPS 203) | Module-LWE |
| KEM combiner | X-Wing-style: BLAKE2b-256 over ss_M, ss_X, ct_X, pk_X and a label (not an SP 800-56C R2 KDF) | Modelling BLAKE2b as a random oracle, X-Wing's argument that the key stays secret while either component holds carries over by analogy, not by a separate proof |
| AEAD | XChaCha20-Poly1305 | Indistinguishable under chosen ciphertext, 256-bit key, 192-bit nonce |
| Classical signatures | Ed25519 (RFC 8032, deterministic) | ECDLP in Edwards25519 |
| PQ signatures | ML-DSA-87 (NIST FIPS 204) | Module-LWE, security level 5 |
| Hash / MAC | BLAKE2b-256 | Collision resistance |
| KDF | Keyed BLAKE2b-256 with a label per purpose | PRF security of keyed BLAKE2b |

Every primitive is a libsodium or liboqs call. The constructions built from them (KEM combiner, packet key schedule and format, replay DB, handshake) are this project's own and have not had an independent review.

## Hardening checklist

**Key material**
- [ ] Secret keys stored at mode 0600, owned by the nocturne service account. `gen-receiver` and `gen-signer` create them owner-only (mode 0600, or an owner-only ACL on Windows); set the same on keys you copy in, and check the owner.
- [ ] The Ed25519 signing key kept on a PKCS#11 token (`hsm://`). It is the only key an HSM can hold: the KEM, PQC, replay MAC and audit keys are files, so protect those files. See [HSM guide](./guide/hsm).
- [ ] FileHSM passphrase given with `--hsm-pass-file` or `NOCTURNE_HSM_PASSPHRASE` (set via `EnvironmentFile`), never with `--hsm-pass` on the command line (it would appear in `ps` output).
- [ ] Audit signing key (`--audit-sign-key`) readable only by the service account. The CLI reads it as a raw file on every run, so it cannot stay offline or in an HSM, and a compromised server exposes it.

**Replay database**
- [ ] Each replay DB has its own MAC key file (`--mac-key`), at mode 0600, in a different directory from the DB file. A DB is bound only to its key: any DB sealed under the same key can replace it.
- [ ] A recovery plan that accounts for rollback: restoring an older DB re-opens the replay window (detected only with `--tpm-counter`), so rotate keys after a restore. See the [operations guide](./OPERATIONS#replay-database).
- [ ] One process at a time per DB. nocturne-kx holds `<db>.lock` while it uses the DB (a second process waits up to 5 seconds, then fails); keep the directory private, since anyone who can open the lock file can stall the DB.

**Audit log**
- [ ] Log copied off the host to append-only or object-locked storage (for example S3 Object Lock). Do not make `<log>.chain` append-only: the CLI rewrites it after every record.
- [ ] `audit-verify` run nightly via cron; alert on non-zero exit. It cannot see records cut from the end of the log.
- [ ] `ReplayDetected` and `AeadAuthFailed` collected from stderr (exit 2) by your wrapper: the audit log does not record them, and the CLI forwards nothing to a SIEM.

**Process isolation**
- [ ] `NoNewPrivileges=true`, `PrivateTmp=true`, `ProtectSystem=strict` in the systemd unit.

**Network**
- [ ] `tls-send` never run with `--insecure-skip-verify` outside tests. Pass `--ca` to trust only your own CA instead of the system trust store, and `--sni` when the certificate name differs from `--host`. TLS 1.3 is the only version either side offers.
- [ ] mTLS (`--require-client-cert`) for service-to-service communication.
- [ ] `tls-recv` given an explicit `--bind` and kept behind a firewall: it runs until one packet arrives and skips clients that fail or stall, but it is not built to face untrusted networks.

## What Nocturne-KX does not protect against

- **Endpoint compromise.** If the process's memory is readable by an attacker, session keys are exposed. Secure enclaves (SGX, TrustZone) are out of scope.
- **Compromise of a receiver's long-term key.** Packets have no forward secrecy: whoever obtains a receiver's secret key can decrypt every packet ever sent to it. `encrypt` refuses `--ratchet`: its second ephemeral DH used the same long-term key, so it never changed this (NKX-AUD-007); `decrypt` still reads packets made with it. The Double Ratchet in `src/double_ratchet.hpp` is designed for forward secrecy, but nothing keys it from an authenticated handshake and it has not been reviewed: forward secrecy is a Phase 3 design goal, not an established property. Packets do not use it.
- **Double Ratchet session state left on disk by earlier versions.** Session persistence is disabled (fail closed) until sealed storage lands (NKX-AUD-010). `RatchetSessionManager` used to write each session, ratchet private key, root and chain keys and skipped message keys included, to `<id>.dr` in plaintext with default permissions, also from its destructor, and to load such files back without an integrity check, so whoever could read a file had the session's keys and whoever could replace it could substitute their own. Sessions now stay in memory: a storage path is refused, nothing is written, and plaintext session files are refused, never read as state, changed or deleted. The files that earlier versions wrote keep their key material until you remove them: `<id>.dr`, and any `<id>.dr.tmp` that an interrupted save left behind, which is refused as corrupt when torn and as plaintext when complete; remove such a `<id>.dr.tmp` either way, and treat those sessions as exposed and re-establish them. An opt-in migration to sealed storage is planned. `RatchetSessionManager::inspect_session_file()` follows no link at the file's own path but follows links in the directories above it: on Windows, whoever may write an empty session directory can turn it into a junction without any privilege and so lead the path elsewhere (with an object-manager link even to a named pipe or a UNC path; not tested), and a named-pipe path is opened, its server learning the process id though no token that identifies the user.
- **Network metadata.** Packet sizes and timing are observable. Traffic analysis is not addressed.
- **Denial of service.** The library does not rate-limit. Callers must enforce limits at the transport or service layer, per connection or per authenticated peer. `MAX_PACKET_SIZE` bounds the work done for a single packet.
- **Compromised HSM PIN.** If an attacker obtains the HSM PIN and physical/network access to the token, they can sign arbitrary messages. Nothing in Nocturne-KX limits this: the CLI has no rotation command, and the two approvals `KeyRotationManager` collects are unauthenticated names that the requester can supply itself, not two-person control (NKX-AUD-022).
- **Quantum breaks on classical components.** In hybrid mode, breaking ML-KEM-1024 alone does not recover the combined secret, but the classical X25519 component is not quantum-safe. Pure `--kem mlkem` mode removes the classical dependency at the cost of interoperability with non-PQC peers.

## Reporting vulnerabilities

Email **serdarogluibrahim@gmail.com** with a description and reproduction steps. Do not open a public GitHub issue. You will receive a response within 72 hours. Credit will be given in CHANGELOG.md upon fix.
