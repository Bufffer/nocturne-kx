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
| KEM combiner | Keyed BLAKE2b-256 over both shared secrets (project-specific, not SP 800-56C) | Keyed BLAKE2b is a PRF: the combined secret stays secret while either input does. It does not bind the KEM ciphertexts or public keys (NKX-AUD-008); packets bind the ciphertext through the AEAD associated data |
| AEAD | XChaCha20-Poly1305 | Indistinguishable under chosen ciphertext, 256-bit key, 192-bit nonce |
| Classical signatures | Ed25519 (RFC 8032, deterministic) | ECDLP in Edwards25519 |
| PQ signatures | ML-DSA-87 (NIST FIPS 204) | Module-LWE, security level 5 |
| Hash / MAC | BLAKE2b-256 | Collision resistance |
| KDF | Keyed BLAKE2b-256 with a label per purpose | PRF security of keyed BLAKE2b |

Every primitive is a libsodium or liboqs call. The constructions built from them (KEM combiner, packet key schedule and format, replay DB, handshake) are this project's own and have not had an independent review.

## Production hardening checklist

**Key material**
- [ ] Secret keys stored at mode 0600, owned by the nocturne service account.
- [ ] The Ed25519 signing key kept on a PKCS#11 token (`hsm://`). It is the only key an HSM can hold: the KEM, PQC, replay MAC and audit keys are files, so protect those files. See [HSM guide](./guide/hsm).
- [ ] FileHSM passphrase given with `--hsm-pass-file` or `NOCTURNE_HSM_PASSPHRASE` (set via `EnvironmentFile`), never with `--hsm-pass` on the command line (it would appear in `ps` output).
- [ ] Audit signing key kept offline or in a separate HSM slot; only the verifier's public key lives on the server.

**Replay database**
- [ ] `replay.db.macsk` at mode 0600, separate directory from the DB file.
- [ ] DB backed up daily; recovery procedure tested.
- [ ] Single-writer enforced: no two processes share the same DB path.

**Audit log**
- [ ] Append-only filesystem mount or S3 Object Lock for `/var/log/nocturne/`.
- [ ] `audit-verify` run nightly via cron; alert on non-zero exit.
- [ ] SIEM forwarding enabled for `ReplayDetected` and `AeadAuthFailed` events.

**Process isolation**
- [ ] `NoNewPrivileges=true`, `PrivateTmp=true`, `ProtectSystem=strict` in the systemd unit.

**Network**
- [ ] `tls-send` always run with `--ca` and `--sni`: without `--ca` the server is not verified, and without `--sni` any certificate that CA issued is accepted (NKX-AUD-012). TLS 1.3 is the only version either side offers.
- [ ] mTLS (`--require-client-cert`) for service-to-service communication.
- [ ] `tls-recv` kept off untrusted networks and given an explicit `--bind`: it serves one connection, a failed handshake ends it, and it has no I/O timeouts (NKX-AUD-011).

## What Nocturne-KX does not protect against

- **Endpoint compromise.** If the process's memory is readable by an attacker, session keys are exposed. Secure enclaves (SGX, TrustZone) are out of scope.
- **Compromise of a receiver's long-term key.** Packets have no forward secrecy: whoever obtains a receiver's secret key can decrypt every packet ever sent to it. `--ratchet` adds a second ephemeral DH, but with the same long-term key, so it changes nothing (NKX-AUD-007). The Double Ratchet in `src/double_ratchet.hpp` has forward secrecy but is not used by packets.
- **Network metadata.** Packet sizes and timing are observable. Traffic analysis is not addressed.
- **Denial of service.** The library does not rate-limit. Callers must enforce limits at the transport or service layer, per connection or per authenticated peer. `MAX_PACKET_SIZE` bounds the work done for a single packet.
- **Compromised HSM PIN.** If an attacker obtains the HSM PIN and physical/network access to the token, they can sign arbitrary messages. Nothing in Nocturne-KX limits this: the CLI has no rotation command, and the two approvals `KeyRotationManager` collects are unauthenticated names that the requester can supply itself, not two-person control (NKX-AUD-022).
- **Quantum breaks on classical components.** In hybrid mode, breaking ML-KEM-1024 alone does not recover the combined secret, but the classical X25519 component is not quantum-safe. Pure `--kem mlkem` mode removes the classical dependency at the cost of interoperability with non-PQC peers.

## Reporting vulnerabilities

Email **serdarogluibrahim@gmail.com** with a description and reproduction steps. Do not open a public GitHub issue. You will receive a response within 72 hours. Credit will be given in CHANGELOG.md upon fix.
