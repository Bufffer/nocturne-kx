---
title: CLI reference
description: Every Nocturne-KX subcommand, flag, and exit code. Stable across the 4.x line.
---

# CLI reference

`nocturne-kx` is a single static binary. Every subcommand is
hand-written; there's no plugin loader, no dynamic dispatch, no
runtime configuration file. All state lives in the flags.

## Synopsis

```
nocturne-kx <subcommand> [<args>...] [<global-options>...]
```

Global options can appear anywhere on the line; they're filtered out
in a prescan before subcommand dispatch.

## Subcommands

| Subcommand          | Purpose                                                              |
|---------------------|----------------------------------------------------------------------|
| [`gen-receiver`](./gen-receiver) | Generate a receiver KEM keypair.                          |
| [`gen-signer`](./gen-signer)     | Generate a signer keypair (Ed25519 / hybrid / ML-DSA-87).|
| [`encrypt`](./encrypt)           | Encrypt a file into a Nocturne packet.                   |
| [`decrypt`](./decrypt)           | Decrypt a Nocturne packet back to plaintext.             |
| [`tls-send` / `tls-recv`](./tls) | Carry one packet over TLS 1.3.                            |
| [`audit-verify`](./audit-verify) | Verify the BLAKE2b chain of an audit log.                |
| `self-test`         | Run libsodium + KEM + signer sanity checks.                          |
| `security-check`    | Inspect file permissions, env vars, entropy.                          |
| `audit-log`         | Print the audit log header + last N records.                         |
| `replay-db-init`    | Create an empty replay DB (required once before `--replay-db`).     |
| `memory-stats`      | Print secure-memory allocator statistics.                            |
| `hs-demo`           | SIGMA handshake demo over `MemoryTransport`.                          |
| `dr-demo`           | Double-ratchet encrypt/decrypt over `MemoryTransport`.               |

## Global options

| Flag                       | Effect                                                  |
|----------------------------|---------------------------------------------------------|
| `--audit-log &lt;path&gt;`       | Append to this hash-chained JSONL log. Only replay-DB rollback / counter-file failures and the anchor record are logged, not encrypt or decrypt. Give the path a directory part (`./audit.jsonl`): a bare file name is silently not written. See the [audit guide](../guide/audit). |
| `--audit-sign-key &lt;path&gt;`  | Raw 64-byte Ed25519 SK file used to sign each audit record. Any other size, or a missing file, is ignored and the log stays unsigned. |
| `--audit-anchor &lt;path&gt;`    | Logs the file's bytes (e.g. a TSA token) once per run as an `ANCHOR` record. |
| `--audit-worm-dir &lt;dir&gt;`   | Also writes each record to `&lt;dir&gt;/&lt;ts&gt;-&lt;hash prefix&gt;.json` and clears the owner-write bit. Not write-once: the owner can undo it. |
| `--tpm-counter &lt;path&gt;`     | Plain file holding an 8-byte copy of the replay DB version, for rollback detection. Not a TPM: whoever can replace the DB can usually replace this file too. A DB written with it is bound to it. See [replay protection](../guide/replay). |
| `--hsm-pass-file &lt;file&gt;`   | Passphrase for `NCHSM2`-encrypted FileHSM secret keys: the first line of the file; `-` reads stdin. |
| `--hsm-pass &lt;string&gt;`      | Deprecated. The same passphrase from argv, which other local users can read; prints a warning. |

The prescan also routes `--audit-worm-dir` into its own option slot
(P6.6 bug fix); prior versions silently aliased it onto `--audit-anchor`.

The FileHSM passphrase is handed to FileHSM in-process and never placed
in the environment. Without `--hsm-pass-file` or `--hsm-pass`, FileHSM
reads `NOCTURNE_HSM_PASSPHRASE`.

## Input limits

A file larger than its use allows is refused before it is read into
memory: plaintext up to 1 048 560 bytes (1 MiB minus the 16-byte tag, the
most a packet can carry), packet files up to 2 MiB, key files up to 8 KiB,
passphrase files up to 4 KiB.

## Exit codes

| Code | Meaning                                                       |
|------|---------------------------------------------------------------|
| 0    | Success.                                                      |
| 1    | Usage error (bad flag, missing file).                          |
| 2    | Typed cryptographic / policy failure (auth fail, replay, etc.).|

The "replay" string in `stderr` is grep-stable for CI assertions. The
`[pqc]` and `[hsm]` CI suites both rely on it.

## Environment variables

| Variable                | Purpose |
|-------------------------|---------|
| `PKCS11_LIB`            | Path to the PKCS#11 provider shared library.            |
| `SOFTHSM2_CONF`         | SoftHSM2's config file (when using SoftHSM as provider).|
| `NOCTURNE_HSM_PIN`      | PIN for the PKCS#11 token.                              |
| `NOCTURNE_HSM_FIPS`     | `1` sets a label that `get_status()` reports. Nothing is enforced: no slot is refused. |
| `NOCTURNE_HSM_PASSPHRASE` | Passphrase for `NCHSM2` FileHSM secret keys.          |

## Error code reference

These are the typed `ErrorCode` values from `src/core/error.hpp`. The integer values are stable across the 4.x line and used by SIEM connectors.

| Code | Name | Meaning |
|------|------|---------|
| 1 | `Unknown` | Unclassified error. |
| 2 | `AeadEncryptFailed` | XChaCha20-Poly1305 encryption failed (libsodium returned non-zero). |
| 3 | `AeadAuthFailed` | Poly1305 tag mismatch on decrypt: tampered ciphertext or wrong key. |
| 4 | `KemEncapFailed` | KEM encapsulation failed. |
| 5 | `KemDecapFailed` | KEM decapsulation failed: wrong secret key or corrupted ciphertext. |
| 6 | `SignFailed` | Signing operation failed. |
| 7 | `SignatureVerifyFailed` | Signature verification failed: wrong signer key or tampered packet head. |
| 8 | `ReplayDetected` | Replay database rejected the packet counter. |
| 9 | `PacketFieldOversized` | A wire field exceeded its maximum size cap. |
| 10 | `PacketVersionMismatch` | Packet `ver` byte does not match supported version. |
| 11 | `KemTypeUnknown` | Unknown or unsupported KEM type byte in packet flags. |
| 12 | `HsmError` | HSM operation failed (see stderr for PKCS#11 error detail). |
| 13 | `IoError` | File read/write failed. |
| 14 | `KeyDerivationFailed` | HKDF failed. |

## Quick troubleshooting

| Symptom | Likely cause | Fix |
|---------|-------------|-----|
| `AeadAuthFailed` | Wrong `--rx-sk` or packet tampered | Verify key pair matches; check packet integrity |
| `ReplayDetected` | Packet already processed | Expected on replay; if unexpected, check sender retry logic |
| `SignatureVerifyFailed` | Wrong `--expect-pqc-signer` key | Ensure sender's public key is current |
| `KemDecapFailed` | Wrong `--rx-sk` for hybrid packet | Confirm secret key matches the receiver pk the sender encrypted to |
| `PacketFieldOversized` | Corrupt or truncated packet | Re-receive the packet; check transport |
| `HsmError` | Wrong PIN or library path | Check `PKCS11_LIB`, `NOCTURNE_HSM_PIN`, run `pkcs11-tool --test` |
| `exit 1` (usage) | Missing required flag | Check `--help` output for the subcommand |

## Stability promise

- Subcommand names: stable across the 4.x line.
- Flag names: additive, new flags may appear; existing flags don't
  change meaning.
- Wire format: governed by the packet `ver` byte, not the CLI version.
- Error codes (`src/core/error.hpp` integer values): never renumbered;
  the SIEM contract depends on them.

Anything *not* on that list (output text, progress messages, internal
JSON shapes) is best-effort.
