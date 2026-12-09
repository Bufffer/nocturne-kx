---
title: CLI reference
description: Every Nocturne-KX subcommand, flag, and exit code. Stable across the 4.x line.
---

# CLI reference

`nocturne-kx` is a single binary, dynamically linked against
libsodium, the C++ runtime and (when enabled) OpenSSL and a shared
liboqs. Every subcommand is hand-written, runs once and exits; there's
no plugin loader, no daemon, no runtime configuration file. All state
lives in the flags and the files they name.

## Synopsis

```
nocturne-kx <subcommand> [<args>...] [<global-options>...]
```

Put global options **after** the subcommand name. A prescan removes
them, but `encrypt`, `decrypt`, `replay-db-init`, `tls-send` and
`tls-recv` then parse the command line from the word after the
subcommand, so a global option placed before it breaks them (for
example `ERROR: unknown argument: ./a.jsonl`). `gen-signer`,
`audit-verify` and `memory-stats` reject global options in any
position.

## Subcommands

| Subcommand          | Purpose                                                              |
|---------------------|----------------------------------------------------------------------|
| [`gen-receiver`](./gen-receiver) | Generate a receiver KEM keypair.                          |
| [`gen-signer`](./gen-signer)     | Generate a signer keypair (Ed25519 / hybrid / ML-DSA-87).|
| [`encrypt`](./encrypt)           | Encrypt a file into a Nocturne packet.                   |
| [`decrypt`](./decrypt)           | Decrypt a Nocturne packet back to plaintext. Requires a pinned signer, or `--allow-unauthenticated`. |
| [`tls-send` / `tls-recv`](./tls) | Carry one packet over TLS 1.3.                            |
| [`audit-verify`](./audit-verify) | Verify the BLAKE2b chain of an audit log.                |
| `self-test`         | Classical path only: X25519/Ed25519 keygen, key derivation, one X25519 packet round trip, an Ed25519 signature, a replay-DB store/read. No ML-KEM, ML-DSA, HSM or TLS. Writes two scratch files to the current directory. |
| `security-check`    | libsodium version, a non-zero RNG check (not a quality test), permissions of `receiver_x25519_sk.bin` / `sender_ed25519_sk.bin` in the current directory, and which HSM variables are set. |
| `audit-log`         | Prints a fixed summary of what this build does and does not do. Reads no log (see `audit-verify`). |
| `replay-db-init`    | Create an empty replay DB (required once before `--replay-db`).     |
| `memory-stats`      | Print secure-memory allocator statistics.                            |
| `hs-demo`           | SIGMA-I style handshake between two in-memory parties.               |
| `dr-demo`           | Double-ratchet encrypt/decrypt over `MemoryTransport`. Demo only: keyed from an unauthenticated exchange, not reviewed. |

## Global options

| Flag                       | Effect                                                  |
|----------------------------|---------------------------------------------------------|
| `--audit-log <path>`       | Append to this hash-chained JSONL log. Only replay-DB rollback / counter-file failures and the anchor record are logged, not encrypt or decrypt. Give the path a directory part (`./audit.jsonl`): a bare file name is silently not written. See the [audit guide](../guide/audit). |
| `--audit-sign-key <path>`  | Raw 64-byte Ed25519 SK file used to sign each audit record. Any other size, or a missing file, is ignored and the log stays unsigned. |
| `--audit-anchor <path>`    | Logs the file's bytes (e.g. a TSA token) once per run as an `ANCHOR` record. |
| `--audit-worm-dir <dir>`   | Also writes each record to `<dir>/<ts>-<hash prefix>.json` and clears the owner-write bit. Not write-once: the owner can undo it. |
| `--tpm-counter <path>`     | Plain file holding an 8-byte copy of the replay DB version, for rollback detection. Not a TPM: whoever can replace the DB can usually replace this file too. A DB written with it is bound to it. See [replay protection](../guide/replay). |
| `--hsm-pass-file <file>`   | Passphrase for `NCHSM2`-encrypted FileHSM secret keys: the first line of the file; `-` reads that one line from stdin and leaves the rest of it unread. On a terminal, `-` prompts on stderr and reads with echo off. |
| `--hsm-pass <string>`      | Deprecated. The same passphrase from argv, which other local users can read; prints a warning. |

The prescan also routes `--audit-worm-dir` into its own option slot
(P6.6 bug fix); prior versions silently aliased it onto `--audit-anchor`.

The FileHSM passphrase is handed to FileHSM in-process and never placed
in the environment. Without `--hsm-pass-file` or `--hsm-pass`, FileHSM
reads `NOCTURNE_HSM_PASSPHRASE`. On POSIX, a passphrase file that its
group or other users can read is still used, with a warning: keep it at
mode 0600.

The passphrase is used byte for byte. A passphrase file is read as UTF-8:
a leading byte order mark is dropped, and UTF-16 text (what Windows
PowerShell 5.1's `>` writes) or a NUL byte is refused; save the file with
`Set-Content -Encoding utf8`. On Windows, `--hsm-pass` and
`NOCTURNE_HSM_PASSPHRASE` reach the program in the ANSI code page (for
example Windows-1254), not in UTF-8, and characters outside that code page
are replaced. A non-ASCII passphrase given that way therefore does not
match the same passphrase in a UTF-8 file: use `--hsm-pass-file` there.

## Input limits

A file larger than its use allows is refused before it is read into
memory: plaintext up to 1 048 560 bytes (1 MiB minus the 16-byte tag, the
most a packet can carry), packet files up to 2 MiB, key files up to 8 KiB,
passphrase files up to 4 KiB. `--audit-sign-key` is read no further than
its 64 bytes (any other size leaves the log unsigned), and an
`--audit-anchor` file over 64 KiB is not recorded. Any other input is
refused past 64 MiB.

## Exit codes

| Code | Meaning                                                       |
|------|---------------------------------------------------------------|
| 0    | Success.                                                      |
| 1    | Some usage errors: no or unknown subcommand (usage is printed), `encrypt` flag errors and missing `--rx-pk` / `--in` files, HSM URI errors, `gen-signer` / `audit-verify` unknown flags, `memory-stats` with extra arguments, `decrypt` without a pinned signer or `--allow-unauthenticated` (and the other sender-policy and `--out` errors listed on its page), an invalid `--min-rotation`. |
| 2    | Every other failure: typed cryptographic / policy errors (`ERR: <Name>: <message>`), other `decrypt`, `tls-*` and `replay-db-init` usage errors, bad `--kem` / `--sig-type` values, missing files, replay DB errors. |
| 3    | `audit-verify`: the chain did not verify.                     |

Each subcommand page lists its own codes.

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

These are the typed `ErrorCode` values from `src/core/error.hpp` that the
packet code returns. The CLI prints the name (`ERR: <Name>: <message>`);
the integer is carried in `nocturne::Error` for library callers.

| Code | Name | Meaning |
|------|------|---------|
| 100 | `AeadAuthFailed` | Poly1305 tag mismatch on decrypt: tampered packet or wrong key. |
| 101 | `AeadKeyDerivationFailed` | The keyed-BLAKE2b key derivation failed. |
| 102 | `KeyAgreementFailed` | X25519 failed (for example a low-order public key). |
| 200 | `PacketTruncated` | Input ended in the middle of a field. |
| 201 | `PacketUnknownVersion` | Version byte is not 4. |
| 202 | `PacketFieldOversized` | A length field exceeds its cap. |
| 203 | `PacketTrailingBytes` | Bytes left after the last field. |
| 204 | `PacketFlagInconsistent` | Unknown flag bit, or a flag without its field. |
| 300 | `SignatureMissing` | A signer is pinned but the packet lacks that signature, or the packet is bound to a signer whose signature is missing (stripped). |
| 301 | `SignatureVerifyFailed` | A signature does not verify: under the pinned key (for an Ed25519 pin, not under the key bound in the packet either), or under the bound key for an unpinned Ed25519 signature. |
| 302 | `SignatureTypeMismatch` | The packet's PQC signature type differs from `--pqc-sig-type`. |
| 303 | `SignatureKeySizeMismatch` | A signing or pinned key has the wrong size. |
| 304 | `SignatureKeygenFailed` | The PQC signing backend failed. |
| 305 | `SignerBindingMismatch` | The packet is bound to another signer, carries a signature without a binding, or (at encrypt) a signer's public key does not match its secret key. |
| 306 | `SenderPolicyInvalid` | Library only: `DecryptOptions` pins no signer under the default policy, or combines a pin with `SenderPolicy::AllowAnonymous`. The CLI reports these as usage errors (exit 1). |
| 307 | `SignatureUnverifiable` | The packet carries a PQC signature and no `--expect-pqc-signer` is given. |
| 308 | `UnexpectedSigner` | The packet carries a valid Ed25519 signature by the key bound in it, which is not the `--expect-signer` key, and its PQC signature, if any, verifies under `--expect-pqc-signer`; the message names both keys by fingerprint. Decided before the AEAD, so it does not mean the packet would decrypt. Never given for `--expect-pqc-signer`, whose packets carry only a key id. |
| 400 | `KemEncapsulateFailed` | KEM encapsulation failed. |
| 401 | `KemDecapsulateFailed` | KEM decapsulation failed. |
| 403 | `KemSizeMismatch` | Key or ciphertext size does not match the KEM mode. |
| 404 | `KemTypeUnknown` | KEM type not compiled into this build. |
| 500 | `ReplayDetected` | The counter is not above the last one accepted for this signer. |
| 505 | `ReplaySenderUnauthenticated` | Library only: `DecryptOptions::replay_db` without a pinned signer under `SenderPolicy::AllowAnonymous` (the default policy reports `SenderPolicyInvalid` first). The CLI refuses `--replay-db` with `--allow-unauthenticated` as a usage error (exit 1). |
| 600 | `RotationStale` | `rotation_id` below `--min-rotation`. |
| 901 | `HsmUnhealthy` | The signer reports itself unhealthy. |
| 902 | `HsmKeyNotFound` | The signer has no public key to bind into the packet. |
| 1003 | `Internal` | libsodium reported an unexpected failure. |

`error.hpp` defines further codes (for example `RateLimited`,
`CounterRegression`, `ReplayDbCorrupt`, the `Audit*` and most `Hsm*`
codes) that no code path returns today. Replay-DB, file and HSM set-up
failures reach the CLI as plain messages (`ERR: <message>` or
`HSM ERROR: <message>`).

## Quick troubleshooting

| Symptom | Likely cause | Fix |
|---------|-------------|-----|
| `AeadAuthFailed` | Wrong `--rx-sk` or packet tampered | Verify key pair matches; check packet integrity |
| `ReplayDetected` | Packet already processed | Expected on replay; if unexpected, check that the sender uses its own replay DB |
| `SignatureVerifyFailed` | Wrong `--expect-pqc-signer` key | Ensure sender's public key is current |
| `UnexpectedSigner` | `--expect-signer` pins another key than the one that signed, or the packet is from another sender | Compare the fingerprints in the message with `b2sum -l 256 <pk-file>` of the keys you have, then pin the sender's key |
| `ERROR: decrypt requires an authenticated sender` | `decrypt` without a pin (the default changed, NKX-AUD-006) | Add `--expect-signer` / `--expect-pqc-signer`, or `--allow-unauthenticated` for anonymous packets; see the [migration guide](../guide/migration) |
| `SignatureUnverifiable` | The packet carries a PQC signature the receiver did not pin | Add `--expect-pqc-signer <pk> --pqc-sig-type <type>` |
| `KemDecapsulateFailed` | Hybrid packet from a build before the X-Wing-style combiner (the message says version 4), a damaged or tampered KEM ciphertext, or a corrupted ML-KEM `--rx-sk` (a wrong but intact key gives `AeadAuthFailed`) | If the message says version 4, decrypt the packet with the build that wrote it and re-encrypt it with a current build; otherwise check the `--rx-sk` file and the packet |
| `PacketFieldOversized` | Corrupt or truncated packet | Re-receive the packet; check transport |
| `HSM ERROR: ...` | Wrong PIN, library path or token label | Check `PKCS11_LIB`, `NOCTURNE_HSM_PIN`, run `pkcs11-tool --test` |
| `exit 1` (usage) | Missing required flag | Run `nocturne-kx` without arguments to print the usage text |

## Stability promise

- Subcommand names: stable across the 4.x line.
- Flag names: additive, new flags may appear; existing flags don't
  change meaning. Exception: `encrypt --ratchet` was removed because it
  never provided forward secrecy (NKX-AUD-007; see the CHANGELOG), and
  `decrypt` now requires a pinned signer unless `--allow-unauthenticated`
  is given (NKX-AUD-006; see the [migration guide](../guide/migration)).
  Further breaking changes are possible, so this promise is under review
  (ADR-007).
- Wire format: governed by the packet `ver` byte, not the CLI version.
- Error codes (`src/core/error.hpp` integer values): never renumbered;
  scripts and log consumers may rely on them.

Anything *not* on that list (output text, progress messages, internal
JSON shapes) is best-effort.
