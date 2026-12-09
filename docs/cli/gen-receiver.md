---
title: gen-receiver
description: Generate a Nocturne-KX receiver KEM keypair (X25519, hybrid, or pure ML-KEM-1024).
---

# `gen-receiver`

Generate the keypair the *receiver* of a Nocturne packet needs. The
public key is what the sender pins via `--rx-pk`; the secret key
must stay on the receiver's box. KEM keys cannot live in an HSM.

## Synopsis

```
nocturne-kx gen-receiver <outdir> [--kem x25519|hybrid|mlkem]
```

## Arguments

| Argument | Default  | Description |
|----------|----------|-------------|
| `<outdir>` | required | Directory the key files are written to. Created if missing. |
| `--kem`    | `x25519` | KEM algorithm. See [KEM modes](../pqc/kem). |

## Output files

| `--kem` value | Files written                                          | Sizes              |
|---------------|--------------------------------------------------------|--------------------|
| `x25519`      | `receiver_x25519_pk.bin`, `receiver_x25519_sk.bin`     | 32 B / 32 B         |
| `hybrid`      | `receiver_hybrid_pk.bin`, `receiver_hybrid_sk.bin`     | 1600 B / 3200 B     |
| `mlkem`       | `receiver_mlkem_pk.bin`, `receiver_mlkem_sk.bin`       | 1568 B / 3168 B     |

All files are raw bytes, no PEM, no length prefix. The CLI verifies
sizes on read.

## Examples

```bash
# Default classical X25519
nocturne-kx gen-receiver ./keys

# Hybrid PQC (recommended)
nocturne-kx gen-receiver ./keys --kem hybrid

# Pure ML-KEM-1024
nocturne-kx gen-receiver ./keys --kem mlkem
```

## Security notes

- The secret key file is owner-only from the moment it exists: mode
  `0600` on POSIX, and on Windows a protected ACL that grants only the
  current user. Both files are written to temporary files first and only
  then renamed into place, replacing any older pair, so a failure while
  writing (a full disk, a directory that refuses new files) leaves the old
  pair as it was. A file system that does not keep these permissions
  (FAT, exFAT, a vfat or CIFS mount with a fixed mode, a share that does
  not keep the ACL) is refused before anything is written, and the old
  pair stays as it was. `security-check`, run in the key
  directory, warns about a secret key file that is not owner-only (on
  Windows it reads the file's ACL).
- Generate the keypair on the eventual receiver box and never transfer
  the secret key.
- Receiver keys are always raw files. The passphrase-protected `NCHSM2`
  format is read only for Ed25519 signing keys (`--sign-hsm-uri
  file://...`, passphrase via `--hsm-pass-file` or
  `NOCTURNE_HSM_PASSPHRASE`), and nothing in the toolkit writes it.

## Exit codes

| Code | Meaning |
|------|---------|
| 0    | Both files written.                                   |
| 1    | Missing `<outdir>` (usage is printed).                |
| 2    | Bad `--kem` value, unknown argument, or filesystem error. |
