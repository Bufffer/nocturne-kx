---
title: encrypt
description: Encrypt a file into a Nocturne-KX packet, classical, hybrid, or pure PQC. Optional classical and/or PQ signatures.
---

# `encrypt`

The main sender-side subcommand. Reads plaintext from `--in`, writes
a Nocturne packet to `--out`. Mode is picked by `--kem`; both
classical Ed25519 and PQ signatures are independently configurable.

## Synopsis

```
nocturne-kx encrypt \
  --rx-pk <file>
  [--kem x25519|hybrid|mlkem]
  [--sign-hsm-uri file://<skfile> | hsm://<token_id>:<key_label>]
  [--aad <string>]
  [--rotation-id <u32>]
  [--pqc-sign-key <file> --pqc-sign-pk <file> --pqc-sig-type ed25519|hybrid|mldsa]
  --in <plaintext> --out <packet>
  [--replay-db <path>]
  [--mac-key <file>]
```

## Required flags

| Flag       | Description |
|------------|-------------|
| `--rx-pk`  | Receiver's KEM public key file. Size must match `--kem`. |
| `--in`     | Plaintext file, at most 1 048 560 bytes (1 MiB minus the 16-byte tag). Use `/dev/stdin` to read from stdin. With `--hsm-pass-file -`, standard input gives the passphrase line first and the plaintext after it: pipe both (`{ cat pass.txt; cat note.txt; } \| nocturne-kx encrypt ... --hsm-pass-file - --in /dev/stdin`). A file redirected with `<` is refused there, because opened again by name it would be read from its first line, the passphrase. |
| `--out`    | Destination for the serialised packet. |

## Optional flags

| Flag                  | Default | Description |
|-----------------------|---------|-------------|
| `--kem`               | `x25519`| KEM algorithm. See [KEM modes](../pqc/kem). |
| `--sign-hsm-uri`      | unset   | URI selecting an Ed25519 signer. `file://` reads a raw or `NCHSM2` SK file (an `NCHSM2` file takes its passphrase from `--hsm-pass-file` or `NOCTURNE_HSM_PASSPHRASE`); `hsm://` drives `PKCS11HSM`. |
| `--aad`               | empty   | Associated authenticated data, covered by the AEAD tag. |
| `--rotation-id`       | `0`     | Sender-chosen epoch number, a whole number from 0 to 4294967295 (anything else is a usage error, exit 1), authenticated with the packet. The receiver can floor it with `--min-rotation`. It does not identify a key. |
| `--pqc-sign-key`      | unset   | Path to a PQ signer SK file (matches `--pqc-sig-type`'s SK size). |
| `--pqc-sign-pk`       | unset   | Matching PQ signer PK file. Required with `--pqc-sign-key`; its key id is bound into the packet, and a PK that does not match the SK is refused (`SignerBindingMismatch`). |
| `--pqc-sig-type`      | unset   | PQ signature algorithm. Required if `--pqc-sign-key` is set. |
| `--replay-db`         | unset   | On-disk replay database; the counter increments per packet. It must exist: create it once with `replay-db-init`. A missing DB is refused, never silently recreated. |
| `--mac-key`           | unset   | MAC key file for `--replay-db`. Required whenever `--replay-db` is used. |

## Examples

### Minimal hybrid PQC

```bash
nocturne-kx encrypt \
  --rx-pk ./keys/receiver_hybrid_pk.bin \
  --kem hybrid \
  --in note.txt --out msg.pkt
```

### Hybrid PQC + hybrid signature + replay DB

```bash
# Once, before the first replay-protected message:
nocturne-kx replay-db-init --replay-db ./replay.db --mac-key ./keys/replay.macsk

nocturne-kx encrypt \
  --rx-pk ./keys/receiver_hybrid_pk.bin \
  --kem hybrid \
  --pqc-sign-key ./keys/sender_hybrid_sig_sk.bin \
  --pqc-sign-pk ./keys/sender_hybrid_sig_pk.bin \
  --pqc-sig-type hybrid \
  --aad "session-7f3a" \
  --replay-db ./replay.db \
  --mac-key ./keys/replay.macsk \
  --in note.txt --out msg.pkt
```

### HSM-backed Ed25519 over X25519

The key must be an Ed25519 key pair that already exists on the token
(`PKCS11_LIB` and `NOCTURNE_HSM_PIN` set; see the [HSM guide](../guide/hsm)).

```bash
nocturne-kx encrypt \
  --rx-pk ./keys/receiver_x25519_pk.bin \
  --sign-hsm-uri "hsm://prod-token:ed25519-signer" \
  --in note.txt --out msg.pkt
```

## What gets written

A serialised v4 packet, see [wire format](../guide/wire-format) for
the field-by-field breakdown. Size is deterministic from the flags;
`n` is the plaintext plus `--aad` length:

| Mode | Size |
|------|------|
| Classical, unsigned | 94 + n bytes (70 B header, two 4 B lengths, 16 B tag) |
| Classical, `--sign-hsm-uri` | 190 + n (adds the 32 B signer key and the 64 B signature) |
| Hybrid, unsigned    | 1700 + n (adds the 5 B KEM prefix and the 1601 B KEM ciphertext) |
| ML-KEM-1024, unsigned | 1667 + n (1568 B KEM ciphertext) |
| Hybrid, hybrid sig  | 6428 + n (adds the 32 B signer key id and the 5 B prefix + 4691 B signature) |

A packet made with the removed `--ratchet` (below) is 32 B larger.

## Exit codes

| Code | Meaning |
|------|---------|
| 0    | Packet written successfully.                            |
| 1    | Unknown or missing flag, `--ratchet`, missing `--rx-pk` / `--in` file, HSM URI or HSM set-up error, inconsistent `--pqc-sign-*` flags. |
| 2    | Everything else: bad `--kem` value, key-size mismatch, missing replay DB or MAC key, cryptographic failures. |

## Removed: `--ratchet`

`--ratchet` mixed a second ephemeral X25519 share into the AEAD key. That
DH was with the receiver's same long-term key, so whoever obtains the
receiver's secret key recomputes it from the packet, and nothing carried
over from one packet to the next: it never gave forward secrecy and was
no ratchet (NKX-AUD-007). `encrypt` now refuses it with a usage error
(exit 1) while parsing its arguments, before it reads `--in` or writes
`--out`. Drop it from scripts;
nothing else changes. [`decrypt`](./decrypt) still reads v4 packets made
with it until the next packet version removes the flag.

Packets have no forward secrecy, with or without it.
