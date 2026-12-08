---
title: decrypt
description: Decrypt a Nocturne-KX packet. KEM mode is auto-detected from the flags byte; signature pinning is opt-in.
---

# `decrypt`

The receiver-side counterpart to [`encrypt`](./encrypt). Auto-detects
the KEM mode from the packet header, runs replay + rotation checks,
and verifies any pinned signatures before returning plaintext.

## Synopsis

```
nocturne-kx decrypt \
  --rx-pk <file> --rx-sk <file>
  [--expect-signer <pk-file>]
  [--min-rotation <u32>]
  [--expect-pqc-signer <pk-file> --pqc-sig-type ed25519|hybrid|mldsa]
  --in <packet> --out <plaintext>
  [--replay-db <path>]
  [--mac-key <file>]
```

## Required flags

| Flag       | Description |
|------------|-------------|
| `--rx-pk`  | Receiver KEM public key (used as authenticated context). |
| `--rx-sk`  | Receiver KEM secret key. |
| `--in`     | Packet to decrypt, at most 2 MiB. |
| `--out`    | Destination for plaintext. |

The CLI checks `--rx-pk` / `--rx-sk` sizes against the detected KEM
mode and rejects mismatches with `KemSizeMismatch` before attempting
decapsulation.

## Optional flags

| Flag                    | Effect |
|-------------------------|--------|
| `--expect-signer`       | Pin an Ed25519 public key. Missing or wrong-signer packets fail. |
| `--min-rotation`        | Reject packets with `rotation_id` below this floor: a whole number from 0 to 4294967295 (a sign, trailing characters or a larger value are a usage error, exit 1). |
| `--expect-pqc-signer`   | Pin a PQ signer PK. Pairs with `--pqc-sig-type`. |
| `--pqc-sig-type`        | Required when `--expect-pqc-signer` is set. |
| `--replay-db`           | Reject packets whose counter ≤ last seen for `(receiver, signer)`. Needs a pinned signer (`--expect-signer` or `--expect-pqc-signer`), else `ReplaySenderUnauthenticated`. The DB must exist: create it once with `replay-db-init`. A missing DB is refused, so deleting it cannot reset the counters; restoring an older copy is caught only with `--tpm-counter`. See [replay protection](../guide/replay). |
| `--mac-key`             | MAC key for `--replay-db`. Required whenever `--replay-db` is used. |

## Examples

### Hybrid PQC + pinned hybrid signer + replay DB

```bash
nocturne-kx decrypt \
  --rx-pk ./keys/receiver_hybrid_pk.bin \
  --rx-sk ./keys/receiver_hybrid_sk.bin \
  --expect-pqc-signer ./keys/sender_hybrid_sig_pk.bin \
  --pqc-sig-type hybrid \
  --replay-db ./replay.db \
  --mac-key ./keys/replay.macsk \
  --in msg.pkt --out note.txt
```

### Classical X25519, no signature pinning (development only)

Without a pinned signer the sender is not authenticated: anyone with the
receiver's public key can produce a packet that decrypts.

```bash
nocturne-kx decrypt \
  --rx-pk ./keys/receiver_x25519_pk.bin \
  --rx-sk ./keys/receiver_x25519_sk.bin \
  --in msg.pkt --out note.txt
```

## Error semantics

All failures exit with code 2 and a typed error name in stderr:

| Error                         | Cause |
|-------------------------------|-------|
| `PacketTruncated`             | Input shorter than the wire format requires. |
| `PacketFieldOversized`        | A length field exceeds `MAX_PQC_*_SIZE` or `MAX_PACKET_SIZE`. |
| `KemTypeUnknown`              | `kem_type` byte isn't compiled in. |
| `KemSizeMismatch`             | `--rx-pk`/`--rx-sk` size doesn't match the packet's mode. |
| `KemDecapsulateFailed`        | Wrong secret key or tampered KEM ct. |
| `AeadAuthFailed`              | Tampered ciphertext, AAD, or wrong AEAD key (= wrong combined secret). |
| `SignatureMissing`            | A signer is pinned but the packet lacks that signature block (a hybrid PQC signature does not satisfy `--expect-signer`). |
| `SignatureVerifyFailed`       | The signature does not verify under the pinned key (wrong signer, or tampered packet: signatures are checked before the AEAD). |
| `SignerBindingMismatch`       | The packet is bound to a different signer than the one pinned. |
| `RotationStale`               | `rotation_id` below `--min-rotation`. |
| `ReplayDetected`              | Counter ≤ last seen for this signer. |
| `ReplaySenderUnauthenticated` | `--replay-db` without a pinned signer. |

The CLI prints them as `ERR: <Name>: <message>`; the message for
`ReplayDetected` contains the word "replay". The CLI end-to-end test
greps for it.

## Exit codes

| Code | Meaning |
|------|---------|
| 0    | Plaintext written successfully. |
| 2    | Any failure: the errors above, and also usage errors (unknown flag, missing argument, unreadable file). |
