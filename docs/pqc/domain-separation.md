---
title: Domain separation
description: Why every KDF in Nocturne-KX is labelled, and how the hybrid KEM ciphertext version stays distinct from the packet version.
---

# Domain separation

A subtle but important property of Nocturne's combiner: every KDF
output is bound to an explicit context label, so two different
operations never accidentally derive the same key from the same input.

## The bug, visualised

Commit `9b5c00b` fixed the kind of regression this entire system is
designed to prevent. The sender bound to one version, the receiver
bound to another, and the AEAD silently failed at decryption time
without the receiver ever knowing why.


Today the hybrid KEM binds no out-of-band version at all: its ciphertext
carries its own version byte (`HybridKEM::CIPHERTEXT_VERSION`, currently
5) and its combiner label is fixed (`NOCTURNE-HYBRID-KEM-v2`). See
[wire-format version policy](../guide/wire-format#version-policy).

## The labels

Every derivation is a BLAKE2b hash; most use their label as the BLAKE2b
key.

| Context | Construction |
|---------|--------------|
| Hybrid KEM combiner | `BLAKE2b-256(mlkem_ss ‖ x25519_ss ‖ x25519_eph_pk ‖ x25519_receiver_pk ‖ "NOCTURNE-HYBRID-KEM-v2")`, unkeyed, label last |
| AEAD key, KEM modes | `BLAKE2b-256(key = "nocturne-kem-tx-v4", kem_secret)` |
| AEAD key, X25519 mode | `BLAKE2b-256(key = "nocturne-tx-v3", crypto_kx session key)` |
| `--ratchet` extra DH (deprecated; decrypt only) | `BLAKE2b-256(key = "nocturne-ratchet-v3", aead_key ‖ dh)` |
| Packet associated data | prefix `"nocturne-pkt-aad-v4"` |
| PQC signer key id | `BLAKE2b-256("nocturne-pqc-signer-id-v1" ‖ type ‖ u32le(len) ‖ pk)` |
| ReplayDB encryption key | `BLAKE2b-256(key = "replaydb-enc", mac_key)` |
| Handshake v2 | transcript prefix `"NOCTURNE-HS-V2"`, KDF context `"NKXHS002"` |
| Double Ratchet | `"NocturneDR-v2"` (AD), `"NocturneDR-v2-RK"` / `-CK` / `-MK` (KDFs) |

No label takes a variable version input: the version suffixes in the
labels are fixed strings.

## Why this matters

Without explicit domain separation, two correctly-implemented KDFs
that happen to take the same input would produce the same output.
That sounds benign until you realise:

- Two contexts that derive a key from the same secret would end up
  with the same key, so ciphertexts from one could be correlated
  with, or moved into, the other.
- A future protocol revision that reuses the combiner under a new
  context (say, audit log encryption) would silently key the same
  bytes as the KEM combiner, a related-key attack waiting to happen.

By labelling every KDF call, the protocol promises that **the only
way two outputs are equal is if both inputs and labels are equal**.
Future revisions that change the combiner must change the label and the
ciphertext version byte too; the version byte is what makes the break
loud (a clear rejection) rather than silent.

## The bug this almost caused

Commit `9b5c00b` fixed a domain-separation regression: `HybridKEM::combine_secrets`
bound to `NOCTURNE_PROTOCOL_VERSION` (4), but `decrypt_packet_kem`
was passing the outer packet `ver` byte (3). Sender and receiver
derived different combined secrets, AEAD auth fail.

The user found it running `./demo.sh` on a GitHub Codespace, five
minutes of end-to-end work caught what a CI matrix of compile and
sanitizer jobs couldn't. The lesson is now permanent:

> When a KDF takes a "version" input, both encapsulator and
> decapsulator MUST agree on the value. Don't conflate "outer
> protocol version" with "KEM combiner version", they evolve on
> different axes.

## When you'd revise this

Bump the hybrid KEM's `CIPHERTEXT_VERSION` and its combiner label when:

- The combiner construction changes.
- The combiner inputs change (e.g. adding HQC alongside ML-KEM).

Give the AEAD key derivation a new label (it is `nocturne-kem-tx-v4`
for the KEM modes and `nocturne-tx-v3` for X25519; the next KEM label
would be `nocturne-kem-tx-v5`) when:

- The AEAD key derivation function changes.

A new label alone breaks silently: an old peer still parses the packets
and fails with a bare `AeadAuthFailed`. Bump the packet `ver` byte as
well so that old peers refuse the packets with `PacketUnknownVersion`.

Bump the packet `ver` byte when:

- The wire layout changes (new mandatory field).
- A flag's meaning changes.
- A field's encoding (LE → BE, fixed → varint) changes.

The hybrid KEM ciphertext version and the packet `ver` byte are
independent; both can change in the same release without collision.

`pqc::PROTOCOL_VERSION` is not on this list. It is neither transmitted
nor bound into any key: only `MLKEMWrapper::encapsulate` copies it into
the in-memory `KEMCiphertext::version`, which nothing reads. Bumping it
changes nothing.

## Verifying domain separation

Nothing logs the versions or labels in use at run time; the audit log
does not log encrypt or decrypt operations at all. The labels are the
fixed strings in the table above. Two derivations have known-answer
tests: the hybrid KEM combiner (`tests/pqc/test_pqc_vectors.cpp`, tag
`[combiner]`, which also pins `COMBINER_LABEL` and `CIPHERTEXT_VERSION`)
and the PQC signer key id (`tests/protocol/test_packet_security.cpp`).
No other derivation has one (NKX-AUD-032), so a changed label there
shows up only when a peer built from older code fails to decrypt. If you
see the same ciphertext under two different contexts, file an issue;
that is a domain-separation regression.
