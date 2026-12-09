---
title: Wire format
description: Every byte of the Nocturne-KX v4 packet, in order, with width and meaning.
---

# Wire format <span class="nx-badge nx-badge--violet">v4</span>

A Nocturne-KX packet is a length-prefixed binary frame. The shape is
identical across classical X25519, hybrid X25519 ⊕ ML-KEM-1024, and
pure ML-KEM-1024, the receiver picks the path from the `flags` byte
without re-parsing the rest.

<WireFormat />

## Flag byte

| Bit  | Constant            | Meaning                                          |
|------|---------------------|--------------------------------------------------|
| 0x01 | `FLAG_HAS_SIG`      | Detached Ed25519 signature at the tail.          |
| 0x02 | `FLAG_HAS_RATCHET`  | `ratchet_pk` present (the removed `--ratchet`). Its DH is with the receiver's long-term key: no forward secrecy. `encrypt` no longer sets it; `decrypt` still reads it until the next packet version. |
| 0x04 | `FLAG_HAS_PQC_KEM`  | `eph_pk` is zeroed; KEM block present after head.|
| 0x08 | `FLAG_HAS_PQC_SIG`  | Variable-length PQ signature block, before the Ed25519 signature. |
| 0x10 | `FLAG_HAS_SIGNER_ED`  | 32-byte Ed25519 signer public key (signer binding). |
| 0x20 | `FLAG_HAS_SIGNER_PQC` | 32-byte PQC signer key id (`pqc_signer_id`). |

The deserializer rejects any other bit (`PacketFlagInconsistent`). Bits
are proven distinct single bits at compile time (`std::has_single_bit` +
OR-sum) in `src/core/flags.hpp`. Adding a future flag is a one-line
change there; the static_assert refuses to build until the value lands
in the right slot.

## Canonical byte order

Length fields are little-endian unsigned 32-bit integers. Public keys,
nonces, ciphertexts, and signatures are written in their algorithm's
natural byte order (libsodium and liboqs each define this, and we
never reorder bytes inside a primitive).

## Authenticated boundaries


- **AEAD authenticates** (`aead_associated_data()` in
  `src/protocol/packet.cpp`): a `"nocturne-pkt-aad-v4"` label, the
  version, the flags with the two signature bits masked, `rotation_id`,
  `eph_pk`, `nonce`, `counter`, and when present `ratchet_pk`, the
  signer key, the signer key id and the KEM type, length and
  ciphertext, then the length-prefixed `aad`,
  plus the ciphertext itself. The Poly1305 tag is 16 B, appended inline
  to the ciphertext per `crypto_aead_xchacha20poly1305_ietf_encrypt`.
- **Signature(s) authenticate:** the whole packet serialised with the
  signature flags cleared and the signature fields removed. Both
  signers sign that same region, so adding or dropping one signature
  does not invalidate the other's bytes. `decrypt` still rejects such a
  packet: every signature must verify (against its pin, or, for an
  unpinned Ed25519 signature, against the bound key; a PQC signature
  needs its pin) and must match a signer binding, and every binding,
  which the AEAD covers, must keep its signature. So a dropped signature
  leaves its binding behind and is detected. Unsigned packets
  authenticate nobody; `decrypt` accepts them only with
  `--allow-unauthenticated`.

## Maximum sizes

| Field         | Cap                                | Source                              |
|---------------|------------------------------------|-------------------------------------|
| `MAX_PACKET_SIZE`     | 1 MiB                      | Largest single field `deserialize` reads |
| `MAX_AAD_SIZE`        | 64 KiB                     | `aad_len`                           |
| `MAX_CIPHERTEXT_SIZE` | 1 MiB                      | `ct_len`                            |
| `MAX_PQC_KEM_CT_SIZE` | 4 KiB                      | KEM ciphertext (hybrid is 1601 B)   |
| `MAX_PQC_SIG_SIZE`    | 8 KiB                      | PQC signature (hybrid is 4691 B)    |

Oversized fields are rejected at `deserialize` time with
`ErrorCode::PacketFieldOversized` (202, see `src/core/error.hpp`).

## Version policy

The hybrid KEM ciphertext starts with its own version byte,
`HybridKEM::CIPHERTEXT_VERSION` (currently 5), which is **distinct**
from the packet's `ver` byte. It versions the KEM ciphertext layout and
the combiner together; the packet version is the on-the-wire format
tag. They evolve on different axes:

- A new hybrid combiner bumps `CIPHERTEXT_VERSION` and the combiner
  label without touching the packet format. Version 5 introduced the
  X-Wing-style combiner; version 4 KEM ciphertexts are rejected.
- A new wire field bumps `ver` without changing the combiner.

Conflating two version values silently (sender and receiver derive
different secrets) was the bug fixed by commit `9b5c00b`; the KEM now
reads its version only from the ciphertext itself, see
[lessons learned](https://github.com/Bufffer/nocturne-kx/blob/main/CHANGELOG.md).
