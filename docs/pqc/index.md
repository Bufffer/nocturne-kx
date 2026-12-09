---
title: Post-quantum cryptography
description: How Nocturne-KX integrates NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA), and why hybrid modes are recommended (they are not the CLI default).
---

# Post-quantum cryptography

Nocturne-KX uses post-quantum cryptography in two places:

- **Key encapsulation (KEM)** for confidentiality of the AEAD key.
- **Digital signatures** for authenticity of the entire packet.

Both surfaces have a **hybrid mode**, and it is the recommended
setting. It is not the default: the CLI uses `--kem x25519` and no PQC
signature unless told otherwise. In hybrid KEM mode an X-Wing-style
combiner (unkeyed BLAKE2b-256) hashes the two shared secrets together
with the X25519 ciphertext and public key, so recovering a packet key
needs both; a hybrid signature is valid only if both halves verify.

## Algorithm picker


## Available algorithms

### KEMs (key encapsulation)

| `KEMType`                  | Algorithm                       | Wire ID | Pk / Sk / Ct |
|----------------------------|---------------------------------|---------|--------------|
| `CLASSIC_X25519`           | X25519 ECDH                     | 0       | 32 / 32 / 32 B |
| `HYBRID_X25519_MLKEM1024`  | X25519 ⊕ ML-KEM-1024 (recommended) | 1    | 1600 / 3200 / 1601 B |
| `PURE_MLKEM1024`           | ML-KEM-1024 (NIST FIPS 203 L5)  | 2       | 1568 / 3168 / 1568 B |

[KEM modes →](./kem)

### Signatures

| `SigType`                    | Algorithm                          | Wire ID | Pk / Sk / Sig |
|------------------------------|------------------------------------|---------|---------------|
| `CLASSIC_ED25519`            | Ed25519 (RFC 8032)                 | 0       | 32 / 64 / 64 B |
| `HYBRID_ED25519_MLDSA87`     | Ed25519 ⊕ ML-DSA-87 (recommended)  | 1       | 2624 / 4960 / 4691 B |
| `PURE_MLDSA87`               | ML-DSA-87 (NIST FIPS 204 L5)       | 2       | 2592 / 4896 / 4627 B |

[Signature modes →](./signatures)

Wire IDs are stable; never renumber them: packets carry them.

## Why hybrid is recommended

1. **No catastrophic single point of failure.** ML-KEM is brand new
   in the wild. Hybrid mode means a future Module-LWE break only
   downgrades us to classical X25519 security, still ~128-bit
   classical.
2. **The combined secret needs both inputs.** The X-Wing-style combiner
   hashes both shared secrets together with the X25519 ciphertext and
   public key, so breaking X25519 alone or ML-KEM alone does not reveal
   it. X-Wing's proof shows such a key stays secure while either
   component holds; that argument applies to this BLAKE2b / ML-KEM-1024
   variant by analogy, not by a separate proof (NKX-AUD-008).

A hybrid signature does not help classical-only verifiers: its Ed25519
half travels in the PQC signature block, so a receiver that pins only
`--expect-signer` rejects the packet with `SignatureMissing`. Adding a
classical block (`--sign-hsm-uri`) does not help either: every signature
in a packet must verify, and that receiver cannot verify the PQC block
(`SignatureUnverifiable`). A receiver pins every signer the packet
carries, so serve classical-only receivers with classically signed
packets.

## Why ML-KEM-1024 and ML-DSA-87 specifically

Both are the **largest** NIST Level 5 variants. Smaller parameter
sets (ML-KEM-768 / ML-DSA-65) save kilobytes per packet but pin
NIST Level 3 (≈ AES-192). Level 5 ≈ AES-256, which matches our
existing symmetric primitive (XChaCha20-Poly1305 ≈ 256-bit) and
leaves no symmetric/asymmetric mismatch for an attacker to exploit.

## Domain separation

The combiner is an X-Wing-style hash (not an SP 800-56C R2 KDF),
domain-separated by a fixed label that is hashed last:

```
ss = BLAKE2b-256(ss_M || ss_X || ct_X || pk_X || "NOCTURNE-HYBRID-KEM-v2")
aead_key = BLAKE2b-256(key = "nocturne-kem-tx-v4", ss)
```

The label and the KEM ciphertext's version byte (5) change together;
neither is the packet `ver` byte.
[the wire-format page](../guide/wire-format#version-policy) explains
the split. Conflating two version values was the bug fixed by commit
`9b5c00b`.

[Domain separation deep dive →](./domain-separation)

## What's not used

- **NTRU**, **NTRU-Prime**, **HQC**, alternates from NIST round 4
  that didn't make the standard. Not in liboqs's default profile.
- **SLH-DSA (SPHINCS+)**, hash-based signature with multi-second
  sign times. Excellent for offline root signing; not a fit for a
  per-packet signer.
- **Classic McEliece**, large public keys (≈ 1 MiB) make it
  impractical for our wire format.
- **Falcon**, competitive ML-DSA alternative, but its constant-time
  Gaussian sampler implementation in liboqs is not currently
  side-channel reviewed to our standard.

If your threat model requires one of these, the `KEMInterface` /
`SignatureScheme` are designed for it, add a new factory entry and
a wire ID and the rest of the protocol stays unchanged.
