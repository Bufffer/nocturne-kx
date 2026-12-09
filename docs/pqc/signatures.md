---
title: Signature modes
description: Ed25519, hybrid Ed25519+ML-DSA-87, pure ML-DSA-87, what each binds to and where to use it.
---

# Signature modes

A Nocturne packet can carry:

- A **classical** Ed25519 detached signature (`FLAG_HAS_SIG`, fixed 64 B).
- A **post-quantum** variable-length signature (`FLAG_HAS_PQC_SIG`).

The two are *orthogonal*, but a receiver must verify every signature a
packet carries (NKX-AUD-006): it pins `--expect-signer` for the classical
block and `--expect-pqc-signer` for the PQC block. The packet carries
only the PQC signer's key id, so a receiver that pins only
`--expect-signer` cannot check a PQC block and rejects the packet with
`SignatureUnverifiable`; a PQC block alone (even an Ed25519 or hybrid
one) gives such a receiver `SignatureMissing`. An unpinned classical
block is checked against the signer key bound in the packet.

## Choosing

| `--pqc-sig-type` | When to use                                                              |
|------------------|--------------------------------------------------------------------------|
| `ed25519`        | Ed25519 in the PQC block, verified with `--expect-pqc-signer`, not `--expect-signer`; 64 B signature. |
| `hybrid`         | Recommended. Defends both classical and quantum signer-impersonation.   |
| `mldsa`          | Pure-PQ deployments. 4627 B signature.                                  |

For an HSM-backed signer (`--sign-hsm-uri`), the classical Ed25519
signature is computed inside the HSM via CKM_EDDSA. The PQ signer is
software-only (no ML-DSA HSM hardware shipping at scale yet).

## API

```cpp
#include "src/pqc/sig/sig_factory.hpp"

auto scheme = nocturne::pqc::SignatureFactory{}.create(
    nocturne::pqc::SigType::HYBRID_ED25519_MLDSA87
);

// Sender
auto kp = scheme->generate_keypair();
auto sig = scheme->sign(message, kp.secret_key);

// Receiver
const bool ok = scheme->verify(message, sig, kp.public_key);
```

`sign` and `verify` are `[[nodiscard]]`; a discarded result draws a
compiler warning (the build does not use `-Werror`).

## Sizes

| Operation               | Ed25519 | Hybrid | Pure ML-DSA-87 |
|-------------------------|---------|--------|----------------|
| Public key              | 32 B    | 2624 B | 2592 B         |
| Secret key              | 64 B    | 4960 B | 4896 B         |
| Signature               | 64 B    | 4691 B | 4627 B         |

Hybrid is exactly `Ed25519 || ML-DSA-87`, concatenated raw, no length
prefix between them (the fixed sizes are pinned at compile time by
`static_assert` in `pqc_config.hpp` so a future ML-DSA-87 size
revision triggers a build break).

Verification is logical AND, both halves must check independently.
A forged Ed25519 signature paired with a valid ML-DSA-87 still
rejects.

## What gets signed

```
canonical_bytes =
    [ver][flags][rotation_id][eph_pk OR zeros][nonce][counter]
    [optional ratchet_pk]
    [optional signer_ed25519_pk]   (signer binding)
    [optional signer_pqc_id]       (signer binding)
    [optional kem block]
    [aad_len][ct_len][aad][ct]
```

Everything *before* the signature blocks, with both signature flags
cleared, so the classical and PQC signers sign the same bytes and either
signature can be removed without invalidating the other. The KEM block
(when present) is signed so an attacker can't swap a different ML-KEM
ciphertext in without invalidating the signature. The signer-binding
fields are both signed and part of the AEAD associated data, which is
what stops a second trusted signer from re-signing a packet as their own.

## Failure modes

| Error                       | Cause |
|-----------------------------|-------|
| `SignatureMissing`          | `--expect-signer` or `--expect-pqc-signer` was set but the packet didn't carry the corresponding flag, or the packet is bound to a signer whose signature was removed. |
| `SignatureUnverifiable`     | The packet carries a PQC signature and the receiver did not pin `--expect-pqc-signer`. |
| `SignatureVerifyFailed`     | Signature failed to verify against the pinned PK (and, for `--expect-signer`, against the key bound in the packet, or it did but the packet's PQC signature does not check out). Under `--expect-pqc-signer` this includes a valid signature by another PQC key: the packet carries only that key's id, so it cannot be told from a forged one. |
| `UnexpectedSigner`          | `--expect-signer` only: the Ed25519 signature is valid, but by the key bound in the packet, not by the pinned one, and the packet's PQC signature, if any, verifies under `--expect-pqc-signer`. A PQC signature damaged, stripped or added on the way, or one that cannot be verified, gives `SignatureVerifyFailed` instead. The message names both keys by fingerprint. |
| `SignatureTypeMismatch`     | Pinned signer expects one SigType; packet carries another. |
| `SignerBindingMismatch`     | The signature is valid, but the packet is bound (inside the AEAD) to a different signer, e.g. another trusted party re-signed someone else's packet; or, at encrypt, the signer's public key does not match its signing key. |
| `SignatureKeygenFailed`     | The PQ signer backend threw while signing (bad secret key, scheme not compiled in); the sign path reuses this code. |

## HSM-backed Ed25519

When `--sign-hsm-uri` is set, the CLI delegates the Ed25519 sign step
to the HSM. The CLI never asks the token for the secret key: every
signature is computed on the token via `CKM_EDDSA`. Whether the key
could be exported at all depends on its `CKA_SENSITIVE` /
`CKA_EXTRACTABLE` attributes. See the [HSM guide](../guide/hsm).

The PQ signer path (`--pqc-sign-key`) is a separate code path with
no HSM support: PQC signing keys are always files. When
ML-DSA hardware lands, the `SignatureScheme` interface absorbs it
without protocol changes; just add a new factory backend.
