---
title: KEM modes
description: X25519, hybrid X25519+ML-KEM-1024, pure ML-KEM-1024, wire IDs, sizes, and how to pick.
---

# KEM modes

The `--kem` flag picks one of three key-encapsulation paths. The
wire format is symmetric across all three; only the size of the
`kem_ct` block changes (and is zero for the classical path).

## Choosing

| Setting | When to use |
|--------|-------------|
| `x25519` (CLI default) | Constrained devices where 1.6 KiB of KEM ciphertext is too much; legacy interop. Not post-quantum. |
| `hybrid` (recommended) | General use. Recovering the key needs both the X25519 and the ML-KEM secret. |
| `mlkem` | Pure-PQ deployments where you've accepted the classical attack surface as out of scope, or you're constrained by classical key compromise (e.g. archived X25519 keys). |

## API

```cpp
#include "src/pqc/kem/kem_factory.hpp"

auto kem = nocturne::pqc::KEMFactory{}.create(
    nocturne::pqc::KEMType::HYBRID_X25519_MLKEM1024
);

// Sender
auto kp = kem->generate_keypair();
auto [ct, ss_sender] = kem->encapsulate(kp.public_key);

// Receiver
auto ss_receiver = kem->decapsulate(ct, kp.secret_key);

assert(ss_sender.secret == ss_receiver.secret);
```

`encapsulate` / `decapsulate` are `[[nodiscard]]`; ignoring the
return value draws a compiler warning (not an error: the build does not
use `-Werror`).

## Hybrid combiner

```
combined_ss = BLAKE2b-256(
    key = "nocturne-hybrid-kem-v1",
    x25519_ss || mlkem_ss || u32be(PROTOCOL_VERSION) || "encapsulation"
)
```

`PROTOCOL_VERSION` (`pqc::PROTOCOL_VERSION`, currently 4) is hashed in so
that a future combiner change is a signalled break, not a silent one.
The packet layer then derives the AEAD key as
`BLAKE2b-256(key = "nocturne-kem-tx-v4", combined_ss)`.

This is a project-specific construction, **not** the NIST SP 800-56C
Rev. 2 KDF (no approved hash, no FixedInfo), and it has no published
analysis. It also does not bind the KEM ciphertexts or public keys
(NKX-AUD-008): X25519 ignores the top bit of a public key (RFC 7748), so
flipping that bit in the ephemeral key gives a second ciphertext that
decapsulates to the same secret. Inside a Nocturne packet this does not
matter, because the KEM type and the whole ciphertext are part of the
AEAD associated data and any change fails authentication. If you use
`HybridKEM` on its own, put the ciphertext (and the recipient's public
key) into your own transcript or key derivation.

## Sizes at a glance

| Operation              | Classical | Hybrid | Pure ML-KEM |
|------------------------|-----------|--------|-------------|
| Public key             | 32 B      | 1600 B | 1568 B      |
| Secret key             | 32 B      | 3200 B | 3168 B      |
| Encapsulated ciphertext| 32 B      | 1601 B | 1568 B      |
| Shared secret (combined) | 32 B    | 32 B   | 32 B        |

The 32 B combined-secret size is constant, every mode keys the same
XChaCha20-Poly1305 AEAD. Code downstream of the combiner is
mode-agnostic.

## Performance ballpark

Measured on an AMD Ryzen 5950X, single-threaded, Release build:

| Operation                  | Classical | Hybrid | Pure ML-KEM |
|----------------------------|-----------|--------|-------------|
| `generate_keypair`         | ≈ 50 µs   | ≈ 110 µs | ≈ 80 µs   |
| `encapsulate`              | ≈ 75 µs   | ≈ 140 µs | ≈ 95 µs   |
| `decapsulate`              | ≈ 75 µs   | ≈ 140 µs | ≈ 95 µs   |

Hybrid is roughly the sum of X25519 and ML-KEM-1024, there's no
clever batching. Both halves run sequentially in the current
implementation; that's a measurable optimisation we haven't taken
because it would complicate the constant-time analysis.

## Failure modes

| Error                  | Cause |
|------------------------|-------|
| `KemTypeUnknown`       | Requested wire ID is not compiled in. Adversarial type byte from a malformed packet. |
| `KemSizeMismatch`      | `receiver_pk` size doesn't match the declared KEM type. |
| `KemEncapsulateFailed` | libsodium / liboqs internal failure (extremely rare; usually a build issue). |
| `KemDecapsulateFailed` | Ciphertext doesn't decapsulate against this secret key. Either a wrong key or active tampering. |

`KEMInterface` itself throws (`std::invalid_argument`,
`std::runtime_error`); `encrypt_packet_kem` / `decrypt_packet_kem`
catch those exceptions and return the typed errors above.
