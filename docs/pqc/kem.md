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
ss = BLAKE2b-256(ss_M || ss_X || ct_X || pk_X || "NOCTURNE-HYBRID-KEM-v2")
```

`ss_M` is the ML-KEM-1024 shared secret, `ss_X` the X25519 shared
secret, `ct_X` the sender's ephemeral X25519 public key as sent and
`pk_X` the receiver's X25519 public key. This is the X-Wing structure
(draft-connolly-cfrg-xwing-kem) with BLAKE2b-256 in place of SHA3-256
and ML-KEM-1024 in place of ML-KEM-768. It is not X-Wing itself, so
X-Wing's test vectors do not apply, and it is not a NIST SP 800-56C R2
KDF. Hashing `ct_X` and `pk_X` binds the X25519 half to its ciphertext
and recipient. The hybrid ciphertext starts with a version byte (5);
version 4 (the earlier combiner, which hashed neither) and any other
value are rejected, so a combiner change is a signalled break, not a
silent one.

The packet layer then derives the AEAD key as
`BLAKE2b-256(key = "nocturne-kem-tx-v4", ss)`. Inside a Nocturne packet the
KEM type and the whole ciphertext are also part of the AEAD associated
data, so any change to them fails authentication.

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
| `KemEncapsulateFailed` | The receiver public key was refused: its X25519 half is a low-order point, or its ML-KEM half fails liboqs's FIPS 203 key check (corrupted or malicious key file). Otherwise a libsodium / liboqs internal failure (extremely rare; usually a build issue). |
| `KemDecapsulateFailed` | The KEM refused the ciphertext or the secret key before deriving a key: a hybrid ciphertext version other than 5 (4: written by a build before the X-Wing-style combiner, so decrypt it with that build and re-encrypt; any other value: a damaged or tampered packet), a low-order X25519 ephemeral key (tampered or malicious packet), or an ML-KEM secret key that liboqs's FIPS 203 key check rejects (corrupted key file). A well-formed but wrong secret key, and other changes to the ciphertext, give `AeadAuthFailed` instead. With a pinned signer, tampering is caught first, as `SignatureVerifyFailed`. |

`KEMInterface` itself throws (`std::invalid_argument`,
`std::runtime_error`); `encrypt_packet_kem` / `decrypt_packet_kem`
catch those exceptions and return the typed errors above.
