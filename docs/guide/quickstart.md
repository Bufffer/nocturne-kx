---
title: Quickstart
description: Build Nocturne-KX from source, generate a hybrid PQC keypair, and run an encrypt → decrypt roundtrip in under five minutes.
---

# Quickstart

This walks you from `git clone` to a working hybrid post-quantum encrypt /
decrypt roundtrip. CI builds and tests it on Ubuntu and natively on
Windows (MSYS2 UCRT64); macOS is not covered by CI. Under WSL2 the
Linux recipe applies.


::: tip Time budget
Five minutes if libsodium is already installed; ten if you need
`liboqs` to fetch-and-build via CMake's `FetchContent` fallback.
:::

## Prerequisites

| Tool        | Version | Why                                                    |
|-------------|---------|--------------------------------------------------------|
| CMake       | ≥ 3.20  | Single canonical `CMakeLists.txt` (v4.0.0)             |
| GCC or Clang| C++23   | `std::expected`, `std::span`, designated initialisers  |
| libsodium   | ≥ 1.0.18| Every classical primitive                              |
| liboqs      | ≥ 0.12.0| 0.16.0 auto-fetched (SHA-256 pinned) if not installed  |
| OpenSSL     | ≥ 3.0   | Optional, only if `ENABLE_TLS_TRANSPORT=ON`           |

```bash
# Debian / Ubuntu
sudo apt-get update
sudo apt-get install -y \
  build-essential cmake git pkg-config \
  libsodium-dev libssl-dev catch2 ninja-build
```

```bash
# macOS (Homebrew)
brew install cmake libsodium openssl@3 catch2
```

## Build

```bash
git clone https://github.com/Bufffer/nocturne-kx.git
cd nocturne-kx

cmake -B build \
  -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_TESTS=ON \
  -DENABLE_PQC=ON \
  -DENABLE_TLS_TRANSPORT=ON

cmake --build build -j
```

The resulting binary lives at `build/nocturne-kx`. Sanity check:

```bash
./build/nocturne-kx self-test
```

If `self-test` reports any failure, **stop** and open an issue.
It covers only the classical path (X25519, Ed25519, one packet round
trip, the replay DB store); the hybrid steps below are the first
exercise of ML-KEM and ML-DSA.

## Generate hybrid PQC keys

Hybrid mode runs X25519 *and* ML-KEM-1024, then hashes both shared
secrets together with the X25519 ciphertext and public key (an
X-Wing-style combiner), so recovering a packet key needs both. (It is
not an SP 800-56C KDF; see [KEM modes](../pqc/kem#hybrid-combiner).)

```bash
./build/nocturne-kx gen-receiver ./keys --kem hybrid
# → receiver_hybrid_pk.bin (1600 B), receiver_hybrid_sk.bin (3200 B)

./build/nocturne-kx gen-signer ./keys --sig-type hybrid
# → sender_hybrid_sig_pk.bin (2624 B), sender_hybrid_sig_sk.bin (4960 B)
```

::: warning Key hygiene
The secret keys end up as raw bytes on disk, readable only by you
(mode 0600, or an owner-only ACL on Windows). An HSM can hold only the
classical Ed25519 signing key (`--sign-hsm-uri hsm://token:label`,
PKCS#11); the KEM and PQC signing keys always stay in files. The
[HSM guide](./hsm) walks through SoftHSM2.
:::

## Create the replay databases

Replay protection is opt-in and needs a DB on each side, created once,
each with its own 32-byte MAC key. Create the keys readable only by you
and keep them outside the DBs' directory:

```bash
(umask 077 && head -c 32 /dev/urandom > ./keys/tx.macsk)
(umask 077 && head -c 32 /dev/urandom > ./keys/rx.macsk)
./build/nocturne-kx replay-db-init --replay-db ./tx.db --mac-key ./keys/tx.macsk
./build/nocturne-kx replay-db-init --replay-db ./rx.db --mac-key ./keys/rx.macsk
```

::: warning One key per DB; never swap DB files
Until the DB format binds a store to its identity (planned, P2.2-01), a
DB is bound only to its MAC key: any DB sealed under the same key opens
in its place. With one key shared by `tx.db` and `rx.db`,
`mv tx.db rx.db` would reset the receiver's counters, and every packet
it had accepted would decrypt again. Never share a MAC key between DBs,
and never swap or restore DB files. On Windows, restrict the key files
to your account (for example with `icacls`).
:::

## Encrypt

```bash
echo "meet at midnight" | ./build/nocturne-kx encrypt \
  --rx-pk ./keys/receiver_hybrid_pk.bin \
  --kem hybrid \
  --pqc-sign-key ./keys/sender_hybrid_sig_sk.bin \
  --pqc-sign-pk ./keys/sender_hybrid_sig_pk.bin \
  --pqc-sig-type hybrid \
  --aad "session-7f3a" \
  --replay-db ./tx.db --mac-key ./keys/tx.macsk \
  --in /dev/stdin --out ./msg.pkt
# Encrypted (Hybrid X25519+ML-KEM-1024 + Hybrid-Ed25519-ML-DSA-87) -> "./msg.pkt" (6457 bytes)

# 70 B fixed header + 32 B signer key id + 1606 B KEM block
# + 8 B lengths + 12 B aad + 33 B AEAD ciphertext + 4696 B signature block
```

What just happened, in plain English:

1. The CLI loaded the receiver's hybrid public key (1600 B).
2. It ran `pqc::HybridKEM::encapsulate` to produce a 1601 B ciphertext
   and a 32 B combined shared secret: BLAKE2b-256 over the ML-KEM-1024
   and X25519 shared secrets, the X25519 ephemeral key, the receiver's
   X25519 key and the label `NOCTURNE-HYBRID-KEM-v2` (an X-Wing-style
   combiner).
3. A key derived from the combined secret keyed XChaCha20-Poly1305 over
   the plaintext; the header, the KEM ciphertext and `--aad` are
   authenticated as associated data.
4. A hybrid Ed25519 ⊕ ML-DSA-87 signature was computed over the
   serialised packet with the signature fields cleared; the signer's key
   id is bound into the packet.
5. The sender's counter for this receiver was advanced in `./tx.db` and
   written into the packet.

The packet has no forward secrecy: anyone who later obtains
`receiver_hybrid_sk.bin` can decrypt it.

## Decrypt

The receiver auto-detects the KEM mode from the flags byte, no
`--kem` needed. The signer must be pinned: `--expect-pqc-signer` for the
hybrid signature here (`--expect-signer` for an Ed25519 one). Without a
pin `decrypt` refuses to run, unless `--allow-unauthenticated` accepts
packets from anyone. The last line names the verified signer: the
fingerprint is the BLAKE2b-256 hash of the pinned key file
(`b2sum -l 256 ./keys/sender_hybrid_sig_pk.bin`). The plaintext file is
created owner-only.

```bash
./build/nocturne-kx decrypt \
  --rx-pk ./keys/receiver_hybrid_pk.bin \
  --rx-sk ./keys/receiver_hybrid_sk.bin \
  --expect-pqc-signer ./keys/sender_hybrid_sig_pk.bin \
  --pqc-sig-type hybrid \
  --replay-db ./rx.db --mac-key ./keys/rx.macsk \
  --in ./msg.pkt --out ./plaintext
# Decrypted (PQC/KEM) -> "./plaintext" (17 bytes)
# sender: Hybrid-Ed25519-ML-DSA-87 (--expect-pqc-signer) key fingerprint 3f9a… (pinned, signature verified)

cat ./plaintext
# meet at midnight
```

## Prove replay protection

Running the same decrypt again is rejected. The pinned signer is
required: `--replay-db` cannot be combined with
`--allow-unauthenticated`, since anonymous senders have no counter of
their own.

```bash
./build/nocturne-kx decrypt \
  --rx-pk ./keys/receiver_hybrid_pk.bin \
  --rx-sk ./keys/receiver_hybrid_sk.bin \
  --expect-pqc-signer ./keys/sender_hybrid_sig_pk.bin \
  --pqc-sig-type hybrid \
  --replay-db ./rx.db --mac-key ./keys/rx.macsk \
  --in ./msg.pkt --out ./stolen.txt
# ERR: ReplayDetected: replay detected: counter too small
# exit 2
```

You've now exercised the full hybrid PQC path end-to-end. Next stops:

- [Architecture](../architecture), modules, threading model, libsodium boundary.
- [HSM integration](./hsm), keeping the Ed25519 signing key on a PKCS#11 token.
- [Wire format](./wire-format), every byte explained.
- [CLI reference](../cli/), every subcommand and flag.
