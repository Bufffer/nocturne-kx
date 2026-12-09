<div align="center">
  <img src="assets/logo.svg" alt="Noc&lt;T&gt;::KX" width="480">
</div>

<br>

[![CI](https://github.com/Bufffer/nocturne-kx/actions/workflows/cmake.yml/badge.svg)](https://github.com/Bufffer/nocturne-kx/actions/workflows/cmake.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![C++23](https://img.shields.io/badge/C%2B%2B-23-blue)](#build)

Nocturne-KX is a C++23 cryptographic communication toolkit built around a hybrid post-quantum KEM, which is opt-in (`--kem hybrid`): the default, `--kem x25519`, is classical and not post-quantum. The hybrid KEM combines classical X25519 ECDH with ML-KEM-1024 (CRYSTALS-Kyber, NIST FIPS 203) through an X-Wing-style hash combiner, so recovering a packet key needs both. Packets can be signed with Ed25519, ML-DSA-87 (CRYSTALS-Dilithium, NIST FIPS 204) or both concatenated, in which case both signatures must verify. Every primitive comes from libsodium or liboqs, except in the TLS layer, which uses OpenSSL. The constructions built on top of them (the KEM combiner, the packet key schedule and format) are this project's own; they are not NIST SP 800-56C constructions and have not had an independent review.

It ships as one command-line binary, dynamically linked against libsodium, OpenSSL (TLS builds), the C++ runtime and liboqs (statically when CMake builds liboqs itself). Each invocation does one job and exits: there is no daemon, server mode or configuration file. It is a research prototype without an independent security audit.


## What it provides

**Hybrid PQC key exchange.** Three KEM modes: classical X25519, hybrid X25519 + ML-KEM-1024, and pure ML-KEM-1024. The receiver auto-detects the mode from the packet header; no out-of-band negotiation needed.

**Sender authentication (required by default).** Packets can carry a classical Ed25519 signature, a signature from the PQC signing path (ML-DSA-87, hybrid Ed25519+ML-DSA-87 or Ed25519), or both, each bound to its signer's key. `decrypt` requires a signer pinned with `--expect-signer` and/or `--expect-pqc-signer`, and prints the fingerprint of each pinned signer that verified. Every signature in the packet must verify, and a signature stripped on the way is detected through its binding, which the AEAD covers. Anonymous senders are accepted only with `--allow-unauthenticated`, which prints `sender: UNAUTHENTICATED`: anyone who has the receiver's public key can then make a packet that decrypts. The plaintext is written to a new owner-only file that replaces `--out` only once every check passed. Scripts that decrypted without a pin need a change: see the [migration guide](https://bufffer.github.io/nocturne-kx/guide/migration).

**Replay protection (opt-in).** With `--replay-db`, monotonic counters per (receiver, signer) are kept in an on-disk database encrypted under a key derived from a 32-byte MAC key file. The DB must be created once with `replay-db-init`, and the receiver must pin a signer (`--expect-signer` / `--expect-pqc-signer`). A second decrypt of the same packet returns `ReplayDetected` and exits 2. Each write goes to a new temporary file that is flushed to disk and renamed over the DB (on POSIX the directory is synced as well), and a process holds a lock on the DB while it uses it: another one waits up to 5 seconds, then fails. A DB is bound only to its MAC key, so any DB sealed under the same key can take its place: give every DB its own key (see below). Restoring an older copy of the DB is detected only with `--tpm-counter`, which despite its name is a plain counter file, not a TPM.

**Hash-chained audit log (limited).** With `--audit-log`, the CLI appends JSONL records whose BLAKE2b-256 hash is chained to the previous entry, optionally Ed25519-signed per record, and `audit-verify` checks the chain. Today it records only replay-DB rollback and counter-file failures plus an optional anchor record: encrypt and decrypt are not logged. Verification does not detect records cut from the end, and an unsigned log can be rewritten (NKX-AUD-020). See the [audit guide](https://bufffer.github.io/nocturne-kx/guide/audit).

**SIGMA-style handshake and Double Ratchet (library only).** The handshake layer runs a 3-message SIGMA-I style exchange (Ed25519 identities bound into a BLAKE2b transcript, X25519 ephemerals, MAC key confirmation). The separate Signal-style Double Ratchet has a DH ratchet, per-direction chains and a skipped-key store capped at 1000 entries; it is designed for forward secrecy, but nothing keys it from the authenticated handshake (`dr-demo` uses an unauthenticated exchange), its session files hold the state in plaintext, and it has not been reviewed. An authenticated session built from the two is planned for Phase 3. Neither is wired to the packet layer or the CLI beyond `hs-demo` and `dr-demo`. Packets themselves have no forward secrecy: they are encrypted to the receiver's long-term key. `encrypt` now refuses `--ratchet`, which never changed that (NKX-AUD-007); `decrypt` still reads packets made with it.

**PKCS#11 HSM signing.** The classical Ed25519 signing key can stay in a PKCS#11 token and sign there (`CKM_EDDSA`, through the v2.40 function list); KEM keys and PQC signing keys are always files. The `PKCS11HSM` class is tested in CI against SoftHSM2 only. For development the CLI also reads an Ed25519 key from a file (`FileHSM`), raw or in the passphrase-protected `NCHSM2` format (Argon2id-derived XChaCha20-Poly1305, passphrase via `NOCTURNE_HSM_PASSPHRASE`); nothing in the toolkit writes `NCHSM2` files.

**TLS 1.3 transport.** Optional OpenSSL transport layer with mTLS support and 4-byte big-endian length-prefixed framing. Mirrors the in-memory `MemoryTransport` used in tests. The client verifies the server by default (the chain against `--ca` or the system trust store, the name against `--sni` or `--host`), and the receiver bounds every wait and skips clients that fail; see [TLS transport](#tls-transport).

**Side channels.** Timing safety rests on the constant-time primitives in libsodium and liboqs, with `sodium_memcmp` for secret comparisons; the project adds no random delays, cache flushes or memory fences of its own (NKX-AUD-018). Key material is wiped with `sodium_memzero`, though not every copy (NKX-AUD-017).


## Build

**Dependencies**

| Tool | Version | Notes |
|---|---|---|
| CMake | >= 3.20 | |
| GCC or Clang | C++23 | `std::expected`, `std::span` |
| libsodium | >= 1.0.18 | |
| liboqs | >= 0.12.0 (0.16.0 recommended) | If not installed (or with `-DBUILD_LIBOQS=ON`), 0.16.0 is fetched, SHA-256 pinned, with ML-KEM-1024 and ML-DSA-87 only |
| OpenSSL | >= 3.0 | Optional, required for `ENABLE_TLS_TRANSPORT=ON` |
| Catch2 | v3 | Optional, required for `BUILD_TESTS=ON` |

```bash
# Debian / Ubuntu
sudo apt-get install -y build-essential cmake git pkg-config \
  libsodium-dev libssl-dev ninja-build

# macOS
brew install cmake libsodium openssl@3
```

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

The binary lands at `build/nocturne-kx`. Run `./build/nocturne-kx self-test` before doing anything else. It checks only the classical path (X25519 and Ed25519 key generation, key derivation, one X25519 packet round trip, an Ed25519 signature, a replay-DB store/read) and writes two scratch files to the current directory; it does not touch liboqs, HSMs or TLS. The hybrid round trip below is the first test of ML-KEM and ML-DSA.


## CLI quickstart

**Generate keys**

```bash
# Hybrid PQC receiver keypair (X25519 + ML-KEM-1024)
./build/nocturne-kx gen-receiver ./keys --kem hybrid
# -> receiver_hybrid_pk.bin (1600 B public), receiver_hybrid_sk.bin (3200 B secret)

# Hybrid PQC signer keypair (Ed25519 + ML-DSA-87)
./build/nocturne-kx gen-signer ./keys --sig-type hybrid
# -> sender_hybrid_sig_pk.bin (2624 B), sender_hybrid_sig_sk.bin (4960 B)
```

**Replay DBs** (once; optional, but replay protection is off without them)

```bash
# One 32-byte MAC key per DB, readable only by you, outside the DB's directory
(umask 077 && head -c 32 /dev/urandom > ./keys/tx.macsk)
(umask 077 && head -c 32 /dev/urandom > ./keys/rx.macsk)
./build/nocturne-kx replay-db-init --replay-db ./tx.db --mac-key ./keys/tx.macsk
./build/nocturne-kx replay-db-init --replay-db ./rx.db --mac-key ./keys/rx.macsk
```

Never give two DBs the same MAC key, and never swap or restore DB files. Until the DB format binds a store to its identity (planned, P2.2-01), a DB is bound only to its key: with one key shared by both, `mv tx.db rx.db` would reset the receiver's counters and every packet it had accepted would decrypt again. On Windows, restrict the key files to your account (for example with `icacls`).

**Encrypt**

```bash
echo "meet at midnight" | ./build/nocturne-kx encrypt \
  --rx-pk   ./keys/receiver_hybrid_pk.bin \
  --kem     hybrid \
  --pqc-sign-key  ./keys/sender_hybrid_sig_sk.bin \
  --pqc-sign-pk   ./keys/sender_hybrid_sig_pk.bin \
  --pqc-sig-type  hybrid \
  --aad     "session-7f3a" \
  --replay-db ./tx.db --mac-key ./keys/tx.macsk \
  --in /dev/stdin --out msg.pkt
# Encrypted (Hybrid X25519+ML-KEM-1024 + Hybrid-Ed25519-ML-DSA-87) -> "msg.pkt" (6457 bytes)
```

The packet carries a 70-byte fixed header, the 32-byte signer key id, the 1601 B KEM ciphertext (with a 5-byte type and length prefix), the AAD, the AEAD-encrypted payload with its 16 B tag, and the 4691 B hybrid signature. Variable-length fields are prefixed with a little-endian 32-bit length.

**Decrypt**

```bash
./build/nocturne-kx decrypt \
  --rx-pk ./keys/receiver_hybrid_pk.bin \
  --rx-sk ./keys/receiver_hybrid_sk.bin \
  --expect-pqc-signer ./keys/sender_hybrid_sig_pk.bin \
  --pqc-sig-type hybrid \
  --replay-db ./rx.db --mac-key ./keys/rx.macsk \
  --in msg.pkt --out plaintext
# Decrypted (PQC/KEM) -> "plaintext" (17 bytes)
# sender: Hybrid-Ed25519-ML-DSA-87 (--expect-pqc-signer) key fingerprint <BLAKE2b-256 of sender_hybrid_sig_pk.bin> (pinned, signature verified)

cat plaintext
# meet at midnight
```

**Replay rejection** (the same decrypt again)

```bash
./build/nocturne-kx decrypt \
  --rx-pk ./keys/receiver_hybrid_pk.bin \
  --rx-sk ./keys/receiver_hybrid_sk.bin \
  --expect-pqc-signer ./keys/sender_hybrid_sig_pk.bin \
  --pqc-sig-type hybrid \
  --replay-db ./rx.db --mac-key ./keys/rx.macsk \
  --in msg.pkt --out plaintext2
# ERR: ReplayDetected: replay detected: counter too small
# exit 2
```

**Audit chain verification**

```bash
./build/nocturne-kx audit-verify ./logs/audit.jsonl \
  --expect-signer ./keys/auditor_pk.bin
# Audit chain verification
#   file:             "./logs/audit.jsonl"
#   records checked:  3
#   ok:               yes
```


## KEM modes

| Mode | Flag | Ciphertext | Shared secret | Post-quantum |
|---|---|---|---|---|
| `x25519` | `--kem x25519` (default) | 32 B (ephemeral public key) | 32 B | No |
| `hybrid` | `--kem hybrid` | 1601 B (1 B version + 32 B X25519 + 1568 B ML-KEM) | 32 B (combined) | Yes |
| `mlkem` | `--kem mlkem` | 1568 B | 32 B | Yes (only) |

Hybrid mode derives the key with an X-Wing-style combiner, `BLAKE2b-256(ss_MLKEM || ss_X25519 || ct_X25519 || pk_X25519 || "NOCTURNE-HYBRID-KEM-v2")`, which binds the X25519 ephemeral key and the recipient's X25519 key (NKX-AUD-008). It is not the NIST SP 800-56C Rev. 2 KDF. The KEM ciphertext starts with its own version byte (5); ciphertexts from the earlier combiner (version 4) are rejected. Inside a packet the KEM type and ciphertext are also covered by the AEAD associated data. `hybrid` is the recommended mode, but the CLI default is `x25519`.


## HSM integration

Only the classical Ed25519 signing key can live in a PKCS#11 token. Point the signer at it with `hsm://<token_label>:<key_label>`:

```bash
export PKCS11_LIB=/usr/lib/softhsm/libsofthsm2.so
export NOCTURNE_HSM_PIN=1234
./build/nocturne-kx encrypt \
  --rx-pk ./keys/receiver_hybrid_pk.bin --kem hybrid \
  --sign-hsm-uri "hsm://NocturneToken:sender-key" \
  --in message.txt --out msg.pkt
```

The key pair must already exist on the token under that label, with a public-key object: the CLI does not create HSM keys, and it binds the public key into the packet.

Environment variables:

| Variable | Purpose |
|---|---|
| `PKCS11_LIB` | Path to the PKCS#11 shared library |
| `NOCTURNE_HSM_PIN` | HSM user PIN |
| `NOCTURNE_HSM_FIPS` | `1` sets a label that `get_status()` reports as `fips_mode`. Nothing is enforced: no slot or mechanism is refused |
| `NOCTURNE_HSM_PASSPHRASE` | Passphrase for FileHSM-encrypted keys (dev only) |

CI runs the `nocturne::hsm::PKCS11HSM` tests against a SoftHSM2 token; see the "SoftHSM PKCS#11 integration" step in [`.github/workflows/cmake.yml`](.github/workflows/cmake.yml). The CLI's `hsm://` path itself is not exercised by CI, and no other token has been tested.


## TLS transport

`tls-send` / `tls-recv` carry one packet made by `encrypt` over TLS 1.3; `decrypt` it afterwards.

```bash
# Receiver: waits for one packet, writes it, exits
./build/nocturne-kx tls-recv --port 9443 --bind 127.0.0.1 \
  --cert server.pem --key server-key.pem --out msg.pkt

# Sender, from another terminal
./build/nocturne-kx tls-send --host 127.0.0.1 --port 9443 \
  --ca ca.pem --sni localhost --in msg.pkt
```

`tls-send` verifies the server certificate by default: the chain against `--ca` (or the system trust store) and the name against `--sni` (or `--host`); `--insecure-skip-verify` turns this off for testing. `tls-recv` keeps listening until a client delivers a packet: a client that fails the handshake, stalls past a time limit or sends nothing is reported and skipped. Without `--bind` it listens on every interface, IPv4 and IPv6. The TLS layer requires `ENABLE_TLS_TRANSPORT=ON` at build time and OpenSSL >= 3.0.


## Documentation

Full documentation is at **[bufffer.github.io/nocturne-kx](https://bufffer.github.io/nocturne-kx/)**, including:

- Architecture and module map
- Wire format (every byte, in order)
- KEM and signature mode reference
- HSM setup with SoftHSM2
- Audit log internals
- Replay protection internals
- Full CLI reference


## Tests

```bash
cmake -B build -DBUILD_TESTS=ON
cmake --build build -j
cd build && ctest --output-on-failure
```

CI (GitHub Actions) runs on pushes and pull requests to `main`. The `CMake` workflow builds and runs the whole test suite on Linux (including a SoftHSM2 PKCS#11 test) and natively on Windows (MSYS2 UCRT64), runs it again under ASan, UBSan and TSan, fuzzes the packet parser with libFuzzer for two minutes, and runs cppcheck; any failure fails the run. Other workflows run CLI feature tests and scanners such as CodeQL, Trivy and Gitleaks. Grype fails the run on a high or critical finding and Dockle on a FATAL one, and a FOSSA analysis (run only when a FOSSA API key is configured) fails it if the analysis fails; clang-tidy and Trivy only report.


## Security

Every cipher, hash, MAC, signature, KEM and RNG call is a libsodium or liboqs call, except in the TLS layer (the TLS transport and the test-only syslog-over-TLS sender), which uses OpenSSL. The constructions that combine them (the X-Wing-style hybrid KEM combiner, the packet key schedule and format, the replay DB store, the handshake) are this project's own and have not had an independent review. Treat any hand-rolled cipher, hash or MAC in `src/` as a bug.

To report a vulnerability, email **serdarogluibrahim@gmail.com**. Do not open a public issue.


## Intellectual property

Copyright 2025-2026 Halil Ibrahim Serdaroglu. All rights reserved.

- Nocturne-KX is a trademark of Halil Ibrahim Serdaroglu

Source code is available under the [MIT License](LICENSE). Patent rights are reserved for the innovations described above.
