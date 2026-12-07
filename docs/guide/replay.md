---
title: Replay protection
description: How Nocturne-KX's bidirectional replay defence works.
---

# Replay protection

The classic replay defence is "remember the last counter; reject
anything ≤ that". Nocturne extends it in two ways:

1. **Bidirectional separation.** Sender→receiver and receiver→sender
   counters live in different prefix spaces inside the same on-disk
   database. An attacker can't exhaust one side's counter by replaying
   the other.
2. **MAC-protected on-disk store.** The DB file is encrypted with
   XChaCha20-Poly1305 and authenticated against a static AAD (the file
   version), so swapping in an attacker-controlled DB or truncating
   the file fails at load time, not at first false-accept.


## The defence in action

```bash
# First decrypt: counter advances to 1
./build/nocturne-kx decrypt \
  --rx-pk ./keys/receiver_hybrid_pk.bin \
  --rx-sk ./keys/receiver_hybrid_sk.bin \
  --expect-signer ./keys/sender_ed25519_pk.bin \
  --replay-db ./replay.db \
  --in msg.pkt --out plaintext
# ok

# Second decrypt of the same packet: rejected
./build/nocturne-kx decrypt \
  --rx-pk ./keys/receiver_hybrid_pk.bin \
  --rx-sk ./keys/receiver_hybrid_sk.bin \
  --expect-signer ./keys/sender_ed25519_pk.bin \
  --replay-db ./replay.db \
  --in msg.pkt --out /dev/null
# ERR: ReplayDetected: replay detected: counter too small
# exit 2
```

**A pinned sender is required.** Without `--expect-signer` (or
`--expect-pqc-signer`) the sender is anonymous: anyone holding the
receiver's public key can mint valid packets with any counter, so a
replay DB would be meaningless and could be pushed to `2^64-1` to lock
out legitimate traffic. `--replay-db` without a pinned signer therefore
fails closed with `ReplaySenderUnauthenticated`.

A stale counter is rejected before any decryption (read-only check). A
new counter is recorded only **after** the AEAD tag verifies, so a
forged or corrupted packet can never advance the stored counter. Counters
are scoped per (receiver, signer, session id).

**Signer binding.** A signed packet carries its signer's identity (the
Ed25519 public key and/or a 32-byte PQC key id) inside the AEAD
associated data and the signed region. A receiver that pins a signer
rejects packets bound to anyone else with `SignerBindingMismatch`, so a
second correspondent the receiver also trusts cannot strip Alice's
signature and re-sign her packet. That is what makes per-signer counters
safe: several senders can share one receiver DB without blocking each
other, and a packet always maps to the same counter scope no matter
which subset of its signers the receiver pins.

**Bidirectional separation in practice:** if Alice sends to Bob and Bob
sends back to Alice, both counters are tracked independently under the
same DB. An attacker cannot exhaust Bob's counter by replaying Alice's
outbound packets.

## On-disk format

```
[8B version | MSB=encryption-flag] [24B nonce] [4B ct_len] [AEAD ct]
```

- `version` is the file format version. The high bit doubles as the
  "encrypted" flag, a non-encrypted dev DB has the high bit clear
  and skips the AEAD block.
- `nonce` is fresh on every write.
- `ct` is `XChaCha20-Poly1305(key, nonce, plaintext, aad=version)`.
  AAD pinning means a v1 ciphertext can't be replayed against a v2
  reader.

Atomicity: writes go to `&lt;path&gt;.tmp`, then `rename(2)` over the live
file. Crash-during-write leaves the previous DB intact.

## API surface

```cpp
#include "src/security/inline/replay_db.hpp"

nocturne::ReplayDB rdb(
    "/var/lib/nocturne/replay.db",          // path
    "/run/nocturne/replay.macsk",           // MAC key (optional but recommended)
    std::nullopt                             // external monotonic counter (TPM)
);

// Tracked per (receiver_pk, session_id) tuple
const bool seen = rdb.has_seen(receiver_pk, session_id, counter);
if (seen) return std::unexpected{Error{ErrorCode::ReplayDetected, "counter ≤ last seen"}};
rdb.record(receiver_pk, session_id, counter);
```

`record` is atomic against the file; `has_seen` is a pure read with
no side effects.

::: warning Not thread-safe
`ReplayDB` is single-writer by design. Running two encrypt processes
against the same DB file is undefined behaviour. Coordinate at the
policy layer (one daemon, or a flock).
:::

## TPM-backed monotonic counter

For deployments that need rollback resistance against a malicious
filesystem (think: container migration, snapshot restore), pass a TPM
or PSA counter path:

```bash
./build/nocturne-kx encrypt \
  --replay-db /var/lib/nocturne/replay.db \
  --tpm-counter /dev/tpm0/counter-7 \
  ...
```

The DB's logical counter is then bound to the TPM's hardware
monotonic counter, any rollback that drops the DB below the TPM
value is detected on the next read.

The first write with `--tpm-counter` also records the binding inside
the DB's encrypted, authenticated content. From then on the DB refuses
to open without `--tpm-counter`, or when the counter file is missing,
so rollback detection cannot be dropped by leaving the option out.

## CLI commands

The replay DB is updated automatically by `encrypt` and `decrypt`. There
is no separate management command. To inspect a DB's state you can
examine it indirectly:

```bash
# Check that the DB is readable and AEAD-intact (self-test covers this)
./build/nocturne-kx self-test

# A failed decrypt with ReplayDetected means the DB counter is ahead of
# the packet counter (the packet has already been processed)
./build/nocturne-kx decrypt ... 2>&1 | grep -c ReplayDetected
```

To reset state for a session (e.g. after a key rotation), delete the
DB file and let it be recreated on the next encrypt/decrypt. This is
safe only when all senders have also rotated keys so pre-rotation
ciphertexts cannot be replayed against a clean DB.

## Failure mode

When the DB rejects a packet you'll see:

```
ReplayDetected: counter 42 ≤ last seen 42 for session 7f3a
exit 2
```

`exit 2` is grep-stable for CI assertions. The `[pqc]` and
`[hsm]` test suites both assert it on tampered inputs.
