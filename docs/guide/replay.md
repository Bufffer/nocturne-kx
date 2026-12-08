---
title: Replay protection
description: How Nocturne-KX's opt-in replay defence works, what it needs, and where it stops.
---

# Replay protection

The classic replay defence is "remember the last counter; reject
anything ≤ that". Nocturne-KX implements it with an encrypted on-disk
database. It is **off unless you ask for it**: `decrypt` checks
counters only with `--replay-db`.

What the defence needs:

1. **A DB created once** with `replay-db-init`. `encrypt` and `decrypt`
   refuse a missing DB instead of silently starting from zero.
2. **A MAC key**: an existing 32-byte file that you create, passed as
   `--mac-key` every time. The DB is encrypted under a key derived from it.
3. **A pinned signer on the receiver** (`--expect-signer` or
   `--expect-pqc-signer`). Without one, anyone holding the receiver's
   public key could mint packets with any counter, so `decrypt` refuses
   with `ReplaySenderUnauthenticated`.
4. **A replay DB on the sender**, so that its counters survive restarts
   and clock changes. Without one, `encrypt` uses a clock counter
   (microseconds since the Unix epoch, strictly increasing within a
   process), which a receiver accepts as long as the sender's clock never
   steps backwards.

## The defence in action

```bash
head -c 32 /dev/urandom > ./keys/replay.macsk
./build/nocturne-kx replay-db-init --replay-db ./rx.db --mac-key ./keys/replay.macsk

# First decrypt: accepted, the counter is recorded
./build/nocturne-kx decrypt \
  --rx-pk ./keys/receiver_hybrid_pk.bin \
  --rx-sk ./keys/receiver_hybrid_sk.bin \
  --expect-signer ./keys/sender_ed25519_pk.bin \
  --replay-db ./rx.db --mac-key ./keys/replay.macsk \
  --in msg.pkt --out plaintext

# Second decrypt of the same packet: rejected
./build/nocturne-kx decrypt ...same arguments...
# ERR: ReplayDetected: replay detected: counter too small
# exit 2
```

A stale counter is rejected before any decryption (read-only check). A
new counter is recorded only **after** the AEAD tag verifies, so a
forged or corrupted packet can never advance the stored counter. The
check and the update happen under one lock, so two threads of one
process cannot both accept the same packet. Counters are scoped per
(receiver, signer, session id); the CLI always uses the empty session id.
Because the stored value only grows, a packet that arrives after a newer
one from the same signer is rejected too. A jump of more than 1000 only
prints a warning.

**Signer binding.** A signed packet carries its signer's identity (the
Ed25519 public key and/or a 32-byte PQC key id) inside the AEAD
associated data and the signed region. A receiver that pins a signer
rejects packets bound to anyone else with `SignerBindingMismatch`, so a
second correspondent the receiver also trusts cannot strip Alice's
signature and re-sign her packet. That is what makes per-signer counters
safe: several senders can share one receiver DB without blocking each
other, and a packet always maps to the same counter scope no matter
which subset of its signers the receiver pins.

**Sender and receiver counters stay apart.** A host that both sends
and receives can use one DB file: the sender's counters (keyed by the
receiver's public key) and the receiver's per-signer scopes use
different key prefixes and never share a counter.

## On-disk format

```
[8B version | MSB=encryption-flag] [24B nonce] [4B ct_len] [AEAD ct]
```

- `version` grows by one on every write. The high bit marks the
  encrypted format. An older unencrypted format (`[version][json_len]
  [json][BLAKE2b MAC]`) is still accepted when loading.
- `nonce` is fresh on every write.
- `ct` is XChaCha20-Poly1305 over the counter table, with the version as
  associated data, under `BLAKE2b-256(key = "replaydb-enc", mac_key)`.
  Without the MAC key nobody can forge or edit a DB.

Atomicity: every write goes to a new temporary file with a random name
(`<path>.tmp-<hex>`), which is flushed to disk and then renamed over
the live file; on POSIX the directory is synced as well. A crash leaves
either the previous DB or the new one intact, at worst next to a stray
temporary file.

## Rollback and the external counter file

The MAC key stops forgery, not rollback: an attacker who can write to the
directory can put back an **older valid copy** of the DB, and every
packet accepted since that copy becomes acceptable again.
`--tpm-counter <file>` detects this:

```bash
./build/nocturne-kx decrypt ... \
  --replay-db /var/lib/nocturne/rx.db --mac-key /etc/nocturne/replay.macsk \
  --tpm-counter /var/lib/nocturne-counter/rx.ctr
```

Despite its name, the option takes a **plain file**: an 8-byte
little-endian copy of the DB version, written (via a uniquely named temporary file and
a rename) after every DB write. Opening a DB whose version is below the
file's value fails with "rollback detected"; `replay-db-init` refuses
while the file shows earlier history. Nothing talks to a TPM. Whoever
can replace the DB can usually replace this file too, unless you keep it
on storage the attacker cannot roll back. Pass the same option to every
`encrypt` and `decrypt` that uses the DB: a run without it neither checks
nor advances the file.

The first write with `--tpm-counter` also records the binding inside the
DB's encrypted, authenticated content. From then on the DB refuses to open
without `--tpm-counter`, or when the counter file is missing, so rollback
detection cannot be dropped by leaving the option out. Copies of the DB
written before that first bound write are not protected this way.

## API surface

```cpp
#include "src/security/inline/replay_db.hpp"

nocturne::ReplayDB rdb(
    "/var/lib/nocturne/rx.db",              // must exist (ReplayDbOpen::ExistingOnly)
    "/etc/nocturne/replay.macsk",           // 32-byte MAC key file
    std::nullopt                            // optional external counter file
);

// Read-only check, then commit after the packet authenticates.
const std::uint64_t last = rdb.get_scoped(rx_hex, sender_hex, session_id);
if (counter <= last) { /* ReplayDetected */ }
// ... decrypt and verify ...
if (!rdb.advance_scoped(rx_hex, sender_hex, session_id, counter)) { /* ReplayDetected */ }
```

`advance_scoped` raises the stored counter only if `counter` is strictly
greater, and persists before returning; if persisting throws, the
in-memory value is rolled back. Every public method takes an internal
mutex.

::: warning One process at a time
`ReplayDB` is thread-safe: share one object between threads. Processes
cannot use one DB file at the same time, whatever they do with it (two
decrypts, or an encrypt and a decrypt sharing the file): the first one
holds `<path>.lock` until it is done, and another waits up to 5 seconds
and then fails with `replay db is in use by another process`. Run them
one after another, or put one daemon in front of the DB.
:::

## CLI commands

`replay-db-init --replay-db <path> --mac-key <file>` creates an empty
DB and refuses to overwrite an existing one. There is no command to
inspect or reset a DB.

To start over (for example after rotating every key), delete the DB and
run `replay-db-init` again. That re-opens the replay window for every
packet ever accepted, so do it only when no old packet can still decrypt
(all senders and receivers have rotated keys). With `--tpm-counter`,
`replay-db-init` refuses until you also remove the counter file.

## Failure modes

| Message | Meaning |
|---------|---------|
| `ERR: ReplayDetected: replay detected: counter too small` | The counter is not above the last one accepted for this signer. |
| `ERR: ReplaySenderUnauthenticated: ...` | `--replay-db` without `--expect-signer` / `--expect-pqc-signer`. |
| `ERR: SignatureMissing: ...` | The packet carries no signature from the pinned signer (unsigned packets have no counter scope). |
| `ERR: replay DB '...' not found; create it once with: ...` | Run `replay-db-init` first. |
| `ERR: --replay-db requires --mac-key ...` | Pass the MAC key file. |
| `ERR: replaydb rollback detected by external counter` | The DB is older than the `--tpm-counter` file. |

All of them exit with status 2. The CLI end-to-end test
(`tests/e2e/cli_e2e.sh`) checks the replay, restart, missing-DB,
overwrite and unpinned-sender cases; `--tpm-counter` is covered only by
unit tests (`packet-security-test`).
