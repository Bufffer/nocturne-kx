---
title: Replay protection
description: How Nocturne-KX's opt-in replay defence works, what it needs, and where it stops.
---

# Replay protection

The classic replay defence is "remember the last counter; reject
anything ≤ that". Nocturne keeps that counter per (receiver, signer,
session) in a replay DB. It is **off unless you ask for it**: `decrypt`
checks counters only with `--replay-db`, and only for packets from a pinned
signer (`--expect-signer` or `--expect-pqc-signer`): without one, anyone
holding the receiver's public key could mint packets with any counter, so
`decrypt` refuses `--replay-db` together with `--allow-unauthenticated`
(a usage error; the library returns `ReplaySenderUnauthenticated`). Replay
protection is a property separate from sender authentication and from
ciphertext integrity. The DB extends the idea in two ways:

1. **Bidirectional separation.** Sender→receiver and receiver→sender
   counters live in different prefix spaces inside the same on-disk
   database. An attacker can't exhaust one side's counter by replaying
   the other.
2. **MAC-protected on-disk store.** The DB file is encrypted with
   XChaCha20-Poly1305 and authenticated together with its version (a
   count of its writes), so swapping in an attacker-made DB or
   truncating the file fails at load time, not at first false-accept.
   A DB sealed under the same MAC key does load in its place, though:
   until the format binds a DB to its identity (planned, P2.2-01), a DB
   is bound only to its key. Give every DB its own key.

## Creating a replay DB

A replay DB is created once, explicitly. `encrypt` and `decrypt` refuse
a missing one instead of silently restarting every counter at zero:
deleting the file used to make every old packet acceptable again.

```bash
(umask 077 && mkdir -p keys && head -c 32 /dev/urandom > keys/replay.macsk)   # this DB's own MAC key: 32 bytes, owner-only, not next to the DB
./build/nocturne-kx replay-db-init --replay-db ./replay.db --mac-key ./keys/replay.macsk
```

`--replay-db` always needs `--mac-key`, and the key file must hold
exactly 32 bytes. `replay-db-init` refuses to overwrite an existing DB.
The new DB is written in full to a temporary file and only then given
its name, without replacing anything: of two concurrent inits exactly
one succeeds, and a crash leaves no empty or half-written DB behind, at
most a stray `<path>.tmp-<hex>`. Run the init again.

## The defence in action

```bash
# First decrypt: accepted, and the DB records the packet's counter
./build/nocturne-kx decrypt \
  --rx-pk ./keys/receiver_hybrid_pk.bin \
  --rx-sk ./keys/receiver_hybrid_sk.bin \
  --expect-signer ./keys/sender_ed25519_pk.bin \
  --replay-db ./replay.db --mac-key ./keys/replay.macsk \
  --in msg.pkt --out plaintext
# Decrypted (PQC/KEM) -> "plaintext" (...)
# sender: Ed25519 (--expect-signer) key fingerprint ... (pinned, signature verified)

# Second decrypt of the same packet: rejected, and plaintext2 is not created
./build/nocturne-kx decrypt \
  --rx-pk ./keys/receiver_hybrid_pk.bin \
  --rx-sk ./keys/receiver_hybrid_sk.bin \
  --expect-signer ./keys/sender_ed25519_pk.bin \
  --replay-db ./replay.db --mac-key ./keys/replay.macsk \
  --in msg.pkt --out plaintext2
# ERR: ReplayDetected: replay detected: counter too small
# exit 2
```

**A pinned sender is required.** Without `--expect-signer` (or
`--expect-pqc-signer`) the sender is anonymous: anyone holding the
receiver's public key can mint valid packets with any counter, so a
replay DB would be meaningless and could be pushed to `2^64-1` to lock
out legitimate traffic. `--replay-db` without a pinned signer therefore
fails closed.

A stale counter is rejected before any decryption (read-only check). A
new counter is recorded only **after** the sender is authenticated and
the AEAD tag verifies, so a forged or corrupted packet can never advance
the stored counter. The CLI records it later still: only once the
plaintext is written to a temporary file next to `--out` and flushed to
disk and `--out` is known to be replaceable, and before that file is
renamed over `--out` (NC-10). A decrypt that fails before the commit
(its output cannot be written, or `--out` cannot be replaced) therefore
records nothing and leaves the packet acceptable, and the DB stays
locked against other processes from the check to the commit, so two
processes cannot both accept one packet. After the commit only a race, a
crash and the few cases that [`decrypt`](../cli/decrypt#output) lists
(such as a program running from `--out` on Windows, or an immutable file
on POSIX) can stop the rename; that one message is then lost: it is
never accepted again. Counters are scoped per (receiver, signer,
session id).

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

## Where counters come from

A sender with `--replay-db` takes the next value of one sequence per
receiver key: 1, 2, 3, ... A sender without one uses the wall clock in
microseconds since the Unix epoch (about 1.8 × 10<sup>15</sup> today),
raised by one when the clock has not moved. A receiver accepts any
counter above the last one it accepted from that signer; gaps are fine
and pass silently.

::: warning Pick one counter source per sender, and keep its DB
A receiver remembers the highest counter it accepted per signer and
session, for good. So it rejects every later packet, as a replay, from a
sender that:

- sent even one packet without `--replay-db` (a clock counter) and then
  switched to a DB, whose counters start at 1;
- lost its DB, or re-created it with `replay-db-init`: the new DB starts
  at 1 again;
- uses clock counters and whose clock went back (or was ahead and got
  corrected), until the clock passes the last counter accepted.

The CLI has no option to raise a counter or to choose a session id.
Recovery takes a new signing key for that sender (a fresh scope at every
receiver), or a new receiver DB, which accepts every earlier packet
again. Back up sender DBs.
:::

A sender with a DB takes its counter, and writes the DB, before it
checks its signer. An `encrypt` that then fails (an unhealthy HSM, a
signer without a public key, a PQC key of the wrong size) uses up one
counter value and one DB write; receivers accept the gap.

## One process at a time

::: warning One process at a time
`ReplayDB` is thread-safe: share one object between threads. Processes
cannot use one DB file at the same time, whatever they do with it (two
decrypts, or an encrypt and a decrypt sharing the file): the first one
holds `<path>.lock` until it is done, and another waits up to 5 seconds
and then fails with `replay db is in use by another process`. Run them
one after another, or put one daemon in front of the DB.
:::

The CLI holds the lock for one command; a library caller holds it for
as long as its `ReplayDB` object lives, so a second object on the same
file, even in the same process, waits as well. The lock file stays next
to the DB: never delete it while the DB may be in use. Anyone who can
open it can hold the lock and stall the DB, so keep the DB's directory
private.

## On-disk format

```
[8B version | MSB=encryption-flag] [24B nonce] [4B ct_len] [AEAD ct]
```

- `version` counts the DB's writes. The high bit doubles as the
  "encrypted" flag: a legacy unencrypted dev DB has it clear, and a
  BLAKE2b MAC instead of the AEAD block.
- `nonce` is fresh on every write.
- `ct` is `XChaCha20-Poly1305(key, nonce, content, aad=version)`, with
  `key = BLAKE2b(MAC key, "replaydb-enc")`. Because the version is
  authenticated, an older file cannot pass as a newer one.
- `content` is one `key:counter` line per scope, plus the line
  `#counter-bound:1` in a DB bound to an external counter (see below).
  Metadata this version does not understand is refused, never skipped.
  Through the library API, a scope key part that contains CR, LF or NUL
  is refused, so a caller's string cannot inject lines.
- The file is at most 64 MiB (about 350,000 scopes). A larger one is
  refused before it is read, and a write that would exceed the limit
  fails.

Atomicity: every write rewrites the whole DB into a new temporary file
with a random name (`<path>.tmp-<hex>`), which is flushed to disk and
then renamed over the live file; on POSIX the directory is synced as
well. A crash leaves either the previous DB or the new one intact, at
worst next to a stray temporary file.

## API surface

```cpp
#include "src/protocol/messaging.hpp"   // brings in replay_db.hpp

const std::filesystem::path db  = "/var/lib/nocturne/replay.db";
const std::filesystem::path mac = "/etc/nocturne/replay.mac";

// Once: create the DB. Refused if it exists.
{ const nocturne::ReplayDB created{db, mac, std::nullopt, nocturne::ReplayDbOpen::CreateNew}; }

// Every run: open it (refused if missing) and hand it to decrypt.
nocturne::ReplayDB rdb{db, mac};
auto r = nocturne::decrypt_packet(rx_pk, rx_sk, packet,
                                  {.expected_signer_ed25519_pk = alice_pk, .replay_db = &rdb});
if (!r && r.error().code == nocturne::ErrorCode::ReplayDetected) { /* a replay */ }
// r->replay.status() is ReplayStatus::Recorded: the counter is stored.

// To record the counter only once the plaintext is stored, defer it:
auto d = nocturne::decrypt_packet(rx_pk, rx_sk, packet,
                                  {.expected_signer_ed25519_pk = alice_pk, .replay_db = &rdb,
                                   .replay_commit = nocturne::ReplayCommit::Deferred});
if (d) {
    store(d->plaintext);              // may fail: the packet stays acceptable
    if (auto s = d->replay.commit(); !s) { /* ReplayDetected: another decrypt won */ }
}
```

Keep the same `ReplayDB` open from decrypt to `commit()`: it holds the
store's inter-process lock for its lifetime.

The third constructor argument is the external counter file (below).
One level down, `advance_scoped(rx, sender, session, counter)` raises a
scope's counter in one locked step and returns `false` for a counter
that is not above the stored one, `get_scoped` reads it, and
`next_scoped` hands a sender its next counter. `advance_scoped` and
`next_scoped` persist before they return; if that fails, the in-memory
value is rolled back and the exception propagates.

## External monotonic counter (`--tpm-counter`)

Restoring an older copy of the DB (a snapshot restore, a container
migration) would make the packets accepted since then acceptable again.
An external counter file catches that:

```bash
./build/nocturne-kx --tpm-counter /mnt/witness/replay.ctr \
  replay-db-init --replay-db /var/lib/nocturne/replay.db --mac-key ./keys/replay.macsk
./build/nocturne-kx decrypt ... \
  --replay-db /var/lib/nocturne/replay.db --mac-key ./keys/replay.macsk \
  --tpm-counter /mnt/witness/replay.ctr
```

- Despite the option's name, nothing talks to a TPM. The counter is a
  plain 8-byte file holding the DB's version, replaced by a rename on
  every write, so its directory must be writable. It is not
  authenticated: whoever can rewrite it can roll the DB back anyway. Put
  it on storage the DB's attacker cannot write (another volume, a remote
  witness).
- A DB whose version is below the counter is refused (`replaydb
  rollback detected by external counter`), and so is `replay-db-init`
  while the counter shows an earlier DB (it was deleted).
- `replay-db-init` creates the counter file. Every other command given
  `--tpm-counter` needs it to exist: a missing file (a volume not
  mounted, a deleted file) is refused, never re-created. To add a
  counter to an existing DB, create the file with 8 zero bytes
  (`head -c 8 /dev/zero > replay.ctr`) and pass `--tpm-counter` from
  then on.
- The first write with `--tpm-counter` binds the DB: it records
  `#counter-bound:1` in its authenticated content and from then on
  refuses to open without `--tpm-counter`.

::: warning What the binding does not cover
Copies of the DB written before its first bound write (every backup
from before the counter was introduced, or a DB re-created without
`--tpm-counter`) carry no binding. Restored and opened **without**
`--tpm-counter`, they open, and every packet accepted since they were
written is accepted again. Always pass `--tpm-counter`, and retire such
backups.

The binding does not record which counter file it belongs to either:
any existing counter at or below the DB's version is accepted, and the
next write raises it. Never share one counter file between two DBs; a
write is refused once the counter is ahead of its DB.
:::

## Managing a DB

`replay-db-init` creates a DB, and `encrypt` and `decrypt` update it.
There is no command to inspect, edit or reset one.

To start over, for example after every sender rotated its signing key:
stop everything that uses the DB, delete the DB file and run
`replay-db-init` again. That is safe only when no pre-rotation packet
can still arrive: a new receiver DB accepts every old packet again, and
a new sender DB starts at 1 (see above). With `--tpm-counter`,
`replay-db-init` refuses while the counter shows the old DB; resetting
the counter as well is a deliberate step that gives up rollback
detection for that moment.

## Failure modes

| Message | Meaning |
| ------- | ------- |
| `ReplayDetected: replay detected: counter too small` | The counter is not above the last one accepted from this signer: a replay, an older packet, or a sender whose counters went back (see above). |
| `ReplayDetected: replay detected: counter already accepted` | A concurrent decrypt of the same packet won. |
| `replay db is in use by another process` | Another process held the DB for 5 seconds. |
| `replay DB '<path>' not found; create it once with: ...` | The DB was never created, or was deleted or moved. |
| `replay db already exists: refusing to overwrite it` | `replay-db-init` on an existing DB. |
| `replaydb rollback detected by external counter` | The DB is older than its counter: a restored copy. |
| `replay db: external monotonic counter file is missing` | `--tpm-counter` names a file that does not exist. |
| `replay db is bound to an external monotonic counter: refusing to open it without one` | A bound DB opened without `--tpm-counter`. |
| `mac key size mismatch` | The `--mac-key` file does not hold exactly 32 bytes. |
| `ERROR: --replay-db needs an authenticated sender ...` | `--replay-db` with `--allow-unauthenticated` instead of `--expect-signer` / `--expect-pqc-signer` (exit 1). |
| `SignatureMissing: ...` | The packet carries no signature from the pinned signer (unsigned packets have no counter scope). |
| `--replay-db requires --mac-key ...` | Pass the MAC key file. |

Each of them makes the CLI exit with status 2, which is grep-stable for
CI assertions. The CLI end-to-end test (`tests/e2e/cli_e2e.sh`) checks the
replay, restart, missing-DB, overwrite and unpinned-sender cases;
`--tpm-counter` is covered by unit tests (`packet-security-test`).
