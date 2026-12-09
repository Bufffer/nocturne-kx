---
title: Migration guide
description: What script authors and library users change when decrypt starts requiring an authenticated sender and writing its output atomically.
---

# Migration guide

This page lists the changes that break existing scripts or code, newest
first, and what to do about each.

## `decrypt` requires an authenticated sender (NKX-AUD-006)

### What changed

Until now `decrypt` without `--expect-signer` / `--expect-pqc-signer`
decrypted anything addressed to the receiver and checked no signature at
all, not even an invalid one: anyone who had the receiver's public key
could make a packet it accepted. Now:

- `decrypt` without a pin refuses to run. It prints
  `ERROR: decrypt requires an authenticated sender (NKX-AUD-006): ...`
  and exits 1 before it reads any file, so `--out` is not created or
  changed.
- `--allow-unauthenticated` accepts anonymous senders, as before, but only
  when asked for. It warns on stderr and prints `sender: UNAUTHENTICATED`.
  It cannot be combined with a pin or with `--replay-db`.
- Every signature a packet carries must verify, whichever flags are
  given. A receiver that pins only `--expect-signer` now rejects packets
  that also carry a PQC signature (`SignatureUnverifiable`): the packet
  carries only the PQC key's id, so the receiver cannot check it without
  `--expect-pqc-signer`. A signature removed on the way is detected
  (`SignatureMissing`), and so is one added without a signer binding
  (`SignerBindingMismatch`), also with `--allow-unauthenticated`.
- A packet with a valid Ed25519 signature by another key than the
  `--expect-signer` key fails with `UnexpectedSigner` (308), not
  `SignatureVerifyFailed`, and the message names both keys:
  `ERR: UnexpectedSigner: the packet is signed by Ed25519 key <fingerprint>, not by the pinned key <fingerprint>`.
  The exit code is still 2. This needs the packet's other signatures to
  check out too: a packet that also carries a PQC signature names the
  other key only when that signature verifies under `--expect-pqc-signer`.
  A damaged or forged signature, a PQC signature stripped or added on
  the way or one that cannot be verified, and a packet signed by another
  PQC key under `--expect-pqc-signer`, still give
  `SignatureVerifyFailed`. A script
  that matched `SignatureVerifyFailed` to catch a wrong sender should
  match `UnexpectedSigner` too.
- A successful decrypt ends with one `sender:` line per verified signer,
  for example
  `sender: Ed25519 (--expect-signer) key fingerprint <hex> (pinned, signature verified)`.
  The option in parentheses is the one that pinned the key, and the
  fingerprint is the BLAKE2b-256 hash of the pinned key file, as
  `b2sum -l 256 <pk-file>` prints it. The first line no longer says
  `+ <scheme> verified`; it reads `Decrypted (X25519) -> "<out>" (<n> bytes)`
  or `Decrypted (PQC/KEM) -> ...`.

### What to do

Pick the line that matches what your script relies on.

**You know who sends the packets** (the normal case). Pin the sender's
public key, the `_pk.bin` file `gen-signer` wrote next to its secret key:

```bash
# Ed25519 signer (encrypt --sign-hsm-uri ...)
nocturne-kx decrypt --rx-pk rx_pk.bin --rx-sk rx_sk.bin \
  --expect-signer sender_ed25519_pk.bin \
  --in msg.pkt --out msg.txt

# PQC signer (encrypt --pqc-sign-key ... --pqc-sig-type hybrid)
nocturne-kx decrypt --rx-pk rx_pk.bin --rx-sk rx_sk.bin \
  --expect-pqc-signer sender_hybrid_sig_pk.bin --pqc-sig-type hybrid \
  --in msg.pkt --out msg.txt
```

If the sender signs with both, pin both. If the sender does not sign yet,
make it sign (`encrypt --sign-hsm-uri` or `--pqc-sign-key`): an unsigned
packet authenticates nobody.

**You accept packets from anyone** (a drop box). Say so:

```bash
nocturne-kx decrypt --rx-pk rx_pk.bin --rx-sk rx_sk.bin \
  --allow-unauthenticated \
  --in msg.pkt --out msg.txt
```

Nothing then tells you who sent a packet, and there is no replay
protection: `--replay-db` needs a pinned signer. A packet whose signature
is invalid, unverifiable (a PQC signature) or stripped is still rejected.

**Your script parses the output.** Read the sender from the last lines
instead of the first: `sender: UNAUTHENTICATED`, or one
`sender: <scheme> (<pin option>) key fingerprint <hex> (pinned, signature verified)` line
per pinned signer. Compare the fingerprint with
`b2sum -l 256 <pk-file>` if you want to check which key verified.

**Your script checks the exit code.** Usage errors, including the missing
pin, exit 1; every rejected packet still exits 2.

## `decrypt` and `tls-recv` write `--out` owner-only and atomically (NC-10)

### What changed

`--out` used to be truncated and written in place, with the default
permissions (0644 under umask 022), through a symlink, without `fsync`,
and after the success line and the replay counter. Now the output goes
to a new file next to `--out`, owner-only (mode 0600; an owner-only ACL
on Windows), which is flushed to disk and renamed over `--out` only once
everything else succeeded:

- The file is readable by its owner only. A consumer that runs as
  another user, or reads it through a group, needs it handed over
  explicitly (for example `chmod` or `chgrp` after a successful decrypt).
- `--out` must be on a file system that keeps owner-only permissions.
  FAT and exFAT, a vfat or CIFS mount with a fixed mode, and a share that
  does not keep the ACL are refused (exit 2) before anything is written.
  `tls-recv --out`, the secret keys of `gen-receiver` and `gen-signer`,
  and the test MAC key that `self-test` writes to the current directory
  are refused there the same way, so run `self-test` from a directory on
  a file system that keeps the permissions. `tls-recv` checks only when
  it writes the packet, after it has acknowledged it: the sender has
  then already been told that the packet arrived (see
  [`tls-recv`](../cli/tls#tls-recv-flags)).
- A symlink at `--out` is replaced by the new file, not followed.
- `--out` must be a regular file or a new name. A directory, a device or
  a stream (`/dev/null`, `/dev/stdout` even when standard output is a
  file, a FIFO, `CON` on Windows) is refused with a usage error (exit 1)
  before anything is read. A script that printed the plaintext with
  `--out /dev/stdout` must write it to a file and read that instead.
- On Windows a read-only `--out`, or one that another program holds open
  without letting it be deleted, is refused (exit 2) before anything is
  recorded. On a volume without POSIX rename semantics (FAT, exFAT, SMB
  shares) an `--out` that another program holds open to read, write or
  delete it is refused, whatever that program shares: close it and run
  the decrypt again. A program that holds it open only for its
  attributes is not detected (see below).
- A failed decrypt never leaves a partial file, and an existing `--out`
  stays exactly as it was. A script that only checks that `--out`
  exists is no longer misled by a stale file from an earlier run, but it
  should check the exit code anyway.
- With `--replay-db`, a decrypt that fails before the counter is
  recorded no longer uses up the packet: a rejected packet, an output that
  cannot be written or an `--out` that cannot be replaced. Run it again
  with a usable `--out`. Between recording the counter and the rename,
  only a race, a crash and the cases that
  [`decrypt`](../cli/decrypt#output) lists can still lose that one
  message: on Windows a program running from `--out`, and on a volume
  without POSIX rename semantics a program that has `--out` open only
  for its attributes or opens it at that instant; on POSIX an immutable
  or append-only file or directory, or an `--out` that is a mount point.
- Network shares: the only one this was tested on is an SMB loopback
  share of a local NTFS volume on Windows 11. Remote SMB servers, Samba
  and NAS devices, DFS, FAT and exFAT were not tested; see
  [`decrypt`](../cli/decrypt#network-shares-and-other-file-systems).

## Library: `decrypt_packet` / `decrypt_packet_kem`

### What changed

- `DecryptOptions` gains `sender_policy`. The default,
  `SenderPolicy::RequirePinned`, needs `expected_signer_ed25519_pk` and/or
  `pqc_verifier`; `DecryptOptions{}` pins nothing and is refused with
  `ErrorCode::SenderPolicyInvalid` (306) before the packet is parsed.
  `SenderPolicy::AllowAnonymous` accepts anonymous senders and cannot be
  combined with a pin.
- `replay_db` without a pin is refused before the packet is parsed. The
  sender policy is checked first, so under the default policy that is
  `SenderPolicyInvalid`; `ReplaySenderUnauthenticated` is what
  `AllowAnonymous` with a `replay_db` gives.
- A PQC signature without `pqc_verifier` gives
  `ErrorCode::SignatureUnverifiable` (307).
- A packet whose Ed25519 signature is valid under the key it is bound to,
  when that key is not `expected_signer_ed25519_pk` and the packet's PQC
  signature, if any, is bound to `pqc_verifier` and verifies under it,
  gives `ErrorCode::UnexpectedSigner` (308) instead of
  `SignatureVerifyFailed`. Its message names both keys by
  `key_fingerprint()` (`src/protocol/keys.hpp`). It is decided before the
  AEAD, so it does not mean the packet would decrypt.
- Both functions return `Result<DecryptedPacket>` instead of
  `Result<Bytes>`. The plaintext is a `SecretBytes`, wiped when the result
  is destroyed. `sender` names the pinned signers that verified
  (`sender.authenticated()` is false for an anonymous sender) and
  `replay.status()` says whether the counter was recorded.
- `DecryptOptions::replay_commit = ReplayCommit::Deferred` leaves the
  counter to `replay.commit()`, so it is recorded only after the caller
  stored the plaintext.

### What to do

```cpp
// Before
auto pt = nocturne::decrypt_packet(rx_pk, rx_sk, wire);
if (pt) use(*pt);

// After: name the sender you trust ...
auto r = nocturne::decrypt_packet(rx_pk, rx_sk, wire,
                                  {.expected_signer_ed25519_pk = alice_pk});
if (r) use(r->plaintext.bytes(), r->sender);

// ... or accept anyone, explicitly.
auto a = nocturne::decrypt_packet(rx_pk, rx_sk, wire,
                                  {.sender_policy = nocturne::SenderPolicy::AllowAnonymous});
```
