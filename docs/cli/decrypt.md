---
title: decrypt
description: Decrypt a Nocturne-KX packet. KEM mode is auto-detected from the flags byte; a pinned sender is required unless anonymous senders are allowed explicitly.
---

# `decrypt`

The receiver-side counterpart to [`encrypt`](./encrypt). Auto-detects
the KEM mode from the packet header, authenticates the sender, runs the
rotation and replay checks, and writes the plaintext to a new owner-only
file only once all of them passed.

`decrypt` keeps three properties apart:

- **Sender authentication**: who sent the packet. By default a signer
  must be pinned with `--expect-signer` and/or `--expect-pqc-signer`;
  `--allow-unauthenticated` accepts anonymous senders instead, and then
  nothing is claimed about the sender.
- **Ciphertext integrity**: every accepted packet passed the AEAD tag
  check, which covers the whole header. That holds whoever sent it.
- **Replay protection**: only with `--replay-db`, and only for a pinned
  signer. Without it the same packet decrypts again, without limit.

::: warning Breaking change (P2.1-02)
Before this release, `decrypt` without a pin decrypted anything addressed
to the receiver and checked no signature at all. It now refuses to run
(usage error, exit 1) unless a signer is pinned or
`--allow-unauthenticated` is given. See the
[migration guide](../guide/migration).
:::

## Synopsis

```
nocturne-kx decrypt \
  --rx-pk <file> --rx-sk <file>
  --in <packet> --out <plaintext>
  [--expect-signer <pk-file>]
  [--expect-pqc-signer <pk-file> --pqc-sig-type ed25519|hybrid|mldsa]
  [--allow-unauthenticated]
  [--min-rotation <u32>]
  [--replay-db <path> --mac-key <file>]
```

At least one of `--expect-signer`, `--expect-pqc-signer` or
`--allow-unauthenticated` is required. `--allow-unauthenticated` cannot be
combined with a pin or with `--replay-db`.

## Required flags

| Flag       | Description |
|------------|-------------|
| `--rx-pk`  | Receiver KEM public key (used as authenticated context). |
| `--rx-sk`  | Receiver KEM secret key. |
| `--in`     | Packet to decrypt, at most 2 MiB. |
| `--out`    | Destination for the plaintext: a regular file, which is replaced, or a new name. Not a directory, a device or a stream; see [Output](#output). |

The CLI checks `--rx-pk` / `--rx-sk` sizes against the detected KEM
mode and rejects mismatches with `KemSizeMismatch` before attempting
decapsulation.

## Sender flags

| Flag                      | Effect |
|---------------------------|--------|
| `--expect-signer`         | Pin an Ed25519 public key. The packet must be bound to it and carry a valid Ed25519 signature by it. A packet that another Ed25519 key signed is refused with `UnexpectedSigner`, which names both keys, if its other signatures check out too (see `UnexpectedSigner` below). |
| `--expect-pqc-signer`     | Pin a PQC signing public key; pairs with `--pqc-sig-type`. The packet must be bound to it and carry a valid PQC signature by it. |
| `--pqc-sig-type`          | Required when `--expect-pqc-signer` is set. |
| `--allow-unauthenticated` | Accept packets from anyone who has the receiver's public key, for example a drop box. Prints a warning on stderr and `sender: UNAUTHENTICATED`. |

With both pins, both signatures are required. Under every policy, every
signature in the packet must verify:

- An Ed25519 signature that is not pinned (with `--allow-unauthenticated`,
  or with only `--expect-pqc-signer`) is checked against the signer key
  bound in the packet. It must verify, but that key is not reported as
  the sender: anyone can make a key and sign with it.
- A PQC signature cannot be checked without `--expect-pqc-signer`, because
  the packet carries only the key's id. Such a packet is rejected with
  `SignatureUnverifiable`, also with `--allow-unauthenticated`. Pin every
  signer the sender uses.
- A signer binding without its signature is rejected (`SignatureMissing`),
  and so is a signature without a binding (`SignerBindingMismatch`). The
  binding is inside the AEAD associated data while the signature is not,
  so this is how a signature stripped on the way is detected.

## Other optional flags

| Flag                    | Effect |
|-------------------------|--------|
| `--min-rotation`        | Reject packets with `rotation_id` below this floor: a whole number from 0 to 4294967295 (a sign, trailing characters or a larger value are a usage error, exit 1). |
| `--replay-db`           | Reject packets whose counter ≤ last seen for `(receiver, signer)`. Needs a pinned signer (`--expect-signer` or `--expect-pqc-signer`). The DB must exist: create it once with `replay-db-init`. A missing DB is refused, so deleting it cannot reset the counters; restoring an older copy is caught only with `--tpm-counter`. See [replay protection](../guide/replay). |
| `--mac-key`             | MAC key for `--replay-db`. Required whenever `--replay-db` is used. |

## Output

On success `decrypt` prints, last:

```
Decrypted (X25519) -> "note.txt" (44 bytes)
sender: Ed25519 (--expect-signer) key fingerprint 6f1c…e2 (pinned, signature verified)
```

There is one `sender:` line per pinned signer that verified, or
`sender: UNAUTHENTICATED` with `--allow-unauthenticated`. Each line names
the scheme and the option that pinned the key, for example
`sender: ML-DSA-87 (--expect-pqc-signer) key fingerprint …`, so an Ed25519
key pinned with `--expect-pqc-signer --pqc-sig-type ed25519` reads
`sender: Ed25519 (--expect-pqc-signer) …`. The
fingerprint is the BLAKE2b-256 hash of the pinned public key file, as
`b2sum -l 256 <pk-file>` prints it.

The plaintext file is written in steps, so that `--out` is never seen
half-written and a failure leaves nothing usable:

1. The plaintext goes to a new file next to `--out`
   (`<out>.tmp-<random>`), created exclusively and owner-only: mode 0600
   on POSIX, an owner-only ACL on Windows. It never opens or follows an
   existing file or symlink. Before a byte is written, `decrypt` reads
   the file's permissions back and refuses a file system that did not
   keep them. The file is then written, flushed to disk (`fsync`) and
   closed, and each step is checked.
2. `decrypt` checks that the rename in step 4 can replace `--out` (see
   the table below). On Windows an existing `--out` is then held open
   until step 4. On a volume with POSIX rename semantics (local NTFS) it
   is held sharing everything, so no other program can open it in a way
   that would stop the rename. On any other volume (FAT, exFAT, SMB
   shares) it is held exclusively, so no other program can open it to
   read, write or delete it until just before the rename.
3. With `--replay-db`, the packet's counter is recorded only now. The
   replay DB stays locked against other processes from the replay check
   to this point, so two processes cannot both accept one packet.
4. The file is renamed over `--out`, and on POSIX the directory is synced.
   An existing file or symlink at `--out` is replaced, not written
   through, and keeps none of its old permissions. On Windows the rename
   has POSIX semantics where the volume reports them (local NTFS on
   current Windows): a program that has the old `--out` open and shares
   delete does not stop it. On any other volume it is the classic rename,
   which cannot replace a file that is open at all. Step 2 refuses an
   `--out` that another program holds open to read, write or delete it,
   but cannot see one held open only for its attributes (see below).

`decrypt` refuses an `--out` that it could not write owner-only, or that
the rename could not replace:

| `--out` | Refused | Exit |
|---------|---------|------|
| A directory, a device or anything else that is not a regular file: `/dev/null`, `/dev/stdout`, a FIFO or a socket, or the process' standard input, output or error, on POSIX (a symlink is followed for this check); `CON`, `NUL`, `COM1` and the other reserved names, or a stream (`file:stream`, also as `\\.\C:\dir\file:stream`), on Windows | before any file is read | 1 (usage error) |
| On a file system that does not keep owner-only permissions: FAT and exFAT, a vfat or CIFS mount with a fixed mode, a share that does not keep the ACL | in step 1 | 2 |
| Windows: a file with the read-only attribute, or one that another program holds open without letting it be deleted (`FILE_SHARE_DELETE`; files opened with `fopen`, for example); on a volume without POSIX rename semantics (FAT, exFAT, SMB shares), one that another program holds open to read, write or delete it, whatever it shares (not one held open only for its attributes, which step 2 cannot see; see below) | in step 2 | 2 |
| POSIX: a directory that refuses new entries, or another user's file in a sticky directory such as `/tmp` that is not yours either | in step 2 | 2 |

Any failure up to step 3 (a rejected packet, a full disk, a directory
that refuses new files, an `--out` refused in step 1 or 2) exits
non-zero, removes the temporary file, records no counter and leaves an
existing `--out` exactly as it was, so the same packet can be decrypted
again.

After step 3 only these can still stop the rename:

- another program changing `--out` or its directory in between: setting
  the read-only attribute, changing permissions, or creating `--out` and
  holding it open;
- on Windows, a program running from `--out`, whose image cannot be
  replaced;
- on a Windows volume without POSIX rename semantics, a program that
  opens `--out` in the instant between the end of the hold and the
  rename, or that has `--out` open only to read its attributes (step 2
  cannot see such a handle; seen over an SMB share);
- on POSIX, a file or directory with the immutable or append-only flag
  (`chflags uchg`, which the macOS Finder shows as Locked; `chattr +i` or
  `+a` on Linux), or an `--out` that is a mount point (a single-file bind
  mount, as in a container): step 2 does not check these;
- the process dying.

That one message is then lost (its counter is used up, so it is never
accepted again) and the temporary file may be left behind.

Whoever can write to the directory that holds `--out`, or to one of its
parents, can redirect or replace the output, as with any program that
writes a file: keep that directory out of other users' reach.

### Network shares and other file systems

Beyond local disks, these steps have been tested on one network file
system only: an SMB loopback share of a local NTFS volume
(`\\localhost\C$` on Windows 11), not a remote server. That share
reports no POSIX rename semantics, so `decrypt` takes the classic rename
there. On it, a new `--out` and a replaced one ended up owner-only (the
ACL was kept); a read-only `--out` and one that another program held
open for reading, whether or not it shared delete, were refused in step 2
with the counter not recorded; and an `--out` that another program held
open only for its attributes was not refused and lost the message.

Not tested: remote SMB servers, Samba and NAS devices (if one does not
keep the owner-only ACL, step 1 refuses it), DFS namespaces, FAT and
exFAT (no ACL, so step 1 should refuse them), ReFS, Windows releases
older than Windows 11, macOS, and whether the data and the rename on a
server survive a power loss there. On POSIX, owner-only needs a file
system that stores Unix permissions, and step 1 reads back only the
group and other bits of the mode, not the owner. Two cases pass that
check while other users can read the file: an inheritable ACL that
grants others access in spite of mode 0600 (macOS, NFSv4), and a file
system that keeps the mode but lets other users act as the file's owner,
such as a macOS volume with "Ignore ownership on this volume" set, or an
NFS export that maps every user to one account (`all_squash`). Neither
was tested.

## Examples

### Hybrid PQC + pinned hybrid signer + replay DB

```bash
nocturne-kx decrypt \
  --rx-pk ./keys/receiver_hybrid_pk.bin \
  --rx-sk ./keys/receiver_hybrid_sk.bin \
  --expect-pqc-signer ./keys/sender_hybrid_sig_pk.bin \
  --pqc-sig-type hybrid \
  --replay-db ./replay.db \
  --mac-key ./keys/replay.macsk \
  --in msg.pkt --out note.txt
```

### Classical X25519 with a pinned Ed25519 signer

```bash
nocturne-kx decrypt \
  --rx-pk ./keys/receiver_x25519_pk.bin \
  --rx-sk ./keys/receiver_x25519_sk.bin \
  --expect-signer ./keys/sender_ed25519_pk.bin \
  --in msg.pkt --out note.txt
```

### Anonymous senders (drop box)

The sender is not authenticated: anyone with the receiver's public key
can produce a packet that decrypts. There is no replay protection either.

```bash
nocturne-kx decrypt \
  --rx-pk ./keys/receiver_x25519_pk.bin \
  --rx-sk ./keys/receiver_x25519_sk.bin \
  --allow-unauthenticated \
  --in msg.pkt --out note.txt
```

## Error semantics

Failures print `ERR: <Name>: <message>` on stderr and exit with code 2:

| Error                         | Cause |
|-------------------------------|-------|
| `PacketTruncated`             | Input shorter than the wire format requires. |
| `PacketFieldOversized`        | A length field exceeds `MAX_PQC_*_SIZE` or `MAX_PACKET_SIZE`. |
| `KemTypeUnknown`              | `kem_type` byte isn't compiled in. |
| `KemSizeMismatch`             | `--rx-pk`/`--rx-sk` size doesn't match the packet's mode. |
| `KemDecapsulateFailed`        | The KEM refused the packet's KEM ciphertext or `--rx-sk` before deriving a key. If the message says version 4, a build before the X-Wing-style combiner wrote the packet: decrypt it with that build and re-encrypt. Otherwise the KEM ciphertext was damaged or tampered with (another version byte, a low-order X25519 ephemeral key), or `--rx-sk` is a corrupted ML-KEM key that liboqs rejects. A well-formed but wrong `--rx-sk` gives `AeadAuthFailed`. |
| `AeadAuthFailed`              | Tampered ciphertext, AAD, or wrong AEAD key (= wrong combined secret, most often a wrong `--rx-sk`). |
| `SignatureMissing`            | A pinned signer's signature is missing (a hybrid PQC signature does not satisfy `--expect-signer`), or the packet is bound to a signer whose signature was removed. |
| `SignatureVerifyFailed`       | A signature does not verify: with `--expect-signer`, the Ed25519 signature does not verify under the pinned key, and either not under the key bound in the packet either (a damaged or forged signature; a packet changed on the way ends here too, as signatures are checked before the AEAD) or the packet's PQC signature does not check out (see `UnexpectedSigner`); for an unpinned Ed25519 signature, it does not verify under the bound key; under `--expect-pqc-signer`, the PQC signature does not verify, which is also what a packet signed by another PQC key gives (see `UnexpectedSigner`). |
| `UnexpectedSigner`            | `--expect-signer` only: the packet's Ed25519 signature is valid, but made by the key bound in the packet, not by the pinned one, and its other signatures check out. The message names both keys by the fingerprint of the `sender:` line: `the packet is signed by Ed25519 key <fingerprint>, not by the pinned key <fingerprint>`. Either the wrong key is pinned or the packet comes from someone else. Only a packet whose every signature verifies gives it: the Ed25519 one under the key bound in the packet and, if the packet also carries a PQC signature, that one under `--expect-pqc-signer`. The signature blocks are outside what the Ed25519 signature and the AEAD cover, so a damaged or forged signature, a PQC signature stripped or added on the way, and a PQC signature that cannot be verified (no `--expect-pqc-signer`, or one by another PQC key) give `SignatureVerifyFailed` instead. It speaks for the signatures, not for the ciphertext: like every sender check it is decided before the AEAD, before the `--rx-sk` key takes any part, so a packet that the other key's holder made for another receiver, signed over a damaged ciphertext, or took from another sender, bound to its own key and re-signed, gives it too, although it would not decrypt. `--expect-pqc-signer` never names a PQC signer: the packet carries only the PQC key's id, so a signature by another PQC key cannot be told from a forged one. |
| `SignatureUnverifiable`       | The packet carries a PQC signature and no `--expect-pqc-signer` is given. |
| `SignerBindingMismatch`       | The packet is bound to a different signer than the one pinned, or carries a signature without a signer binding. |
| `RotationStale`               | `rotation_id` below `--min-rotation`. |
| `ReplayDetected`              | Counter ≤ last seen for this signer. |

The message for `ReplayDetected` contains the word "replay". The CLI
end-to-end test greps for it.

## Exit codes

| Code | Meaning |
|------|---------|
| 0    | Plaintext written to `--out`. |
| 1    | Usage error, before any file is read: no pin and no `--allow-unauthenticated`, `--allow-unauthenticated` with a pin or with `--replay-db`, `--out` a directory, an invalid `--min-rotation`. Prints `ERROR: <message>`. |
| 2    | Any other failure: the errors above, an unknown flag, a missing argument, an unreadable file, an output file that cannot be written. |
