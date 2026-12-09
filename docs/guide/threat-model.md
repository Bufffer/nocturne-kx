---
title: Threat model
description: What Nocturne-KX defends against, what it does not, and where its assumptions break.
---

# Threat model

A cryptographic tool without an explicit threat model is just a kit of
parts. This page enumerates what Nocturne-KX is designed to resist,
what it assumes is already solved, and where its assumptions fail.

## How this page is organised

Threats are grouped as defended, partially defended and not defended.
Each entry names its mitigation and, where there is one, its limit.
"Defended" means that a mitigation exists in code. It does not mean the
mitigation has been reviewed, or that it is on by default: several are
opt-in, as their entries say. What Nocturne-KX does not defend
("network metadata", "endpoint compromise") is listed under
[Out of scope](#out-of-scope-explicitly-not-defended).

## In scope: defended

### "Harvest now, decrypt later" by a future quantum adversary

A nation-state collects ciphertexts today and runs Shor against them
once a large quantum computer exists. Hybrid X25519 ⊕ ML-KEM-1024 is
meant to keep the packet key confidential while either X25519 or
ML-KEM-1024 holds, and hybrid Ed25519 ⊕ ML-DSA-87 (both signatures must
verify) to keep signatures unforgeable while either scheme holds. For
the KEM combiner this is argued by analogy to X-Wing, not separately
proven. XChaCha20, Poly1305, BLAKE2b and the random number generators
are shared by every mode: a failure there breaks hybrid mode too.

**Mitigation:** Hybrid KEM + hybrid signature modes, as used in the
quickstart. They are opt-in: the CLI defaults to classical X25519 with
no PQC signature. NIST Level 5 post-quantum security parameter
(ML-KEM-1024, ML-DSA-87), the largest standard variants.

### Replay of a captured ciphertext

Mallory captures a packet from a previous session and re-sends it
hoping the receiver will accept and act on it.

**Mitigation (opt-in):** with `--replay-db`, `ReplayDB` stores the
highest accepted counter per `(receiver, signer, session)` in a file
encrypted under a key derived from the MAC key. Any counter `≤ last seen`
is rejected with `ErrorCode::ReplayDetected` *before* AEAD decryption is
attempted, and a new counter is committed only after the packet
authenticates. It requires a pinned signer; unsigned traffic has no
replay protection.

**Limits:** restoring an older copy of the DB re-opens the replay window
unless the `--tpm-counter` file (a plain file, not a TPM) is kept out of
the attacker's reach. A DB is bound only to its MAC key, so another DB
sealed under the same key can replace it and reset the counters: give
every DB its own key (NKX-AUD-004). Writes are flushed and renamed
atomically, and a process holds the DB's lock file while it uses it, so
two processes cannot both accept the same packet; anyone who can open
the lock file can stall the DB, though (NKX-AUD-005).

### Pinned-signer impersonation

Mallory swaps in their own key pair and tries to sign packets that
appear to come from Alice.

**Mitigation:** `decrypt` requires a pinned signer by default
(NKX-AUD-006): `--expect-signer` and `--expect-pqc-signer` pin a specific
public key on the receiver, and `DecryptOptions{}` in the library pins
nothing and therefore accepts nothing (`ErrorCode::SenderPolicyInvalid`).
A valid Ed25519 signature by another key is `ErrorCode::UnexpectedSigner`,
which names that key and the pinned one, but only when every other
signature in the packet checks out too: the signature blocks are outside
what the Ed25519 signature and the AEAD cover, so a PQC signature
damaged, stripped or added on the way, or one the receiver cannot verify,
must not let a changed packet pass as another signer's. It is decided
from the signatures, before the AEAD, so it does not mean the packet
would decrypt. Any other signature that does
not verify under the pin, including one by another PQC key (the packet
carries only the PQC key's id), is `ErrorCode::SignatureVerifyFailed`; a
packet missing a signature when one is expected is
`ErrorCode::SignatureMissing`. Every signature in a packet must verify,
pinned or not, and a PQC signature without a pinned PQC key is
`ErrorCode::SignatureUnverifiable`. The signer bindings are inside the
AEAD associated data, so a signature stripped on the way leaves its
binding behind and the packet is rejected; a signature added without a
binding is rejected too.

**Limits:** `--allow-unauthenticated` (library:
`SenderPolicy::AllowAnonymous`) is an explicit opt-out: anyone who has
the receiver's public key can then make a packet it accepts, and the only
claim is "sender: anonymous". A valid signature by an unpinned key is
checked but not reported as the sender. Packets of format v4 do not label
signature presence inside the AEAD associated data; detection relies on
the bindings (labelling is planned for format v5, P2.8-03).

### Stale key rotation

A long-lived adversary tries to keep using a rotated-out key after the
operator has moved on.

**Mitigation:** `rotation_id` is bound into the AAD and checked against
`DecryptOptions::min_rotation_id`. Anything below the floor is
`ErrorCode::RotationStale`.

**Limits:** `rotation_id` is a number the sender chooses; it does not
identify a key. The floor stops old packets and senders that have not
moved on, not someone who holds a retired signing key, who can claim
any `rotation_id`. Retire a signing key by pinning its successor
(`--expect-signer` / `--expect-pqc-signer`).

### Wire-format tampering

Mallory flips a single bit anywhere in the packet body, the AEAD tag,
the signature, or any length field.

**Mitigation:** XChaCha20-Poly1305 authenticates the ciphertext + AAD;
the detached signature covers the canonical bytes of everything that
precedes it; libsodium's `crypto_aead_xchacha20poly1305_ietf_decrypt`
fails closed in constant time on any tag mismatch.

## In scope: partially defended

### Side-channel observation

A co-resident process on the same host (or a malicious admin) watches
cache timings or branch behaviour during a `sign` or `decrypt`.

**Mitigation:** Secret comparisons go through `sodium_memcmp` /
`constant_time_compare`, and timing safety rests on the constant-time
primitives in libsodium and liboqs. Most secret buffers are
`sodium_memzero`'d when they go out of scope, though not every copy
(NKX-AUD-017).

**Limits:** the project's own code has not been analysed for timing or
cache side channels, and no constant-time analysis of it has been done.

**Removed:** random delays (averaging over many samples cancels them
out) and the cache-line flushes with their paired memory fences (a flush
covered a single 64-byte line, was only a fence on ARM64, and cannot stop
cache-timing attacks; only constant-time code does) (NKX-AUD-018).

### Other users on the same host

A local user without access to the service account tries to read
plaintext or keys, or to interfere with the replay DB.

**Mitigation:** `gen-receiver` and `gen-signer` create secret keys
owner-only (mode 0600, or an owner-only ACL on Windows). `decrypt --out`
writes the plaintext to a new file that is owner-only the same way,
created exclusively next to `--out`, flushed to disk and then renamed
over `--out`; a symlink at `--out` is replaced, not followed, and a
failure leaves an existing `--out` as it was (NC-10). `tls-recv --out` is
written the same way.

**Limits:**
- `decrypt` refuses, before it records the replay counter, an `--out`
  that it can tell the rename could not replace. After that point a
  crash, a race (another program changing `--out` or its directory in
  between) and the few cases that [`decrypt`](../cli/decrypt#output)
  lists (on Windows a program running from `--out`, or one holding it
  open only for its attributes on a volume without POSIX rename, such as
  an SMB share; on POSIX an immutable or append-only file, or a mount
  point) lose that one message (it is never replayed) and can leave the
  temporary file.
- Owner-only needs a file system that keeps permissions. Owner-only
  files are refused where the permissions read back are not owner-only
  (FAT, exFAT, a vfat or CIFS mount with a fixed mode, a share that drops
  the ACL). On POSIX only the group and other bits of the mode are read
  back, not the owner, and two cases pass while other users can read the
  file: an inheritable ACL that grants others access in spite of mode
  0600 (macOS, NFSv4), and a file system that keeps the mode but lets
  other users act as the file's owner (a macOS volume with "Ignore
  ownership on this volume" set, an NFS export that maps every user to
  one account). Neither case was tested. Of network shares, only an SMB
  loopback share on Windows 11 was tested.
- Whoever can write to the directory that holds an output file, or to
  one of its parents, can redirect or replace that file, as with any
  program that writes one. Keep those directories out of other users'
  reach.
- Replay MAC key files are read without a permission check (planned:
  P2.1-04).
- Anyone who can open a replay DB's lock file can hold it and stall the
  DB (NKX-AUD-005).
- Library only: `RatchetSessionManager` writes Double Ratchet session
  state, private keys included, in plaintext with default permissions
  (NKX-AUD-010).

### Audit-log tampering

An insider edits the audit log to hide an event.

**What holds:** changing or deleting a record in the middle breaks the
BLAKE2b chain, and `audit-verify` reports the line. With
`--audit-sign-key` and `audit-verify --expect-signer`, a forger also
needs the audit signing key.

**What does not:** the CLI logs almost nothing today (no encrypt or
decrypt events, only replay-DB rollback events and an optional anchor).
Records removed from the end, an emptied log and a rewritten unsigned
log all pass `audit-verify`; without `--expect-signer`, so does a log
re-signed with another key (NKX-AUD-020).

### Compromised HSM PIN

If the operator's PIN is leaked, an attacker can use the HSM to sign.

**What holds:** the key stays on the token, and the CLI wipes its copies
of the PIN after `C_Login`.

**What does not:** `NOCTURNE_HSM_PIN` itself stays in the process
environment, and nothing limits what a PIN holder signs. The CLI has no
rotation command. `KeyRotationManager` (library code used only by the
tests) is not two-person control even with
`RotationPolicy::require_dual_approval=true`: approvers are
unauthenticated names, the requester may approve its own rotation, the
new key is generated before any approval, and the `COMPROMISE` trigger
skips approval (NKX-AUD-022). Rely on the token's own access controls
and anti-tamper hardware.

### Side-channel on the HSM device itself

If your HSM has a known DPA / EMA / fault-injection vulnerability,
Nocturne can't help, it never sees the secret key material.

**Mitigation:** Use a FIPS 140-3 Level 3+ device with documented
side-channel resistance. Nocturne-KX cannot tell you whether the token
is one: `PKCS11HSM::get_status().fips_mode` only repeats the
`require_fips` value the caller passed in (class default `false`; the
CLI passes `true` only with `NOCTURNE_HSM_FIPS=1`), and nothing queries the
token or refuses a slot.

## Out of scope: explicitly NOT defended

### Network-level metadata

Nocturne encrypts *payloads*. If the network observer can see *who*
talks to *whom* and *when*, that fact alone may be enough to
compromise the operation. Pair with Tor, a private overlay, or a
real point-to-point link, Nocturne-KX is not an anonymity tool.

### Endpoint compromise

If the attacker has root on the sender's box, they can replace the
plaintext before encryption, exfiltrate keys from memory, or
manipulate the replay DB. Use a hardened OS, mandatory access
control (SELinux / AppArmor), and a TPM-attested boot to push back
on this, Nocturne does not.

### Denial of service

A flooded `ReplayDB` write path, a malformed packet sized to exhaust
memory, or a continuous stream of valid packets all degrade
availability. `MAX_PACKET_SIZE` bounds the work done for one packet. The
library does not rate-limit; callers must enforce limits at the transport
or service layer (per connection or per authenticated peer). The protocol
assumes a fundamentally cooperative network.

### A malicious or mistaken commit

Nocturne is open source. A malicious or mistaken commit that lands on
`main` ships in the next release; nothing checks for it at run time.
There is no CLA and no CONTRIBUTING process. AI agents write most
changes under the maintainer's direction and AI agents review them; the
maintainer decides and merges. No independent human review is on record
(see `AI_USAGE.md` in the repository root).
CI tests, sanitizers and scanners are the automatic checks.

### Quantum adversaries who have already broken ML-KEM-1024

If somebody publishes a polynomial-time algorithm for Module-LWE in
2027, ML-KEM-1024 is dead. The hybrid mode buys time, the X25519
half is still classically secure, but a sufficiently large quantum
computer in the hands of the same adversary breaks everything.
That's the limit; nothing in our gift fixes it.

## Cryptographic assumptions, named

| Assumption | What we rely on it for |
|------------|------------------------|
| DLP in `Curve25519` is hard | X25519 ECDH confidentiality, Ed25519 unforgeability |
| Module-LWE is hard           | ML-KEM-1024, ML-DSA-87, NIST Level 5 parameter |
| XChaCha20 keystream is PRF   | Symmetric encryption secrecy |
| Poly1305 is a universal MAC  | AEAD integrity |
| BLAKE2b is collision-resistant | Audit chain integrity, transcript binding |
| libsodium's RNG, and liboqs's own RNG for ML-KEM and ML-DSA, are unpredictable | Every nonce / ephemeral / key |

Hybrid mode helps only if one of the first two assumptions fails while
the other holds; for the KEM combiner that is argued by analogy to
X-Wing, not separately proven. A failure of any other row breaks every
mode, hybrid included.

## What to read next

- [Architecture](../architecture), the module map and packet flow.
- [Quickstart](./quickstart), prove the defences run on your laptop.
- [Wire format](./wire-format), every byte and what authenticates it.
