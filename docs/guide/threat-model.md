---
title: Threat model
description: What Nocturne-KX defends against, what it does not, and where its assumptions break.
---

# Threat model

A cryptographic tool without an explicit threat model is just a kit of
parts. This page enumerates what Nocturne-KX is designed to resist,
what it assumes is already solved, and where its assumptions fail.

## Adversary map


Each leaf is a specific mitigation in code. Branches Nocturne-KX does
not defend ("network metadata", "endpoint compromise") are absent on
purpose, they live in the [Out of scope](#out-of-scope-explicitly-not-defended)
section below.

## In scope: defended

### "Harvest now, decrypt later" by a future quantum adversary

A nation-state collects ciphertexts today and runs Shor against them
in 2032. With hybrid X25519 ⊕ ML-KEM-1024 plus hybrid Ed25519 ⊕ ML-DSA-87,
both the symmetric key and the signature stay confidential / unforgeable
even when the classical layer falls, and vice versa.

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
the attacker's reach; writes have no `fsync`; and two processes sharing
a DB can both accept the same packet (NKX-AUD-005).

### Pinned-signer impersonation

Mallory swaps in their own key pair and tries to sign packets that
appear to come from Alice.

**Mitigation:** `--expect-signer` and `--expect-pqc-signer` pin a
specific public key on the receiver. A signature from any other key
is `ErrorCode::SignatureVerifyFailed`; a packet missing a signature
when one is expected is `ErrorCode::SignatureMissing`.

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

### Side-channel observation

A co-resident process on the same host (or a malicious admin) watches
cache timings or branch behaviour during a `sign` or `decrypt`.

**Mitigation:** Secret comparisons go through `sodium_memcmp` /
`constant_time_compare`, and timing safety rests on the constant-time
primitives in libsodium and liboqs. Most secret buffers are
`sodium_memzero`'d when they go out of scope, though not every copy
(NKX-AUD-017).

**Removed:** random delays (averaging over many samples cancels them
out) and the cache-line flushes with their paired memory fences (a flush
covered a single 64-byte line, was only a fence on ARM64, and cannot stop
cache-timing attacks; only constant-time code does) (NKX-AUD-018).

## In scope: partially defended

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
`require_fips` value the caller passed in (class default `true`; the CLI
passes `false` unless `NOCTURNE_HSM_FIPS=1`), and nothing queries the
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

### Insider with the right CLA-signed commit

Nocturne is open source. A malicious commit that lands on `main` and
ships in a release ships. The defence is the [CONTRIBUTING](https://github.com/Bufffer/nocturne-kx/blob/main/CONTRIBUTORS.md)
process plus code review, not a runtime check.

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
| libsodium's RNG is unpredictable | Every nonce / ephemeral / key |

If any of these falls in isolation, hybrid mode buys time. If two fall
simultaneously, Nocturne-KX (and almost every other tool) is in trouble.

## What to read next

- [Architecture](../architecture), the module map and packet flow.
- [Quickstart](./quickstart), prove the defences run on your laptop.
- [Wire format](./wire-format), every byte and what authenticates it.
