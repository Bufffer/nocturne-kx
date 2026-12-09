---
layout: home
pageClass: nx-home
title: Nocturne-KX, Post-quantum encryption toolkit
titleTemplate: false

hero:
  name: ''
  text: ''
  tagline: ''

features: []
---

<HeroAnimated />

<FeatureGrid />

<CodeShowcase />

<section class="nx-section nx-section--narrow">

## Wire format <span class="nx-badge nx-badge--violet">v4</span>

Every Nocturne packet is a length-prefixed, version-tagged binary frame.
Hover any field for its role and size; everything optional is hatched.

<WireFormat />

The KEM block is gated by `FLAG_HAS_PQC_KEM`; when present, `eph_pk` is zeroed
and the receiver runs decapsulation against `kem_ct` instead of an X25519 ECDH.
Same packet shape carries every mode, classical X25519, hybrid X25519+ML-KEM-1024,
or pure ML-KEM-1024, so call sites stay symmetric.

[Read the full wire-format spec →](./guide/wire-format)

</section>

<section class="nx-section nx-section--narrow">

## Why Nocturne-KX exists

Post-quantum cryptography is shipping in 2026, but most production stacks
still pin to X25519 and Ed25519. The window between "harvest now, decrypt
later" and "lattice-based standards are mandatory" is closing fast.

Nocturne-KX is a research prototype for evaluating hybrid post-quantum
packet encryption, in a single binary that:

- encrypts with a hybrid X25519 ⊕ ML-KEM-1024 KEM (`--kem hybrid`, opt-in: the default `--kem x25519` is classical), so recording that traffic today is meant not to help a future quantum attacker,
- decrypts only from a pinned signer unless anonymous senders are allowed explicitly (`--allow-unauthenticated`),
- offers replay detection on an encrypted, MAC-keyed DB (opt-in, and only for packets from a pinned signer),
- signs with an Ed25519 key held in a PKCS#11 v2.40 token (tested against SoftHSM2 only; untested on hardware tokens),
- can keep a hash-chained, Ed25519-signed audit log, which today records only replay-DB rollback events,
- and wipes key material with `sodium_memzero` when it is done with it (not yet every copy, NKX-AUD-017).

It is a research prototype without an independent audit, and packets
have no forward secrecy.

[Read the threat model →](./guide/threat-model)

</section>

<section class="nx-section">

## Trusted primitives, conservative choices

::: tip Cryptographic stack
**Classical:** X25519 ECDH (RFC 7748), Ed25519 (RFC 8032), XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha), BLAKE2b, Argon2id.
**Post-quantum:** ML-KEM-1024 (NIST FIPS 203, Level 5), ML-DSA-87 (NIST FIPS 204, Level 5) via liboqs.
**Combiner:** X-Wing-style hybrid KEM combiner over BLAKE2b-256; it binds the X25519 ciphertext and recipient key (not an SP 800-56C R2 KDF).
:::

::: warning Operational defaults
**Sender:** `decrypt` requires `--expect-signer` / `--expect-pqc-signer`; `--allow-unauthenticated` accepts anyone and prints `sender: UNAUTHENTICATED`.
**Replay:** off unless you pass `--replay-db` (plus `--mac-key` and a pinned signer); then a counter at or below the last one seen is rejected.
**Rotation:** `--min-rotation` drops packets whose sender-declared `rotation_id` is below the floor. It does not identify keys; retire a key by pinning its successor.
**Audit:** `--audit-log` records only replay-DB rollback events and an optional anchor, not encrypt or decrypt.
**HSM:** only the Ed25519 signing key can live in a PKCS#11 token, and it signs there; FileHSM exists only for dev. There is no FIPS mode.
:::

</section>

<style>
.nx-home .VPHome {
  padding-bottom: 0 !important;
}
.nx-home .VPHome > .VPHero,
.nx-home .VPHome > .VPFeatures {
  display: none;
}
.nx-section {
  max-width: 1180px;
  margin: 0 auto;
  padding: 70px 24px;
  border-top: 1px solid var(--vp-c-divider);
}
.nx-section--narrow {
  max-width: 880px;
}
.nx-section h2 {
  font-size: clamp(1.6rem, 2.8vw, 2.2rem);
  font-weight: 700;
  letter-spacing: -0.025em;
  margin-bottom: 18px;
  color: var(--vp-c-text-1);
  display: flex;
  align-items: center;
  gap: 12px;
}
.nx-section p {
  font-size: 1.02rem;
  line-height: 1.7;
  color: var(--vp-c-text-2);
}
</style>
