---
title: Operations guide
description: Key lifecycle, log rotation, file permissions, backup and recovery, and incident response for Nocturne-KX deployments.
---

# Operations guide

Nocturne-KX is a single CLI binary with no server mode, no configuration file, and no daemon. It is dynamically linked against libsodium, the C++ runtime, OpenSSL (when built with the TLS transport) and liboqs (when a shared system liboqs is used). Every operation is an explicit, one-shot CLI call; state lives in three kinds of files: key material, the replay database, and the audit log. This guide covers keeping those files healthy.

::: warning Research prototype
Nocturne-KX has not had an independent security audit. Packets have no forward secrecy, and several features below have documented limits.
:::

## File layout

A typical layout looks like:

```
/etc/nocturne/
  receiver_hybrid_pk.bin      # public (world-readable is fine)
  receiver_hybrid_sk.bin      # secret, raw bytes (0600, owner: nocturne service account)
  sender_hybrid_sig_pk.bin    # public: the signer this receiver pins
  replay.macsk                # 32-byte replay DB MAC key (0600)
  auditor_pk.bin              # public (verify audit log)
  auditor_sk.bin              # secret, raw 64-byte Ed25519 key (0600)

/var/lib/nocturne/
  replay.db                   # AEAD-encrypted; flushed temp file + rename
  replay.db.lock              # held by the process using the DB; never delete it while one runs

/var/log/nocturne/
  audit.log                   # JSONL, appended to by the CLI
  audit.log.chain             # last chain hash, rewritten by the logger after each record
```

All key files are raw bytes. `gen-receiver` and `gen-signer` create the secret keys owner-only (mode 0600; on Windows an owner-only ACL). Restrict keys you copy or provision by other means yourself. The passphrase-protected `NCHSM2` format is read only by the development `FileHSM` (`--sign-hsm-uri file://...`), and nothing in the toolkit writes it; receiver keys, PQC keys and the audit key are always raw files.

Set permissions immediately after provisioning:

```bash
chown -R nocturne:nocturne /etc/nocturne /var/lib/nocturne /var/log/nocturne
chmod 700 /etc/nocturne /var/lib/nocturne
chmod 600 /etc/nocturne/*_sk.bin /etc/nocturne/replay.macsk
chmod 644 /etc/nocturne/*_pk.bin
chmod 755 /var/log/nocturne
chmod 640 /var/log/nocturne/audit.log
```

## Systemd unit

Run nocturne-kx as an unprivileged user. Since the binary is called as a one-shot per message, trigger it from your application layer, for example as a templated unit started once per packet:

```bash
systemctl start "nocturne-decrypt@$(systemd-escape --path /var/spool/nocturne/msg-0001.pkt).service"
```

```ini
# /etc/systemd/system/nocturne-decrypt@.service
[Unit]
Description=Nocturne-KX decrypt %f

[Service]
Type=oneshot
User=nocturne
Group=nocturne
# nocturne-kx locks the replay DB itself (replay.db.lock), but a second
# instance waits only 5 seconds for it and then fails. flock on a separate
# file queues the instances instead.
ExecStart=/usr/bin/flock /var/lib/nocturne/replay.lock \
  /usr/local/bin/nocturne-kx decrypt \
  --rx-pk /etc/nocturne/receiver_hybrid_pk.bin \
  --rx-sk /etc/nocturne/receiver_hybrid_sk.bin \
  --expect-pqc-signer /etc/nocturne/sender_hybrid_sig_pk.bin \
  --pqc-sig-type hybrid \
  --replay-db /var/lib/nocturne/replay.db \
  --mac-key /etc/nocturne/replay.macsk \
  --audit-log /var/log/nocturne/audit.log \
  --audit-sign-key /etc/nocturne/auditor_sk.bin \
  --in %f --out %f.plain
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/var/lib/nocturne /var/log/nocturne /var/spool/nocturne
```

The replay DB must exist before the first run (`nocturne-kx replay-db-init --replay-db /var/lib/nocturne/replay.db --mac-key /etc/nocturne/replay.macsk`), and `--replay-db` requires the pinned signer; `decrypt` requires one anyway unless `--allow-unauthenticated` is given. The plaintext file (`%f.plain`) is created owner-only (mode 0600) for the service user and appears only once the decrypt succeeded: a consumer running as another user needs it handed over explicitly. Two instances never use the DB at the same time: the second waits for the first, up to 5 seconds without the `flock` wrapper, and then fails. The audit log records only replay-DB rollback and counter-file failures; see [Audit log](./guide/audit).

For `encrypt --sign-hsm-uri`, set the HSM variables with an `EnvironmentFile`, never on the command line. Systemd does not allow a comment after a value, so keep comments on their own lines:

```ini
# /etc/nocturne/env
# PKCS#11 module for hsm:// URIs
PKCS11_LIB=/usr/lib/softhsm/libsofthsm2.so
NOCTURNE_HSM_PIN=...
# Only for NCHSM2 key files with file:// (development)
# NOCTURNE_HSM_PASSPHRASE=...
```

## Key lifecycle

### Initial provisioning

```bash
# On an offline or air-gapped machine
./nocturne-kx gen-receiver /etc/nocturne --kem hybrid
./nocturne-kx gen-signer   /etc/nocturne --sig-type hybrid
head -c 32 /dev/urandom > /etc/nocturne/replay.macsk

# Audit signing key: an ordinary Ed25519 signer key pair, renamed
./nocturne-kx gen-signer /root/auditor-keys
mv /root/auditor-keys/sender_ed25519_sk.bin /etc/nocturne/auditor_sk.bin
mv /root/auditor-keys/sender_ed25519_pk.bin /etc/nocturne/auditor_pk.bin

chmod 600 /etc/nocturne/*_sk.bin /etc/nocturne/replay.macsk
```

On a receiver, keep only what it needs: its own receiver key pair, the signer's public key, the MAC key and the audit key. The signer's secret key belongs on the sender.

An HSM can hold only the classical Ed25519 signing key (`--sign-hsm-uri hsm://token:label`); KEM keys and PQC signing keys are always files. See the [HSM guide](./guide/hsm).

### Rotation

There is no rotation daemon and the CLI has no rotation command. Rotation is a manual event:

1. Generate new keys.
2. Distribute the new public keys: senders need the new receiver key, receivers need to pin the new signer key.
3. Run `decrypt` with the old receiver key for any in-flight packets.
4. Once all senders have switched, retire the old keys and delete the files.

`--rotation-id` / `--min-rotation` are a sender-declared epoch number; they do not identify keys. Retiring a signing key works by pinning its successor.

`nocturne::security::KeyRotationManager` (`src/security/key_rotation.hpp`) is a library that only the tests use. Its "dual control" collects two distinct approver names before switching the active key, but the names are not authenticated, the requester may approve its own rotation, the new key is generated in the HSM before any approval, and the `COMPROMISE` trigger skips approval (NKX-AUD-022). Do not treat it as two-person control.

## Replay database

The replay DB is the only mutable state that must survive across restarts.

::: warning Backups re-open the replay window
Restoring a backup rolls the counters back: every packet accepted since the backup becomes acceptable again. With `--tpm-counter` (a plain counter file, not a TPM; keep it where an attacker cannot roll it back) the restored DB is refused with "rollback detected" instead. Keep backups for disaster recovery only, and rotate keys after restoring one.
:::

::: warning One process per DB, never shared across hosts
A process holds `<db>.lock` while it uses the DB; another one waits up to 5 seconds and then fails with `replay db is in use by another process`. Anyone who can open the lock file can hold it and stall the DB, so keep the directory private. Use one process at a time per DB, and a separate DB, with its own MAC key, per host. A DB is bound only to its MAC key, so never let two DBs share one.
:::

::: danger Losing the replay DB
With `--replay-db`, `encrypt` and `decrypt` refuse a missing DB. Recreating it with `replay-db-init` starts every counter at zero, which lets an attacker replay every packet delivered so far; with `--tpm-counter`, `replay-db-init` refuses while the counter file shows earlier history. If the DB is lost, rotate all receiver keys before you recreate it, so that pre-rotation packets cannot decrypt.
:::

Every write goes to a new temporary file (`replay.db.tmp-<hex>`) that is flushed to disk and renamed over the DB, and the directory is synced. After a power loss the DB is the previous version or the new one, at worst next to a stray temporary file that can be deleted once no process uses the DB.

## Audit log rotation

The CLI appends JSONL records; it records only replay-DB rollback and counter-file failures plus the optional anchor record. Verify the chain before rotating, and move the `.chain` file with the log, otherwise the next record continues the old chain and the new file fails `audit-verify` at line 1:

```bash
./nocturne-kx audit-verify /var/log/nocturne/audit.log \
  --expect-signer /etc/nocturne/auditor_pk.bin

mv /var/log/nocturne/audit.log       /var/log/nocturne/audit-$(date +%Y%m%d).log
mv /var/log/nocturne/audit.log.chain /var/log/nocturne/audit-$(date +%Y%m%d).log.chain
```

For logrotate, drop the `.chain` file after rotation so the new file starts a fresh chain (`audit-verify` does not need it):

```
/var/log/nocturne/audit.log {
    daily
    rotate 90
    compress
    missingok
    notifempty
    prerotate
        /usr/local/bin/nocturne-kx audit-verify /var/log/nocturne/audit.log \
          --expect-signer /etc/nocturne/auditor_pk.bin \
          >> /var/log/nocturne/verify.log 2>&1
    endscript
    postrotate
        rm -f /var/log/nocturne/audit.log.chain
    endscript
    create 640 nocturne nocturne
}
```

`audit-verify` does not detect records cut from the end of a log or an emptied log, so keep copies off the host.

## Monitoring

Nocturne-KX has no metrics endpoint and no health-check command. Wire it up through exit codes and your own logs:

```bash
# Smoke test: classical primitives only (no ML-KEM, ML-DSA, HSM or TLS).
# It writes and deletes two scratch files in the current directory.
./nocturne-kx self-test || alert "nocturne self-test failed"
```

The CLI forwards nothing to a SIEM. Ship `audit.log` and the CLI's stderr with your usual log forwarder.

## Incident response

Packet errors are printed as `ERR: <Name>: <message>` on stderr, with exit status 2; see the [decrypt reference](./cli/decrypt) for the full list.

### ReplayDetected

```
ERR: ReplayDetected: replay detected: counter too small
```

1. The audit log does not record decrypts, so find the original delivery in your application's logs.
2. If the replay came from an unexpected source, rotate receiver keys.
3. If it came from a legitimate sender in a retry loop, check that the sender uses its own replay DB: without one it uses clock counters (microseconds since the Unix epoch), so packets are rejected as replays if the sender's clock steps backwards or it switches between a DB and no DB.

### AeadAuthFailed

```
ERR: AeadAuthFailed: aead decrypt failed (auth)
```

The packet was tampered with in transit or the wrong receiver key was used. Verify that `--rx-pk` and `--rx-sk` match, then treat any failure with correct keys as a tamper event.

### UnexpectedSigner

```
ERR: UnexpectedSigner: the packet is signed by Ed25519 key <fingerprint>, not by the pinned key <fingerprint>
```

The packet carries a valid signature by another Ed25519 key than the one `--expect-signer` pins, and its other signatures check out (a PQC signature, if any, under `--expect-pqc-signer`). The fingerprints are those of the `sender:` line. Compare the first one with `b2sum -l 256 <pk-file>` of the sender keys you know: if it matches one, the wrong key was pinned; otherwise the sender's key changed without notice or the packet came from someone else, so alert and investigate. A damaged or forged signature gives `SignatureVerifyFailed` instead, and so does a PQC signature that was stripped or added on the way or cannot be verified. The error speaks for the signatures only: it is decided before the AEAD, so it does not mean the packet would decrypt (a packet made for another receiver, or whose ciphertext was damaged before it was signed, gets it too).

### SignatureVerifyFailed / SignerBindingMismatch

```
ERR: SignatureVerifyFailed: pqc signature verification failed
ERR: SignerBindingMismatch: packet is not bound to the pinned PQC signer
```

The signature does not verify under the pinned key, or the packet is bound to a different signer. Signatures are checked before decryption, so a tampered packet also ends here. Either the sender's key rotated without notifying you, or the packet came from someone else (with `--expect-signer`, a valid signature by another Ed25519 key is `UnexpectedSigner`, above, when the packet's other signatures check out). Alert and investigate.
