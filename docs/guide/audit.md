---
title: Audit log
description: What the CLI's hash-chained JSONL audit log records, how audit-verify checks it, and what it cannot detect.
---

# Audit log

`--audit-log <path>` appends JSONL records chained by BLAKE2b-256,
optionally signed per record with an Ed25519 key. Read the limits below
before relying on it: the CLI records very few events, and
`audit-verify` cannot detect every kind of tampering (NKX-AUD-020).

## What gets logged

Only these events produce records:

| Event | `sev` / `cat` / `sub` |
|-------|-----------------------|
| `--audit-anchor <file>` given: the file's bytes (hex), once per run | `SECURITY` / `ANCHOR` / `TSA` |
| Replay DB missing while the `--tpm-counter` file shows history, or the DB is older than the counter | `SECURITY` / `ReplayDB` / `rollback` |
| The `--tpm-counter` file could not be written or replaced | `SECURITY` / `ReplayDB` / `counter` |

`encrypt`, `decrypt`, replay rejections, signature failures, key
generation and HSM operations are **not** logged.

## Record format

```jsonl
{"ts":1796680766877,"sev":"SECURITY","cat":"ANCHOR","sub":"TSA","msg":"7473612d...","prev":"0000...0000","hash":"16df...ae9d","sig":"3855...900a","pub":"f59e...c3a1"}
```

- `ts` is milliseconds since the Unix epoch.
- `hash` = BLAKE2b-256(`prev` ‖ u64le(`ts`) ‖ u8(severity) ‖ 0x00 ‖ `cat`
  ‖ 0x00 ‖ `sub` ‖ 0x00 ‖ `msg`), hex-encoded.
- `prev` is the previous record's `hash`; 32 zero bytes for the first
  record of a chain.
- With `--audit-sign-key`, `sig` is an Ed25519 signature over the 32-byte
  `hash` and `pub` is the signer's public key, both hex.
- Only `"` is escaped in `msg`; `cat` and `sub` are not escaped.

The last hash is also written to `<path>.chain`, and the next run
continues the chain from it.

## Enabling

```bash
# Chained, unsigned log (give the path a directory component: a bare
# file name such as audit.jsonl is silently not written)
./build/nocturne-kx decrypt ... --audit-log ./logs/audit.jsonl

# Per-record Ed25519 signing: a raw 64-byte Ed25519 secret key. A file of
# any other size, or a missing file, is ignored and the log stays unsigned.
./build/nocturne-kx decrypt ... \
  --audit-log ./logs/audit.jsonl \
  --audit-sign-key /etc/nocturne/auditor_sk.bin

# Mirror each record into a directory
./build/nocturne-kx decrypt ... \
  --audit-log ./logs/audit.jsonl \
  --audit-worm-dir /mnt/audit-mirror
```

Global options go **after** the subcommand name.

`--audit-worm-dir` writes each record to
`<dir>/<ts>-<first 16 hex of hash>.json` and clears the
file's owner-write bit. That is not write-once storage: the owner can set
the bit again and change or delete the file. For immutability, point it
at storage that enforces it (S3 Object Lock, an append-only mount) or
forward the log off the host.

## Verifying

```bash
./build/nocturne-kx audit-verify ./logs/audit.jsonl \
  --expect-signer /etc/nocturne/auditor_pk.bin
# Audit chain verification
#   file:             "./logs/audit.jsonl"
#   records checked:  3
#   ok:               yes
```

On failure the output adds the first failing line and up to 32 errors,
and the exit status is 3:

```
  ok:               NO
  first failure:    line 2
  errors:
    line 2: hash mismatch (record tampered)
```

## What verification does not catch

- **Records cut from the end, or an emptied file.** Nothing signs the
  chain head or the record count, so a truncated or empty log verifies
  (`records checked: 0`, `ok: yes`).
- **A rewritten unsigned log.** The chain is an unkeyed hash; anyone who
  can write the file can recompute every hash.
- **A log re-signed with another key** when `--expect-signer` is not
  given: each record is checked against its own `pub` field.
- **Concurrent writers.** Two processes appending to the same log read the
  same `.chain` and fork the chain.

## Rotating a log

The next record continues from `<path>.chain`. Move the `.chain` file
together with the log, or the new file's first record will not start
from zero and `audit-verify` reports `first record prev != zero`:

```bash
mv ./logs/audit.jsonl       ./logs/audit-$(date +%Y%m%d).jsonl
mv ./logs/audit.jsonl.chain ./logs/audit-$(date +%Y%m%d).jsonl.chain
```

## Programmatic API

`src/security/audit_logger.hpp` has a separate, richer logger
(`nocturne::security::AuditLogger`: sequence numbers, ISO-8601
timestamps, action / object / result fields). Its format and verifier
differ from the CLI's, `audit-verify` does not read it, and only the
tests use it today.

```cpp
#include "src/security/audit_logger.hpp"

nocturne::security::AuditLoggerConfig cfg;
cfg.log_file         = "/var/log/nocturne/audit-enterprise.jsonl";
cfg.enable_signing   = true;
cfg.signing_key_path = "/etc/nocturne/auditor_sk.bin";

nocturne::security::AuditLogger logger(cfg);
logger.log(nocturne::security::AuditSeverity::INFO,
           "CRYPTO", "DECRYPT", "nocturne-cli", "SUCCESS");

const auto result = logger.verify_chain();
if (!result.valid && result.first_failure_seq) {
    std::cerr << "chain broken at seq=" << *result.first_failure_seq << "\n";
}
```

::: warning `verify_chain()` is not an authenticity check
It recomputes the hash chain and checks each record's signature against
the public key stored in that same record; it takes no expected key.
Whoever can rewrite the file can re-sign every record with a key of
their own, and the rewritten log still verifies (NKX-AUD-024). Treat it
as a consistency check only. For the CLI's log, `audit-verify
--expect-signer <pk>` pins the signing key.
:::

## SIEM forwarding

The CLI forwards nothing to a SIEM. `src/security/siem_connector.hpp`
(used only by tests) can send syslog over UDP, TCP or TLS and format CEF
and LEEF; without a CA bundle its TLS sender does not verify the server.
The HTTP sinks (Splunk HEC, Elasticsearch, Kafka, webhook) throw "not yet
wired".
