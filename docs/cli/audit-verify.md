---
title: audit-verify
description: Walk a JSONL audit log written by --audit-log; recompute the BLAKE2b hash chain and verify per-record Ed25519 signatures.
---

# `audit-verify`

Validates an audit log written by `--audit-log` (the CLI's inline
format). Reports every chain or signature error it finds, with line
numbers. See the [audit guide](../guide/audit) for the record format and
for what the log records in the first place.

## Synopsis

```
nocturne-kx audit-verify <log-path> [--expect-signer <pk-file>]
```

## Arguments

| Argument            | Description |
|---------------------|-------------|
| `&lt;log-path&gt;`        | JSONL file written by `--audit-log`. |
| `--expect-signer`   | Optional 32-byte Ed25519 public key file. With it, every record must carry a signature by this key; unsigned records and other keys are errors. Without it, a signed record is checked against the `pub` key it carries itself. |

## Examples

### Plain chain verification

```bash
nocturne-kx audit-verify /var/log/nocturne/audit.jsonl
# Audit chain verification
#   file:             "/var/log/nocturne/audit.jsonl"
#   records checked:  3
#   ok:               yes
```

### Chain + signer pinning

```bash
nocturne-kx audit-verify /var/log/nocturne/audit.jsonl \
  --expect-signer /etc/nocturne/auditor_pk.bin
```

### Tampered log

```bash
# change the subject of record 2
sed -i '2s/"sub":"TSA"/"sub":"XSA"/' audit.jsonl

nocturne-kx audit-verify audit.jsonl
# Audit chain verification
#   file:             "audit.jsonl"
#   records checked:  3
#   ok:               NO
#   first failure:    line 2
#   errors:
#     line 2: hash mismatch (record tampered)
# (exit 3)
```

Up to 32 errors are listed.

## What gets hashed

Each line is parsed field by field; the hash is recomputed over a byte
string, not over the JSON text:

```
hash = BLAKE2b-256(prev || u64le(ts) || u8(sev) || 0x00 || cat || 0x00 || sub || 0x00 || msg)
```

Each record's `prev` must equal the previous record's `hash`, and the
first record's `prev` must be all zeros. The parser expects the exact
single-line layout the logger writes, so re-formatting the JSON (for
example pretty-printing it) breaks verification.

## Limits

`audit-verify` does not detect:

- records removed from the end of the log, or an empty log (no signed
  chain head or record count exists);
- a rewritten unsigned log (the chain is an unkeyed hash);
- a log re-signed with another key when `--expect-signer` is not given.

It reads only the CLI's inline format. The separate
`nocturne::security::AuditLogger` format has its own `verify_chain()`.

## Exit codes

| Code | Meaning |
|------|---------|
| 0    | Every record verified (and matched `--expect-signer`, if given). |
| 1    | Missing `&lt;log-path&gt;` or unknown argument. |
| 2    | `--expect-signer` file missing or not 32 bytes. |
| 3    | Verification failed, or the log file could not be opened. |
