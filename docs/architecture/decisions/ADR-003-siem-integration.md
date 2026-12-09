---
title: "ADR-003: SIEM integration"
description: "SIEM delivery is an optional adapter; external log shippers are the primary path; unimplemented backends return NOT_IMPLEMENTED."
---

# ADR-003: SIEM integration

- Status: Proposed (items labelled "Owner decision" restate the decisions the owner made on 2026-12-08; everything else needs sign-off)
- Date: 2026-12-08

## Context

`SIEMConnector` (`src/security/siem_connector.hpp`, 845 lines) formats audit records as RFC 5424 syslog, CEF, LEEF or Splunk HEC and sends them over UDP, TCP or TLS. Only its test uses it (`tests/security/test_siem_connector.cpp:15`). The owner decided that it stays as an optional or experimental adapter and never becomes a dependency of the cryptographic core, that unimplemented backends return NOT_IMPLEMENTED (or UNSUPPORTED) and never succeed silently, that integration through external log shippers is the primary low-dependency option, and that direct integrations do not grow before a real customer needs them.

## Problem

The connector lists backends it does not implement (`siem_connector.hpp:760-766`), authenticates a TLS server only when a CA is configured (`:606-616`), sets no timeouts, and, through `security::AuditLogger`, would run network I/O under the audit lock (`src/security/audit_logger.hpp:881-884`, `:826`). The logger integration returns quietly when no sender is set (`audit_logger.hpp:739-741`), so a configured SIEM can receive nothing without anyone noticing.

## Current implementation

| Backend | State | Evidence (`src/security/siem_connector.hpp`) |
|---|---|---|
| NONE | no-op by design | `:738`; test `tests/security/test_siem_connector.cpp:295` |
| Syslog UDP and TCP, CEF, LEEF | implemented | formatting `:746-758`, sending `:770-781` |
| Syslog TLS | implemented when built with TLS; the server is verified only when a CA bundle is set, otherwise `SSL_VERIFY_NONE` | `:606-616` |
| Splunk HEC, Elasticsearch, Kafka, webhook | throw `std::runtime_error` "not yet wired" | `:760-766`, `:797-811` |
| `format()` for unsupported types | returns an empty string | `:834-838` |

- No socket send or receive timeout is set anywhere in the file (no `SO_SNDTIMEO` or `SO_RCVTIMEO`); every send resolves DNS again (`:449`). The connector calls `WSAStartup` itself (`:427-430`) and builds its own TLS client instead of sharing the transport's.
- In `security::AuditLogger`, a configured SIEM type without a sender returns quietly, and send exceptions vanish unless an error callback is set (`src/security/audit_logger.hpp:738-750`). The send runs inside `log()` under the logger's mutex (`:881-884`, `:826`).
- The test accepts any `std::runtime_error` from an unwired backend (`test_siem_connector.cpp:244-253`), so "not implemented" and a network failure look the same.
- Build: the `security-siem-test` target (`CMakeLists.txt:590`); the test is the only file that includes the connector (`tests/security/test_siem_connector.cpp:15`).

## Alternatives

1. Delete the connector. Rejected by the owner.
2. Implement every backend (libcurl, librdkafka). Rejected: new dependencies and attack surface without a customer.
3. Keep it as it is. Rejected: silent success and an unverified TLS default.
4. Chosen: an optional adapter limited to what works, with external shippers as the documented primary path.

## Security implications

- Today: syslog over TLS without a CA authenticates no server (`siem_connector.hpp:612-616`; implemented, insecure default); UDP gives no delivery guarantee; with no socket timeouts, a stalled collector can block the caller indefinitely.
- Planned: verified TLS by default, bounded time and memory, no network work under shared locks, explicit errors for anything not delivered.
- With external shippers, transport security is the shipper's configuration, outside Nocturne-KX; the documentation says so. Records carry no secrets (ADR-002), but peer fingerprints and key ids are metadata that a SIEM operator will see.

## Performance implications

A shipper decouples logging from delivery entirely. If the adapter is used, sending happens after the audit lock is released, so network latency never adds to the logged operation's latency; a bounded queue caps memory.

## Maintenance cost

845 lines plus a second TLS client setup (`siem_connector.hpp:606-616`) next to the transport's (`src/tcp_tls_transport.hpp:730-731`). Restricting the adapter to syslog and reusing one TLS client reduces both; no libcurl or librdkafka.

## Compatibility implications

No CLI or library consumer exists (the test is the only includer, `test_siem_connector.cpp:15`), so removing backends affects only the test. The "SIEM-stable contract" wording around error codes (`CHANGELOG.md:7`, `docs/cli/index.md:167-168`) becomes "stable integer error codes" (ADR-007).

## Decision

Owner decision (2026-12-08):
1. SIEM integration is never a dependency of the core library or the default CLI build. `SIEMConnector` stays as an optional or experimental adapter.
2. Unimplemented backends return NOT_IMPLEMENTED. No path reports success for a record that was neither delivered nor queued.
3. The primary, documented path is an external log shipper (for example rsyslog `imfile`, Fluent Bit or Vector) that tails the JSONL audit file. It needs no code in Nocturne-KX.
4. Direct SIEM integrations grow only for a real customer requirement.

Proposed:

5. The adapter builds only with an experimental CMake option, default off. It consumes finished v2 audit records (ADR-002) and nothing else from the core; the core never includes it.
6. Supported backends: syslog over UDP, TCP and TLS. Splunk HEC, Elasticsearch, Kafka and webhook return a typed `NotImplemented` status (or their enum values are removed); `format()` reports an error instead of returning an empty string.
7. A configured SIEM type without a sender is a configuration error, not a no-op.
8. TLS: verification on by default with the system trust store, a configurable CA and hostname verification; turning verification off needs an explicit insecure option. One TLS client implementation, shared with the transport.
9. Bounds: connect and send deadlines are mandatory, and nothing is sent while a shared lock is held. Delivery stays synchronous and reports every failure to the caller. A bounded queue (records and bytes) with a stated drop policy and counter, bounded retries with backoff, and a shutdown deadline are added only together with a real requirement for asynchronous delivery (decision 4).
10. Each record stays one line on the wire: CR and LF are encoded in every format, and the syslog MSGID is sanitized.

## Consequences

- Operators who want a SIEM run a shipper they already know; Nocturne-KX documents the file format and the rotation it expects.
- The adapter becomes small and honest; requests for Splunk or Kafka are answered with NOT_IMPLEMENTED until a customer requirement justifies the dependency.

## Validation strategy

- Each unwired backend returns `NotImplemented`, distinguishable in the test from a network error.
- A configured type without a sender fails.
- TLS: a server with an untrusted certificate is refused by default; a hostname mismatch is refused.
- A collector that accepts the connection and never reads: `send` returns within its deadline; the queue never exceeds its bound; the drop counter is reported.
- A TSan test shows that no shared lock is held during a send; one CI job builds with the experimental option on.
- Documentation example: a shipper configuration tested against a local collector in CI or by hand, with the result recorded.

## Revisit criteria

- A customer requires a specific SIEM backend that a shipper cannot serve.
- A deployment without a writable filesystem, where tailing a file is impossible.
- A requirement for guaranteed delivery or for signed transport of audit records.
