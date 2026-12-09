---
title: TLS transport
description: Carry one encrypted Nocturne packet over TLS 1.3 with optional mTLS. Composes with encrypt / decrypt; never replaces them.
---

# TLS transport

The `tls-send` / `tls-recv` subcommands carry one opaque encrypted
packet over `TcpTlsTransport`, a sibling of `MemoryTransport`
implemented on top of OpenSSL.

TLS here is a *transport*, not the cryptography. The packet itself is
already encrypted by `encrypt` (and signed or replay-protected if you
asked for that). TLS adds:

- Network reachability over arbitrary IP infrastructure.
- Optional mutual authentication (mTLS) against a CA bundle.
- Server certificate verification on every connection: the chain
  against `--ca` (default: the system trust store; see
  [Trust store](../cli/tls#trust-store)) and the name against
  `--sni` (default: `--host`). `--insecure-skip-verify` is the only way
  to turn it off.

## Requirements

- Build with `-DENABLE_TLS_TRANSPORT=ON` (default).
- OpenSSL ≥ 3.0 in the link line (libssl-dev on Debian / Ubuntu). With
  an older OpenSSL (1.1.1 on RHEL 8, Debian 11, Ubuntu 20.04) CMake says
  so and builds without the TLS transport.

## Receiver

```bash
./build/nocturne-kx tls-recv \
  --port 8443 \
  --cert /etc/nocturne/server.crt.pem \
  --key  /etc/nocturne/server.key.pem \
  --out  msg.pkt
```

mTLS:

```bash
./build/nocturne-kx tls-recv \
  --port 8443 \
  --cert /etc/nocturne/server.crt.pem \
  --key  /etc/nocturne/server.key.pem \
  --ca   /etc/nocturne/clients-ca.pem \
  --require-client-cert \
  --out  msg.pkt
```

## Sender

```bash
./build/nocturne-kx tls-send \
  --host bob.example.internal \
  --port 8443 \
  --ca   /etc/nocturne/server-ca.pem \
  --sni  bob.example.internal \
  --in   msg.pkt
```

mTLS client cert:

```bash
./build/nocturne-kx tls-send \
  --host bob.example.internal \
  --port 8443 \
  --ca   /etc/nocturne/server-ca.pem \
  --sni  bob.example.internal \
  --cert /etc/nocturne/alice.crt.pem \
  --key  /etc/nocturne/alice.key.pem \
  --in   msg.pkt
```

## Defaults

| Setting           | Value             | Override?       |
|-------------------|-------------------|-----------------|
| TLS version       | 1.3 only          | No              |
| Cipher policy     | OpenSSL default 1.3 | No            |
| Framing           | 4-byte BE length prefix | No        |
| Max frame size    | one 2 MiB packet + 22 B of frame fields | No |
| Auto retry        | `SSL_MODE_AUTO_RETRY` | No          |
| Compression       | Disabled          | No              |
| Server verification (`tls-send`) | On: chain against `--ca` (or the system trust store), name against `--sni` (or `--host`) | `--insecure-skip-verify` (testing only) |
| Connections per `tls-recv` | Until one delivers a packet; failing clients are skipped | No |
| TCP connect limit | 10 s per address  | `TlsConfig::connect_timeout` (library) |
| Handshake limit   | 10 s in total     | `TlsConfig::handshake_timeout` (library) |
| Frame start limit | 30 s from the call | `TlsConfig::io_timeout` (library) |
| Whole frame limit | 30 s per frame    | `TlsConfig::frame_timeout` (library) |
| Connection limit  | none; `tls-recv`: 8 s and 4 frames | `TlsConfig::connection_timeout` (library) |

Every limit is a fixed deadline: bytes that trickle in do not move it.

The fixed protocol settings (version, ciphers, framing, compression)
are intentional.

## Composing with `encrypt`/`decrypt`

```bash
# Sender pipeline
nocturne-kx encrypt --rx-pk bob.pk --kem hybrid \
  --pqc-sign-key alice_sig.sk --pqc-sign-pk alice_sig.pk --pqc-sig-type hybrid \
  --in note.txt --out msg.pkt
nocturne-kx tls-send --host bob.internal --port 8443 --ca ca.pem --sni bob.internal --in msg.pkt

# Receiver pipeline (run on bob's box)
nocturne-kx tls-recv --port 8443 --cert s.crt --key s.key --out msg.pkt
nocturne-kx decrypt --rx-pk bob.pk --rx-sk bob.sk \
  --expect-pqc-signer alice_sig.pk --pqc-sig-type hybrid \
  --in msg.pkt --out note.txt
```

Why split? Because the on-the-wire packet is *already* end-to-end
encrypted, and authenticated: `decrypt` requires the signer to be pinned,
as above, unless `--allow-unauthenticated` accepts anyone. `tls-recv`
writes the packet to `--out` as a new owner-only file renamed into
place. TLS is an availability + addressability layer;
if it breaks tomorrow the packet is still safe to handle out of band
(USB stick, paper QR, ham radio). The CLI never loses the property
that ciphertext is independent of transport.

## Design notes

- `tls-send` / `tls-recv` skip the `NEGOTIATE` frame and use
  `DATA(seq=1) + CLOSE(seq=2)` for a clean one-shot. `Session::on_receive`
  sequences `DATA`, `NEGOTIATE` and `CLOSE` frames and never rewinds the
  peer's sequence. Its verdict decides delivery: a duplicate or a frame
  that skips ahead is never delivered. `ACK` and `NAK` frames are
  feedback outside the sequence: they carry `seq=0`, are applied whenever
  they arrive, and are never answered.
- A frame takes its sequence number when it is sent, not when
  `Session::make_*` builds it: `TcpTlsTransport::send` numbers the frame
  just before writing it and returns that number, so a frame it refuses
  with `std::length_error` leaves no gap. A `Session` serves one
  connection; give each connection a fresh one (`tls-recv` does).
- An `ACK` confirms that a frame arrived in sequence, not that it was
  stored. `tls-recv` writes the first packet a client delivers; a further
  `DATA` frame on that connection is ACKed like any frame in sequence but
  not written, and only a `WARN` on the receiver's stderr says so. Send
  one packet per connection, as `tls-send` does.
- Certificates are loaded from disk per invocation; no global state
  is shared across runs.
- Without `--ca`, OpenSSL's default store is the system trust store on
  Linux. On Windows it is not (an MSYS2 build looks under
  `C:/msys64/ucrt64/etc/ssl`, usually empty), so the client also reads
  the Windows ROOT store through CryptoAPI and keeps only the roots
  Windows itself would accept for a TLS server: Microsoft restricts some
  roots to code signing or other purposes, and distrusts others from a
  date on, through store properties OpenSSL does not see.
- Every network wait runs against a fixed deadline (see Defaults). An
  idle limit that each byte restarted let one peer hold `tls-recv`
  forever with a byte every 29 s. `tls-recv` serves one client at a
  time and gives each 8 s from accept to its last frame, under the 10 s
  `tls-send` allows for its handshake, so a sender queued behind a
  stalling client still gets through. Serving clients in parallel (with
  a cap) would also stop a client that keeps reconnecting; that is not
  done yet.
- `TlsAcceptor::accept` throws `TlsConnectionError` (`TlsTimeoutError`
  for a stall) when one client fails and stays usable; `tls-recv` logs
  the error and accepts the next client. When `accept()` itself runs out
  of descriptors or buffers (`EMFILE`, `ENFILE`, `ENOBUFS`, `ENOMEM`), it
  pauses 100 ms and throws `TlsAcceptorBusy`, also a
  `TlsConnectionError`: the client stays queued, and `tls-recv` reports
  it and keeps listening.
- The TLS code is exercised in CI on pushes and pull requests to `main`:
  `tests/protocol/test_tcp_tls_transport.cpp` covers TLS 1.3 loopback,
  mTLS, missing-cert rejection, graceful peer close, server verification
  (untrusted CA, wrong host name, the explicit opt-out), the time limits,
  and clients that fail or do not speak TLS.
