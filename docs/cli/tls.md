---
title: tls-send / tls-recv
description: Carry one encrypted Nocturne packet over TLS 1.3 with optional mTLS. Composes with encrypt / decrypt.
---

# `tls-send` / `tls-recv`

One-shot TLS 1.3 sender and receiver pair. The on-the-wire payload
is the same opaque packet `encrypt` produced, TLS just provides
reachability, server authentication when you pass `--ca` (and `--sni`
for the host name), and optional mTLS.

See the [TLS guide](../guide/tls) for the operational story; this
page documents the flags.

## Synopsis

```
nocturne-kx tls-send \
  --host <h> --port <n> --in <packet>
  [--ca <pem>] [--sni <name>]
  [--cert <pem> --key <pem>]
  [--insecure-skip-verify]

nocturne-kx tls-recv \
  --port <n> --cert <pem> --key <pem> --out <packet>
  [--bind <host>] [--ca <pem> --require-client-cert]
```

## `tls-send` flags

| Flag      | Required | Description |
|-----------|----------|-------------|
| `--host`  | yes      | DNS name or IP of the receiver. |
| `--port`  | yes      | TLS server port. |
| `--in`    | yes      | Packet to send (produced by `encrypt`). |
| `--ca`    | no       | CA bundle the server certificate must chain to. Default: the system trust store (see [Trust store](#trust-store)). |
| `--sni`   | no       | Name the server certificate must match; also sent as SNI. Default: `--host` (an IP address is matched against the certificate's IP addresses and not sent as SNI). |
| `--cert`  | no       | Client cert PEM for mTLS. |
| `--key`   | no       | Client key PEM for mTLS. Required if `--cert`. |
| `--insecure-skip-verify` | no | Accept any server certificate. Testing only: prints a warning, and the success line says `server NOT verified`. Cannot be combined with `--ca`. |

The server is always verified unless `--insecure-skip-verify` is given:
a missing `--ca` means the system trust store, not "no check", and the
name checked defaults to `--host`.

## Trust store

Without `--ca`, `tls-send` trusts:

- **Linux and other Unix systems:** OpenSSL's default store, which
  distributions point at the system CA bundle (under `/etc/ssl`, for
  example). `SSL_CERT_FILE` and `SSL_CERT_DIR` override it.
- **Windows:** the roots in the Windows *Trusted Root Certification
  Authorities* store (the current user's, which includes the machine's),
  plus OpenSSL's default store, which on Windows is usually empty. A
  root is left out when Windows would not accept it for a TLS server:
  it is also in *Untrusted Certificates*, its permitted purposes exclude
  server authentication (Microsoft ships several roots for code signing
  or time stamping only), or Windows distrusts it from a date on. Windows
  downloads some roots only the first time it needs one, so a root it has
  not fetched yet is missing; if verification fails with `unable to get
  local issuer certificate`, pass the CA with `--ca`.

`--ca` replaces the default store: only the certificates in the bundle
are trusted.

## `tls-recv` flags

| Flag                   | Required | Description |
|------------------------|----------|-------------|
| `--port`               | yes      | Port to listen on. |
| `--cert`               | yes      | Server cert PEM. |
| `--key`                | yes      | Server key PEM. |
| `--out`                | yes      | Where to write the received packet: a new owner-only file (mode 0600, or an owner-only ACL on Windows), flushed and then renamed over `--out`, so it is never seen half-written. A directory, a device or anything else that is not a regular file is refused before anything is received. A file system that does not keep owner-only permissions (FAT, exFAT, a vfat or CIFS mount with a fixed mode) is refused only when the packet is written, after it was received and acknowledged. Known limitation: the ACK means that the packet arrived, not that it was stored, so on such a file system `tls-send` reports the packet sent (exit 0) while `tls-recv` exits 2 without writing it. Keep `--out` on a file system that keeps the permissions. |
| `--bind`               | no       | Listen address. Default: every interface, IPv4 and IPv6 (`[::]` dual-stack; `0.0.0.0` where IPv6 is unavailable). A port already taken on `[::]` is an error, not a reason to listen on IPv4 alone. The startup line prints the address actually bound. |
| `--ca`                 | no       | CA bundle to verify client certs against. |
| `--require-client-cert`| no       | Demand a client cert. Pairs with `--ca`. |

`tls-recv` keeps listening until a client delivers a packet. A client
that fails the handshake, stalls past a time limit, or disconnects
without sending a packet is reported on stderr
(`WARN: dropped a connection: ...`) and the receiver waits for the next
one, so a port scanner or a silent connection cannot end it.

Clients are served one at a time, and each connection gets at most 8 s
from the moment it is accepted, handshake included, and 4 frames
(`tls-send` needs two: DATA, then CLOSE). A client that goes silent,
trickles bytes or keeps sending other frames is dropped at that limit,
which is shorter than `tls-send`'s 10 s handshake limit: a sender queued
behind one such client still gets through. A client that keeps opening
new connections can still keep senders waiting, since connections are
not served in parallel.

Frames count only in sequence: a duplicate or a frame that skips ahead
is never written. The first packet a client delivers is the one
written; a later DATA frame does not replace it
(`WARN: ignored a further DATA frame ...`).

## Examples

### Plain TLS 1.3 (server auth only)

```bash
# Receiver
nocturne-kx tls-recv \
  --port 8443 \
  --cert /etc/nocturne/server.crt --key /etc/nocturne/server.key \
  --out msg.pkt

# Sender
nocturne-kx tls-send \
  --host bob.example.com --port 8443 \
  --ca /etc/nocturne/ca.pem --sni bob.example.com \
  --in msg.pkt
```

### mTLS

```bash
# Receiver, requires a client cert signed by the named CA
nocturne-kx tls-recv \
  --port 8443 \
  --cert server.crt --key server.key \
  --ca clients-ca.pem --require-client-cert \
  --out msg.pkt

# Sender presents its own cert
nocturne-kx tls-send \
  --host bob.example.com --port 8443 \
  --ca server-ca.pem --sni bob.example.com \
  --cert alice.crt --key alice.key \
  --in msg.pkt
```

## What can't be tuned

- TLS version (1.3 only).
- Cipher suite (OpenSSL default 1.3 list).
- Length framing (4-byte BE prefix; a frame carries at most one 2 MiB
  packet, the largest `encrypt` output the CLI accepts).
- `SSL_MODE_AUTO_RETRY` (always on).
- Compression (always off).
- Time limits: 10 s per TCP connect attempt, 10 s for the whole TLS
  handshake, 30 s for the next frame to start and 30 s for a whole frame
  to be sent or received; `tls-recv` also gives each connection 8 s and
  4 frames in all. Each is a fixed deadline that bytes trickling in do
  not move. Library callers set them in `TlsConfig`.

These are intentional. Server verification, on the other hand, is off
unless you pass `--ca` (and `--sni`).

## Build requirement

`tls-send` / `tls-recv` only exist when the binary was built with
`-DENABLE_TLS_TRANSPORT=ON` (the default) against OpenSSL 3.0 or later.
CMake turns the transport off, with a status message, when it finds no
OpenSSL or an older one. Without it, both subcommands print:

```
ERR: this binary was built without the TLS transport (ENABLE_TLS_TRANSPORT=OFF or OpenSSL missing)
exit 2
```

## Exit codes

| Code | Meaning |
|------|---------|
| 0    | One packet sent / received cleanly. |
| 2    | Any failure, reported on stderr as `ERR: ...`: a usage error (a missing, unknown or malformed flag, such as `--port 0`), a file that cannot be read or written, or a build without the TLS transport. `tls-send`: a connect, handshake, verification or I/O error (including a time limit), or a receiver that refused the packet (NAK) or hung up before acknowledging it. `tls-recv`: the listening socket could not be set up (port taken, unreadable `--cert` / `--key`) or failed. |

Neither subcommand exits with 1, not even for a usage error; treat any
non-zero code as failure. (`nocturne-kx` itself prints the usage and
exits with 1 when the subcommand is missing or unknown.) A client that
misbehaves does not end `tls-recv`: it is reported with `WARN:` and the
receiver keeps listening.
