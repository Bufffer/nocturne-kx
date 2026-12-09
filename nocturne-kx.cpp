/**
 * @file nocturne-kx.cpp
 * @brief Nocturne-KX CLI: X25519, hybrid X25519+ML-KEM-1024 or ML-KEM-1024
 *        packets; post-quantum only with --kem hybrid or --kem mlkem
 *
 * Copyright (c) 2025-2026 Halil İbrahim Serdaroğlu
 *
 * This software is the exclusive property of Halil İbrahim Serdaroğlu.
 * All rights reserved.
 *
 * Trademark: Nocturne-KX™
 *
 * Licensed under the MIT License (see LICENSE file)
 *
 * @author Halil İbrahim Serdaroğlu
 * @version 4.0.0
 * @date 2025
 */

#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>
#include <chrono>
#include <unordered_map>
#include <mutex>
#include <sstream>
#include <cstdio>
#include <random>
#include <thread>
#include <atomic>
#include <map>
#include <algorithm>
#include <functional>
#include <span>
#include "src/double_ratchet.hpp"
#include "src/handshake.hpp"
#include "src/transport.hpp"
#include "src/core/side_channel.hpp"
#include "src/hsm/pkcs11_hsm.hpp"
#include "src/pqc/kem/kem_factory.hpp"
#include "src/pqc/sig/sig_factory.hpp"
#include "src/pqc/pqc_config.hpp"

// P5.0–P5.3 foundation: type-safe error path, byte-buffer views, flag
// bitmask, shared value types, packet wire format, and the crypto
// primitive wrappers (KDF, AEAD, Ed25519). The inline definitions that
// used to live in this file have moved into src/core/ and src/protocol/,
// pulled back here for the rest of nocturne-kx.cpp to consume unchanged.
#include "src/core/error.hpp"
#include "src/core/result.hpp"
#include "src/core/byte_span.hpp"
#include "src/core/flags.hpp"
#include "src/core/types.hpp"
#include "src/protocol/packet.hpp"
#include "src/protocol/kdf.hpp"
#include "src/protocol/aead.hpp"
#include "src/protocol/signing.hpp"
#include "src/security/inline/audit_logger.hpp"
#include "src/security/inline/memory_protection.hpp"
#include "src/security/inline/replay_db.hpp"
#include "src/core/file_io.hpp"
#include "src/cli/global_options.hpp"
#include "src/hsm/inline/secure_storage.hpp"
#include "src/hsm/inline/hsm_interface.hpp"
#include "src/hsm/inline/file_hsm.hpp"
#include "src/hsm/inline/pkcs11_adapter.hpp"
#include "src/protocol/packet_io.hpp"
#include "src/protocol/keys.hpp"
#include "src/protocol/messaging.hpp"
#include <iomanip>

// TLS transport subcommands (tls-send / tls-recv) are CLI-only: the fuzzer
// and unit-test builds include this TU but exclude main(), and must not
// grow an OpenSSL link dependency.
#if defined(NOCTURNE_ENABLE_TLS_TRANSPORT) && \
    !defined(NOCTURNE_FUZZER_BUILD) && !defined(NOCTURNE_UNIT_TEST)
  #define NOCTURNE_CLI_TLS 1
  #include "src/tcp_tls_transport.hpp"
#endif

#include <sodium.h>

// Platform-specific headers used to live here, but the symbols that needed
// them (VirtualLock / mlock etc.) all moved out with P5.4's
// memory_protection extraction and P5.5's HSM extraction. The remaining
// translation unit talks only to standard C++ headers and libsodium.

// SECURITY CONSTANTS (Global namespace for accessibility)
constexpr size_t MAX_PACKET_SIZE = 1024 * 1024;      // 1MB maximum packet size
constexpr size_t MAX_AAD_SIZE = 64 * 1024;           // 64KB maximum AAD size
constexpr size_t MAX_CIPHERTEXT_SIZE = 1024 * 1024;  // 1MB maximum ciphertext size
constexpr size_t MAX_ALLOCATION_SIZE = 100 * 1024 * 1024; // 100MB maximum allocation

// CLI input caps (NKX-AUD-031): a file larger than its use allows is refused
// before it is read into memory.
// Packets: the ciphertext (at most MAX_CIPHERTEXT_SIZE) plus AAD, header and
// signatures stays well under twice MAX_PACKET_SIZE.
constexpr size_t MAX_PACKET_FILE_SIZE = 2 * MAX_PACKET_SIZE;
// Plaintexts: the largest whose ciphertext, with its 16-byte tag, still fits.
constexpr size_t MAX_PLAINTEXT_FILE_SIZE =
    MAX_CIPHERTEXT_SIZE - crypto_aead_xchacha20poly1305_ietf_ABYTES;
// Key files: the largest is the 4960-byte hybrid Ed25519+ML-DSA-87 secret
// key. Exact sizes are checked once the file is read.
constexpr size_t MAX_KEY_FILE_SIZE = 8 * 1024;

/*
 Nocturne-KX CLI - research prototype
 ------------------------------------
 This file is the command-line front end; the protocol code lives in src/.
 What the CLI provides, and where it stops:

 1) Replay DB: XChaCha20-Poly1305-encrypted with a key derived from the MAC
    key alone, so a DB is bound only to that key: give every DB its own. Each
    write goes to a new temporary file that is flushed and renamed over the
    old one, and the DB is locked against other processes while in use.
    Restoring an older copy is caught only with --tpm-counter, which names a
    plain counter file in the same trust domain, not a TPM.
 2) Key rotation: packets carry a sender-chosen rotation_id that decrypt can
    floor with --min-rotation. The CLI has no rotation management.
 3) encrypt refuses --ratchet (NKX-AUD-007): its second ephemeral DH was with
    the receiver's same long-term key, so it never gave forward secrecy.
    decrypt still reads v4 packets made with it. The Double Ratchet in
    src/double_ratchet.hpp is used only by dr-demo, keyed from an
    unauthenticated key exchange; nothing connects it to packets or to the
    authenticated handshake, and it has not been reviewed.
 4) HSM: hsm:// signs through PKCS#11; file:// is a development FileHSM. Only
    the Ed25519 signing key can live in an HSM.
 5) --audit-log records only replay-DB rollback / counter failures and an
    optional anchor record, not encrypt or decrypt (NKX-AUD-020).

 IMPORTANT SECURITY NOTES:
 - This remains *prototype* code. It is NOT production-ready without an
   independent security audit.
 - Packets have no forward secrecy or post-compromise recovery.
*/

// Structured audit logging subsystem moved to src/security/inline/audit_logger.{hpp,cpp}
// in P5.4. The audit_log namespace name is preserved; existing call sites
// (audit_log::info, audit_log::initialize, etc.) keep working unchanged.

// Memory protection subsystem moved to src/security/inline/memory_protection.{hpp,cpp}
// in P5.4. The memory_protection namespace name and SecureMemory<T> template
// are preserved; existing call sites keep compiling unchanged.

// Constants, exception hierarchy, key-pair types, and check_sodium()
// all moved to src/core/{flags,types,byte_span,error,result}.hpp in
// P5.0–P5.1. gen_x25519 / gen_ed25519 moved to src/protocol/keys.hpp
// in P5.7 so messaging.cpp can share them. Packet wire format and
// serialize/deserialize live in src/protocol/packet.{hpp,cpp} (P5.2).
// KDF / AEAD / Ed25519 primitives are in src/protocol/{kdf,aead,
// signing}.hpp (P5.3). All names remain reachable through namespace
// nocturne via the foundation headers.

// File I/O helpers moved to src/core/file_io.{hpp,cpp} in P5.4. Pull the
// names into the global namespace so the rest of nocturne-kx.cpp keeps
// calling them unqualified.
using nocturne::read_all;
using nocturne::write_all;
using nocturne::write_all_raw;
using nocturne::write_secret_file;

// ReplayDB moved to src/security/inline/replay_db.{hpp,cpp} in P5.4.
// The nocturne::ReplayDB class is available via the new header — call
// sites that previously said `ReplayDB` (unqualified) at global scope
// now resolve via the `using nocturne::ReplayDB;` directive below.

using nocturne::ReplayDB;

// hexify(), encrypt_packet(), decrypt_packet(), encrypt_packet_kem(),
// decrypt_packet_kem() moved to src/protocol/messaging.{hpp,cpp} in
// P5.7, plus a new EncryptOptions / DecryptOptions aggregate that
// collapses the old positional default-parameter list. Call sites in
// main() below were updated accordingly.

// P6.1b: the messaging entry points return Result<Bytes> now. The CLI
// keeps its single top-level catch (print + exit 2), so map typed
// errors into a runtime_error whose what() carries "Name: message" —
// preserving both the exit code and the human-readable reason that the
// CI workflows grep for (e.g. "replay").
template <typename T>
static T cli_unwrap(nocturne::Result<T> r) {
    if (!r) {
        throw std::runtime_error{
            std::string{r.error().name()} + ": " + r.error().message};
    }
    return std::move(*r);
}

// Consume the value of the option at args[i]. Subcommand parsers read each
// token once, so the value is moved out rather than copied.
static std::string cli_next_arg(std::size_t& i, std::vector<std::string>& args,
                                std::string_view flag) {
    if (i + 1 >= args.size())
        throw std::runtime_error("missing value for " + std::string(flag));
    return std::move(args[++i]);
}

// Open the replay DB named by --replay-db for encrypt/decrypt. The DB must
// already exist (NKX-AUD-004): a missing file is refused with a hint instead
// of silently starting from empty counters.
static void open_replay_db(std::optional<ReplayDB>& rdb, const std::filesystem::path& path,
                           const std::optional<std::filesystem::path>& mac_key,
                           const std::optional<std::filesystem::path>& tpm_counter) {
    if (path.empty()) return;
    if (!mac_key) {
        throw std::runtime_error("--replay-db requires --mac-key (a transient key cannot reopen the DB)");
    }
    if (!std::filesystem::exists(path)) {
        const std::string p = path.string();
        throw std::runtime_error("replay DB '" + p + "' not found; create it once with: "
                                 "nocturne-kx replay-db-init --replay-db " + p + " --mac-key <file>");
    }
    rdb.emplace(path, mac_key, tpm_counter);
}

// Map CLI KEM string to KEMType; throws on unrecognised value.
static nocturne::pqc::KEMType kem_str_to_type(std::string_view s) {
    if (s == "x25519") return nocturne::pqc::KEMType::CLASSIC_X25519;
    if (s == "hybrid") return nocturne::pqc::KEMType::HYBRID_X25519_MLKEM1024;
    if (s == "mlkem")  return nocturne::pqc::KEMType::PURE_MLKEM1024;
    throw std::runtime_error("unknown --kem value: " + std::string(s) +
                             " (expected x25519|hybrid|mlkem)");
}

// Map CLI sig string to SigType; throws on unrecognised value.
static nocturne::pqc::SigType sig_str_to_type(std::string_view s) {
    if (s == "ed25519") return nocturne::pqc::SigType::CLASSIC_ED25519;
    if (s == "hybrid")  return nocturne::pqc::SigType::HYBRID_ED25519_MLDSA87;
    if (s == "mldsa")   return nocturne::pqc::SigType::PURE_MLDSA87;
    throw std::runtime_error("unknown --sig-type value: " + std::string(s) +
                             " (expected ed25519|hybrid|mldsa)");
}

// Usage message
static void usage() {
    std::cout <<
R"(nocturne-kx (C++23, libsodium, liboqs) - research prototype, not independently audited

Usage: nocturne-kx <subcommand> [args] [global options]

Subcommands:

  gen-receiver <outdir> [--kem x25519|hybrid|mlkem]
      x25519 (default): writes receiver_x25519_{pk,sk}.bin (32B each, classic ECDH)
      hybrid:           writes receiver_hybrid_{pk,sk}.bin (1600B/3200B, X25519+ML-KEM-1024)
      mlkem:            writes receiver_mlkem_{pk,sk}.bin (1568B/3168B, FIPS 203 Level 5)

  gen-signer <outdir> [--sig-type ed25519|hybrid|mldsa]
      ed25519 (default): writes sender_ed25519_{pk,sk}.bin (32B/64B, classical)
      mldsa:             writes sender_mldsa87_{pk,sk}.bin  (2592B/4896B, FIPS 204 Level 5)
      hybrid:            writes sender_hybrid_sig_{pk,sk}.bin (2624B/4960B, Ed25519+ML-DSA-87)

  encrypt --rx-pk <file> [--kem x25519|hybrid|mlkem]
          [--sign-hsm-uri file://<skfile> | hsm://<token_label>:<key_label>]
          [--aad <str>] [--rotation-id <n>]
          [--pqc-sign-key <file> --pqc-sign-pk <file> --pqc-sig-type ed25519|hybrid|mldsa]
          --in <pt> --out <pkt> [--replay-db <path> --mac-key <file>]
      The default KEM is x25519, which is not post-quantum.
      --pqc-sign-key uses the FLAG_HAS_PQC_SIG path (variable-length signature),
      --pqc-sign-pk is its matching public key (bound into the packet),
      orthogonal to --sign-hsm-uri's classical Ed25519 path. Combine
      --kem hybrid + --pqc-sig-type hybrid for post-quantum confidentiality
      and signatures. A receiver must pin every signer whose signature the
      packet carries: --expect-signer for --sign-hsm-uri, --expect-pqc-signer
      for --pqc-sign-key.

  decrypt --rx-pk <file> --rx-sk <file> --in <pkt> --out <pt>
          [--expect-signer <file>]
          [--expect-pqc-signer <pk-file> --pqc-sig-type ed25519|hybrid|mldsa]
          [--allow-unauthenticated] [--min-rotation <n>]
          [--replay-db <path> --mac-key <file>]
      KEM mode is auto-detected from the packet header. The rx-pk/rx-sk file
      sizes must match the mode: 32B for X25519, 1600B/3200B for hybrid,
      1568B/3168B for mlkem.
      The sender must be authenticated: pin it with --expect-signer and/or
      --expect-pqc-signer (with both, both signatures are required). Every
      signature in the packet must verify, so pin each signer the sender
      uses: a PQC signature without --expect-pqc-signer is rejected.
      --allow-unauthenticated accepts packets from anyone instead (a drop
      box): it warns and prints "sender: UNAUTHENTICATED", still rejects an
      invalid, unverifiable or stripped signature, and cannot be combined
      with a pin or --replay-db.
      The plaintext goes to a new owner-only file next to --out, which
      replaces --out only once the replay counter is recorded; on failure
      --out is left as it was. The last lines name the verified signers
      (BLAKE2b-256 of each pinned key file, as `b2sum -l 256` prints it).

  tls-send --host <h> --port <n> --in <pkt>
           [--ca <pem>] [--sni <name>] [--cert <pem> --key <pem>]
           [--insecure-skip-verify]
      Sends one encrypted Nocturne packet (produced by `encrypt`) to a
      tls-recv peer over TLS 1.3. The server certificate must chain to
      --ca (default: the system trust store) and match --sni (default:
      --host). --insecure-skip-verify turns that check off (testing only);
      --cert/--key present a client certificate (mTLS). Requires a build
      with OpenSSL.

  tls-recv --port <n> --cert <pem> --key <pem> --out <pkt>
           [--bind <host>] [--ca <pem> --require-client-cert]
      Accepts TLS 1.3 connections until one delivers a Nocturne packet,
      and writes it to --out (a new owner-only file renamed over --out;
      then use `decrypt`). Clients are served one
      at a time; each gets 8 s from connect to its last frame (handshake
      included) and at most 4 frames. A client that fails the handshake,
      runs past those limits or sends no packet is reported on stderr and
      skipped. --require-client-cert enforces mTLS against the --ca bundle.

  self-test
      -> Quick check of the classical path: X25519/Ed25519 key generation,
         key derivation, one X25519 packet round trip, an Ed25519 signature
         and a replay-DB store/read. ML-KEM, ML-DSA, HSMs and TLS are not
         exercised. Creates and deletes test_replaydb.bin and
         test_mac_key.bin in the current directory.

  security-check
      -> Prints the libsodium version, checks that the RNG returns non-zero
         bytes, checks the permissions of ./receiver_x25519_sk.bin and
         ./sender_ed25519_sk.bin if they exist, and lists which of the
         environment variables nocturne-kx reads are set.

  audit-log
      -> Prints a fixed summary of what this build does and does not do.
         It does not read any audit log (see audit-verify).

  audit-verify <log-path> [--expect-signer <pk-file>]
      -> Walks the JSONL audit log written by --audit-log, recomputes the
         BLAKE2b hash chain, and (if records are signed) verifies the
         per-record Ed25519 signatures. Exits 0 if every record verifies,
         3 otherwise, with line numbers and reasons. It does not detect
         records cut from the end or an emptied log, and without
         --expect-signer a rewritten log may carry its own signing key.

  replay-db-init --replay-db <path> --mac-key <file>
      -> Creates an empty replay DB. Required once before --replay-db is used:
         encrypt/decrypt refuse a missing DB rather than restart every replay
         counter at zero. The MAC key is an existing 32-byte file that you
         create, e.g. from /dev/urandom, readable only by you. Give every DB
         its own MAC key: a DB is bound only to its key, so any DB sealed
         under the same key can replace it. Refuses to overwrite an existing
         DB, and with --tpm-counter refuses while the counter shows earlier
         history.
         A DB written with --tpm-counter is bound to it: every later
         encrypt/decrypt must pass the same --tpm-counter.

  memory-stats
      -> Shows secure memory allocation statistics.

  dr-demo
      -> Demonstrates Double Ratchet encrypt/decrypt over in-memory transport.
         Demo only: the ratchet is keyed from an unauthenticated X25519
         exchange, not from the authenticated handshake, and the Double
         Ratchet code has not been reviewed. An authenticated session is
         planned work (Phase 3), not a feature of this build.

  hs-demo
      -> Demonstrates authenticated handshake (initiator/responder) and derives session keys.

Global options (before or after the subcommand):
  --audit-log <path>        Append to a hash-chained JSONL log. Only replay-DB
                            rollback / counter failures and the --audit-anchor
                            record are logged; encrypt and decrypt are not.
  --audit-sign-key <file>   Raw 64-byte Ed25519 secret key; each record is signed.
                            A file of any other size is ignored (log unsigned).
  --audit-anchor <file>     Log the file's bytes once per run as an ANCHOR record.
  --audit-worm-dir <dir>    Also write each record to <dir> and clear its owner
                            write bit. Not write-once storage: the owner can undo it.
  --tpm-counter <file>      Plain file holding a monotonic counter for replay-DB
                            rollback detection. Not a TPM: whoever can replace
                            the DB can usually replace this file too.
  --hsm-pass-file <file|->  Passphrase for an NCHSM2-encrypted FileHSM key: the
                            first line of the file ('-' reads one line of
                            standard input, with a prompt and echo off on a
                            terminal). Without it, NOCTURNE_HSM_PASSPHRASE is used.
  --hsm-pass <str>          Deprecated: other local users can read it in the
                            process list. Prefer --hsm-pass-file.

Limits: plaintext input up to 1048560 bytes (1 MiB minus the 16-byte tag),
packet files up to 2 MiB, key files up to 8 KiB. Larger files are refused
before they are read.

Notes:
 - Replay DB: --replay-db needs --mac-key and a DB created once with
   replay-db-init. decrypt also needs a pinned signer. The sender needs its
   own replay DB for counters that survive restarts; without one it uses a
   strictly increasing clock counter (microseconds since the Unix epoch).
 - Packets have no forward secrecy: whoever obtains a receiver's secret key
   can decrypt every packet sent to it. encrypt refuses --ratchet, which never
   provided forward secrecy (NKX-AUD-007); decrypt still reads packets made
   with it.
 - HSM: hsm:// signs through PKCS#11 (PKCS11_LIB, NOCTURNE_HSM_PIN); file:// is
   a development FileHSM. Only the Ed25519 signing key can live in an HSM.
   NOCTURNE_HSM_FIPS=1 is a reported label; no FIPS mode is enforced.
 - Keys: gen-receiver and gen-signer create secret keys readable by the
   current user only (mode 0600; on Windows an owner-only ACL).
 - Exit status: 0 on success, non-zero on failure (audit-verify: 3 when the
   chain does not verify).
)";
}

#if !defined(NOCTURNE_FUZZER_BUILD) && !defined(NOCTURNE_UNIT_TEST)
// Runs a callable when it goes out of scope, on every path out. main() uses
// it to wipe each buffer that holds secret key material (Review CLI-1 /
// XC-2, NKX-AUD-017(d)); a stopgap until the project-wide secret type
// replaces those buffers.
template <class F>
class ScopeExit {
  public:
    explicit ScopeExit(F f) noexcept : f_{std::move(f)} {}
    ~ScopeExit() { f_(); }
    ScopeExit(const ScopeExit&)            = delete;
    ScopeExit& operator=(const ScopeExit&) = delete;

  private:
    F f_;
};

static void wipe_secret(std::span<std::uint8_t> s) noexcept { sodium_memzero(s.data(), s.size()); }

// cli_unwrap() for a Status (a Result without a value).
static void cli_check(const nocturne::Status& s) {
    if (!s) {
        throw std::runtime_error{std::string{s.error().name()} + ": " + s.error().message};
    }
}

// The fingerprint decrypt prints for a verified signer: the BLAKE2b-256 hash
// of the pinned public key file, as `b2sum -l 256 <file>` prints it.
static std::string key_fingerprint(nocturne::BytesView public_key) {
    std::array<std::uint8_t, 32> hash{};
    crypto_generichash(hash.data(), hash.size(), public_key.data(), public_key.size(), nullptr, 0);
    std::array<char, 2 * 32 + 1> hex{};
    sodium_bin2hex(hex.data(), hex.size(), hash.data(), hash.size());
    return std::string{hex.data(), 2 * 32};
}

int main(int argc, char** argv) {
    try {
        nocturne::check_sodium();
        if (argc < 2) { usage(); return 1; }

        // Global options may come before or after the subcommand. The
        // subcommand parsers below read only `args`, which holds the
        // subcommand and its own arguments. A FileHSM passphrase stays in
        // guarded memory and goes to FileHSM in-process, never through the
        // environment.
        auto globals = nocturne::cli::parse_global_options(argc, argv, std::cerr);
        const auto& opt_tpm_counter = globals.tpm_counter;  // External monotonic counter path
        auto& args = globals.args;

        if (globals.audit_log) {
            audit_log::initialize(globals.audit_log, globals.audit_sign_key,
                                  globals.audit_anchor, globals.audit_worm_dir);
        }

        if (args.empty()) { usage(); return 1; }
        const std::string& cmd = args[0];

        if (cmd == "gen-receiver") {
            if (args.size() < 2) { usage(); return 1; }
            const std::filesystem::path outdir{std::move(args[1])};
            std::string kem_str = "x25519";
            for (size_t i = 2; i < args.size(); ++i) {
                if (args[i] == "--kem") {
                    if (i + 1 >= args.size()) throw std::runtime_error("missing value for --kem");
                    kem_str = std::move(args[++i]);
                } else {
                    throw std::runtime_error("unknown argument: " + args[i]);
                }
            }
            std::filesystem::create_directories(outdir);

            // Secret keys are created owner-only (NKX-AUD-017). Both files
            // are written before either replaces an old one, so a failure
            // never leaves a new pk next to an old sk (Review CLI-7).
            const auto kem_type = kem_str_to_type(kem_str);
            if (kem_type == nocturne::pqc::KEMType::CLASSIC_X25519) {
                auto kp = nocturne::gen_x25519();
                const ScopeExit wipe_sk{[&]() noexcept { wipe_secret(kp.sk); }};
                nocturne::write_key_pair(outdir / "receiver_x25519_pk.bin", kp.pk,
                                         outdir / "receiver_x25519_sk.bin", kp.sk);
                std::cout << "Wrote X25519 receiver keys to " << outdir << "\n";
            } else {
                auto kem = nocturne::pqc::KEMFactory{}.create(kem_type);
                auto kp = kem->generate_keypair();  // KEMKeyPair wipes its secret key.
                const std::string base = "receiver_" + std::string(kem_str);
                nocturne::write_key_pair(outdir / (base + "_pk.bin"), kp.public_key,
                                         outdir / (base + "_sk.bin"), kp.secret_key);
                std::cout << "Wrote " << kem->algorithm_name() << " receiver keys to " << outdir
                          << " (pk=" << kp.public_key.size() << "B, sk=" << kp.secret_key.size() << "B)\n";
            }
            return 0;
        }

        if (cmd == "gen-signer") {
            if (args.size() < 2) { usage(); return 1; }
            const std::filesystem::path outdir{std::move(args[1])};
            std::string sig_str = "ed25519";
            for (std::size_t i = 2; i < args.size(); ++i) {
                const std::string& a = args[i];
                if (a == "--sig-type" && i + 1 < args.size()) {
                    sig_str = std::move(args[++i]);
                } else {
                    std::cerr << "ERR: unknown gen-signer arg: " << a << "\n";
                    return 1;
                }
            }
            std::filesystem::create_directories(outdir);

            // Secret keys are created owner-only (NKX-AUD-017), and the pair
            // is written as a whole (Review CLI-7), as in gen-receiver.
            const auto sig_type = sig_str_to_type(sig_str);
            if (sig_type == nocturne::pqc::SigType::CLASSIC_ED25519) {
                auto kp = nocturne::gen_ed25519();
                const ScopeExit wipe_sk{[&]() noexcept { wipe_secret(kp.sk); }};
                nocturne::write_key_pair(outdir / "sender_ed25519_pk.bin", kp.pk,
                                         outdir / "sender_ed25519_sk.bin", kp.sk);
                std::cout << "Wrote Ed25519 signer keys to " << outdir << "\n";
            } else {
                auto scheme = nocturne::pqc::SignatureFactory{}.create(sig_type);
                auto kp = scheme->generate_keypair();  // SigKeyPair wipes its secret key.
                const std::string base = (sig_type == nocturne::pqc::SigType::HYBRID_ED25519_MLDSA87)
                    ? "sender_hybrid_sig" : "sender_mldsa87";
                nocturne::write_key_pair(outdir / (base + "_pk.bin"), kp.public_key,
                                         outdir / (base + "_sk.bin"), kp.secret_key);
                std::cout << "Wrote " << scheme->algorithm_name() << " signer keys to "
                          << outdir << " (pk=" << kp.public_key.size()
                          << "B, sk=" << kp.secret_key.size() << "B)\n";
            }
            return 0;
        }

        if (cmd == "encrypt") {
            std::filesystem::path rxpk, in, out, replaydb_path, mac_key_path;
            std::string aad_str, signer_uri;
            uint32_t rotation_id = 0;
            std::string kem_str = "x25519"; // x25519 (classic) | hybrid | mlkem
            std::filesystem::path pqc_sign_key_path;
            std::filesystem::path pqc_sign_pk_path;
            std::string pqc_sig_str; // ed25519 | hybrid | mldsa (empty = disabled)

            // ERROR HANDLING: Comprehensive input validation and error management
            try {
                for (std::size_t i = 1; i < args.size(); ++i) {
                    const std::string& a = args[i];

                    if      (a=="--rx-pk") rxpk = cli_next_arg(i, args, a);
                    else if (a=="--sign-hsm-uri") signer_uri = cli_next_arg(i, args, a);
                    else if (a=="--aad") aad_str = cli_next_arg(i, args, a);
                    else if (a=="--rotation-id") {
                        const auto v = nocturne::cli::parse_u32(cli_next_arg(i, args, a));
                        if (!v) {
                            throw std::runtime_error(
                                "invalid --rotation-id: must be an integer from 0 to 4294967295");
                        }
                        rotation_id = *v;
                    }
                    else if (a=="--ratchet") {
                        // A usage error, raised while parsing: the keys and
                        // --in are never read, and --out is never created or
                        // truncated. Ignoring the flag with a warning would
                        // let a name that suggests forward secrecy succeed.
                        throw std::runtime_error(
                            "--ratchet was removed because it never provided forward secrecy "
                            "(NKX-AUD-007): its extra DH used the receiver's long-term key. "
                            "Drop the option; nothing else changes, and decrypt still reads "
                            "packets made with it");
                    }
                    else if (a=="--kem") kem_str = cli_next_arg(i, args, a);
                    else if (a=="--in") in = cli_next_arg(i, args, a);
                    else if (a=="--out") out = cli_next_arg(i, args, a);
                    else if (a=="--replay-db") replaydb_path = cli_next_arg(i, args, a);
                    else if (a=="--mac-key") mac_key_path = cli_next_arg(i, args, a);
                    else if (a=="--pqc-sign-key") pqc_sign_key_path = cli_next_arg(i, args, a);
                    else if (a=="--pqc-sign-pk") pqc_sign_pk_path = cli_next_arg(i, args, a);
                    else if (a=="--pqc-sig-type") pqc_sig_str = cli_next_arg(i, args, a);
                    else throw std::runtime_error("unknown argument: " + a);
                }
                
                // CRITICAL SECURITY VALIDATION: Check required arguments
                if (rxpk.empty()) {
                    throw std::runtime_error("missing required argument: --rx-pk");
                }
                if (in.empty()) {
                    throw std::runtime_error("missing required argument: --in");
                }
                if (out.empty()) {
                    throw std::runtime_error("missing required argument: --out");
                }
                
                // VALIDATE FILE PATHS: Prevent path traversal attacks
                if (!std::filesystem::exists(rxpk)) {
                    throw std::runtime_error("receiver public key file does not exist: " + rxpk.string());
                }
                if (!std::filesystem::exists(in)) {
                    throw std::runtime_error("input file does not exist: " + in.string());
                }
                // A file redirected to standard input has already given the
                // passphrase line; opened again by name it starts over, and
                // the passphrase would be sealed into the packet (Review XC-8).
                if (globals.hsm_pass_from_stdin && nocturne::cli::names_redirected_stdin_file(in)) {
                    throw std::runtime_error(
                        "--in reads the file that standard input is redirected from, which gave "
                        "the passphrase (--hsm-pass-file -): its first line would be encrypted "
                        "too. Pipe the passphrase and then the plaintext instead, or use "
                        "--hsm-pass-file <file>");
                }

            } catch (const std::runtime_error& e) {
                std::cerr << "ERROR: " << e.what() << "\n";
                std::cerr << "Use 'nocturne-kx help' for usage information.\n";
                return 1;
            }
            auto rxpk_bytes = read_all(rxpk, MAX_KEY_FILE_SIZE);

            // Resolve --kem mode and validate the rx-pk file size against the chosen KEM.
            const auto kem_type = kem_str_to_type(kem_str);
            if (kem_type == nocturne::pqc::KEMType::CLASSIC_X25519 &&
                rxpk_bytes.size() != crypto_kx_PUBLICKEYBYTES) {
                throw std::runtime_error("X25519 receiver pk size mismatch (expected 32, got " +
                                         std::to_string(rxpk_bytes.size()) + ")");
            }
            std::array<uint8_t, crypto_kx_PUBLICKEYBYTES> rxpk_arr{};
            if (kem_type == nocturne::pqc::KEMType::CLASSIC_X25519) {
                std::memcpy(rxpk_arr.data(), rxpk_bytes.data(), rxpk_arr.size());
            }

            // HSM VALIDATION: Comprehensive HSM URI validation and error handling
            std::unique_ptr<HSMInterface> signer = nullptr;
            if (!signer_uri.empty()) {
                try {
                    if (signer_uri.rfind("file://",0)==0) {
                        std::string file_path = signer_uri.substr(strlen("file://"));
                        if (file_path.empty()) {
                            throw std::runtime_error("empty file path in HSM URI");
                        }
                        
                        // Validate file path security
                        std::filesystem::path hsm_path(file_path);
                        if (!std::filesystem::exists(hsm_path)) {
                            throw std::runtime_error("HSM key file does not exist: " + file_path);
                        }
                        
                        // Check file permissions (basic security check). Not on
                        // Windows: std::filesystem cannot see ACLs there and
                        // reports every readable file as world-readable.
#ifndef _WIN32
                        auto perms = std::filesystem::status(hsm_path).permissions();
                        if ((perms & std::filesystem::perms::others_read) != std::filesystem::perms::none) {
                            std::cerr << "WARNING: HSM key file has world-readable permissions\n";
                        }
#endif
                        
                        signer = std::make_unique<FileHSM>(hsm_path, globals.hsm_passphrase());
                    } else if (signer_uri.rfind("hsm://",0)==0) {
                        // HSM INTEGRATION: PKCS#11 implementation
                        std::string hsm_spec = signer_uri.substr(strlen("hsm://"));
                        if (hsm_spec.empty()) {
                            throw std::runtime_error("empty HSM specification in URI");
                        }
                        
                        // Parse HSM specification: token_id:key_label
                        size_t colon_pos = hsm_spec.find(':');
                        if (colon_pos == std::string::npos) {
                            throw std::runtime_error("invalid HSM URI format: expected 'hsm://token_id:key_label'");
                        }
                        
                        std::string token_id = hsm_spec.substr(0, colon_pos);
                        std::string key_label = hsm_spec.substr(colon_pos + 1);
                        
                        if (token_id.empty()) {
                            throw std::runtime_error("empty token ID in HSM URI");
                        }
                        if (key_label.empty()) {
                            throw std::runtime_error("empty key label in HSM URI");
                        }
                        
                        // Create PKCS#11 HSM instance
                        signer = std::make_unique<PKCS11HSM>(token_id, key_label);
                        
                        std::cout << "INFO: Using PKCS#11 HSM (Token: " << token_id << ", Key: " << key_label << ")\n";
                    } else {
                        throw std::runtime_error("unsupported HSM URI scheme: " + signer_uri);
                    }
                } catch (const std::exception& e) {
                    std::cerr << "HSM ERROR: " << e.what() << "\n";
                    return 1;
                }
            }
            globals.hsm_pass.reset();  // Only FileHSM needed it: wipe it now.

            auto pt = read_all(in, MAX_PLAINTEXT_FILE_SIZE);
            nocturne::Bytes aad(aad_str.begin(), aad_str.end());

            // Optional PQC signer: --pqc-sign-key + --pqc-sig-type. Reads the
            // raw secret-key file and prepares a PqcSignerConfig that
            // encrypt_packet / encrypt_packet_kem will use to populate the
            // FLAG_HAS_PQC_SIG block. The key is wiped on every way out.
            std::optional<nocturne::PqcSignerConfig> pqc_signer_cfg;
            const ScopeExit wipe_pqc_sk{[&]() noexcept {
                if (pqc_signer_cfg) wipe_secret(pqc_signer_cfg->secret_key);
            }};
            if (!pqc_sign_key_path.empty() || !pqc_sign_pk_path.empty() || !pqc_sig_str.empty()) {
                if (pqc_sign_key_path.empty() || pqc_sign_pk_path.empty() || pqc_sig_str.empty()) {
                    std::cerr << "ERR: --pqc-sign-key, --pqc-sign-pk and --pqc-sig-type must all be set\n";
                    return 1;
                }
                const auto st = sig_str_to_type(pqc_sig_str);
                // Wiped on every path, including the early returns below.
                nocturne::SecretBytes sk_bytes{read_all(pqc_sign_key_path, MAX_KEY_FILE_SIZE)};
                auto scheme = nocturne::pqc::SignatureFactory{}.create(st);
                if (sk_bytes.size() != scheme->secret_key_size()) {
                    std::cerr << "ERR: --pqc-sign-key size mismatch (expected "
                              << scheme->secret_key_size() << " for "
                              << scheme->algorithm_name() << ", got "
                              << sk_bytes.size() << ")\n";
                    return 1;
                }
                auto pk_bytes = read_all(pqc_sign_pk_path, MAX_KEY_FILE_SIZE);
                if (pk_bytes.size() != scheme->public_key_size()) {
                    std::cerr << "ERR: --pqc-sign-pk size mismatch (expected "
                              << scheme->public_key_size() << " for "
                              << scheme->algorithm_name() << ", got "
                              << pk_bytes.size() << ")\n";
                    return 1;
                }
                // A pk that does not match the sk is rejected by encrypt
                // (SignerBindingMismatch) after a self-verify of the signature.
                pqc_signer_cfg = nocturne::PqcSignerConfig{st, std::move(sk_bytes), std::move(pk_bytes)};
            }

            std::optional<std::filesystem::path> mac_key = mac_key_path.empty()?std::nullopt:std::optional<std::filesystem::path>(mac_key_path);
            std::optional<ReplayDB> rdb;
            open_replay_db(rdb, replaydb_path, mac_key, opt_tpm_counter);
            ReplayDB* rdbp = rdb ? &*rdb : nullptr;

            const nocturne::PqcSignerConfig* pqc_ptr =
                pqc_signer_cfg.has_value() ? &*pqc_signer_cfg : nullptr;

            nocturne::EncryptOptions enc_opts{
                .aad         = aad,
                .rotation_id = rotation_id,
                .signer      = signer.get(),
                .replay_db   = rdbp,
                .pqc_signer  = pqc_ptr,
            };

            nocturne::Bytes pkt;
            if (kem_type == nocturne::pqc::KEMType::CLASSIC_X25519) {
                pkt = cli_unwrap(nocturne::encrypt_packet(rxpk_arr, pt, enc_opts));
                std::cout << "Encrypted (X25519"
                          << (pqc_ptr ? std::string(" + ") + nocturne::pqc::sig_type_to_string(pqc_ptr->type) : "")
                          << ") -> " << out << " (" << pkt.size() << " bytes)\n";
            } else {
                pkt = cli_unwrap(nocturne::encrypt_packet_kem(kem_type, rxpk_bytes, pt, enc_opts));
                const char* algo = (kem_type == nocturne::pqc::KEMType::HYBRID_X25519_MLKEM1024)
                                   ? "Hybrid X25519+ML-KEM-1024" : "ML-KEM-1024";
                std::cout << "Encrypted (" << algo
                          << (pqc_ptr ? std::string(" + ") + nocturne::pqc::sig_type_to_string(pqc_ptr->type) : "")
                          << ") -> " << out << " (" << pkt.size() << " bytes)\n";
            }
            write_all(out, pkt);
            return 0;
        }

        if (cmd == "decrypt") {
            std::filesystem::path rxpk, rxsk, in, out, replaydb_path, mac_key_path;
            std::string expectpk_path;
            std::filesystem::path expect_pqc_pk_path;
            std::string expect_pqc_sig_str;
            std::optional<uint32_t> min_rotation = std::nullopt;
            bool allow_unauthenticated = false;
            for (std::size_t i = 1; i < args.size(); ++i) {
                const std::string& a = args[i];

                if      (a=="--rx-pk") rxpk = cli_next_arg(i, args, a);
                else if (a=="--rx-sk") rxsk = cli_next_arg(i, args, a);
                else if (a=="--expect-signer") expectpk_path = cli_next_arg(i, args, a);
                else if (a=="--allow-unauthenticated") allow_unauthenticated = true;
                else if (a=="--min-rotation") {
                    min_rotation = nocturne::cli::parse_u32(cli_next_arg(i, args, a));
                    if (!min_rotation) {  // A usage error, as for --rotation-id.
                        std::cerr << "ERROR: invalid --min-rotation: must be an integer from 0 to 4294967295\n";
                        return 1;
                    }
                }
                else if (a=="--in") in = cli_next_arg(i, args, a);
                else if (a=="--out") out = cli_next_arg(i, args, a);
                else if (a=="--replay-db") replaydb_path = cli_next_arg(i, args, a);
                else if (a=="--mac-key") mac_key_path = cli_next_arg(i, args, a);
                else if (a=="--expect-pqc-signer") expect_pqc_pk_path = cli_next_arg(i, args, a);
                else if (a=="--pqc-sig-type") expect_pqc_sig_str = cli_next_arg(i, args, a);
                else throw std::runtime_error("unknown arg: " + a);
            }
            if (rxpk.empty() || rxsk.empty() || in.empty() || out.empty()) throw std::runtime_error("missing required args");

            // The sender policy (NKX-AUD-006) is settled before any file is
            // read: a pinned signer by default, anyone only on request.
            const auto usage_error = [](std::string_view msg) {
                std::cerr << "ERROR: " << msg << "\n"
                          << "Use 'nocturne-kx help' for usage information.\n";
                return 1;
            };
            const bool pinned = !expectpk_path.empty() || !expect_pqc_pk_path.empty();
            if (!pinned && !allow_unauthenticated) {
                return usage_error(
                    "decrypt requires an authenticated sender (NKX-AUD-006): pin it with "
                    "--expect-signer <pk-file> and/or --expect-pqc-signer <pk-file> "
                    "--pqc-sig-type <type>, or pass --allow-unauthenticated to accept "
                    "packets from anyone");
            }
            if (pinned && allow_unauthenticated) {
                return usage_error("--allow-unauthenticated cannot be combined with "
                                   "--expect-signer or --expect-pqc-signer");
            }
            if (allow_unauthenticated && !replaydb_path.empty()) {
                return usage_error("--replay-db needs an authenticated sender: replay counters "
                                   "are kept per pinned signer, so pin it instead of "
                                   "--allow-unauthenticated");
            }
            // The plaintext replaces --out by a rename after the replay
            // counter is recorded (NC-10). A target no rename can replace
            // (a directory, a device, a FIFO, a standard stream) is a usage
            // error, refused before any file is read; whether an existing
            // --out can be replaced right now is checked once the plaintext
            // is staged.
            try {
                nocturne::check_replaceable_target(out);
            } catch (const nocturne::UnusableTargetError& e) {
                return usage_error(std::string{"--out must be a regular file or a new name: "} + e.what());
            }
            if (allow_unauthenticated) {
                std::cerr << "WARN: --allow-unauthenticated: the sender is not authenticated; "
                             "anyone who has the receiver's public key can make a packet that "
                             "decrypts\n";
            }

            auto rxpk_b = read_all(rxpk, MAX_KEY_FILE_SIZE);
            const nocturne::SecretBytes rxsk_b{read_all(rxsk, MAX_KEY_FILE_SIZE)};  // Wiped on every path.

            std::optional<std::array<uint8_t, crypto_sign_PUBLICKEYBYTES>> expectpk_arr = std::nullopt;
            if (!expectpk_path.empty()) {
                auto e = read_all(expectpk_path, MAX_KEY_FILE_SIZE);
                if (e.size()!=crypto_sign_PUBLICKEYBYTES) throw std::runtime_error("expected signer pk size mismatch");
                std::array<uint8_t, crypto_sign_PUBLICKEYBYTES> tmp{}; std::memcpy(tmp.data(), e.data(), tmp.size()); expectpk_arr = tmp;
            }

            // Optional PQC verifier: --expect-pqc-signer + --pqc-sig-type. Both
            // must be set together. Public-key size is enforced against the
            // factory's reported size for the chosen SigType.
            std::optional<nocturne::PqcVerifierConfig> pqc_verifier_cfg;
            if (!expect_pqc_pk_path.empty() || !expect_pqc_sig_str.empty()) {
                if (expect_pqc_pk_path.empty() || expect_pqc_sig_str.empty()) {
                    throw std::runtime_error("--expect-pqc-signer and --pqc-sig-type must both be set");
                }
                const auto st = sig_str_to_type(expect_pqc_sig_str);

                auto pk_bytes = read_all(expect_pqc_pk_path, MAX_KEY_FILE_SIZE);
                auto scheme = nocturne::pqc::SignatureFactory{}.create(st);
                if (pk_bytes.size() != scheme->public_key_size()) {
                    throw std::runtime_error(
                        "--expect-pqc-signer pk size mismatch (expected " +
                        std::to_string(scheme->public_key_size()) + " for " +
                        scheme->algorithm_name() + ", got " +
                        std::to_string(pk_bytes.size()) + ")");
                }
                pqc_verifier_cfg = nocturne::PqcVerifierConfig{st, std::move(pk_bytes)};
            }
            const nocturne::PqcVerifierConfig* pqc_vptr =
                pqc_verifier_cfg.has_value() ? &*pqc_verifier_cfg : nullptr;

            std::optional<std::filesystem::path> mac_key = mac_key_path.empty()?std::nullopt:std::optional<std::filesystem::path>(mac_key_path);
            std::optional<ReplayDB> rdb;
            open_replay_db(rdb, replaydb_path, mac_key, opt_tpm_counter);
            ReplayDB* rdbp = rdb ? &*rdb : nullptr;

            auto pkt = read_all(in, MAX_PACKET_FILE_SIZE);

            // Auto-detect KEM mode from the packet header. Peek at the flags byte
            // (offset 1, immediately after the version byte) without doing a full
            // deserialize — keeps the dispatch cheap and avoids double-parsing.
            if (pkt.size() < 2) throw std::runtime_error("packet too small to inspect");
            bool is_pqc = (pkt[1] & nocturne::FLAG_HAS_PQC_KEM) != 0;

            nocturne::DecryptOptions dec_opts{
                .sender_policy              = allow_unauthenticated
                                                  ? nocturne::SenderPolicy::AllowAnonymous
                                                  : nocturne::SenderPolicy::RequirePinned,
                .expected_signer_ed25519_pk = expectpk_arr,
                .replay_db                  = rdbp,
                // Recorded below, once the plaintext is on disk (NC-10).
                .replay_commit              = nocturne::ReplayCommit::Deferred,
                .min_rotation_id            = min_rotation,
                .pqc_verifier               = pqc_vptr,
            };

            std::optional<nocturne::DecryptedPacket> dec;
            if (!is_pqc) {
                if (rxpk_b.size()!=crypto_kx_PUBLICKEYBYTES) throw std::runtime_error("X25519 receiver pk size mismatch");
                if (rxsk_b.size()!=crypto_kx_SECRETKEYBYTES) throw std::runtime_error("X25519 receiver sk size mismatch");
                std::array<uint8_t, crypto_kx_PUBLICKEYBYTES> rxpk_arr{};
                nocturne::Secret<crypto_kx_SECRETKEYBYTES> rxsk_arr;
                std::memcpy(rxpk_arr.data(), rxpk_b.data(), rxpk_arr.size());
                std::memcpy(rxsk_arr.data(), rxsk_b.data(), rxsk_arr.size());
                dec.emplace(cli_unwrap(nocturne::decrypt_packet(rxpk_arr, rxsk_arr.bytes(), pkt, dec_opts)));
            } else {
                // KEMFactory + size validation happens inside decrypt_packet_kem.
                dec.emplace(cli_unwrap(nocturne::decrypt_packet_kem(rxpk_b, rxsk_b.bytes(), pkt, dec_opts)));
            }

            // Output (NC-10): stage the plaintext in a new owner-only file
            // next to --out (written, flushed, closed; refused where the
            // file system does not keep owner-only permissions), check that
            // the rename can replace --out (on Windows an existing --out is
            // held open from here on, so no program can lock it), record the
            // replay counter only then, and rename the file over --out last.
            // The ReplayDB holds its inter-process lock all the while, so no
            // other process can accept this packet in between. A failure up
            // to the counter removes the staged file, records nothing and
            // leaves an existing --out as it was. After it, only a race
            // (another program changing --out or its directory), a crash and
            // the cases StagedFile::prepare_commit() lists under "What
            // remains" can stop the rename; that one message is then lost
            // (its counter is used up) and never replayed.
            nocturne::StagedFile staged{out, nocturne::FileAccess::OwnerOnly,
                                        nocturne::BytesView{dec->plaintext.data(), dec->plaintext.size()}};
            staged.prepare_commit();
            cli_check(dec->replay.commit());
            staged.commit();

            // Success is reported last, with the sender: each pinned signer
            // that verified, named by the option that pinned it, or
            // UNAUTHENTICATED.
            std::cout << "Decrypted (" << (is_pqc ? "PQC/KEM" : "X25519") << ") -> " << out
                      << " (" << dec->plaintext.size() << " bytes)\n";
            if (!dec->sender.authenticated()) {
                std::cout << "sender: UNAUTHENTICATED\n";
            }
            if (dec->sender.ed25519_pk) {
                std::cout << "sender: Ed25519 (--expect-signer) key fingerprint "
                          << key_fingerprint(*dec->sender.ed25519_pk) << " (pinned, signature verified)\n";
            }
            if (dec->sender.pqc && pqc_vptr != nullptr) {
                std::cout << "sender: " << nocturne::pqc::sig_type_to_string(dec->sender.pqc->type)
                          << " (--expect-pqc-signer) key fingerprint " << key_fingerprint(pqc_vptr->public_key)
                          << " (pinned, signature verified)\n";
            }
            return 0;
        }

        if (cmd == "tls-send" || cmd == "tls-recv") {
#ifndef NOCTURNE_CLI_TLS
            std::cerr << "ERR: this binary was built without the TLS transport "
                         "(ENABLE_TLS_TRANSPORT=OFF or OpenSSL missing)\n";
            return 2;
#else
            using nocturne::transport::FeatureSet;
            using nocturne::transport::FrameType;
            using nocturne::transport::Session;
            using nocturne::transport::tls::TlsAcceptor;
            using nocturne::transport::tls::TlsConfig;
            using nocturne::transport::tls::TcpTlsTransport;

            std::string host, bind_host, sni;
            std::filesystem::path cert, key, ca, in, out;
            uint16_t port = 0;
            bool require_client_cert = false;
            bool insecure_skip_verify = false;

            for (std::size_t i = 1; i < args.size(); ++i) {
                const std::string& a = args[i];

                if      (a=="--host") host = cli_next_arg(i, args, a);
                else if (a=="--bind") bind_host = cli_next_arg(i, args, a);
                else if (a=="--port") {
                    const unsigned long v = std::stoul(cli_next_arg(i, args, a));
                    if (v == 0 || v > 65535) throw std::runtime_error("--port out of range (1-65535)");
                    port = static_cast<uint16_t>(v);
                }
                else if (a=="--cert") cert = cli_next_arg(i, args, a);
                else if (a=="--key") key = cli_next_arg(i, args, a);
                else if (a=="--ca") ca = cli_next_arg(i, args, a);
                else if (a=="--sni") sni = cli_next_arg(i, args, a);
                else if (a=="--require-client-cert") require_client_cert = true;
                else if (a=="--insecure-skip-verify") insecure_skip_verify = true;
                else if (a=="--in") in = cli_next_arg(i, args, a);
                else if (a=="--out") out = cli_next_arg(i, args, a);
                else throw std::runtime_error("unknown arg: " + a);
            }
            if (port == 0) throw std::runtime_error("missing required argument: --port");

            TlsConfig cfg;
            cfg.cert_pem_path = cert.string();
            cfg.key_pem_path  = key.string();
            if (!ca.empty()) cfg.ca_pem_path = ca.string();
            cfg.require_client_cert = require_client_cert;
            cfg.sni_hostname = sni;
            cfg.insecure_skip_verify = insecure_skip_verify;

            if (cmd == "tls-send") {
                if (host.empty() || in.empty()) throw std::runtime_error("tls-send requires --host and --in");
                if (insecure_skip_verify) {
                    std::cerr << "WARN: --insecure-skip-verify: the server certificate is NOT verified\n";
                }
                auto pkt = read_all(in, MAX_PACKET_FILE_SIZE);
                static_assert(MAX_PACKET_FILE_SIZE <= TcpTlsTransport::kMaxPayload,
                              "every packet the CLI accepts must fit in one TLS frame");
                // Checked before make_data(), which uses up a sequence
                // number (Review TLS-4), and before connecting.
                if (!TcpTlsTransport::fits(0, pkt.size())) {
                    throw std::runtime_error("packet of " + std::to_string(pkt.size()) +
                                             " bytes does not fit in one TLS frame");
                }

                Session sess(1, FeatureSet{});
                TcpTlsTransport t(sess, host, port, cfg);
                const std::size_t pkt_size = pkt.size();
                // The frame takes its sequence number when send() writes it.
                const uint64_t seq = t.send(sess.make_data(/*aad=*/{}, std::move(pkt)));

                // Wait for the receiver's ACK before declaring success.
                for (;;) {
                    auto fr = t.receive_blocking();
                    if (!fr) throw std::runtime_error("peer closed before acknowledging packet");
                    if (static_cast<FrameType>(fr->header.type) == FrameType::ACK) {
                        sess.handle_feedback(*fr);
                        if (fr->ack->ack_seq >= seq) break;
                    } else if (static_cast<FrameType>(fr->header.type) == FrameType::NAK) {
                        throw std::runtime_error("receiver NAKed packet (seq " +
                                                 std::to_string(fr->nak->nak_seq) + ")");
                    }
                }
                t.send(sess.make_close());
                t.close();
                std::cout << "Sent " << pkt_size << " byte packet to " << host
                          << ":" << port << " (TLS 1.3"
                          << (insecure_skip_verify ? ", server NOT verified" : "")
                          << ", ACK seq " << seq << ")\n";
                return 0;
            }

            // tls-recv
            if (cert.empty() || key.empty() || out.empty()) {
                throw std::runtime_error("tls-recv requires --cert, --key and --out");
            }
            // As for decrypt, a target no rename can replace is refused
            // before anything is received.
            try {
                nocturne::check_replaceable_target(out);
            } catch (const nocturne::UnusableTargetError& e) {
                throw std::runtime_error(std::string{"--out must be a regular file or a new name: "} + e.what());
            }
            // Clients are served one at a time, and each is expected to carry
            // one packet: DATA, then CLOSE. A connection that stalls,
            // trickles or keeps sending other frames used to hold the
            // receiver for as long as it liked (Review TLS-1 / XC-1). Each
            // now gets kConnectionLimit from accept() to its last frame,
            // handshake included, and kFrameBudget frames. The limit is
            // below tls-send's 10 s handshake limit, so a sender queued
            // behind one such client still gets through.
            constexpr auto kConnectionLimit = std::chrono::seconds(8);
            constexpr int kFrameBudget = 4;  // DATA and CLOSE, with room to spare
            cfg.connection_timeout = kConnectionLimit;
            TlsAcceptor acc(bind_host, port, cfg);
            std::cout << "Listening on " << acc.local_address() << " (TLS 1.3"
                      << (require_client_cert ? ", mTLS required" : "") << ")...\n";

            // Serve clients until one delivers a packet. A client that fails
            // the handshake, runs out of time or frames, drops the connection
            // or sends no DATA frame is reported and skipped: one bad client
            // must not end the receiver (NKX-AUD-011). Other errors (the
            // listening socket itself) still end it.
            std::optional<nocturne::Bytes> received;
            while (!received) {
                try {
                    Session sess(1, FeatureSet{});
                    TcpTlsTransport t = acc.accept(sess);
                    int frames = 0;
                    for (; frames < kFrameBudget; ++frames) {
                        auto fr = t.receive_blocking();
                        if (!fr) break; // peer closed
                        const auto r = sess.on_receive(*fr);
                        // The reply ACKs a frame for arriving in sequence,
                        // not for being stored: a further DATA frame below
                        // is ACKed too, then ignored (NKX014-R3).
                        if (r.reply) t.send(*r.reply);
                        // Only the next frame in sequence counts: a duplicate
                        // or a frame that skipped ahead is never delivered.
                        if (!r.accepted()) continue;
                        if (static_cast<FrameType>(fr->header.type) == FrameType::DATA) {
                            // The first packet is the one written; a later
                            // one does not replace it.
                            if (!received) {
                                received = std::move(fr->data->ciphertext);  // fr is not used again
                            } else {
                                std::cerr << "WARN: ignored a further DATA frame; "
                                             "tls-recv keeps the first packet\n";
                            }
                        } else if (static_cast<FrameType>(fr->header.type) == FrameType::CLOSE) {
                            break;
                        }
                    }
                    t.close();
                    if (!received && frames == kFrameBudget) {
                        std::cerr << "WARN: connection sent " << kFrameBudget
                                  << " frames without a packet; still listening\n";
                    } else if (!received) {
                        std::cerr << "WARN: connection ended without a DATA frame; still listening\n";
                    }
                } catch (const nocturne::transport::tls::TlsAcceptorBusy& e) {
                    // Out of descriptors: accept() has paused, and the client
                    // is still queued for the next try (Review TLS-9).
                    std::cerr << "WARN: " << e.what() << "; still listening\n";
                } catch (const nocturne::transport::tls::TlsConnectionError& e) {
                    // A packet that arrived before the connection broke is kept.
                    std::cerr << "WARN: dropped a connection: " << e.what()
                              << (received ? "\n" : "; still listening\n");
                }
            }
            acc.close();
            // Staged as decrypt stages its output: a new owner-only file,
            // flushed, then renamed over --out, so --out is never seen
            // half-written and a failure leaves an existing --out as it was.
            // A file system that does not keep owner-only permissions is
            // refused only here, after the packet was ACKed: the sender
            // has already been told it arrived (a known limitation; see
            // docs/cli/tls.md).
            nocturne::StagedFile staged{out, nocturne::FileAccess::OwnerOnly, *received};
            staged.commit();
            std::cout << "Received " << received->size() << " byte packet -> " << out
                      << " (decrypt it with `nocturne-kx decrypt`)\n";
            return 0;
#endif // NOCTURNE_CLI_TLS
        }

        if (cmd == "self-test") {
            std::cout << "Running Nocturne-KX self-test...\n";
            
            // Test key generation
            std::cout << "  Testing key generation...\n";
            auto x25519_kp = nocturne::gen_x25519();
            auto ed25519_kp = nocturne::gen_ed25519();
            (void)x25519_kp; // Suppress unused variable warning
            (void)ed25519_kp; // Suppress unused variable warning
            std::cout << "    ✓ X25519 key generation\n";
            std::cout << "    ✓ Ed25519 key generation\n";
            
            // Test key derivation
            std::cout << "  Testing key derivation...\n";
            auto alice = nocturne::gen_x25519();
            auto bob = nocturne::gen_x25519();
            auto client_tx = nocturne::derive_tx_key_client(alice.pk, alice.sk.bytes(), bob.pk);
            auto server_rx = nocturne::derive_rx_key_server(alice.pk, bob.pk, bob.sk.bytes());
            if (client_tx.has_value() && server_rx.has_value() && *client_tx == *server_rx) {
                std::cout << "    ✓ X25519 key derivation (client TX == server RX)\n";
            } else {
                throw std::runtime_error("key derivation failed");
            }
            
            // Test encryption/decryption
            std::cout << "  Testing encryption/decryption...\n";
            nocturne::Bytes test_pt = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
            nocturne::Bytes test_aad = {0xAA, 0xBB, 0xCC, 0xDD};
            auto encrypted = cli_unwrap(nocturne::encrypt_packet(bob.pk, test_pt,
                nocturne::EncryptOptions{.aad = test_aad}));
            // An unsigned packet: anonymous senders must be allowed explicitly.
            auto decrypted = cli_unwrap(nocturne::decrypt_packet(bob.pk, bob.sk.bytes(), encrypted,
                nocturne::DecryptOptions{.sender_policy = nocturne::SenderPolicy::AllowAnonymous}));
            if (decrypted.plaintext.bytes() == test_pt) {
                std::cout << "    ✓ X25519 packet encrypt/decrypt\n";
            } else {
                throw std::runtime_error("encryption/decryption failed");
            }
            
            // Test signatures
            std::cout << "  Testing digital signatures...\n";
            nocturne::Bytes test_msg = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
            auto sig = nocturne::ed25519_sign(test_msg, ed25519_kp.sk.bytes());
            if (nocturne::ed25519_verify(test_msg, ed25519_kp.pk, sig)) {
                std::cout << "    ✓ Ed25519 sign/verify\n";
            } else {
                throw std::runtime_error("digital signature verification failed");
            }
            
            // Test replay protection
            std::cout << "  Testing replay DB storage...\n";
            std::filesystem::path test_db = "test_replaydb.bin";
            std::filesystem::path test_key = "test_mac_key.bin";
            
            // Create test MAC key (owner-only, like every key file the CLI writes)
            std::array<uint8_t, crypto_generichash_KEYBYTES> mac_key{};
            randombytes_buf(mac_key.data(), mac_key.size());
            write_secret_file(test_key, mac_key);

            std::filesystem::remove(test_db);
            {
                ReplayDB test_rdb(test_db, test_key, std::nullopt, nocturne::ReplayDbOpen::CreateNew);
                test_rdb.set("test_key", 42);
                if (test_rdb.get("test_key") == 42) {
                    std::cout << "    ✓ Replay DB create/store/read (replay rejection is not tested here)\n";
                } else {
                    throw std::runtime_error("replay protection failed");
                }
            }  // Closing the store releases its lock file, so the cleanup can delete it.

            // Cleanup test files
            std::filesystem::remove(test_db);
            std::filesystem::remove(ReplayDB::lock_file_path(test_db));
            std::filesystem::remove(test_key);
            
            std::cout << "All tests passed! ✓ (classical path only: ML-KEM, ML-DSA, HSMs and TLS are not exercised)\n";
            return 0;
        }

        if (cmd == "hs-demo") {
            using namespace nocturne::handshake;
            nocturne::check_sodium();
            std::cout << "Running handshake demo...\n";
            auto initiator_id = generate_identity_ed25519();
            auto responder_id = generate_identity_ed25519();
            InitiatorHandshake init(initiator_id, responder_id.pk);
            ResponderHandshake resp(responder_id, initiator_id.pk);
            auto h1 = init.create_hello1();
            auto h2 = resp.process_hello1(h1);
            auto h3 = init.process_hello2(h2);
            resp.finalize(h3);
            if (init.is_complete() && resp.is_complete()) {
                std::cout << "  ✓ Handshake complete\n";
            } else {
                throw std::runtime_error("handshake did not complete");
            }
            std::cout << "Derived keys: tx(rx) sizes=" << init.tx_key().size() << "," << init.rx_key().size() << "\n";
            return 0;
        }

        if (cmd == "dr-demo") {
            using namespace nocturne;
            using namespace nocturne::transport;
            nocturne::check_sodium();
            std::cout << "Running Double Ratchet + transport demo...\n"
                      << "  Demo only: keyed from an unauthenticated X25519 exchange, not from the\n"
                      << "  authenticated handshake; the Double Ratchet code has not been reviewed.\n";
            // Demo only: both sides get the same 32-byte secret from an
            // unauthenticated crypto_kx exchange between two keys made here.
            // Nothing connects the authenticated handshake (hs-demo) to the
            // ratchet; an authenticated session is Phase 3 work.
            auto a = gen_x25519(); auto b = gen_x25519();
            std::array<uint8_t, crypto_kx_SESSIONKEYBYTES> a_rx{}, a_tx{}, b_rx{}, b_tx{};
            if (crypto_kx_client_session_keys(a_rx.data(), a_tx.data(), a.pk.data(), a.sk.data(), b.pk.data()) != 0 ||
                crypto_kx_server_session_keys(b_rx.data(), b_tx.data(), b.pk.data(), b.sk.data(), a.pk.data()) != 0) {
                throw std::runtime_error("kx fail");
            }
            // a_tx == b_rx: use it as the DR shared secret on both ends.
            auto bob_ratchet = DoubleRatchet::generate_keypair();
            DoubleRatchet alice = DoubleRatchet::initiator(a_tx, bob_ratchet.pk);
            DoubleRatchet bob   = DoubleRatchet::responder(b_rx, std::move(bob_ratchet));
            sodium_memzero(a_rx.data(), a_rx.size()); sodium_memzero(a_tx.data(), a_tx.size());
            sodium_memzero(b_rx.data(), b_rx.size()); sodium_memzero(b_tx.data(), b_tx.size());
            const std::vector<uint8_t> session_ad = {'d','r','-','d','e','m','o'};

            // DR header travels in the frame AAD: dh_pk(32) | pn(4 LE) | n(4 LE) | nonce(24).
            auto pack_header = [](const RatchetMessage& m) {
                Bytes h(m.dh_public_key.begin(), m.dh_public_key.end());
                for (int i = 0; i < 4; ++i) h.push_back(static_cast<uint8_t>(m.prev_chain_count >> (8 * i)));
                for (int i = 0; i < 4; ++i) h.push_back(static_cast<uint8_t>(m.message_count >> (8 * i)));
                h.insert(h.end(), m.nonce.begin(), m.nonce.end());
                return h;
            };
            auto unpack = [](const DataPayload& d) {
                if (d.aad.size() != 32 + 4 + 4 + 24) throw std::runtime_error("bad DR header");
                RatchetMessage m{};
                std::memcpy(m.dh_public_key.data(), d.aad.data(), 32);
                m.prev_chain_count = dr::get_u32le(d.aad.data() + 32);
                m.message_count    = dr::get_u32le(d.aad.data() + 36);
                std::memcpy(m.nonce.data(), d.aad.data() + 40, 24);
                m.ciphertext = d.ciphertext;
                return m;
            };

            // MemoryTransport delivers each DATA frame, and its ACK, synchronously
            // inside send(), so no retry ever falls due and none is pumped.
            Session sa(1, FeatureSet{}), sb(2, FeatureSet{});
            MemoryTransport ta(sa), tb(sb); ta.set_peer(&tb); tb.set_peer(&ta);
            ta.send(sa.make_negotiate());

            std::vector<std::vector<uint8_t>> got_by_bob, got_by_alice;
            std::string failure;
            tb.set_on_data([&](const DataPayload& d){
                try { got_by_bob.push_back(bob.decrypt_message(unpack(d), session_ad)); }
                catch (const std::exception& e) { failure = std::string("bob: ") + e.what(); }
            });
            ta.set_on_data([&](const DataPayload& d){
                try { got_by_alice.push_back(alice.decrypt_message(unpack(d), session_ad)); }
                catch (const std::exception& e) { failure = std::string("alice: ") + e.what(); }
            });

            // Three round trips => several DH ratchet steps in both directions.
            std::vector<std::vector<uint8_t>> sent_by_alice, sent_by_bob;
            for (uint8_t round = 0; round < 3; ++round) {
                std::vector<uint8_t> pa = {'A', round, 1};
                std::vector<uint8_t> pa2 = {'A', round, 2};
                for (const auto& p : {pa, pa2}) {
                    auto m = alice.encrypt_message(p, session_ad);
                    auto header = pack_header(m);
                    ta.send(sa.make_data(std::move(header), std::move(m.ciphertext)));
                    sent_by_alice.push_back(p);
                }
                std::vector<uint8_t> pb = {'B', round};
                auto m = bob.encrypt_message(pb, session_ad);
                auto header = pack_header(m);
                tb.send(sb.make_data(std::move(header), std::move(m.ciphertext)));
                sent_by_bob.push_back(pb);
            }

            if (!failure.empty()) {
                std::cerr << "  ✗ Double Ratchet decryption failed: " << failure << "\n";
                return 1;
            }
            if (got_by_bob != sent_by_alice || got_by_alice != sent_by_bob) {
                std::cerr << "  ✗ Double Ratchet plaintext mismatch\n";
                return 1;
            }
            std::cout << "  ✓ " << sent_by_alice.size() + sent_by_bob.size()
                      << " messages exchanged over the transport, all decrypted and verified\n";
            return 0;
        }

        if (cmd == "security-check") {
            std::cout << "Running Nocturne-KX security check...\n";
            
            // Check libsodium version
            std::cout << "  Checking libsodium version...\n";
            (void)sodium_version_string(); // Suppress unused variable warning
            std::cout << "    ✓ libsodium version: " << sodium_version_string() << "\n";
            
            // Check for secure random number generation
            std::cout << "  Checking random number generation...\n";
            std::array<uint8_t, 32> random_bytes{};
            randombytes_buf(random_bytes.data(), random_bytes.size());
            bool has_entropy = false;
            for (const auto b : random_bytes) if (b != 0) { has_entropy = true; break; }
            if (has_entropy) {
                std::cout << "    ✓ randombytes_buf returned non-zero bytes (not a quality test)\n";
            } else {
                std::cout << "    ⚠ Warning: Random number generation may not be secure\n";
            }
            
            // Check file permissions (if keys exist)
            std::cout << "  Checking file permissions (two default key names, current directory only)...\n";
            std::vector<std::string> key_files = {
                "receiver_x25519_sk.bin",
                "sender_ed25519_sk.bin"
            };
            
            // std::filesystem cannot see ACLs on Windows and reports every
            // readable file as world-readable, so this asks the OS for the
            // owner-only form gen-receiver/gen-signer create (Review CLI-9).
            for (const auto& key_file : key_files) {
                if (!std::filesystem::exists(key_file)) {
                    std::cout << "    ℹ " << key_file << " not found here (not checked)\n";
                    continue;
                }
                try {
                    if (nocturne::is_owner_only(key_file)) {
                        std::cout << "    ✓ " << key_file << " can be read by its owner only\n";
                    } else {
                        std::cout << "    ⚠ Warning: " << key_file
                                  << " is not owner-only: other accounts can access it\n";
                    }
                } catch (const std::exception& e) {
                    std::cout << "    ⚠ Warning: cannot check " << key_file << ": " << e.what() << "\n";
                }
            }

            // Check the secrets the CLI reads from the environment. Every
            // child process inherits them (Review CLI-9).
            std::cout << "  Checking environment variables...\n";
            if (std::getenv("NOCTURNE_HSM_PASSPHRASE")) {
                std::cout << "    ⚠ Warning: NOCTURNE_HSM_PASSPHRASE is set: child processes inherit "
                             "it; prefer --hsm-pass-file\n";
            } else {
                std::cout << "    ✓ NOCTURNE_HSM_PASSPHRASE is not set\n";
            }
            if (std::getenv("NOCTURNE_HSM_PIN")) {
                std::cout << "    ℹ NOCTURNE_HSM_PIN is set (the PKCS#11 PIN for hsm:// signers; "
                             "child processes inherit it)\n";
            } else {
                std::cout << "    ℹ NOCTURNE_HSM_PIN is not set (needed only for hsm:// signers)\n";
            }
            
            std::cout << "Security check completed!\n";
            return 0;
        }

        if (cmd == "audit-log") {
            // A fixed summary of what this build does and does not do. It
            // reads no audit log (audit-verify does) and states only what
            // the code backs (NKX-AUD-019, NKX-AUD-027).
            std::cout << "Nocturne-KX feature summary (fixed text; reads no log, see audit-verify)\n\n";

            std::cout << "Build:\n";
            std::cout << "  libsodium version: " << sodium_version_string() << "\n";
            std::cout << "  Packet format version: " << static_cast<int>(nocturne::VERSION) << "\n\n";

            std::cout << "What it does:\n";
            std::cout << "  - Key agreement: X25519 by default; hybrid X25519+ML-KEM-1024 or\n"
                         "    ML-KEM-1024 with --kem (post-quantum only in those two modes)\n";
            std::cout << "  - XChaCha20-Poly1305 AEAD, with the packet header as associated data\n";
            std::cout << "  - Signatures: Ed25519, and ML-DSA-87 or hybrid through --pqc-sig-type\n";
            std::cout << "  - Sender authentication: decrypt requires a pinned signer\n"
                         "    (--expect-signer / --expect-pqc-signer) unless\n"
                         "    --allow-unauthenticated is given\n";
            std::cout << "  - Replay protection: opt-in (--replay-db), only for a pinned signer\n";
            std::cout << "  - Rotation floor: --min-rotation against a sender-chosen rotation_id\n";
            std::cout << "  - HSM: Ed25519 signing through PKCS#11; the PKCS11HSM class is tested with SoftHSM2 only, the CLI's hsm:// path is untested\n\n";

            std::cout << "What it does not do:\n";
            std::cout << "  - No independent security audit; research prototype\n";
            std::cout << "  - Packets have no forward secrecy\n";
            std::cout << "  - The Double Ratchet is used only by dr-demo: keyed from an\n"
                         "    unauthenticated exchange and not reviewed\n";
            std::cout << "  - No side-channel protection beyond the constant-time code in\n"
                         "    libsodium and liboqs\n";
            std::cout << "  - FileHSM (file://) is for development only\n";
            std::cout << "  - The audit log records only replay-DB rollback and counter-file\n"
                         "    failures and an optional anchor, not encrypt or decrypt\n";

            return 0;
        }

        if (cmd == "audit-verify") {
            if (args.size() < 2) { usage(); return 1; }
            const std::filesystem::path log_path{std::move(args[1])};
            std::optional<std::array<uint8_t, crypto_sign_PUBLICKEYBYTES>> expect_pk;
            for (std::size_t i = 2; i < args.size(); ++i) {
                const std::string& a = args[i];
                if (a == "--expect-signer" && i + 1 < args.size()) {
                    const std::filesystem::path pkp{std::move(args[++i])};
                    const auto kb = read_all(pkp, MAX_KEY_FILE_SIZE);
                    if (kb.size() != crypto_sign_PUBLICKEYBYTES) {
                        std::cerr << "ERR: --expect-signer pk has wrong size (" << kb.size()
                                  << ", expected " << crypto_sign_PUBLICKEYBYTES << ")\n";
                        return 2;
                    }
                    std::array<uint8_t, crypto_sign_PUBLICKEYBYTES> pk{};
                    std::memcpy(pk.data(), kb.data(), kb.size());
                    expect_pk = pk;
                } else {
                    std::cerr << "ERR: unknown audit-verify arg: " << a << "\n";
                    return 1;
                }
            }
            auto res = audit_log::verify_chain(log_path, expect_pk);
            std::cout << "Audit chain verification\n";
            std::cout << "  file:             " << log_path << "\n";
            std::cout << "  records checked:  " << res.records_checked << "\n";
            std::cout << "  ok:               " << (res.ok ? "yes" : "NO") << "\n";
            if (!res.ok) {
                if (res.first_failure_line)
                    std::cout << "  first failure:    line " << *res.first_failure_line << "\n";
                std::cout << "  errors:\n";
                for (const auto& e : res.errors) std::cout << "    " << e << "\n";
                return 3;
            }
            return 0;
        }

        if (cmd == "replay-db-init") {
            std::string db_path, key_path;
            for (std::size_t i = 1; i < args.size(); ++i) {
                const std::string& a = args[i];
                if      (a == "--replay-db") db_path  = cli_next_arg(i, args, a);
                else if (a == "--mac-key")   key_path = cli_next_arg(i, args, a);
                else throw std::runtime_error("unknown argument: " + a);
            }
            if (db_path.empty() || key_path.empty()) {
                throw std::runtime_error("replay-db-init requires --replay-db <path> and --mac-key <file>");
            }
            const ReplayDB created(db_path, std::filesystem::path(key_path), opt_tpm_counter,
                                   nocturne::ReplayDbOpen::CreateNew);
            std::cout << "Initialised empty replay DB at " << db_path << "\n";
            return 0;
        }

        if (cmd == "memory-stats") {
            if (args.size() != 1) { usage(); return 1; }
            std::cout << "Secure Memory Statistics:\n";
            std::cout << memory_protection::get_stats() << "\n";
            return 0;
        }

        usage();
        return 1;
    } catch (const std::exception &e) {
        std::cerr << "ERR: " << e.what() << "\n";
        return 2;
    }
}
#endif // NOCTURNE_FUZZER_BUILD
