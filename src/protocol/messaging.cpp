/// @file messaging.cpp
/// @brief Implementation of the high-level encrypt/decrypt entry points
///        declared in messaging.hpp.
///
/// Extracted from the inline scaffolding in @c nocturne-kx.cpp during
/// P5.7; migrated to the typed Result<T> error contract in P6.1b. The
/// wire format and KDF/AEAD/signature composition are byte-for-byte
/// preserved.

#include "messaging.hpp"

#include "aead.hpp"
#include "kdf.hpp"
#include "keys.hpp"
#include "packet_io.hpp"
#include "../core/byte_span.hpp"
#include "../core/flags.hpp"
#include "../core/result.hpp"
#include "../core/side_channel.hpp"
#include "../core/types.hpp"
#include "../pqc/kem/kem_factory.hpp"
#include "../pqc/pqc_config.hpp"
#include "../security/inline/rate_limiter.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <exception>
#include <iostream>
#include <optional>
#include <span>
#include <string>
#include <tuple>
#include <utility>

namespace nocturne {
namespace {

/// File-local hex encoder used to build rate-limit and replay-DB keys
/// from receiver public keys. Modern span-based interface; not exposed
/// outside this TU.
[[nodiscard]] std::string hexify(std::span<const std::uint8_t> bytes) {
    static constexpr std::array<char, 16> nibble = {
        '0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'
    };
    std::string out;
    out.reserve(bytes.size() * 2);
    for (auto b : bytes) {
        out.push_back(nibble[b >> 4]);
        out.push_back(nibble[b & 0x0F]);
    }
    return out;
}

/// Local helper used by both encrypt entry points; appends @p session_id
/// to a rate-limit key only when it's non-empty.
[[nodiscard]] std::string with_session(std::string base, const std::string& session_id) {
    if (!session_id.empty()) {
        base += ":";
        base += session_id;
    }
    return base;
}

/// RAII wiper for a fixed-size secret buffer. Construct it right after a
/// secret lands in a local; every exit path (success or an early
/// `return err(...)`) then zeroizes and cache-flushes the buffer. This
/// replaces the scattered manual wipes that the early error returns used
/// to skip, so no key material survives a failure path.
class SecretGuard {
  public:
    SecretGuard(std::uint8_t* ptr, std::size_t len) noexcept
        : ptr_{ptr}, len_{len} {}
    ~SecretGuard() {
        side_channel::secure_zero_memory(ptr_, len_);
        side_channel::flush_cache_line(ptr_);
    }
    SecretGuard(const SecretGuard&)            = delete;
    SecretGuard& operator=(const SecretGuard&) = delete;
    SecretGuard(SecretGuard&&)                 = delete;
    SecretGuard& operator=(SecretGuard&&)      = delete;

  private:
    std::uint8_t* ptr_;
    std::size_t   len_;
};

/// True when the receiver pinned at least one signer for this call.
///
/// Replay tracking is only meaningful for an authenticated sender: in
/// unsigned mode anyone holding the receiver's public key can mint
/// AEAD-valid packets with arbitrary counters, so the stored counter
/// could be pushed to UINT64_MAX and lock out every legitimate sender.
[[nodiscard]] bool has_pinned_sender(const DecryptOptions& opts) {
    return opts.expected_signer_ed25519_pk.has_value() || opts.pqc_verifier != nullptr;
}

/// Receive-side replay bookkeeping. `check()` is a read-only pre-filter
/// run before any expensive crypto; `commit()` atomically records the
/// counter and is called only after the AEAD tag has verified, so an
/// unauthenticated packet can never move the stored counter.
class ReplayGuard {
  public:
    [[nodiscard]] Status init(const DecryptOptions& opts, std::string rid) {
        db_ = opts.replay_db;
        if (db_ == nullptr) {
            return ok();
        }
        if (!has_pinned_sender(opts)) {
            return err(ErrorCode::ReplaySenderUnauthenticated,
                       "replay tracking requires an authenticated sender "
                       "(pin an expected signer)");
        }
        rid_ = std::move(rid);
        // Counters are scoped per (receiver, session) — deliberately NOT per
        // signer. The signer identity is not bound into the AEAD, so a second
        // trusted correspondent could strip a packet's signature and re-sign
        // it; a per-signer scope would then accept the same packet again.
        // The session id is hex-encoded so arbitrary bytes (newline, ':',
        // '&', "-") cannot corrupt or collide in the ReplayDB key encoding.
        if (!opts.session_id.empty()) {
            session_ = "h:" + hexify(std::span{
                reinterpret_cast<const std::uint8_t*>(opts.session_id.data()),
                opts.session_id.size()});
        }
        return ok();
    }

    [[nodiscard]] Status check(std::uint64_t counter) {
        if (db_ == nullptr) {
            return ok();
        }
        const std::uint64_t last = db_->get_scoped(rid_, std::nullopt, session_);
        if (counter <= last) {
            return err(ErrorCode::ReplayDetected,
                       "replay detected: counter too small");
        }
        if (counter - last > 1000) {
            std::cerr << "WARNING: Large counter gap detected: "
                      << last << " -> " << counter << std::endl;
        }
        return ok();
    }

    [[nodiscard]] Status commit(std::uint64_t counter) {
        if (db_ == nullptr) {
            return ok();
        }
        if (!db_->advance_scoped(rid_, std::nullopt, session_, counter)) {
            return err(ErrorCode::ReplayDetected,
                       "replay detected: counter already accepted");
        }
        return ok();
    }

  private:
    ReplayDB*                  db_{nullptr};
    std::string                rid_;
    std::optional<std::string> session_;
};

}  // namespace

// ---------------------------------------------------------------------
// Classical X25519 path
// ---------------------------------------------------------------------

Result<Bytes> encrypt_packet(
    const std::array<std::uint8_t, crypto_kx_PUBLICKEYBYTES>& receiver_x25519_pk,
    const Bytes& plaintext,
    const EncryptOptions& opts)
{
    check_sodium();

    const std::string rate_limit_id = with_session(
        "encrypt:" + hexify(receiver_x25519_pk), opts.session_id);
    if (!rate_limiting::allow_request(rate_limit_id)) {
        return err(ErrorCode::RateLimited,
                   "rate limit exceeded for encryption operation");
    }

    auto eph = gen_x25519();
    SecretGuard eph_guard{eph.sk.data(), eph.sk.size()};

    auto key = derive_tx_key_client(eph.pk, eph.sk, receiver_x25519_pk);
    if (!key) {
        return std::unexpected{key.error()};
    }
    SecretGuard key_guard{key->data(), key->size()};

    Packet p;
    p.version = VERSION;
    p.flags = 0;
    p.rotation_id = opts.rotation_id;
    randombytes_buf(p.nonce.data(), p.nonce.size());
    p.eph_pk = eph.pk;

    if (opts.replay_db != nullptr) {
        const std::string rid = "tx:" + hexify(receiver_x25519_pk);
        const std::uint64_t prev = opts.replay_db->get(rid);
        p.counter = prev + 1;
        opts.replay_db->set(rid, p.counter);
    } else {
        std::uint64_t c{0};
        randombytes_buf(&c, sizeof(c));
        p.counter = c;
    }

    if (opts.use_ratchet) {
        p.flags |= FLAG_HAS_RATCHET;
        auto ratk = gen_x25519();
        SecretGuard ratk_guard{ratk.sk.data(), ratk.sk.size()};
        p.ratchet_pk = ratk.pk;
        std::array<std::uint8_t, crypto_scalarmult_BYTES> dh_shared{};
        SecretGuard dh_guard{dh_shared.data(), dh_shared.size()};
        if (crypto_scalarmult(dh_shared.data(), ratk.sk.data(), receiver_x25519_pk.data()) != 0) {
            return err(ErrorCode::KeyAgreementFailed, "ratchet dh failed");
        }
        auto mixed = ratchet_mix(*key, BytesView{dh_shared.data(), dh_shared.size()});
        if (!mixed) {
            return std::unexpected{mixed.error()};
        }
        // key_guard wipes the ratcheted *key at function exit; wipe the
        // intermediate copy ratchet_mix handed back right after we adopt it.
        *key = *mixed;
        side_channel::secure_zero_memory(mixed->data(), mixed->size());
        side_channel::flush_cache_line(mixed->data());
    }

    p.aad = opts.aad;
    const Bytes associated = aead_associated_data(p);
    auto ct = aead_encrypt_xchacha(*key, p.nonce, associated, plaintext);
    if (!ct) {
        return std::unexpected{ct.error()};
    }
    p.ciphertext = std::move(*ct);

    if (opts.signer != nullptr) {
        if (auto s = packet_io::attach_classical_signature(
                p, *opts.signer, opts.session_id); !s) {
            return std::unexpected{s.error()};
        }
    }
    if (opts.pqc_signer != nullptr) {
        if (auto s = packet_io::attach_pqc_signature(
                p, *opts.pqc_signer, opts.session_id); !s) {
            return std::unexpected{s.error()};
        }
    }

    auto out = serialize(p);
    // eph_guard / key_guard wipe eph.sk and *key on the way out.
    return out;
}

Result<Bytes> decrypt_packet(
    const std::array<std::uint8_t, crypto_kx_PUBLICKEYBYTES>& receiver_x25519_pk,
    const std::array<std::uint8_t, crypto_kx_SECRETKEYBYTES>& receiver_x25519_sk,
    const Bytes& packet_bytes,
    const DecryptOptions& opts)
{
    check_sodium();

    const std::string rate_limit_id = with_session(
        "decrypt:" + hexify(receiver_x25519_pk), opts.session_id);
    if (!rate_limiting::allow_request(rate_limit_id)) {
        return err(ErrorCode::RateLimited,
                   "rate limit exceeded for decryption operation");
    }

    auto parsed = deserialize(packet_bytes);
    if (!parsed) {
        return std::unexpected{parsed.error()};
    }
    Packet p = std::move(*parsed);

    ReplayGuard replay;
    if (auto s = replay.init(opts, "rx:" + hexify(receiver_x25519_pk)); !s) {
        return std::unexpected{s.error()};
    }

    if (opts.expected_signer_ed25519_pk.has_value()) {
        if (auto s = packet_io::verify_classical_signature(
                p, *opts.expected_signer_ed25519_pk, opts.session_id); !s) {
            return std::unexpected{s.error()};
        }
    }
    if (opts.pqc_verifier != nullptr) {
        if (auto s = packet_io::verify_pqc_signature(
                p, *opts.pqc_verifier, opts.session_id); !s) {
            return std::unexpected{s.error()};
        }
    }

    if (opts.min_rotation_id.has_value() && p.rotation_id < *opts.min_rotation_id) {
        return err(ErrorCode::RotationStale, "stale rotation_id: reject message");
    }

    if (auto s = replay.check(p.counter); !s) {
        return std::unexpected{s.error()};
    }

    auto key = derive_rx_key_server(p.eph_pk, receiver_x25519_pk, receiver_x25519_sk);
    if (!key) {
        return std::unexpected{key.error()};
    }
    SecretGuard key_guard{key->data(), key->size()};

    if ((p.flags & FLAG_HAS_RATCHET) != 0) {
        if (!p.ratchet_pk.has_value()) {
            return err(ErrorCode::PacketFlagInconsistent, "ratchet pk missing");
        }
        std::array<std::uint8_t, crypto_scalarmult_BYTES> dh_shared{};
        SecretGuard dh_guard{dh_shared.data(), dh_shared.size()};
        if (crypto_scalarmult(dh_shared.data(), receiver_x25519_sk.data(),
                              p.ratchet_pk->data()) != 0) {
            return err(ErrorCode::KeyAgreementFailed, "ratchet dh failed");
        }
        auto mixed = ratchet_mix(*key, BytesView{dh_shared.data(), dh_shared.size()});
        if (!mixed) {
            return std::unexpected{mixed.error()};
        }
        // key_guard wipes the ratcheted *key at function exit; wipe the
        // intermediate copy ratchet_mix handed back right after we adopt it.
        *key = *mixed;
        side_channel::secure_zero_memory(mixed->data(), mixed->size());
        side_channel::flush_cache_line(mixed->data());
    }

    const Bytes associated = aead_associated_data(p);
    auto pt = aead_decrypt_xchacha(*key, p.nonce, associated, p.ciphertext);
    // key_guard wipes *key on every return below.
    if (!pt) {
        return pt;
    }
    if (pt->size() > 1024 * 1024) {
        return err(ErrorCode::PacketFieldOversized,
                   "decrypted plaintext too large");
    }
    // Only an authenticated packet may advance the replay counter.
    if (auto s = replay.commit(p.counter); !s) {
        return std::unexpected{s.error()};
    }
    return pt;
}

// ---------------------------------------------------------------------
// Post-Quantum / Hybrid KEM path
// ---------------------------------------------------------------------

Result<Bytes> encrypt_packet_kem(
    pqc::KEMType kem_type,
    const std::vector<std::uint8_t>& receiver_pk,
    const Bytes& plaintext,
    const EncryptOptions& opts)
{
    check_sodium();

    if (kem_type == pqc::KEMType::CLASSIC_X25519) {
        return err(ErrorCode::KemTypeUnknown,
                   "encrypt_packet_kem: use encrypt_packet for X25519");
    }
    if (!pqc::KEMFactory::is_available(kem_type)) {
        return err(ErrorCode::KemTypeUnknown,
                   "kem type not available in this build");
    }

    auto kem = pqc::KEMFactory{}.create(kem_type);
    if (receiver_pk.size() != kem->public_key_size()) {
        return err(ErrorCode::KemSizeMismatch,
                   "receiver kem pk size mismatch (expected " +
                   std::to_string(kem->public_key_size()) + ", got " +
                   std::to_string(receiver_pk.size()) + ")");
    }

    const auto pk_prefix = std::span{receiver_pk}.first(
        std::min<std::size_t>(receiver_pk.size(), 32));
    const std::string rate_limit_id = with_session(
        "encrypt_kem:" + hexify(pk_prefix), opts.session_id);
    if (!rate_limiting::allow_request(rate_limit_id)) {
        return err(ErrorCode::RateLimited,
                   "rate limit exceeded for kem encryption operation");
    }

    pqc::KEMCiphertext kem_ct;
    pqc::KEMSharedSecret kem_ss;
    try {
        std::tie(kem_ct, kem_ss) = kem->encapsulate(receiver_pk);
    } catch (const std::exception& e) {
        return err(ErrorCode::KemEncapsulateFailed, e.what());
    }
    auto key = derive_aead_key_from_kem_secret(kem_ss.secret, "nocturne-kem-tx-v4");
    if (!key) {
        return std::unexpected{key.error()};
    }
    SecretGuard key_guard{key->data(), key->size()};

    Packet p;
    p.version = VERSION;
    p.flags = FLAG_HAS_PQC_KEM;
    p.rotation_id = opts.rotation_id;
    randombytes_buf(p.nonce.data(), p.nonce.size());
    p.pqc_kem_type = static_cast<std::uint8_t>(kem_type);
    p.pqc_kem_ct = std::move(kem_ct.ciphertext);

    if (opts.replay_db != nullptr) {
        const std::string rid = "tx-kem:" + hexify(pk_prefix);
        const std::uint64_t prev = opts.replay_db->get(rid);
        p.counter = prev + 1;
        opts.replay_db->set(rid, p.counter);
    } else {
        std::uint64_t c{0};
        randombytes_buf(&c, sizeof(c));
        p.counter = c;
    }

    p.aad = opts.aad;
    const Bytes associated = aead_associated_data(p);
    auto ct = aead_encrypt_xchacha(*key, p.nonce, associated, plaintext);
    if (!ct) {
        return std::unexpected{ct.error()};
    }
    p.ciphertext = std::move(*ct);

    if (opts.signer != nullptr) {
        if (auto s = packet_io::attach_classical_signature(
                p, *opts.signer, opts.session_id); !s) {
            return std::unexpected{s.error()};
        }
    }
    if (opts.pqc_signer != nullptr) {
        if (auto s = packet_io::attach_pqc_signature(
                p, *opts.pqc_signer, opts.session_id); !s) {
            return std::unexpected{s.error()};
        }
    }

    auto out = serialize(p);
    // key_guard wipes *key on the way out.
    return out;
}

Result<Bytes> decrypt_packet_kem(
    const std::vector<std::uint8_t>& receiver_pk,
    const std::vector<std::uint8_t>& receiver_sk,
    const Bytes& packet_bytes,
    const DecryptOptions& opts)
{
    check_sodium();

    auto parsed = deserialize(packet_bytes);
    if (!parsed) {
        return std::unexpected{parsed.error()};
    }
    Packet p = std::move(*parsed);

    if ((p.flags & FLAG_HAS_PQC_KEM) == 0 || p.pqc_kem_ct.empty()) {
        return err(ErrorCode::PacketFlagInconsistent,
                   "packet is not a PQC/KEM packet");
    }

    const auto kem_type = static_cast<pqc::KEMType>(p.pqc_kem_type);
    if (kem_type == pqc::KEMType::CLASSIC_X25519) {
        return err(ErrorCode::PacketFlagInconsistent,
                   "X25519 packet flagged as PQC — refusing");
    }
    // The type byte is adversarial input: an unknown / not-compiled-in
    // enumerator must be a typed reject, not an exception out of the
    // factory.
    if (!pqc::KEMFactory::is_available(kem_type)) {
        return err(ErrorCode::KemTypeUnknown,
                   "kem type not available in this build");
    }

    auto kem = pqc::KEMFactory{}.create(kem_type);
    if (receiver_pk.size() != kem->public_key_size()) {
        return err(ErrorCode::KemSizeMismatch, "receiver kem pk size mismatch");
    }
    if (receiver_sk.size() != kem->secret_key_size()) {
        return err(ErrorCode::KemSizeMismatch, "receiver kem sk size mismatch");
    }
    if (p.pqc_kem_ct.size() != kem->ciphertext_size()) {
        return err(ErrorCode::KemSizeMismatch, "kem ciphertext size mismatch");
    }

    const auto pk_prefix = std::span{receiver_pk}.first(
        std::min<std::size_t>(receiver_pk.size(), 32));
    const std::string rate_limit_id = with_session(
        "decrypt_kem:" + hexify(pk_prefix), opts.session_id);
    if (!rate_limiting::allow_request(rate_limit_id)) {
        return err(ErrorCode::RateLimited,
                   "rate limit exceeded for kem decryption operation");
    }

    ReplayGuard replay;
    if (auto s = replay.init(opts, "rx-kem:" + hexify(pk_prefix)); !s) {
        return std::unexpected{s.error()};
    }

    if (opts.expected_signer_ed25519_pk.has_value()) {
        if (auto s = packet_io::verify_classical_signature(
                p, *opts.expected_signer_ed25519_pk, opts.session_id); !s) {
            return std::unexpected{s.error()};
        }
    }
    if (opts.pqc_verifier != nullptr) {
        if (auto s = packet_io::verify_pqc_signature(
                p, *opts.pqc_verifier, opts.session_id); !s) {
            return std::unexpected{s.error()};
        }
    }

    if (opts.min_rotation_id.has_value() && p.rotation_id < *opts.min_rotation_id) {
        return err(ErrorCode::RotationStale, "stale rotation_id: reject message");
    }

    if (auto s = replay.check(p.counter); !s) {
        return std::unexpected{s.error()};
    }

    pqc::KEMCiphertext ct;
    ct.type = kem_type;
    // HybridKEM::combine_secrets binds the derived shared secret to
    // pqc::PROTOCOL_VERSION (the PQC protocol version, 4), NOT to the
    // outer Nocturne packet version (still 3 for backward compat). The
    // sender's encapsulate() uses pqc::PROTOCOL_VERSION here, so the
    // receiver must mirror it — otherwise sender and receiver derive
    // different combined secrets and the AEAD tag fails to authenticate
    // even though the KEM math is correct.
    ct.version = pqc::PROTOCOL_VERSION;
    ct.ciphertext = p.pqc_kem_ct;

    pqc::KEMSharedSecret kem_ss;
    try {
        kem_ss = kem->decapsulate(ct, receiver_sk);
    } catch (const std::exception& e) {
        // Decapsulation failures on adversarial ciphertext are an
        // expected outcome, not a system fault.
        return err(ErrorCode::KemDecapsulateFailed, e.what());
    }
    auto key = derive_aead_key_from_kem_secret(kem_ss.secret, "nocturne-kem-tx-v4");
    if (!key) {
        return std::unexpected{key.error()};
    }
    SecretGuard key_guard{key->data(), key->size()};

    const Bytes associated = aead_associated_data(p);
    auto pt = aead_decrypt_xchacha(*key, p.nonce, associated, p.ciphertext);
    // key_guard wipes *key on every return below.
    if (!pt) {
        return pt;
    }
    if (pt->size() > 1024 * 1024) {
        return err(ErrorCode::PacketFieldOversized,
                   "decrypted plaintext too large");
    }
    // Only an authenticated packet may advance the replay counter.
    if (auto s = replay.commit(p.counter); !s) {
        return std::unexpected{s.error()};
    }
    return pt;
}

}  // namespace nocturne
