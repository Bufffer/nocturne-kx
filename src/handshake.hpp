#pragma once

/// @file handshake.hpp
/// @brief Mutually authenticated X25519 key agreement (handshake v2,
///        SIGMA-I style) between two pinned Ed25519 identities.
///
/// Wire format:
///   I -> R : Hello1 = eph_pk_i                          (32 B)
///   R -> I : Hello2 = eph_pk_r || sig_r || mac_r        (32 + 64 + 32 = 128 B)
///   I -> R : Hello3 = sig_i || mac_i                    (64 + 32 = 96 B)
///
/// Derivation:
///   th    = BLAKE2b-256("NOCTURNE-HS-V2" || u32le(|prologue|) || prologue
///                       || id_pk_I || id_pk_R || eph_pk_i || eph_pk_r)
///   prk   = BLAKE2b-256(key = X25519(eph_sk, peer_eph_pk), msg = th)
///   k_i2r, k_r2i, km_i, km_r = crypto_kdf_derive_from_key(prk, 1..4, "NKXHS002")
///   sig_X = Ed25519(sk_X, "NOCTURNE-HS-V2/X" || th)         X in {I, R}
///   mac_X = HMAC-SHA-512-256(km_X, "NOCTURNE-HS-V2/X" || th)
///
/// Both identities go into the transcript, so each signature also states
/// whom the signer believes it is talking to. A responder that expects some
/// other initiator signs a transcript that the real initiator refuses. The
/// MAC proves possession of the session key. Together they close the
/// identity-misbinding (unknown key-share) attack of v1, where the transcript
/// covered only the ephemerals and a third trusted identity could claim
/// another party's session (NKX-AUD-009).
///
/// Session keys are readable only once the handshake is complete. The
/// handshake objects are neither copyable nor movable. Each keeps its own
/// copy of the identity's secret key: the one deliberate copy, wiped as soon
/// as it has signed and in any case on destruction. The caller's identity is
/// therefore free to be moved, reassigned or destroyed while a handshake is
/// pending. A borrowed identity would sign with an all-zero key after a move
/// and read freed memory after a container reallocation (NKX-AUD-030-R2); a
/// shared or pinned handle would avoid the copy but force one ownership model
/// on every caller. An identity passed as an rvalue is moved in rather than
/// copied. An identity whose secret key is all zero (for example one already
/// moved from) or embeds a different public key is refused at construction.
/// Every secret the handshakes own is a nocturne::Secret, wiped on
/// destruction.

#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

#include <sodium.h>

#include "core/secret.hpp"

namespace nocturne {
namespace handshake {

using Bytes       = std::vector<uint8_t>;
using IdentityPk  = std::array<uint8_t, crypto_sign_PUBLICKEYBYTES>;
using EphemeralPk = std::array<uint8_t, crypto_kx_PUBLICKEYBYTES>;
/// A directional session key. A Secret, so a caller reads it in place and
/// cannot copy it into a plain, never-wiped buffer by accident.
using SessionKey  = Secret<crypto_aead_xchacha20poly1305_ietf_KEYBYTES>;
using Transcript  = std::array<uint8_t, 32>;

/// Long-term identity. Move-only: the secret key is a Secret, wiped on
/// destruction and when moved from, and never copied implicitly.
struct Ed25519KeyPair {
    IdentityPk                          pk{};
    Secret<crypto_sign_SECRETKEYBYTES>  sk;
};
static_assert(!std::is_copy_constructible_v<Ed25519KeyPair>);
static_assert(std::is_nothrow_move_constructible_v<Ed25519KeyPair>);
static_assert(std::is_nothrow_move_assignable_v<Ed25519KeyPair>);

inline Ed25519KeyPair generate_identity_ed25519() {
    Ed25519KeyPair kp{};
    crypto_sign_keypair(kp.pk.data(), kp.sk.data());
    return kp;
}

// Minimal trust store for identity public keys (label -> Ed25519 PK)
class TrustStore {
public:
    explicit TrustStore(std::filesystem::path path) : path_(std::move(path)) {
        try { load(); } catch (...) {}
    }

    void set(const std::string& label, const IdentityPk& pk) {
        store_[label] = pk;
        persist();
    }

    std::optional<IdentityPk> get(const std::string& label) const {
        auto it = store_.find(label);
        if (it == store_.end()) return std::nullopt;
        return it->second;
    }

    void remove(const std::string& label) {
        store_.erase(label);
        persist();
    }

private:
    std::filesystem::path path_;
    std::unordered_map<std::string, IdentityPk> store_;

    [[nodiscard]] static std::string to_hex(const uint8_t* p, size_t n) {
        static const char* hex = "0123456789abcdef";
        std::string s; s.reserve(n*2);
        for (size_t i=0;i<n;i++){ s.push_back(hex[p[i]>>4]); s.push_back(hex[p[i]&0xF]); }
        return s;
    }
    [[nodiscard]] static bool from_hex(const std::string& s, uint8_t* out, size_t n) {
        if (s.size() != n*2) return false;
        auto val = [](char c)->int{
            if (c>='0'&&c<='9') return c-'0';
            if (c>='a'&&c<='f') return c-'a'+10;
            if (c>='A'&&c<='F') return c-'A'+10;
            return -1;
        };
        for (size_t i=0;i<n;i++){
            int hi = val(s[2*i]);
            int lo = val(s[2*i+1]);
            if (hi<0||lo<0) return false;
            out[i] = static_cast<uint8_t>((hi<<4)|lo);
        }
        return true;
    }

    void load() {
        store_.clear();
        if (!std::filesystem::exists(path_)) return;
        std::ifstream f(path_);
        if (!f) throw std::runtime_error("trust store open failed");
        std::string line;
        while (std::getline(f, line)) {
            auto pos = line.find(':');
            if (pos == std::string::npos) continue;
            std::string label = line.substr(0, pos);
            std::string hex = line.substr(pos+1);
            IdentityPk pk{};
            if (from_hex(hex, pk.data(), pk.size())) store_[label] = pk;
        }
    }

    void persist() const {
        std::filesystem::create_directories(path_.parent_path());
        std::string tmp = path_.string() + ".tmp";
        {
            std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
            if (!f) throw std::runtime_error("trust store tmp open failed");
            for (const auto& kv : store_) {
                f << kv.first << ':' << to_hex(kv.second.data(), kv.second.size()) << '\n';
            }
        }
        std::error_code ec;
        std::filesystem::rename(tmp, path_, ec);
        if (ec) { std::filesystem::remove(path_, ec); std::filesystem::rename(tmp, path_, ec); if (ec) throw std::runtime_error("trust store rename failed: "+ec.message()); }
    }
};

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

struct Hello1 {
    EphemeralPk eph_pk_i{};
};

struct Hello2 {
    EphemeralPk                                 eph_pk_r{};
    std::array<uint8_t, crypto_sign_BYTES>      sig_r{};  ///< Ed25519 over "…/R" || th
    std::array<uint8_t, crypto_auth_BYTES>      mac_r{};  ///< Key confirmation by R
};

struct Hello3 {
    std::array<uint8_t, crypto_sign_BYTES>      sig_i{};  ///< Ed25519 over "…/I" || th
    std::array<uint8_t, crypto_auth_BYTES>      mac_i{};  ///< Key confirmation by I
};

inline constexpr std::size_t kHello1Size = crypto_kx_PUBLICKEYBYTES;
inline constexpr std::size_t kHello2Size = crypto_kx_PUBLICKEYBYTES + crypto_sign_BYTES + crypto_auth_BYTES;
inline constexpr std::size_t kHello3Size = crypto_sign_BYTES + crypto_auth_BYTES;

namespace detail {

template <typename Array>
void append(Bytes& out, const Array& a) { out.insert(out.end(), a.begin(), a.end()); }

template <typename Array>
std::size_t take(const Bytes& in, std::size_t off, Array& a) {
    std::memcpy(a.data(), in.data() + off, a.size());
    return off + a.size();
}

}  // namespace detail

inline Bytes serialize(const Hello1& m) { return Bytes(m.eph_pk_i.begin(), m.eph_pk_i.end()); }

inline Bytes serialize(const Hello2& m) {
    Bytes b; b.reserve(kHello2Size);
    detail::append(b, m.eph_pk_r); detail::append(b, m.sig_r); detail::append(b, m.mac_r);
    return b;
}

inline Bytes serialize(const Hello3& m) {
    Bytes b; b.reserve(kHello3Size);
    detail::append(b, m.sig_i); detail::append(b, m.mac_i);
    return b;
}

inline Hello1 parse_hello1(const Bytes& b) {
    if (b.size() != kHello1Size) throw std::runtime_error("Hello1 size");
    Hello1 m; detail::take(b, 0, m.eph_pk_i); return m;
}

inline Hello2 parse_hello2(const Bytes& b) {
    if (b.size() != kHello2Size) throw std::runtime_error("Hello2 size");
    Hello2 m;
    std::size_t off = detail::take(b, 0, m.eph_pk_r);
    off = detail::take(b, off, m.sig_r);
    detail::take(b, off, m.mac_r);
    return m;
}

inline Hello3 parse_hello3(const Bytes& b) {
    if (b.size() != kHello3Size) throw std::runtime_error("Hello3 size");
    Hello3 m;
    const std::size_t off = detail::take(b, 0, m.sig_i);
    detail::take(b, off, m.mac_i);
    return m;
}

// ---------------------------------------------------------------------------
// Transcript, key schedule, signatures and key confirmation
// ---------------------------------------------------------------------------

/// Transcript hash. The identities are listed in role order (initiator,
/// responder) whichever side computes it.
inline Transcript compute_transcript_hash(std::string_view prologue,
                                          const IdentityPk& id_pk_initiator,
                                          const IdentityPk& id_pk_responder,
                                          const EphemeralPk& eph_pk_i,
                                          const EphemeralPk& eph_pk_r) {
    static constexpr std::string_view kLabel = "NOCTURNE-HS-V2";
    if (prologue.size() > 0xFFFFFFFFu) throw std::invalid_argument("handshake prologue too long");
    const auto plen = static_cast<std::uint32_t>(prologue.size());
    const std::array<uint8_t, 4> plen_le = {
        static_cast<uint8_t>(plen), static_cast<uint8_t>(plen >> 8),
        static_cast<uint8_t>(plen >> 16), static_cast<uint8_t>(plen >> 24)};

    Transcript th{};
    crypto_generichash_state st;
    crypto_generichash_init(&st, nullptr, 0, th.size());
    crypto_generichash_update(&st, reinterpret_cast<const unsigned char*>(kLabel.data()), kLabel.size());
    crypto_generichash_update(&st, plen_le.data(), plen_le.size());
    crypto_generichash_update(&st, reinterpret_cast<const unsigned char*>(prologue.data()), prologue.size());
    crypto_generichash_update(&st, id_pk_initiator.data(), id_pk_initiator.size());
    crypto_generichash_update(&st, id_pk_responder.data(), id_pk_responder.size());
    crypto_generichash_update(&st, eph_pk_i.data(), eph_pk_i.size());
    crypto_generichash_update(&st, eph_pk_r.data(), eph_pk_r.size());
    crypto_generichash_final(&st, th.data(), th.size());
    return th;
}

namespace detail {

enum class Role : char { Initiator = 'I', Responder = 'R' };

/// "NOCTURNE-HS-V2/<role>" || th: what each side signs and MACs.
inline std::array<uint8_t, 16 + 32> role_message(Role role, const Transcript& th) {
    static constexpr std::string_view kPrefix = "NOCTURNE-HS-V2/";
    static_assert(kPrefix.size() == 15);
    std::array<uint8_t, 16 + 32> m{};
    std::memcpy(m.data(), kPrefix.data(), kPrefix.size());
    m[15] = static_cast<uint8_t>(role);
    std::memcpy(m.data() + 16, th.data(), th.size());
    return m;
}

struct KeySchedule {
    Secret<crypto_aead_xchacha20poly1305_ietf_KEYBYTES> i2r;   // initiator -> responder
    Secret<crypto_aead_xchacha20poly1305_ietf_KEYBYTES> r2i;   // responder -> initiator
    Secret<crypto_auth_KEYBYTES>                        mac_i;  // initiator's key confirmation
    Secret<crypto_auth_KEYBYTES>                        mac_r;  // responder's key confirmation
};

/// X25519 + BLAKE2b key schedule. Every intermediate (shared secret, prk)
/// lives in a wiped stack buffer; nothing touches the heap.
inline void derive_keys(const Secret<crypto_kx_SECRETKEYBYTES>& eph_sk,
                        const EphemeralPk& peer_eph_pk,
                        const Transcript& th,
                        KeySchedule& out) {
    Secret<crypto_scalarmult_BYTES> shared;
    if (crypto_scalarmult(shared.data(), eph_sk.data(), peer_eph_pk.data()) != 0) {
        throw std::runtime_error("handshake: invalid peer ephemeral key");
    }
    Secret<crypto_kdf_KEYBYTES> prk;
    if (crypto_generichash(prk.data(), prk.size(), th.data(), th.size(),
                           shared.data(), shared.size()) != 0) {
        throw std::runtime_error("handshake: key derivation failed");
    }
    static constexpr char kCtx[crypto_kdf_CONTEXTBYTES + 1] = "NKXHS002";
    if (crypto_kdf_derive_from_key(out.i2r.data(),   out.i2r.size(),   1, kCtx, prk.data()) != 0 ||
        crypto_kdf_derive_from_key(out.r2i.data(),   out.r2i.size(),   2, kCtx, prk.data()) != 0 ||
        crypto_kdf_derive_from_key(out.mac_i.data(), out.mac_i.size(), 3, kCtx, prk.data()) != 0 ||
        crypto_kdf_derive_from_key(out.mac_r.data(), out.mac_r.size(), 4, kCtx, prk.data()) != 0) {
        throw std::runtime_error("handshake: key derivation failed");
    }
}

inline std::array<uint8_t, crypto_sign_BYTES> sign(Role role, const Transcript& th,
                                                   const Secret<crypto_sign_SECRETKEYBYTES>& sk) {
    const auto m = role_message(role, th);
    std::array<uint8_t, crypto_sign_BYTES> sig{};
    crypto_sign_detached(sig.data(), nullptr, m.data(), m.size(), sk.data());
    return sig;
}

[[nodiscard]] inline bool verify(Role role, const Transcript& th,
                                 const std::array<uint8_t, crypto_sign_BYTES>& sig,
                                 const IdentityPk& pk) {
    const auto m = role_message(role, th);
    return crypto_sign_verify_detached(sig.data(), m.data(), m.size(), pk.data()) == 0;
}

inline std::array<uint8_t, crypto_auth_BYTES> mac(Role role, const Transcript& th,
                                                  const Secret<crypto_auth_KEYBYTES>& key) {
    const auto m = role_message(role, th);
    std::array<uint8_t, crypto_auth_BYTES> tag{};
    crypto_auth(tag.data(), m.data(), m.size(), key.data());
    return tag;
}

[[nodiscard]] inline bool mac_ok(Role role, const Transcript& th,
                                 const std::array<uint8_t, crypto_auth_BYTES>& tag,
                                 const Secret<crypto_auth_KEYBYTES>& key) {
    const auto m = role_message(role, th);
    return crypto_auth_verify(tag.data(), m.data(), m.size(), key.data()) == 0;
}

/// Refuses an identity that cannot sign for its public key: an all-zero
/// secret key (a moved-from or default-constructed key pair) or one whose
/// embedded public half (libsodium's sk is seed || pk) differs from @p id.pk.
/// The seed is not re-derived, so no further copy of the secret is made.
inline void require_usable_identity(const Ed25519KeyPair& id) {
    IdentityPk embedded{};
    crypto_sign_ed25519_sk_to_pk(embedded.data(), id.sk.data());
    if (sodium_is_zero(id.sk.data(), id.sk.size()) != 0 ||
        sodium_memcmp(embedded.data(), id.pk.data(), embedded.size()) != 0) {
        throw std::invalid_argument("handshake: identity secret key is empty or does not match its public key");
    }
}

}  // namespace detail

// ---------------------------------------------------------------------------
// Initiator role
// ---------------------------------------------------------------------------

class InitiatorHandshake {
public:
    /// Copies @p id (see the file comment): @p id may be moved, reassigned
    /// or destroyed at any time afterwards.
    /// @throws std::invalid_argument if @p id cannot sign for its public key.
    InitiatorHandshake(const Ed25519KeyPair& id, const IdentityPk& expected_responder_id_pk,
                       std::string prologue = "")
        : id_{id.pk, id.sk.clone()}, responder_id_pk_(expected_responder_id_pk), prologue_(std::move(prologue)) {
        start();
    }
    /// Takes @p id over without a copy; its secret key is left wiped.
    /// @throws std::invalid_argument if @p id cannot sign for its public key.
    InitiatorHandshake(Ed25519KeyPair&& id, const IdentityPk& expected_responder_id_pk,
                       std::string prologue = "")
        : id_(std::move(id)), responder_id_pk_(expected_responder_id_pk), prologue_(std::move(prologue)) {
        start();
    }

    InitiatorHandshake(const InitiatorHandshake&)            = delete;
    InitiatorHandshake& operator=(const InitiatorHandshake&) = delete;

    Hello1 create_hello1() const { Hello1 h{}; h.eph_pk_i = eph_pk_i_; return h; }

    /// Verify the responder and return Hello3. Throws on any failure; the
    /// object is then unusable.
    Hello3 process_hello2(const Hello2& h2) {
        if (state_ != State::AwaitingHello2) throw std::logic_error("handshake: unexpected Hello2");
        state_ = State::Failed;  // Until proven otherwise.

        const Transcript th = compute_transcript_hash(prologue_, id_.pk, responder_id_pk_,
                                                      eph_pk_i_, h2.eph_pk_r);
        if (!detail::verify(detail::Role::Responder, th, h2.sig_r, responder_id_pk_)) {
            throw std::runtime_error("handshake: responder signature verify failed");
        }
        detail::KeySchedule ks;
        detail::derive_keys(eph_sk_i_, h2.eph_pk_r, th, ks);
        eph_sk_i_.wipe();  // Ephemeral is spent.
        if (!detail::mac_ok(detail::Role::Responder, th, h2.mac_r, ks.mac_r)) {
            throw std::runtime_error("handshake: responder key confirmation failed");
        }

        Hello3 h3{};
        h3.sig_i = detail::sign(detail::Role::Initiator, th, id_.sk);
        id_.sk.wipe();  // Signed: the identity's secret is not needed again.
        h3.mac_i = detail::mac(detail::Role::Initiator, th, ks.mac_i);
        tx_key_ = std::move(ks.i2r);
        rx_key_ = std::move(ks.r2i);
        state_ = State::Complete;
        return h3;
    }

    bool is_complete() const { return state_ == State::Complete; }

    /// Session keys, by reference so the secret is not duplicated; valid
    /// until this object is destroyed. A copy must be spelled out (clone()
    /// or bytes()). Throw std::logic_error until the handshake is complete.
    const SessionKey& tx_key() const { require_complete(); return tx_key_; }
    const SessionKey& rx_key() const { require_complete(); return rx_key_; }

private:
    enum class State { AwaitingHello2, Complete, Failed };

    void start() {
        detail::require_usable_identity(id_);
        crypto_kx_keypair(eph_pk_i_.data(), eph_sk_i_.data());
    }

    void require_complete() const {
        if (state_ != State::Complete) throw std::logic_error("handshake: keys requested before completion");
    }

    Ed25519KeyPair                                       id_;  // Own copy; sk wiped once signed.
    IdentityPk                                           responder_id_pk_{};
    std::string                                          prologue_{};
    EphemeralPk                                          eph_pk_i_{};
    Secret<crypto_kx_SECRETKEYBYTES>                     eph_sk_i_;
    Secret<crypto_aead_xchacha20poly1305_ietf_KEYBYTES>  tx_key_;
    Secret<crypto_aead_xchacha20poly1305_ietf_KEYBYTES>  rx_key_;
    State                                                state_{State::AwaitingHello2};
};

// ---------------------------------------------------------------------------
// Responder role
// ---------------------------------------------------------------------------

class ResponderHandshake {
public:
    /// Copies @p id (see the file comment): @p id may be moved, reassigned
    /// or destroyed at any time afterwards.
    /// @throws std::invalid_argument if @p id cannot sign for its public key.
    ResponderHandshake(const Ed25519KeyPair& id, const IdentityPk& expected_initiator_id_pk,
                       std::string prologue = "")
        : id_{id.pk, id.sk.clone()}, initiator_id_pk_(expected_initiator_id_pk), prologue_(std::move(prologue)) {
        detail::require_usable_identity(id_);
    }
    /// Takes @p id over without a copy; its secret key is left wiped.
    /// @throws std::invalid_argument if @p id cannot sign for its public key.
    ResponderHandshake(Ed25519KeyPair&& id, const IdentityPk& expected_initiator_id_pk,
                       std::string prologue = "")
        : id_(std::move(id)), initiator_id_pk_(expected_initiator_id_pk), prologue_(std::move(prologue)) {
        detail::require_usable_identity(id_);
    }

    ResponderHandshake(const ResponderHandshake&)            = delete;
    ResponderHandshake& operator=(const ResponderHandshake&) = delete;

    Hello2 process_hello1(const Hello1& h1) {
        if (state_ != State::AwaitingHello1) throw std::logic_error("handshake: unexpected Hello1");
        state_ = State::Failed;  // Until proven otherwise.

        EphemeralPk eph_pk_r{};
        Secret<crypto_kx_SECRETKEYBYTES> eph_sk_r;
        crypto_kx_keypair(eph_pk_r.data(), eph_sk_r.data());

        th_ = compute_transcript_hash(prologue_, initiator_id_pk_, id_.pk, h1.eph_pk_i, eph_pk_r);
        detail::KeySchedule ks;
        detail::derive_keys(eph_sk_r, h1.eph_pk_i, th_, ks);

        Hello2 h2{};
        h2.eph_pk_r = eph_pk_r;
        h2.sig_r    = detail::sign(detail::Role::Responder, th_, id_.sk);
        id_.sk.wipe();  // Signed: the identity's secret is not needed again.
        h2.mac_r    = detail::mac(detail::Role::Responder, th_, ks.mac_r);
        // Held until finalize(); readable only after the initiator is verified.
        tx_key_        = std::move(ks.r2i);
        rx_key_        = std::move(ks.i2r);
        initiator_mac_ = std::move(ks.mac_i);
        state_ = State::AwaitingHello3;
        return h2;
    }

    /// Verify the initiator. Throws on any failure; the object is then unusable.
    void finalize(const Hello3& h3) {
        if (state_ != State::AwaitingHello3) throw std::logic_error("handshake: unexpected Hello3");
        state_ = State::Failed;  // Until proven otherwise.
        if (!detail::verify(detail::Role::Initiator, th_, h3.sig_i, initiator_id_pk_)) {
            throw std::runtime_error("handshake: initiator signature verify failed");
        }
        if (!detail::mac_ok(detail::Role::Initiator, th_, h3.mac_i, initiator_mac_)) {
            throw std::runtime_error("handshake: initiator key confirmation failed");
        }
        initiator_mac_.wipe();
        state_ = State::Complete;
    }

    bool is_complete() const { return state_ == State::Complete; }

    /// Session keys, by reference so the secret is not duplicated; valid
    /// until this object is destroyed. A copy must be spelled out (clone()
    /// or bytes()). Throw std::logic_error until the handshake is complete.
    const SessionKey& tx_key() const { require_complete(); return tx_key_; }
    const SessionKey& rx_key() const { require_complete(); return rx_key_; }

private:
    enum class State { AwaitingHello1, AwaitingHello3, Complete, Failed };

    void require_complete() const {
        if (state_ != State::Complete) throw std::logic_error("handshake: keys requested before completion");
    }

    Ed25519KeyPair                                       id_;  // Own copy; sk wiped once signed.
    IdentityPk                                           initiator_id_pk_{};
    std::string                                          prologue_{};
    Transcript                                           th_{};
    Secret<crypto_aead_xchacha20poly1305_ietf_KEYBYTES>  tx_key_;
    Secret<crypto_aead_xchacha20poly1305_ietf_KEYBYTES>  rx_key_;
    Secret<crypto_auth_KEYBYTES>                         initiator_mac_;
    State                                                state_{State::AwaitingHello1};
};

} // namespace handshake
} // namespace nocturne
