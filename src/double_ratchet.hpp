#pragma once

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <optional>
#include <queue>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>
#include <chrono>
#include <filesystem>
#include <stdexcept>
#include <sodium.h>

// OS file calls for RatchetSessionManager::inspect_session_file(), which reads
// session files as file_io.cpp reads key files: never through stdio.
#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <windows.h>
#else
#  include <fcntl.h>
#  include <sys/stat.h>
#  include <sys/types.h>
#  include <unistd.h>
#endif

#include "core/secret.hpp"

namespace nocturne {

/**
 * Double Ratchet (Signal specification, revision 4 — "The Double Ratchet
 * Algorithm", Perrin & Marlinspike), wire/KDF profile "NocturneDR-v2".
 *
 * Primitives (all libsodium):
 *   - DH        : X25519 (crypto_scalarmult; low-order outputs rejected)
 *   - KDF_RK    : keyed BLAKE2b-512, key = RK, input = label || DH output,
 *                 output split into (RK', CK)
 *   - KDF_CK    : keyed BLAKE2b-256, key = CK, input = 0x01||label (MK) and
 *                 0x02||label (CK')
 *   - AEAD      : XChaCha20-Poly1305-IETF with a fresh random 192-bit nonce
 *                 per message. Every message key is used exactly once; the
 *                 random nonce additionally keeps a key/nonce pair unique if
 *                 persisted state is ever rolled back (crash, backup, VM
 *                 snapshot).
 *   - AD        : "NocturneDR-v2" || u32le(|ad|) || ad || dh_pub || u32le(pn)
 *                 || u32le(n). The caller's `ad` should bind the session
 *                 (e.g. both identity keys + handshake transcript hash).
 *
 * Security properties enforced by this implementation:
 *   - Distinct sending/receiving chains per direction (no key/nonce reuse
 *     across directions).
 *   - Out-of-order delivery via skipped message keys indexed by
 *     (ratchet public key, message number); bounded by MAX_SKIP per step and
 *     MAX_SKIPPED_KEYS in total (oldest evicted first).
 *   - Transactional decryption: all state changes (DH ratchet, chain
 *     advancement, skipped-key storage) are computed on a copy and committed
 *     only after the AEAD tag verifies. A forged or corrupted message leaves
 *     the session state byte-for-byte unchanged.
 *   - Replay rejection: a used message key is deleted; a message number
 *     below the current receive counter that is not in the skipped store is
 *     rejected.
 *   - All secret material is wiped (sodium_memzero) when it goes out of
 *     scope, including every transient copy.
 *   - Session objects are move-only: a copy would fork the session (two
 *     states encrypting with the same message keys). Moves never throw, so
 *     std::vector moves sessions on reallocation instead of copying them,
 *     and a moved-from session is wiped and uninitialized.
 *
 * Roles: the initiator must know the responder's ratchet public key (e.g.
 * from the authenticated handshake). The responder cannot send until it has
 * received the initiator's first message.
 *
 * Status: used only by tests and the dr-demo command. Nothing in this
 * repository keys it from the authenticated handshake (dr-demo uses an
 * unauthenticated crypto_kx exchange), there are no conformance vectors, and
 * the code has not been reviewed. The algorithm is designed for forward
 * secrecy and post-compromise security; here they are design goals for the
 * Phase 3 authenticated session, not established properties.
 *
 * Persistence: EXPERIMENTAL, and disabled (fail closed) until sealed
 * storage lands (NKX-AUD-010). RatchetSessionManager keeps sessions in
 * memory only: it refuses a storage path, writes nothing to disk, and
 * refuses the plaintext session files of earlier versions (see its class
 * comment). serialize_state() still exports a session's state, but
 * persisting it yourself is unsupported and EXPERIMENTAL:
 * deserialize_state() authenticates nothing (no AEAD, no session id, no
 * identity, no generation) and accepts any well-formed blob, so a stored
 * state that is replaced, swapped with another session's or rolled back to
 * an older copy is restored as it is.
 *
 * Thread safety: a DoubleRatchet instance is NOT thread-safe; serialize
 * access externally (RatchetSessionManager does so).
 */

namespace dr {

inline constexpr std::size_t KEY_BYTES = 32;
inline constexpr std::size_t PUB_BYTES = 32;

static_assert(crypto_scalarmult_BYTES == KEY_BYTES, "X25519 output must be 32 bytes");
static_assert(crypto_scalarmult_SCALARBYTES == KEY_BYTES, "X25519 scalar must be 32 bytes");
static_assert(crypto_kx_PUBLICKEYBYTES == PUB_BYTES, "X25519 public key must be 32 bytes");
static_assert(crypto_kx_SECRETKEYBYTES == KEY_BYTES, "X25519 secret key must be 32 bytes");
static_assert(crypto_kx_SESSIONKEYBYTES == KEY_BYTES, "session key must be 32 bytes");
static_assert(crypto_aead_xchacha20poly1305_ietf_KEYBYTES == KEY_BYTES, "AEAD key must be 32 bytes");

/// Maximum number of message keys skipped in a single chain step.
inline constexpr std::uint32_t MAX_SKIP = 1000;
/// Maximum number of skipped message keys retained across all chains.
inline constexpr std::size_t MAX_SKIPPED_KEYS = 1000;

using Key = std::array<std::uint8_t, KEY_BYTES>;
using Pub = std::array<std::uint8_t, PUB_BYTES>;

inline constexpr char kAdLabel[] = "NocturneDR-v2";
inline constexpr char kRkLabel[] = "NocturneDR-v2-RK";
inline constexpr char kMkLabel[] = "NocturneDR-v2-MK";
inline constexpr char kCkLabel[] = "NocturneDR-v2-CK";
inline constexpr char kSkLabel[] = "NocturneDR-v2-SK";
inline constexpr char kStateMagic[4] = {'N', 'D', 'R', '2'};

inline void put_u32le(std::vector<std::uint8_t>& out, std::uint32_t v) {
    out.push_back(static_cast<std::uint8_t>(v & 0xFFu));
    out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>((v >> 24) & 0xFFu));
}

inline std::uint32_t get_u32le(const std::uint8_t* p) noexcept {
    return static_cast<std::uint32_t>(p[0])
         | (static_cast<std::uint32_t>(p[1]) << 8)
         | (static_cast<std::uint32_t>(p[2]) << 16)
         | (static_cast<std::uint32_t>(p[3]) << 24);
}

/// Wipes a fixed-size key on every exit path (normal return or exception).
struct KeyWiper {
    Key& k;
    explicit KeyWiper(Key& key) noexcept : k(key) {}
    ~KeyWiper() { sodium_memzero(k.data(), k.size()); }
    KeyWiper(const KeyWiper&) = delete;
    KeyWiper& operator=(const KeyWiper&) = delete;
};

/// Swaps one member for RatchetState's moves. Those are noexcept by
/// declaration: they default-construct every member and then swap it, so a
/// member type whose default constructor or swap could throw would make them
/// call std::terminate rather than fail the build. Each swapped member is
/// therefore checked here (NKX-AUD-030-R8).
template <typename T>
void swap_member(T& a, T& b) noexcept {
    static_assert(std::is_nothrow_default_constructible_v<T> && std::is_nothrow_swappable_v<T>,
                  "a RatchetState member must default-construct and swap without throwing");
    using std::swap;
    swap(a, b);
}

/// X25519 with libsodium's all-zero (low-order point) rejection.
inline void x25519(Key& out, const Secret<KEY_BYTES>& sk, const Pub& pk) {
    if (crypto_scalarmult(out.data(), sk.data(), pk.data()) != 0) {
        sodium_memzero(out.data(), out.size());
        throw std::runtime_error("DR: X25519 rejected peer public key");
    }
}

/// KDF_RK: (RK', CK) = BLAKE2b-512(key = RK, label || dh_out).
/// Safe when @p rk_out aliases @p rk.
inline void kdf_rk(const Key& rk, const Key& dh_out, Key& rk_out, Key& ck_out) {
    std::array<std::uint8_t, 2 * KEY_BYTES> okm{};
    crypto_generichash_state st;
    int rc = crypto_generichash_init(&st, rk.data(), rk.size(), okm.size());
    rc |= crypto_generichash_update(&st, reinterpret_cast<const unsigned char*>(kRkLabel),
                                    sizeof(kRkLabel) - 1);
    rc |= crypto_generichash_update(&st, dh_out.data(), dh_out.size());
    rc |= crypto_generichash_final(&st, okm.data(), okm.size());
    sodium_memzero(&st, sizeof(st));
    if (rc != 0) {
        sodium_memzero(okm.data(), okm.size());
        throw std::runtime_error("DR: KDF_RK failed");
    }
    std::memcpy(rk_out.data(), okm.data(), KEY_BYTES);
    std::memcpy(ck_out.data(), okm.data() + KEY_BYTES, KEY_BYTES);
    sodium_memzero(okm.data(), okm.size());
}

/// KDF_CK: MK = BLAKE2b(key = CK, 0x01 || label), CK' = BLAKE2b(key = CK, 0x02 || label).
/// Safe when @p ck_out aliases @p ck.
inline void kdf_ck(const Key& ck, Key& ck_out, Key& mk_out) {
    std::array<std::uint8_t, 1 + sizeof(kMkLabel) - 1> in_mk{};
    std::array<std::uint8_t, 1 + sizeof(kCkLabel) - 1> in_ck{};
    in_mk[0] = 0x01;
    in_ck[0] = 0x02;
    std::memcpy(in_mk.data() + 1, kMkLabel, sizeof(kMkLabel) - 1);
    std::memcpy(in_ck.data() + 1, kCkLabel, sizeof(kCkLabel) - 1);
    Key mk{};
    Key next{};
    int rc = crypto_generichash(mk.data(), mk.size(), in_mk.data(), in_mk.size(),
                                ck.data(), ck.size());
    rc |= crypto_generichash(next.data(), next.size(), in_ck.data(), in_ck.size(),
                             ck.data(), ck.size());
    if (rc != 0) {
        sodium_memzero(mk.data(), mk.size());
        sodium_memzero(next.data(), next.size());
        throw std::runtime_error("DR: KDF_CK failed");
    }
    mk_out = mk;
    ck_out = next;
    sodium_memzero(mk.data(), mk.size());
    sodium_memzero(next.data(), next.size());
}

/// Associated data bound into every message's AEAD tag.
inline std::vector<std::uint8_t> build_ad(const std::vector<std::uint8_t>& ad,
                                          const Pub& dh_pub,
                                          std::uint32_t pn,
                                          std::uint32_t n) {
    if (ad.size() > UINT32_MAX) throw std::runtime_error("DR: associated data too large");
    std::vector<std::uint8_t> out;
    out.reserve(sizeof(kAdLabel) - 1 + 4 + ad.size() + PUB_BYTES + 8);
    out.insert(out.end(), kAdLabel, kAdLabel + sizeof(kAdLabel) - 1);
    put_u32le(out, static_cast<std::uint32_t>(ad.size()));
    out.insert(out.end(), ad.begin(), ad.end());
    out.insert(out.end(), dh_pub.begin(), dh_pub.end());
    put_u32le(out, pn);
    put_u32le(out, n);
    return out;
}

} // namespace dr

/// A stored message key for a message that has not arrived yet. Move-only:
/// the key is a Secret, wiped on destruction and when moved from.
struct SkippedMessageKey {
    dr::Pub dh_public_key{};
    std::uint32_t message_number{0};
    Secret<dr::KEY_BYTES> message_key;

    SkippedMessageKey() = default;
    SkippedMessageKey(const dr::Pub& dh, std::uint32_t n, const dr::Key& mk) noexcept
        : dh_public_key(dh), message_number(n), message_key(mk) {}

    /// The deliberate copy (RatchetState::clone).
    [[nodiscard]] SkippedMessageKey clone() const noexcept {
        return SkippedMessageKey(dh_public_key, message_number, message_key.bytes());
    }
};
static_assert(!std::is_copy_constructible_v<SkippedMessageKey>);
static_assert(std::is_nothrow_move_constructible_v<SkippedMessageKey>);
static_assert(std::is_nothrow_move_assignable_v<SkippedMessageKey>);

/// Complete Double Ratchet session state. Secrets are wiped on destruction.
///
/// Move-only: a copy would fork the session. clone() is the deliberate deep
/// copy (decrypt_message works on one). A move leaves the source exactly
/// like a default-constructed state: no key bytes, no skipped keys, not
/// initialized, so a moved-from session can never encrypt under a zeroed,
/// publicly derivable chain key.
struct RatchetState {
    // DHs — our current ratchet key pair. The private key is a Secret, so a
    // key pair's secret is moved in (and wiped at its source), never copied.
    Secret<dr::KEY_BYTES> dh_private_key;
    dr::Pub dh_public_key{};
    // DHr — peer's current ratchet public key
    std::optional<dr::Pub> dh_remote_public_key;

    dr::Key root_key{};
    dr::Key send_chain_key{};
    dr::Key recv_chain_key{};
    bool has_send_chain{false};
    bool has_recv_chain{false};

    std::uint32_t send_message_count{0};  // Ns
    std::uint32_t recv_message_count{0};  // Nr
    std::uint32_t prev_send_count{0};     // PN

    // Oldest first; bounded by dr::MAX_SKIPPED_KEYS. A std::vector, not a
    // std::deque: its move constructor is noexcept on every standard library.
    std::vector<SkippedMessageKey> skipped_message_keys;

    bool is_initialized{false};

    RatchetState() = default;
    RatchetState(const RatchetState&) = delete;
    RatchetState& operator=(const RatchetState&) = delete;
    RatchetState(RatchetState&& other) noexcept { swap_with(other); }
    RatchetState& operator=(RatchetState&& other) noexcept {
        RatchetState taken{std::move(other)};
        swap_with(taken);  // `taken` now holds our old state and wipes it on scope exit.
        return *this;
    }
    ~RatchetState() { wipe(); }

    /// Deep copy, secrets included.
    [[nodiscard]] RatchetState clone() const;

    void wipe() noexcept {
        dh_private_key.wipe();
        sodium_memzero(root_key.data(), root_key.size());
        sodium_memzero(send_chain_key.data(), send_chain_key.size());
        sodium_memzero(recv_chain_key.data(), recv_chain_key.size());
        skipped_message_keys.clear();  // element destructors wipe each key
    }

private:
    /// Exchanges every member. Keep in sync with the member list and clone().
    void swap_with(RatchetState& other) noexcept;
};
static_assert(!std::is_copy_constructible_v<RatchetState>);
static_assert(std::is_nothrow_move_constructible_v<RatchetState>);
static_assert(std::is_nothrow_move_assignable_v<RatchetState>);

struct RatchetMessage {
    std::array<uint8_t, crypto_kx_PUBLICKEYBYTES> dh_public_key{};
    uint32_t prev_chain_count{0};
    uint32_t message_count{0};
    std::vector<uint8_t> ciphertext;
    std::array<uint8_t, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES> nonce{};
};

/// X25519 ratchet key pair. Move-only: the secret is a Secret, wiped on
/// destruction and when moved from.
struct RatchetKeyPair {
    dr::Pub pk{};
    Secret<dr::KEY_BYTES> sk;
};
static_assert(!std::is_copy_constructible_v<RatchetKeyPair>);
static_assert(std::is_nothrow_move_constructible_v<RatchetKeyPair>);
static_assert(std::is_nothrow_move_assignable_v<RatchetKeyPair>);

class DoubleRatchet {
public:
    using SharedSecret = std::array<uint8_t, crypto_kx_SESSIONKEYBYTES>;

    /// Generate a fresh X25519 ratchet key pair (e.g. the responder's
    /// initial ratchet key, whose public half is sent in the handshake).
    static RatchetKeyPair generate_keypair();

    /// Initiator ("Alice"): knows the responder's ratchet public key.
    static DoubleRatchet initiator(const SharedSecret& shared_secret,
                                   const dr::Pub& remote_ratchet_public_key);

    /// Responder ("Bob"): takes over the ratchet key pair the initiator
    /// targets. The key pair is consumed: pass it with std::move; its secret
    /// key moves into the session and the caller's copy is wiped at the
    /// call, also when this throws. Starting several sessions from one key
    /// pair (a reused prekey) takes a deliberate copy per session:
    /// `responder(ss, RatchetKeyPair{kp.pk, kp.sk.clone()})`.
    /// Cannot send until the first message from the initiator is decrypted.
    static DoubleRatchet responder(const SharedSecret& shared_secret,
                                   RatchetKeyPair own_ratchet_keypair);

    /// Restore from a previously exported state (for persistence). Takes
    /// the state over; @p state is left wiped.
    explicit DoubleRatchet(RatchetState&& state) noexcept;

    // Move-only (see RatchetState). A moved-from session is uninitialized.
    // The moves are defaulted without `noexcept`, so their exception
    // specification is deduced from the members and the static_asserts
    // below fail the build if a member's move can throw. A defaulted move
    // declared noexcept keeps that specification regardless (P1286R2), and
    // would call std::terminate instead (NKX-AUD-030-R8).
    DoubleRatchet(const DoubleRatchet&) = delete;
    DoubleRatchet& operator=(const DoubleRatchet&) = delete;
    DoubleRatchet(DoubleRatchet&&) = default;
    DoubleRatchet& operator=(DoubleRatchet&&) = default;
    ~DoubleRatchet() = default;  // RatchetState wipes itself

    /// Encrypt; @p associated_data must match on the receiving side.
    /// Throws std::runtime_error on failure; state is unchanged on failure.
    RatchetMessage encrypt_message(const std::vector<uint8_t>& plaintext,
                                   const std::vector<uint8_t>& associated_data = {});

    /// Decrypt; throws std::runtime_error on any failure (forgery, replay,
    /// too many skipped messages, malformed input). State is unchanged on
    /// failure.
    std::vector<uint8_t> decrypt_message(const RatchetMessage& message,
                                         const std::vector<uint8_t>& associated_data = {});

    // State management
    /// The live state, by reference: no copy of the secrets. The reference
    /// aliases this session's state, so what it shows changes with every
    /// operation on the session (encrypt, decrypt, set_state, reset, being
    /// moved from); it stays valid for the session's lifetime.
    /// state().clone() makes a snapshot. Until 9d920f7 the accessor was
    /// get_state() and returned a snapshot; the new name makes a stale
    /// `const auto& s = dr.get_state();` fail to compile instead of
    /// silently becoming an alias (NKX-AUD-030-R6).
    const RatchetState& state() const noexcept;
    /// Replace the state; @p state is left wiped.
    void set_state(RatchetState&& state) noexcept;

    /// Our current ratchet public key (DHs).
    std::array<uint8_t, crypto_kx_PUBLICKEYBYTES> get_public_key() const;

    bool is_initialized() const;
    /// Wipe all key material and return to the uninitialized state.
    void reset();

    size_t get_skipped_message_count() const;
    void clear_skipped_messages();

    /// Versioned ("NDR2"), little-endian state blob. Contains secrets:
    /// the caller must protect it at rest and wipe it after use. Persisting
    /// sessions through it is unsupported and EXPERIMENTAL (NKX-AUD-010):
    /// see deserialize_state().
    std::vector<uint8_t> serialize_state() const;
    /// Strict parser; returns nullopt on any malformed or inconsistent input.
    /// It authenticates nothing: no AEAD, no session id, no identity, no
    /// generation. Any well-formed blob is accepted, so a stored state that
    /// was replaced, swapped with another session's or rolled back to an
    /// older copy is restored as it is.
    static std::optional<DoubleRatchet> deserialize_state(const std::vector<uint8_t>& data);

private:
    DoubleRatchet() = default;

    RatchetState state_;

    static void dh_ratchet(RatchetState& s, const dr::Pub& remote_pub);
    static void skip_message_keys(RatchetState& s, std::uint32_t until);
    static std::vector<uint8_t> aead_open(const dr::Key& mk,
                                          const RatchetMessage& message,
                                          const std::vector<uint8_t>& associated_data);
};
static_assert(!std::is_copy_constructible_v<DoubleRatchet>);
static_assert(std::is_nothrow_move_constructible_v<DoubleRatchet>);
static_assert(std::is_nothrow_move_assignable_v<DoubleRatchet>);

// ===== RatchetState inline implementation =====

inline RatchetState RatchetState::clone() const {
    RatchetState c;
    c.dh_private_key = dh_private_key.clone();
    c.dh_public_key = dh_public_key;
    c.dh_remote_public_key = dh_remote_public_key;
    c.root_key = root_key;
    c.send_chain_key = send_chain_key;
    c.recv_chain_key = recv_chain_key;
    c.has_send_chain = has_send_chain;
    c.has_recv_chain = has_recv_chain;
    c.send_message_count = send_message_count;
    c.recv_message_count = recv_message_count;
    c.prev_send_count = prev_send_count;
    c.skipped_message_keys.reserve(skipped_message_keys.size());
    for (const auto& k : skipped_message_keys) {
        c.skipped_message_keys.push_back(k.clone());
    }
    c.is_initialized = is_initialized;
    return c;
}

inline void RatchetState::swap_with(RatchetState& other) noexcept {
    dr::swap_member(dh_private_key, other.dh_private_key);
    dr::swap_member(dh_public_key, other.dh_public_key);
    dr::swap_member(dh_remote_public_key, other.dh_remote_public_key);
    dr::swap_member(root_key, other.root_key);
    dr::swap_member(send_chain_key, other.send_chain_key);
    dr::swap_member(recv_chain_key, other.recv_chain_key);
    dr::swap_member(has_send_chain, other.has_send_chain);
    dr::swap_member(has_recv_chain, other.has_recv_chain);
    dr::swap_member(send_message_count, other.send_message_count);
    dr::swap_member(recv_message_count, other.recv_message_count);
    dr::swap_member(prev_send_count, other.prev_send_count);
    dr::swap_member(skipped_message_keys, other.skipped_message_keys);
    dr::swap_member(is_initialized, other.is_initialized);
}

// ===== DoubleRatchet inline implementation =====

inline RatchetKeyPair DoubleRatchet::generate_keypair() {
    RatchetKeyPair kp;
    if (crypto_kx_keypair(kp.pk.data(), kp.sk.data()) != 0) {
        throw std::runtime_error("DR: key pair generation failed");
    }
    return kp;
}

inline DoubleRatchet DoubleRatchet::initiator(const SharedSecret& shared_secret,
                                              const dr::Pub& remote_ratchet_public_key) {
    DoubleRatchet r;
    RatchetState& s = r.state_;
    dr::Key sk_root{};
    dr::KeyWiper wipe_root(sk_root);
    if (crypto_generichash(sk_root.data(), sk_root.size(),
                           shared_secret.data(), shared_secret.size(),
                           reinterpret_cast<const unsigned char*>(dr::kSkLabel),
                           sizeof(dr::kSkLabel) - 1) != 0) {
        throw std::runtime_error("DR: initial KDF failed");
    }
    auto kp = generate_keypair();
    s.dh_private_key = std::move(kp.sk);
    s.dh_public_key = kp.pk;
    s.dh_remote_public_key = remote_ratchet_public_key;

    dr::Key dh_out{};
    dr::KeyWiper wipe_dh(dh_out);
    dr::x25519(dh_out, s.dh_private_key, remote_ratchet_public_key);
    dr::kdf_rk(sk_root, dh_out, s.root_key, s.send_chain_key);
    s.has_send_chain = true;
    s.has_recv_chain = false;
    s.is_initialized = true;
    return r;
}

inline DoubleRatchet DoubleRatchet::responder(const SharedSecret& shared_secret,
                                              RatchetKeyPair own_ratchet_keypair) {
    // By value: the caller's key pair was moved into the parameter, which
    // wipes its secret key on every exit path, including the throws below.
    dr::Pub derived{};
    if (crypto_scalarmult_base(derived.data(), own_ratchet_keypair.sk.data()) != 0 ||
        sodium_memcmp(derived.data(), own_ratchet_keypair.pk.data(), derived.size()) != 0) {
        throw std::runtime_error("DR: responder key pair is inconsistent");
    }
    DoubleRatchet r;
    RatchetState& s = r.state_;
    if (crypto_generichash(s.root_key.data(), s.root_key.size(),
                           shared_secret.data(), shared_secret.size(),
                           reinterpret_cast<const unsigned char*>(dr::kSkLabel),
                           sizeof(dr::kSkLabel) - 1) != 0) {
        throw std::runtime_error("DR: initial KDF failed");
    }
    s.dh_private_key = std::move(own_ratchet_keypair.sk);
    s.dh_public_key = own_ratchet_keypair.pk;
    s.has_send_chain = false;
    s.has_recv_chain = false;
    s.is_initialized = true;
    return r;
}

inline DoubleRatchet::DoubleRatchet(RatchetState&& state) noexcept : state_(std::move(state)) {}

inline std::array<uint8_t, crypto_kx_PUBLICKEYBYTES> DoubleRatchet::get_public_key() const {
    return state_.dh_public_key;
}

inline bool DoubleRatchet::is_initialized() const {
    return state_.is_initialized;
}

inline void DoubleRatchet::reset() {
    state_.wipe();
    state_ = RatchetState{};
}

inline const RatchetState& DoubleRatchet::state() const noexcept {
    return state_;
}

inline void DoubleRatchet::set_state(RatchetState&& state) noexcept {
    state_ = std::move(state);
}

inline size_t DoubleRatchet::get_skipped_message_count() const {
    return state_.skipped_message_keys.size();
}

inline void DoubleRatchet::clear_skipped_messages() {
    state_.skipped_message_keys.clear();
}

inline void DoubleRatchet::dh_ratchet(RatchetState& s, const dr::Pub& remote_pub) {
    s.prev_send_count = s.send_message_count;
    s.send_message_count = 0;
    s.recv_message_count = 0;
    s.dh_remote_public_key = remote_pub;

    dr::Key dh_out{};
    dr::KeyWiper wipe_dh(dh_out);
    dr::x25519(dh_out, s.dh_private_key, remote_pub);
    dr::kdf_rk(s.root_key, dh_out, s.root_key, s.recv_chain_key);
    s.has_recv_chain = true;

    auto kp = generate_keypair();
    s.dh_private_key = std::move(kp.sk);
    s.dh_public_key = kp.pk;

    dr::x25519(dh_out, s.dh_private_key, remote_pub);
    dr::kdf_rk(s.root_key, dh_out, s.root_key, s.send_chain_key);
    s.has_send_chain = true;
}

inline void DoubleRatchet::skip_message_keys(RatchetState& s, std::uint32_t until) {
    if (until <= s.recv_message_count) return;
    if (static_cast<std::uint64_t>(until) - s.recv_message_count > dr::MAX_SKIP) {
        throw std::runtime_error("DR: too many skipped messages");
    }
    if (!s.has_recv_chain) {
        // No receiving chain yet: there is nothing that could have been sent
        // on it, so a non-zero skip request is bogus.
        throw std::runtime_error("DR: skip requested without a receiving chain");
    }
    const dr::Pub remote = s.dh_remote_public_key.value();
    auto& store = s.skipped_message_keys;
    // Evict the oldest keys in one erase rather than one front erase per new
    // key (each would shift the whole vector). Same result as evicting the
    // oldest key before every insertion.
    const auto incoming = static_cast<std::size_t>(until - s.recv_message_count);
    if (store.size() + incoming > dr::MAX_SKIPPED_KEYS) {
        const std::size_t excess = store.size() + incoming - dr::MAX_SKIPPED_KEYS;
        const std::size_t evict = excess < store.size() ? excess : store.size();
        store.erase(store.begin(), store.begin() + static_cast<std::ptrdiff_t>(evict));
    }
    dr::Key mk{};
    dr::KeyWiper wipe_mk(mk);
    while (s.recv_message_count < until) {
        dr::kdf_ck(s.recv_chain_key, s.recv_chain_key, mk);
        if (store.size() >= dr::MAX_SKIPPED_KEYS) {  // Only if MAX_SKIP > MAX_SKIPPED_KEYS.
            store.erase(store.begin());
        }
        store.emplace_back(remote, s.recv_message_count, mk);
        ++s.recv_message_count;
    }
}

inline std::vector<uint8_t> DoubleRatchet::aead_open(const dr::Key& mk,
                                                     const RatchetMessage& message,
                                                     const std::vector<uint8_t>& associated_data) {
    constexpr std::size_t ABYTES = crypto_aead_xchacha20poly1305_ietf_ABYTES;
    if (message.ciphertext.size() < ABYTES) {
        throw std::runtime_error("DR: ciphertext too short");
    }
    const auto ad = dr::build_ad(associated_data, message.dh_public_key,
                                 message.prev_chain_count, message.message_count);
    const std::size_t pt_cap = message.ciphertext.size() - ABYTES;
    std::vector<uint8_t> pt(pt_cap == 0 ? 1 : pt_cap);
    unsigned long long pt_len = 0;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
            pt.data(), &pt_len, nullptr,
            message.ciphertext.data(), message.ciphertext.size(),
            ad.data(), ad.size(),
            message.nonce.data(), mk.data()) != 0) {
        sodium_memzero(pt.data(), pt.size());
        throw std::runtime_error("DR: message authentication failed");
    }
    pt.resize(static_cast<std::size_t>(pt_len));
    return pt;
}

inline RatchetMessage DoubleRatchet::encrypt_message(const std::vector<uint8_t>& plaintext,
                                                     const std::vector<uint8_t>& associated_data) {
    if (!state_.is_initialized) throw std::runtime_error("DR: not initialized");
    if (!state_.has_send_chain) {
        throw std::runtime_error("DR: no sending chain (responder must receive first)");
    }
    if (state_.send_message_count == UINT32_MAX) {
        throw std::runtime_error("DR: send counter exhausted");
    }
    if (plaintext.size() > SIZE_MAX - crypto_aead_xchacha20poly1305_ietf_ABYTES) {
        throw std::runtime_error("DR: plaintext too large");
    }

    dr::Key next_ck{};
    dr::Key mk{};
    dr::KeyWiper wipe_next(next_ck);
    dr::KeyWiper wipe_mk(mk);
    dr::kdf_ck(state_.send_chain_key, next_ck, mk);

    RatchetMessage m{};
    m.dh_public_key = state_.dh_public_key;
    m.prev_chain_count = state_.prev_send_count;
    m.message_count = state_.send_message_count;
    randombytes_buf(m.nonce.data(), m.nonce.size());

    const auto ad = dr::build_ad(associated_data, m.dh_public_key,
                                 m.prev_chain_count, m.message_count);
    static const std::uint8_t kEmpty = 0;
    const std::uint8_t* pt_ptr = plaintext.empty() ? &kEmpty : plaintext.data();

    m.ciphertext.resize(plaintext.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES);
    unsigned long long ct_len = 0;
    const int rc = crypto_aead_xchacha20poly1305_ietf_encrypt(
        m.ciphertext.data(), &ct_len,
        pt_ptr, plaintext.size(),
        ad.data(), ad.size(),
        nullptr,
        m.nonce.data(), mk.data());
    if (rc != 0) {
        throw std::runtime_error("DR: AEAD encryption failed");
    }
    m.ciphertext.resize(static_cast<std::size_t>(ct_len));

    // Commit only after successful encryption.
    state_.send_chain_key = next_ck;
    ++state_.send_message_count;
    return m;
}

inline std::vector<uint8_t> DoubleRatchet::decrypt_message(const RatchetMessage& message,
                                                           const std::vector<uint8_t>& associated_data) {
    if (!state_.is_initialized) throw std::runtime_error("DR: not initialized");
    if (message.ciphertext.size() < crypto_aead_xchacha20poly1305_ietf_ABYTES) {
        throw std::runtime_error("DR: ciphertext too short");
    }
    // The sender never emits n == UINT32_MAX (its counter is exhausted
    // first). prev_chain_count CAN legitimately be UINT32_MAX (a chain that
    // ran to exhaustion before a DH ratchet); skip_message_keys handles it
    // without overflow and MAX_SKIP still bounds the work.
    if (message.message_count == UINT32_MAX) {
        throw std::runtime_error("DR: message counter out of range");
    }

    // 1. A key skipped earlier? Delete it only after successful decryption.
    for (auto it = state_.skipped_message_keys.begin();
         it != state_.skipped_message_keys.end(); ++it) {
        if (it->message_number == message.message_count &&
            it->dh_public_key == message.dh_public_key) {
            auto pt = aead_open(it->message_key.bytes(), message, associated_data);
            state_.skipped_message_keys.erase(it);
            return pt;
        }
    }

    // 2. Work on a copy; commit only once the AEAD tag verifies.
    RatchetState s = state_.clone();
    if (!s.dh_remote_public_key.has_value() || *s.dh_remote_public_key != message.dh_public_key) {
        if (s.has_recv_chain) {
            skip_message_keys(s, message.prev_chain_count);
        }
        dh_ratchet(s, message.dh_public_key);
    }
    if (message.message_count < s.recv_message_count) {
        throw std::runtime_error("DR: duplicate or expired message");
    }
    skip_message_keys(s, message.message_count);
    if (!s.has_recv_chain) {
        // Only reachable when the header repeats the responder's initial
        // ratchet key to an initiator that has not received anything yet.
        throw std::runtime_error("DR: no receiving chain for this ratchet key");
    }

    dr::Key mk{};
    dr::KeyWiper wipe_mk(mk);
    dr::kdf_ck(s.recv_chain_key, s.recv_chain_key, mk);
    ++s.recv_message_count;

    // Throws on failure: `s` is then discarded (and wiped), state_ untouched.
    std::vector<uint8_t> pt = aead_open(mk, message, associated_data);

    state_ = std::move(s);
    return pt;
}

inline std::vector<uint8_t> DoubleRatchet::serialize_state() const {
    // Layout (all integers little-endian):
    //   "NDR2" | u8 flags (b0 initialized, b1 has_remote, b2 has_send, b3 has_recv)
    //   | DHs.sk 32 | DHs.pk 32 | DHr 32 (zero if absent) | RK 32 | CKs 32 | CKr 32
    //   | Ns u32 | Nr u32 | PN u32 | u32 skipped_count
    //   | skipped_count x (dh 32 | n u32 | mk 32)
    const auto& s = state_;
    std::vector<uint8_t> out;
    out.reserve(4 + 1 + 6 * 32 + 16 + s.skipped_message_keys.size() * (32 + 4 + 32));
    out.insert(out.end(), dr::kStateMagic, dr::kStateMagic + 4);
    std::uint8_t flags = 0;
    if (s.is_initialized) flags |= 0x01;
    if (s.dh_remote_public_key.has_value()) flags |= 0x02;
    if (s.has_send_chain) flags |= 0x04;
    if (s.has_recv_chain) flags |= 0x08;
    out.push_back(flags);
    out.insert(out.end(), s.dh_private_key.begin(), s.dh_private_key.end());
    out.insert(out.end(), s.dh_public_key.begin(), s.dh_public_key.end());
    if (s.dh_remote_public_key.has_value()) {
        out.insert(out.end(), s.dh_remote_public_key->begin(), s.dh_remote_public_key->end());
    } else {
        out.insert(out.end(), dr::PUB_BYTES, std::uint8_t{0});
    }
    out.insert(out.end(), s.root_key.begin(), s.root_key.end());
    out.insert(out.end(), s.send_chain_key.begin(), s.send_chain_key.end());
    out.insert(out.end(), s.recv_chain_key.begin(), s.recv_chain_key.end());
    dr::put_u32le(out, s.send_message_count);
    dr::put_u32le(out, s.recv_message_count);
    dr::put_u32le(out, s.prev_send_count);
    dr::put_u32le(out, static_cast<std::uint32_t>(s.skipped_message_keys.size()));
    for (const auto& e : s.skipped_message_keys) {
        out.insert(out.end(), e.dh_public_key.begin(), e.dh_public_key.end());
        dr::put_u32le(out, e.message_number);
        out.insert(out.end(), e.message_key.begin(), e.message_key.end());
    }
    return out;
}

inline std::optional<DoubleRatchet> DoubleRatchet::deserialize_state(const std::vector<uint8_t>& data) {
    constexpr std::size_t FIXED = 4 + 1 + 6 * 32 + 4 * 4;
    constexpr std::size_t ENTRY = 32 + 4 + 32;
    try {
        if (data.size() < FIXED) return std::nullopt;
        if (std::memcmp(data.data(), dr::kStateMagic, 4) != 0) return std::nullopt;
        const std::uint8_t* p = data.data() + 4;
        const std::uint8_t flags = *p++;
        if ((flags & ~0x0Fu) != 0) return std::nullopt;
        const bool initialized = (flags & 0x01) != 0;
        const bool has_remote = (flags & 0x02) != 0;
        const bool has_send = (flags & 0x04) != 0;
        const bool has_recv = (flags & 0x08) != 0;
        if (!initialized) return std::nullopt;
        // Reachable combinations: responder-initial (0,0,0),
        // initiator-initial (1,1,0), after first DH ratchet (1,1,1).
        const bool valid_combo = (!has_remote && !has_send && !has_recv) ||
                                 (has_remote && has_send && !has_recv) ||
                                 (has_remote && has_send && has_recv);
        if (!valid_combo) return std::nullopt;

        RatchetState st{};
        auto take = [&p](auto& arr) { std::memcpy(arr.data(), p, arr.size()); p += arr.size(); };
        take(st.dh_private_key);
        take(st.dh_public_key);
        dr::Pub remote{};
        take(remote);
        take(st.root_key);
        take(st.send_chain_key);
        take(st.recv_chain_key);
        st.send_message_count = dr::get_u32le(p); p += 4;
        st.recv_message_count = dr::get_u32le(p); p += 4;
        st.prev_send_count = dr::get_u32le(p); p += 4;
        const std::uint32_t count = dr::get_u32le(p); p += 4;
        if (count > dr::MAX_SKIPPED_KEYS) return std::nullopt;
        if (data.size() != FIXED + static_cast<std::size_t>(count) * ENTRY) return std::nullopt;

        if (has_remote) st.dh_remote_public_key = remote;
        st.has_send_chain = has_send;
        st.has_recv_chain = has_recv;
        st.is_initialized = true;

        // DHs.pk must match DHs.sk.
        dr::Pub derived{};
        if (crypto_scalarmult_base(derived.data(), st.dh_private_key.data()) != 0 ||
            sodium_memcmp(derived.data(), st.dh_public_key.data(), derived.size()) != 0) {
            return std::nullopt;
        }
        st.skipped_message_keys.reserve(count);
        for (std::uint32_t i = 0; i < count; ++i) {
            SkippedMessageKey e;
            take(e.dh_public_key);
            e.message_number = dr::get_u32le(p); p += 4;
            take(e.message_key);
            st.skipped_message_keys.push_back(std::move(e));
        }
        return DoubleRatchet(std::move(st));
    } catch (...) {
        return std::nullopt;
    }
}

/// Why RatchetSessionManager::inspect_session_file() says a session file
/// cannot be loaded. Session persistence is disabled until sealed storage
/// lands (NKX-AUD-010), so no outcome restores a session. The loader it
/// replaced returned the same nullopt for a missing, a foreign and a
/// corrupt file.
enum class SessionFileStatus : std::uint8_t {
    /// Nothing exists at the path.
    Missing,
    /// Something exists but could not be opened or read: permissions, a
    /// sharing violation on Windows, an I/O error, or a file that shrank
    /// while it was read.
    Unreadable,
    /// Not a session file: not a regular file (a directory, FIFO, device or
    /// socket), or its first four bytes are not a session-file magic.
    Foreign,
    /// A damaged or incomplete session file: too short to hold a magic, or
    /// a DRS1 / DRS2 header that does not match the file (a torn write,
    /// truncation, trailing data, a malformed state header, or state flags
    /// that DoubleRatchet::deserialize_state() rejects). One that carries a
    /// DRS1 / DRS2 magic may still hold plaintext key material, and its
    /// message says so and asks for its removal: an <id>.dr.tmp that an
    /// interrupted save of an earlier version left behind is one.
    Corrupt,
    /// A complete plaintext session file: DRS2, or DRS1 from v1.0.0-alpha.
    /// Plaintext session files are no longer read.
    PlaintextRefused,
};

/// The typed refusal RatchetSessionManager::inspect_session_file() returns.
/// A default-constructed one claims nothing about any file: Unreadable,
/// with an empty message.
struct SessionFileRefusal {
    SessionFileStatus status = SessionFileStatus::Unreadable;
    /// Fixed text for logs and users, in static storage. Never file
    /// contents or key material.
    std::string_view message{};
};

/**
 * Ratchet Session Manager
 *
 * Holds several Double Ratchet sessions in memory, keyed by a random
 * session id, behind one mutex.
 *
 * Persistence is EXPERIMENTAL and disabled (fail closed) until sealed
 * storage lands (NKX-AUD-010). Earlier versions wrote each session of a
 * manager given a storage_path, including the DH ratchet private key, the
 * root and chain keys and the skipped message keys, to `<id>.dr` in
 * plaintext with default permissions, also from the destructor, and loaded
 * such files back without any integrity check. Now:
 *   - a storage_path needs a storage-key provider for sealed storage, and
 *     there is none yet, so a non-empty storage_path makes the constructor
 *     throw; nothing is created on disk;
 *   - nothing is ever written, and destruction saves nothing;
 *   - inspect_session_file() examines an existing file and returns a typed
 *     refusal: plaintext session files are refused, never loaded. No file
 *     is ever modified or deleted. An opt-in migration that seals DRS2
 *     files is planned with the sealed store.
 * Persisting sessions yourself through DoubleRatchet::serialize_state() is
 * unsupported and EXPERIMENTAL as well: deserialize_state() authenticates
 * nothing (see the file comment).
 */
class RatchetSessionManager {
public:
    struct SessionInfo {
        std::string session_id;
        std::array<uint8_t, crypto_kx_PUBLICKEYBYTES> remote_public_key;
        bool is_active;
        uint64_t message_count;
        std::chrono::system_clock::time_point last_activity;
    };

    /// @throws std::invalid_argument when @p storage_path is not empty:
    ///         persistence needs a storage-key provider, and there is none
    ///         until sealed storage lands (NKX-AUD-010). Nothing is created
    ///         on disk. Without a storage_path the sessions live in memory.
    explicit RatchetSessionManager(const std::string& storage_path = "");

    // Session management
    /// Create an initiator session targeting the peer's ratchet public key.
    std::string create_session(const std::array<uint8_t, crypto_kx_SESSIONKEYBYTES>& shared_secret,
                              const std::array<uint8_t, crypto_kx_PUBLICKEYBYTES>& remote_pk);

    /// Create a responder session that takes @p own_ratchet_keypair over
    /// (consumed, as in DoubleRatchet::responder: pass it with std::move).
    std::string create_responder_session(const std::array<uint8_t, crypto_kx_SESSIONKEYBYTES>& shared_secret,
                                         RatchetKeyPair own_ratchet_keypair);
    
    bool has_session(const std::string& session_id) const;
    void remove_session(const std::string& session_id);
    
    // Message operations
    RatchetMessage encrypt_message(const std::string& session_id, const std::vector<uint8_t>& plaintext,
                                   const std::vector<uint8_t>& associated_data = {});
    std::vector<uint8_t> decrypt_message(const std::string& session_id, const RatchetMessage& message,
                                         const std::vector<uint8_t>& associated_data = {});
    
    // Session information
    std::vector<SessionInfo> list_sessions() const;
    std::optional<SessionInfo> get_session_info(const std::string& session_id) const;
    
    // Persistence (EXPERIMENTAL, disabled until sealed storage lands)
    /// Examine the session file at @p file and say why it cannot be
    /// loaded: it never loads or restores a session (NKX-AUD-010). Plaintext
    /// session files (DRS2, and DRS1 from v1.0.0-alpha) are refused with
    /// SessionFileStatus::PlaintextRefused, whose message names the planned
    /// migration. The file is opened read-only with the OS's own calls (no
    /// stdio buffer), through a handle that no child process inherits, and
    /// is then examined through that handle: a symbolic link is followed,
    /// and anything but a regular file is Foreign. Only header fields are
    /// read, each as an exact byte range, into stack buffers that are
    /// wiped: the magic, the length and, for DRS2, the state magic, flags
    /// and skipped-key count. No byte of key material is read, and the file
    /// is never modified, renamed or deleted. On Windows the handle shares
    /// only reading, so the file cannot change while it is examined, and a
    /// file that another handle holds open for writing is Unreadable.
    /// Failures are reported in the result (Unreadable), not thrown.
    [[nodiscard]] static SessionFileRefusal inspect_session_file(const std::filesystem::path& file) noexcept;

    // Cleanup
    void cleanup_inactive_sessions(std::chrono::hours max_inactive_time = std::chrono::hours(24));

private:
    std::unordered_map<std::string, std::unique_ptr<DoubleRatchet>> sessions_;
    // Mutable so const accessors (has_session, list_sessions, get_session_info)
    // can take the lock without dropping their const-qualifier.
    mutable std::mutex sessions_mutex_;
};

/**
 * Ratchet Protocol Implementation
 * 
 * High-level protocol that combines Double Ratchet with packet encryption
 */
class RatchetProtocol {
public:
    struct ProtocolMessage {
        uint8_t version;
        uint8_t flags;
        uint32_t rotation_id;
        std::array<uint8_t, crypto_kx_PUBLICKEYBYTES> eph_pk;
        std::array<uint8_t, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES> nonce;
        uint64_t counter;
        RatchetMessage ratchet_message;
        std::vector<uint8_t> aad;
        std::vector<uint8_t> ciphertext;
        std::optional<std::array<uint8_t, crypto_sign_BYTES>> signature;
    };
    
    explicit RatchetProtocol(const std::string& session_id = "");
    ~RatchetProtocol();
    
    // Protocol operations
    ProtocolMessage encrypt_message(const std::vector<uint8_t>& plaintext,
                                   const std::array<uint8_t, crypto_kx_PUBLICKEYBYTES>& receiver_pk,
                                   uint32_t rotation_id = 0,
                                   const std::vector<uint8_t>& aad = {},
                                   void* signer_unused = nullptr);
    
    std::vector<uint8_t> decrypt_message(const ProtocolMessage& message,
                                        const std::array<uint8_t, crypto_kx_PUBLICKEYBYTES>& receiver_pk,
                                        const std::array<uint8_t, crypto_kx_SECRETKEYBYTES>& receiver_sk,
                                        const std::optional<std::array<uint8_t, crypto_sign_PUBLICKEYBYTES>>& expected_signer = std::nullopt);
    
    // Session management
    void set_session_id(const std::string& session_id);
    std::string get_session_id() const;
    
    // Serialization
    std::vector<uint8_t> serialize_message(const ProtocolMessage& message);
    std::optional<ProtocolMessage> deserialize_message(const std::vector<uint8_t>& data);

private:
    std::string session_id_;
    std::unique_ptr<RatchetSessionManager> session_manager_;
    
    // Internal helpers
    std::array<uint8_t, crypto_aead_xchacha20poly1305_ietf_KEYBYTES> derive_packet_key(
        const std::array<uint8_t, crypto_kx_PUBLICKEYBYTES>& eph_pk,
        const std::array<uint8_t, crypto_kx_SECRETKEYBYTES>& receiver_sk
    );
};

// ============================================================================
// RatchetSessionManager — inline implementation
// ============================================================================
namespace detail {

inline void dr_write_u32_le(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
}
inline uint32_t dr_read_u32_le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0])
         | (static_cast<uint32_t>(p[1]) << 8)
         | (static_cast<uint32_t>(p[2]) << 16)
         | (static_cast<uint32_t>(p[3]) << 24);
}
inline void dr_write_u64_le(std::vector<uint8_t>& out, uint64_t v) {
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
}
inline uint64_t dr_read_u64_le(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

inline std::string dr_session_id_hex(const uint8_t* p, size_t n) {
    static const char* hex = "0123456789abcdef";
    std::string s; s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        s.push_back(hex[(p[i] >> 4) & 0x0F]);
        s.push_back(hex[p[i] & 0x0F]);
    }
    return s;
}

/// A session file opened read-only for inspection with the OS's own calls,
/// as file_io.cpp opens key files: no stdio buffer sits in between, so the
/// bytes read reach only the caller's buffer (NKX-AUD-017), and no child
/// process inherits the handle. It is opened first and then examined, so
/// the type, the size and the bytes read all belong to the one file opened.
class DrInspectedFile {
public:
    enum class Kind : std::uint8_t {
        Regular,     ///< A regular file; size() holds its size.
        Missing,     ///< Nothing exists at the path.
        NotRegular,  ///< A directory, FIFO, device, socket, ...
        Failed,      ///< It could not be opened or examined.
    };

    explicit DrInspectedFile(const std::filesystem::path& p) noexcept {
#if defined(_WIN32)
        // FILE_SHARE_READ alone: while the handle is open nobody can write,
        // truncate, rename or delete the file, so its size and its bytes
        // agree. FILE_FLAG_BACKUP_SEMANTICS opens a directory too, so that
        // a directory is told apart from an unreadable file. No security
        // attributes: the handle is not inherited by child processes.
        handle_ = ::CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (handle_ == INVALID_HANDLE_VALUE) {
            const DWORD err = ::GetLastError();
            kind_ = err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND ? Kind::Missing
                                                                                : Kind::Failed;
            return;
        }
        if (::GetFileType(handle_) != FILE_TYPE_DISK) {
            kind_ = Kind::NotRegular;
            return;
        }
        FILE_STANDARD_INFO info{};
        if (!::GetFileInformationByHandleEx(handle_, FileStandardInfo, &info, sizeof info)) return;
        if (info.Directory) {
            kind_ = Kind::NotRegular;
            return;
        }
        if (info.EndOfFile.QuadPart < 0) return;
        size_ = static_cast<std::uint64_t>(info.EndOfFile.QuadPart);
#else
        // O_NONBLOCK: a FIFO in the file's place opens at once instead of
        // waiting for a writer; reads of a regular file are unaffected.
        do {
            fd_ = ::open(p.c_str(), O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK);
        } while (fd_ < 0 && errno == EINTR);
        if (fd_ < 0) {
            const int err = errno;
            // ENXIO: a socket, or a device with nothing behind it.
            kind_ = err == ENOENT || err == ENOTDIR ? Kind::Missing
                  : err == ENXIO                    ? Kind::NotRegular
                                                    : Kind::Failed;
            return;
        }
        struct stat st{};
        if (::fstat(fd_, &st) != 0) return;
        if (!S_ISREG(st.st_mode)) {
            kind_ = Kind::NotRegular;
            return;
        }
        if (st.st_size < 0) return;
        size_ = static_cast<std::uint64_t>(st.st_size);
#endif
        kind_ = Kind::Regular;
    }

    ~DrInspectedFile() {
#if defined(_WIN32)
        if (handle_ != INVALID_HANDLE_VALUE) ::CloseHandle(handle_);
#else
        if (fd_ >= 0) ::close(fd_);
#endif
    }

    DrInspectedFile(const DrInspectedFile&) = delete;
    DrInspectedFile& operator=(const DrInspectedFile&) = delete;

    [[nodiscard]] Kind kind() const noexcept { return kind_; }
    /// The size of a Regular file when it was examined.
    [[nodiscard]] std::uint64_t size() const noexcept { return size_; }

    /// Read exactly @p n bytes at @p offset into @p out: those bytes and no
    /// others. False on an error, or when the file ends first (it shrank
    /// after it was examined).
    [[nodiscard]] bool read_at(std::uint64_t offset, std::uint8_t* out, std::size_t n) const noexcept {
        std::size_t got = 0;
        while (got < n) {
            const std::uint64_t at = offset + got;
#if defined(_WIN32)
            // On a synchronous handle the OVERLAPPED only names the offset.
            OVERLAPPED ov{};
            ov.Offset = static_cast<DWORD>(at & 0xFFFFFFFFu);
            ov.OffsetHigh = static_cast<DWORD>(at >> 32);
            DWORD r = 0;
            // n is a few bytes of header, far inside DWORD's range.
            if (!::ReadFile(handle_, out + got, static_cast<DWORD>(n - got), &r, &ov)) return false;
#else
            const ::ssize_t r = ::pread(fd_, out + got, n - got, static_cast<::off_t>(at));
            if (r < 0) {
                if (errno == EINTR) continue;
                return false;
            }
#endif
            if (r == 0) return false;
            got += static_cast<std::size_t>(r);
        }
        return true;
    }

private:
#if defined(_WIN32)
    HANDLE handle_ = INVALID_HANDLE_VALUE;
#else
    int fd_ = -1;
#endif
    Kind kind_ = Kind::Failed;
    std::uint64_t size_ = 0;
};

/// The header fields inspect_session_file() reads, in stack buffers that are
/// wiped when it returns. They hold no key material, but nothing read from
/// a session file is left behind.
struct DrSessionFileHeader {
    std::array<std::uint8_t, 8> head{};        // magic | u32le length
    std::array<std::uint8_t, 5> state_head{};  // DRS2: "NDR2" | flags
    std::array<std::uint8_t, 4> count{};       // DRS2: skipped-key count

    DrSessionFileHeader() = default;
    DrSessionFileHeader(const DrSessionFileHeader&) = delete;
    DrSessionFileHeader& operator=(const DrSessionFileHeader&) = delete;
    ~DrSessionFileHeader() {
        sodium_memzero(head.data(), head.size());
        sodium_memzero(state_head.data(), state_head.size());
        sodium_memzero(count.data(), count.size());
    }
};

inline constexpr SessionFileRefusal kDrFileMissing{
    SessionFileStatus::Missing, "no session file at this path"};
inline constexpr SessionFileRefusal kDrFileUnreadable{
    SessionFileStatus::Unreadable, "the session file could not be opened or read"};
inline constexpr SessionFileRefusal kDrFileForeign{
    SessionFileStatus::Foreign, "not a Nocturne-KX session file"};
inline constexpr SessionFileRefusal kDrFileCorrupt{
    SessionFileStatus::Corrupt,
    "damaged or incomplete session file, too short to hold a session-file magic (a torn "
    "write or truncation); re-establish the session"};
inline constexpr SessionFileRefusal kDrFileCorruptPlaintext{
    SessionFileStatus::Corrupt,
    "damaged or incomplete plaintext session file (a torn write, truncation, trailing data "
    "or a malformed state header; an <id>.dr.tmp left by an interrupted save is one): it "
    "may still contain plaintext key material and was left unchanged. Remove it, and "
    "re-establish the session"};
inline constexpr SessionFileRefusal kDrFilePlaintext{
    SessionFileStatus::PlaintextRefused,
    "plaintext session file refused: plaintext session files are no longer read "
    "(NKX-AUD-010), and the file was left unchanged. An opt-in migration that seals a "
    "DRS2 file and keeps the original is planned with the sealed session store; until "
    "then, re-establish the session. DRS1 files (v1.0.0-alpha) cannot be migrated"};

} // namespace detail

// Internal metadata kept alongside each DoubleRatchet
struct RatchetSessionMeta {
    std::array<uint8_t, crypto_kx_PUBLICKEYBYTES> remote_public_key{};
    bool has_remote{false};
    uint64_t message_count{0};
    std::chrono::system_clock::time_point last_activity{std::chrono::system_clock::now()};
};

inline RatchetSessionManager::RatchetSessionManager(const std::string& storage_path) {
    if (!storage_path.empty()) {
        throw std::invalid_argument(
            "RatchetSessionManager: session persistence needs a storage-key provider, and "
            "there is none until sealed session storage lands; plaintext persistence was "
            "removed (NKX-AUD-010). Pass no storage_path to keep sessions in memory");
    }
}

inline std::string RatchetSessionManager::create_session(
    const std::array<uint8_t, crypto_kx_SESSIONKEYBYTES>& shared_secret,
    const std::array<uint8_t, crypto_kx_PUBLICKEYBYTES>& remote_pk) {

    std::lock_guard<std::mutex> lock(sessions_mutex_);

    // Generate random 16-byte session id (32 hex chars)
    std::array<uint8_t, 16> id_bytes{};
    randombytes_buf(id_bytes.data(), id_bytes.size());
    std::string session_id = detail::dr_session_id_hex(id_bytes.data(), id_bytes.size());

    sessions_[session_id] = std::make_unique<DoubleRatchet>(
        DoubleRatchet::initiator(shared_secret, remote_pk));
    return session_id;
}

inline std::string RatchetSessionManager::create_responder_session(
    const std::array<uint8_t, crypto_kx_SESSIONKEYBYTES>& shared_secret,
    RatchetKeyPair own_ratchet_keypair) {

    std::lock_guard<std::mutex> lock(sessions_mutex_);

    std::array<uint8_t, 16> id_bytes{};
    randombytes_buf(id_bytes.data(), id_bytes.size());
    std::string session_id = detail::dr_session_id_hex(id_bytes.data(), id_bytes.size());

    sessions_[session_id] = std::make_unique<DoubleRatchet>(
        DoubleRatchet::responder(shared_secret, std::move(own_ratchet_keypair)));
    return session_id;
}

inline bool RatchetSessionManager::has_session(const std::string& session_id) const {
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    return sessions_.find(session_id) != sessions_.end();
}

inline void RatchetSessionManager::remove_session(const std::string& session_id) {
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    sessions_.erase(session_id);
}

inline RatchetMessage RatchetSessionManager::encrypt_message(
    const std::string& session_id, const std::vector<uint8_t>& plaintext,
    const std::vector<uint8_t>& associated_data) {
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    auto it = sessions_.find(session_id);
    if (it == sessions_.end()) {
        throw std::runtime_error("RatchetSessionManager: unknown session id");
    }
    return it->second->encrypt_message(plaintext, associated_data);
}

inline std::vector<uint8_t> RatchetSessionManager::decrypt_message(
    const std::string& session_id, const RatchetMessage& message,
    const std::vector<uint8_t>& associated_data) {
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    auto it = sessions_.find(session_id);
    if (it == sessions_.end()) {
        throw std::runtime_error("RatchetSessionManager: unknown session id");
    }
    return it->second->decrypt_message(message, associated_data);
}

inline std::vector<RatchetSessionManager::SessionInfo>
RatchetSessionManager::list_sessions() const {
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    std::vector<SessionInfo> out;
    out.reserve(sessions_.size());
    for (const auto& [id, dr] : sessions_) {
        SessionInfo info;
        info.session_id = id;
        info.is_active = dr && dr->is_initialized();
        info.message_count = 0; // tracked at higher layers if needed
        info.last_activity = std::chrono::system_clock::now();
        if (dr) {
            const RatchetState& state = dr->state();
            if (state.dh_remote_public_key.has_value()) {
                info.remote_public_key = *state.dh_remote_public_key;
            } else {
                info.remote_public_key.fill(0);
            }
        }
        out.push_back(std::move(info));
    }
    return out;
}

inline std::optional<RatchetSessionManager::SessionInfo>
RatchetSessionManager::get_session_info(const std::string& session_id) const {
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    auto it = sessions_.find(session_id);
    if (it == sessions_.end()) return std::nullopt;
    SessionInfo info;
    info.session_id = session_id;
    info.is_active = it->second && it->second->is_initialized();
    info.message_count = 0;
    info.last_activity = std::chrono::system_clock::now();
    if (it->second) {
        const RatchetState& state = it->second->state();
        if (state.dh_remote_public_key.has_value()) {
            info.remote_public_key = *state.dh_remote_public_key;
        } else {
            info.remote_public_key.fill(0);
        }
    }
    return info;
}

inline SessionFileRefusal RatchetSessionManager::inspect_session_file(
    const std::filesystem::path& file) noexcept {
    // Open first, then classify from the open handle: no separate lookup of
    // the path can let another file be swapped in between.
    const detail::DrInspectedFile f{file};
    switch (f.kind()) {
    case detail::DrInspectedFile::Kind::Missing: return detail::kDrFileMissing;
    case detail::DrInspectedFile::Kind::Failed: return detail::kDrFileUnreadable;
    case detail::DrInspectedFile::Kind::NotRegular: return detail::kDrFileForeign;
    case detail::DrInspectedFile::Kind::Regular: break;
    }
    const std::uint64_t size = f.size();
    if (size < 4) return detail::kDrFileCorrupt;  // e.g. emptied by a torn write

    // Only the header fields are read, each as an exact byte range: the
    // key material behind them is never read, into any buffer.
    detail::DrSessionFileHeader h;
    // Both formats: magic | u32le length | that many bytes of state.
    if (!f.read_at(0, h.head.data(), 4)) return detail::kDrFileUnreadable;
    const bool drs1 = std::memcmp(h.head.data(), "DRS1", 4) == 0;
    if (!drs1 && std::memcmp(h.head.data(), "DRS2", 4) != 0) return detail::kDrFileForeign;
    // From here on the file carries a session-file magic: damaged, it may
    // still hold plaintext key material (a torn write, or an <id>.dr.tmp
    // that an interrupted save of an earlier version left behind).
    if (size < h.head.size()) return detail::kDrFileCorruptPlaintext;
    if (!f.read_at(4, h.head.data() + 4, 4)) return detail::kDrFileUnreadable;
    const std::uint32_t n = dr::get_u32le(h.head.data() + 4);
    if (size != h.head.size() + std::uint64_t{n} || n == 0) return detail::kDrFileCorruptPlaintext;
    if (drs1) return detail::kDrFilePlaintext;

    // DRS2 holds an NDR2 blob (serialize_state()): "NDR2" | u8 flags | six
    // 32-byte keys | Ns | Nr | PN | u32 count | count x (dh 32 | n 4 | mk 32).
    // Read: "NDR2" | flags (file offsets 8-12) and the count (217-220).
    constexpr std::size_t kFixed = 4 + 1 + 6 * 32 + 4 * 4;
    constexpr std::size_t kEntry = 32 + 4 + 32;
    if (n < kFixed || (n - kFixed) % kEntry != 0 || (n - kFixed) / kEntry > dr::MAX_SKIPPED_KEYS) {
        return detail::kDrFileCorruptPlaintext;
    }
    if (!f.read_at(h.head.size(), h.state_head.data(), h.state_head.size()) ||
        !f.read_at(h.head.size() + kFixed - h.count.size(), h.count.data(), h.count.size())) {
        return detail::kDrFileUnreadable;
    }
    // The flags deserialize_state() accepts: initialized (b0), and either
    // responder-initial (0x01), initiator-initial (0x07, remote and send
    // chain) or past the first DH ratchet (0x0F, both chains). Anything
    // else, unknown bits included, it would reject.
    const std::uint8_t flags = h.state_head[4];
    const bool valid_flags = flags == 0x01 || flags == 0x07 || flags == 0x0F;
    if (std::memcmp(h.state_head.data(), dr::kStateMagic, 4) != 0 || !valid_flags ||
        dr::get_u32le(h.count.data()) != (n - kFixed) / kEntry) {
        return detail::kDrFileCorruptPlaintext;
    }
    return detail::kDrFilePlaintext;
}

inline void RatchetSessionManager::cleanup_inactive_sessions(std::chrono::hours max_inactive_time) {
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    auto now = std::chrono::system_clock::now();
    for (auto it = sessions_.begin(); it != sessions_.end(); ) {
        // Without per-session activity tracking we keep them; future versions
        // should track last_activity in a sibling map. For now, keep all.
        (void)now; (void)max_inactive_time;
        ++it;
    }
}

// ============================================================================
// RatchetProtocol — inline implementation
// ============================================================================

inline RatchetProtocol::RatchetProtocol(const std::string& session_id)
    : session_id_(session_id),
      session_manager_(std::make_unique<RatchetSessionManager>()) {}

inline RatchetProtocol::~RatchetProtocol() = default;

inline void RatchetProtocol::set_session_id(const std::string& session_id) {
    session_id_ = session_id;
}
inline std::string RatchetProtocol::get_session_id() const {
    return session_id_;
}

inline std::array<uint8_t, crypto_aead_xchacha20poly1305_ietf_KEYBYTES>
RatchetProtocol::derive_packet_key(
    const std::array<uint8_t, crypto_kx_PUBLICKEYBYTES>& eph_pk,
    const std::array<uint8_t, crypto_kx_SECRETKEYBYTES>& receiver_sk) {
    // Packet-level key derivation kept available for callers that want to
    // wrap the DR ciphertext in an additional AEAD layer bound to the
    // packet header. Uses BLAKE2b with domain separation.
    std::array<uint8_t, crypto_scalarmult_BYTES> shared{};
    if (crypto_scalarmult(shared.data(), receiver_sk.data(), eph_pk.data()) != 0) {
        throw std::runtime_error("RatchetProtocol::derive_packet_key: scalarmult failed");
    }
    std::array<uint8_t, crypto_aead_xchacha20poly1305_ietf_KEYBYTES> out{};
    static const char info[] = "nocturne-rp-pkt-v1";
    if (crypto_generichash(out.data(), out.size(),
                           shared.data(), shared.size(),
                           reinterpret_cast<const unsigned char*>(info), sizeof(info) - 1) != 0) {
        throw std::runtime_error("RatchetProtocol::derive_packet_key: KDF failed");
    }
    return out;
}

inline RatchetProtocol::ProtocolMessage RatchetProtocol::encrypt_message(
    const std::vector<uint8_t>& plaintext,
    const std::array<uint8_t, crypto_kx_PUBLICKEYBYTES>& receiver_pk,
    uint32_t rotation_id,
    const std::vector<uint8_t>& aad,
    void* /*signer_unused*/) {

    if (session_id_.empty() || !session_manager_->has_session(session_id_)) {
        throw std::runtime_error("RatchetProtocol::encrypt_message: no active session");
    }

    ProtocolMessage m{};
    m.version = 0x04;
    m.flags = 0;
    m.rotation_id = rotation_id;
    m.eph_pk = receiver_pk;            // packet-level identifier of intended receiver
    randombytes_buf(m.nonce.data(), m.nonce.size());
    m.counter = 0;
    m.aad = aad;
    m.signature = std::nullopt;

    // The DR encryption is the canonical confidentiality boundary; keep the
    // outer packet ciphertext field empty so wire format is unambiguous.
    m.ratchet_message = session_manager_->encrypt_message(session_id_, plaintext);
    m.counter = m.ratchet_message.message_count;
    m.ciphertext.clear();
    return m;
}

inline std::vector<uint8_t> RatchetProtocol::decrypt_message(
    const ProtocolMessage& message,
    const std::array<uint8_t, crypto_kx_PUBLICKEYBYTES>& /*receiver_pk*/,
    const std::array<uint8_t, crypto_kx_SECRETKEYBYTES>& /*receiver_sk*/,
    const std::optional<std::array<uint8_t, crypto_sign_PUBLICKEYBYTES>>& /*expected_signer*/) {

    if (session_id_.empty() || !session_manager_->has_session(session_id_)) {
        throw std::runtime_error("RatchetProtocol::decrypt_message: no active session");
    }
    return session_manager_->decrypt_message(session_id_, message.ratchet_message);
}

inline std::vector<uint8_t>
RatchetProtocol::serialize_message(const ProtocolMessage& m) {
    std::vector<uint8_t> out;
    constexpr uint8_t FLAG_HAS_SIG_RP = 0x01;
    uint8_t flags = m.flags;
    if (m.signature.has_value()) flags |= FLAG_HAS_SIG_RP;

    out.push_back(m.version);
    out.push_back(flags);
    detail::dr_write_u32_le(out, m.rotation_id);
    out.insert(out.end(), m.eph_pk.begin(), m.eph_pk.end());
    out.insert(out.end(), m.nonce.begin(), m.nonce.end());
    detail::dr_write_u64_le(out, m.counter);

    // Ratchet message payload
    out.insert(out.end(),
               m.ratchet_message.dh_public_key.begin(),
               m.ratchet_message.dh_public_key.end());
    detail::dr_write_u32_le(out, m.ratchet_message.prev_chain_count);
    detail::dr_write_u32_le(out, m.ratchet_message.message_count);
    out.insert(out.end(),
               m.ratchet_message.nonce.begin(),
               m.ratchet_message.nonce.end());
    detail::dr_write_u32_le(out, static_cast<uint32_t>(m.ratchet_message.ciphertext.size()));
    out.insert(out.end(),
               m.ratchet_message.ciphertext.begin(),
               m.ratchet_message.ciphertext.end());

    detail::dr_write_u32_le(out, static_cast<uint32_t>(m.aad.size()));
    out.insert(out.end(), m.aad.begin(), m.aad.end());
    detail::dr_write_u32_le(out, static_cast<uint32_t>(m.ciphertext.size()));
    out.insert(out.end(), m.ciphertext.begin(), m.ciphertext.end());

    if (m.signature.has_value()) {
        out.insert(out.end(), m.signature->begin(), m.signature->end());
    }
    return out;
}

inline std::optional<RatchetProtocol::ProtocolMessage>
RatchetProtocol::deserialize_message(const std::vector<uint8_t>& data) {
    constexpr uint8_t FLAG_HAS_SIG_RP = 0x01;
    constexpr size_t MIN_LEN =
        1 + 1 + 4
        + crypto_kx_PUBLICKEYBYTES
        + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
        + 8
        + crypto_kx_PUBLICKEYBYTES + 4 + 4
        + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES + 4
        + 4 + 4;

    if (data.size() < MIN_LEN) return std::nullopt;

    try {
        ProtocolMessage m{};
        size_t off = 0;
        auto need = [&](size_t n) {
            if (n > data.size() - off) throw std::runtime_error("RP: truncated");
        };
        auto get = [&](void* dst, size_t n) {
            need(n);
            std::memcpy(dst, data.data() + off, n);
            off += n;
        };

        get(&m.version, 1);
        uint8_t flags_raw = 0; get(&flags_raw, 1);
        m.flags = flags_raw & ~FLAG_HAS_SIG_RP;

        uint8_t b4[4]; get(b4, 4); m.rotation_id = detail::dr_read_u32_le(b4);
        get(m.eph_pk.data(), m.eph_pk.size());
        get(m.nonce.data(), m.nonce.size());
        uint8_t b8[8]; get(b8, 8); m.counter = detail::dr_read_u64_le(b8);

        get(m.ratchet_message.dh_public_key.data(), m.ratchet_message.dh_public_key.size());
        get(b4, 4); m.ratchet_message.prev_chain_count = detail::dr_read_u32_le(b4);
        get(b4, 4); m.ratchet_message.message_count = detail::dr_read_u32_le(b4);
        get(m.ratchet_message.nonce.data(), m.ratchet_message.nonce.size());
        get(b4, 4); uint32_t dr_ct_len = detail::dr_read_u32_le(b4);
        if (dr_ct_len > 16u * 1024u * 1024u) return std::nullopt; // 16MB cap
        m.ratchet_message.ciphertext.resize(dr_ct_len);
        if (dr_ct_len) get(m.ratchet_message.ciphertext.data(), dr_ct_len);

        get(b4, 4); uint32_t aad_len = detail::dr_read_u32_le(b4);
        if (aad_len > 64u * 1024u) return std::nullopt;
        m.aad.resize(aad_len);
        if (aad_len) get(m.aad.data(), aad_len);

        get(b4, 4); uint32_t ct_len = detail::dr_read_u32_le(b4);
        if (ct_len > 16u * 1024u * 1024u) return std::nullopt;
        m.ciphertext.resize(ct_len);
        if (ct_len) get(m.ciphertext.data(), ct_len);

        if (flags_raw & FLAG_HAS_SIG_RP) {
            std::array<uint8_t, crypto_sign_BYTES> sig{};
            get(sig.data(), sig.size());
            m.signature = sig;
        }

        if (off != data.size()) return std::nullopt; // trailing bytes
        return m;
    } catch (...) {
        return std::nullopt;
    }
}

} // namespace nocturne
