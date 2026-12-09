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

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <exception>
#include <optional>
#include <span>
#include <string>
#include <tuple>
#include <utility>

namespace nocturne {
namespace {

/// File-local hex encoder used to build replay-DB keys from receiver
/// public keys. Modern span-based interface; not exposed outside this TU.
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

/// RAII wiper for a fixed-size secret buffer. Construct it right after a
/// secret lands in a local; every exit path (success or an early
/// `return err(...)`) then zeroizes the buffer. This
/// replaces the scattered manual wipes that the early error returns used
/// to skip, so no key material survives a failure path.
class SecretGuard {
  public:
    SecretGuard(std::uint8_t* ptr, std::size_t len) noexcept
        : ptr_{ptr}, len_{len} {}
    ~SecretGuard() {
        side_channel::secure_zero_memory(ptr_, len_);
    }
    SecretGuard(const SecretGuard&)            = delete;
    SecretGuard& operator=(const SecretGuard&) = delete;
    SecretGuard(SecretGuard&&)                 = delete;
    SecretGuard& operator=(SecretGuard&&)      = delete;

  private:
    std::uint8_t* ptr_;
    std::size_t   len_;
};

/// Packet counter for a sender that keeps no replay DB: microseconds since
/// the Unix epoch (system_clock), raised to the previous value + 1 when the
/// clock has not moved on. The compare-exchange loop is an atomic max, so
/// the counters strictly increase across all threads of the process. A
/// random counter (the old behaviour) let a receiver that enforces
/// increasing counters accept only about ln(n) of n packets. Across
/// restarts this relies on the clock never going back; see
/// EncryptOptions::replay_db.
[[nodiscard]] std::uint64_t next_clock_counter() noexcept {
    static std::atomic<std::uint64_t> last{0};
    const auto since_epoch = std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    const std::uint64_t now = since_epoch > 0 ? static_cast<std::uint64_t>(since_epoch) : 0;
    // Relaxed suffices: only the value matters, and all read-modify-writes
    // of one atomic are totally ordered, so no two callers get one value.
    std::uint64_t prev = last.load(std::memory_order_relaxed);
    std::uint64_t next = 0;
    do {
        next = std::max(now, prev + 1);
    } while (!last.compare_exchange_weak(prev, next, std::memory_order_relaxed));
    return next;
}

/// True when the receiver pinned at least one signer for this call.
[[nodiscard]] bool has_pinned_sender(const DecryptOptions& opts) {
    return opts.expected_signer_ed25519_pk.has_value() || opts.pqc_verifier != nullptr;
}

/// Receiver side: the options must describe a usable sender policy
/// (NKX-AUD-006). Checked before the packet is parsed, so a receiver that
/// pinned nothing and did not choose anonymous senders accepts nothing.
///
/// Replay tracking is only meaningful for an authenticated sender: in
/// unsigned mode anyone holding the receiver's public key can mint
/// AEAD-valid packets with arbitrary counters, so the stored counter
/// could be pushed to UINT64_MAX and lock out every legitimate sender.
[[nodiscard]] Status check_decrypt_options(const DecryptOptions& opts) {
    const bool pinned = has_pinned_sender(opts);
    if (opts.sender_policy == SenderPolicy::RequirePinned) {
        if (!pinned) {
            return err(ErrorCode::SenderPolicyInvalid,
                       "no signer pinned: pin expected_signer_ed25519_pk and/or pqc_verifier, "
                       "or choose SenderPolicy::AllowAnonymous to accept anonymous senders");
        }
    } else if (opts.sender_policy == SenderPolicy::AllowAnonymous) {
        if (pinned) {
            return err(ErrorCode::SenderPolicyInvalid,
                       "SenderPolicy::AllowAnonymous cannot be combined with a pinned signer");
        }
    } else {
        return err(ErrorCode::SenderPolicyInvalid, "unknown sender policy");
    }
    if (opts.replay_db != nullptr && !pinned) {
        return err(ErrorCode::ReplaySenderUnauthenticated,
                   "replay tracking requires an authenticated sender "
                   "(pin an expected signer)");
    }
    return ok();
}

/// Sender side: record the configured signer identities in the packet
/// before encryption, so they become part of the AEAD associated data.
/// Must run before @ref aead_associated_data is computed.
[[nodiscard]] Status bind_signers(Packet& p, const EncryptOptions& opts) {
    if (opts.signer != nullptr) {
        if (!opts.signer->is_healthy()) {
            return err(ErrorCode::HsmUnhealthy, "HSM is not healthy");
        }
        auto pk = opts.signer->get_public_key();
        if (!pk.has_value()) {
            return err(ErrorCode::HsmKeyNotFound,
                       "signer public key unavailable; cannot bind signer");
        }
        p.flags |= FLAG_HAS_SIGNER_ED;
        p.signer_ed25519_pk = *pk;
    }
    if (opts.pqc_signer != nullptr) {
        std::size_t expected_pk = 0;
        try {
            expected_pk = pqc::SignatureFactory{}.create(opts.pqc_signer->type)->public_key_size();
        } catch (const std::exception& e) {
            return err(ErrorCode::SignatureTypeMismatch, e.what());
        }
        if (opts.pqc_signer->public_key.size() != expected_pk) {
            return err(ErrorCode::SignatureKeySizeMismatch,
                       "pqc signer public key size mismatch (expected " +
                       std::to_string(expected_pk) + ", got " +
                       std::to_string(opts.pqc_signer->public_key.size()) + ")");
        }
        p.flags |= FLAG_HAS_SIGNER_PQC;
        p.signer_pqc_id = pqc_signer_id(opts.pqc_signer->type,
                                        BytesView{opts.pqc_signer->public_key});
    }
    return ok();
}

/// Sender side: attach the configured signatures and verify each one
/// against the bound public key. A signer whose key does not match the
/// bound identity (misconfigured HSM, wrong pk file) is rejected here
/// instead of producing packets every receiver would refuse.
[[nodiscard]] Status attach_signatures(Packet& p, const EncryptOptions& opts) {
    if (opts.signer != nullptr) {
        if (auto s = packet_io::attach_classical_signature(
                p, *opts.signer, opts.session_id); !s) {
            return s;
        }
        if (!packet_io::verify_classical_signature(
                p, *p.signer_ed25519_pk, opts.session_id)) {
            return err(ErrorCode::SignerBindingMismatch,
                       "signer public key does not match its signing key");
        }
    }
    if (opts.pqc_signer != nullptr) {
        if (auto s = packet_io::attach_pqc_signature(
                p, *opts.pqc_signer, opts.session_id); !s) {
            return s;
        }
        const PqcVerifierConfig self{opts.pqc_signer->type, opts.pqc_signer->public_key};
        if (!packet_io::verify_pqc_signature(p, self, opts.session_id)) {
            return err(ErrorCode::SignerBindingMismatch,
                       "pqc signer public key does not match its secret key");
        }
    }
    return ok();
}

/// Receiver side: every pinned signer must be the identity the packet is
/// bound to. The binding fields are covered by the AEAD and by the
/// signatures, so a packet re-signed by another trusted key fails here
/// (and would fail the AEAD even if this check were skipped).
[[nodiscard]] Status check_signer_binding(const Packet& p, const DecryptOptions& opts) {
    if (opts.expected_signer_ed25519_pk.has_value()) {
        if (!(p.flags & FLAG_HAS_SIGNER_ED) || !p.signer_ed25519_pk.has_value() ||
            sodium_memcmp(p.signer_ed25519_pk->data(),
                          opts.expected_signer_ed25519_pk->data(),
                          crypto_sign_PUBLICKEYBYTES) != 0) {
            return err(ErrorCode::SignerBindingMismatch,
                       "packet is not bound to the pinned Ed25519 signer");
        }
    }
    if (opts.pqc_verifier != nullptr) {
        const auto id = pqc_signer_id(opts.pqc_verifier->type,
                                      BytesView{opts.pqc_verifier->public_key});
        if (!(p.flags & FLAG_HAS_SIGNER_PQC) || !p.signer_pqc_id.has_value() ||
            sodium_memcmp(p.signer_pqc_id->data(), id.data(), id.size()) != 0) {
            return err(ErrorCode::SignerBindingMismatch,
                       "packet is not bound to the pinned PQC signer");
        }
    }
    return ok();
}

/// Receiver side, once the packet's Ed25519 signature failed to verify
/// under the pinned key (@c opts.expected_signer_ed25519_pk is set): the
/// key the packet is bound to, when that key is not the pin, made the
/// Ed25519 signature, and the rest of the packet's signatures check out.
/// Only then is the packet reported as signed by another key.
///
/// The Ed25519 signature covers the binding and everything else but the
/// signature blocks and their flags, so only the bound key's holder can
/// make one that verifies under it, and nothing it covers changed since.
/// The PQC block is outside it (and outside the AEAD associated data), so
/// it must check out on its own: absent, or bound to the pinned PQC key
/// with a signature that verifies under that key. A PQC binding without
/// its signature (stripped on the way), a PQC signature without a binding
/// (added on the way) and a PQC signature the receiver cannot verify (no
/// PQC pin, or bound to another PQC key: only the key id travels, so a
/// damaged signature cannot be told from another key's) each mean the
/// packet may have changed on the way, and name nobody. These checks need
/// no key, so they run before the signatures are verified.
[[nodiscard]] std::optional<std::array<std::uint8_t, crypto_sign_PUBLICKEYBYTES>>
other_ed25519_signer(const Packet& p, const DecryptOptions& opts) {
    if ((p.flags & FLAG_HAS_SIGNER_ED) == 0 || !p.signer_ed25519_pk.has_value() ||
        sodium_memcmp(p.signer_ed25519_pk->data(), opts.expected_signer_ed25519_pk->data(),
                      crypto_sign_PUBLICKEYBYTES) == 0) {
        return std::nullopt;
    }
    const bool pq_sig  = (p.flags & FLAG_HAS_PQC_SIG) != 0;
    const bool pq_bind = (p.flags & FLAG_HAS_SIGNER_PQC) != 0 && p.signer_pqc_id.has_value();
    if (pq_sig || pq_bind) {
        if (!pq_sig || !pq_bind || opts.pqc_verifier == nullptr) {
            return std::nullopt;
        }
        const auto pinned_id = pqc_signer_id(opts.pqc_verifier->type,
                                             BytesView{opts.pqc_verifier->public_key});
        if (sodium_memcmp(p.signer_pqc_id->data(), pinned_id.data(), pinned_id.size()) != 0) {
            return std::nullopt;
        }
    }
    if (!packet_io::verify_classical_signature(p, *p.signer_ed25519_pk, opts.session_id)) {
        return std::nullopt;
    }
    if (pq_sig && !packet_io::verify_pqc_signature(p, *opts.pqc_verifier, opts.session_id)) {
        return std::nullopt;
    }
    return p.signer_ed25519_pk;
}

/// Receiver side: authenticate the sender under @c opts.sender_policy, by
/// the sender rules documented at @ref decrypt_packet. Every signature in
/// the packet must verify and match a signer binding, and every binding
/// must come with its signature (NC-12). Runs before the replay check and
/// before any KEM or AEAD work. @p p comes from deserialize(), which sets
/// each optional field exactly when its flag is set.
[[nodiscard]] Result<SenderIdentity> authenticate_sender(const Packet& p, const DecryptOptions& opts) {
    // Pinned signers first: each signature against its pin, then the
    // binding.
    if (opts.expected_signer_ed25519_pk.has_value()) {
        if (auto s = packet_io::verify_classical_signature(
                p, *opts.expected_signer_ed25519_pk, opts.session_id); !s) {
            // Not the pin's signature. When it verifies under the key the
            // packet is bound to and the packet's other signatures check out
            // (other_ed25519_signer), another key signed the packet: name
            // both, so that a wrong pin or another sender reads differently
            // from a packet damaged, forged or changed on the way, which
            // stays SignatureVerifyFailed. This speaks for the signatures
            // only. Like every sender check it runs before the receiver's key
            // is used, so the AEAD is not consulted: a packet that the bound
            // key's holder made for another receiver, signed over a damaged
            // ciphertext, or took from another sender, bound to its own key
            // and re-signed, is named the same way, and the AEAD would
            // reject each of them.
            if (s.error().code == ErrorCode::SignatureVerifyFailed) {
                if (const auto signer = other_ed25519_signer(p, opts)) {
                    return err(ErrorCode::UnexpectedSigner,
                               "the packet is signed by Ed25519 key " + key_fingerprint(*signer) +
                                   ", not by the pinned key " +
                                   key_fingerprint(*opts.expected_signer_ed25519_pk));
                }
            }
            return std::unexpected{s.error()};
        }
    }
    if (opts.pqc_verifier != nullptr) {
        // A PQC pin never gives UnexpectedSigner. The packet carries only
        // the PQC signer's key id, not its public key, so a signature that
        // fails under the pin cannot be checked under the packet's own key.
        // Nor does the key id tell anything: a packet signed by another PQC
        // key, a forged one (any key id next to a signature that verifies
        // under no key) and one whose key id was damaged on the way all
        // carry a key id other than the pin's. Naming that key id would
        // report forged and damaged packets as another signer's, so the
        // error stays the verifier's (SignatureVerifyFailed, or
        // SignatureTypeMismatch).
        if (auto s = packet_io::verify_pqc_signature(
                p, *opts.pqc_verifier, opts.session_id); !s) {
            return std::unexpected{s.error()};
        }
    }
    // A valid signature is not enough: the packet must also be bound to the
    // pinned signer, otherwise it may be another sender's packet re-signed.
    if (auto s = check_signer_binding(p, opts); !s) {
        return std::unexpected{s.error()};
    }

    // Then every signature and binding that no pin covers. The signature
    // flags are outside the AEAD associated data and the bindings inside,
    // so anyone on the path can delete a signature but not its binding:
    // a binding without its signature is how stripping shows.
    const bool ed_sig  = (p.flags & FLAG_HAS_SIG) != 0;
    const bool ed_bind = (p.flags & FLAG_HAS_SIGNER_ED) != 0 && p.signer_ed25519_pk.has_value();
    const bool pq_sig  = (p.flags & FLAG_HAS_PQC_SIG) != 0;
    const bool pq_bind = (p.flags & FLAG_HAS_SIGNER_PQC) != 0 && p.signer_pqc_id.has_value();
    if (!opts.expected_signer_ed25519_pk.has_value()) {
        if (ed_sig && !ed_bind) {
            return err(ErrorCode::SignerBindingMismatch,
                       "packet carries an Ed25519 signature but no Ed25519 signer binding");
        }
        if (ed_bind && !ed_sig) {
            return err(ErrorCode::SignatureMissing,
                       "packet is bound to an Ed25519 signer but carries no Ed25519 "
                       "signature (stripped?)");
        }
        if (ed_sig) {
            // The bound key travels in the packet, so this signature can be
            // checked. It shows the packet is intact since signing, not who
            // sent it: the key is nobody the receiver pinned.
            if (auto s = packet_io::verify_classical_signature(
                    p, *p.signer_ed25519_pk, opts.session_id); !s) {
                return std::unexpected{s.error()};
            }
        }
    }
    if (opts.pqc_verifier == nullptr) {
        if (pq_sig && !pq_bind) {
            return err(ErrorCode::SignerBindingMismatch,
                       "packet carries a PQC signature but no PQC signer binding");
        }
        if (pq_bind && !pq_sig) {
            return err(ErrorCode::SignatureMissing,
                       "packet is bound to a PQC signer but carries no PQC signature (stripped?)");
        }
        if (pq_sig) {
            // The packet carries only the key id, not the public key.
            return err(ErrorCode::SignatureUnverifiable,
                       "packet carries a PQC signature that cannot be verified without "
                       "the signer's public key: pin the PQC signer");
        }
    }

    // Only pins are reported: under AllowAnonymous a verified, unpinned
    // Ed25519 key proves nothing about the sender.
    SenderIdentity who;
    who.ed25519_pk = opts.expected_signer_ed25519_pk;
    if (opts.pqc_verifier != nullptr) {
        who.pqc = VerifiedPqcSigner{
            opts.pqc_verifier->type,
            pqc_signer_id(opts.pqc_verifier->type, BytesView{opts.pqc_verifier->public_key})};
    }
    return who;
}

}  // namespace

// ---------------------------------------------------------------------
// Receive-side replay bookkeeping
// ---------------------------------------------------------------------

/// Builds and drives the ReplayState of a decrypt. `check()` is a
/// read-only pre-filter run before any expensive crypto; `accept()` runs
/// only after the sender is authenticated and the AEAD tag has verified,
/// so an unauthenticated packet can never move the stored counter. It
/// records the counter at once, or leaves it to ReplayState::commit().
struct detail::ReplayStateAccess {
    [[nodiscard]] static ReplayState prepare(const DecryptOptions& opts, std::string rid,
                                             const Packet& p) {
        ReplayState r;
        if (opts.replay_db == nullptr) {
            return r;
        }
        r.db_       = opts.replay_db;
        r.rx_scope_ = std::move(rid);
        r.counter_  = p.counter;
        // Counters are scoped per (receiver, signer binding, session). The
        // binding is taken from the packet, not from the receiver's pins:
        // it is covered by the AEAD and by every signature, so it cannot be
        // changed without failing authentication, and the same packet always
        // lands in the same scope however the receiver is configured. A
        // second trusted signer therefore cannot re-sign a packet into its
        // own scope (check_signer_binding / the AEAD reject it), while
        // independent senders no longer share one counter.
        // Both components are fixed-length hex with a distinct prefix, so
        // the encoding is unambiguous.
        std::string sender;
        if (p.signer_ed25519_pk.has_value()) {
            sender += "e" + hexify(*p.signer_ed25519_pk);
        }
        if (p.signer_pqc_id.has_value()) {
            sender += "q" + hexify(*p.signer_pqc_id);
        }
        // An unbound packet is rejected by check_signer_binding before
        // check()/commit() run; the sender scope stays empty and both
        // refuse it rather than fall back to a scope shared by all senders.
        if (!sender.empty()) {
            r.sender_scope_ = std::move(sender);
        }
        // The session id is hex-encoded so arbitrary bytes (newline, ':',
        // '&', "-") cannot corrupt or collide in the ReplayDB key encoding.
        if (!opts.session_id.empty()) {
            r.session_scope_ = "h:" + hexify(std::span{
                reinterpret_cast<const std::uint8_t*>(opts.session_id.data()),
                opts.session_id.size()});
        }
        return r;
    }

    [[nodiscard]] static Status check(const ReplayState& r) {
        if (r.db_ == nullptr) {
            return ok();
        }
        if (!r.sender_scope_.has_value()) {
            return err(ErrorCode::SignerBindingMismatch,
                       "packet carries no signer binding");
        }
        // Any gap is accepted, and silently: with clock counters (every
        // sender without a DB) almost every packet jumps by more than a
        // millisecond's worth, so a gap warning fired on nearly every packet
        // and could no longer flag anything.
        const std::uint64_t last = r.db_->get_scoped(r.rx_scope_, r.sender_scope_, r.session_scope_);
        if (r.counter_ <= last) {
            return err(ErrorCode::ReplayDetected,
                       "replay detected: counter too small");
        }
        return ok();
    }

    [[nodiscard]] static Status accept(ReplayState& r, ReplayCommit when) {
        if (r.db_ == nullptr) {
            return ok();
        }
        r.status_ = ReplayStatus::Pending;
        if (when == ReplayCommit::Deferred) {
            return ok();
        }
        return r.commit();
    }
};

ReplayState::ReplayState(ReplayState&& other) noexcept
    : status_{std::exchange(other.status_, ReplayStatus::NotChecked)},
      db_{std::exchange(other.db_, nullptr)},
      rx_scope_{std::move(other.rx_scope_)},
      sender_scope_{std::move(other.sender_scope_)},
      session_scope_{std::move(other.session_scope_)},
      counter_{std::exchange(other.counter_, 0)} {}

ReplayState& ReplayState::operator=(ReplayState&& other) noexcept {
    if (this != &other) {
        status_        = std::exchange(other.status_, ReplayStatus::NotChecked);
        db_            = std::exchange(other.db_, nullptr);
        rx_scope_      = std::move(other.rx_scope_);
        sender_scope_  = std::move(other.sender_scope_);
        session_scope_ = std::move(other.session_scope_);
        counter_       = std::exchange(other.counter_, 0);
    }
    return *this;
}

Status ReplayState::commit() {
    if (status_ != ReplayStatus::Pending) {
        return ok();
    }
    if (db_ == nullptr || !sender_scope_.has_value()) {
        return err(ErrorCode::SignerBindingMismatch,
                   "packet carries no signer binding");
    }
    // advance_scoped checks and raises the counter under the store's lock:
    // of two decrypts of one packet sharing the DB, only one gets here
    // first. A write that fails rolls the counter back and throws; the
    // status then stays Pending.
    if (!db_->advance_scoped(rx_scope_, sender_scope_, session_scope_, counter_)) {
        return err(ErrorCode::ReplayDetected,
                   "replay detected: counter already accepted");
    }
    status_ = ReplayStatus::Recorded;
    return ok();
}

namespace {

/// Receiver side, once the sender is authenticated and the AEAD key is
/// derived: open the AEAD, then record (or defer) the replay counter.
/// The plaintext is wiped on every path that does not return it.
[[nodiscard]] Result<DecryptedPacket> open_and_accept(const AeadKey& key, const Packet& p,
                                                      const DecryptOptions& opts,
                                                      SenderIdentity sender, ReplayState replay) {
    const Bytes associated = aead_associated_data(p);
    auto pt = aead_decrypt_xchacha(key, p.nonce, associated, p.ciphertext);
    if (!pt) {
        return std::unexpected{pt.error()};
    }
    SecretBytes plaintext{std::move(*pt)};
    if (plaintext.size() > 1024 * 1024) {
        return err(ErrorCode::PacketFieldOversized,
                   "decrypted plaintext too large");
    }
    // Only an authenticated packet may advance the replay counter, and
    // with ReplayCommit::Deferred only the caller's commit() does.
    if (auto s = detail::ReplayStateAccess::accept(replay, opts.replay_commit); !s) {
        return std::unexpected{s.error()};
    }
    return DecryptedPacket{std::move(plaintext), std::move(sender), std::move(replay)};
}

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

    auto eph = gen_x25519();
    SecretGuard eph_guard{eph.sk.data(), eph.sk.size()};

    auto key = derive_tx_key_client(eph.pk, eph.sk.bytes(), receiver_x25519_pk);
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
        // next_scoped reads, increments and persists under one lock: a get()
        // then set() pair let two threads sharing the DB send the same counter.
        // The receiver-only scope is the key the old get()/set() used, so
        // existing sender DBs continue their sequence.
        p.counter = opts.replay_db->next_scoped("tx:" + hexify(receiver_x25519_pk),
                                                std::nullopt, std::nullopt);
    } else {
        p.counter = next_clock_counter();
    }

    // use_ratchet is deprecated (NKX-AUD-007) but honored until the next
    // packet version; this is the library's only read of it. The extra DH
    // is with the receiver's long-term key: no forward secrecy.
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
    const bool extra_dh = opts.use_ratchet;
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
    if (extra_dh) {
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
        // key_guard wipes the mixed *key at function exit; wipe the
        // intermediate copy ratchet_mix handed back right after we adopt it.
        *key = *mixed;
        side_channel::secure_zero_memory(mixed->data(), mixed->size());
    }

    p.aad = opts.aad;
    // Signer identities go into the header before the AD is computed.
    if (auto s = bind_signers(p, opts); !s) {
        return std::unexpected{s.error()};
    }
    const Bytes associated = aead_associated_data(p);
    auto ct = aead_encrypt_xchacha(*key, p.nonce, associated, plaintext);
    if (!ct) {
        return std::unexpected{ct.error()};
    }
    p.ciphertext = std::move(*ct);

    if (auto s = attach_signatures(p, opts); !s) {
        return std::unexpected{s.error()};
    }

    auto out = serialize(p);
    // eph_guard / key_guard wipe eph.sk and *key on the way out.
    return out;
}

Result<DecryptedPacket> decrypt_packet(
    const std::array<std::uint8_t, crypto_kx_PUBLICKEYBYTES>& receiver_x25519_pk,
    const std::array<std::uint8_t, crypto_kx_SECRETKEYBYTES>& receiver_x25519_sk,
    const Bytes& packet_bytes,
    const DecryptOptions& opts)
{
    check_sodium();

    // Before the packet is parsed: a receiver with no usable sender policy
    // accepts nothing (NKX-AUD-006).
    if (auto s = check_decrypt_options(opts); !s) {
        return std::unexpected{s.error()};
    }

    auto parsed = deserialize(packet_bytes);
    if (!parsed) {
        return std::unexpected{parsed.error()};
    }
    Packet p = std::move(*parsed);

    auto sender = authenticate_sender(p, opts);
    if (!sender) {
        return std::unexpected{sender.error()};
    }

    if (opts.min_rotation_id.has_value() && p.rotation_id < *opts.min_rotation_id) {
        return err(ErrorCode::RotationStale, "stale rotation_id: reject message");
    }

    ReplayState replay =
        detail::ReplayStateAccess::prepare(opts, "rx:" + hexify(receiver_x25519_pk), p);
    if (auto s = detail::ReplayStateAccess::check(replay); !s) {
        return std::unexpected{s.error()};
    }

    auto key = derive_rx_key_server(p.eph_pk, receiver_x25519_pk, receiver_x25519_sk);
    if (!key) {
        return std::unexpected{key.error()};
    }
    SecretGuard key_guard{key->data(), key->size()};

    // v4 packets made with the deprecated --ratchet / use_ratchet stay
    // readable until the next packet version (NKX-AUD-007). The extra DH
    // uses only the receiver's long-term key: no forward secrecy.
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
        // key_guard wipes the mixed *key at function exit; wipe the
        // intermediate copy ratchet_mix handed back right after we adopt it.
        *key = *mixed;
        side_channel::secure_zero_memory(mixed->data(), mixed->size());
    }

    // key_guard wipes *key on the way out.
    return open_and_accept(*key, p, opts, std::move(*sender), std::move(replay));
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
        // Atomic take-next, as in encrypt_packet.
        p.counter = opts.replay_db->next_scoped("tx-kem:" + hexify(pk_prefix),
                                                std::nullopt, std::nullopt);
    } else {
        p.counter = next_clock_counter();
    }

    p.aad = opts.aad;
    // Signer identities go into the header before the AD is computed.
    if (auto s = bind_signers(p, opts); !s) {
        return std::unexpected{s.error()};
    }
    const Bytes associated = aead_associated_data(p);
    auto ct = aead_encrypt_xchacha(*key, p.nonce, associated, plaintext);
    if (!ct) {
        return std::unexpected{ct.error()};
    }
    p.ciphertext = std::move(*ct);

    if (auto s = attach_signatures(p, opts); !s) {
        return std::unexpected{s.error()};
    }

    auto out = serialize(p);
    // key_guard wipes *key on the way out.
    return out;
}

Result<DecryptedPacket> decrypt_packet_kem(
    const std::vector<std::uint8_t>& receiver_pk,
    const std::vector<std::uint8_t>& receiver_sk,
    const Bytes& packet_bytes,
    const DecryptOptions& opts)
{
    check_sodium();

    // Before the packet is parsed: a receiver with no usable sender policy
    // accepts nothing (NKX-AUD-006).
    if (auto s = check_decrypt_options(opts); !s) {
        return std::unexpected{s.error()};
    }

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

    auto sender = authenticate_sender(p, opts);
    if (!sender) {
        return std::unexpected{sender.error()};
    }

    if (opts.min_rotation_id.has_value() && p.rotation_id < *opts.min_rotation_id) {
        return err(ErrorCode::RotationStale, "stale rotation_id: reject message");
    }

    const auto pk_prefix = std::span{receiver_pk}.first(
        std::min<std::size_t>(receiver_pk.size(), 32));
    ReplayState replay =
        detail::ReplayStateAccess::prepare(opts, "rx-kem:" + hexify(pk_prefix), p);
    if (auto s = detail::ReplayStateAccess::check(replay); !s) {
        return std::unexpected{s.error()};
    }

    pqc::KEMCiphertext ct;
    ct.type = kem_type;
    // No out-of-band version: the hybrid KEM ciphertext carries its own
    // version byte, which decapsulate() checks (a stale one is a
    // KemDecapsulateFailed below).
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

    // key_guard wipes *key on the way out.
    return open_and_accept(*key, p, opts, std::move(*sender), std::move(replay));
}

}  // namespace nocturne
