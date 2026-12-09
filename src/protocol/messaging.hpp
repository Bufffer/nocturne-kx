/// @file messaging.hpp
/// @brief High-level encrypt/decrypt entry points for Nocturne packets.
///
/// Bridges the wire format in @c packet.hpp with the crypto primitives in
/// @c kdf.hpp / @c aead.hpp / @c signing.hpp into a single one-call API
/// that handles AEAD key derivation, optional classical and/or PQC
/// signatures, and optional replay-DB counter tracking. Packets have no
/// forward secrecy; the deprecated @c EncryptOptions::use_ratchet never
/// changed that.
///
/// Two pairs:
///   - @ref encrypt_packet / @ref decrypt_packet for the classical
///     X25519 ECDH path.
///   - @ref encrypt_packet_kem / @ref decrypt_packet_kem for the KEM
///     path (hybrid X25519+ML-KEM-1024 or pure ML-KEM-1024).
///
/// Caller-supplied options live in @ref EncryptOptions and
/// @ref DecryptOptions aggregates so callers pick what they need by
/// designated initializer instead of relying on positional defaults.
///
/// Decrypt keeps three properties apart (NKX-AUD-006):
///   - ciphertext integrity: every packet it returns passed the AEAD tag
///     check, which covers the whole header, whoever sent it;
///   - sender authentication: @ref DecryptOptions::sender_policy, reported
///     in @ref DecryptedPacket::sender. By default a signer must be pinned;
///     anonymous senders are accepted only when the caller asks for it;
///   - replay protection: only with @ref DecryptOptions::replay_db, which
///     needs a pinned signer, reported in @ref DecryptedPacket::replay.
///
/// @par Thread safety
///   The only global state is the atomic clock counter senders use
///   without a replay DB (see @c EncryptOptions::replay_db). Otherwise
///   thread safety is delegated to whatever @c ReplayDB / @c HSMInterface
///   instance the caller passes through @c EncryptOptions::replay_db /
///   @c EncryptOptions::signer. A ReplayDB is shared between threads, not
///   between processes: it locks its store for as long as it exists.
/// @par Error contract (P6.1b)
///   The encrypt entry points return `Result<Bytes>`, the decrypt entry
///   points `Result<DecryptedPacket>`. Every adversarial or recoverable
///   failure is a typed @ref Error — AEAD auth failure, signature
///   mismatch, an unusable sender policy, replay regression, stale
///   rotation, malformed wire bytes, KEM type/size mismatch. Exceptions
///   are reserved for system faults: `sodium_init` failure
///   (@c check_sodium throws), HSM key-file I/O, a replay-DB write that
///   fails, `std::bad_alloc`.

#pragma once

#include "packet.hpp"
#include "../core/types.hpp"
#include "../hsm/inline/hsm_interface.hpp"
#include "../pqc/kem/kem_interface.hpp"
#include "../security/inline/replay_db.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <sodium.h>

namespace nocturne {

// EncryptOptions keeps the deprecated use_ratchet member until the next
// packet version. GCC and Clang report a use of it inside every implicitly
// defined copy or move of the struct, so code that only copies the options
// would be warned about a member it never named. Those implicit members are
// reported at this definition, which is all the pragma below covers: naming
// use_ratchet anywhere else still warns.
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif

/// @brief Optional knobs for @ref encrypt_packet and @ref encrypt_packet_kem.
///
/// All fields are optional; the default-constructed value produces an
/// unsigned, untracked packet with no AAD and rotation_id 0.
struct EncryptOptions {
    /// Associated data forwarded to the AEAD; receiver must supply the
    /// same bytes via the packet to authenticate decryption.
    Bytes aad;

    /// Key-rotation counter, opaque to the protocol but checked against
    /// @c DecryptOptions::min_rotation_id on the receive side.
    std::uint32_t rotation_id{0};

    /// Deprecated (NKX-AUD-007); removed with the next packet version.
    /// Mixes a second ephemeral DH share into the AEAD key and sets
    /// @c FLAG_HAS_RATCHET. Despite the name it is not a ratchet and gives
    /// NO forward secrecy: the extra DH is with the receiver's same
    /// long-term X25519 key, so whoever obtains that key recomputes it from
    /// the public ratchet_pk in the packet, and nothing carries over from
    /// one packet to the next. Leave it false: that changes nothing else.
    /// The CLI no longer sets it (encrypt refuses --ratchet); decrypt keeps
    /// reading v4 packets that carry the flag. Honored by
    /// @ref encrypt_packet; ignored by @ref encrypt_packet_kem.
    [[deprecated("use_ratchet never gave forward secrecy (NKX-AUD-007) and is "
                 "removed with the next packet version; leave it false")]]
    bool use_ratchet{false};

    /// Optional classical Ed25519 signer. When set, the packet is bound to
    /// the signer's public key (@c FLAG_HAS_SIGNER_ED, inside the AEAD
    /// associated data), carries @c FLAG_HAS_SIG, and the receiver can pin
    /// the signer via @c DecryptOptions::expected_signer_ed25519_pk. The
    /// HSM must report its public key (else @c HsmKeyNotFound), and a
    /// public key that does not match the signing key is rejected with
    /// @c SignerBindingMismatch.
    HSMInterface* signer{nullptr};

    /// Source of the packet counter, which receivers with a replay DB
    /// require to strictly increase per (signer, session).
    ///
    /// When set, the sender takes the next value of one sequence per
    /// receiver key (1, 2, 3, ...; shared by all sessions and signers).
    /// The read, the increment and the write happen under the DB's lock,
    /// so threads sharing the DB never send the same counter. Processes
    /// cannot share one DB file at the same time: a ReplayDB holds the
    /// file's lock from construction to destruction, and another process
    /// (or a second ReplayDB on the same file) waits up to
    /// @c ReplayDB::kLockWait and then fails. Share one ReplayDB between
    /// threads, or run the processes one after another.
    ///
    /// When null, the counter is the wall-clock time in microseconds
    /// since the Unix epoch (@c std::chrono::system_clock), raised to the
    /// previous value + 1 when needed, so it strictly increases within
    /// the process. Assumption: the system clock never goes back across
    /// restarts (no backward NTP step, manual change or RTC reset). If it
    /// does, or if a process restarts while its counter is still ahead of
    /// the clock (possible only after bursts above one packet per
    /// microsecond), receivers reject the new packets as replays until
    /// the clock passes the last counter they accepted. The counter also
    /// reveals the sender's clock at encryption time. Do not move a sender
    /// from clock counters to a DB for a receiver that already saw them:
    /// DB counters start at 1 and would be rejected. For the same reason a
    /// sender DB must not be lost or re-created: its counters start at 1
    /// again, and every receiver that accepted the old ones rejects the
    /// new ones for good. Recovery takes a new signing key (a fresh scope
    /// at each receiver) or a new receiver DB, which accepts every earlier
    /// packet again.
    ///
    /// The counter is taken, and the DB written, before the signer is
    /// checked: an encrypt that then fails (@c HsmUnhealthy,
    /// @c HsmKeyNotFound, a PQC key-size mismatch) uses up one counter
    /// value and one DB write. Receivers accept the gap.
    ReplayDB* replay_db{nullptr};

    /// Discriminator bound into signature transcripts and replay-counter
    /// scoping; opaque to the protocol.
    std::string session_id;

    /// Optional PQ signature config. When set, the packet additionally
    /// carries @c FLAG_HAS_PQC_SIG and is bound to the signer's key id
    /// (@c FLAG_HAS_SIGNER_PQC). @c PqcSignerConfig::public_key is
    /// required (@c SignatureKeySizeMismatch otherwise) and must match the
    /// secret key (@c SignerBindingMismatch otherwise).
    const PqcSignerConfig* pqc_signer{nullptr};
};

#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

/// @brief Whom @ref decrypt_packet and @ref decrypt_packet_kem accept a
///        packet from (NKX-AUD-006).
enum class SenderPolicy : std::uint8_t {
    /// The default. At least one signer must be pinned
    /// (@c DecryptOptions::expected_signer_ed25519_pk and/or
    /// @c DecryptOptions::pqc_verifier); the packet must be bound to every
    /// pinned signer and carry a valid signature by each. With no pin,
    /// decrypt fails with @c SenderPolicyInvalid before it parses the
    /// packet, so a default-constructed @ref DecryptOptions accepts nothing.
    RequirePinned,
    /// Accept packets from anyone who has the receiver's public key, for
    /// example a drop box. Must be chosen explicitly and cannot be combined
    /// with a pin (@c SenderPolicyInvalid). The result claims nothing about
    /// the sender: @ref SenderIdentity::authenticated() is false. Signatures
    /// and signer bindings in the packet must still agree (see
    /// @ref decrypt_packet), so an invalid, unverifiable or stripped
    /// signature is rejected here too.
    AllowAnonymous,
};

/// @brief When decrypt records an accepted packet's counter in
///        @c DecryptOptions::replay_db.
enum class ReplayCommit : std::uint8_t {
    /// Before decrypt returns (the default). If the caller then fails to
    /// store the plaintext, the packet is used up and its message lost.
    Immediate,
    /// Only when the caller calls @ref ReplayState::commit(), once the
    /// plaintext is safe: decrypt checks the counter and returns
    /// @ref ReplayStatus::Pending. A result dropped without a commit
    /// records nothing, so the same packet is accepted again later.
    /// Keep the same ReplayDB open from decrypt to commit(): it holds the
    /// store's inter-process lock for its lifetime, so no other process can
    /// accept the packet in between. Threads sharing that ReplayDB may both
    /// see Pending for one packet; only the first commit() succeeds.
    Deferred,
};

/// @brief Optional knobs for @ref decrypt_packet and @ref decrypt_packet_kem.
///
/// The default-constructed value is not usable on its own: it requires a
/// pinned sender and pins none, so decrypt refuses it with
/// @c SenderPolicyInvalid. Pin a signer, or choose
/// @c SenderPolicy::AllowAnonymous explicitly.
struct DecryptOptions {
    /// Whom to accept packets from; see @ref SenderPolicy.
    SenderPolicy sender_policy{SenderPolicy::RequirePinned};

    /// When set, require the packet to be bound to this Ed25519 key
    /// (@c FLAG_HAS_SIGNER_ED, else @c SignerBindingMismatch) and to carry
    /// a valid classical signature by it. An unsigned packet against a
    /// pinned signer is rejected. A packet validly signed by the other
    /// Ed25519 key it is bound to, whose other signatures check out too
    /// (see @ref decrypt_packet), gives @c UnexpectedSigner, whose message
    /// names both keys by @ref key_fingerprint.
    std::optional<std::array<std::uint8_t, crypto_sign_PUBLICKEYBYTES>>
        expected_signer_ed25519_pk;

    /// Optional on-disk counter tracker. When set, packets with a
    /// counter ≤ the stored value are rejected as replays. Requires a
    /// pinned sender (@c expected_signer_ed25519_pk and/or
    /// @c pqc_verifier); otherwise decryption fails closed before the
    /// packet is parsed. The sender policy is checked first: under the
    /// default @c SenderPolicy::RequirePinned a missing pin gives
    /// @c ErrorCode::SenderPolicyInvalid, so
    /// @c ErrorCode::ReplaySenderUnauthenticated is what a replay_db under
    /// @c SenderPolicy::AllowAnonymous gives. Counters are scoped
    /// per (receiver, signer binding, session_id) and are advanced only
    /// after the sender is authenticated and the AEAD tag verifies (and,
    /// with @c ReplayCommit::Deferred, only by @ref ReplayState::commit()).
    /// The signer binding is the packet's
    /// AEAD- and signature-covered signer identity, so independent
    /// senders have independent counters and a packet cannot be re-signed
    /// into another signer's scope. Concurrent receivers share one
    /// ReplayDB object (threads); another process cannot open the same
    /// file while one holds it (see @c EncryptOptions::replay_db).
    ReplayDB* replay_db{nullptr};

    /// When the counter of an accepted packet is recorded in
    /// @c replay_db; see @ref ReplayCommit.
    ReplayCommit replay_commit{ReplayCommit::Immediate};

    /// Reject packets whose @c rotation_id is below this floor.
    std::optional<std::uint32_t> min_rotation_id;

    /// Discriminator bound into signature transcripts and replay-counter
    /// scoping; opaque to the protocol.
    std::string session_id;

    /// Optional PQ signature verifier. When set, require the packet to be
    /// bound to this key (@c FLAG_HAS_SIGNER_PQC carrying its
    /// @ref pqc_signer_id, else @c SignerBindingMismatch) and verify
    /// @c FLAG_HAS_PQC_SIG. Orthogonal to @c expected_signer_ed25519_pk.
    const PqcVerifierConfig* pqc_verifier{nullptr};
};

/// @brief A PQC signer that decrypt verified against its pin.
struct VerifiedPqcSigner {
    pqc::SigType                 type;    ///< The pinned scheme.
    std::array<std::uint8_t, 32> key_id;  ///< @ref pqc_signer_id of the pinned public key.
};

/// @brief Who sent a packet, as far as decrypt established it.
///
/// Only pinned signers are reported, each only when the packet is bound to
/// it and carries a valid signature by it. Under @c RequirePinned that is
/// every pinned signer. A signature by a key nobody pinned proves nothing
/// about the sender (anyone can make a key and sign with it), so under
/// @c AllowAnonymous a packet signed by and bound to an unpinned Ed25519
/// key is accepted when that signature verifies, but the key is not
/// reported: the sender is anonymous.
struct SenderIdentity {
    /// The pinned Ed25519 key, when it verified.
    std::optional<std::array<std::uint8_t, crypto_sign_PUBLICKEYBYTES>> ed25519_pk;
    /// The pinned PQC signer, when it verified.
    std::optional<VerifiedPqcSigner> pqc;

    /// True when a pinned signer verified; false means anonymous, which
    /// only @c SenderPolicy::AllowAnonymous accepts.
    [[nodiscard]] bool authenticated() const noexcept {
        return ed25519_pk.has_value() || pqc.has_value();
    }
};

/// @brief What decrypt did against replays, a property separate from
///        sender authentication and ciphertext integrity.
enum class ReplayStatus : std::uint8_t {
    /// No replay DB: nothing stops the same packet from decrypting again.
    NotChecked,
    /// The counter was above the stored one and has been recorded.
    Recorded,
    /// @c ReplayCommit::Deferred: the counter was above the stored one when
    /// decrypt checked it; @ref ReplayState::commit() records it.
    Pending,
};

namespace detail {
struct ReplayStateAccess;  // messaging.cpp builds ReplayState values.
}  // namespace detail

/// @brief The replay half of a decrypt result: the status and, while it is
///        @c ReplayStatus::Pending, the counter still to be recorded.
///
/// Move-only; a moved-from object is @c NotChecked and records nothing. The
/// @c ReplayDB given to decrypt must outlive a pending ReplayState.
class ReplayState {
  public:
    ReplayState() noexcept = default;
    ReplayState(ReplayState&& other) noexcept;
    ReplayState& operator=(ReplayState&& other) noexcept;
    ReplayState(const ReplayState&)            = delete;
    ReplayState& operator=(const ReplayState&) = delete;
    ~ReplayState()                             = default;

    [[nodiscard]] ReplayStatus status() const noexcept { return status_; }

    /// @brief Record the pending counter (@c ReplayCommit::Deferred).
    ///
    /// Call it once the plaintext is stored safely, before the plaintext is
    /// released or used. On success the status becomes @c Recorded. A
    /// status other than @c Pending makes this a no-op that succeeds.
    /// @return @c ReplayDetected when a decrypt sharing the ReplayDB
    ///         recorded this counter, or a higher one, first: the packet is
    ///         then not accepted and the plaintext must be discarded.
    /// @par Exception safety: Strong. Throws what @c ReplayDB throws when it
    ///      cannot write its store; nothing is recorded and the status stays
    ///      @c Pending.
    [[nodiscard]] Status commit();

  private:
    friend struct detail::ReplayStateAccess;

    ReplayStatus               status_{ReplayStatus::NotChecked};
    ReplayDB*                  db_{nullptr};
    std::string                rx_scope_;
    std::optional<std::string> sender_scope_;
    std::optional<std::string> session_scope_;
    std::uint64_t              counter_{0};
};

/// @brief A packet that decrypt accepted.
///
/// Move-only (the plaintext is a @ref SecretBytes, wiped when destroyed).
struct DecryptedPacket {
    /// The plaintext. With @c ReplayStatus::Pending, do not release it
    /// before @c replay.commit() succeeded.
    SecretBytes    plaintext;
    /// Who sent the packet: the pinned signers that verified, or anonymous.
    SenderIdentity sender;
    /// What was done against replays.
    ReplayState    replay;
};

/// @brief Encrypt @p plaintext to @p receiver_x25519_pk using classical
///        X25519 ECDH.
///
/// @pre `sodium_init()` succeeded (guaranteed by @ref check_sodium at startup).
/// @pre `receiver_x25519_pk` is a valid 32-byte X25519 public key (all-zero
///      is rejected by libsodium's key-exchange step at runtime).
/// @pre If `opts.signer` is non-null it must be healthy (`is_healthy()` true)
///      and must have an active key loaded.
/// @pre If `opts.replay_db` is non-null the counter file is readable/writable.
/// @return Serialized wire-format packet ready to transmit, or:
///         - @c ErrorCode::KeyAgreementFailed — X25519 stage rejected,
///         - @c ErrorCode::HsmUnhealthy — @c opts.signer unhealthy,
///         - KDF / AEAD / serialize errors propagated from the
///           primitives (1xx / 2xx).
[[nodiscard]] Result<Bytes> encrypt_packet(
    const std::array<std::uint8_t, crypto_kx_PUBLICKEYBYTES>& receiver_x25519_pk,
    const Bytes& plaintext,
    const EncryptOptions& opts = {});

/// @brief Decrypt a packet previously produced by @ref encrypt_packet.
///
/// Sender rules (NKX-AUD-006, NC-12). Under either policy every signature
/// the packet carries must verify and must match a signer binding, and
/// every binding must come with its signature:
///   - a pinned signer: the packet is bound to it and its signature
///     verifies against the pin;
///   - a pinned Ed25519 signer whose signature does not verify: when the
///     packet is bound to another Ed25519 key, the signature verifies
///     under that key, and the packet either carries no PQC signature and
///     no PQC binding, or is bound to the pinned PQC signer and carries a
///     PQC signature that verifies under it, another key signed the packet
///     (@c UnexpectedSigner, naming both keys). Otherwise it is
///     @c SignatureVerifyFailed: a damaged or forged signature, a PQC
///     signature stripped or added on the way (the signature blocks are
///     outside what the Ed25519 signature and the AEAD cover), or a PQC
///     signature the receiver cannot verify. A pinned PQC signer has no
///     such distinction: the packet carries only the PQC key id, so a
///     signature by another PQC key is @c SignatureVerifyFailed;
///   - an Ed25519 signature that is not pinned (AllowAnonymous, or only a
///     PQC pin): it verifies against the bound key in the packet;
///   - a PQC signature that is not pinned cannot be verified (the packet
///     carries only the key id), so it is rejected;
///   - a binding without its signature, or a signature without its
///     binding, is rejected. The signature flags are outside the AEAD
///     associated data but the bindings are inside, so this is how a
///     stripped signature is detected.
///
/// @pre `receiver_x25519_pk` / `receiver_x25519_sk` form a matching X25519
///      keypair (mismatched pairs produce @c AeadAuthFailed, not UB).
/// @pre `packet_bytes` must NOT have @c FLAG_HAS_PQC_KEM set; use
///      @ref decrypt_packet_kem for KEM packets.
/// @return The plaintext with the verified sender and the replay status,
///         or (no plaintext at all):
///         - @c ErrorCode::SenderPolicyInvalid — no pin under
///           @c RequirePinned, or a pin under @c AllowAnonymous; reported
///           before the packet is parsed,
///         - @c ErrorCode::ReplaySenderUnauthenticated — @c replay_db
///           set without a pinned signer; also before parsing,
///         - wire-format errors (2xx) from @ref deserialize,
///         - @c ErrorCode::SignerBindingMismatch — packet not bound to
///           the pinned signer identity, or a signature without a binding,
///         - @c ErrorCode::SignatureMissing — a pinned signer's signature,
///           or the signature of a bound signer, is missing,
///         - @c ErrorCode::SignatureVerifyFailed /
///           @c SignatureTypeMismatch — a signature does not verify,
///         - @c ErrorCode::UnexpectedSigner — the pinned Ed25519 signer did
///           not sign the packet, the other Ed25519 key it is bound to did,
///           and its other signatures check out; the message names both
///           keys. Like every sender error it is decided before the AEAD,
///           from the signatures alone, so it does not mean the packet
///           would decrypt: one that key's holder made for another
///           receiver, signed over a damaged ciphertext, or re-signed after
///           binding another sender's packet to its key gives it too,
///         - @c ErrorCode::SignatureUnverifiable — a PQC signature
///           without a pinned PQC verifier,
///         - @c ErrorCode::RotationStale — @c rotation_id below
///           @c opts.min_rotation_id,
///         - @c ErrorCode::ReplayDetected — counter ≤ last seen,
///         - @c ErrorCode::AeadAuthFailed — tag rejected (this includes
///           any modification of a header field; see
///           @ref aead_associated_data).
///         A failure never changes the replay DB.
[[nodiscard]] Result<DecryptedPacket> decrypt_packet(
    const std::array<std::uint8_t, crypto_kx_PUBLICKEYBYTES>& receiver_x25519_pk,
    const std::array<std::uint8_t, crypto_kx_SECRETKEYBYTES>& receiver_x25519_sk,
    const Bytes& packet_bytes,
    const DecryptOptions& opts = {});

/// @brief Encrypt @p plaintext using the post-quantum KEM path.
///
/// @pre `kem_type != KEMType::CLASSIC_X25519` — use @ref encrypt_packet for
///      X25519; this function returns @c KemTypeUnknown for that value.
/// @pre `receiver_pk` size must match `kem_type`'s public key size (1600 B
///      for hybrid, 1568 B for pure ML-KEM-1024); mismatch → @c KemSizeMismatch.
/// @param kem_type Must be a non-classical type
///                 (@c pqc::KEMType::HYBRID_X25519_MLKEM1024 or
///                 @c pqc::KEMType::PURE_MLKEM1024). Passing
///                 @c CLASSIC_X25519 yields @c ErrorCode::KemTypeUnknown
///                 — use @ref encrypt_packet instead.
/// @return Serialized packet, or @c KemTypeUnknown / @c KemSizeMismatch /
///         @c KemEncapsulateFailed plus the same
///         primitive errors as @ref encrypt_packet.
[[nodiscard]] Result<Bytes> encrypt_packet_kem(
    pqc::KEMType kem_type,
    const std::vector<std::uint8_t>& receiver_pk,
    const Bytes& plaintext,
    const EncryptOptions& opts = {});

/// @brief Decrypt a packet previously produced by @ref encrypt_packet_kem.
///        The KEM type is recovered from the packet header.
///
/// @pre `packet_bytes` must have @c FLAG_HAS_PQC_KEM set; use
///      @ref decrypt_packet for classical X25519 packets.
/// @pre `receiver_pk` / `receiver_sk` must match the KEM type encoded in the
///      packet header (size mismatch → @c KemSizeMismatch, not UB).
///
/// The sender rules and the result are those of @ref decrypt_packet.
///
/// @return The plaintext with the verified sender and the replay status,
///         or @c PacketFlagInconsistent (not a KEM packet /
///         X25519 mislabeled as PQC), @c KemTypeUnknown (adversarial
///         type byte not compiled in), @c KemSizeMismatch,
///         @c KemDecapsulateFailed, plus the same sender-policy /
///         signature / replay / rotation / AEAD errors as
///         @ref decrypt_packet.
[[nodiscard]] Result<DecryptedPacket> decrypt_packet_kem(
    const std::vector<std::uint8_t>& receiver_pk,
    const std::vector<std::uint8_t>& receiver_sk,
    const Bytes& packet_bytes,
    const DecryptOptions& opts = {});

}  // namespace nocturne
