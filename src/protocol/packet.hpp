/// @file packet.hpp
/// @brief Nocturne-KX packet wire format: data types and serialize /
///        deserialize free functions.
///
/// The on-wire layout (current @c VERSION = 0x04):
///
/// @code
///   +------------------------------------------------------------+
///   | 1B version                                                 |
///   | 1B flags (bitmask of nocturne::Flag)                       |
///   | 4B LE rotation_id                                          |
///   | 32B eph_pk         (zeroed when FLAG_HAS_PQC_KEM is set)   |
///   | 24B nonce          (XChaCha20-Poly1305 NPUBBYTES)          |
///   | 8B  LE counter     (monotonic per-sender)                  |
///   |                                                            |
///   | if FLAG_HAS_RATCHET:                                       |
///   |   32B ratchet_pk                                           |
///   |                                                            |
///   | if FLAG_HAS_SIGNER_ED:                                     |
///   |   32B signer_ed25519_pk (signer binding)                   |
///   |                                                            |
///   | if FLAG_HAS_SIGNER_PQC:                                    |
///   |   32B signer_pqc_id    (see pqc_signer_id)                 |
///   |                                                            |
///   | if FLAG_HAS_PQC_KEM:                                    |
///   |   1B pqc_kem_type                                          |
///   |   4B LE pqc_kem_ct_len                                     |
///   |   N  pqc_kem_ct       (≤ MAX_PQC_KEM_CT_SIZE)              |
///   |                                                            |
///   | 4B LE aad_len                                              |
///   | 4B LE ciphertext_len                                       |
///   | aad_len bytes        (associated data)                     |
///   | ciphertext_len bytes (AEAD ct, includes Poly1305 tag)      |
///   |                                                            |
///   | if FLAG_HAS_PQC_SIG:                                       |
///   |   1B pqc_sig_type                                          |
///   |   4B LE pqc_sig_len                                        |
///   |   N  pqc_sig         (≤ MAX_PQC_SIG_SIZE)                  |
///   |                                                            |
///   | if FLAG_HAS_SIG:                                           |
///   |   64B Ed25519 signature                                    |
///   +------------------------------------------------------------+
/// @endcode
///
/// **Canonical signing region.** When a signer signs the packet, the
/// region under signature is the byte sequence produced by
/// @ref serialize on a copy of the packet with **all** signature flags
/// cleared and the corresponding payload fields zeroed/cleared. This
/// guarantees that adding or removing a signature variant does not
/// invalidate the other.
///
/// **Versioning.** @ref VERSION is bumped only on a backward-
/// incompatible wire change. New optional fields are added via new
/// @ref Flag bits without a version bump; old peers reject unknown bits
/// because the deserializer's trailing-bytes check fails when an
/// unknown flag pulls in bytes the parser doesn't consume.
///
/// @version 1.0.0
/// @par Thread safety
///   Functions in this header are pure (no shared mutable state). The
///   @ref Packet type is a value record; copies and moves are safe
///   across threads.

#pragma once

#include "../core/byte_span.hpp"
#include "../core/result.hpp"
#include "../core/flags.hpp"
#include "../core/secret.hpp"
#include "../core/types.hpp"
#include "../pqc/sig/sig_interface.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <type_traits>
#include <sodium.h>

namespace nocturne {

/// @brief Packet value record carried over the wire.
///
/// All optional fields are populated only when the corresponding @ref
/// Flag bit is set in @c flags. The structure is a plain aggregate; use
/// designated-initializer construction when building from scratch and
/// reserve the @c serialize / @c deserialize free functions for I/O.
///
/// **Invariants** (enforced by @ref serialize):
///   - @c (flags & HasSig) implies @c signature.has_value().
///   - @c (flags & HasRatchet) implies @c ratchet_pk.has_value().
///   - @c (flags & HasPqcKem) implies @c !pqc_kem_ct.empty() and
///     @c pqc_kem_ct.size() ≤ MAX_PQC_KEM_CT_SIZE.
///   - @c (flags & HasPqcSig) implies @c !pqc_sig.empty() and
///     @c pqc_sig.size() ≤ MAX_PQC_SIG_SIZE.
///   - @c (flags & HasSignerEd) iff @c signer_ed25519_pk.has_value(), and
///     @c (flags & HasSignerPqc) iff @c signer_pqc_id.has_value().
///   - No flag bit outside @c KNOWN_FLAGS_MASK is set.
// Wire contract: the v4 layout hard-codes these libsodium sizes (32B
// X25519 pk, 24B XChaCha20 nonce, 64B Ed25519 sig). If a libsodium
// upgrade ever changed them, serialized packets would silently become
// incompatible — fail the build instead.
static_assert(crypto_kx_PUBLICKEYBYTES == 32,
              "wire format expects 32-byte X25519 public keys");
static_assert(crypto_aead_xchacha20poly1305_ietf_NPUBBYTES == 24,
              "wire format expects 24-byte XChaCha20-Poly1305 nonces");
static_assert(crypto_sign_BYTES == 64,
              "wire format expects 64-byte Ed25519 signatures");

struct Packet {
    std::uint8_t                                                                 version{VERSION};
    std::uint8_t                                                                 flags{0};
    std::uint32_t                                                                rotation_id{0};
    std::array<std::uint8_t, crypto_kx_PUBLICKEYBYTES>                           eph_pk{};
    std::array<std::uint8_t, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES>       nonce{};
    std::uint64_t                                                                counter{0};
    std::optional<std::array<std::uint8_t, crypto_kx_PUBLICKEYBYTES>>            ratchet_pk;
    /// Signer binding: Ed25519 public key of the classical signer the packet
    /// was encrypted for. Present iff @c FLAG_HAS_SIGNER_ED.
    std::optional<std::array<std::uint8_t, crypto_sign_PUBLICKEYBYTES>>          signer_ed25519_pk;
    /// Signer binding: @ref pqc_signer_id of the PQC signer the packet was
    /// encrypted for. Present iff @c FLAG_HAS_SIGNER_PQC.
    std::optional<std::array<std::uint8_t, 32>>                                  signer_pqc_id;
    /// PQC KEM type code, matching @c nocturne::pqc::KEMType.
    std::uint8_t                                                                 pqc_kem_type{0};
    Bytes                                                                        pqc_kem_ct;
    Bytes                                                                        aad;
    /// AEAD ciphertext, includes the trailing Poly1305 tag.
    Bytes                                                                        ciphertext;
    std::optional<std::array<std::uint8_t, crypto_sign_BYTES>>                   signature;
    /// PQC sig type code, matching @c nocturne::pqc::SigType.
    std::uint8_t                                                                 pqc_sig_type{0};
    Bytes                                                                        pqc_sig;
};

/// @brief Caller-supplied parameters for the FLAG_HAS_PQC_SIG path.
///
/// The HSMInterface is Ed25519-only (returns a fixed 64-byte array), so
/// PQC signing currently bypasses the HSM abstraction and operates on
/// the in-memory secret key. A future revision can add a variable-size
/// @c HSMInterface::sign_pqc and route PQC keys through the same
/// adapter.
///
/// Move-only, because @c secret_key is a @ref SecretBytes (wiped on
/// destruction, emptied when moved from). Build it from an rvalue buffer,
/// e.g. `{type, std::move(sk), pk}`; an lvalue key does not convert, so a
/// copy of the secret has to be written out explicitly.
struct PqcSignerConfig {
    pqc::SigType type;
    SecretBytes  secret_key;  ///< Raw bytes; size validated by SignatureFactory.
    /// Matching public key. Required: the encrypt path binds
    /// @ref pqc_signer_id of this key into the packet and verifies its own
    /// signature against it, so a mismatched pair is rejected at encrypt.
    Bytes        public_key;
};
static_assert(!std::is_copy_constructible_v<PqcSignerConfig>);
static_assert(std::is_nothrow_move_constructible_v<PqcSignerConfig>);
static_assert(std::is_nothrow_move_assignable_v<PqcSignerConfig>);

/// @brief Caller-supplied parameters for the verify-side companion.
struct PqcVerifierConfig {
    pqc::SigType type;
    Bytes        public_key;  ///< Raw bytes; size validated by SignatureFactory.
};

// -----------------------------------------------------------------------
// Endian helpers
// -----------------------------------------------------------------------
// LE-encoded integers appear in several places (KEM ciphertext length,
// AAD length, ciphertext length, counter, rotation id, PQC sig length).
// These inline helpers keep the open-coded byte shuffling out of every
// call site.
// -----------------------------------------------------------------------

/// @brief Append @p v to @p out as four little-endian bytes.
constexpr void write_u32_le(Bytes& out, std::uint32_t v) {
    out.push_back(static_cast<std::uint8_t>(v & 0xff));
    out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xff));
    out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xff));
    out.push_back(static_cast<std::uint8_t>((v >> 24) & 0xff));
}

/// @brief Append @p v to @p out as eight little-endian bytes.
constexpr void write_u64_le(Bytes& out, std::uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        out.push_back(static_cast<std::uint8_t>((v >> (8 * i)) & 0xff));
    }
}

/// @brief Read four LE bytes from @p p as an unsigned 32-bit integer.
/// @par Pre  @p p points at a buffer of at least 4 readable bytes.
/// @par Post Return value equals @c p[0] | p[1]<<8 | p[2]<<16 | p[3]<<24.
[[nodiscard]] constexpr std::uint32_t read_u32_le(const std::uint8_t* p) noexcept {
    return static_cast<std::uint32_t>(p[0])
         | (static_cast<std::uint32_t>(p[1]) << 8)
         | (static_cast<std::uint32_t>(p[2]) << 16)
         | (static_cast<std::uint32_t>(p[3]) << 24);
}

/// @brief Read eight LE bytes from @p p as an unsigned 64-bit integer.
[[nodiscard]] constexpr std::uint64_t read_u64_le(const std::uint8_t* p) noexcept {
    std::uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v |= static_cast<std::uint64_t>(p[i]) << (8 * i);
    }
    return v;
}

// -----------------------------------------------------------------------
// Wire I/O
// -----------------------------------------------------------------------

/// @brief Serialize a Packet to its on-wire byte sequence.
///
/// @param p Packet to serialize. The invariants listed under @ref Packet
///          are checked; violations are returned as typed errors.
/// @return Owned byte buffer containing the serialized packet, or:
///         - @c ErrorCode::PacketFlagInconsistent — a flag bit is set
///           but the corresponding payload field is missing/empty,
///         - @c ErrorCode::PacketFieldOversized — a variable-length
///           field exceeds its cap (@ref MAX_PQC_KEM_CT_SIZE,
///           @ref MAX_PQC_SIG_SIZE).
///
/// @pre  None beyond a constructed @p p — invariant violations are
///       reported through the Result, not UB.
/// @post On success the buffer is consumable by @ref deserialize and
///       the round trip is byte-exact.
/// @par Thread safety: Pure function; no shared state.
/// @par Exception safety
///   No-throw on the protocol path; only `std::bad_alloc` from the
///   output-buffer allocation can propagate (system fault).
[[nodiscard]] Result<Bytes> serialize(const Packet& p);

/// @brief Parse an on-wire byte sequence into a Packet.
///
/// @param in Read-only byte view over the wire bytes.
/// @return Decoded packet, or:
///         - @c ErrorCode::PacketTruncated — bytes ran out mid-field or
///           the cursor arithmetic would overflow,
///         - @c ErrorCode::PacketUnknownVersion — outer version byte
///           not supported,
///         - @c ErrorCode::PacketFieldOversized — a declared field
///           length is zero where forbidden or exceeds its cap,
///         - @c ErrorCode::PacketTrailingBytes — input continues past
///           the last expected field.
///
/// @pre  None — the deserializer is the trust boundary for adversarial
///       input; every reject is a typed, expected outcome.
/// @post On success, the returned Packet satisfies every invariant
///       under @ref Packet.
/// @par Thread safety: Pure function; no shared state.
/// @par Exception safety
///   No-throw on the protocol path; only `std::bad_alloc` from
///   variable-length field allocation can propagate (system fault).
[[nodiscard]] Result<Packet> deserialize(BytesView in);

/// @brief AEAD associated data for a packet (wire v4).
///
/// Authenticates every header field the receiver acts on, so none of
/// them can be altered without failing the Poly1305 tag — even for
/// unsigned packets:
///
/// @code
///   "nocturne-pkt-aad-v4"
///   | 1B version | 1B flags (signature bits masked out)
///   | 4B LE rotation_id | 32B eph_pk | 24B nonce | 8B LE counter
///   | if HasRatchet:   32B ratchet_pk
///   | if HasSignerEd:  32B signer_ed25519_pk
///   | if HasSignerPqc: 32B signer_pqc_id
///   | if HasPqcKem:    1B pqc_kem_type | 4B LE ct_len | ct
///   | 4B LE aad_len | aad
/// @endcode
///
/// The signature flag bits are masked because signatures are attached
/// after encryption and cover the ciphertext themselves. The signer-
/// binding bits and fields are NOT masked: they tie the ciphertext to the
/// signer identity, so a packet cannot be re-signed by another key.
///
/// @pre  @p p satisfies the @ref Packet invariants (as produced by the
///       encrypt path or returned by @ref deserialize); field sizes are
///       bounded by the MAX_* caps so the u32 length prefixes cannot
///       truncate.
/// @par Thread safety: Pure function; no shared state.
/// @par Exception safety: Only `std::bad_alloc` can propagate.
[[nodiscard]] Bytes aead_associated_data(const Packet& p);

/// @brief Key id of a PQC signer, carried in @c Packet::signer_pqc_id.
///
/// @code
///   BLAKE2b-256( "nocturne-pqc-signer-id-v1" | 1B sig_type
///                | 4B LE pk_len | public_key )
/// @endcode
///
/// The type byte and length prefix make the id unambiguous across schemes.
/// @par Thread safety: Pure function; no shared state.
/// @par Exception safety: noexcept (BLAKE2b over in-memory bytes).
[[nodiscard]] std::array<std::uint8_t, 32> pqc_signer_id(pqc::SigType type,
                                                        BytesView    public_key) noexcept;

}  // namespace nocturne
