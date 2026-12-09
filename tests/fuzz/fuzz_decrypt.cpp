/// @file fuzz_decrypt.cpp
/// @brief libFuzzer harness: decrypt_packet and decrypt_packet_kem
///        (src/protocol/messaging.cpp).
///
/// The first input byte is a selector:
///   bit 7 clear  Arbitrary bytes. The rest of the input goes to both
///                decrypt_packet and decrypt_packet_kem. Bits 0-5 set the
///                receiver options: pin the Ed25519 signer, pin a PQC
///                verifier (Ed25519 scheme), require rotation id >= 3, set a
///                session id, use the ML-KEM key instead of the hybrid one,
///                and keep the default sender policy when nothing is pinned
///                (otherwise anonymous senders are allowed).
///   bit 7 set    Tampering. Bits 0-2 pick one of the packets the harness
///                encrypts at start-up. The rest of the input is XORed onto
///                that packet, and any bytes past its end are appended. The
///                result goes to the packet's intended receiver.
/// Invariants:
///   - neither function throws: adversarial input must come back as a typed
///     Result error (see "Error contract" in messaging.hpp);
///   - with nothing pinned and the default sender policy, every input is
///     refused with SenderPolicyInvalid, before it is parsed (NKX-AUD-006);
///   - an untouched packet decrypts to its plaintext;
///   - a decrypted packet reports exactly the pinned signers as its sender,
///     or anonymous when nothing is pinned;
///   - a tampered packet is never accepted (NC-12). The signature blocks lie
///     outside the AEAD associated data, but every signature must verify
///     and match a signer binding, and every binding (inside the AEAD
///     associated data) must keep its signature, so no receiver accepts
///     anything but the exact packet;
///   - no input is reported as signed by another key (UnexpectedSigner).
///     That needs a signature that verifies under a key other than the
///     pinned one, and only the holder of a key can make one: the harness
///     signs with one Ed25519 key, the one its receivers pin, so changing
///     or forging the binding or the signature must give another error.
/// The KEM packets exist only in PQC builds (ENABLE_PQC=ON).

#include "fuzz_common.hpp"

#include "core/flags.hpp"
#include "core/result.hpp"
#include "core/types.hpp"
#include "hsm/inline/hsm_interface.hpp"
#include "pqc/kem/kem_factory.hpp"
#include "protocol/messaging.hpp"
#include "protocol/packet.hpp"
#include "protocol/packet_io.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <sodium.h>

namespace {

namespace pqc = nocturne::pqc;
using nocturne::Bytes;
using nocturne::DecryptedPacket;
using nocturne::DecryptOptions;
using nocturne::EncryptOptions;
using nocturne::ErrorCode;
using nocturne::Result;
using nocturne::SenderPolicy;
using nocturne::fuzz::check;
using nocturne::fuzz::fail;
using nocturne::fuzz::Input;

constexpr std::uint8_t kTamperMode = 0x80;

/// Receiver options, selector bits 0-5.
enum Option : std::uint8_t {
    kPinSigner      = 0x01,
    kPinPqcVerifier = 0x02,
    kMinRotation    = 0x04,
    kSessionId      = 0x08,
    kMlKemKeys      = 0x10,
    kDefaultPolicy  = 0x20,  ///< Without a pin: keep RequirePinned instead of AllowAnonymous.
};

[[nodiscard]] constexpr bool pins_a_signer(std::uint8_t options) noexcept {
    return (options & (kPinSigner | kPinPqcVerifier)) != 0;
}

constexpr std::uint32_t    kRotationFloor = 3;
constexpr std::string_view kSession       = "fuzz-session";

/// The CLI's HSM interface over the harness's fixed Ed25519 key.
class FixedSigner final : public HSMInterface {
  public:
    explicit FixedSigner(const nocturne::Ed25519KeyPair& key) noexcept : key_{key} {}

    std::array<std::uint8_t, crypto_sign_BYTES> sign(nocturne::BytesView data) override {
        std::array<std::uint8_t, crypto_sign_BYTES> sig{};
        crypto_sign_detached(sig.data(), nullptr, data.data(), data.size(), key_.sk.data());
        return sig;
    }
    std::optional<std::array<std::uint8_t, crypto_sign_PUBLICKEYBYTES>> get_public_key() override {
        return key_.pk;
    }
    bool has_key(const std::string&) override { return true; }
    std::vector<std::uint8_t> generate_random(std::size_t n) override {
        std::vector<std::uint8_t> v(n);
        randombytes_buf(v.data(), v.size());
        return v;
    }
    bool is_healthy() override { return true; }

  private:
    const nocturne::Ed25519KeyPair& key_;
};

/// Everything but the signature blocks: the packet re-serialized with both
/// signature flags and fields cleared (the signers' canonical region).
std::optional<Bytes> signature_free_part(const Bytes& wire) {
    auto packet = nocturne::deserialize(wire);
    if (!packet) {
        return std::nullopt;
    }
    static const std::string kNoSession;
    auto region = nocturne::packet_io::build_canonical_signing_region(*packet, true, true, kNoSession);
    if (!region) {
        return std::nullopt;
    }
    return std::move(*region);
}

/// A packet encrypted at start-up, plus what its intended receiver sets.
struct Sealed {
    bool         kem;      ///< Decrypt with decrypt_packet_kem.
    std::uint8_t options;  ///< Option bits of the intended receiver.
    Bytes        wire;
    Bytes        signature_free;
};

/// Fixed X25519 receiver and Ed25519 signer (deterministic test keys), KEM
/// receivers in PQC builds, and the reference packets.
class Fixture {
  public:
    Fixture() : plaintext_{as_bytes("nocturne fuzz plaintext")} {
        nocturne::check_sodium();
        std::array<std::uint8_t, crypto_kx_SEEDBYTES> kx_seed{};
        kx_seed.fill(0x31);
        crypto_kx_seed_keypair(rx_.pk.data(), rx_.sk.data(), kx_seed.data());
        std::array<std::uint8_t, crypto_sign_SEEDBYTES> sign_seed{};
        sign_seed.fill(0x32);
        crypto_sign_seed_keypair(signer_.pk.data(), signer_.sk.data(), sign_seed.data());
        pqc_verifier_ = nocturne::PqcVerifierConfig{pqc::SigType::CLASSIC_ED25519,
                                                    Bytes(signer_.pk.begin(), signer_.pk.end())};
        if (pqc::KEMFactory::is_available(pqc::KEMType::HYBRID_X25519_MLKEM1024) &&
            pqc::KEMFactory::is_available(pqc::KEMType::PURE_MLKEM1024)) {
            hybrid_.emplace(pqc::KEMFactory{}.create(pqc::KEMType::HYBRID_X25519_MLKEM1024)->generate_keypair());
            mlkem_.emplace(pqc::KEMFactory{}.create(pqc::KEMType::PURE_MLKEM1024)->generate_keypair());
        }
        seal_reference_packets();
    }

    ~Fixture() {
        sodium_memzero(rx_.sk.data(), rx_.sk.size());
        sodium_memzero(signer_.sk.data(), signer_.sk.size());
    }

    Fixture(const Fixture&)            = delete;
    Fixture& operator=(const Fixture&) = delete;

    [[nodiscard]] const Bytes&               plaintext() const noexcept { return plaintext_; }
    [[nodiscard]] const std::vector<Sealed>& packets() const noexcept { return packets_; }

    [[nodiscard]] Result<DecryptedPacket> decrypt_x25519(const Bytes& wire, std::uint8_t options) const noexcept {
        try {
            return nocturne::decrypt_packet(rx_.pk, rx_.sk.bytes(), wire, decrypt_options(options));
        } catch (...) {
            nocturne::fuzz::fail_on_exception("decrypt_packet threw instead of returning an error");
        }
    }

    [[nodiscard]] Result<DecryptedPacket> decrypt_kem(const Bytes& wire, std::uint8_t options) const noexcept {
        // Non-PQC builds have no KEM keys; decrypt_packet_kem must still
        // refuse every KEM type cleanly.
        static const std::vector<std::uint8_t> kNoKey;
        const std::optional<pqc::KEMKeyPair>& keys = (options & kMlKemKeys) != 0 ? mlkem_ : hybrid_;
        try {
            return nocturne::decrypt_packet_kem(keys ? keys->public_key : kNoKey,
                                                keys ? keys->secret_key : kNoKey, wire,
                                                decrypt_options(options));
        } catch (...) {
            nocturne::fuzz::fail_on_exception("decrypt_packet_kem threw instead of returning an error");
        }
    }

    /// Whether @p d reports exactly the signers @p options pins (none: anonymous).
    [[nodiscard]] bool reports_pinned_sender(const DecryptedPacket& d, std::uint8_t options) const {
        const bool ed  = (options & kPinSigner) != 0;
        const bool pqc = (options & kPinPqcVerifier) != 0;
        return d.sender.ed25519_pk.has_value() == ed && d.sender.pqc.has_value() == pqc &&
               (!ed || *d.sender.ed25519_pk == signer_.pk) &&
               (!pqc || d.sender.pqc->key_id == nocturne::pqc_signer_id(pqc_verifier_.type,
                                                                       pqc_verifier_.public_key));
    }

  private:
    static Bytes as_bytes(std::string_view s) { return Bytes(s.begin(), s.end()); }

    [[nodiscard]] DecryptOptions decrypt_options(std::uint8_t options) const {
        DecryptOptions o;
        if (!pins_a_signer(options) && (options & kDefaultPolicy) == 0) {
            o.sender_policy = SenderPolicy::AllowAnonymous;
        }
        if ((options & kPinSigner) != 0) {
            o.expected_signer_ed25519_pk = signer_.pk;
        }
        if ((options & kPinPqcVerifier) != 0) {
            o.pqc_verifier = &pqc_verifier_;
        }
        if ((options & kMinRotation) != 0) {
            o.min_rotation_id = kRotationFloor;
        }
        if ((options & kSessionId) != 0) {
            o.session_id = kSession;
        }
        return o;
    }

    void seal_reference_packets() {
        FixedSigner signer{signer_};
        // PqcSignerConfig owns its key bytes, so this copy is unavoidable;
        // it is wiped on every way out of this function.
        nocturne::PqcSignerConfig pqc_signer{pqc::SigType::CLASSIC_ED25519,
                                             Bytes(signer_.sk.begin(), signer_.sk.end()),
                                             Bytes(signer_.pk.begin(), signer_.pk.end())};
        // secret_key is a SecretBytes: it wipes itself.

        // Unsigned X25519 packet; a receiver that allows anonymous senders.
        add(false, 0, nocturne::encrypt_packet(rx_.pk, plaintext_));

        // Every X25519 option at once: ratchet, rotation id, AAD, Ed25519 and
        // PQC-path signatures with their bindings, session id. Its receiver
        // pins both signers.
        EncryptOptions all;
        all.aad         = as_bytes("fuzz-aad");
        all.rotation_id = kRotationFloor + 2;
        // use_ratchet is deprecated (NKX-AUD-007) but honored until the
        // next packet version, so the fuzzer still covers its packets.
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
        all.use_ratchet = true;
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
        all.signer      = &signer;
        all.session_id  = kSession;
        all.pqc_signer  = &pqc_signer;
        add(false, kPinSigner | kPinPqcVerifier | kMinRotation | kSessionId,
            nocturne::encrypt_packet(rx_.pk, plaintext_, all));

        if (hybrid_ && mlkem_) {
            add(true, 0,
                nocturne::encrypt_packet_kem(pqc::KEMType::HYBRID_X25519_MLKEM1024,
                                             hybrid_->public_key, plaintext_));

            EncryptOptions signed_kem;
            signed_kem.aad         = as_bytes("fuzz-aad");
            signed_kem.rotation_id = kRotationFloor;
            signed_kem.signer      = &signer;
            signed_kem.session_id  = kSession;
            add(true, kPinSigner | kMinRotation | kSessionId | kMlKemKeys,
                nocturne::encrypt_packet_kem(pqc::KEMType::PURE_MLKEM1024, mlkem_->public_key,
                                             plaintext_, signed_kem));
        }
    }

    void add(bool kem, std::uint8_t options, Result<Bytes> wire) {
        if (!wire) {
            fail("harness: encrypting a reference packet failed", wire.error().message.c_str());
        }
        std::optional<Bytes> signature_free = signature_free_part(*wire);
        check(signature_free.has_value(), "harness: a reference packet does not parse");
        packets_.push_back(Sealed{kem, options, std::move(*wire), std::move(*signature_free)});
    }

    Bytes                            plaintext_;
    nocturne::X25519KeyPair          rx_{};
    nocturne::Ed25519KeyPair         signer_{};
    nocturne::PqcVerifierConfig      pqc_verifier_{};
    std::optional<pqc::KEMKeyPair>   hybrid_;
    std::optional<pqc::KEMKeyPair>   mlkem_;
    std::vector<Sealed>              packets_;
};

const Fixture& fixture() {
    static const Fixture f;
    return f;
}

/// Whether @p r is an UnexpectedSigner error, which no input may produce
/// here (see the invariants above).
[[nodiscard]] bool names_another_signer(const Result<DecryptedPacket>& r) noexcept {
    return !r && r.error().code == ErrorCode::UnexpectedSigner;
}

void check_tampered(const Fixture& fx, const Sealed& sealed, std::span<const std::uint8_t> mask) {
    Bytes wire = sealed.wire;
    if (mask.size() > wire.size()) {
        wire.resize(mask.size(), 0x00);  // XOR onto zeros: the extra bytes are appended as given
    }
    for (std::size_t i = 0; i < mask.size(); ++i) {
        wire[i] ^= mask[i];
    }

    const Result<DecryptedPacket> plain = sealed.kem ? fx.decrypt_kem(wire, sealed.options)
                                                     : fx.decrypt_x25519(wire, sealed.options);
    check(!names_another_signer(plain), "a tampered packet was reported as signed by another key");
    const bool untouched = wire == sealed.wire;
    if (untouched && !plain) {
        fail("an untouched packet must decrypt", std::string{plain.error().name()}.c_str());
    }
    if (!plain) {
        return;
    }
    check(plain->plaintext.bytes() == fx.plaintext(), "a decrypted packet must yield the original plaintext");
    check(fx.reports_pinned_sender(*plain, sealed.options),
          "a decrypted packet must report exactly the pinned signers as its sender");
    check(signature_free_part(wire) == sealed.signature_free,
          "a packet whose header, KEM ciphertext, AAD or ciphertext changed was decrypted");
    check(untouched, "a modified packet was accepted: a signature or binding was changed, added or stripped");
}

Input prefixed(std::uint8_t selector, std::span<const std::uint8_t> body) {
    Input in(1 + body.size());
    in[0] = selector;
    std::copy(body.begin(), body.end(), in.begin() + 1);
    return in;
}

/// A minimal packet flagged FLAG_HAS_PQC_KEM with the given KEM type byte and
/// a one-byte KEM ciphertext.
Bytes kem_packet(std::uint8_t kem_type) {
    nocturne::Packet p;
    p.flags        = nocturne::FLAG_HAS_PQC_KEM;
    p.pqc_kem_type = kem_type;
    p.pqc_kem_ct.assign(1, 0x00);
    p.ciphertext.assign(crypto_aead_xchacha20poly1305_ietf_ABYTES, 0x00);
    Result<Bytes> wire = nocturne::serialize(p);
    if (!wire) {
        fail("harness: building a KEM packet failed", wire.error().message.c_str());
    }
    return std::move(*wire);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size == 0) {
        return 0;
    }
    const Fixture&     fx       = fixture();
    const std::uint8_t selector = data[0];
    if ((selector & kTamperMode) == 0) {
        const Bytes packet(data + 1, data + size);
        const auto  x25519 = fx.decrypt_x25519(packet, selector);
        const auto  kem    = fx.decrypt_kem(packet, selector);
        check(!names_another_signer(x25519) && !names_another_signer(kem),
              "an input was reported as signed by another key");
        if (!pins_a_signer(selector) && (selector & kDefaultPolicy) != 0) {
            check(!x25519 && x25519.error().code == ErrorCode::SenderPolicyInvalid &&
                      !kem && kem.error().code == ErrorCode::SenderPolicyInvalid,
                  "a receiver that pins nothing must refuse every input with SenderPolicyInvalid");
        }
        return 0;
    }
    const auto& packets = fx.packets();
    check_tampered(fx, packets[(selector & 0x07) % packets.size()], {data + 1, size - 1});
    return 0;
}

std::vector<Input> nocturne::fuzz::seeds() {
    const Fixture&             fx      = fixture();
    const std::vector<Sealed>& packets = fx.packets();
    std::vector<Input>         seeds;

    for (std::size_t i = 0; i < packets.size(); ++i) {
        const Sealed& p = packets[i];
        // As arbitrary bytes with the intended receiver's options: decrypts.
        seeds.push_back(prefixed(p.options, p.wire));
        // Tampering with an all-zero mask: decrypts. The driver's mutations
        // of this seed are genuine tampering.
        seeds.push_back(prefixed(static_cast<std::uint8_t>(kTamperMode | i), Bytes(p.wire.size(), 0x00)));
    }

    const Bytes& unsigned_packet = packets.front().wire;

    // A signature block added to an unsigned packet passes the AEAD (the
    // signature flags and blocks lie outside its coverage) but is refused:
    // it has no signer binding (NC-12). Set FLAG_HAS_PQC_SIG and append a
    // 1-byte PQC signature (type 0, len 1).
    Bytes add_signature(unsigned_packet.size(), 0x00);
    add_signature[1] = FLAG_HAS_PQC_SIG;
    for (const std::uint8_t b : {0x00, 0x01, 0x00, 0x00, 0x00, 0xAB}) {
        add_signature.push_back(b);
    }
    seeds.push_back(prefixed(kTamperMode, add_signature));

    // One flipped bit in each header field of the unsigned packet, which has
    // no optional block and no AAD: version, flags (HasRatchet), rotation_id,
    // eph_pk, nonce, counter, AAD length, ciphertext. The AEAD associated data
    // covers the whole header, so none of them may decrypt.
    constexpr std::size_t kRotationAt   = 2;
    constexpr std::size_t kEphPkAt      = kRotationAt + 4;
    constexpr std::size_t kNonceAt      = kEphPkAt + crypto_kx_PUBLICKEYBYTES;
    constexpr std::size_t kCounterAt    = kNonceAt + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    constexpr std::size_t kAadLenAt     = kCounterAt + 8;
    constexpr std::size_t kCiphertextAt = kAadLenAt + 4 + 4;
    for (const std::size_t at : {std::size_t{0}, std::size_t{1}, kRotationAt, kEphPkAt, kNonceAt,
                                 kCounterAt, kAadLenAt, kCiphertextAt}) {
        Bytes mask(unsigned_packet.size(), 0x00);
        mask.at(at) = at == 1 ? FLAG_HAS_RATCHET : std::uint8_t{0x01};
        seeds.push_back(prefixed(kTamperMode, mask));
    }

    seeds.push_back(prefixed(0, std::span{unsigned_packet}.first(40)));  // truncated
    Bytes v3 = unsigned_packet;
    v3[0]    = 0x03;  // retired wire version
    seeds.push_back(prefixed(0, v3));
    seeds.push_back(prefixed(kPinSigner, unsigned_packet));  // signature required, none present
    seeds.push_back(prefixed(kDefaultPolicy, unsigned_packet));  // nothing pinned: refused unparsed

    // decrypt_packet_kem's early rejects, which mutating a real packet seldom
    // reaches: the X25519 type flagged as KEM, an unknown type, and a hybrid
    // ciphertext of the wrong size (in a build without PQC, an unavailable
    // type).
    for (const std::uint8_t kem_type : {std::uint8_t{0x00}, std::uint8_t{0x7F}, std::uint8_t{0x01}}) {
        seeds.push_back(prefixed(0, kem_packet(kem_type)));
    }
    return seeds;
}
