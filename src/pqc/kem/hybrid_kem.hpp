/**
 * @file hybrid_kem.hpp
 * @brief Hybrid KEM combining X25519 (classical) and ML-KEM-1024 (post-quantum)
 *
 * Security model: the combined secret depends on both shared secrets, so
 * recovering it needs both X25519 and ML-KEM-1024 broken (modelling
 * BLAKE2b-256 as a random oracle, as X-Wing's proof does for SHA3-256).
 *
 * Combiner: X-Wing style (draft-connolly-cfrg-xwing-kem), with BLAKE2b-256
 * in place of SHA3-256 and ML-KEM-1024 in place of ML-KEM-768:
 *
 *   ss = BLAKE2b-256(ss_M || ss_X || ct_X || pk_X || "NOCTURNE-HYBRID-KEM-v2")
 *
 * ss_M is the ML-KEM-1024 shared secret, ss_X the X25519 shared secret,
 * ct_X the sender's ephemeral X25519 public key as transmitted and pk_X the
 * receiver's static X25519 public key. Hashing ct_X and pk_X binds the X25519
 * half to its ciphertext and recipient: changing ct_X, even in bit 255 that
 * X25519 itself ignores, changes the key. As in X-Wing, the ML-KEM ciphertext
 * and public key are not hashed: X-Wing's argument relies on ML-KEM binding
 * its own ciphertext instead. This is not X-Wing itself (other hash and
 * parameter set, so X-Wing's test vectors do not apply) and not a NIST
 * SP 800-56Cr2 KDF.
 *
 * Wire format (encapsulation):
 *   [1 byte version = 5][32 bytes X25519 ephemeral pk][1568 bytes ML-KEM ciphertext]
 *   Total overhead: 1,601 bytes per key exchange
 *
 * Version 4 ciphertexts came from the retired combiner, which hashed neither
 * ct_X nor pk_X. They, and every other version, are rejected: no fallback.
 *
 * @note Recommended over plain X25519 when post-quantum confidentiality
 *       matters. It is not the CLI default (--kem x25519 is), and the
 *       combiner has not been independently reviewed.
 * @version 4.0.0
 */

#pragma once

#include "kem_interface.hpp"
#include "mlkem_wrapper.hpp"
#include "../pqc_config.hpp"
#include "../../core/flags.hpp"
#include "../../core/secret.hpp"

#ifdef NOCTURNE_ENABLE_PQC
#include <sodium.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <span>
#include <string_view>

namespace nocturne {
namespace pqc {

/**
 * @brief Hybrid KEM: X25519 + ML-KEM-1024
 *
 * Provides quantum-resistant key exchange by combining classical
 * ECDH (X25519) with post-quantum lattice-based KEM (ML-KEM-1024).
 */
class HybridKEM : public KEMInterface {
private:
    MLKEMWrapper mlkem_;

    // X25519 key sizes
    static constexpr size_t X25519_PK_SIZE = crypto_scalarmult_BYTES;  // 32
    static constexpr size_t X25519_SK_SIZE = crypto_scalarmult_SCALARBYTES;  // 32
    // crypto_box_keypair writes a raw X25519 keypair of exactly these sizes.
    static_assert(crypto_box_PUBLICKEYBYTES == X25519_PK_SIZE &&
                  crypto_box_SECRETKEYBYTES == X25519_SK_SIZE,
                  "crypto_box_keypair must produce a raw X25519 keypair");

    // Combined sizes — ML-KEM halves derived from the wrapper's FIPS 203
    // constants so the two layers can never drift apart.
    static constexpr size_t HYBRID_PK_SIZE = X25519_PK_SIZE + MLKEMWrapper::PUBLIC_KEY_BYTES;      // 1600
    static constexpr size_t HYBRID_SK_SIZE = X25519_SK_SIZE + MLKEMWrapper::SECRET_KEY_BYTES;      // 3200
    static constexpr size_t HYBRID_CT_SIZE = 1 + X25519_PK_SIZE + MLKEMWrapper::CIPHERTEXT_BYTES;  // 1601 (with version)

    // Wire contract: the hybrid ciphertext must fit the packet field cap.
    static_assert(HYBRID_CT_SIZE <= MAX_PQC_KEM_CT_SIZE,
                  "hybrid KEM ciphertext exceeds MAX_PQC_KEM_CT_SIZE");

    /// Every secret intermediate below lives in a nocturne::Secret: wiped
    /// when it goes out of scope (also on the exception paths), and not
    /// copyable. This views one as the fixed-extent span that
    /// MLKEMWrapper's *_into cores and combine() take; no copy is made.
    template <std::size_t N>
    [[nodiscard]] static std::span<uint8_t, N> span_of(Secret<N>& secret) noexcept {
        return std::span<uint8_t, N>{secret};
    }

public:
    /// First byte of every hybrid ciphertext; it versions the ciphertext
    /// layout and the combiner together. decapsulate() accepts only this
    /// value: version 4 (the retired combiner) and any other byte are
    /// rejected, with no fallback. Independent of pqc::PROTOCOL_VERSION and
    /// of the outer packet version.
    static constexpr uint8_t CIPHERTEXT_VERSION = 5;

    /// Domain-separation label; combine() hashes it after the fixed-size inputs.
    static constexpr std::string_view COMBINER_LABEL = "NOCTURNE-HYBRID-KEM-v2";

    /**
     * @brief X-Wing-style combiner (see the file comment)
     *
     *   ss = BLAKE2b-256(ss_m || ss_x || ct_x || pk_x || COMBINER_LABEL)
     *
     * Unkeyed BLAKE2b-256 (libsodium crypto_generichash). Every input before
     * the label is exactly 32 bytes, so the encoding is unambiguous without
     * length prefixes. Public for known-answer tests; encapsulate() and
     * decapsulate() are its only production callers.
     *
     * @param ss_m ML-KEM-1024 shared secret
     * @param ss_x X25519 shared secret
     * @param ct_x Sender's ephemeral X25519 public key, as transmitted
     * @param pk_x Receiver's static X25519 public key
     * @return The 32-byte hybrid shared secret
     * @throws std::runtime_error if BLAKE2b fails
     */
    [[nodiscard]] static KEMSharedSecret combine(
        std::span<const uint8_t, MLKEMWrapper::SHARED_SECRET_BYTES> ss_m,
        std::span<const uint8_t, crypto_scalarmult_BYTES> ss_x,
        std::span<const uint8_t, X25519_PK_SIZE> ct_x,
        std::span<const uint8_t, X25519_PK_SIZE> pk_x) {
        constexpr std::size_t input_size = MLKEMWrapper::SHARED_SECRET_BYTES +
            crypto_scalarmult_BYTES + 2 * X25519_PK_SIZE + COMBINER_LABEL.size();
        static_assert(input_size == 4 * 32 + 22, "combiner input: 4 x 32 bytes, then the label");

        // The input holds both secrets; Secret wipes it on every exit.
        Secret<input_size> input;
        uint8_t* out = input.data();
        out = std::ranges::copy(ss_m, out).out;
        out = std::ranges::copy(ss_x, out).out;
        out = std::ranges::copy(ct_x, out).out;
        out = std::ranges::copy(pk_x, out).out;
        std::memcpy(out, COMBINER_LABEL.data(), COMBINER_LABEL.size());

        KEMSharedSecret ss;
        ss.type = KEMType::HYBRID_X25519_MLKEM1024;
        if (crypto_generichash(ss.secret.data(), ss.secret.size(),
                               input.data(), input.size(),
                               nullptr, 0) != 0) {
            throw std::runtime_error("Hybrid KEM combiner (BLAKE2b-256) failed");
        }
        return ss;
    }

    /**
     * @brief Constructor
     */
    HybridKEM() = default;

    /**
     * @brief Destructor
     */
    ~HybridKEM() override = default;

    /**
     * @brief Generate hybrid keypair (X25519 + ML-KEM-1024)
     *
     * @return KEMKeyPair with hybrid public/secret keys
     * @throws std::runtime_error if key generation fails
     */
    KEMKeyPair generate_keypair() override {
        KEMKeyPair hybrid_kp;
        hybrid_kp.type = KEMType::HYBRID_X25519_MLKEM1024;
        hybrid_kp.created_at = std::chrono::system_clock::now();

        // pk = [x25519_pk || mlkem_pk], sk = [x25519_sk || mlkem_sk]. Both
        // halves are generated straight into the result, so no secret key
        // passes through a temporary; if a step throws, ~KEMKeyPair wipes
        // whatever was already written.
        hybrid_kp.public_key.resize(HYBRID_PK_SIZE);
        hybrid_kp.secret_key.resize(HYBRID_SK_SIZE);
        const std::span<uint8_t, HYBRID_PK_SIZE> pk{hybrid_kp.public_key};
        const std::span<uint8_t, HYBRID_SK_SIZE> sk{hybrid_kp.secret_key};

        // 1. X25519 keypair
        if (crypto_box_keypair(pk.data(), sk.data()) != 0) {
            throw std::runtime_error("X25519 keypair generation failed");
        }

        // 2. ML-KEM-1024 keypair
        mlkem_.keypair_into(pk.subspan<X25519_PK_SIZE>(), sk.subspan<X25519_SK_SIZE>());

        if (Config::instance().verbose_logging) {
            std::cerr << "[PQC] Hybrid keypair: pk=" << hybrid_kp.public_key.size()
                      << "B, sk=" << hybrid_kp.secret_key.size() << "B" << std::endl;
        }

        return hybrid_kp;
    }

    /**
     * @brief Encapsulate shared secret using hybrid KEM
     *
     * @param public_key Receiver's hybrid public key (1,600 bytes)
     * @return Pair of (hybrid_ciphertext, shared_secret)
     * @throws std::invalid_argument if public_key is malformed
     * @throws std::runtime_error if encapsulation fails
     */
    std::pair<KEMCiphertext, KEMSharedSecret>
    encapsulate(const std::vector<uint8_t>& public_key) override {

        // Validate input size
        if (public_key.size() != HYBRID_PK_SIZE) {
            throw std::invalid_argument(
                "Invalid hybrid public key size: expected " +
                std::to_string(HYBRID_PK_SIZE) + " bytes, got " +
                std::to_string(public_key.size()) + " bytes");
        }

        // Read the receiver key in place: [x25519_pk || mlkem_pk].
        const std::span<const uint8_t, HYBRID_PK_SIZE> pk{public_key};
        const auto x25519_peer_pk = pk.first<X25519_PK_SIZE>();
        const auto mlkem_pk = pk.subspan<X25519_PK_SIZE>();

        // The hybrid ciphertext [version || x25519_eph_pk || mlkem_ct] is
        // filled in place: the ephemeral key and the ML-KEM ciphertext are
        // written straight into it.
        KEMCiphertext hybrid_ct;
        hybrid_ct.type = KEMType::HYBRID_X25519_MLKEM1024;
        hybrid_ct.version = CIPHERTEXT_VERSION;
        hybrid_ct.ciphertext.resize(HYBRID_CT_SIZE);
        const std::span<uint8_t, HYBRID_CT_SIZE> ct{hybrid_ct.ciphertext};
        ct[0] = CIPHERTEXT_VERSION;
        const auto x25519_eph_pk = ct.subspan<1, X25519_PK_SIZE>();
        const auto mlkem_ct = ct.subspan<1 + X25519_PK_SIZE>();

        // 1. X25519: Generate ephemeral keypair + compute DH
        Secret<X25519_SK_SIZE> x25519_eph_sk;
        Secret<crypto_scalarmult_BYTES> x25519_shared;

        if (crypto_box_keypair(x25519_eph_pk.data(), x25519_eph_sk.data()) != 0) {
            throw std::runtime_error("X25519 ephemeral keypair generation failed");
        }

        // libsodium rejects an all-zero shared secret (low-order peer key).
        if (crypto_scalarmult(x25519_shared.data(),
                             x25519_eph_sk.data(),
                             x25519_peer_pk.data()) != 0) {
            throw std::runtime_error("X25519 key exchange failed (invalid public key?)");
        }

        // 2. ML-KEM-1024: Encapsulate
        Secret<MLKEMWrapper::SHARED_SECRET_BYTES> mlkem_shared;
        mlkem_.encapsulate_into(mlkem_pk, mlkem_ct, span_of(mlkem_shared));

        // 3. Combine over ct_X exactly as transmitted and the receiver's pk_X.
        auto hybrid_ss = combine(span_of(mlkem_shared), span_of(x25519_shared),
                                 x25519_eph_pk, x25519_peer_pk);

        if (Config::instance().verbose_logging) {
            std::cerr << "[PQC] Hybrid encaps: ct=" << hybrid_ct.ciphertext.size()
                      << "B (X25519:" << X25519_PK_SIZE << "B + ML-KEM:1568B)" << std::endl;
        }

        return {std::move(hybrid_ct), std::move(hybrid_ss)};
    }

    /**
     * @brief Decapsulate shared secret using hybrid KEM
     *
     * @param ciphertext Hybrid ciphertext (1,601 bytes)
     * @param secret_key Receiver's hybrid secret key (3,200 bytes)
     * @return KEMSharedSecret (32 bytes)
     * @throws std::invalid_argument if inputs are malformed or the version
     *         byte is not CIPHERTEXT_VERSION
     * @throws std::runtime_error if decapsulation fails
     */
    KEMSharedSecret decapsulate(
        const KEMCiphertext& ciphertext,
        const std::vector<uint8_t>& secret_key) override {

        // Validate type
        if (ciphertext.type != KEMType::HYBRID_X25519_MLKEM1024) {
            throw std::invalid_argument(
                "Ciphertext type mismatch: expected HYBRID_X25519_MLKEM1024");
        }

        // Validate sizes
        if (ciphertext.ciphertext.size() != HYBRID_CT_SIZE) {
            throw std::invalid_argument(
                "Invalid hybrid ciphertext size: expected " +
                std::to_string(HYBRID_CT_SIZE) + " bytes, got " +
                std::to_string(ciphertext.ciphertext.size()) + " bytes");
        }

        if (secret_key.size() != HYBRID_SK_SIZE) {
            throw std::invalid_argument(
                "Invalid hybrid secret key size: expected " +
                std::to_string(HYBRID_SK_SIZE) + " bytes, got " +
                std::to_string(secret_key.size()) + " bytes");
        }

        // Read the key and the ciphertext in place: no secret-key copies.
        const std::span<const uint8_t, HYBRID_SK_SIZE> sk{secret_key};
        const std::span<const uint8_t, HYBRID_CT_SIZE> ct{ciphertext.ciphertext};

        // The in-band version byte decides; KEMCiphertext::version is not read.
        if (ct[0] != CIPHERTEXT_VERSION) {
            throw std::invalid_argument(
                "Unsupported hybrid KEM ciphertext version " + std::to_string(ct[0]) +
                " (this build accepts only version " +
                std::to_string(CIPHERTEXT_VERSION) + "; older versions are rejected)");
        }

        const auto x25519_sk = sk.first<X25519_SK_SIZE>();
        const auto mlkem_sk = sk.subspan<X25519_SK_SIZE>();
        const auto x25519_eph_pk = ct.subspan<1, X25519_PK_SIZE>();
        const auto mlkem_ct = ct.subspan<1 + X25519_PK_SIZE>();

        // pk_X for the combiner is the receiver's own static key. The hybrid
        // secret key stores only sk_X, so derive it, as X-Wing does.
        std::array<uint8_t, X25519_PK_SIZE> x25519_pk;
        if (crypto_scalarmult_base(x25519_pk.data(), x25519_sk.data()) != 0) {
            throw std::runtime_error("X25519 public key derivation failed");
        }

        // 1. X25519: Compute DH. libsodium rejects an all-zero shared secret
        //    (low-order ephemeral key).
        Secret<crypto_scalarmult_BYTES> x25519_shared;
        if (crypto_scalarmult(x25519_shared.data(),
                             x25519_sk.data(),
                             x25519_eph_pk.data()) != 0) {
            throw std::runtime_error("X25519 key exchange failed (invalid ephemeral key?)");
        }

        // 2. ML-KEM-1024: Decapsulate
        Secret<MLKEMWrapper::SHARED_SECRET_BYTES> mlkem_shared;
        mlkem_.decapsulate_into(mlkem_ct, mlkem_sk, span_of(mlkem_shared));

        if (Config::instance().verbose_logging) {
            std::cerr << "[PQC] Hybrid decaps: ss=32B" << std::endl;
        }

        // 3. Combine over ct_X exactly as received and the receiver's own pk_X.
        return combine(span_of(mlkem_shared), span_of(x25519_shared), x25519_eph_pk, x25519_pk);
    }

    // Metadata methods
    KEMType get_type() const override {
        return KEMType::HYBRID_X25519_MLKEM1024;
    }

    size_t public_key_size() const override {
        return HYBRID_PK_SIZE;
    }

    size_t secret_key_size() const override {
        return HYBRID_SK_SIZE;
    }

    size_t ciphertext_size() const override {
        return HYBRID_CT_SIZE;
    }

    std::string algorithm_name() const override {
        return "Hybrid-X25519-ML-KEM-1024";
    }
};

} // namespace pqc
} // namespace nocturne

#endif // NOCTURNE_ENABLE_PQC
