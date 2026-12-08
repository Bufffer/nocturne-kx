/**
 * @file hybrid_kem.hpp
 * @brief Hybrid KEM combining X25519 (classical) and ML-KEM-1024 (post-quantum)
 *
 * Security model: the combined secret depends on both shared secrets, so
 * recovering it needs both X25519 and ML-KEM-1024 broken (if keyed BLAKE2b
 * behaves as a PRF).
 *
 * Construction (project-specific; NOT the NIST SP 800-56C Rev. 2 KDF):
 * 1. Perform X25519 ECDH
 * 2. Perform ML-KEM-1024 encapsulation/decapsulation
 * 3. Combine secrets: BLAKE2b-256(key = "nocturne-hybrid-kem-v1",
 *    x25519_secret || mlkem_secret || u32be(version) || context)
 *
 * The combiner does not bind the ciphertexts or the public keys
 * (NKX-AUD-008): flipping the ignored top bit of the X25519 ephemeral key
 * (RFC 7748) gives a second ciphertext that decapsulates to the same
 * secret. The packet layer authenticates the whole KEM ciphertext in the
 * AEAD associated data, so packets are not affected; a caller that uses
 * this class as a stand-alone KEM must bind the ciphertext itself.
 *
 * Wire format (encapsulation):
 *   [1 byte version][32 bytes X25519 ephemeral pk][1568 bytes ML-KEM ciphertext]
 *   Total overhead: 1,601 bytes per key exchange
 *
 * @note This is the RECOMMENDED default for production use.
 * @version 4.0.0
 */

#pragma once

#include "kem_interface.hpp"
#include "mlkem_wrapper.hpp"
#include "../pqc_config.hpp"
#include "../../core/flags.hpp"
#include "../../core/side_channel.hpp"

#ifdef NOCTURNE_ENABLE_PQC
#include <sodium.h>
#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <span>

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

    /// Fixed-size secret buffer, wiped when it goes out of scope (also on
    /// the exception paths). Not copyable, so the secret cannot be duplicated.
    template <std::size_t N>
    struct WipedArray {
        std::array<uint8_t, N> bytes{};
        WipedArray() = default;
        WipedArray(const WipedArray&)            = delete;
        WipedArray& operator=(const WipedArray&) = delete;
        ~WipedArray() { side_channel::secure_zero_memory(bytes.data(), bytes.size()); }
    };

    /**
     * @brief Combine two shared secrets using domain-separated KDF
     *
     * Uses BLAKE2b-256 with the following structure:
     *   combined = BLAKE2b-256(
     *       key = "nocturne-hybrid-kem-v1",
     *       data = x25519_secret || mlkem_secret || version || context
     *   )
     *
     * Domain separation prevents cross-protocol attacks.
     *
     * @param x25519_secret X25519 DH shared secret (32 bytes)
     * @param mlkem_secret ML-KEM-1024 shared secret (32 bytes)
     * @param version Protocol version (4 bytes, big-endian)
     * @param context Optional context string for binding
     * @return Combined 32-byte shared secret
     */
    std::array<uint8_t, 32> combine_secrets(
        const std::array<uint8_t, 32>& x25519_secret,
        const std::array<uint8_t, 32>& mlkem_secret,
        uint32_t version,
        const std::string& context = "") {

        std::array<uint8_t, 32> combined;

        // Domain separation key (prevents cross-protocol attacks)
        const char* domain = "nocturne-hybrid-kem-v1";

        // Build input: x25519_secret || mlkem_secret || version || context
        std::vector<uint8_t> input;
        input.reserve(64 + 4 + context.size());

        // Append X25519 secret
        input.insert(input.end(), x25519_secret.begin(), x25519_secret.end());

        // Append ML-KEM secret
        input.insert(input.end(), mlkem_secret.begin(), mlkem_secret.end());

        // Append version (big-endian, 4 bytes)
        input.push_back(static_cast<uint8_t>((version >> 24) & 0xFF));
        input.push_back(static_cast<uint8_t>((version >> 16) & 0xFF));
        input.push_back(static_cast<uint8_t>((version >> 8) & 0xFF));
        input.push_back(static_cast<uint8_t>(version & 0xFF));

        // Append optional context
        if (!context.empty()) {
            input.insert(input.end(), context.begin(), context.end());
        }

        // KDF: BLAKE2b with keyed hashing
        if (crypto_generichash(
                combined.data(), combined.size(),
                input.data(), input.size(),
                reinterpret_cast<const uint8_t*>(domain), std::strlen(domain)) != 0) {
            // Secure cleanup before throwing
            side_channel::secure_zero_memory(input.data(), input.size());
            throw std::runtime_error("Hybrid KDF (BLAKE2b) failed");
        }

        // Secure cleanup of intermediate values
        side_channel::secure_zero_memory(input.data(), input.size());

        if (Config::instance().verbose_logging) {
            std::cerr << "[PQC] Hybrid KDF: combined " << x25519_secret.size()
                      << "B + " << mlkem_secret.size() << "B -> 32B" << std::endl;
        }

        return combined;
    }

public:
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
        hybrid_ct.version = PROTOCOL_VERSION;
        hybrid_ct.ciphertext.resize(HYBRID_CT_SIZE);
        const std::span<uint8_t, HYBRID_CT_SIZE> ct{hybrid_ct.ciphertext};
        ct[0] = static_cast<uint8_t>(PROTOCOL_VERSION);
        const auto x25519_eph_pk = ct.subspan<1, X25519_PK_SIZE>();
        const auto mlkem_ct = ct.subspan<1 + X25519_PK_SIZE>();

        // 1. X25519: Generate ephemeral keypair + compute DH
        WipedArray<X25519_SK_SIZE> x25519_eph_sk;
        WipedArray<crypto_scalarmult_BYTES> x25519_shared;

        if (crypto_box_keypair(x25519_eph_pk.data(), x25519_eph_sk.bytes.data()) != 0) {
            throw std::runtime_error("X25519 ephemeral keypair generation failed");
        }

        if (crypto_scalarmult(x25519_shared.bytes.data(),
                             x25519_eph_sk.bytes.data(),
                             x25519_peer_pk.data()) != 0) {
            throw std::runtime_error("X25519 key exchange failed (invalid public key?)");
        }

        // 2. ML-KEM-1024: Encapsulate
        WipedArray<MLKEMWrapper::SHARED_SECRET_BYTES> mlkem_shared;
        mlkem_.encapsulate_into(mlkem_pk, mlkem_ct, mlkem_shared.bytes);

        // 3. Combine secrets
        auto combined_secret = combine_secrets(
            x25519_shared.bytes, mlkem_shared.bytes, PROTOCOL_VERSION, "encapsulation");

        // 4. Build shared secret
        KEMSharedSecret hybrid_ss;
        hybrid_ss.type = KEMType::HYBRID_X25519_MLKEM1024;
        std::memcpy(hybrid_ss.secret.data(), combined_secret.data(), 32);
        side_channel::secure_zero_memory(combined_secret.data(), 32);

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
     * @throws std::invalid_argument if inputs are malformed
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

        // Parse hybrid ciphertext
        uint8_t version = ct[0];
        if (version != PROTOCOL_VERSION) {
            throw std::runtime_error(
                "Protocol version mismatch: expected " +
                std::to_string(PROTOCOL_VERSION) + ", got " +
                std::to_string(version));
        }

        const auto x25519_sk = sk.first<X25519_SK_SIZE>();
        const auto mlkem_sk = sk.subspan<X25519_SK_SIZE>();
        const auto x25519_eph_pk = ct.subspan<1, X25519_PK_SIZE>();
        const auto mlkem_ct = ct.subspan<1 + X25519_PK_SIZE>();

        // 1. X25519: Compute DH
        WipedArray<crypto_scalarmult_BYTES> x25519_shared;
        if (crypto_scalarmult(x25519_shared.bytes.data(),
                             x25519_sk.data(),
                             x25519_eph_pk.data()) != 0) {
            throw std::runtime_error("X25519 key exchange failed (invalid ephemeral key?)");
        }

        // 2. ML-KEM-1024: Decapsulate
        WipedArray<MLKEMWrapper::SHARED_SECRET_BYTES> mlkem_shared;
        mlkem_.decapsulate_into(mlkem_ct, mlkem_sk, mlkem_shared.bytes);

        // 3. Combine secrets
        auto combined_secret = combine_secrets(
            x25519_shared.bytes, mlkem_shared.bytes, ciphertext.version, "encapsulation");

        // 4. Build shared secret
        KEMSharedSecret hybrid_ss;
        hybrid_ss.type = KEMType::HYBRID_X25519_MLKEM1024;
        std::memcpy(hybrid_ss.secret.data(), combined_secret.data(), 32);
        side_channel::secure_zero_memory(combined_secret.data(), 32);

        if (Config::instance().verbose_logging) {
            std::cerr << "[PQC] Hybrid decaps: ss=32B" << std::endl;
        }

        return hybrid_ss;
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
