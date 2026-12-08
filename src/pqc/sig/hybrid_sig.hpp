/**
 * @file hybrid_sig.hpp
 * @brief Hybrid signature: Ed25519 (classical) concatenated with ML-DSA-87 (PQ).
 *
 * Wire format (concatenated, fixed-size components):
 *   public_key = ed25519_pk(32) || mldsa87_pk(2592)         = 2624 B
 *   secret_key = ed25519_sk(64) || mldsa87_sk(4896)         = 4960 B
 *   signature  = ed25519_sig(64) || mldsa87_sig(4627)       = 4691 B
 *
 * Verification rule: **both** signatures must verify. AND-composition is
 * the standard hybrid-signature construction (RFC 9764 §3.1 strategy):
 * an adversary needs to break Ed25519 AND ML-DSA-87 simultaneously to
 * forge a hybrid sig.
 *
 * @version 4.1.0
 */

#pragma once

#include "sig_interface.hpp"
#include "mldsa_wrapper.hpp"
#include "../pqc_config.hpp"
#include "../../core/flags.hpp"
#include "../../core/side_channel.hpp"

#ifdef NOCTURNE_ENABLE_PQC
#include <sodium.h>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>

namespace nocturne {
namespace pqc {

class HybridSig : public SignatureScheme {
private:
    MLDSAWrapper mldsa_;

    static constexpr size_t ED_PK_SIZE  = crypto_sign_PUBLICKEYBYTES;  // 32
    static constexpr size_t ED_SK_SIZE  = crypto_sign_SECRETKEYBYTES;  // 64
    static constexpr size_t ED_SIG_SIZE = crypto_sign_BYTES;           // 64

    // ML-DSA halves derived from the wrapper's FIPS 204 constants so the
    // two layers can never drift apart.
    static constexpr size_t MLDSA_PK_SIZE  = MLDSAWrapper::PUBLIC_KEY_BYTES;
    static constexpr size_t MLDSA_SK_SIZE  = MLDSAWrapper::SECRET_KEY_BYTES;
    static constexpr size_t MLDSA_SIG_SIZE = MLDSAWrapper::SIGNATURE_BYTES;

    static constexpr size_t HYBRID_PK_SIZE  = ED_PK_SIZE  + MLDSA_PK_SIZE;   // 2624
    static constexpr size_t HYBRID_SK_SIZE  = ED_SK_SIZE  + MLDSA_SK_SIZE;   // 4960
    static constexpr size_t HYBRID_SIG_SIZE = ED_SIG_SIZE + MLDSA_SIG_SIZE;  // 4691

    // Wire contract: the hybrid signature must fit the packet field cap.
    static_assert(HYBRID_SIG_SIZE <= MAX_PQC_SIG_SIZE,
                  "hybrid signature exceeds MAX_PQC_SIG_SIZE");

public:
    HybridSig() = default;
    ~HybridSig() override = default;

    // Both halves of a secret key are generated, and read, in place: no
    // temporary copy of either secret key exists on any path, including when
    // a step throws (NKX-AUD-030-R4).

    SigKeyPair generate_keypair() override {
        // kp wipes its secret key on every exit path.
        SigKeyPair kp;
        kp.type       = SigType::HYBRID_ED25519_MLDSA87;
        kp.created_at = std::chrono::system_clock::now();
        kp.public_key.resize(HYBRID_PK_SIZE);
        kp.secret_key.resize(HYBRID_SK_SIZE);

        // Ed25519 half via libsodium: the first 32 B of pk, 64 B of sk.
        if (crypto_sign_keypair(kp.public_key.data(), kp.secret_key.data()) != 0) {
            throw std::runtime_error("Hybrid sig: Ed25519 keygen failed");
        }

        // ML-DSA-87 half via liboqs: the rest.
        mldsa_.keypair_into(
            std::span<uint8_t, MLDSA_PK_SIZE>{kp.public_key.data() + ED_PK_SIZE, MLDSA_PK_SIZE},
            std::span<uint8_t, MLDSA_SK_SIZE>{kp.secret_key.data() + ED_SK_SIZE, MLDSA_SK_SIZE});
        return kp;
    }

    Signature sign(BytesView message,
                   const std::vector<uint8_t>& secret_key) override {
        if (secret_key.size() != HYBRID_SK_SIZE) {
            throw std::invalid_argument(
                "Hybrid sig: secret key wrong size (expected " +
                std::to_string(HYBRID_SK_SIZE) + ", got " +
                std::to_string(secret_key.size()) + ")");
        }

        // Both signatures are written straight into the result.
        Signature out;
        out.type = SigType::HYBRID_ED25519_MLDSA87;
        out.bytes.resize(HYBRID_SIG_SIZE);

        // Ed25519 half — sk is the first 64 B of the hybrid sk.
        unsigned long long ed_siglen = 0;
        if (crypto_sign_detached(out.bytes.data(), &ed_siglen,
                                 message.data(), message.size(),
                                 secret_key.data()) != 0 ||
            ed_siglen != ED_SIG_SIZE) {
            throw std::runtime_error("Hybrid sig: Ed25519 sign failed");
        }

        // ML-DSA half — sk is the trailing 4896 B.
        const std::size_t mldsa_siglen = mldsa_.sign_into(
            message,
            std::span<const uint8_t, MLDSA_SK_SIZE>{secret_key.data() + ED_SK_SIZE, MLDSA_SK_SIZE},
            std::span<uint8_t, MLDSA_SIG_SIZE>{out.bytes.data() + ED_SIG_SIZE, MLDSA_SIG_SIZE});
        out.bytes.resize(ED_SIG_SIZE + mldsa_siglen);
        return out;
    }

    bool verify(BytesView message,
                const Signature& signature,
                const std::vector<uint8_t>& public_key) override {
        if (signature.type != SigType::HYBRID_ED25519_MLDSA87) return false;
        if (public_key.size() != HYBRID_PK_SIZE)               return false;
        if (signature.bytes.size() != HYBRID_SIG_SIZE)         return false;

        // Ed25519 half.
        if (crypto_sign_verify_detached(
                signature.bytes.data(),
                message.data(), message.size(),
                public_key.data()) != 0) {
            return false;
        }

        // ML-DSA half. AND-composition: classical pass alone is not enough.
        Signature mldsa_only;
        mldsa_only.type = SigType::PURE_MLDSA87;
        mldsa_only.bytes.assign(signature.bytes.begin() + ED_SIG_SIZE,
                                signature.bytes.end());
        std::vector<uint8_t> mldsa_pk(public_key.begin() + ED_PK_SIZE,
                                      public_key.end());
        return mldsa_.verify(message, mldsa_only, mldsa_pk);
    }

    SigType     get_type()        const override { return SigType::HYBRID_ED25519_MLDSA87; }
    size_t      public_key_size() const override { return HYBRID_PK_SIZE; }
    size_t      secret_key_size() const override { return HYBRID_SK_SIZE; }
    size_t      signature_size()  const override { return HYBRID_SIG_SIZE; }
    std::string algorithm_name()  const override { return "Hybrid-Ed25519-ML-DSA-87"; }
};

} // namespace pqc
} // namespace nocturne

#endif // NOCTURNE_ENABLE_PQC
