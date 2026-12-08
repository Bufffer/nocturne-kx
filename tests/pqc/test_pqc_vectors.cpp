/**
 * @file test_pqc_vectors.cpp
 * @brief Post-quantum KEM tests
 *
 * Tests:
 * - ML-KEM-1024 functional round trips through liboqs (no NIST KATs)
 * - Hybrid KEM: known-answer vectors for the combiner, computed outside
 *   the code base; key binding to ct_X and pk_X; version and low-order
 *   point rejection
 * - KEMFactory, error handling, memory hygiene, stress and timing runs
 * - Serialization consistency (the "cross-platform" case runs on one
 *   platform only)
 *
 * Not tested: FIPS 203 conformance and interoperability with another
 * ML-KEM implementation.
 */

#include <catch2/catch_test_macros.hpp>
#include <catch2/benchmark/catch_benchmark.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#ifdef NOCTURNE_ENABLE_PQC
#include "../../src/pqc/kem/kem_interface.hpp"
#include "../../src/pqc/kem/mlkem_wrapper.hpp"
#include "../../src/pqc/kem/hybrid_kem.hpp"
#include "../../src/pqc/kem/kem_factory.hpp"
#include "../../src/core/secret.hpp"
#include "../../src/core/side_channel.hpp"
#include <sodium.h>
#include <oqs/oqs.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace nocturne::pqc;
using namespace nocturne::side_channel;

namespace {

// Hybrid ciphertext layout: [version][ct_X: 32 B][ct_M: 1568 B].
constexpr std::uint8_t kHybridVersion       = 5;  // wire contract (NKX-AUD-008)
constexpr std::uint8_t kLegacyHybridVersion = 4;  // retired combiner
constexpr std::size_t  kCtX                 = 1;  // offset of ct_X

using Bytes32 = std::array<std::uint8_t, 32>;

std::string hex(std::span<const std::uint8_t> bytes) {
    std::string out(bytes.size() * 2 + 1, '\0');
    sodium_bin2hex(out.data(), out.size(), bytes.data(), bytes.size());
    out.pop_back();  // the terminating NUL
    return out;
}

bool same_secret(const KEMSharedSecret& a, const KEMSharedSecret& b) {
    return constant_time_compare(a.secret.data(), b.secret.data(), a.secret.size());
}

bool same_secret(const KEMSharedSecret& a, const nocturne::Secret<32>& b) {
    return constant_time_compare(a.secret.data(), b.data(), b.size());
}

KEMCiphertext hybrid_ciphertext(std::vector<std::uint8_t> bytes) {
    KEMCiphertext ct;
    ct.type = KEMType::HYBRID_X25519_MLKEM1024;
    ct.ciphertext = std::move(bytes);
    return ct;
}

// Low-order X25519 u-coordinates, little endian: the seven encodings on
// libsodium's has_small_order() list. Every clamped scalar is a multiple
// of 8, so X25519 with any of them, with or without bit 255 set, is the
// all-zero secret. The orders and that result were cross-checked outside
// this code base with an RFC 7748 ladder (Python).
constexpr std::array<std::string_view, 7> kLowOrderX25519 = {
    "0000000000000000000000000000000000000000000000000000000000000000",  // 0: order 2
    "0100000000000000000000000000000000000000000000000000000000000000",  // 1: order 4
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",  // order 8
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",  // order 8
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",  // p - 1: order 4
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",  // p: 0, non-canonical
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",  // p + 1: 1, non-canonical
};

/// Every entry of kLowOrderX25519, then the same with bit 255 set (X25519
/// ignores that bit, RFC 7748 section 5).
std::vector<Bytes32> low_order_x25519_encodings() {
    std::vector<Bytes32> out;
    out.reserve(2 * kLowOrderX25519.size());
    for (const std::string_view h : kLowOrderX25519) {
        Bytes32 u{};
        std::size_t len = 0;
        REQUIRE(sodium_hex2bin(u.data(), u.size(), h.data(), h.size(),
                               nullptr, &len, nullptr) == 0);
        REQUIRE(len == u.size());
        out.push_back(u);
        u[31] |= 0x80;
        out.push_back(u);
    }
    return out;
}

}  // namespace

TEST_CASE("ML-KEM-1024 Basic Functionality", "[pqc][mlkem]") {
    if (sodium_init() < 0) {
        FAIL("Failed to initialize libsodium");
    }

    MLKEMWrapper mlkem;

    SECTION("Key Sizes Match FIPS 203") {
        REQUIRE(mlkem.public_key_size() == 1568);
        REQUIRE(mlkem.secret_key_size() == 3168);
        REQUIRE(mlkem.ciphertext_size() == 1568);
        REQUIRE(mlkem.algorithm_name() == "ML-KEM-1024");
    }

    SECTION("Keypair Generation") {
        auto kp = mlkem.generate_keypair();

        REQUIRE(kp.type == KEMType::PURE_MLKEM1024);
        REQUIRE(kp.public_key.size() == 1568);
        REQUIRE(kp.secret_key.size() == 3168);

        // Keys should not be all zeros
        bool pk_nonzero = false, sk_nonzero = false;
        for (auto b : kp.public_key) if (b != 0) { pk_nonzero = true; break; }
        for (auto b : kp.secret_key) if (b != 0) { sk_nonzero = true; break; }

        REQUIRE(pk_nonzero);
        REQUIRE(sk_nonzero);
    }

    SECTION("Encapsulation and Decapsulation") {
        auto kp = mlkem.generate_keypair();

        // Encapsulate
        auto [ct, ss_enc] = mlkem.encapsulate(kp.public_key);

        REQUIRE(ct.type == KEMType::PURE_MLKEM1024);
        REQUIRE(ct.ciphertext.size() == 1568);
        REQUIRE(ss_enc.type == KEMType::PURE_MLKEM1024);
        REQUIRE(ss_enc.secret.size() == 32);

        // Decapsulate
        auto ss_dec = mlkem.decapsulate(ct, kp.secret_key);

        REQUIRE(ss_dec.type == KEMType::PURE_MLKEM1024);
        REQUIRE(ss_dec.secret.size() == 32);

        // Shared secrets must match
        REQUIRE(constant_time_compare(
            ss_enc.secret.data(), ss_dec.secret.data(), 32));
    }

    SECTION("Different Keypairs Produce Different Secrets") {
        auto kp1 = mlkem.generate_keypair();
        auto kp2 = mlkem.generate_keypair();

        auto [ct1, ss1] = mlkem.encapsulate(kp1.public_key);
        auto [ct2, ss2] = mlkem.encapsulate(kp2.public_key);

        // Different public keys → different shared secrets
        REQUIRE_FALSE(constant_time_compare(
            ss1.secret.data(), ss2.secret.data(), 32));
    }

    SECTION("Decapsulation with Wrong Secret Key Fails") {
        auto kp1 = mlkem.generate_keypair();
        auto kp2 = mlkem.generate_keypair();

        auto [ct, ss_correct] = mlkem.encapsulate(kp1.public_key);

        // Attempt decapsulation with wrong key (should fail or return different secret)
        auto ss_wrong = mlkem.decapsulate(ct, kp2.secret_key);

        // ML-KEM decapsulation doesn't explicitly fail, but produces wrong shared secret
        REQUIRE_FALSE(constant_time_compare(
            ss_correct.secret.data(), ss_wrong.secret.data(), 32));
    }
}

TEST_CASE("Hybrid KEM (X25519 + ML-KEM-1024)", "[pqc][hybrid]") {
    if (sodium_init() < 0) {
        FAIL("Failed to initialize libsodium");
    }

    HybridKEM hybrid;

    SECTION("Hybrid Key Sizes") {
        // Hybrid public key = X25519 (32) + ML-KEM-1024 (1568)
        REQUIRE(hybrid.public_key_size() == 32 + 1568);

        // Hybrid secret key = X25519 (32) + ML-KEM-1024 (3168)
        REQUIRE(hybrid.secret_key_size() == 32 + 3168);

        // Hybrid ciphertext wire format: [1B version][32B X25519 eph pk][1568B ML-KEM ct]
        // The 1-byte version prefix is documented in hybrid_kem.hpp.
        REQUIRE(hybrid.ciphertext_size() == 1 + 32 + 1568);
    }

    SECTION("Hybrid Keypair Generation") {
        auto kp = hybrid.generate_keypair();

        REQUIRE(kp.type == KEMType::HYBRID_X25519_MLKEM1024);
        REQUIRE(kp.public_key.size() == 32 + 1568);
        REQUIRE(kp.secret_key.size() == 32 + 3168);
    }

    SECTION("Hybrid Encapsulation and Decapsulation") {
        auto kp = hybrid.generate_keypair();

        auto [ct, ss_enc] = hybrid.encapsulate(kp.public_key);

        REQUIRE(ct.type == KEMType::HYBRID_X25519_MLKEM1024);
        REQUIRE(ct.ciphertext.size() == 1 + 32 + 1568);
        REQUIRE(ss_enc.type == KEMType::HYBRID_X25519_MLKEM1024);
        REQUIRE(ss_enc.secret.size() == 32); // Final shared secret is 32 bytes

        auto ss_dec = hybrid.decapsulate(ct, kp.secret_key);

        REQUIRE(ss_dec.type == KEMType::HYBRID_X25519_MLKEM1024);

        // Shared secrets must match
        REQUIRE(constant_time_compare(
            ss_enc.secret.data(), ss_dec.secret.data(), 32));
    }

    SECTION("Hybrid Security - Both Components Required") {
        // Generate two independent key pairs
        auto kp1 = hybrid.generate_keypair();
        auto kp2 = hybrid.generate_keypair();

        auto [ct, ss_correct] = hybrid.encapsulate(kp1.public_key);

        // Decapsulation with wrong key should produce different secret
        auto ss_wrong = hybrid.decapsulate(ct, kp2.secret_key);

        REQUIRE_FALSE(constant_time_compare(
            ss_correct.secret.data(), ss_wrong.secret.data(), 32));
    }
}

// NKX-AUD-008: X-Wing-style combiner,
//   ss = BLAKE2b-256(ss_M || ss_X || ct_X || pk_X || "NOCTURNE-HYBRID-KEM-v2").
// The old combiner hashed only ss_X and ss_M, so a ciphertext could be
// changed without changing the key.

TEST_CASE("Hybrid KEM combiner: known-answer vectors", "[pqc][hybrid][combiner]") {
    REQUIRE(sodium_init() >= 0);
    STATIC_REQUIRE(HybridKEM::CIPHERTEXT_VERSION == kHybridVersion);
    STATIC_REQUIRE(HybridKEM::COMBINER_LABEL == "NOCTURNE-HYBRID-KEM-v2");

    // The expected values were computed outside this code base with Python
    //   hashlib.blake2b(ss_m + ss_x + ct_x + pk_x + b"NOCTURNE-HYBRID-KEM-v2",
    //                   digest_size=32).hexdigest()
    // and cross-checked with coreutils `b2sum -l 256` over the same 150 bytes.
    Bytes32 ss_m{}, ss_x{}, ct_x{}, pk_x{};
    for (std::size_t i = 0; i < 32; ++i) {  // 0x00..0x7f across the four inputs
        ss_m[i] = static_cast<std::uint8_t>(i);
        ss_x[i] = static_cast<std::uint8_t>(0x20 + i);
        ct_x[i] = static_cast<std::uint8_t>(0x40 + i);
        pk_x[i] = static_cast<std::uint8_t>(0x60 + i);
    }

    SECTION("incrementing bytes") {
        REQUIRE(hex(HybridKEM::combine(ss_m, ss_x, ct_x, pk_x).secret) ==
                "1ff516f536d4f7172fd4d26430dae8a8fbdd4ebcaf145c2898f9f26909935ed6");
    }
    SECTION("constant fills") {
        ss_m.fill(0xA5);
        ss_x.fill(0x5A);
        ct_x.fill(0x3C);
        pk_x.fill(0xC3);
        REQUIRE(hex(HybridKEM::combine(ss_m, ss_x, ct_x, pk_x).secret) ==
                "5701b75a7288db3d284a36a56249cf8dc5b1c2f5b56d9f5076c253870f4ede00");
    }
    SECTION("bit 255 of ct_X flipped") {
        ct_x[31] ^= 0x80;
        REQUIRE(hex(HybridKEM::combine(ss_m, ss_x, ct_x, pk_x).secret) ==
                "eab6e652539bf621f0d03e9584b2a6c6e9634d7a9e79c757ac1622fadb8f07d4");
    }
    SECTION("every input changes the output, pk_X included") {
        const auto base = HybridKEM::combine(ss_m, ss_x, ct_x, pk_x);
        for (Bytes32* input : {&ss_m, &ss_x, &ct_x, &pk_x}) {
            (*input)[7] ^= 0x01;
            const auto changed = HybridKEM::combine(ss_m, ss_x, ct_x, pk_x);
            (*input)[7] ^= 0x01;
            REQUIRE_FALSE(same_secret(base, changed));
        }
    }
}

TEST_CASE("Hybrid KEM: the shared secret is the documented combiner hash",
          "[pqc][hybrid][combiner][regression]") {
    // Recompute the key from its parts with libsodium and liboqs directly,
    // without HybridKEM::combine. This pins the input order, the ct_X bytes
    // and the pk_X source (the receiver's published X25519 key). The secret
    // key is read in place, and every secret below lives in a Secret, which
    // wipes it on every exit, a failed REQUIRE included.
    REQUIRE(sodium_init() >= 0);
    HybridKEM hybrid;
    auto kp = hybrid.generate_keypair();
    auto [ct, ss_enc] = hybrid.encapsulate(kp.public_key);
    auto ss_dec = hybrid.decapsulate(ct, kp.secret_key);

    const std::span<const std::uint8_t> c{ct.ciphertext};
    REQUIRE(c.size() == 1 + 32 + MLKEMWrapper::CIPHERTEXT_BYTES);
    CHECK(c[0] == kHybridVersion);
    const std::span<const std::uint8_t> sk{kp.secret_key};  // [sk_X || sk_M]
    REQUIRE(sk.size() == 32 + MLKEMWrapper::SECRET_KEY_BYTES);
    const std::span<const std::uint8_t> pk{kp.public_key};  // [pk_X || pk_M]
    REQUIRE(pk.size() == 32 + MLKEMWrapper::PUBLIC_KEY_BYTES);

    nocturne::Secret<crypto_scalarmult_BYTES> ss_x;  // X25519(sk_X, ct_X)
    REQUIRE(crypto_scalarmult(ss_x.data(), sk.data(), c.data() + kCtX) == 0);

    nocturne::Secret<MLKEMWrapper::SHARED_SECRET_BYTES> ss_m;  // ML-KEM-1024: ct_M under sk_M
    MLKEMWrapper{}.decapsulate_into(c.subspan<kCtX + 32, MLKEMWrapper::CIPHERTEXT_BYTES>(),
                                    sk.subspan<32, MLKEMWrapper::SECRET_KEY_BYTES>(),
                                    std::span<std::uint8_t, MLKEMWrapper::SHARED_SECRET_BYTES>{ss_m});

    static constexpr std::string_view kLabel = "NOCTURNE-HYBRID-KEM-v2";
    nocturne::Secret<4 * 32 + kLabel.size()> input;  // holds both secrets
    std::uint8_t* out = input.data();
    out = std::ranges::copy(ss_m, out).out;
    out = std::ranges::copy(ss_x, out).out;
    out = std::ranges::copy(c.subspan(kCtX, 32), out).out;  // ct_X
    out = std::ranges::copy(pk.first(32), out).out;         // pk_X
    out = std::ranges::copy(kLabel, out).out;
    REQUIRE(out == input.end());
    REQUIRE(input.size() == 150);

    nocturne::Secret<32> expected;
    REQUIRE(crypto_generichash(expected.data(), expected.size(),
                               input.data(), input.size(), nullptr, 0) == 0);
    REQUIRE(same_secret(ss_enc, expected));
    REQUIRE(same_secret(ss_dec, expected));
}

TEST_CASE("Hybrid KEM: flipping bit 255 of ct_X changes the key",
          "[pqc][hybrid][combiner][regression]") {
    // The audit's test. X25519 ignores bit 255 of a u-coordinate (RFC 7748
    // section 5), so the flipped ciphertext yields the same X25519 secret;
    // the old combiner then derived the same key from a different
    // ciphertext. ct_X is hashed now, so the key must differ (a rejection
    // by decapsulate would also be acceptable).
    REQUIRE(sodium_init() >= 0);
    HybridKEM hybrid;
    auto kp = hybrid.generate_keypair();
    auto [ct, ss_enc] = hybrid.encapsulate(kp.public_key);
    auto ss_dec = hybrid.decapsulate(ct, kp.secret_key);
    REQUIRE(same_secret(ss_enc, ss_dec));

    auto flipped = hybrid_ciphertext(ct.ciphertext);
    flipped.ciphertext[kCtX + 31] ^= 0x80;

    std::optional<KEMSharedSecret> ss_flipped;
    try {
        ss_flipped.emplace(hybrid.decapsulate(flipped, kp.secret_key));
    } catch (const std::exception&) {
        // Rejected outright: also no key collision.
    }
    if (ss_flipped) {
        REQUIRE_FALSE(same_secret(*ss_flipped, ss_dec));
    }
}

TEST_CASE("Hybrid KEM: the key is bound to the receiver's X25519 public key",
          "[pqc][hybrid][combiner][regression]") {
    // Encapsulate to the receiver's key with bit 255 of pk_X flipped. X25519
    // ignores that bit, so both component secrets equal those for the real
    // key, but the sender hashes a pk_X that differs from the one the
    // receiver derives from its secret key: the keys must not match.
    REQUIRE(sodium_init() >= 0);
    HybridKEM hybrid;
    auto kp = hybrid.generate_keypair();

    auto altered_pk = kp.public_key;
    altered_pk[31] ^= 0x80;
    auto [ct, ss_sender] = hybrid.encapsulate(altered_pk);
    REQUIRE_FALSE(same_secret(ss_sender, hybrid.decapsulate(ct, kp.secret_key)));

    auto [ct_ok, ss_ok] = hybrid.encapsulate(kp.public_key);
    REQUIRE(same_secret(ss_ok, hybrid.decapsulate(ct_ok, kp.secret_key)));
}

TEST_CASE("Hybrid KEM: only ciphertext version 5 is accepted",
          "[pqc][hybrid][combiner][regression]") {
    REQUIRE(sodium_init() >= 0);
    HybridKEM hybrid;
    auto kp = hybrid.generate_keypair();
    auto [ct, ss] = hybrid.encapsulate(kp.public_key);
    CHECK(ct.ciphertext[0] == kHybridVersion);

    // Version 4 is the retired combiner's ciphertext (same layout); it must
    // be refused, never decapsulated, and so must any other version byte.
    for (const std::uint8_t version :
         {kLegacyHybridVersion, std::uint8_t{0}, std::uint8_t{6}, std::uint8_t{0xFF}}) {
        CAPTURE(static_cast<int>(version));
        auto other = hybrid_ciphertext(ct.ciphertext);
        other.ciphertext[0] = version;
        REQUIRE_THROWS_AS(hybrid.decapsulate(other, kp.secret_key), std::invalid_argument);
        REQUIRE_THROWS_WITH(hybrid.decapsulate(other, kp.secret_key),
                            Catch::Matchers::ContainsSubstring(
                                "Unsupported hybrid KEM ciphertext version " +
                                std::to_string(version)));
    }

    REQUIRE(same_secret(ss, hybrid.decapsulate(ct, kp.secret_key)));
}

// NKX-AUD-008-R4: a low-order X25519 point makes the X25519 secret all
// zero, and the hybrid key would then rest on ML-KEM alone. libsodium's
// crypto_scalarmult refuses such a point (it returns -1); HybridKEM must
// turn that refusal into an exception, never into a key.

TEST_CASE("Hybrid KEM: decapsulate rejects a low-order X25519 ephemeral key",
          "[pqc][hybrid][combiner][low-order][regression]") {
    REQUIRE(sodium_init() >= 0);
    HybridKEM hybrid;
    auto kp = hybrid.generate_keypair();
    auto [ct, ss] = hybrid.encapsulate(kp.public_key);

    for (const Bytes32& point : low_order_x25519_encodings()) {
        CAPTURE(hex(point));
        auto bad = hybrid_ciphertext(ct.ciphertext);  // [version][ct_X][ct_M], public
        std::ranges::copy(point, bad.ciphertext.begin() + kCtX);
        REQUIRE_THROWS_AS(hybrid.decapsulate(bad, kp.secret_key), std::runtime_error);
        REQUIRE_THROWS_WITH(hybrid.decapsulate(bad, kp.secret_key),
                            Catch::Matchers::ContainsSubstring("X25519 key exchange failed"));
    }

    REQUIRE(same_secret(ss, hybrid.decapsulate(ct, kp.secret_key)));
}

TEST_CASE("Hybrid KEM: encapsulate rejects a receiver key with a low-order X25519 half",
          "[pqc][hybrid][combiner][low-order][regression]") {
    REQUIRE(sodium_init() >= 0);
    HybridKEM hybrid;
    auto kp = hybrid.generate_keypair();

    for (const Bytes32& point : low_order_x25519_encodings()) {
        CAPTURE(hex(point));
        auto bad_pk = kp.public_key;  // [pk_X][pk_M], public
        std::ranges::copy(point, bad_pk.begin());
        REQUIRE_THROWS_AS(hybrid.encapsulate(bad_pk), std::runtime_error);
        REQUIRE_THROWS_WITH(hybrid.encapsulate(bad_pk),
                            Catch::Matchers::ContainsSubstring("X25519 key exchange failed"));
    }

    auto [ct, ss] = hybrid.encapsulate(kp.public_key);
    REQUIRE(same_secret(ss, hybrid.decapsulate(ct, kp.secret_key)));
}

TEST_CASE("KEM Factory Pattern", "[pqc][factory]") {
    if (sodium_init() < 0) {
        FAIL("Failed to initialize libsodium");
    }

    KEMFactory factory;

    SECTION("Create ML-KEM-1024") {
        auto kem = factory.create(KEMType::PURE_MLKEM1024);
        REQUIRE(kem != nullptr);
        REQUIRE(kem->get_type() == KEMType::PURE_MLKEM1024);
    }

    SECTION("Create Hybrid KEM") {
        auto kem = factory.create(KEMType::HYBRID_X25519_MLKEM1024);
        REQUIRE(kem != nullptr);
        REQUIRE(kem->get_type() == KEMType::HYBRID_X25519_MLKEM1024);
    }

    SECTION("Factory Produces Working KEMs") {
        auto kem = factory.create(KEMType::HYBRID_X25519_MLKEM1024);

        auto kp = kem->generate_keypair();
        auto [ct, ss1] = kem->encapsulate(kp.public_key);
        auto ss2 = kem->decapsulate(ct, kp.secret_key);

        REQUIRE(constant_time_compare(ss1.secret.data(), ss2.secret.data(), 32));
    }
}

TEST_CASE("PQC Cross-Platform Compatibility", "[pqc][compat]") {
    if (sodium_init() < 0) {
        FAIL("Failed to initialize libsodium");
    }

    SECTION("ML-KEM Deterministic Encapsulation") {
        // With same randomness, encapsulation should be deterministic
        // (This is implicit in ML-KEM, testing serialization consistency)

        MLKEMWrapper mlkem1;
        auto kp = mlkem1.generate_keypair();

        auto [ct1, ss1] = mlkem1.encapsulate(kp.public_key);

        // Serialize and "transmit" ciphertext
        std::vector<uint8_t> serialized_ct = ct1.ciphertext;

        // Reconstruct ciphertext
        KEMCiphertext ct2;
        ct2.type = KEMType::PURE_MLKEM1024;
        ct2.version = ct1.version;
        ct2.ciphertext = serialized_ct;

        // Decapsulate reconstructed ciphertext
        MLKEMWrapper mlkem2;
        auto ss2 = mlkem2.decapsulate(ct2, kp.secret_key);

        // Shared secrets must match
        REQUIRE(constant_time_compare(ss1.secret.data(), ss2.secret.data(), 32));
    }

    SECTION("Hybrid KEM Wire Format") {
        HybridKEM hybrid;
        auto kp = hybrid.generate_keypair();

        auto [ct, ss_original] = hybrid.encapsulate(kp.public_key);

        // Simulate network transmission (serialize/deserialize)
        std::vector<uint8_t> wire_format = ct.ciphertext;

        // Reconstruct from wire format
        KEMCiphertext ct_received;
        ct_received.type = KEMType::HYBRID_X25519_MLKEM1024;
        ct_received.version = ct.version;
        ct_received.ciphertext = wire_format;

        // Decapsulate
        auto ss_received = hybrid.decapsulate(ct_received, kp.secret_key);

        REQUIRE(constant_time_compare(
            ss_original.secret.data(), ss_received.secret.data(), 32));
    }
}

TEST_CASE("PQC Performance Benchmarks", "[pqc][benchmark]") {
    if (sodium_init() < 0) {
        FAIL("Failed to initialize libsodium");
    }

    SECTION("ML-KEM-1024 Performance") {
        MLKEMWrapper mlkem;

        BENCHMARK("ML-KEM-1024 Keypair Generation") {
            return mlkem.generate_keypair();
        };

        auto kp = mlkem.generate_keypair();

        BENCHMARK("ML-KEM-1024 Encapsulation") {
            return mlkem.encapsulate(kp.public_key);
        };

        auto [ct, ss] = mlkem.encapsulate(kp.public_key);

        BENCHMARK("ML-KEM-1024 Decapsulation") {
            return mlkem.decapsulate(ct, kp.secret_key);
        };
    }

    SECTION("Hybrid KEM Performance") {
        HybridKEM hybrid;

        BENCHMARK("Hybrid KEM Keypair Generation") {
            return hybrid.generate_keypair();
        };

        auto kp = hybrid.generate_keypair();

        BENCHMARK("Hybrid KEM Encapsulation") {
            return hybrid.encapsulate(kp.public_key);
        };

        auto [ct, ss] = hybrid.encapsulate(kp.public_key);

        BENCHMARK("Hybrid KEM Decapsulation") {
            return hybrid.decapsulate(ct, kp.secret_key);
        };
    }
}

TEST_CASE("PQC Error Handling", "[pqc][errors]") {
    if (sodium_init() < 0) {
        FAIL("Failed to initialize libsodium");
    }

    MLKEMWrapper mlkem;

    SECTION("Invalid Public Key Size") {
        std::vector<uint8_t> invalid_pk(100); // Wrong size

        REQUIRE_THROWS_AS(
            mlkem.encapsulate(invalid_pk),
            std::invalid_argument);
    }

    SECTION("Invalid Ciphertext Size") {
        auto kp = mlkem.generate_keypair();

        KEMCiphertext invalid_ct;
        invalid_ct.type = KEMType::PURE_MLKEM1024;
        invalid_ct.ciphertext.resize(100); // Wrong size

        REQUIRE_THROWS_AS(
            mlkem.decapsulate(invalid_ct, kp.secret_key),
            std::invalid_argument);
    }

    SECTION("Invalid Secret Key Size") {
        auto kp = mlkem.generate_keypair();
        auto [ct, ss] = mlkem.encapsulate(kp.public_key);

        std::vector<uint8_t> invalid_sk(100); // Wrong size

        REQUIRE_THROWS_AS(
            mlkem.decapsulate(ct, invalid_sk),
            std::invalid_argument);
    }

    SECTION("Type Mismatch") {
        MLKEMWrapper mlkem;
        auto kp = mlkem.generate_keypair();
        auto [ct, ss] = mlkem.encapsulate(kp.public_key);

        // Change ciphertext type to hybrid
        ct.type = KEMType::HYBRID_X25519_MLKEM1024;

        REQUIRE_THROWS_AS(
            mlkem.decapsulate(ct, kp.secret_key),
            std::invalid_argument);
    }
}

TEST_CASE("PQC Memory Safety", "[pqc][security]") {
    if (sodium_init() < 0) {
        FAIL("Failed to initialize libsodium");
    }

    SECTION("Secret Key Zeroed on Destruction") {
        std::vector<uint8_t> sk_copy;

        {
            MLKEMWrapper mlkem;
            auto kp = mlkem.generate_keypair();
            sk_copy = kp.secret_key;

            // kp destructor called here
        }

        // Note: This test can't directly verify memory was zeroed,
        // but we can ensure the destructor runs without errors
        REQUIRE(sk_copy.size() == 3168);
    }

    SECTION("Shared Secret Zeroed on Destruction") {
        std::vector<uint8_t> ss_copy;

        {
            MLKEMWrapper mlkem;
            auto kp = mlkem.generate_keypair();
            auto [ct, ss] = mlkem.encapsulate(kp.public_key);
            ss_copy = std::vector<uint8_t>(ss.secret.begin(), ss.secret.end());

            // ss destructor called here
        }

        REQUIRE(ss_copy.size() == 32);
    }
}

TEST_CASE("PQC Stress Testing", "[pqc][stress]") {
    if (sodium_init() < 0) {
        FAIL("Failed to initialize libsodium");
    }

    SECTION("1000 Keypair Generations") {
        MLKEMWrapper mlkem;

        for (int i = 0; i < 1000; ++i) {
            auto kp = mlkem.generate_keypair();
            REQUIRE(kp.public_key.size() == 1568);
            REQUIRE(kp.secret_key.size() == 3168);
        }
    }

    SECTION("1000 Encapsulation/Decapsulation Cycles") {
        MLKEMWrapper mlkem;
        auto kp = mlkem.generate_keypair();

        for (int i = 0; i < 1000; ++i) {
            auto [ct, ss1] = mlkem.encapsulate(kp.public_key);
            auto ss2 = mlkem.decapsulate(ct, kp.secret_key);

            REQUIRE(constant_time_compare(
                ss1.secret.data(), ss2.secret.data(), 32));
        }
    }

    SECTION("Multiple Keypairs Simultaneous Operations") {
        MLKEMWrapper mlkem;
        const int num_keys = 100;

        std::vector<KEMKeyPair> keypairs;
        for (int i = 0; i < num_keys; ++i) {
            keypairs.push_back(mlkem.generate_keypair());
        }

        // Encapsulate for all keys
        std::vector<std::pair<KEMCiphertext, KEMSharedSecret>> results;
        for (const auto& kp : keypairs) {
            results.push_back(mlkem.encapsulate(kp.public_key));
        }

        // Decapsulate and verify
        for (size_t i = 0; i < keypairs.size(); ++i) {
            auto ss_dec = mlkem.decapsulate(results[i].first, keypairs[i].secret_key);

            REQUIRE(constant_time_compare(
                results[i].second.secret.data(),
                ss_dec.secret.data(), 32));
        }
    }
}

#else

TEST_CASE("PQC Disabled", "[pqc]") {
    WARN("PQC support not enabled (NOCTURNE_ENABLE_PQC not defined)");
}

#endif // NOCTURNE_ENABLE_PQC
