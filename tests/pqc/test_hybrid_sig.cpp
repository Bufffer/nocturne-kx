// HybridSig secret-key hygiene (NKX-AUD-030-R4).
//
// HybridSig::sign() copied the ML-DSA-87 half of the hybrid secret key into a
// plain std::vector and wiped it only after MLDSAWrapper::sign() returned, so
// an exception on the way (std::bad_alloc, a liboqs error) freed the copy
// unwiped. generate_keypair() had the same flaw with its Ed25519 temporary.
//
// This executable replaces the global operator new/delete. While a test
// watches, every allocation is recorded, and every recorded block is scanned
// for key material before it is freed. A fault injector makes the k-th
// allocation throw std::bad_alloc, so each test walks every allocation a call
// makes and checks that no path frees key material unwiped. liboqs allocates
// through malloc, not operator new; its internals are out of scope here.

#include <catch2/catch_test_macros.hpp>

#include "pqc/sig/hybrid_sig.hpp"
#include "pqc/sig/mldsa_wrapper.hpp"

#include <sodium.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <new>
#include <vector>

#ifdef NOCTURNE_ENABLE_PQC

// ThreadSanitizer's runtime defines the global operator new/delete itself, so
// replacing them fails to link ("multiple definition", clang-19
// -fsanitize=thread). Under TSan the hooks are left out and the two tests that
// need them are skipped; the in-place round-trip test still runs.
#if defined(__SANITIZE_THREAD__)
#  define NOCTURNE_NO_HEAP_HOOKS 1
#elif defined(__has_feature)
#  if __has_feature(thread_sanitizer)
#    define NOCTURNE_NO_HEAP_HOOKS 1
#  endif
#endif

namespace heap {

struct Block {
    void*       p;
    std::size_t n;
};

constexpr std::size_t kMaxBlocks = 256;

// Single-threaded by design: Catch2 runs the test cases one after another.
bool        watching    = false;
bool        overflow    = false;  // more live blocks than kMaxBlocks: cannot vouch
std::size_t allocations = 0;      // in the current window
std::size_t fail_at     = 0;      // 1-based allocation that throws; 0 = none
std::size_t leaks       = 0;      // freed blocks that still held key material
Block       blocks[kMaxBlocks];
std::size_t nblocks = 0;

using Detector = bool (*)(const unsigned char* p, std::size_t n);
Detector holds_secret = nullptr;

void start(Detector detector, std::size_t fail_at_allocation) {
    holds_secret = detector;
    fail_at      = fail_at_allocation;
    allocations  = 0;
    leaks        = 0;
    nblocks      = 0;
    overflow     = false;
    watching     = true;
}

void stop() {
    watching = false;
    nblocks  = 0;  // Blocks that outlive the window are not tracked.
}

void on_free(void* p) noexcept {
    if (!watching || p == nullptr) return;
    for (std::size_t i = 0; i < nblocks; ++i) {
        if (blocks[i].p == p) {
            if (holds_secret(static_cast<const unsigned char*>(p), blocks[i].n)) ++leaks;
            blocks[i] = blocks[--nblocks];
            return;
        }
    }
}

}  // namespace heap

#ifndef NOCTURNE_NO_HEAP_HOOKS
void* operator new(std::size_t n) {
    if (heap::watching && ++heap::allocations == heap::fail_at) throw std::bad_alloc{};
    void* p = std::malloc(n != 0 ? n : 1);
    if (p == nullptr) throw std::bad_alloc{};
    if (heap::watching) {
        if (heap::nblocks < heap::kMaxBlocks) {
            heap::blocks[heap::nblocks++] = {p, n};
        } else {
            heap::overflow = true;
        }
    }
    return p;
}
void operator delete(void* p) noexcept {
    heap::on_free(p);
    std::free(p);
}
void operator delete(void* p, std::size_t) noexcept {
    heap::on_free(p);
    std::free(p);
}
#endif  // NOCTURNE_NO_HEAP_HOOKS

namespace {

using nocturne::BytesView;
using nocturne::pqc::HybridSig;
using nocturne::pqc::MLDSAWrapper;
using nocturne::pqc::SigKeyPair;

constexpr std::size_t kEdSk     = crypto_sign_SECRETKEYBYTES;  // 64
constexpr std::size_t kNeedle   = 32;
constexpr std::size_t kMldsaKAt = kEdSk + 32;  // ML-DSA sk = rho(32) | K(32) | ...

// Needles for the sign test: the Ed25519 seed and ML-DSA's secret seed K.
std::array<unsigned char, kNeedle> ed_seed{};
std::array<unsigned char, kNeedle> mldsa_k{};

bool contains(const unsigned char* hay, std::size_t n, const std::array<unsigned char, kNeedle>& needle) {
    for (std::size_t i = 0; i + needle.size() <= n; ++i) {
        if (std::memcmp(hay + i, needle.data(), needle.size()) == 0) return true;
    }
    return false;
}

bool holds_known_key(const unsigned char* p, std::size_t n) {
    return contains(p, n, ed_seed) || contains(p, n, mldsa_k);
}

// For key generation the key is unknown on a failed call, so recognise an
// Ed25519 secret key by its structure: seed (32) || public key derived from it.
bool holds_ed25519_secret_key(const unsigned char* p, std::size_t n) {
    if (n < kEdSk) return false;
    unsigned char pk[crypto_sign_PUBLICKEYBYTES];
    unsigned char sk[crypto_sign_SECRETKEYBYTES];
    crypto_sign_seed_keypair(pk, sk, p);
    sodium_memzero(sk, sizeof sk);
    return std::memcmp(pk, p + crypto_sign_SEEDBYTES, sizeof pk) == 0;
}

const std::vector<std::uint8_t> kMessage(100, 0x42);

}  // namespace

TEST_CASE("HybridSig::sign leaves no copy of the secret key in freed memory, on any path",
          "[pqc][pqc-sig][security]") {
#ifdef NOCTURNE_NO_HEAP_HOOKS
    SKIP("ThreadSanitizer owns operator new/delete here: the heap hooks are disabled");
#endif
    REQUIRE(sodium_init() >= 0);
    HybridSig scheme;
    const SigKeyPair kp = scheme.generate_keypair();
    std::memcpy(ed_seed.data(), kp.secret_key.data(), kNeedle);
    std::memcpy(mldsa_k.data(), kp.secret_key.data() + kMldsaKAt, kNeedle);

    // The normal path, counting the allocations a call makes.
    heap::start(holds_known_key, 0);
    const auto sig = scheme.sign(BytesView{kMessage}, kp.secret_key);
    const std::size_t count = heap::allocations;
    const std::size_t leaks = heap::leaks;
    const bool overflow = heap::overflow;
    heap::stop();
    REQUIRE_FALSE(overflow);
    CHECK(leaks == 0);
    CHECK(sig.bytes.size() == scheme.signature_size());
    CHECK(scheme.verify(BytesView{kMessage}, sig, kp.public_key));
    REQUIRE(count > 0);

    // Every allocation in turn throws std::bad_alloc.
    for (std::size_t k = 1; k <= count; ++k) {
        CAPTURE(k, count);
        heap::start(holds_known_key, k);
        bool threw = false;
        try {
            (void)scheme.sign(BytesView{kMessage}, kp.secret_key);
        } catch (const std::bad_alloc&) {
            threw = true;
        }
        const std::size_t leaked = heap::leaks;
        const bool over = heap::overflow;
        heap::stop();
        REQUIRE_FALSE(over);
        CHECK(threw);
        CHECK(leaked == 0);
    }
    sodium_memzero(ed_seed.data(), ed_seed.size());
    sodium_memzero(mldsa_k.data(), mldsa_k.size());
}

TEST_CASE("HybridSig::generate_keypair leaves no Ed25519 secret key in freed memory, on any path",
          "[pqc][pqc-sig][security]") {
#ifdef NOCTURNE_NO_HEAP_HOOKS
    SKIP("ThreadSanitizer owns operator new/delete here: the heap hooks are disabled");
#endif
    REQUIRE(sodium_init() >= 0);
    HybridSig scheme;

    heap::start(holds_ed25519_secret_key, 0);
    std::size_t count = 0;
    std::size_t leaks = 0;
    bool overflow = false;
    {
        const SigKeyPair kp = scheme.generate_keypair();
        count    = heap::allocations;
        leaks    = heap::leaks;
        overflow = heap::overflow;
    }
    heap::stop();
    REQUIRE_FALSE(overflow);
    CHECK(leaks == 0);
    REQUIRE(count > 0);

    for (std::size_t k = 1; k <= count; ++k) {
        CAPTURE(k, count);
        heap::start(holds_ed25519_secret_key, k);
        bool threw = false;
        try {
            (void)scheme.generate_keypair();
        } catch (const std::bad_alloc&) {
            threw = true;
        }
        const std::size_t leaked = heap::leaks;
        const bool over = heap::overflow;
        heap::stop();
        REQUIRE_FALSE(over);
        CHECK(threw);
        CHECK(leaked == 0);
    }
}

TEST_CASE("HybridSig and MLDSAWrapper: in-place signing round-trips and rejects tampering",
          "[pqc][pqc-sig]") {
    REQUIRE(sodium_init() >= 0);

    HybridSig hybrid;
    const SigKeyPair hkp = hybrid.generate_keypair();
    REQUIRE(hkp.public_key.size() == hybrid.public_key_size());
    REQUIRE(hkp.secret_key.size() == hybrid.secret_key_size());
    auto hsig = hybrid.sign(BytesView{kMessage}, hkp.secret_key);
    REQUIRE(hsig.bytes.size() == hybrid.signature_size());
    CHECK(hybrid.verify(BytesView{kMessage}, hsig, hkp.public_key));
    hsig.bytes[10] ^= 0x01;  // Ed25519 half
    CHECK_FALSE(hybrid.verify(BytesView{kMessage}, hsig, hkp.public_key));
    hsig.bytes[10] ^= 0x01;
    hsig.bytes[crypto_sign_BYTES + 10] ^= 0x01;  // ML-DSA half
    CHECK_FALSE(hybrid.verify(BytesView{kMessage}, hsig, hkp.public_key));
    CHECK_THROWS_AS(hybrid.sign(BytesView{kMessage}, std::vector<std::uint8_t>(hybrid.secret_key_size() - 1)),
                    std::invalid_argument);

    MLDSAWrapper mldsa;
    const SigKeyPair mkp = mldsa.generate_keypair();
    auto msig = mldsa.sign(BytesView{kMessage}, mkp.secret_key);
    REQUIRE(msig.bytes.size() == MLDSAWrapper::SIGNATURE_BYTES);
    CHECK(mldsa.verify(BytesView{kMessage}, msig, mkp.public_key));
    msig.bytes[0] ^= 0x01;
    CHECK_FALSE(mldsa.verify(BytesView{kMessage}, msig, mkp.public_key));
    CHECK_THROWS_AS(mldsa.sign(BytesView{kMessage}, std::vector<std::uint8_t>(MLDSAWrapper::SECRET_KEY_BYTES + 1)),
                    std::invalid_argument);
}

#endif  // NOCTURNE_ENABLE_PQC
