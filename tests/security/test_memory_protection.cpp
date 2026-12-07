// Regression tests for the secure allocator (NKX-AUD-002).
//
// Before the sodium_malloc rewrite, the trailing guard page was placed at
// base + guard + size, which is not page aligned. On Windows that made the
// caller's own page NOACCESS, so writing to almost any block crashed the
// process. The sizes below straddle 4 KiB, 16 KiB and 64 KiB page
// boundaries.

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <type_traits>
#include <utility>

#include "security/inline/memory_protection.hpp"

using memory_protection::MemoryProtectionConfig;
using memory_protection::SecureAllocator;
using memory_protection::SecureMemory;

namespace {

bool all_bytes_equal(const std::uint8_t* p, std::size_t n, std::uint8_t value) {
    for (std::size_t i = 0; i < n; ++i) {
        if (p[i] != value) return false;
    }
    return true;
}

}  // namespace

TEST_CASE("SecureAllocator: every byte of every block is readable and writable",
          "[memory_protection]") {
    SecureAllocator alloc;
    const std::size_t sizes[] = {1,     31,    32,    64,    4000,  4095,
                                 4096,  4097,  16383, 16384, 16385, 65535,
                                 65536, 65537, 1u << 20};
    for (const std::size_t size : sizes) {
        CAPTURE(size);
        auto* p = static_cast<std::uint8_t*>(alloc.allocate(size));
        REQUIRE(p != nullptr);
        std::memset(p, 0xA5, size);
        CHECK(all_bytes_equal(p, size, 0xA5));
        alloc.deallocate(p);
    }
}

TEST_CASE("SecureAllocator: rejects zero-size and oversize requests", "[memory_protection]") {
    SecureAllocator alloc;
    CHECK_THROWS_AS(alloc.allocate(0), std::runtime_error);
    CHECK_THROWS_AS(alloc.allocate(memory_protection::kMaxAllocationSize + 1),
                    std::runtime_error);
}

TEST_CASE("SecureAllocator: quotas are enforced and freed slots are reusable",
          "[memory_protection]") {
    MemoryProtectionConfig cfg;
    cfg.max_secure_allocations = 2;
    cfg.max_total_memory       = 64;
    SecureAllocator alloc{cfg};

    void* a = alloc.allocate(16);
    void* b = alloc.allocate(16);
    CHECK_THROWS_AS(alloc.allocate(16), std::runtime_error);  // Count quota.
    alloc.deallocate(a);
    CHECK_THROWS_AS(alloc.allocate(60), std::runtime_error);  // Byte quota: 16 + 60 > 64.
    void* c = alloc.allocate(48);                             // 16 + 48 == 64 fits.
    alloc.deallocate(b);
    alloc.deallocate(c);
}

TEST_CASE("SecureMemory: storage is aligned for T and usable end to end",
          "[memory_protection]") {
    SecureMemory<std::uint64_t> words{3};
    REQUIRE(words.get() != nullptr);
    CHECK(reinterpret_cast<std::uintptr_t>(words.get()) % alignof(std::uint64_t) == 0);
    for (std::size_t i = 0; i < words.size(); ++i) words[i] = i * 0x0101010101010101ULL;
    CHECK(words[2] == 2 * 0x0101010101010101ULL);
}

TEST_CASE("SecureMemory: move transfers ownership without copying",
          "[memory_protection]") {
    static_assert(std::is_nothrow_move_constructible_v<SecureMemory<std::uint8_t>>);
    static_assert(std::is_nothrow_move_assignable_v<SecureMemory<std::uint8_t>>);
    static_assert(!std::is_copy_constructible_v<SecureMemory<std::uint8_t>>);

    SecureMemory<std::uint8_t> a{32};
    std::uint8_t* const storage = a.get();
    std::memset(storage, 0x5C, a.size_bytes());

    SecureMemory<std::uint8_t> b{std::move(a)};
    CHECK(a.get() == nullptr);  // NOLINT(bugprone-use-after-move): checking the moved-from state.
    CHECK(b.get() == storage);
    CHECK(all_bytes_equal(b.get(), b.size_bytes(), 0x5C));

    SecureMemory<std::uint8_t> c{16};
    c = std::move(b);
    CHECK(c.get() == storage);
    CHECK(c.size_bytes() == 32);
}

TEST_CASE("SecureMemory: an element count whose byte size would wrap is rejected",
          "[memory_protection]") {
    const std::size_t huge = std::numeric_limits<std::size_t>::max() / 4;
    CHECK_THROWS_AS(SecureMemory<std::uint64_t>{huge}, std::runtime_error);
}
