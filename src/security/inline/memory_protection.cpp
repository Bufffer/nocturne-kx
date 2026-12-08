/// @file memory_protection.cpp
/// @brief Process-wide @ref memory_protection::SecureAllocator instance and
///        the free-function accessors declared in @ref memory_protection.hpp.

#include "memory_protection.hpp"

#include <atomic>

namespace memory_protection {

namespace {

/// Published once the allocator exists. deallocate_secure() reads this
/// instead of calling instance(), so a noexcept path can never construct
/// (and so never throw).
std::atomic<SecureAllocator*> g_instance{nullptr};

/// The process-wide allocator.
///
/// It is built exactly once, by whichever thread uses it first: the
/// initialisation of a function-local static is thread-safe. The previous
/// `if (!g_allocator) g_allocator = std::make_unique<...>()` let two threads
/// race. Each could build an allocator, and the loser's assignment destroyed
/// the instance the winner was already handing blocks out of.
///
/// The allocator is deliberately never destroyed. SecureMemory objects with
/// static storage duration may be destroyed after this TU's statics, and
/// they must still find the allocator so they can wipe and release their
/// blocks. With a destroyed unique_ptr they silently skipped the free.
SecureAllocator& instance(const MemoryProtectionConfig& config = MemoryProtectionConfig{}) {
    static SecureAllocator* const alloc = [&config] {
        auto* created = new SecureAllocator(config);
        g_instance.store(created, std::memory_order_release);
        return created;
    }();
    return *alloc;
}

}  // namespace

void initialize(const MemoryProtectionConfig& config) {
    (void)instance(config);  // The first caller's config wins; later calls are no-ops.
}

void* allocate_secure(std::size_t size) {
    return instance().allocate(size);
}

void deallocate_secure(void* ptr) noexcept {
    if (ptr == nullptr) return;
    // A non-null pointer can only have come from allocate_secure, which
    // published the allocator. Looking it up cannot construct or throw.
    SecureAllocator* const alloc = g_instance.load(std::memory_order_acquire);
    if (alloc == nullptr) {
        std::fputs("memory_protection: deallocate_secure() called before any allocation\n", stderr);
        std::abort();
    }
    alloc->deallocate(ptr);
}

std::string get_stats() {
    return instance().get_stats();
}

}  // namespace memory_protection
