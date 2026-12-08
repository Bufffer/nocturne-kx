/// @file memory_protection.hpp
/// @brief Process-local secure-memory allocator built on libsodium's
///        guarded heap (`sodium_malloc` / `sodium_free`).
///
/// **Why this exists.** The cryptographic hot path holds 32-byte
/// AEAD/KEM keys and 64-byte Ed25519/ML-DSA secret keys in process
/// memory for milliseconds at a time. The default `new`/`malloc` lets
/// the kernel page them to swap and leaves their bytes intact after
/// `free`. Every block handed out here comes from `sodium_malloc`, which:
///   - places the block directly against a trailing NOACCESS guard page,
///     with another guard page in front, using the real system page
///     size (4 KiB, 16 KiB or 64 KiB), so a linear overrun faults at once;
///   - puts a random canary in front of the block and checks it in
///     `sodium_free` (an underrun aborts the process);
///   - locks the pages in RAM (mlock / VirtualLock) where the OS allows;
///   - wipes the block before unmapping it.
/// This class adds quotas and ownership tracking on top of that.
///
/// The previous hand-rolled implementation placed the trailing guard
/// page at an address that was not page aligned. On Windows that made
/// the caller's own page NOACCESS, so every key generation crashed. On
/// POSIX, mprotect failed silently and no trailing guard existed
/// (NKX-AUD-002).
///
/// **Scope.** The @c SecureMemory<T> template is the ergonomic RAII
/// wrapper most call sites use. The bare `allocate_secure` /
/// `deallocate_secure` free functions are for places that can't fit
/// into the RAII template (libsodium boundary, C-style APIs).
///
/// @par Alignment
///   A block of n bytes ends on a page boundary, so its address is
///   aligned to the largest power of two that divides n.
///   SecureMemory<T> always requests a multiple of sizeof(T), so its
///   storage is suitably aligned for T.
/// @par Thread safety
///   SecureAllocator::allocate / deallocate / get_stats / update_config
///   are safe to call concurrently. The internal mutex guards only the
///   bookkeeping; the page-mapping system calls run outside it.
///   SecureMemory<T> is not copyable; moves are noexcept. Concurrent
///   access to a single SecureMemory instance from multiple threads
///   needs external synchronisation.
/// @par Exception safety
///   allocate() throws std::runtime_error on size = 0, oversize, quota
///   exhaustion or OOM, and leaves the allocator unchanged (strong
///   guarantee). deallocate() is nothrow. Passing it a pointer that this
///   allocator did not hand out terminates the process, because freeing
///   that pointer would corrupt whichever allocator owns it.
///
/// @version 2.0.0

#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <unordered_map>

#include <sodium.h>

namespace memory_protection {

/// @brief Configurable limits for @ref SecureAllocator.
///
/// Guard pages, page locking and wipe-on-free come from `sodium_malloc`
/// and are always on; there are deliberately no switches to turn them off.
struct MemoryProtectionConfig {
    bool          enable_secure_allocator  = true;
    bool          enable_memory_encryption = false;  // Experimental.
    bool          enable_secure_heap       = false;
    std::uint32_t max_secure_allocations   = 1000;
    std::size_t   max_total_memory         = 100 * 1024 * 1024;  // 100 MiB.
};

// Sentinel — the absolute per-allocation cap; mirrors the value that
// used to be a project-wide constant in nocturne-kx.cpp.
inline constexpr std::size_t kMaxAllocationSize = 16 * 1024 * 1024;  // 16 MiB.

/// @brief Guard-paged, mlock-pinned, wipe-on-free secure allocator.
///
/// One process-wide instance is owned by the global accessors below.
/// Direct construction is supported but rare; most callers go through
/// @ref allocate_secure / @ref deallocate_secure or @ref SecureMemory.
/// Blocks still live when the allocator is destroyed are left mapped
/// rather than freed, so a late SecureMemory destructor cannot touch
/// unmapped pages.
class SecureAllocator {
  public:
    explicit SecureAllocator(const MemoryProtectionConfig& config = MemoryProtectionConfig{})
        : config_{config} {
        // sodium_malloc relies on the page size and canary that sodium_init
        // sets up. sodium_init is idempotent and thread-safe.
        if (sodium_init() < 0) {
            throw std::runtime_error{"libsodium initialisation failed"};
        }
    }

    /// @brief Allocate @p size bytes of guarded, locked memory.
    /// @return Non-null pointer to @p size writeable bytes.
    /// @par Exception safety: Strong. Throws on size=0, oversize, quota
    ///                        exhaustion, or OOM.
    void* allocate(std::size_t size) {
        if (size == 0) {
            throw std::runtime_error{"zero size allocation not allowed"};
        }
        if (size > kMaxAllocationSize) {
            throw std::runtime_error{"allocation size exceeds maximum allowed"};
        }
        reserve(size);
        void* ptr = sodium_malloc(size);
        if (ptr == nullptr) {
            release(size);
            throw std::runtime_error{"Secure memory allocation failed"};
        }
        try {
            std::lock_guard<std::mutex> lock{mutex_};
            allocations_.emplace(ptr, size);
        } catch (...) {
            sodium_free(ptr);
            release(size);
            throw;
        }
        return ptr;
    }

    /// @brief Wipe and release memory previously returned by @ref allocate.
    /// @par Exception safety: Nothrow. A pointer this allocator does not
    ///                        own terminates the process.
    void deallocate(void* ptr) noexcept {
        if (ptr == nullptr) return;
        {
            std::lock_guard<std::mutex> lock{mutex_};
            const auto it = allocations_.find(ptr);
            if (it == allocations_.end()) {
                std::fputs("memory_protection: deallocate() called with a pointer "
                           "this allocator does not own\n",
                           stderr);
                std::abort();
            }
            --active_count_;
            active_bytes_ -= it->second;
            allocations_.erase(it);
        }
        sodium_free(ptr);  // Wipes, unlocks and unmaps; aborts on a smashed canary.
    }

    /// @brief Human-readable allocator statistics.
    [[nodiscard]] std::string get_stats() {
        std::lock_guard<std::mutex> lock{mutex_};
        std::ostringstream oss;
        oss << "Secure Allocator Stats:\n"
            << "  Total allocated: "    << active_bytes_ << " bytes\n"
            << "  Active allocations: " << active_count_ << "\n"
            << "  Backend: sodium_malloc (guard pages, canary, mlock, wipe on free)";
        return oss.str();
    }

    void update_config(const MemoryProtectionConfig& config) {
        std::lock_guard<std::mutex> lock{mutex_};
        config_ = config;
    }

  private:
    /// Check the quotas and account for @p size before any memory is
    /// mapped, so concurrent callers cannot overshoot them.
    void reserve(std::size_t size) {
        std::lock_guard<std::mutex> lock{mutex_};
        if (active_count_ >= config_.max_secure_allocations) {
            throw std::runtime_error{"Maximum secure allocations exceeded"};
        }
        if (size > config_.max_total_memory ||
            active_bytes_ > config_.max_total_memory - size) {
            throw std::runtime_error{"total memory limit exceeded"};
        }
        ++active_count_;
        active_bytes_ += size;
    }

    /// Undo a @ref reserve whose allocation did not happen.
    void release(std::size_t size) noexcept {
        std::lock_guard<std::mutex> lock{mutex_};
        --active_count_;
        active_bytes_ -= size;
    }

    std::unordered_map<void*, std::size_t> allocations_;  // ptr -> size
    std::mutex                             mutex_;
    MemoryProtectionConfig                 config_;
    std::size_t                            active_bytes_ = 0;
    std::size_t                            active_count_ = 0;
};

// -----------------------------------------------------------------------
// Global accessors — instance lives in memory_protection.cpp. All of them
// are thread-safe; the instance is created on first use and never destroyed.
// -----------------------------------------------------------------------

/// @brief Create the process-wide allocator with @p config. Only the first
///        call, or the first allocation if that comes earlier, takes effect.
void initialize(const MemoryProtectionConfig& config = MemoryProtectionConfig{});

[[nodiscard]] void* allocate_secure(std::size_t size);
void                 deallocate_secure(void* ptr) noexcept;
[[nodiscard]] std::string get_stats();

// -----------------------------------------------------------------------
// SecureMemory<T> — RAII wrapper.
// -----------------------------------------------------------------------

/// @brief Owning view over a @p count -element T array allocated from
///        the global secure allocator. Wiped on destruction.
///
/// Move-only; copies are deleted to keep ownership unambiguous.
/// @tparam T Trivially-copyable element type — secret-key bytes,
///           AEAD nonces, etc.
template <typename T>
class SecureMemory {
    static_assert(std::is_trivially_copyable_v<T>,
                  "SecureMemory<T> hands out raw storage; T must be trivially copyable");

  public:
    explicit SecureMemory(std::size_t count = 1)
        : size_{checked_size_bytes(count)} {
        ptr_ = static_cast<T*>(allocate_secure(size_));
    }

    ~SecureMemory() {
        if (ptr_) deallocate_secure(ptr_);
    }

    SecureMemory(const SecureMemory&)            = delete;
    SecureMemory& operator=(const SecureMemory&) = delete;

    SecureMemory(SecureMemory&& other) noexcept
        : ptr_{other.ptr_}, size_{other.size_} {
        other.ptr_  = nullptr;
        other.size_ = 0;
    }

    SecureMemory& operator=(SecureMemory&& other) noexcept {
        if (this != &other) {
            if (ptr_) deallocate_secure(ptr_);
            ptr_       = other.ptr_;
            size_      = other.size_;
            other.ptr_ = nullptr;
            other.size_ = 0;
        }
        return *this;
    }

    [[nodiscard]] T*        get()           noexcept { return ptr_; }
    [[nodiscard]] const T*  get()     const noexcept { return ptr_; }
    [[nodiscard]] T&        operator*()           noexcept { return *ptr_; }
    [[nodiscard]] const T&  operator*()    const noexcept { return *ptr_; }
    [[nodiscard]] T*        operator->()          noexcept { return ptr_; }
    [[nodiscard]] const T*  operator->()   const noexcept { return ptr_; }
    [[nodiscard]] T&        operator[](std::size_t i)       noexcept { return ptr_[i]; }
    [[nodiscard]] const T&  operator[](std::size_t i) const noexcept { return ptr_[i]; }

    [[nodiscard]] std::size_t size()       const noexcept { return size_ / sizeof(T); }
    [[nodiscard]] std::size_t size_bytes() const noexcept { return size_; }

  private:
    /// count * sizeof(T), rejecting counts whose byte size would wrap
    /// around or exceed the allocator's per-allocation cap.
    static std::size_t checked_size_bytes(std::size_t count) {
        if (count > kMaxAllocationSize / sizeof(T)) {
            throw std::runtime_error{"SecureMemory element count too large"};
        }
        return count * sizeof(T);
    }

    T*          ptr_  = nullptr;
    std::size_t size_ = 0;
};

}  // namespace memory_protection
