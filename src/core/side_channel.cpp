#include "side_channel.hpp"
#include <sodium.h>

namespace nocturne {
namespace side_channel {

bool constant_time_compare(const uint8_t* a, const uint8_t* b, size_t len) {
    // Use libsodium's hardened memcmp
    return sodium_memcmp(a, b, len) == 0;
}

void secure_zero_memory(void* ptr, size_t len) {
    // Use sodium_memzero which is resistant to compiler optimizations
    sodium_memzero(ptr, len);
}

void constant_time_conditional_copy(uint8_t* dst, const uint8_t* src, size_t len, bool condition) {
    uint8_t mask = condition ? 0xFF : 0x00;
    for (size_t i = 0; i < len; i++) {
        dst[i] = (dst[i] & ~mask) | (src[i] & mask);
    }
}

bool constant_time_string_compare(const std::string& a, const std::string& b) {
    // No early return on size mismatch
    // Always operate on fixed-size buffer to prevent timing leakage

    constexpr size_t MAX_SIZE = 8192; // Maximum comparison size

    // Use fixed-size buffers (always allocated on stack)
    uint8_t buf_a[MAX_SIZE] = {0};
    uint8_t buf_b[MAX_SIZE] = {0};

    // Clamp sizes to prevent buffer overflow
    size_t len_a = std::min(a.size(), MAX_SIZE);
    size_t len_b = std::min(b.size(), MAX_SIZE);

    // Copy to fixed buffers (constant time copy)
    std::memcpy(buf_a, a.data(), len_a);
    std::memcpy(buf_b, b.data(), len_b);

    // Compare full buffer (constant time regardless of actual size)
    bool data_equal = constant_time_compare(buf_a, buf_b, MAX_SIZE);
    bool size_equal = (len_a == len_b);

    // Constant-time AND (no branching)
    // Convert bools to uint32_t for branchless operation
    uint32_t data_mask = static_cast<uint32_t>(0) - static_cast<uint32_t>(data_equal);
    uint32_t size_mask = static_cast<uint32_t>(0) - static_cast<uint32_t>(size_equal);
    uint32_t result_mask = data_mask & size_mask;

    // Zero buffers to prevent stack leakage
    secure_zero_memory(buf_a, sizeof(buf_a));
    secure_zero_memory(buf_b, sizeof(buf_b));

    return (result_mask != 0);
}

} // namespace side_channel
} // namespace nocturne
