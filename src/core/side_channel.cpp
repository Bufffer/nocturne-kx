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

} // namespace side_channel
} // namespace nocturne
