/// @file side_channel.hpp
/// @brief Thin wrappers over libsodium's constant-time compare and memzero.
///
/// Timing and cache-timing safety rests on the constant-time primitives in
/// libsodium and liboqs, not on this header. It used to add random delays,
/// single-line cache flushes, memory fences and hand-rolled branchless
/// helpers; none of them protected anything (NKX-AUD-018), so they are gone.
/// Wipe secrets with secure_zero_memory and compare them with
/// constant_time_compare.

#pragma once

#include <cstddef>
#include <cstdint>

namespace nocturne {
namespace side_channel {

/**
 * @brief Constant-time comparison to prevent timing attacks
 * @param a First buffer
 * @param b Second buffer
 * @param len Length of buffers
 * @return true if buffers are equal, false otherwise
 * @note Uses libsodium's hardened memcmp (sodium_memcmp)
 */
bool constant_time_compare(const uint8_t* a, const uint8_t* b, size_t len);

/**
 * @brief Constant-time memory zeroing
 * @param ptr Pointer to memory to zero
 * @param len Length of memory to zero
 * @note Uses sodium_memzero which is resistant to compiler optimizations
 */
void secure_zero_memory(void* ptr, size_t len);

} // namespace side_channel
} // namespace nocturne
