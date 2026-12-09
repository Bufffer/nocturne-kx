/**
 * @file pqc_config.hpp
 * @brief Post-quantum build switches and constants
 *
 * Post-quantum algorithms in use, all through liboqs; no implementation
 * here is CAVP- or CMVP-validated:
 * - ML-KEM-1024 (the FIPS 203 algorithm), alone or in the X25519 hybrid KEM
 * - ML-DSA-87 (the FIPS 204 algorithm), alone or in the Ed25519 hybrid
 *   signature
 *
 * Of the macros below, only NOCTURNE_ENABLE_PQC and
 * NOCTURNE_PQC_VERBOSE_LOGGING are read by any code. The others, and the
 * pqc::Config fields copied from them, are read nowhere: setting them
 * changes nothing.
 *
 * @version 4.0.0
 * @date 2025-11-27
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

// ============================================================================
// FEATURE FLAGS
// ============================================================================

/**
 * @brief Enable Post-Quantum Cryptography support
 *
 * CMake defines it when ENABLE_PQC=ON. When it is undefined, this header
 * defines it as 1, so a file that includes this header before testing the
 * macro sees PQC as enabled even in an ENABLE_PQC=OFF build. That is latent
 * today and tracked as NC-37 (fix planned with the library work, P2.7).
 */
#ifndef NOCTURNE_ENABLE_PQC
#define NOCTURNE_ENABLE_PQC 1
#endif

/**
 * @brief Not read by any code
 *
 * Callers choose the KEM per call, and the CLI's default is classical
 * X25519 (--kem). Values: 0 CLASSIC_X25519, 1 HYBRID_X25519_MLKEM1024,
 * 2 PURE_MLKEM1024.
 */
#ifndef NOCTURNE_DEFAULT_KEM_TYPE
#define NOCTURNE_DEFAULT_KEM_TYPE 1
#endif

/**
 * @brief Not read by any code
 *
 * Callers choose the signature scheme per call. Values: 0
 * CLASSIC_ED25519, 1 HYBRID_ED25519_MLDSA87.
 */
#ifndef NOCTURNE_DEFAULT_SIG_TYPE
#define NOCTURNE_DEFAULT_SIG_TYPE 1
#endif

/**
 * @brief Not read by any code
 *
 * Nothing negotiates algorithms at run time: decrypt takes the KEM type
 * from the packet header and rejects types it does not know.
 */
#ifndef NOCTURNE_ENABLE_ALGORITHM_AGILITY
#define NOCTURNE_ENABLE_ALGORITHM_AGILITY 1
#endif

/**
 * @brief Not read by any code
 *
 * There is no compatibility mode: packet version 3, the format of
 * v1.0.0-alpha, is rejected.
 */
#ifndef NOCTURNE_ENABLE_BACKWARD_COMPAT
#define NOCTURNE_ENABLE_BACKWARD_COMPAT 1
#endif

// ============================================================================
// PERFORMANCE TUNING
// ============================================================================

/**
 * @brief Not read by any code
 *
 * Whether liboqs uses AVX2 code depends on how liboqs itself was built.
 */
#ifndef NOCTURNE_USE_AVX2
#if defined(__AVX2__) || defined(_M_X64)
#define NOCTURNE_USE_AVX2 1
#else
#define NOCTURNE_USE_AVX2 0
#endif
#endif

// ============================================================================
// TESTING AND DEBUGGING
// ============================================================================

/**
 * @brief Not read by any code
 *
 * No NIST Known Answer Test is compiled or run by this project (see
 * tests/pqc/test_pqc_vectors.cpp for what is tested).
 */
#ifndef NOCTURNE_ENABLE_PQC_KAT
#ifdef NDEBUG
#define NOCTURNE_ENABLE_PQC_KAT 0  // Disabled in release builds
#else
#define NOCTURNE_ENABLE_PQC_KAT 1  // Enabled in debug builds
#endif
#endif

/**
 * @brief Debug output from the ML-KEM and hybrid KEM code
 *
 * When 1, key generation, encapsulation and decapsulation each write one
 * line with sizes (never key material) to stderr, through
 * pqc::Config::verbose_logging. Signatures are not logged, and nothing
 * goes to an audit log.
 */
#ifndef NOCTURNE_PQC_VERBOSE_LOGGING
#define NOCTURNE_PQC_VERBOSE_LOGGING 0
#endif

// ============================================================================
// MIGRATION STRATEGY
// ============================================================================

/**
 * @brief Not read by any code
 *
 * Nothing chooses post-quantum algorithms per session.
 */
#ifndef NOCTURNE_PQC_ROLLOUT_PERCENTAGE
#define NOCTURNE_PQC_ROLLOUT_PERCENTAGE 100
#endif

/**
 * @brief Not read by any code
 *
 * Nothing falls back to classical cryptography when a post-quantum
 * operation fails, and nothing should: a silent fallback would be a
 * downgrade. A failed post-quantum operation is an error.
 */
#ifndef NOCTURNE_ALLOW_PQC_FALLBACK
#define NOCTURNE_ALLOW_PQC_FALLBACK 1
#endif

// ============================================================================
// NAMESPACE
// ============================================================================

namespace nocturne {
namespace pqc {

// ----------------------------------------------------------------------------
// Compile-time constants (P6.2: typed inline constexpr, not macros — they
// participate in overload resolution, respect namespaces, and show up in
// the debugger; only the #ifndef-guarded build toggles above stay macros
// because they are legitimately overridable from the compiler command line).
// ----------------------------------------------------------------------------

/// Nocturne-KX release version with PQC support.
inline constexpr int              VERSION_MAJOR  = 4;
inline constexpr int              VERSION_MINOR  = 0;
inline constexpr int              VERSION_PATCH  = 0;
inline constexpr std::string_view VERSION_STRING = "4.0.0-pqc";

/// @brief Wire protocol version for PQC support.
///
/// Version 4: adds PQC hybrid KEM and signatures.
/// Version 3: classic crypto only (X25519 + Ed25519).
///
/// @note Not bound into any derived secret. The hybrid KEM versions its
///       ciphertext and combiner with its own in-band byte
///       (HybridKEM::CIPHERTEXT_VERSION).
inline constexpr std::uint32_t PROTOCOL_VERSION = 4;

/// @brief NIST post-quantum security level targeted by Nocturne-KX.
///
/// Level 5 ≈ AES-256 (2^298 operations) — the highest defined level.
/// ML-KEM-1024 (FIPS 203) and ML-DSA-87 (FIPS 204) are the Level-5
/// parameter sets in use.
inline constexpr int PQC_SECURITY_LEVEL = 5;

/// @brief Approximate packet overhead of the hybrid PQC components.
///
/// KEM: X25519 ephemeral PK (32 B) + ML-KEM-1024 ciphertext (1568 B).
/// Sig: Ed25519 (64 B) + ML-DSA-87 (~4627 B).
inline constexpr std::size_t HYBRID_KEM_OVERHEAD = 1600;
inline constexpr std::size_t HYBRID_SIG_OVERHEAD = 4700;

/**
 * @brief Run-time copy of the macros above
 *
 * Only verbose_logging is read (by the ML-KEM and hybrid KEM code); the
 * other fields change nothing.
 */
struct Config {
    bool pqc_enabled = NOCTURNE_ENABLE_PQC;
    bool algorithm_agility = NOCTURNE_ENABLE_ALGORITHM_AGILITY;
    bool backward_compat = NOCTURNE_ENABLE_BACKWARD_COMPAT;
    bool verbose_logging = NOCTURNE_PQC_VERBOSE_LOGGING;
    int rollout_percentage = NOCTURNE_PQC_ROLLOUT_PERCENTAGE;
    bool allow_fallback = NOCTURNE_ALLOW_PQC_FALLBACK;

    /**
     * @brief Get singleton configuration instance
     */
    static Config& instance() {
        static Config cfg;
        return cfg;
    }
};

} // namespace pqc
} // namespace nocturne
