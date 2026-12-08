/// @file fuzz_common.hpp
/// @brief Shared helpers for the libFuzzer harnesses in tests/fuzz/.
///
/// Each harness is a single source file that defines
/// `LLVMFuzzerTestOneInput` and `nocturne::fuzz::seeds()`.
/// tests/fuzz/fuzz_targets.cmake builds every harness two ways:
///   - `fuzz-<name>`: libFuzzer + ASan + UBSan (Clang, BUILD_FUZZER=ON). The
///     fuzzing job in .github/workflows/cmake.yml runs these.
///   - `fuzz-<name>-driver`: the harness linked with fuzz_driver.cpp, which
///     runs the seeds plus deterministic random and mutated inputs
///     (BUILD_TESTS=ON, any compiler). It is a CTest test.
///
/// A harness reports a broken invariant with fail(), which aborts the
/// process. libFuzzer then saves the input as a crash; under the driver the
/// CTest test fails.

#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <vector>

namespace nocturne::fuzz {

/// One fuzz input.
using Input = std::vector<std::uint8_t>;

/// Called by fail() just before it aborts. The standalone driver sets it to
/// report and save the failing input; libFuzzer saves the input itself.
inline void (*on_failure)() = nullptr;

/// Report a broken invariant and abort.
[[noreturn]] inline void fail(const char* invariant, const char* detail = nullptr) noexcept {
    std::fprintf(stderr, "fuzz invariant violated: %s%s%s\n", invariant,
                 detail != nullptr ? ": " : "", detail != nullptr ? detail : "");
    std::fflush(stderr);
    if (on_failure != nullptr) {
        on_failure();
    }
    std::abort();
}

inline void check(bool holds, const char* invariant) noexcept {
    if (!holds) {
        fail(invariant);
    }
}

/// For a catch (...) block around code that must never throw: report the
/// exception being handled, including its what(), and abort.
[[noreturn]] inline void fail_on_exception(const char* invariant) noexcept {
    try {
        throw;
    } catch (const std::exception& e) {
        fail(invariant, e.what());
    } catch (...) {
        fail(invariant, "exception not derived from std::exception");
    }
}

/// Hand-written inputs for the harness: valid messages and edge cases. The
/// standalone driver runs and mutates them. libFuzzer does not need them:
/// every harness reaches its valid-message paths from arbitrary input.
[[nodiscard]] std::vector<Input> seeds();

}  // namespace nocturne::fuzz

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size);
