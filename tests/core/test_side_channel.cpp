/**
 * @file test_side_channel.cpp
 * @brief Side-channel protection validation tests
 *
 * Tests:
 * - Constant-time operations
 * - Timing attack resistance
 * - Memory safety
 */

#include <catch2/catch_test_macros.hpp>
#include <catch2/benchmark/catch_benchmark.hpp>
#include "../../src/core/side_channel.hpp"
#include <sodium.h>
#include <vector>
#include <chrono>
#include <numeric>
#include <cmath>

using namespace nocturne::side_channel;

TEST_CASE("Constant-Time Comparison", "[side-channel][ct]") {
    if (sodium_init() < 0) {
        FAIL("Failed to initialize libsodium");
    }

    SECTION("Equal Buffers") {
        std::array<uint8_t, 32> a, b;
        randombytes_buf(a.data(), a.size());
        std::copy(a.begin(), a.end(), b.begin());

        REQUIRE(constant_time_compare(a.data(), b.data(), 32));
    }

    SECTION("Different Buffers") {
        std::array<uint8_t, 32> a, b;
        randombytes_buf(a.data(), a.size());
        randombytes_buf(b.data(), b.size());

        // Statistically should be different
        REQUIRE_FALSE(constant_time_compare(a.data(), b.data(), 32));
    }

    SECTION("Single Bit Difference") {
        std::array<uint8_t, 32> a, b;
        randombytes_buf(a.data(), a.size());
        std::copy(a.begin(), a.end(), b.begin());

        // Flip one bit
        b[16] ^= 0x01;

        REQUIRE_FALSE(constant_time_compare(a.data(), b.data(), 32));
    }

    SECTION("Zero Length Comparison") {
        uint8_t a = 0, b = 0;
        REQUIRE(constant_time_compare(&a, &b, 0));
    }

    SECTION("Large Buffer Comparison") {
        std::vector<uint8_t> a(10240), b(10240);
        randombytes_buf(a.data(), a.size());
        std::copy(a.begin(), a.end(), b.begin());

        REQUIRE(constant_time_compare(a.data(), b.data(), a.size()));

        // Change one byte in the middle
        b[5000] ^= 0xFF;
        REQUIRE_FALSE(constant_time_compare(a.data(), b.data(), a.size()));
    }
}

TEST_CASE("Constant-Time Comparison Timing", "[side-channel][timing]") {
    if (sodium_init() < 0) {
        FAIL("Failed to initialize libsodium");
    }

    SECTION("Timing Should Be Independent of Data") {
        std::array<uint8_t, 32> a, b_equal, b_diff_first, b_diff_last;

        randombytes_buf(a.data(), a.size());
        std::copy(a.begin(), a.end(), b_equal.begin());
        std::copy(a.begin(), a.end(), b_diff_first.begin());
        std::copy(a.begin(), a.end(), b_diff_last.begin());

        b_diff_first[0] ^= 0xFF;
        b_diff_last[31] ^= 0xFF;

        const int warmup = 2000;
        const int iterations = 30000;

        std::vector<double> times_equal, times_diff_first, times_diff_last;
        times_equal.reserve(iterations);
        times_diff_first.reserve(iterations);
        times_diff_last.reserve(iterations);

        // Warm up: prime instruction cache and branch predictor uniformly
        // so the first real measurement is not penalised by cold caches.
        for (int i = 0; i < warmup; ++i) {
            volatile bool r1 = constant_time_compare(a.data(), b_equal.data(), 32);
            volatile bool r2 = constant_time_compare(a.data(), b_diff_first.data(), 32);
            volatile bool r3 = constant_time_compare(a.data(), b_diff_last.data(), 32);
            (void)r1; (void)r2; (void)r3;
        }

        // Interleave all three scenarios in each iteration to eliminate
        // order-dependent branch-predictor and cache bias.
        for (int i = 0; i < iterations; ++i) {
            {
                auto t0 = std::chrono::high_resolution_clock::now();
                volatile bool r = constant_time_compare(a.data(), b_equal.data(), 32);
                auto t1 = std::chrono::high_resolution_clock::now();
                (void)r;
                times_equal.push_back(
                    std::chrono::duration<double, std::nano>(t1 - t0).count());
            }
            {
                auto t0 = std::chrono::high_resolution_clock::now();
                volatile bool r = constant_time_compare(a.data(), b_diff_first.data(), 32);
                auto t1 = std::chrono::high_resolution_clock::now();
                (void)r;
                times_diff_first.push_back(
                    std::chrono::duration<double, std::nano>(t1 - t0).count());
            }
            {
                auto t0 = std::chrono::high_resolution_clock::now();
                volatile bool r = constant_time_compare(a.data(), b_diff_last.data(), 32);
                auto t1 = std::chrono::high_resolution_clock::now();
                (void)r;
                times_diff_last.push_back(
                    std::chrono::duration<double, std::nano>(t1 - t0).count());
            }
        }

        // Use trimmed mean (drop top 5% outliers caused by OS scheduler
        // preemption) to get a stable central-tendency estimate.
        auto trimmed_mean = [](std::vector<double> v) -> double {
            std::sort(v.begin(), v.end());
            size_t trim = v.size() / 20; // drop top 5%
            double sum = 0;
            size_t count = v.size() - trim;
            for (size_t i = 0; i < count; ++i) sum += v[i];
            return sum / static_cast<double>(count);
        };

        double mean_equal      = trimmed_mean(times_equal);
        double mean_diff_first = trimmed_mean(times_diff_first);
        double mean_diff_last  = trimmed_mean(times_diff_last);

        double max_mean = std::max({mean_equal, mean_diff_first, mean_diff_last});
        double min_mean = std::min({mean_equal, mean_diff_first, mean_diff_last});
        double variance_ratio = (max_mean - min_mean) / min_mean;

        INFO("Trimmed mean equal: "      << mean_equal      << " ns");
        INFO("Trimmed mean diff first: " << mean_diff_first << " ns");
        INFO("Trimmed mean diff last: "  << mean_diff_last  << " ns");
        INFO("Variance ratio: "          << variance_ratio);

        // 50% threshold accounts for VM/CI scheduler noise while still
        // catching a broken early-exit implementation (which would show
        // 90%+ difference between first-byte and last-byte cases).
        REQUIRE(variance_ratio < 0.50);
    }
}

TEST_CASE("Secure Memory Zeroing", "[side-channel][memory]") {
    SECTION("Zero Memory") {
        std::vector<uint8_t> buffer(1024);
        for (auto& b : buffer) b = 0xFF;

        secure_zero_memory(buffer.data(), buffer.size());

        bool all_zero = true;
        for (auto b : buffer) {
            if (b != 0) {
                all_zero = false;
                break;
            }
        }

        REQUIRE(all_zero);
    }

    SECTION("Zero Large Buffer") {
        std::vector<uint8_t> buffer(1024 * 1024); // 1 MB
        std::fill(buffer.begin(), buffer.end(), 0xAA);

        secure_zero_memory(buffer.data(), buffer.size());

        for (auto b : buffer) {
            REQUIRE(b == 0);
        }
    }

    SECTION("Zero Alignment") {
        // Test various alignments
        for (size_t offset = 0; offset < 16; ++offset) {
            std::vector<uint8_t> buffer(1024 + offset);
            std::fill(buffer.begin(), buffer.end(), 0x55);

            secure_zero_memory(buffer.data() + offset, 1024);

            // Check zeroed region
            for (size_t i = offset; i < offset + 1024; ++i) {
                REQUIRE(buffer[i] == 0);
            }
        }
    }
}

TEST_CASE("Constant-Time Conditional Copy", "[side-channel][ct-copy]") {
    SECTION("Copy When True") {
        std::array<uint8_t, 32> dst, src;
        std::fill(dst.begin(), dst.end(), 0x00);
        std::fill(src.begin(), src.end(), 0xFF);

        constant_time_conditional_copy(dst.data(), src.data(), 32, true);

        for (auto b : dst) {
            REQUIRE(b == 0xFF);
        }
    }

    SECTION("No Copy When False") {
        std::array<uint8_t, 32> dst, src;
        std::fill(dst.begin(), dst.end(), 0x00);
        std::fill(src.begin(), src.end(), 0xFF);

        constant_time_conditional_copy(dst.data(), src.data(), 32, false);

        for (auto b : dst) {
            REQUIRE(b == 0x00);
        }
    }

    SECTION("Partial Copy") {
        std::array<uint8_t, 64> dst, src;
        std::fill(dst.begin(), dst.end(), 0xAA);
        std::fill(src.begin(), src.end(), 0x55);

        // Copy first 32 bytes
        constant_time_conditional_copy(dst.data(), src.data(), 32, true);

        // First 32 should be copied
        for (size_t i = 0; i < 32; ++i) {
            REQUIRE(dst[i] == 0x55);
        }

        // Last 32 should be unchanged
        for (size_t i = 32; i < 64; ++i) {
            REQUIRE(dst[i] == 0xAA);
        }
    }
}

TEST_CASE("Constant-Time String Comparison", "[side-channel][ct-string]") {
    SECTION("Equal Strings") {
        std::string a = "Hello, World!";
        std::string b = "Hello, World!";

        REQUIRE(constant_time_string_compare(a, b));
    }

    SECTION("Different Strings Same Length") {
        std::string a = "Hello, World!";
        std::string b = "Hello, Alice!";

        REQUIRE_FALSE(constant_time_string_compare(a, b));
    }

    SECTION("Different String Lengths") {
        std::string a = "Short";
        std::string b = "Much Longer String";

        REQUIRE_FALSE(constant_time_string_compare(a, b));
    }

    SECTION("Empty Strings") {
        std::string a = "";
        std::string b = "";

        REQUIRE(constant_time_string_compare(a, b));
    }
}

TEST_CASE("Constant-Time Mask Operations", "[side-channel][ct-ops]") {
    SECTION("CT Mask True") {
        uint32_t mask = ct_mask(true);
        REQUIRE(mask == 0xFFFFFFFF);
    }

    SECTION("CT Mask False") {
        uint32_t mask = ct_mask(false);
        REQUIRE(mask == 0x00000000);
    }

    SECTION("CT Select") {
        uint32_t a = 0x12345678;
        uint32_t b = 0xABCDEF00;

        uint32_t result_true = ct_select_u32(a, b, true);
        uint32_t result_false = ct_select_u32(a, b, false);

        REQUIRE(result_true == b);
        REQUIRE(result_false == a);
    }
}

TEST_CASE("Side-Channel Protection Performance", "[side-channel][benchmark]") {
    if (sodium_init() < 0) {
        FAIL("Failed to initialize libsodium");
    }

    std::array<uint8_t, 32> a, b;
    randombytes_buf(a.data(), a.size());
    randombytes_buf(b.data(), b.size());

    BENCHMARK("Constant-Time Compare (32 bytes)") {
        return constant_time_compare(a.data(), b.data(), 32);
    };

    std::array<uint8_t, 1024> large_buf;
    BENCHMARK("Secure Zero Memory (1 KB)") {
        secure_zero_memory(large_buf.data(), large_buf.size());
        return large_buf;
    };
}
