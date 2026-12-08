/// @file fuzz_driver.cpp
/// @brief Standalone runner for the libFuzzer harnesses in tests/fuzz/.
///
/// libFuzzer needs Clang with its fuzzer runtime, which GCC and some Clang
/// distributions (MSYS2 UCRT64, for one) lack. Linked with one harness this
/// file becomes `fuzz-<name>-driver`, a CTest test that runs the harness on
/// the empty input, short fixed patterns, the harness's seeds, and
/// deterministic pseudo-random and mutated inputs. Every compiler, platform
/// and sanitizer job therefore executes every harness. CI's fuzzing job runs
/// the real libFuzzer builds (`fuzz-<name>`).
///
/// Usage:
///   fuzz-<name>-driver [-runs=N]        built-in inputs, with N random and N
///                                       mutated ones (default 300 each)
///   fuzz-<name>-driver FILE_OR_DIR...   run saved inputs once each, e.g. a
///                                       crash file from a libFuzzer run
///   -verbose                            name each input before running it
///
/// An input that breaks an invariant or throws is reported on stderr and
/// saved to fuzz-driver-failure.bin in the working directory, ready to be
/// replayed. A hard crash (e.g. an access violation without a sanitizer)
/// skips that report: rerun with -verbose to see which input it was.

#include "fuzz_common.hpp"

#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace {

using nocturne::fuzz::Input;

/// splitmix64. Fixed seed, so every run feeds the same inputs.
class Rng {
  public:
    explicit Rng(std::uint64_t seed) noexcept : state_{seed} {}

    std::uint64_t next() noexcept {
        std::uint64_t z = (state_ += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }

    /// Uniform in [0, n); 0 when n is 0.
    std::size_t below(std::size_t n) noexcept {
        return n == 0 ? 0 : static_cast<std::size_t>(next() % n);
    }

    std::uint8_t byte() noexcept { return static_cast<std::uint8_t>(next()); }

  private:
    std::uint64_t state_;
};

// The input being run, for the failure report.
std::string  g_label;
const Input* g_input   = nullptr;
std::size_t  g_runs    = 0;
bool         g_verbose = false;

void report_failing_input() {
    if (g_input == nullptr) {
        return;
    }
    std::fprintf(stderr, "fuzz driver: failing input: %s (%zu bytes)\n", g_label.c_str(),
                 g_input->size());
    std::ofstream out{"fuzz-driver-failure.bin", std::ios::binary | std::ios::trunc};
    out.write(reinterpret_cast<const char*>(g_input->data()),
              static_cast<std::streamsize>(g_input->size()));
    if (out) {
        std::fprintf(stderr, "fuzz driver: input saved to fuzz-driver-failure.bin\n");
    }
}

/// An exception escaping the harness is a crash under libFuzzer too.
[[noreturn]] void on_terminate() {
    if (const std::exception_ptr e = std::current_exception()) {
        try {
            std::rethrow_exception(e);
        } catch (const std::exception& ex) {
            std::fprintf(stderr, "fuzz driver: uncaught exception: %s\n", ex.what());
        } catch (...) {
            std::fprintf(stderr, "fuzz driver: uncaught exception of unknown type\n");
        }
    }
    report_failing_input();
    std::abort();
}

void run(const Input& input, std::string label) {
    // libFuzzer never passes a null pointer, even for an empty input.
    static constexpr std::uint8_t kEmpty = 0;
    g_label = std::move(label);
    g_input = &input;
    if (g_verbose) {
        std::fprintf(stderr, "fuzz driver: running %s (%zu bytes)\n", g_label.c_str(), input.size());
        std::fflush(stderr);
    }
    LLVMFuzzerTestOneInput(input.empty() ? &kEmpty : input.data(), input.size());
    g_input = nullptr;
    ++g_runs;
}

/// One to three random edits: bit flips, byte overwrites, inserts, erases,
/// truncation, extension. Takes its own copy; the seed stays intact.
Input mutate(Input in, Rng& rng) {
    static constexpr std::uint8_t kInteresting[] = {0x00, 0x01, 0x7F, 0x80, 0xFF};
    const std::size_t edits = 1 + rng.below(3);
    for (std::size_t i = 0; i < edits; ++i) {
        switch (rng.below(7)) {
            case 0:
                if (!in.empty()) {
                    in[rng.below(in.size())] ^= static_cast<std::uint8_t>(1U << rng.below(8));
                }
                break;
            case 1:
                if (!in.empty()) {
                    in[rng.below(in.size())] = rng.byte();
                }
                break;
            case 2:
                if (!in.empty()) {
                    in[rng.below(in.size())] = kInteresting[rng.below(std::size(kInteresting))];
                }
                break;
            case 3:
                in.insert(in.begin() + static_cast<std::ptrdiff_t>(rng.below(in.size() + 1)),
                          rng.byte());
                break;
            case 4:
                if (!in.empty()) {
                    in.erase(in.begin() + static_cast<std::ptrdiff_t>(rng.below(in.size())));
                }
                break;
            case 5:
                in.resize(rng.below(in.size() + 1));
                break;
            default:
                for (std::size_t n = 1 + rng.below(16); n > 0; --n) {
                    in.push_back(rng.byte());
                }
                break;
        }
    }
    return in;
}

int run_builtin(std::size_t runs) {
    Rng rng{0x6E6F637475726E65ULL};  // "nocturne"

    run({}, "empty input");
    for (std::size_t n = 1; n <= 8; ++n) {
        run(Input(n, 0x00), "zero bytes");
        run(Input(n, 0xFF), "0xFF bytes");
    }

    const std::vector<Input> seeds = nocturne::fuzz::seeds();
    for (std::size_t i = 0; i < seeds.size(); ++i) {
        run(seeds[i], "seed " + std::to_string(i));
    }

    for (std::size_t i = 0; i < runs; ++i) {
        // Mostly short inputs, a few up to 4 KiB.
        Input in(rng.below(std::size_t{1} << rng.below(13)));
        for (auto& b : in) {
            b = rng.byte();
        }
        run(in, "random input " + std::to_string(i));
    }

    if (!seeds.empty()) {
        for (std::size_t i = 0; i < runs; ++i) {
            const std::size_t s = i % seeds.size();
            run(mutate(seeds[s], rng),
                "mutation " + std::to_string(i) + " of seed " + std::to_string(s));
        }
    }

    std::printf("fuzz driver: %zu inputs passed (%zu seeds)\n", g_runs, seeds.size());
    return EXIT_SUCCESS;
}

bool run_file(const std::filesystem::path& path) {
    std::ifstream f{path, std::ios::binary};
    if (!f) {
        std::fprintf(stderr, "fuzz driver: cannot read %s\n", path.string().c_str());
        return false;
    }
    const Input input{std::istreambuf_iterator<char>{f}, std::istreambuf_iterator<char>{}};
    run(input, path.string());
    return true;
}

int run_saved(const std::vector<std::filesystem::path>& paths) {
    for (const auto& path : paths) {
        if (std::filesystem::is_directory(path)) {
            for (const auto& entry : std::filesystem::directory_iterator{path}) {
                if (entry.is_regular_file() && !run_file(entry.path())) {
                    return EXIT_FAILURE;
                }
            }
        } else if (!run_file(path)) {
            return EXIT_FAILURE;
        }
    }
    std::printf("fuzz driver: %zu inputs passed\n", g_runs);
    return EXIT_SUCCESS;
}

}  // namespace

int main(int argc, char** argv) {
    nocturne::fuzz::on_failure = report_failing_input;
    std::set_terminate(on_terminate);

    std::size_t                        runs = 300;
    std::vector<std::filesystem::path> saved;
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg{argv[i]};
        if (arg.starts_with("-runs=")) {
            const std::string_view value = arg.substr(6);
            const char* const      end   = value.data() + value.size();
            const auto [stop, ec]        = std::from_chars(value.data(), end, runs);
            if (ec != std::errc{} || stop != end) {
                std::fprintf(stderr, "fuzz driver: bad %s (want -runs=<count>)\n", argv[i]);
                return EXIT_FAILURE;
            }
        } else if (arg == "-verbose") {
            g_verbose = true;
        } else if (arg.starts_with("-")) {
            std::fprintf(stderr,
                         "fuzz driver: unknown option %s\n"
                         "usage: %s [-runs=N] [-verbose] [FILE_OR_DIR...]\n",
                         argv[i], argv[0]);
            return EXIT_FAILURE;
        } else {
            saved.emplace_back(arg);
        }
    }
    return saved.empty() ? run_builtin(runs) : run_saved(saved);
}
