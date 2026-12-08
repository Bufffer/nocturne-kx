/// @file global_options.hpp
/// @brief The CLI's global options, accepted before or after the subcommand.
///
/// @ref parse_global_options takes the global options out of argv, wherever
/// they appear, and leaves the subcommand and its own arguments in
/// @ref GlobalOptions::args. The subcommand parsers read only that vector, so
/// `nocturne-kx --audit-log x encrypt ...` and `nocturne-kx encrypt ...
/// --audit-log x` mean the same thing (NKX-AUD-019).
///
/// @par Thread safety
///   parse_global_options() overwrites a `--hsm-pass` value in argv, so it
///   must run before any other thread reads argv (first thing in main()).
/// @par Exception safety
///   Throws std::runtime_error on a malformed command line or an unusable
///   passphrase source. A passphrase that was already read is wiped while
///   the partly built result unwinds.

#pragma once

#include "passphrase.hpp"

#include <charconv>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <ostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace nocturne::cli {

/// @brief Parse a decimal option value as a std::uint32_t: digits only, the
///        whole token, no sign, nothing out of range (Review CLI-8).
///
/// `std::stoul` plus a cast accepted "-1" (as ULONG_MAX), "7x" (as 7) and,
/// where long is 64-bit, wrapped 4294967301 to 5.
/// @return The value, or std::nullopt when @p s is not such a number.
[[nodiscard]] inline std::optional<std::uint32_t> parse_u32(std::string_view s) noexcept {
    if (s.empty()) return std::nullopt;
    std::uint32_t value = 0;
    const char*   last  = s.data() + s.size();
    const auto [end, ec] = std::from_chars(s.data(), last, value);
    if (ec != std::errc{} || end != last) return std::nullopt;
    return value;
}

/// @brief Options accepted before or after any subcommand.
struct GlobalOptions {
    std::optional<std::filesystem::path> audit_log;
    std::optional<std::filesystem::path> audit_sign_key;  ///< Ed25519 SK that signs audit records.
    std::optional<std::filesystem::path> audit_anchor;    ///< External anchor blob (e.g. a TSA token).
    std::optional<std::filesystem::path> audit_worm_dir;
    std::optional<std::filesystem::path> tpm_counter;     ///< External monotonic counter file.
    std::optional<SecretPassphrase>      hsm_pass;        ///< From --hsm-pass-file or --hsm-pass.
    bool hsm_pass_from_stdin = false;  ///< `--hsm-pass-file -`: standard input gave the first line.
    std::vector<std::string>             args;            ///< The subcommand, then its own arguments.

    /// @brief The passphrase to hand to FileHSM, if an option gave one.
    [[nodiscard]] std::optional<std::string_view> hsm_passphrase() const noexcept {
        if (hsm_pass) return hsm_pass->view();
        return std::nullopt;
    }
};

/// @brief Split argv into the global options and the subcommand's own
///        arguments (@ref GlobalOptions::args, subcommand first).
///
/// A `--hsm-pass` value is moved into guarded memory and wiped from argv,
/// and a deprecation warning goes to @p warn. The `--hsm-pass=VALUE` and
/// `--hsm-pass-file=PATH` forms are taken as well: left to the subcommand,
/// the first was echoed in its "unknown argument" error and never wiped
/// (Review CLI-10).
[[nodiscard]] inline GlobalOptions parse_global_options(int argc, char** argv, std::ostream& warn) {
    GlobalOptions g;
    g.args.reserve(argc > 1 ? static_cast<std::size_t>(argc - 1) : 0);
    const auto value = [&](int& i, std::string_view flag) -> char* {
        if (i + 1 >= argc) throw std::runtime_error{"missing value for " + std::string{flag}};
        return argv[++i];
    };
    const auto give_once = [&] {
        if (g.hsm_pass) {
            throw std::runtime_error{"give the HSM passphrase once: "
                                     "--hsm-pass-file or --hsm-pass, not both or twice"};
        }
    };
    constexpr std::string_view kPassEq     = "--hsm-pass=";
    constexpr std::string_view kPassFileEq = "--hsm-pass-file=";

    for (int i = 1; i < argc; ++i) {
        const std::string_view a = argv[i];
        if      (a == "--audit-log")      g.audit_log      = value(i, a);
        else if (a == "--audit-sign-key") g.audit_sign_key = value(i, a);
        else if (a == "--audit-anchor")   g.audit_anchor   = value(i, a);
        else if (a == "--audit-worm-dir") g.audit_worm_dir = value(i, a);
        else if (a == "--tpm-counter")    g.tpm_counter    = value(i, a);
        else if (a == "--hsm-pass" || a.starts_with(kPassEq)) {
            // Into guarded memory and out of argv first, so that even a
            // refused passphrase does not stay in the process list.
            char* const arg  = a == "--hsm-pass" ? value(i, a) : argv[i] + kPassEq.size();
            auto        pass = SecretPassphrase::take_from_arg(arg);
            give_once();
            warn << "WARNING: --hsm-pass is deprecated: other local users can read the "
                    "passphrase in the process list, and it stays in shell history. "
                    "Use --hsm-pass-file <file|-> or NOCTURNE_HSM_PASSPHRASE instead.\n";
            g.hsm_pass = std::move(pass);
        }
        else if (a == "--hsm-pass-file" || a.starts_with(kPassFileEq)) {
            give_once();
            const std::string_view source = a == "--hsm-pass-file" ? value(i, a) : a.substr(kPassFileEq.size());
            g.hsm_pass            = SecretPassphrase::read_from_file(source, &warn);
            g.hsm_pass_from_stdin = source == "-";
        }
        else g.args.emplace_back(a);
    }
    return g;
}

}  // namespace nocturne::cli
