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

#include <cstddef>
#include <filesystem>
#include <optional>
#include <ostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace nocturne::cli {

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
/// and a deprecation warning goes to @p warn.
[[nodiscard]] inline GlobalOptions parse_global_options(int argc, char** argv, std::ostream& warn) {
    GlobalOptions g;
    g.args.reserve(argc > 1 ? static_cast<std::size_t>(argc - 1) : 0);
    const auto value = [&](int& i, std::string_view flag) -> char* {
        if (i + 1 >= argc) throw std::runtime_error{"missing value for " + std::string{flag}};
        return argv[++i];
    };

    for (int i = 1; i < argc; ++i) {
        const std::string_view a = argv[i];
        if      (a == "--audit-log")      g.audit_log      = value(i, a);
        else if (a == "--audit-sign-key") g.audit_sign_key = value(i, a);
        else if (a == "--audit-anchor")   g.audit_anchor   = value(i, a);
        else if (a == "--audit-worm-dir") g.audit_worm_dir = value(i, a);
        else if (a == "--tpm-counter")    g.tpm_counter    = value(i, a);
        else if (a == "--hsm-pass" || a == "--hsm-pass-file") {
            if (g.hsm_pass) {
                throw std::runtime_error{"give the HSM passphrase once: "
                                         "--hsm-pass-file or --hsm-pass, not both or twice"};
            }
            if (a == "--hsm-pass-file") {
                const std::string_view source = value(i, a);
                g.hsm_pass            = SecretPassphrase::read_from_file(source);
                g.hsm_pass_from_stdin = source == "-";
            } else {
                warn << "WARNING: --hsm-pass is deprecated: other local users can read the "
                        "passphrase in the process list, and it stays in shell history. "
                        "Use --hsm-pass-file <file|-> or NOCTURNE_HSM_PASSPHRASE instead.\n";
                g.hsm_pass = SecretPassphrase::take_from_arg(value(i, a));
            }
        }
        else g.args.emplace_back(a);
    }
    return g;
}

}  // namespace nocturne::cli
