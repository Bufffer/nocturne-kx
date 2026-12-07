/// @file passphrase.hpp
/// @brief The FileHSM passphrase as the CLI holds it: in guarded,
///        wipe-on-free memory, handed to FileHSM in-process.
///
/// The passphrase of an `NCHSM2` key never goes through the environment
/// (NKX-AUD-017). Sources, safest first:
///   - `--hsm-pass-file <file>`: the first line of the file; `-` reads
///     standard input. Neither argv nor the environment ever holds it.
///   - `NOCTURNE_HSM_PASSPHRASE`, when the operator set it themselves.
///     FileHSM reads it only when no option gave a passphrase.
///   - `--hsm-pass <passphrase>`: deprecated. Other local users can read
///     argv (`ps`, /proc/<pid>/cmdline) until the CLI wipes its copy at
///     startup, and the command stays in shell history. On Windows the wipe
///     does not reach the command line the OS keeps for the process.
///
/// @par Thread safety
///   A SecretPassphrase is not shared; the factories touch only their
///   arguments (take_from_arg() overwrites the argument it is given).
/// @par Exception safety
///   The factories throw std::runtime_error on an empty, oversized or
///   unreadable passphrase. Whatever was read by then is wiped on the way
///   out, and take_from_arg() wipes its argument on every path.

#pragma once

#include "../security/inline/memory_protection.hpp"

#include <cerrno>
#include <cstddef>
#include <cstring>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

#include <sodium.h>

#include <fcntl.h>
#ifdef _WIN32
#  include <io.h>
#else
#  include <unistd.h>
#endif

namespace nocturne::cli {

/// @brief A passphrase held in `sodium_malloc` memory: guard pages, locked
///        in RAM where the OS allows it, wiped on release. Move-only.
class SecretPassphrase {
  public:
    /// Longest passphrase accepted, in bytes.
    static constexpr std::size_t kMaxBytes = 4096;

    /// @brief Take the passphrase from a command-line argument, then wipe
    ///        the argument in place.
    [[nodiscard]] static SecretPassphrase take_from_arg(char* arg) {
        const std::size_t len = std::strlen(arg);
        const ArgWiper    wipe{arg, len};  // On every path, the error ones too.
        if (len == 0) throw std::runtime_error{"--hsm-pass: the passphrase is empty"};
        if (len > kMaxBytes) {
            throw std::runtime_error{"--hsm-pass: the passphrase exceeds the " +
                                     std::to_string(kMaxBytes) + "-byte limit"};
        }
        SecretPassphrase out;
        std::memcpy(out.buf_.get(), arg, len);
        out.len_ = len;
        return out;
    }

    /// @brief Read the passphrase from the first line of @p p, without the
    ///        line ending. `-` reads standard input.
    ///
    /// The bytes go straight from the OS into the guarded buffer, so no
    /// stdio or iostream buffer keeps a copy. Reading stops at the first
    /// newline or one byte past @ref kMaxBytes, so an oversized input is
    /// refused without being buffered.
    [[nodiscard]] static SecretPassphrase read_from_file(const std::filesystem::path& p) {
        const bool        from_stdin = p == "-";
        const std::string name = from_stdin ? std::string{"standard input"} : "'" + p.string() + "'";
#ifdef _WIN32
        const int fd = from_stdin ? 0 : ::_wopen(p.c_str(), _O_RDONLY | _O_BINARY);
#else
        const int fd = from_stdin ? STDIN_FILENO : ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
#endif
        if (fd < 0) {
            const int err = errno;
            throw std::runtime_error{"--hsm-pass-file: cannot open " + name + ": " +
                                     std::strerror(err)};
        }
        const FdCloser closer{from_stdin ? -1 : fd};  // Standard input stays open.

        SecretPassphrase out;
        char* const      buf = out.buf_.get();
        std::size_t      len = 0;
        const char*      eol = nullptr;
        while (eol == nullptr && len <= kMaxBytes) {
            const long long n = read_some(fd, buf + len, kMaxBytes + 1 - len);
            if (n < 0) {
                const int err = errno;
                if (err == EINTR) continue;
                throw std::runtime_error{"--hsm-pass-file: cannot read " + name + ": " +
                                         std::strerror(err)};
            }
            if (n == 0) break;  // End of input.
            eol = static_cast<const char*>(std::memchr(buf + len, '\n', static_cast<std::size_t>(n)));
            len += static_cast<std::size_t>(n);
        }
        if (eol == nullptr && len > kMaxBytes) {
            throw std::runtime_error{"--hsm-pass-file: " + name + " exceeds the " +
                                     std::to_string(kMaxBytes) + "-byte limit"};
        }
        std::size_t pass_len = eol != nullptr ? static_cast<std::size_t>(eol - buf) : len;
        if (pass_len > 0 && buf[pass_len - 1] == '\r') --pass_len;
        if (pass_len == 0) {
            throw std::runtime_error{"--hsm-pass-file: " + name + " holds an empty passphrase"};
        }
        out.len_ = pass_len;  // The bytes after it are wiped with the buffer.
        return out;
    }

    SecretPassphrase(SecretPassphrase&& other) noexcept
        : buf_{std::move(other.buf_)}, len_{std::exchange(other.len_, 0)} {}

    SecretPassphrase& operator=(SecretPassphrase&& other) noexcept {
        buf_ = std::move(other.buf_);
        len_ = std::exchange(other.len_, 0);
        return *this;
    }

    SecretPassphrase(const SecretPassphrase&)            = delete;
    SecretPassphrase& operator=(const SecretPassphrase&) = delete;
    ~SecretPassphrase()                                  = default;  // SecureMemory wipes.

    /// @brief The passphrase bytes. Valid while this object lives.
    [[nodiscard]] std::string_view view() const noexcept { return {buf_.get(), len_}; }

  private:
    // One byte past the limit, so that an oversized input is detected.
    SecretPassphrase() : buf_{kMaxBytes + 1} {}

    /// Wipes a command-line argument when it goes out of scope.
    struct ArgWiper {
        char*       arg;
        std::size_t len;
        ~ArgWiper() { sodium_memzero(arg, len); }
    };

    /// Closes a descriptor that read_from_file() opened; -1 closes nothing.
    struct FdCloser {
        int fd;
        ~FdCloser() {
#ifdef _WIN32
            if (fd >= 0) ::_close(fd);
#else
            if (fd >= 0) ::close(fd);
#endif
        }
    };

    static long long read_some(int fd, char* dst, std::size_t n) {
#ifdef _WIN32
        return ::_read(fd, dst, static_cast<unsigned>(n));
#else
        return ::read(fd, dst, n);
#endif
    }

    memory_protection::SecureMemory<char> buf_;
    std::size_t                           len_ = 0;
};

}  // namespace nocturne::cli
