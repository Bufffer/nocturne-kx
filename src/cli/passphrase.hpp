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
/// Encoding: the passphrase is its bytes as given, which Argon2id hashes.
/// A file is taken as UTF-8: a leading byte order mark is dropped, UTF-16
/// and NUL bytes are refused (Review CLI-4). On Windows, argv and the
/// environment reach the CRT in the ANSI code page (e.g. Windows-1254), not
/// UTF-8, and characters outside it are replaced, so a non-ASCII passphrase
/// given by `--hsm-pass` or `NOCTURNE_HSM_PASSPHRASE` yields other bytes,
/// and another key, than the same passphrase in a UTF-8 file. A file is the
/// reliable source there.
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
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <windows.h>
#  include <io.h>
#else
#  include <sys/stat.h>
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
    /// refused without being buffered. Standard input is read one byte at a
    /// time, so nothing after the passphrase line is consumed: whatever
    /// reads it next (`encrypt --in /dev/stdin`, the rest of a pipeline)
    /// still gets all of it (Review CLI-2 / XC-8).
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
#ifdef _WIN32
        // Text mode would translate CR LF and read ahead past a lone CR.
        const BinaryMode binary{from_stdin ? fd : -1};
#endif

        SecretPassphrase out;
        char* const      buf = out.buf_.get();
        std::size_t      len = 0;
        const char*      eol = nullptr;
        while (eol == nullptr && len <= kMaxBytes) {
            const long long n = read_some(fd, buf + len, from_stdin ? 1 : kMaxBytes + 1 - len);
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
        pass_len = check_encoding(buf, pass_len, name);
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

#ifdef _WIN32
    /// Puts a descriptor in binary mode for a scope, then restores its mode;
    /// -1 changes nothing.
    struct BinaryMode {
        explicit BinaryMode(int fd) noexcept : fd_{fd}, old_{fd >= 0 ? ::_setmode(fd, _O_BINARY) : -1} {}
        ~BinaryMode() {
            if (old_ != -1) ::_setmode(fd_, old_);
        }
        BinaryMode(const BinaryMode&)            = delete;
        BinaryMode& operator=(const BinaryMode&) = delete;

      private:
        int fd_;
        int old_;
    };
#endif

    /// The passphrase is the line's bytes as they are, UTF-8 in practice
    /// (Review CLI-4). The UTF-8 byte order mark that Notepad and
    /// PowerShell's `-Encoding utf8` put first is dropped. UTF-16 text (what
    /// PowerShell 5.1's `>` writes) and any NUL byte are refused: they would
    /// silently derive another key. @return the length without the mark.
    static std::size_t check_encoding(char* buf, std::size_t len, const std::string& name) {
        const auto* u = reinterpret_cast<const unsigned char*>(buf);
        if (len >= 2 && ((u[0] == 0xFF && u[1] == 0xFE) || (u[0] == 0xFE && u[1] == 0xFF))) {
            throw std::runtime_error{"--hsm-pass-file: " + name +
                                     " is UTF-16 text; save it as UTF-8 "
                                     "(PowerShell: Set-Content -Encoding utf8)"};
        }
        if (std::memchr(buf, '\0', len) != nullptr) {
            throw std::runtime_error{"--hsm-pass-file: " + name +
                                     " holds a NUL byte; save it as UTF-8 text"};
        }
        if (len >= 3 && u[0] == 0xEF && u[1] == 0xBB && u[2] == 0xBF) {
            std::memmove(buf, buf + 3, len - 3);
            return len - 3;
        }
        return len;
    }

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

/// @brief Whether @p p names the regular file that standard input is
///        redirected from (`< file`).
///
/// After `--hsm-pass-file -` has read the passphrase line from standard
/// input, a pipe opened again by name (`/dev/stdin`) goes on after that
/// line, but a regular file opened by name is read from its start: Linux
/// reopens `/dev/stdin`, `/dev/fd/0` and `/proc/self/fd/0` that way, and so
/// does any OS for the file's own name. Its first line, the passphrase, would
/// then be read as input too (Review XC-8).
[[nodiscard]] inline bool names_redirected_stdin_file(const std::filesystem::path& p) noexcept {
#ifdef _WIN32
    const auto in = reinterpret_cast<HANDLE>(::_get_osfhandle(0));
    if (in == INVALID_HANDLE_VALUE || ::GetFileType(in) != FILE_TYPE_DISK) return false;
    BY_HANDLE_FILE_INFORMATION stdin_info{};
    BY_HANDLE_FILE_INFORMATION file_info{};
    if (!::GetFileInformationByHandle(in, &stdin_info)) return false;
    // No access rights asked for: this only identifies the file.
    const HANDLE file = ::CreateFileW(p.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                      nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    const BOOL ok = ::GetFileInformationByHandle(file, &file_info);
    ::CloseHandle(file);
    return ok && file_info.dwVolumeSerialNumber == stdin_info.dwVolumeSerialNumber &&
           file_info.nFileIndexHigh == stdin_info.nFileIndexHigh &&
           file_info.nFileIndexLow == stdin_info.nFileIndexLow;
#else
    struct stat stdin_st{};
    struct stat file_st{};
    return ::fstat(STDIN_FILENO, &stdin_st) == 0 && S_ISREG(stdin_st.st_mode) &&
           ::stat(p.c_str(), &file_st) == 0 && file_st.st_dev == stdin_st.st_dev &&
           file_st.st_ino == stdin_st.st_ino;
#endif
}

}  // namespace nocturne::cli
