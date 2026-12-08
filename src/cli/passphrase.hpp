/// @file passphrase.hpp
/// @brief The FileHSM passphrase as the CLI holds it: in guarded,
///        wipe-on-free memory, handed to FileHSM in-process.
///
/// The passphrase of an `NCHSM2` key never goes through the environment
/// (NKX-AUD-017). Sources, safest first:
///   - `--hsm-pass-file <file>`: the first line of the file; `-` reads
///     one line of standard input, with a prompt and echo off when that is
///     a terminal. Neither argv nor the environment ever holds it.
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
/// and another key, than the same passphrase in a UTF-8 file. A file, or the
/// console prompt (read as UTF-16, turned into UTF-8), is the reliable
/// source there.
///
/// @par Thread safety
///   A SecretPassphrase is not shared; the factories touch only their
///   arguments (take_from_arg() overwrites the argument it is given). On a
///   terminal, read_from_file() changes process-wide state while it runs
///   (the terminal mode, signal actions or the console control handler), so
///   it is called from one thread at a time, as main() does.
/// @par Exception safety
///   The factories throw std::runtime_error on an empty, oversized or
///   unreadable passphrase. Whatever was read by then is wiped on the way
///   out, and take_from_arg() wipes its argument on every path.

#pragma once

#include "../security/inline/memory_protection.hpp"

#include <array>
#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstring>
#include <filesystem>
#include <ios>
#include <ostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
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
#  include <signal.h>
#  include <sys/stat.h>
#  include <termios.h>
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
    ///
    /// When standard input is a terminal, a prompt goes to standard error
    /// and echo is off while the line is typed; the terminal mode is
    /// restored on every path out, a terminating signal or Ctrl+C included
    /// (Review CLI-3). On Windows the console line is read as UTF-16 and
    /// turned into UTF-8, whatever the console code page.
    ///
    /// On POSIX, a named file that its group or others can read is still
    /// used, but a warning goes to @p warn when one is given (Review
    /// CLI-11), as encrypt does for a readable key file.
    [[nodiscard]] static SecretPassphrase read_from_file(const std::filesystem::path& p,
                                                         [[maybe_unused]] std::ostream* warn = nullptr) {
        const bool from_stdin = p == "-";
        if (from_stdin) {
#ifdef _WIN32
            if (const HANDLE console = stdin_console()) return read_from_console(console);
#else
            if (::isatty(STDIN_FILENO) == 1) return read_from_terminal();
#endif
        }
        const std::string name = from_stdin ? std::string{"standard input"} : "'" + p.string() + "'";
#ifdef _WIN32
        // Not inherited by child processes, as O_CLOEXEC below (Review XC-9).
        const int fd = from_stdin ? 0 : ::_wopen(p.c_str(), _O_RDONLY | _O_BINARY | _O_NOINHERIT);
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
#else
        struct stat st{};
        if (warn != nullptr && !from_stdin && ::fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
            (st.st_mode & (S_IRGRP | S_IROTH)) != 0) {
            *warn << "WARNING: --hsm-pass-file: " << name << " can be read by other users (mode "
                  << std::oct << (st.st_mode & 0777) << std::dec << "); restrict it with chmod 600\n";
        }
#endif
        return read_line(fd, name, from_stdin);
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

    /// Read the first line of @p fd: @p one_byte_at_a_time for a descriptor
    /// that others read after us, so that nothing past the line is taken.
    static SecretPassphrase read_line(int fd, const std::string& name, bool one_byte_at_a_time) {
        SecretPassphrase out;
        char* const      buf = out.buf_.get();
        std::size_t      len = 0;
        const char*      eol = nullptr;
        while (eol == nullptr && len <= kMaxBytes) {
            const long long n = read_some(fd, buf + len, one_byte_at_a_time ? 1 : kMaxBytes + 1 - len);
            if (n < 0) {
                const int err = errno;
                if (err == EINTR && !interrupted()) continue;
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

    /// Best effort: a prompt that cannot be shown does not stop the read.
    static void write_stderr(std::string_view s) noexcept {
        while (!s.empty()) {
#ifdef _WIN32
            const int n = ::_write(2, s.data(), static_cast<unsigned>(s.size()));
#else
            const ::ssize_t n = ::write(STDERR_FILENO, s.data(), s.size());
            if (n < 0 && errno == EINTR) continue;
#endif
            if (n <= 0) return;
            s.remove_prefix(static_cast<std::size_t>(n));
        }
    }

    static constexpr std::string_view kPrompt = "FileHSM key passphrase: ";

    /// Shows the prompt; ends its line on the way out, whatever the outcome.
    struct PromptLine {
        PromptLine() noexcept { write_stderr(kPrompt); }
        ~PromptLine() { write_stderr("\n"); }
        PromptLine(const PromptLine&)            = delete;
        PromptLine& operator=(const PromptLine&) = delete;
    };

#ifdef _WIN32
    static bool interrupted() noexcept { return false; }

    /// The console standard input reads from, or nullptr if it is none
    /// (a pipe, a file, NUL: _isatty() alone would count NUL as a terminal).
    static HANDLE stdin_console() noexcept {
        const auto h    = reinterpret_cast<HANDLE>(::_get_osfhandle(0));
        DWORD      mode = 0;
        return h != INVALID_HANDLE_VALUE && h != nullptr && ::GetConsoleMode(h, &mode) ? h : nullptr;
    }

    /// Turns console echo off for a scope. The mode comes back on every path
    /// out: the destructor, or a console control handler (Ctrl+C,
    /// Ctrl+Break, closing the window) that restores it and then lets the
    /// default handler end the process as before.
    class ConsoleEchoOff {
      public:
        explicit ConsoleEchoOff(HANDLE console) {
            DWORD mode = 0;
            if (!::GetConsoleMode(console, &mode)) throw_last_error("cannot read the console mode");
            console_       = console;
            console_saved_ = mode;
            ::SetConsoleCtrlHandler(&on_ctrl, TRUE);
            if (!::SetConsoleMode(console, (mode | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT) &
                                               ~static_cast<DWORD>(ENABLE_ECHO_INPUT))) {
                const DWORD err = ::GetLastError();
                ::SetConsoleCtrlHandler(&on_ctrl, FALSE);
                ::SetLastError(err);
                throw_last_error("cannot turn console echo off");
            }
        }
        ~ConsoleEchoOff() {
            ::SetConsoleMode(console_, console_saved_);
            ::SetConsoleCtrlHandler(&on_ctrl, FALSE);
        }
        ConsoleEchoOff(const ConsoleEchoOff&)            = delete;
        ConsoleEchoOff& operator=(const ConsoleEchoOff&) = delete;

      private:
        static BOOL WINAPI on_ctrl(DWORD) {
            ::SetConsoleMode(console_, console_saved_);
            return FALSE;
        }
    };

    [[noreturn]] static void throw_last_error(std::string_view what) {
        const DWORD err = ::GetLastError();
        throw std::runtime_error{"--hsm-pass-file: " + std::string{what} + ": " +
                                 std::system_category().message(static_cast<int>(err))};
    }

    /// One line from the console, echo off, as UTF-8.
    static SecretPassphrase read_from_console(HANDLE console) {
        const ConsoleEchoOff echo_off{console};
        const PromptLine     prompt;
        // UTF-16 straight from the console, whatever its code page; the
        // line and its CR LF fit, and one unit more shows an overlong line.
        memory_protection::SecureMemory<wchar_t> wide{kMaxBytes + 3};
        std::size_t                              len  = 0;
        std::size_t                              line = 0;
        bool                                     eol  = false;
        while (!eol && len < wide.size()) {
            DWORD got = 0;
            if (!::ReadConsoleW(console, wide.get() + len, static_cast<DWORD>(wide.size() - len), &got,
                                nullptr)) {
                throw_last_error("cannot read the console");
            }
            if (got == 0) break;
            for (DWORD i = 0; i < got && !eol; ++i) {
                if (wide[len + i] == L'\n') {
                    eol  = true;
                    line = len + i;
                }
            }
            len += got;
        }
        if (!eol) {
            if (len == wide.size()) {
                drain_console_line(console);
                throw std::runtime_error{"--hsm-pass-file: the passphrase exceeds the " +
                                         std::to_string(kMaxBytes) + "-byte limit"};
            }
            line = len;
        }
        if (line > 0 && wide[line - 1] == L'\r') --line;

        SecretPassphrase out;
        if (line > 0) {
            const int need = ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.get(),
                                                   static_cast<int>(line), nullptr, 0, nullptr, nullptr);
            if (need <= 0) throw std::runtime_error{"--hsm-pass-file: the typed passphrase is not valid text"};
            if (static_cast<std::size_t>(need) > kMaxBytes) {
                throw std::runtime_error{"--hsm-pass-file: the passphrase exceeds the " +
                                         std::to_string(kMaxBytes) + "-byte limit"};
            }
            ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.get(), static_cast<int>(line),
                                  out.buf_.get(), need, nullptr, nullptr);
            out.len_ = check_encoding(out.buf_.get(), static_cast<std::size_t>(need), "the console input");
        }
        if (out.len_ == 0) throw std::runtime_error{"--hsm-pass-file: the passphrase is empty"};
        return out;
    }

    /// Reads and drops the rest of an overlong console line, so that it is
    /// not left for the shell to run as a command.
    static void drain_console_line(HANDLE console) noexcept {
        memory_protection::SecureMemory<wchar_t> scratch{256};
        for (;;) {
            DWORD got = 0;
            if (!::ReadConsoleW(console, scratch.get(), static_cast<DWORD>(scratch.size()), &got, nullptr) ||
                got == 0) {
                return;
            }
            for (DWORD i = 0; i < got; ++i) {
                if (scratch[i] == L'\n') return;
            }
        }
    }

    static inline HANDLE console_       = nullptr;  // For on_ctrl, which runs on its own thread.
    static inline DWORD  console_saved_ = 0;
#else
    static bool interrupted() noexcept { return terminal_signal_ != 0; }

    /// Turns echo off on a terminal for a scope. The mode comes back on
    /// every path out: the destructor, or the handler of a terminating
    /// signal (SIGINT, SIGQUIT, SIGTERM, SIGHUP), which restores it, puts
    /// back the signal's previous action and raises the signal again.
    class TerminalEchoOff {
      public:
        explicit TerminalEchoOff(int fd) {
            termios saved{};
            if (::tcgetattr(fd, &saved) != 0) throw_errno("cannot read the terminal settings");
            terminal_fd_     = fd;
            terminal_saved_  = saved;
            terminal_signal_ = 0;
            for (std::size_t i = 0; i < kSignals.size(); ++i) install(i);
            termios quiet = saved;
            quiet.c_lflag &= ~static_cast<tcflag_t>(ECHO | ECHONL);
            if (::tcsetattr(fd, TCSAFLUSH, &quiet) != 0) {
                const int err = errno;
                restore_actions();
                errno = err;
                throw_errno("cannot turn terminal echo off");
            }
        }
        ~TerminalEchoOff() {
            ::tcsetattr(terminal_fd_, TCSAFLUSH, &terminal_saved_);
            restore_actions();
            terminal_signal_ = 0;
        }
        TerminalEchoOff(const TerminalEchoOff&)            = delete;
        TerminalEchoOff& operator=(const TerminalEchoOff&) = delete;

      private:
        static void install(std::size_t i) noexcept {
            struct sigaction old{};
            if (::sigaction(kSignals[i], nullptr, &old) != 0) return;
            // A signal the program ignores stays ignored.
            if ((old.sa_flags & SA_SIGINFO) == 0 && old.sa_handler == SIG_IGN) return;
            struct sigaction act{};
            act.sa_handler = &on_signal;
            sigemptyset(&act.sa_mask);
            act.sa_flags = 0;  // No SA_RESTART: the blocked read() returns.
            if (::sigaction(kSignals[i], &act, &terminal_old_[i]) == 0) terminal_installed_[i] = true;
        }
        static void restore_actions() noexcept {
            for (std::size_t i = 0; i < kSignals.size(); ++i) {
                if (terminal_installed_[i]) ::sigaction(kSignals[i], &terminal_old_[i], nullptr);
                terminal_installed_[i] = false;
            }
        }
        // Async-signal-safe: tcsetattr, sigaction and raise only.
        static void on_signal(int sig) {
            terminal_signal_ = sig;
            ::tcsetattr(terminal_fd_, TCSAFLUSH, &terminal_saved_);
            for (std::size_t i = 0; i < kSignals.size(); ++i) {
                if (kSignals[i] == sig && terminal_installed_[i]) ::sigaction(sig, &terminal_old_[i], nullptr);
            }
            ::raise(sig);  // Delivered with the previous action once this handler returns.
        }
    };

    [[noreturn]] static void throw_errno(std::string_view what) {
        const int err = errno;
        throw std::runtime_error{"--hsm-pass-file: " + std::string{what} + ": " + std::strerror(err)};
    }

    /// One line from the terminal on standard input, echo off.
    static SecretPassphrase read_from_terminal() {
        const TerminalEchoOff echo_off{STDIN_FILENO};
        const PromptLine      prompt;
        return read_line(STDIN_FILENO, "the terminal", true);
    }

    static constexpr std::array<int, 4> kSignals{SIGINT, SIGQUIT, SIGTERM, SIGHUP};

    // Process-wide, for the signal handler. Written before the handlers are
    // installed; the handler only reads them, apart from terminal_signal_.
    static inline int                                             terminal_fd_ = -1;
    static inline termios                                         terminal_saved_{};
    static inline std::array<struct sigaction, kSignals.size()>   terminal_old_{};
    static inline std::array<bool, kSignals.size()>               terminal_installed_{};
    static inline volatile std::sig_atomic_t                      terminal_signal_ = 0;
#endif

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
