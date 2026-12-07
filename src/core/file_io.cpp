/// @file file_io.cpp
/// @brief Implementations for the @ref file_io.hpp helpers.

#include "file_io.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <fstream>
#include <limits>
#include <memory>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <sodium.h>

#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <windows.h>
#else
#  include <fcntl.h>
#  include <sys/stat.h>
#  include <sys/types.h>
#  include <unistd.h>
#endif

namespace nocturne {

namespace {

[[noreturn]] void throw_too_large(const std::filesystem::path& p, std::size_t max_bytes) {
    throw IOError{"input '" + p.string() + "' exceeds the " +
                  std::to_string(max_bytes) + "-byte limit"};
}

/// The error the last failed OS call reported. Call it straight after the
/// failing call, before anything else can overwrite errno / GetLastError().
std::error_code last_os_error() noexcept {
#ifdef _WIN32
    return {static_cast<int>(::GetLastError()), std::system_category()};
#else
    return {errno, std::generic_category()};
#endif
}

[[noreturn]] void throw_os_error(std::string_view what, const std::filesystem::path& p,
                                 std::error_code ec) {
    throw IOError{std::string{what} + " '" + p.string() + "' failed: " + ec.message()};
}

/// @p p plus a random suffix: the sibling that write_secret_file() fills and
/// then renames over @p p. It sits in the same directory, so the rename
/// never crosses file systems.
std::filesystem::path temp_sibling(const std::filesystem::path& p) {
    check_sodium();
    std::array<std::uint8_t, 8> rnd{};
    randombytes_buf(rnd.data(), rnd.size());
    static constexpr std::string_view kHex = "0123456789abcdef";
    std::string suffix = ".tmp-";
    for (const std::uint8_t b : rnd) {
        suffix += kHex[b >> 4];
        suffix += kHex[b & 0x0F];
    }
    std::filesystem::path tmp = p;
    tmp += suffix;
    return tmp;
}

/// Deletes the temporary file on the way out unless the rename consumed it.
/// It is armed only once the file exists, so it never deletes a file that
/// this call did not create.
class TempFileGuard {
  public:
    explicit TempFileGuard(const std::filesystem::path& p) noexcept : path_{p} {}
    ~TempFileGuard() {
        if (armed_) {
            std::error_code ec;
            std::filesystem::remove(path_, ec);  // Best effort: the original error is reported.
        }
    }
    TempFileGuard(const TempFileGuard&)            = delete;
    TempFileGuard& operator=(const TempFileGuard&) = delete;

    void arm() noexcept { armed_ = true; }
    void disarm() noexcept { armed_ = false; }

  private:
    const std::filesystem::path& path_;
    bool                         armed_ = false;
};

#ifdef _WIN32

[[noreturn]] void throw_os_error(std::string_view what, std::error_code ec) {
    throw IOError{std::string{what} + " failed: " + ec.message()};
}

struct HandleCloser {
    void operator()(HANDLE h) const noexcept { ::CloseHandle(h); }
};
using UniqueHandle = std::unique_ptr<void, HandleCloser>;

/// Security attributes for a file that only the current user may open: a
/// protected DACL (nothing is inherited from the directory) that holds one
/// ACE granting the process' user full control. This is the closest Windows
/// equivalent of mode 0600.
class OwnerOnlySecurity {
  public:
    OwnerOnlySecurity() {
        HANDLE raw_token = nullptr;
        if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &raw_token)) {
            throw_os_error("OpenProcessToken", last_os_error());
        }
        const UniqueHandle token{raw_token};

        DWORD len = 0;
        ::GetTokenInformation(token.get(), TokenUser, nullptr, 0, &len);  // Sizes the buffer.
        user_.resize(len);
        if (len == 0 ||
            !::GetTokenInformation(token.get(), TokenUser, user_.data(), len, &len)) {
            throw_os_error("GetTokenInformation", last_os_error());
        }
        const PSID sid = reinterpret_cast<const TOKEN_USER*>(user_.data())->User.Sid;

        // One ACCESS_ALLOWED_ACE; the SID overlays its SidStart member.
        const DWORD acl_len = static_cast<DWORD>(
            sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + ::GetLengthSid(sid));
        acl_.resize(acl_len);
        const PACL acl = reinterpret_cast<PACL>(acl_.data());
        if (!::InitializeAcl(acl, acl_len, ACL_REVISION) ||
            !::AddAccessAllowedAce(acl, ACL_REVISION, FILE_ALL_ACCESS, sid) ||
            !::InitializeSecurityDescriptor(&sd_, SECURITY_DESCRIPTOR_REVISION) ||
            !::SetSecurityDescriptorDacl(&sd_, TRUE, acl, FALSE) ||
            !::SetSecurityDescriptorControl(&sd_, SE_DACL_PROTECTED, SE_DACL_PROTECTED)) {
            throw_os_error("building the owner-only DACL", last_os_error());
        }
        sa_.nLength              = sizeof(sa_);
        sa_.lpSecurityDescriptor = &sd_;
        sa_.bInheritHandle       = FALSE;
    }

    // sa_ points at sd_, and sd_ at acl_: the object must stay where it is.
    OwnerOnlySecurity(const OwnerOnlySecurity&)            = delete;
    OwnerOnlySecurity& operator=(const OwnerOnlySecurity&) = delete;

    [[nodiscard]] SECURITY_ATTRIBUTES* attributes() noexcept { return &sa_; }

  private:
    std::vector<std::byte> user_;  // TOKEN_USER, which owns the SID.
    std::vector<std::byte> acl_;
    SECURITY_DESCRIPTOR    sd_{};
    SECURITY_ATTRIBUTES    sa_{};
};

#else

/// Owns a POSIX file descriptor.
class UniqueFd {
  public:
    explicit UniqueFd(int fd) noexcept : fd_{fd} {}
    ~UniqueFd() {
        if (fd_ >= 0) ::close(fd_);
    }
    UniqueFd(const UniqueFd&)            = delete;
    UniqueFd& operator=(const UniqueFd&) = delete;

    [[nodiscard]] int get() const noexcept { return fd_; }
    /// Hand the descriptor over, to a close() whose result is checked.
    [[nodiscard]] int release() noexcept { return std::exchange(fd_, -1); }

  private:
    int fd_;
};

#endif

}  // namespace

Bytes read_all(const std::filesystem::path& p) {
    return read_all(p, std::numeric_limits<std::size_t>::max());
}

Bytes read_all(const std::filesystem::path& p, std::size_t max_bytes) {
    std::ifstream f{p, std::ios::binary};
    if (!f) throw IOError{"open failed: " + p.string()};
    const auto read_into = [&](std::uint8_t* dst, std::size_t n) {
        f.read(reinterpret_cast<char*>(dst), static_cast<std::streamsize>(n));
        if (f.bad()) throw IOError{"read failed: " + p.string()};
        return static_cast<std::size_t>(f.gcount());
    };

    std::error_code ec;
    const std::uintmax_t size = std::filesystem::file_size(p, ec);
    if (!ec) {
        // Regular file: refused on its size before anything is allocated,
        // then read with one allocation of exactly that size, so key
        // material is never copied by a reallocation.
        if (size > max_bytes) throw_too_large(p, max_bytes);
        Bytes        out(static_cast<std::size_t>(size));
        std::uint8_t probe = 0;
        if ((!out.empty() && read_into(out.data(), out.size()) != out.size()) ||
            read_into(&probe, 1) != 0) {
            throw IOError{"file changed while it was read: " + p.string()};
        }
        return out;
    }

    // Pipe or device: there is no size up front. Read in chunks and stop as
    // soon as the input passes the limit, so at most max_bytes + 1 bytes are
    // ever held.
    constexpr std::size_t kChunk = 64 * 1024;
    Bytes out;
    for (;;) {
        const std::size_t room = max_bytes - out.size();
        const std::size_t want = room < kChunk ? room + 1 : kChunk;
        const std::size_t old  = out.size();
        out.resize(old + want);
        out.resize(old + read_into(out.data() + old, want));
        if (out.size() > max_bytes) throw_too_large(p, max_bytes);
        if (out.size() < old + want) return out;  // End of input.
    }
}

void write_all(const std::filesystem::path& p, const Bytes& data) {
    std::ofstream f{p, std::ios::binary | std::ios::trunc};
    if (!f) throw IOError{"open failed: " + p.string()};
    f.write(reinterpret_cast<const char*>(data.data()),
            static_cast<std::streamsize>(data.size()));
    if (!f) throw IOError{"write failed: " + p.string()};
}

void write_all_raw(const std::filesystem::path& p,
                   const std::uint8_t*           data,
                   std::size_t                    n)
{
    std::ofstream f{p, std::ios::binary | std::ios::trunc};
    if (!f) throw IOError{"open failed: " + p.string()};
    f.write(reinterpret_cast<const char*>(data),
            static_cast<std::streamsize>(n));
    if (!f) throw IOError{"write failed: " + p.string()};
}

void write_secret_file(const std::filesystem::path& p, BytesView data) {
    const std::filesystem::path tmp = temp_sibling(p);
    TempFileGuard               guard{tmp};  // Declared first: runs after the file is closed.

#ifdef _WIN32
    OwnerOnlySecurity security;
    // CREATE_NEW: a fresh file of our own, never one planted under that name.
    HANDLE raw = ::CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, security.attributes(),
                               CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (raw == INVALID_HANDLE_VALUE) throw_os_error("create", tmp, last_os_error());
    UniqueHandle file{raw};
    guard.arm();

    for (std::size_t off = 0; off < data.size();) {
        const DWORD chunk =
            static_cast<DWORD>(std::min<std::size_t>(data.size() - off, DWORD{1} << 30));
        DWORD written = 0;
        if (!::WriteFile(file.get(), data.data() + off, chunk, &written, nullptr)) {
            throw_os_error("write", tmp, last_os_error());
        }
        if (written == 0) throw IOError{"write '" + tmp.string() + "' made no progress"};
        off += written;
    }
    if (!::FlushFileBuffers(file.get())) throw_os_error("flush", tmp, last_os_error());
    if (!::CloseHandle(file.release())) throw_os_error("close", tmp, last_os_error());
    // A rename within the volume keeps the file's own owner-only DACL.
    if (!::MoveFileExW(tmp.c_str(), p.c_str(),
                       MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        throw_os_error("replace", p, last_os_error());
    }
#else
    // O_EXCL: a fresh file of our own, never a file or symlink planted under
    // that name. Mode 0600 holds from creation, before any byte is written.
    UniqueFd fd{::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, S_IRUSR | S_IWUSR)};
    if (fd.get() < 0) throw_os_error("create", tmp, last_os_error());
    guard.arm();

    for (std::size_t off = 0; off < data.size();) {
        const ::ssize_t n = ::write(fd.get(), data.data() + off, data.size() - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            throw_os_error("write", tmp, last_os_error());
        }
        if (n == 0) throw IOError{"write '" + tmp.string() + "' made no progress"};
        off += static_cast<std::size_t>(n);
    }
    if (::fsync(fd.get()) != 0) throw_os_error("fsync", tmp, last_os_error());
    if (::close(fd.release()) != 0) throw_os_error("close", tmp, last_os_error());
    // rename() replaces p atomically; a symlink at p is replaced, not followed.
    if (std::rename(tmp.c_str(), p.c_str()) != 0) throw_os_error("rename", p, last_os_error());
#endif

    guard.disarm();
}

}  // namespace nocturne
