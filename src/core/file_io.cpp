/// @file file_io.cpp
/// @brief Implementations for the @ref file_io.hpp helpers.

#include "file_io.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <memory>
#include <optional>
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
#  include <aclapi.h>
#else
#  include <fcntl.h>
#  include <sys/stat.h>
#  include <sys/types.h>
#  include <unistd.h>
#endif

#ifdef NOCTURNE_FILE_IO_TESTING
#  include "file_io_testing.hpp"
#endif

namespace nocturne {

namespace {

#ifdef NOCTURNE_FILE_IO_TESTING
testing::FileSystemQuirks g_quirks;  // Set by cli-secrets-test only.
#endif

/// Unit tests only: create files as a file system that drops permissions
/// would (see file_io_testing.hpp). Always false in any other build.
bool assume_dropped_permissions() noexcept {
#ifdef NOCTURNE_FILE_IO_TESTING
    return g_quirks.drops_permissions;
#else
    return false;
#endif
}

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

/// @p p plus a random suffix: the sibling that StagedFile fills and then
/// renames over @p p. It sits in the same directory, so the rename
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

/// Deletes the temporary file when the StagedFile constructor fails after
/// creating it. It is armed only once the file exists, so it never deletes
/// a file that this call did not create.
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

[[noreturn]] void throw_unusable(const std::filesystem::path& p, std::string_view what) {
    throw UnusableTargetError{"'" + p.string() + "' " + std::string{what}};
}

[[noreturn]] void throw_not_owner_only(const std::filesystem::path& target) {
    throw IOError{"'" + target.string() +
                  "' cannot be written owner-only: its file system does not keep the permissions a file is "
                  "created with (FAT and exFAT keep none); write it elsewhere"};
}

#ifdef _WIN32

[[noreturn]] void throw_os_error(std::string_view what, std::error_code ec) {
    throw IOError{std::string{what} + " failed: " + ec.message()};
}

/// Unit tests only: act as on a volume without POSIX rename semantics (see
/// file_io_testing.hpp). Always false in any other build.
bool assume_no_posix_rename() noexcept {
#ifdef NOCTURNE_FILE_IO_TESTING
    return g_quirks.no_posix_rename;
#else
    return false;
#endif
}

struct HandleCloser {
    void operator()(HANDLE h) const noexcept { ::CloseHandle(h); }
};
using UniqueHandle = std::unique_ptr<void, HandleCloser>;

/// The absolute path Win32 makes of @p p: "." and ".." resolved, trailing
/// dots and spaces dropped, and a reserved device name (CON, NUL, COM1,
/// ...) turned into "\\.\NAME", the device itself, where this Windows
/// version treats it as one.
std::wstring full_path_name(const std::filesystem::path& p) {
    std::wstring full(MAX_PATH, L'\0');
    for (;;) {
        const DWORD n = ::GetFullPathNameW(p.c_str(), static_cast<DWORD>(full.size()), full.data(), nullptr);
        if (n == 0) throw_os_error("resolve", p, last_os_error());
        if (n < full.size()) {  // Done: n is the length.
            full.resize(n);
            return full;
        }
        full.resize(n);  // Too small: n is the size needed, terminator included.
    }
}

/// Whether @p p itself names the device namespace ("\\.\..." or "//./...").
bool in_device_namespace(const std::wstring& p) noexcept {
    const auto sep = [](wchar_t c) { return c == L'\\' || c == L'/'; };
    return p.size() >= 4 && sep(p[0]) && sep(p[1]) && p[2] == L'.' && sep(p[3]);
}

/// Whether the volume that holds the file open as @p h renames with POSIX
/// semantics (FILE_SUPPORTS_POSIX_UNLINK_RENAME). Local NTFS on current
/// Windows reports it; FAT, exFAT and SMB shares do not (an SMB share of
/// an NTFS volume measured over loopback reports 0). A volume that does not
/// answer is taken to have only the classic rename, the stricter path.
bool has_posix_rename(HANDLE h) noexcept {
    DWORD flags = 0;
    if (assume_no_posix_rename() ||
        !::GetVolumeInformationByHandleW(h, nullptr, 0, nullptr, nullptr, &flags, nullptr, 0)) {
        return false;
    }
    return (flags & FILE_SUPPORTS_POSIX_UNLINK_RENAME) != 0;
}

/// Rename @p from over @p to, its sibling, with POSIX semantics: a target
/// that is open is replaced too, as long as every handle to it shares
/// delete (StagedFile::prepare_commit() holds it that way). The file is
/// opened as MoveFileEx opens its source: DELETE access, the link itself,
/// written through (MOVEFILE_WRITE_THROUGH). Only for a volume that
/// reports POSIX rename semantics (has_posix_rename()).
/// @return false when the call is refused as unsupported all the same; the
///         caller then falls back to the classic rename.
bool rename_with_posix_semantics(const std::filesystem::path& from, const std::filesystem::path& to) {
    HANDLE raw = ::CreateFileW(from.c_str(), DELETE | SYNCHRONIZE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                               OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH, nullptr);
    if (raw == INVALID_HANDLE_VALUE) throw_os_error("replace", to, last_os_error());
    const UniqueHandle file{raw};

    // The full path: a relative one would be taken from the current
    // directory, not from the file's.
    const std::wstring     name       = full_path_name(to);
    const std::size_t      name_bytes = name.size() * sizeof(wchar_t);
    std::vector<std::byte> buf(sizeof(FILE_RENAME_INFO) + name_bytes);  // Zeroed: the name ends in L'\0'.
    auto* const            info = reinterpret_cast<FILE_RENAME_INFO*>(buf.data());
    info->Flags          = FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS;
    info->RootDirectory  = nullptr;
    info->FileNameLength = static_cast<DWORD>(name_bytes);
    std::memcpy(buf.data() + offsetof(FILE_RENAME_INFO, FileName), name.data(), name_bytes);
    if (::SetFileInformationByHandle(file.get(), FileRenameInfoEx, info, static_cast<DWORD>(buf.size()))) {
        return true;
    }
    const std::error_code ec = last_os_error();
    if (ec.value() == ERROR_INVALID_PARAMETER || ec.value() == ERROR_NOT_SUPPORTED ||
        ec.value() == ERROR_INVALID_FUNCTION) {
        return false;
    }
    throw_os_error("replace", to, ec);
}

/// The TOKEN_USER of this process, which holds the SID of its user.
std::vector<std::byte> current_token_user() {
    HANDLE raw_token = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &raw_token)) {
        throw_os_error("OpenProcessToken", last_os_error());
    }
    const UniqueHandle token{raw_token};

    DWORD len = 0;
    ::GetTokenInformation(token.get(), TokenUser, nullptr, 0, &len);  // Sizes the buffer.
    std::vector<std::byte> user(len);
    if (len == 0 || !::GetTokenInformation(token.get(), TokenUser, user.data(), len, &len)) {
        throw_os_error("GetTokenInformation", last_os_error());
    }
    return user;
}

/// Security attributes for a file that only the current user may open: a
/// protected DACL (nothing is inherited from the directory) that holds one
/// ACE granting the process' user full control. This is the closest Windows
/// equivalent of mode 0600.
class OwnerOnlySecurity {
  public:
    OwnerOnlySecurity() : user_{current_token_user()} {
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

struct LocalFreer {
    void operator()(void* mem) const noexcept { ::LocalFree(mem); }
};

/// Whether @p dacl, the DACL in @p sd as read from @p p, has the form
/// OwnerOnlySecurity gives a file: protected (nothing inherited), with one
/// entry, which allows the current user.
bool is_owner_only_dacl(PSECURITY_DESCRIPTOR sd, PACL dacl, const std::filesystem::path& p) {
    SECURITY_DESCRIPTOR_CONTROL control  = 0;
    DWORD                       revision = 0;
    if (!::GetSecurityDescriptorControl(sd, &control, &revision)) throw_os_error("inspect", p, last_os_error());
    // A NULL DACL lets everyone in.
    if ((control & SE_DACL_PROTECTED) == 0 || dacl == nullptr || dacl->AceCount != 1) return false;
    void* ace = nullptr;
    if (!::GetAce(dacl, 0, &ace)) throw_os_error("inspect", p, last_os_error());
    auto* const allowed = static_cast<ACCESS_ALLOWED_ACE*>(ace);
    if (allowed->Header.AceType != ACCESS_ALLOWED_ACE_TYPE) return false;
    auto user = current_token_user();
    return ::EqualSid(&allowed->SidStart, reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid) != FALSE;
}

/// is_owner_only() for the file open as @p h, which needs READ_CONTROL
/// (GENERIC_WRITE includes it). Read from the file system, so it shows
/// whether the file system kept the DACL the file was created with.
bool handle_is_owner_only(HANDLE h, const std::filesystem::path& p) {
    PACL                 dacl = nullptr;
    PSECURITY_DESCRIPTOR sd   = nullptr;
    const DWORD          rc =
        ::GetSecurityInfo(h, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &dacl, nullptr, &sd);
    if (rc != ERROR_SUCCESS) {
        throw_os_error("inspect", p, std::error_code{static_cast<int>(rc), std::system_category()});
    }
    const std::unique_ptr<void, LocalFreer> owned_sd{sd};
    return is_owner_only_dacl(sd, dacl, p);
}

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

/// A file opened for reading with the OS's own calls. No stdio or iostream
/// buffer sits in between, so nothing but the caller's buffer ever holds
/// what is read (NKX-AUD-017).
class InputFile {
  public:
    explicit InputFile(const std::filesystem::path& p) : path_{p}, file_{open_file(p)} {}

    /// The size of a regular file. Empty for a pipe, a device or anything
    /// else whose size is not known up front.
    [[nodiscard]] std::optional<std::uint64_t> regular_file_size() const {
#ifdef _WIN32
        LARGE_INTEGER size{};
        if (::GetFileType(file_.get()) == FILE_TYPE_DISK && ::GetFileSizeEx(file_.get(), &size)) {
            return static_cast<std::uint64_t>(size.QuadPart);
        }
        return std::nullopt;
#else
        struct stat st{};
        if (::fstat(file_.get(), &st) != 0) throw_os_error("stat", path_, last_os_error());
        if (!S_ISREG(st.st_mode)) return std::nullopt;
        return static_cast<std::uint64_t>(st.st_size);
#endif
    }

    /// Read up to @p n bytes into @p dst; fewer only at the end of the input.
    [[nodiscard]] std::size_t read(std::uint8_t* dst, std::size_t n) {
        constexpr std::size_t kMaxCall = std::size_t{1} << 30;  // Within every OS's per-call limit.
        std::size_t got = 0;
        while (got < n) {
            const std::size_t want = std::min(n - got, kMaxCall);
#ifdef _WIN32
            DWORD r = 0;
            if (!::ReadFile(file_.get(), dst + got, static_cast<DWORD>(want), &r, nullptr)) {
                const std::error_code ec = last_os_error();
                // The writer of a pipe closed its end: the end of the input.
                if (ec.value() == ERROR_BROKEN_PIPE || ec.value() == ERROR_HANDLE_EOF) break;
                throw_os_error("read", path_, ec);
            }
#else
            const ::ssize_t r = ::read(file_.get(), dst + got, want);
            if (r < 0) {
                if (errno == EINTR) continue;
                throw_os_error("read", path_, last_os_error());
            }
#endif
            if (r == 0) break;
            got += static_cast<std::size_t>(r);
        }
        return got;
    }

  private:
#ifdef _WIN32
    static UniqueHandle open_file(const std::filesystem::path& p) {
        // Others may read, write, rename or delete the file meanwhile, as
        // they could while a std::ifstream had it open. The handle is not
        // inherited by child processes.
        HANDLE raw = ::CreateFileW(p.c_str(), GENERIC_READ,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (raw == INVALID_HANDLE_VALUE) throw_os_error("open", p, last_os_error());
        return UniqueHandle{raw};
    }
#else
    static int open_file(const std::filesystem::path& p) {
        int fd = -1;
        do {
            fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC | O_NOCTTY);
        } while (fd < 0 && errno == EINTR);
        if (fd < 0) throw_os_error("open", p, last_os_error());
        return fd;
    }
#endif

    const std::filesystem::path& path_;  // The caller's: InputFile is only ever a local.
#ifdef _WIN32
    UniqueHandle file_;
#else
    UniqueFd file_;
#endif
};

/// Read the @p n bytes a regular file held when it was opened, and check
/// that nothing has been appended since.
void read_exactly(InputFile& f, std::uint8_t* dst, std::size_t n, const std::filesystem::path& p) {
    std::uint8_t probe   = 0;
    const bool   changed = f.read(dst, n) != n || f.read(&probe, 1) != 0;
    sodium_memzero(&probe, sizeof probe);
    if (changed) throw IOError{"file changed while it was read: " + p.string()};
}

/// Make room for @p n bytes in @p buf, but never past @p limit unless @p n
/// needs it. A growing vector frees its old block as it is, with the bytes
/// read so far still in it, so it is grown by hand here: copied into a
/// block twice the size, then the old block is wiped.
void reserve_wiped(Bytes& buf, std::size_t n, std::size_t limit) {
    if (n <= buf.capacity()) return;
    const std::size_t doubled = buf.capacity() <= limit / 2 ? 2 * buf.capacity() : limit;
    Bytes bigger;
    bigger.reserve(std::max(n, doubled));
    bigger.assign(buf.begin(), buf.end());
    sodium_memzero(buf.data(), buf.size());
    buf.swap(bigger);  // `bigger` now owns the old, wiped block and frees it.
}

/// Wipes a buffer of bytes read from a file when it goes out of scope,
/// unless it is kept: it may hold key material. It holds the buffer by
/// reference, so it wipes whatever the buffer holds by then.
template <class Buffer>
class WipeUnlessKept {
  public:
    explicit WipeUnlessKept(Buffer& buf) noexcept : buf_{buf} {}
    ~WipeUnlessKept() {
        if (!kept_) sodium_memzero(buf_.data(), buf_.size());
    }
    WipeUnlessKept(const WipeUnlessKept&)            = delete;
    WipeUnlessKept& operator=(const WipeUnlessKept&) = delete;

    void keep() noexcept { kept_ = true; }

  private:
    Buffer& buf_;
    bool    kept_ = false;
};

}  // namespace

Bytes read_all(const std::filesystem::path& p) {
    return read_all(p, kReadAllDefaultMaxBytes);
}

Bytes read_all(const std::filesystem::path& p, std::size_t max_bytes) {
    InputFile      f{p};
    Bytes          out;
    WipeUnlessKept wipe{out};
    if (const auto size = f.regular_file_size()) {
        // Regular file: refused on its size before anything is allocated,
        // then read with one allocation of exactly that size, so key
        // material is never copied by a reallocation.
        if (*size > max_bytes) throw_too_large(p, max_bytes);
        out.resize(static_cast<std::size_t>(*size));
        read_exactly(f, out.data(), out.size(), p);
        wipe.keep();
        return out;
    }

    // Pipe or device: there is no size up front. Read in chunks and stop as
    // soon as the input passes the limit, so at most max_bytes + 1 bytes are
    // ever held.
    constexpr std::size_t kChunk = 64 * 1024;
    const std::size_t     limit  = max_bytes < SIZE_MAX ? max_bytes + 1 : max_bytes;
    for (;;) {
        const std::size_t room = max_bytes - out.size();
        const std::size_t want = room < kChunk ? room + 1 : kChunk;
        const std::size_t old  = out.size();
        reserve_wiped(out, old + want, limit);
        out.resize(old + want);
        out.resize(old + f.read(out.data() + old, want));
        if (out.size() > max_bytes) throw_too_large(p, max_bytes);
        if (out.size() < old + want) {  // End of input.
            wipe.keep();
            return out;
        }
    }
}

std::size_t read_all_into(const std::filesystem::path& p, MutableBytesView dst) {
    InputFile      f{p};
    WipeUnlessKept wipe{dst};
    std::size_t    n = 0;
    if (const auto size = f.regular_file_size()) {
        if (*size > dst.size()) throw_too_large(p, dst.size());
        n = static_cast<std::size_t>(*size);
        read_exactly(f, dst.data(), n, p);
    } else {
        n = f.read(dst.data(), dst.size());
        std::uint8_t probe = 0;
        const bool   more  = n == dst.size() && f.read(&probe, 1) != 0;
        sodium_memzero(&probe, sizeof probe);
        if (more) throw_too_large(p, dst.size());
    }
    wipe.keep();
    return n;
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

#ifndef _WIN32
namespace {

/// fsync() the directory that holds @p target, so that a rename into it
/// survives a crash too (Review CLI-12 / XC-11); on Windows the rename is
/// written through instead. Best effort: the file is in place by now, and
/// a file system that cannot sync a directory is no reason to report a
/// failure.
void sync_parent_directory(const std::filesystem::path& target) noexcept {
    try {
        std::filesystem::path dir = target.parent_path();
        if (dir.empty()) dir = ".";
        int fd = -1;
        do {
            fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        } while (fd < 0 && errno == EINTR);
        if (fd < 0) return;
        const UniqueFd owned{fd};
        (void)::fsync(owned.get());
    } catch (...) {
        // Only parent_path() can throw (bad_alloc); the sync is skipped.
    }
}

}  // namespace
#endif

void check_replaceable_target(const std::filesystem::path& target) {
#ifdef _WIN32
    const std::wstring full = full_path_name(target);
    // Win32 turns a reserved name (CON, NUL, COM1, ...; once a directory is
    // in front, only NUL on Windows 11) into the device "\\.\NAME", whether
    // or not such a device exists. A path that names the device namespace
    // itself ("\\.\C:\dir\file", "\\.\pipe\name") is judged below by what
    // it opens.
    if (!in_device_namespace(target.native()) && full.starts_with(LR"(\\.\)")) {
        throw_unusable(target, "is a reserved device name");
    }
    // "file:stream" names a stream of "file", also in the device namespace
    // ("\\.\C:\dir\file:stream"): no rename replaces it, and staging would
    // create a stream there, which has the file's own ACL, not an owner-only
    // one.
    if (full.find(L':', full.find_last_of(L"\\/") + 1) != std::wstring::npos) {
        throw_unusable(target, "names an alternate data stream");
    }
    // Opened for its attributes only, which no sharing mode refuses; a link
    // is judged as itself, as the rename replaces it.
    HANDLE raw = ::CreateFileW(target.c_str(), FILE_READ_ATTRIBUTES,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                               OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                               nullptr);
    if (raw == INVALID_HANDLE_VALUE) {
        const std::error_code ec = last_os_error();
        // A new name; a missing directory fails when the file is staged.
        if (ec.value() == ERROR_FILE_NOT_FOUND || ec.value() == ERROR_PATH_NOT_FOUND) return;
        throw_os_error("inspect", target, ec);
    }
    const UniqueHandle file{raw};
    if (::GetFileType(file.get()) != FILE_TYPE_DISK) throw_unusable(target, "is a device");
    BY_HANDLE_FILE_INFORMATION info{};
    if (!::GetFileInformationByHandle(file.get(), &info)) throw_os_error("inspect", target, last_os_error());
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) throw_unusable(target, "is a directory");
#else
    struct stat st{};
    if (::stat(target.c_str(), &st) != 0) {  // Follows a symlink.
        // A new name or a link to nothing; a missing directory fails when
        // the file is staged.
        if (errno == ENOENT || errno == ENOTDIR) return;
        throw_os_error("inspect", target, last_os_error());
    }
    struct stat link{};
    const std::string verb = ::lstat(target.c_str(), &link) == 0 && S_ISLNK(link.st_mode) ? "links to " : "is ";
    if (!S_ISREG(st.st_mode)) {
        throw_unusable(target, verb + (S_ISDIR(st.st_mode)                        ? "a directory"
                                       : S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode) ? "a device"
                                       : S_ISFIFO(st.st_mode)                     ? "a FIFO"
                                       : S_ISSOCK(st.st_mode)                     ? "a socket"
                                                                                  : "something other than a regular file"));
    }
    // /dev/stdout and its kin resolve to the stream itself, which can be a
    // regular file: the rename would replace the name, not write to it.
    for (int fd = 0; fd <= 2; ++fd) {
        struct stat stream{};
        if (::fstat(fd, &stream) == 0 && stream.st_dev == st.st_dev && stream.st_ino == st.st_ino) {
            throw_unusable(target, verb + "the standard input, output or error of this process");
        }
    }
#endif
}

StagedFile::StagedFile(std::filesystem::path target, FileAccess access, BytesView data)
    : target_{std::move(target)}, tmp_{temp_sibling(target_)} {
    // Removes the file if anything below fails; the destructor takes over
    // once the constructor has finished.
    TempFileGuard guard{tmp_};
#ifdef _WIN32
    std::optional<OwnerOnlySecurity> security;
    if (access == FileAccess::OwnerOnly && !assume_dropped_permissions()) security.emplace();
    // CREATE_NEW fails on any existing name; FILE_FLAG_OPEN_REPARSE_POINT
    // keeps a link of that name from being followed.
    HANDLE raw = ::CreateFileW(tmp_.c_str(), GENERIC_WRITE, 0,
                               security ? security->attributes() : nullptr, CREATE_NEW,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (raw == INVALID_HANDLE_VALUE) throw_os_error("create", tmp_, last_os_error());
    UniqueHandle file{raw};  // A local: closed before guard removes the file.
    guard.arm();
    // The DACL is read back before a byte is written: FAT and exFAT keep
    // none, and a network share need not keep the one it was given.
    if (access == FileAccess::OwnerOnly && !handle_is_owner_only(file.get(), tmp_)) {
        throw_not_owner_only(target_);
    }
    posix_rename_ = has_posix_rename(file.get());

    for (std::size_t off = 0; off < data.size();) {
        const DWORD chunk =
            static_cast<DWORD>(std::min<std::size_t>(data.size() - off, DWORD{1} << 30));
        DWORD written = 0;
        if (!::WriteFile(file.get(), data.data() + off, chunk, &written, nullptr)) {
            throw_os_error("write", tmp_, last_os_error());
        }
        if (written == 0) throw IOError{"write '" + tmp_.string() + "' made no progress"};
        off += written;
    }
    if (!::FlushFileBuffers(file.get())) throw_os_error("flush", tmp_, last_os_error());
    if (!::CloseHandle(file.release())) throw_os_error("close", tmp_, last_os_error());
#else
    // An owner-only mode holds from creation, before any byte is written.
    // O_EXCL also refuses a symlink of that name, dangling or not.
    const mode_t mode =
        access == FileAccess::OwnerOnly && !assume_dropped_permissions() ? (S_IRUSR | S_IWUSR) : 0666;
    UniqueFd fd{::open(tmp_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, mode)};
    if (fd.get() < 0) throw_os_error("create", tmp_, last_os_error());
    guard.arm();
    if (access == FileAccess::OwnerOnly) {
        // Checked before a byte is written: a file system without Unix
        // permissions (a vfat, exFAT or CIFS mount) shows a fixed mode.
        // Only the group and other bits are checked, not the owner: a file
        // system that keeps the mode but lets other users act as the owner
        // (a macOS volume with ownership ignored, an NFS export that maps
        // every user to one account) passes, and they can read the file.
        struct stat st{};
        if (::fstat(fd.get(), &st) != 0) throw_os_error("inspect", tmp_, last_os_error());
        if ((st.st_mode & (S_IRWXG | S_IRWXO)) != 0) throw_not_owner_only(target_);
    }

    for (std::size_t off = 0; off < data.size();) {
        const ::ssize_t n = ::write(fd.get(), data.data() + off, data.size() - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            throw_os_error("write", tmp_, last_os_error());
        }
        if (n == 0) throw IOError{"write '" + tmp_.string() + "' made no progress"};
        off += static_cast<std::size_t>(n);
    }
    if (::fsync(fd.get()) != 0) throw_os_error("fsync", tmp_, last_os_error());
    if (::close(fd.release()) != 0) throw_os_error("close", tmp_, last_os_error());
#endif
    guard.disarm();
    staged_ = true;
}

StagedFile::~StagedFile() {
    release_target();
    if (staged_) {
        std::error_code ec;
        std::filesystem::remove(tmp_, ec);  // Best effort: the original error is reported.
    }
}

void StagedFile::release_target() noexcept {
#ifdef _WIN32
    if (held_target_ != nullptr) ::CloseHandle(std::exchange(held_target_, nullptr));
#endif
}

void StagedFile::prepare_commit() {
    if (!staged_) throw IOError{"nothing staged for '" + target_.string() + "'"};
    release_target();
    check_replaceable_target(target_);
#ifdef _WIN32
    // A rename with POSIX semantics replaces a target that others hold open,
    // as long as they all share delete. DELETE access is granted only then,
    // and while our handle is open a program can open the target only that
    // way too. The classic rename (FAT, exFAT, SMB shares) cannot replace a
    // file that is open at all, whatever the opener shares, so there the
    // target is held exclusively: the open fails while any program has the
    // file open for reading, writing or deleting, and no program can open it
    // so until commit() releases it just before the rename. A handle open
    // only for the file's attributes takes no part in sharing: it is not
    // detected here, and it still stops the classic rename.
    const DWORD share = posix_rename_ ? FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE : 0;
    HANDLE      raw   = ::CreateFileW(target_.c_str(), DELETE | FILE_READ_ATTRIBUTES, share, nullptr,
                                      OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (raw == INVALID_HANDLE_VALUE) {
        const std::error_code ec = last_os_error();
        if (ec.value() == ERROR_FILE_NOT_FOUND) return;  // A new name: nothing to hold.
        if (ec.value() == ERROR_SHARING_VIOLATION) {
            throw IOError{"'" + target_.string() +
                          (posix_rename_ ? "' is open in another program that does not let it be replaced"
                                         : "' is open in another program, and its file system cannot replace a "
                                           "file that is open") +
                          "; close it and try again"};
        }
        throw_os_error("open for replacing", target_, ec);
    }
    UniqueHandle held{raw};
    BY_HANDLE_FILE_INFORMATION info{};
    if (!::GetFileInformationByHandle(held.get(), &info)) throw_os_error("inspect", target_, last_os_error());
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_READONLY) != 0) {
        throw IOError{"'" + target_.string() + "' is read-only, so it cannot be replaced"};
    }
    held_target_ = held.release();
#else
    // rename() needs write and search permission on the directory, and in a
    // sticky one (such as /tmp) a target owned by us or a directory owned
    // by us.
    std::filesystem::path dir = target_.parent_path();
    if (dir.empty()) dir = ".";
    if (::access(dir.c_str(), W_OK | X_OK) != 0) throw_os_error("replace a file in", dir, last_os_error());
    struct stat dir_st{};
    if (::stat(dir.c_str(), &dir_st) != 0) throw_os_error("inspect", dir, last_os_error());
    if ((dir_st.st_mode & S_ISVTX) != 0) {
        struct stat target_st{};
        if (::lstat(target_.c_str(), &target_st) == 0) {
            const uid_t me = ::geteuid();
            if (target_st.st_uid != me && dir_st.st_uid != me) {
                throw IOError{"'" + target_.string() +
                              "' belongs to another user in a sticky directory, so it cannot be replaced"};
            }
        } else if (errno != ENOENT) {
            throw_os_error("inspect", target_, last_os_error());
        }
    }
#endif
}

void StagedFile::commit() {
    if (!staged_) throw IOError{"nothing staged for '" + target_.string() + "'"};
#ifdef _WIN32
    // A rename within the volume keeps the file's own DACL. With POSIX
    // semantics the target, if prepare_commit() holds it, stays held until
    // the rename is done.
    if (!posix_rename_ || !rename_with_posix_semantics(tmp_, target_)) {
        // The classic rename (MoveFileEx) refuses a target that anything
        // holds open, our handle included, so the target is released only
        // now, just before it.
        release_target();
        if (!::MoveFileExW(tmp_.c_str(), target_.c_str(),
                           MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            throw_os_error("replace", target_, last_os_error());
        }
    }
    release_target();
#else
    // rename() replaces the target atomically; a symlink there is
    // replaced, not followed.
    if (std::rename(tmp_.c_str(), target_.c_str()) != 0) {
        throw_os_error("rename", target_, last_os_error());
    }
#endif
    staged_ = false;
#ifndef _WIN32
    sync_parent_directory(target_);
#endif
}

void write_secret_file(const std::filesystem::path& p, BytesView data) {
    StagedFile file{p, FileAccess::OwnerOnly, data};
    file.commit();
}

bool is_owner_only(const std::filesystem::path& p) {
#ifdef _WIN32
    // The form OwnerOnlySecurity gives a file: a protected DACL whose only
    // entry allows the current user.
    PACL                 dacl = nullptr;
    PSECURITY_DESCRIPTOR sd   = nullptr;
    const DWORD rc = ::GetNamedSecurityInfoW(p.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr,
                                             nullptr, &dacl, nullptr, &sd);
    if (rc != ERROR_SUCCESS) {
        throw_os_error("inspect", p, std::error_code{static_cast<int>(rc), std::system_category()});
    }
    const std::unique_ptr<void, LocalFreer> owned_sd{sd};
    return is_owner_only_dacl(sd, dacl, p);
#else
    struct stat st{};
    if (::stat(p.c_str(), &st) != 0) throw_os_error("stat", p, last_os_error());
    return (st.st_mode & (S_IRWXG | S_IRWXO)) == 0;
#endif
}

#ifdef NOCTURNE_FILE_IO_TESTING
void testing::set_file_system_quirks(const testing::FileSystemQuirks& quirks) noexcept { g_quirks = quirks; }
#endif

void write_key_pair(const std::filesystem::path& pk_path, BytesView pk,
                    const std::filesystem::path& sk_path, BytesView sk) {
    // Both files are complete on disk before either target changes: a
    // failure up to here leaves an old pair as it was (Review CLI-7).
    StagedFile secret{sk_path, FileAccess::OwnerOnly, sk};
    StagedFile pub{pk_path, FileAccess::Default, pk};
    secret.commit();
    try {
        pub.commit();
    } catch (const IOError& e) {
        throw IOError{std::string{e.what()} + "; the secret key " + sk_path.string() +
                      " was already replaced and no longer matches it: generate the pair again"};
    }
}

}  // namespace nocturne
