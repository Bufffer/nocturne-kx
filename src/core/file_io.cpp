/// @file file_io.cpp
/// @brief Implementations for the @ref file_io.hpp helpers.

#include "file_io.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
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

namespace {

/// Who may open a file that StagedFile creates.
enum class Access {
    OwnerOnly,  ///< Mode 0600; on Windows a protected DACL for the current user alone.
    Default,    ///< 0666 minus the umask; on Windows the directory's inherited ACL.
};

/// A file written in full, flushed and closed next to its target, and only
/// then renamed over it by commit(), so the target is never seen
/// half-written (NKX-AUD-017). It is created exclusively (O_EXCL,
/// CREATE_NEW): never a file or symlink planted under its name. Removed
/// again unless committed.
class StagedFile {
  public:
    StagedFile(const std::filesystem::path& target, Access access, BytesView data)
        : target_{target}, tmp_{temp_sibling(target)} {
#ifdef _WIN32
        std::optional<OwnerOnlySecurity> security;
        if (access == Access::OwnerOnly) security.emplace();
        HANDLE raw = ::CreateFileW(tmp_.c_str(), GENERIC_WRITE, 0,
                                   security ? security->attributes() : nullptr, CREATE_NEW,
                                   FILE_ATTRIBUTE_NORMAL, nullptr);
        if (raw == INVALID_HANDLE_VALUE) throw_os_error("create", tmp_, last_os_error());
        UniqueHandle file{raw};  // A local: closed before guard_ removes the file.
        guard_.arm();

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
        const mode_t mode = access == Access::OwnerOnly ? (S_IRUSR | S_IWUSR) : 0666;
        UniqueFd     fd{::open(tmp_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, mode)};
        if (fd.get() < 0) throw_os_error("create", tmp_, last_os_error());
        guard_.arm();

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
    }

    StagedFile(const StagedFile&)            = delete;
    StagedFile& operator=(const StagedFile&) = delete;

    /// Replace the target with the staged file.
    void commit() {
#ifdef _WIN32
        // A rename within the volume keeps the file's own DACL.
        if (!::MoveFileExW(tmp_.c_str(), target_.c_str(),
                           MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            throw_os_error("replace", target_, last_os_error());
        }
#else
        // rename() replaces the target atomically; a symlink there is
        // replaced, not followed.
        if (std::rename(tmp_.c_str(), target_.c_str()) != 0) {
            throw_os_error("rename", target_, last_os_error());
        }
#endif
        guard_.disarm();
#ifndef _WIN32
        sync_parent_directory();
#endif
    }

  private:
#ifndef _WIN32
    /// fsync() the directory that holds the target, so that the rename
    /// survives a crash too (Review CLI-12 / XC-11); on Windows the rename
    /// is written through instead. Best effort: the file is in place by
    /// now, and a file system that cannot sync a directory is no reason to
    /// report a failure.
    void sync_parent_directory() const noexcept {
        try {
            std::filesystem::path dir = target_.parent_path();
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
#endif

    const std::filesystem::path& target_;  // The caller's: StagedFile is only ever a local.
    std::filesystem::path        tmp_;
    TempFileGuard                guard_{tmp_};  // After tmp_, which it refers to.
};

}  // namespace

void write_secret_file(const std::filesystem::path& p, BytesView data) {
    StagedFile file{p, Access::OwnerOnly, data};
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
    struct LocalFreer {
        void operator()(void* mem) const noexcept { ::LocalFree(mem); }
    };
    const std::unique_ptr<void, LocalFreer> owned_sd{sd};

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
#else
    struct stat st{};
    if (::stat(p.c_str(), &st) != 0) throw_os_error("stat", p, last_os_error());
    return (st.st_mode & (S_IRWXG | S_IRWXO)) == 0;
#endif
}

void write_key_pair(const std::filesystem::path& pk_path, BytesView pk,
                    const std::filesystem::path& sk_path, BytesView sk) {
    // Both files are complete on disk before either target changes: a
    // failure up to here leaves an old pair as it was (Review CLI-7).
    StagedFile secret{sk_path, Access::OwnerOnly, sk};
    StagedFile pub{pk_path, Access::Default, pk};
    secret.commit();
    try {
        pub.commit();
    } catch (const IOError& e) {
        throw IOError{std::string{e.what()} + "; the secret key " + sk_path.string() +
                      " was already replaced and no longer matches it: generate the pair again"};
    }
}

}  // namespace nocturne
