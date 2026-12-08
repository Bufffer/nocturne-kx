/// @file replay_db.cpp
/// @brief Implementations for the @ref replay_db.hpp encrypted counter
///        store.

#include "replay_db.hpp"

#include "../../core/file_io.hpp"
#include "../../core/side_channel.hpp"
#include "../../protocol/packet.hpp"  // write_u64_le / write_u32_le / read_u64_le / read_u32_le

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <limits>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>

// Platform headers after the project's: <windows.h> defines macros such as ERROR.
#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <windows.h>
#else
#  include <fcntl.h>
#  include <sys/file.h>
#  include <unistd.h>
#endif

namespace nocturne {
namespace {

/// Metadata lines use the "key:value" layout of the counter lines. Their
/// keys start with '#', which no counter key can: make_scope_key() always
/// starts with "rx=", and stores from before scoped keys used hex keys.
constexpr char             kMetaPrefix       = '#';
/// The one metadata line this version writes and understands.
constexpr std::string_view kCounterBoundLine = "#counter-bound:1";

/// Every counter key starts with this, so no counter line can ever be read
/// as metadata.
constexpr std::string_view kScopeKeyPrefix = "rx=";
static_assert(kScopeKeyPrefix.front() != kMetaPrefix);

/// Characters a scope key must not contain: each could end a store line.
constexpr std::string_view kLineBreakers{"\r\n\0", 3};

/// The external counter file: one little-endian u64, nothing else.
constexpr std::size_t kCounterBytes = 8;

/// Decimal digits of @p v, as operator<< writes it.
[[nodiscard]] constexpr std::size_t decimal_digits(std::uint64_t v) noexcept {
    std::size_t n = 1;
    for (; v >= 10; v /= 10) {
        ++n;
    }
    return n;
}

/// How often the constructor retries a lock that another holder keeps.
constexpr std::chrono::milliseconds kLockPoll{5};

/// The error the last failed OS call reported. Call it straight after the
/// failing call, before anything else can overwrite errno / GetLastError().
std::error_code last_os_error() noexcept {
#if defined(_WIN32)
    return {static_cast<int>(::GetLastError()), std::system_category()};
#else
    return {errno, std::generic_category()};
#endif
}

[[noreturn]] void throw_io(std::string_view what, const std::filesystem::path& p, std::error_code ec) {
    throw IOError{std::string{what} + " " + p.string() + ": " + ec.message()};
}

/// Owns an open OS file: a Win32 HANDLE or a POSIX descriptor.
class OsFile {
  public:
#if defined(_WIN32)
    using native_type = HANDLE;
#else
    using native_type = int;
#endif

    OsFile() noexcept = default;
    explicit OsFile(native_type f) noexcept : f_{f} {}
    ~OsFile() { static_cast<void>(close()); }

    OsFile(OsFile&& other) noexcept : f_{std::exchange(other.f_, invalid())} {}
    OsFile& operator=(OsFile&& other) noexcept {
        if (this != &other) {
            static_cast<void>(close());
            f_ = std::exchange(other.f_, invalid());
        }
        return *this;
    }
    OsFile(const OsFile&)            = delete;
    OsFile& operator=(const OsFile&) = delete;

    [[nodiscard]] bool        is_open() const noexcept { return f_ != invalid(); }
    [[nodiscard]] native_type get() const noexcept { return f_; }

    /// Close the file now. @return false if the OS reported an error, such
    /// as a deferred write error (NFS, a full quota).
    bool close() noexcept {
        if (!is_open()) {
            return true;
        }
        const native_type f = std::exchange(f_, invalid());
#if defined(_WIN32)
        return ::CloseHandle(f) != 0;
#else
        return ::close(f) == 0;
#endif
    }

  private:
    [[nodiscard]] static native_type invalid() noexcept {
#if defined(_WIN32)
        return INVALID_HANDLE_VALUE;
#else
        return -1;
#endif
    }

    native_type f_{invalid()};
};

/// @p target plus ".tmp-" and 16 random hex digits: a sibling, so a rename
/// never crosses file systems, under a name no other writer uses.
std::filesystem::path temp_sibling_of(const std::filesystem::path& target) {
    std::array<std::uint8_t, 8> rnd{};
    randombytes_buf(rnd.data(), rnd.size());
    static constexpr std::string_view kHex = "0123456789abcdef";
    std::string suffix = ".tmp-";
    for (const std::uint8_t b : rnd) {
        suffix += kHex[b >> 4];
        suffix += kHex[b & 0x0F];
    }
    std::filesystem::path tmp = target;
    tmp += suffix;
    return tmp;
}

/// A new file next to a target, under a random name of its own, that is
/// filled, flushed to stable storage and then moved over the target. Every
/// writer gets its own file: the old fixed "<db>.tmp" was shared by all
/// writers, who then wrote into and renamed each other's file. Until it is
/// moved, the destructor deletes it, so a failure leaves nothing behind and
/// a crash at most a stray "<target>.tmp-<hex>".
class TempSibling {
  public:
    /// Creates the file with exclusive-create semantics, so it is never a
    /// file or a symlink that someone planted under that name.
    /// @throws IOError
    explicit TempSibling(const std::filesystem::path& target) : path_{temp_sibling_of(target)} {
#if defined(_WIN32)
        const HANDLE h = ::CreateFileW(path_.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                       FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            throw_io("cannot create", path_, last_os_error());
        }
        file_ = OsFile{h};
#else
        // Mode 0666 as std::ofstream used: the umask applies.
        const int fd = ::open(path_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0666);
        if (fd < 0) {
            throw_io("cannot create", path_, last_os_error());
        }
        file_ = OsFile{fd};
#endif
    }

    TempSibling(const TempSibling&)            = delete;
    TempSibling& operator=(const TempSibling&) = delete;

    ~TempSibling() {
        if (moved_) {
            return;
        }
        static_cast<void>(file_.close());  // Windows cannot delete a file that is still open.
        std::error_code ec;
        std::filesystem::remove(path_, ec);  // Best effort: the original error is reported.
    }

    /// Write all of @p data, flush it to stable storage and close the file.
    /// @throws IOError
    void write_durably(BytesView data) {
        for (std::size_t off = 0; off < data.size();) {
#if defined(_WIN32)
            const DWORD chunk =
                static_cast<DWORD>(std::min<std::size_t>(data.size() - off, DWORD{1} << 30));
            DWORD written = 0;
            if (!::WriteFile(file_.get(), data.data() + off, chunk, &written, nullptr)) {
                throw_io("cannot write", path_, last_os_error());
            }
            const std::size_t n = written;
#else
            const ::ssize_t rc = ::write(file_.get(), data.data() + off, data.size() - off);
            if (rc < 0 && errno == EINTR) {
                continue;
            }
            if (rc < 0) {
                throw_io("cannot write", path_, last_os_error());
            }
            const auto n = static_cast<std::size_t>(rc);
#endif
            if (n == 0) {
                throw IOError{"cannot write " + path_.string() + ": no progress"};
            }
            off += n;
        }
#if defined(_WIN32)
        if (!::FlushFileBuffers(file_.get())) {
            throw_io("cannot flush", path_, last_os_error());
        }
#else
        if (::fsync(file_.get()) != 0) {
            throw_io("cannot flush", path_, last_os_error());
        }
#endif
        if (!file_.close()) {
            throw_io("cannot close", path_, last_os_error());
        }
    }

    /// Atomically replace @p target, which may or may not exist. There is
    /// no fallback that deletes @p target first: rename(2) and
    /// MOVEFILE_REPLACE_EXISTING already replace it in one step, and the old
    /// remove-then-rename fallback deleted the live store whenever the first
    /// rename failed, leaving none at all when the second one failed too.
    /// @pre write_durably() succeeded.
    /// @throws IOError; @p target is then unchanged.
    void replace(const std::filesystem::path& target) {
#if defined(_WIN32)
        // WRITE_THROUGH: returns only once the rename is on disk.
        if (!::MoveFileExW(path_.c_str(), target.c_str(),
                           MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            throw_io("cannot replace", target, last_os_error());
        }
#else
        if (std::rename(path_.c_str(), target.c_str()) != 0) {
            throw_io("cannot replace", target, last_os_error());
        }
#endif
        moved_ = true;
    }

    /// Move the file to @p target only if nothing exists there, in one
    /// atomic step: of several racing creators exactly one succeeds.
    /// @pre write_durably() succeeded.
    /// @return false if @p target already exists; the file is then deleted.
    /// @throws IOError on any other failure.
    [[nodiscard]] bool publish_new(const std::filesystem::path& target) {
#if defined(_WIN32)
        // Without MOVEFILE_REPLACE_EXISTING the move fails if target exists.
        if (!::MoveFileExW(path_.c_str(), target.c_str(), MOVEFILE_WRITE_THROUGH)) {
            const std::error_code ec = last_os_error();
            if (ec.value() == ERROR_ALREADY_EXISTS || ec.value() == ERROR_FILE_EXISTS) {
                return false;
            }
            throw_io("cannot create", target, ec);
        }
        moved_ = true;
        return true;
#else
        // link() fails with EEXIST if anything, even a dangling symlink, is
        // at target already.
        if (::link(path_.c_str(), target.c_str()) == 0) {
            // The store has its own name now. If this fails, the destructor
            // deletes the second name.
            moved_ = ::unlink(path_.c_str()) == 0;
            return true;
        }
        const int err = errno;
        if (err == EEXIST) {
            return false;
        }
        if (!hard_links_unsupported(err)) {
            throw_io("cannot create", target, {err, std::generic_category()});
        }
        // FAT, exFAT and some network shares have no hard links. There only
        // the lock file keeps the check and the rename exclusive, among
        // ReplayDB users.
        std::error_code                   ec;
        const std::filesystem::file_status st = std::filesystem::symlink_status(target, ec);
        if (st.type() == std::filesystem::file_type::none) {
            throw_io("cannot inspect", target, ec);
        }
        if (st.type() != std::filesystem::file_type::not_found) {
            return false;
        }
        if (std::rename(path_.c_str(), target.c_str()) != 0) {
            throw_io("cannot create", target, last_os_error());
        }
        moved_ = true;
        return true;
#endif
    }

  private:
#if !defined(_WIN32)
    /// True when link(2) failed because the file system has no hard links.
    [[nodiscard]] static bool hard_links_unsupported(int err) noexcept {
        if (err == EPERM || err == EOPNOTSUPP || err == ENOSYS) {
            return true;
        }
#  if defined(ENOTSUP) && ENOTSUP != EOPNOTSUPP
        if (err == ENOTSUP) {
            return true;
        }
#  endif
        return false;
    }
#endif

    std::filesystem::path path_;
    OsFile                file_;
    bool                  moved_{false};
};

/// Make a rename into the directory of @p file durable. On POSIX that takes
/// an fsync of the directory; on Windows MOVEFILE_WRITE_THROUGH already did
/// it. Without it a power cut could undo the store's rename after the
/// external counter was raised, and the store would then be refused as a
/// rollback.
/// @throws IOError
void sync_parent_directory([[maybe_unused]] const std::filesystem::path& file) {
#if !defined(_WIN32)
    std::filesystem::path dir = file.parent_path();
    if (dir.empty()) {
        dir = ".";
    }
    const OsFile d{::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
    if (!d.is_open()) {
        throw_io("cannot open the directory of", file, last_os_error());
    }
    // EINVAL: this file system cannot sync a directory at all.
    if (::fsync(d.get()) != 0 && errno != EINVAL) {
        throw_io("cannot sync the directory of", file, last_os_error());
    }
#endif
}

/// Read the key file at @p path straight into @p key: exactly key.size()
/// bytes, with plain OS reads and no buffer of their own, so no other copy
/// of the key is left in memory. read_all() left two, both freed unwiped:
/// its vector and the std::ifstream buffer. Never more than key.size() + 1
/// bytes are read, whatever the file is (a pipe, /dev/zero).
/// @throws std::runtime_error unless the file holds exactly key.size()
///         bytes; IOError if it cannot be read. @p key may then hold part
///         of the key: the caller wipes it.
void read_key_file(const std::filesystem::path& path, std::span<std::uint8_t> key) {
#if defined(_WIN32)
    // The sharing a CRT fopen() grants, as std::ifstream did before.
    const HANDLE h = ::CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        throw_io("cannot open", path, last_os_error());
    }
    const OsFile file{h};
    const auto   read_some = [&](std::uint8_t* dst, std::size_t n) -> std::size_t {
        DWORD got = 0;
        if (!::ReadFile(file.get(), dst, static_cast<DWORD>(n), &got, nullptr)) {
            throw_io("cannot read", path, last_os_error());
        }
        return got;
    };
#else
    const OsFile file{::open(path.c_str(), O_RDONLY | O_CLOEXEC)};
    if (!file.is_open()) {
        throw_io("cannot open", path, last_os_error());
    }
    const auto read_some = [&](std::uint8_t* dst, std::size_t n) -> std::size_t {
        for (;;) {
            const ::ssize_t got = ::read(file.get(), dst, n);
            if (got >= 0) {
                return static_cast<std::size_t>(got);
            }
            if (errno != EINTR) {
                throw_io("cannot read", path, last_os_error());
            }
        }
    };
#endif
    std::size_t have = 0;
    while (have < key.size()) {
        const std::size_t got = read_some(key.data() + have, key.size() - have);
        if (got == 0) {
            break;
        }
        have += got;
    }
    std::uint8_t      probe = 0;  // One byte past the key: there must be none.
    const std::size_t extra = have == key.size() ? read_some(&probe, 1) : 0;
    side_channel::secure_zero_memory(&probe, sizeof(probe));
    if (have != key.size() || extra != 0) {
        throw std::runtime_error{"mac key size mismatch"};
    }
}

}  // namespace

class ReplayDB::ProcessLock {
  public:
    /// @throws std::runtime_error if another holder keeps the lock for
    ///         longer than kLockWait; IOError on any other failure.
    explicit ProcessLock(const std::filesystem::path& db);
    ~ProcessLock();
    ProcessLock(const ProcessLock&)            = delete;
    ProcessLock& operator=(const ProcessLock&) = delete;

  private:
    OsFile file_;
};

ReplayDB::ProcessLock::ProcessLock(const std::filesystem::path& db) {
    const std::filesystem::path lock     = lock_file_path(db);
    const auto                  deadline = std::chrono::steady_clock::now() + kLockWait;
    // Sleeps before the next attempt, or gives up once the wait is over.
    const auto wait_or_give_up = [&] {
        if (std::chrono::steady_clock::now() >= deadline) {
            throw std::runtime_error{"replay db is in use by another process: " + db.string() +
                                     " (" + lock.string() + " stayed locked for " +
                                     std::to_string(kLockWait.count()) + " s)"};
        }
        std::this_thread::sleep_for(kLockPoll);
    };
#if defined(_WIN32)
    for (;;) {
        // GENERIC_READ is all LockFileEx needs. No FILE_SHARE_DELETE: nobody
        // can delete or rename the lock file while it is open.
        // OPEN_REPARSE_POINT: never create or lock what a planted link names.
        const HANDLE h = ::CreateFileW(lock.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                       nullptr, OPEN_ALWAYS,
                                       FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            file_ = OsFile{h};
            break;
        }
        const std::error_code ec = last_os_error();
        // A scanner or a backup tool may hold the file open, unshared, for a moment.
        if (ec.value() != ERROR_SHARING_VIOLATION) {
            throw_io("cannot open replay db lock file", lock, ec);
        }
        wait_or_give_up();
    }
    // A lock belongs to its handle: a second handle, even in this process, waits.
    for (;;) {
        OVERLAPPED first_byte{};
        if (::LockFileEx(file_.get(), LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0,
                         &first_byte)) {
            break;
        }
        const std::error_code ec = last_os_error();
        if (ec.value() != ERROR_LOCK_VIOLATION) {
            throw_io("cannot lock replay db lock file", lock, ec);
        }
        wait_or_give_up();
    }
#else
    // Mode 0666 like the store: whoever may use the store may lock it.
    // O_NOFOLLOW: never create or lock what a planted symlink names.
    int fd = ::open(lock.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0666);
    if (fd < 0 && errno == EACCES) {
        // Created by another user: flock() needs read access only.
        fd = ::open(lock.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    }
    if (fd < 0) {
        throw_io("cannot open replay db lock file", lock, last_os_error());
    }
    file_ = OsFile{fd};
    // flock() locks belong to the open file description, so a second
    // ReplayDB object in this process waits exactly like another process.
    for (;;) {
        if (::flock(fd, LOCK_EX | LOCK_NB) == 0) {
            break;
        }
        const int err = errno;
        if (err == EINTR) {
            continue;
        }
        if (err != EWOULDBLOCK) {
            throw_io("cannot lock replay db lock file", lock, {err, std::generic_category()});
        }
        wait_or_give_up();
    }
#endif
}

ReplayDB::ProcessLock::~ProcessLock() {
    // Closing the file releases the lock too, but not necessarily at once
    // on Windows, nor for a forked child that shares the descriptor.
#if defined(_WIN32)
    OVERLAPPED first_byte{};
    ::UnlockFileEx(file_.get(), 0, 1, 0, &first_byte);
#else
    ::flock(file_.get(), LOCK_UN);
#endif
}

std::filesystem::path ReplayDB::lock_file_path(const std::filesystem::path& db) {
    std::filesystem::path lock = db;
    lock += ".lock";
    return lock;
}

std::string ReplayDB::make_scope_key(const std::string&                rx_hex,
                                     const std::optional<std::string>& sender_pk_hex,
                                     const std::optional<std::string>& session_id) {
    std::string key;
    key.reserve(rx_hex.size()
                + (sender_pk_hex ? sender_pk_hex->size() : 1)
                + (session_id    ? session_id->size()    : 1) + 16);
    key += kScopeKeyPrefix;
    key += rx_hex;
    key += "&snd=";
    key += sender_pk_hex ? std::string_view{*sender_pk_hex} : std::string_view{"-"};
    key += "&sid=";
    key += session_id ? std::string_view{*session_id} : std::string_view{"-"};
    // The store is one "key:counter" line per scope, read back by splitting
    // on '\n'. A line break in a caller's string injected lines: a '#' line
    // made every later open fail ("unsupported metadata"), "#counter-bound:1"
    // bound the store, and a counter line for another scope could reset
    // that scope's counter. The in-tree callers hex-encode every part.
    if (key.find_first_of(kLineBreakers) != std::string::npos) {
        throw std::invalid_argument{"replay db scope key must not contain CR, LF or NUL"};
    }
    return key;
}

ReplayDB::ReplayDB(std::filesystem::path                       p,
                   const std::optional<std::filesystem::path>& keyfile,
                   const std::optional<std::filesystem::path>& tpm_counter_path,
                   ReplayDbOpen                                mode)
    : path_{std::move(p)}, tpm_counter_path_{tpm_counter_path}
{
    check_sodium();
    try {
        std::filesystem::create_directories(path_.parent_path());
    } catch (...) {
        // Directory creation is best-effort; the subsequent persist will
        // surface a real I/O failure with a useful message.
    }

    if (keyfile) {
        // A named key file that is missing is an error. Falling back to a
        // transient key would create or "validate" a store that can never be
        // opened again.
        if (!std::filesystem::exists(*keyfile)) {
            throw std::runtime_error{"replay db MAC key file not found: " + keyfile->string()};
        }
        // Straight into mac_key_, which wipes itself on every exit, also
        // when this constructor throws.
        read_key_file(*keyfile, std::span{mac_key_.data(), mac_key_.size()});
    } else {
        // Transient key; NOT SECURE for production — every run yields a
        // fresh key, so the on-disk DB cannot be validated across
        // restarts. Use a real keyfile in deployment.
        crypto_generichash_keygen(mac_key_.data());
    }

    // Derive metadata-encryption key from MAC key.
    static constexpr char kEncInfo[] = "replaydb-enc";
    if (crypto_generichash(enc_key_.data(), enc_key_.size(),
                           mac_key_.data(), mac_key_.size(),
                           reinterpret_cast<const std::uint8_t*>(kEncInfo),
                           sizeof(kEncInfo) - 1) != 0) {
        throw std::runtime_error{"enc key derivation failed"};
    }

    // Before the store is read, until this object is gone: no other holder
    // can write it meanwhile, so what load() reads stays true. Nothing kept
    // two processes (or two objects) apart before: both accepted the same
    // packet, and each write discarded the other's updates.
    lock_ = std::make_unique<ProcessLock>(path_);
    load(mode);
}

std::optional<std::uint64_t> ReplayDB::read_external_counter() const {
    if (!tpm_counter_path_ || !std::filesystem::exists(*tpm_counter_path_)) return std::nullopt;
    // Capped: a longer file is refused unread, and a pipe or a device
    // (/dev/zero) after kCounterBytes + 1 bytes instead of being read until
    // memory runs out.
    const auto cbuf = read_all(*tpm_counter_path_, kCounterBytes);
    if (cbuf.size() != kCounterBytes) {
        // A truncated counter would silently switch the rollback check off.
        throw std::runtime_error{"external monotonic counter is corrupted"};
    }
    return read_u64_le(cbuf.data());
}

void ReplayDB::write_external_counter(std::uint64_t value) const {
    // A monotonic counter never goes back. Two writers that interleaved used
    // to lower it, and an older copy of their store then passed the rollback
    // check again. A higher value was written by someone else: a second
    // store sharing this counter file, or a hand edit.
    if (const auto current = read_external_counter(); current && *current > value) {
        audit_log::security("ReplayDB", "counter",
                            "Refused to lower the external monotonic counter");
        throw std::runtime_error{"refusing to lower the external monotonic counter from " +
                                 std::to_string(*current) + " to " + std::to_string(value)};
    }
    Bytes cbuf;
    cbuf.reserve(kCounterBytes);
    write_u64_le(cbuf, value);
    try {
        TempSibling tmp{*tpm_counter_path_};
        tmp.write_durably(cbuf);
        tmp.replace(*tpm_counter_path_);
        sync_parent_directory(*tpm_counter_path_);
    } catch (const IOError& e) {
        audit_log::security("ReplayDB", "counter",
                            "Failed to write external monotonic counter");
        throw IOError{std::string{"external monotonic counter update failed: "} + e.what()};
    }
}

void ReplayDB::refuse_missing_counter(std::string_view refused) const {
    audit_log::security("ReplayDB", "rollback", "External monotonic counter file missing");
    throw std::runtime_error{"replay db: external monotonic counter file is missing: " +
                             tpm_counter_path_->string() + "; refusing to " + std::string{refused} +
                             " without it"};
}

// Out of line, where ProcessLock is complete. The keys wipe themselves.
ReplayDB::~ReplayDB() = default;

void ReplayDB::load(ReplayDbOpen mode) {
    std::lock_guard<std::mutex> lk{mu_};
    m_.clear();

    if (mode == ReplayDbOpen::CreateNew) {
        create_unlocked();
        return;
    }

    if (!std::filesystem::exists(path_)) {
        // Never restart from empty state implicitly (NKX-AUD-004).
        throw std::runtime_error{"replay db not found: refusing to start with empty replay state "
                                 "(deleted, moved, or never initialised)"};
    }

    // Capped like every write (seal_unlocked): a bigger file, or an endless
    // device, is refused before it is read.
    const auto raw = read_all(path_, kMaxFileBytes);
    if (raw.size() < 16) throw std::runtime_error{"db too small or corrupted"};
    const std::uint8_t* p = raw.data();
    const std::uint64_t file_version = read_u64_le(p);
    p += 8;
    const bool is_encrypted = (file_version & (1ULL << 63)) != 0;

    const auto tpm_v = read_external_counter();
    if (tpm_counter_path_ && !tpm_v) {
        // Bound or not: without its file the version check below would be
        // skipped, and the next write used to re-create the counter at this
        // store's own version, so a restored older copy (and every packet it
        // had not seen yet) was accepted for good. Only CreateNew creates a
        // counter file.
        refuse_missing_counter("open the store");
    }
    if (tpm_v) {
        const std::uint64_t fv_plain = file_version & ~(1ULL << 63);
        if (fv_plain < *tpm_v) {
            audit_log::security("ReplayDB", "rollback",
                                "External monotonic counter indicates rollback");
            throw std::runtime_error{"replaydb rollback detected by external counter"};
        }
    }

    std::string json_s;
    if (!is_encrypted) {
        // Legacy: [8B version][4B json_len][json][mac]
        constexpr std::size_t kHeaderLen = 8 + 4;
        const std::size_t     json_len   = read_u32_le(p);
        p += 4;
        // Written so that nothing can wrap (NKX-AUD-033). The old form summed
        // 8 + 4 + json_len + MAC in 32-bit unsigned arithmetic, so a json_len
        // near 2^32 passed the check and the MAC read ran gigabytes past raw.
        if (raw.size() < kHeaderLen + crypto_generichash_BYTES ||
            json_len > raw.size() - kHeaderLen - crypto_generichash_BYTES) {
            throw std::runtime_error{"db truncated"};
        }
        const std::uint8_t* json_ptr = p;
        p += json_len;
        const std::uint8_t* mac_ptr = p;

        std::array<std::uint8_t, crypto_generichash_BYTES> mac{};
        if (crypto_generichash(mac.data(), mac.size(),
                               raw.data(), kHeaderLen + json_len,
                               mac_key_.data(), mac_key_.size()) != 0) {
            throw std::runtime_error{"mac calc failed"};
        }
        if (!side_channel::constant_time_compare(mac.data(), mac_ptr, mac.size())) {
            throw std::runtime_error{"replaydb MAC mismatch"};
        }
        json_s.assign(reinterpret_cast<const char*>(json_ptr), json_len);
    } else {
        // Encrypted: [8B version (MSB=1)][24B nonce][4B ct_len][ct]
        std::array<std::uint8_t, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES> npub{};
        constexpr std::size_t kHeaderLen = 8 + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES + 4;
        if (raw.size() < kHeaderLen) throw std::runtime_error{"db truncated"};
        std::memcpy(npub.data(), p, npub.size());
        p += npub.size();
        const std::size_t ct_len = read_u32_le(p);
        p += 4;
        // Same wrap-free form: kHeaderLen + ct_len can wrap where size_t is 32-bit.
        if (ct_len > raw.size() - kHeaderLen) {
            throw std::runtime_error{"db truncated"};
        }
        if (ct_len < crypto_aead_xchacha20poly1305_ietf_ABYTES) {
            throw std::runtime_error{"db ciphertext too short"};
        }
        const std::uint8_t* ct_ptr     = p;
        const std::uint64_t ver_plain  = file_version & ~(1ULL << 63);

        std::vector<std::uint8_t> pt(ct_len - crypto_aead_xchacha20poly1305_ietf_ABYTES);
        unsigned long long        pt_len = 0;
        if (crypto_aead_xchacha20poly1305_ietf_decrypt(
                pt.data(), &pt_len, nullptr,
                ct_ptr, ct_len,
                reinterpret_cast<const unsigned char*>(&ver_plain), sizeof(ver_plain),
                npub.data(), enc_key_.data()) != 0) {
            throw std::runtime_error{"db decrypt failed"};
        }
        pt.resize(static_cast<std::size_t>(pt_len));
        json_s.assign(reinterpret_cast<const char*>(pt.data()), pt.size());
    }

    bool stored_bound = false;
    std::istringstream iss{json_s};
    std::string        line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.front() == kMetaPrefix) {
            // Metadata is authenticated like the counters and is never
            // skipped, with a value or without one (a line without ':' used
            // to be dropped before this check): a flag this version does not
            // know may carry a requirement it would otherwise silently drop.
            if (line != kCounterBoundLine) {
                const std::string_view name = std::string_view{line}.substr(0, line.find(':'));
                throw std::runtime_error{"replay db carries unsupported metadata: " + std::string{name}};
            }
            stored_bound = true;
            continue;
        }
        // Composite keys may contain ':' (rx=tx:hex&snd=-&sid=-), so
        // split on the LAST colon — the counter is always trailing.
        const auto pos = line.rfind(':');
        if (pos == std::string::npos) continue;
        const std::string k       = line.substr(0, pos);
        const std::string val_str = line.substr(pos + 1);
        if (val_str.empty()) continue;
        try {
            const std::uint64_t v = std::stoull(val_str);
            m_[k] = v;
        } catch (const std::exception&) {
            // Skip malformed entries silently — operator should run
            // audit-verify if they want to know about it.
        }
    }

    // A counter-bound store without a counter path would open with rollback
    // detection silently switched off. (A configured counter whose file is
    // missing was refused above.)
    if (stored_bound && !tpm_counter_path_) {
        audit_log::security("ReplayDB", "rollback",
                            "Counter-bound replay DB opened without its external counter");
        throw std::runtime_error{
            "replay db is bound to an external monotonic counter: refusing to open it without one"};
    }
    counter_bound_ = stored_bound || tpm_counter_path_.has_value();

    // Keep the plain counter: the MSB is only the on-disk "encrypted"
    // marker. Storing it here made the next persist() authenticate the
    // wrong version, so the file became undecryptable on the open after.
    version_ = file_version & ~(1ULL << 63);
}

void ReplayDB::create_unlocked() {
    static constexpr const char* kExists = "replay db already exists: refusing to overwrite it";
    // Every ReplayDB creator holds the lock here, so this check holds for
    // all of them; the no-replace publish below keeps creation exclusive
    // against anyone else. A separate exists() followed by a plain write
    // let two concurrent creators both succeed, the second silently
    // replacing the first one's store.
    if (std::filesystem::exists(std::filesystem::symlink_status(path_))) {
        throw std::runtime_error{kExists};
    }
    const auto ctr = read_external_counter();
    if (ctr && *ctr > 0) {
        audit_log::security("ReplayDB", "rollback",
                            "Replay DB missing while the external counter shows earlier history");
        throw std::runtime_error{"replaydb rollback detected by external counter: the db was deleted"};
    }
    version_       = 0;
    counter_bound_ = tpm_counter_path_.has_value();
    // The complete store is on stable storage before it appears under its
    // name. Claiming the name first (O_EXCL) and filling it last left an
    // empty file there whenever the process died in between, and that file
    // then blocked both opening and re-initialising.
    TempSibling tmp{path_};
    tmp.write_durably(seal_unlocked(1));
    if (tpm_counter_path_ && !ctr) {
        // The only place a counter file is created. A bound store must
        // never exist without it, so it comes first, at the version already
        // on disk (none yet), never ahead of the store.
        write_external_counter(0);
    }
    if (!tmp.publish_new(path_)) {
        throw std::runtime_error{kExists};
    }
    version_ = 1;
    sync_parent_directory(path_);
    if (tpm_counter_path_) {
        write_external_counter(version_);
    }
}

Bytes ReplayDB::seal_unlocked(std::uint64_t version) const {
    // load() refuses a store larger than kMaxFileBytes, so writing one would
    // lock the store out. Sized up front, before anything is built.
    std::size_t file_bytes = 8 + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES + 4 +
                             crypto_aead_xchacha20poly1305_ietf_ABYTES;
    if (counter_bound_) file_bytes += kCounterBoundLine.size() + 1;
    for (const auto& [key, counter] : m_) file_bytes += key.size() + 1 + decimal_digits(counter) + 1;
    if (file_bytes > kMaxFileBytes) {
        throw std::runtime_error{"replay db would exceed its " + std::to_string(kMaxFileBytes) +
                                 "-byte limit"};
    }

    std::ostringstream oss;
    if (counter_bound_) oss << kCounterBoundLine << '\n';
    for (const auto& [key, counter] : m_) oss << key << ':' << counter << '\n';
    const std::string js = oss.str();

    std::array<std::uint8_t, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES> npub{};
    randombytes_buf(npub.data(), npub.size());

    std::vector<std::uint8_t> ct(js.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES);
    unsigned long long         ct_len = 0;
    const std::uint64_t        v_enc  = version | (1ULL << 63);
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(
            ct.data(), &ct_len,
            reinterpret_cast<const unsigned char*>(js.data()), js.size(),
            reinterpret_cast<const unsigned char*>(&version), sizeof(version),
            nullptr,
            npub.data(), enc_key_.data()) != 0) {
        throw std::runtime_error{"db encrypt failed"};
    }
    ct.resize(static_cast<std::size_t>(ct_len));

    Bytes buf;
    buf.reserve(8 + npub.size() + 4 + ct.size());
    write_u64_le(buf, v_enc);
    buf.insert(buf.end(), npub.begin(), npub.end());
    write_u32_le(buf, static_cast<std::uint32_t>(ct.size()));
    buf.insert(buf.end(), ct.begin(), ct.end());
    return buf;
}

void ReplayDB::persist_unlocked() {
    // version_ moves only once the new file is in place, so it always names
    // what is on disk.
    const std::uint64_t v   = version_ + 1;
    const auto          ctr = read_external_counter();
    if (tpm_counter_path_ && !ctr) {
        // Deleted while the store was open: never re-created behind the
        // operator's back (see load()).
        refuse_missing_counter("write the store");
    }
    if (ctr && *ctr > version_) {
        // While this object holds the lock only it writes the counter, and
        // never past the store, so someone else raised it: a second store
        // sharing the counter file, or a hand edit. This store fails its
        // rollback check from now on anyway, and the counter is never
        // lowered: refuse before the store changes.
        audit_log::security("ReplayDB", "counter",
                            "External monotonic counter is ahead of the open replay DB");
        throw std::runtime_error{"external monotonic counter (" + std::to_string(*ctr) +
                                 ") is ahead of the replay db (" + std::to_string(version_) +
                                 "): is the counter file shared with another store?"};
    }
    const Bytes sealed = seal_unlocked(v);
    {
        TempSibling tmp{path_};
        tmp.write_durably(sealed);
        tmp.replace(path_);
    }
    version_ = v;  // In place, durable or not: version v is never written twice.
    sync_parent_directory(path_);

    // The DB is committed first: a counter left behind the DB still opens,
    // whereas a counter ahead of it would lock the store out. A failed
    // counter update is an error, not a warning. It used to be swallowed,
    // which silently disabled rollback detection from then on.
    if (tpm_counter_path_) {
        write_external_counter(v);
    }
}

void ReplayDB::persist() {
    std::lock_guard<std::mutex> lk{mu_};
    persist_unlocked();
}

std::uint64_t ReplayDB::get(const std::string& hexpk) {
    std::lock_guard<std::mutex> lk{mu_};
    const auto composite = make_scope_key(hexpk, std::nullopt, std::nullopt);
    const auto it        = m_.find(composite);
    return it == m_.end() ? 0 : it->second;
}

void ReplayDB::set(const std::string& hexpk, std::uint64_t v) {
    std::lock_guard<std::mutex> lk{mu_};
    const auto composite = make_scope_key(hexpk, std::nullopt, std::nullopt);
    m_[composite] = v;
    persist_unlocked();
}

std::uint64_t ReplayDB::get_scoped(const std::string&                rx_hex,
                                    const std::optional<std::string>& sender_pk_hex,
                                    const std::optional<std::string>& session_id)
{
    std::lock_guard<std::mutex> lk{mu_};
    const auto key = make_scope_key(rx_hex, sender_pk_hex, session_id);
    const auto it  = m_.find(key);
    return it == m_.end() ? 0 : it->second;
}

void ReplayDB::set_scoped(const std::string&                rx_hex,
                          const std::optional<std::string>& sender_pk_hex,
                          const std::optional<std::string>& session_id,
                          std::uint64_t                      v)
{
    std::lock_guard<std::mutex> lk{mu_};
    const auto key = make_scope_key(rx_hex, sender_pk_hex, session_id);
    m_[key] = v;
    persist_unlocked();
}

bool ReplayDB::advance_scoped(const std::string&                rx_hex,
                              const std::optional<std::string>& sender_pk_hex,
                              const std::optional<std::string>& session_id,
                              std::uint64_t                      v)
{
    std::lock_guard<std::mutex> lk{mu_};
    const auto key = make_scope_key(rx_hex, sender_pk_hex, session_id);
    const auto it  = m_.find(key);
    const bool existed = it != m_.end();
    const std::uint64_t previous = existed ? it->second : 0;
    if (v <= previous) {
        return false;
    }
    m_[key] = v;
    try {
        persist_unlocked();
    } catch (...) {
        if (existed) {
            m_[key] = previous;
        } else {
            m_.erase(key);
        }
        throw;
    }
    return true;
}

std::uint64_t ReplayDB::next_scoped(const std::string&                rx_hex,
                                    const std::optional<std::string>& sender_pk_hex,
                                    const std::optional<std::string>& session_id)
{
    std::lock_guard<std::mutex> lk{mu_};
    const auto [it, inserted] = m_.try_emplace(make_scope_key(rx_hex, sender_pk_hex, session_id), 0);
    const std::uint64_t previous = it->second;
    if (previous == std::numeric_limits<std::uint64_t>::max()) {
        // Wrapping to 0 would emit a counter every receiver rejects.
        throw std::overflow_error{"replay db counter exhausted for this scope"};
    }
    it->second = previous + 1;
    try {
        persist_unlocked();  // Reads m_ only, so `it` stays valid.
    } catch (...) {
        if (inserted) {
            m_.erase(it);
        } else {
            it->second = previous;
        }
        throw;
    }
    return previous + 1;
}

}  // namespace nocturne
