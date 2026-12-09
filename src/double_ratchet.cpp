/// @file double_ratchet.cpp
/// @brief The out-of-line part of double_ratchet.hpp: the session-file
///        inspector, RatchetSessionManager::inspect_session_file().
///
/// It needs the OS's own file calls, so <windows.h> (or the POSIX headers)
/// is included here and not in the header: a file that includes the Double
/// Ratchet header gets none of <windows.h>'s macros. A target that calls
/// inspect_session_file() compiles this file; the ratchet itself stays in
/// the header (NKX-AUD-010).

#include "double_ratchet.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <windows.h>
#else
#  include <cerrno>
#  include <fcntl.h>
#  include <sys/stat.h>
#  include <sys/types.h>
#  include <unistd.h>
#endif

namespace nocturne {
namespace {

#if !defined(_WIN32)
/// Whether open() with O_NOFOLLOW failed with @p err because the path names
/// a symbolic link: ELOOP on Linux and macOS, EMLINK on FreeBSD, EFTYPE on
/// NetBSD.
bool is_symlink_refusal(int err) noexcept {
#  if defined(EFTYPE)
    if (err == EFTYPE) return true;
#  endif
    return err == ELOOP || err == EMLINK;
}
#endif

/// A session file opened read-only for inspection with the OS's own calls,
/// as file_io.cpp opens key files: no stdio buffer sits in between, so the
/// bytes read reach only the caller's buffer (NKX-AUD-017), and no child
/// process inherits the handle. Only a regular file is read, and a link at
/// the path is never followed, so whoever may write the directory cannot
/// point the inspector at another file, a device or a named pipe:
///   - POSIX: lstat() examines the path's own entry first, and a symbolic
///     link, directory, FIFO, socket or device found there is refused
///     without being opened. The regular file is then opened with
///     O_NOFOLLOW, and fstat() must find the very file (device and inode)
///     that lstat() saw. A FIFO or a hard-linked device swapped in between
///     is opened before it is refused.
///   - Windows: the path's own entry is opened for its attributes alone,
///     with FILE_FLAG_OPEN_REPARSE_POINT, so a symbolic link, junction or
///     other reparse point is examined itself, never its target, and
///     refused, as is anything but a disk file. A regular file is then
///     reopened through that handle for reading, without backup semantics:
///     its ACL and the sharing modes of other handles decide, as for any
///     other reader.
/// The type, the size and the bytes read all belong to the one file opened.
class DrInspectedFile {
public:
    enum class Kind : std::uint8_t {
        Regular,     ///< A regular file; size() holds its size.
        Missing,     ///< Nothing exists at the path.
        NotRegular,  ///< A link, directory, FIFO, device, socket, ...: not read.
        Failed,      ///< It could not be opened or examined, or another regular file replaced it meanwhile.
    };

    explicit DrInspectedFile(const std::filesystem::path& p) noexcept {
#if defined(_WIN32)
        // Two opens of one file: the first examines what is at the path,
        // the second reads it.
        //
        // The first asks for the attributes alone: it can read no data,
        // and an open that neither reads, writes nor deletes takes no part
        // in sharing, so the share flags it passes change nothing.
        // FILE_FLAG_BACKUP_SEMANTICS opens a directory too, so that a
        // directory is told apart from an unreadable file.
        // FILE_FLAG_OPEN_REPARSE_POINT: a reparse point at the path is
        // opened itself, never followed, so the open cannot reach a named
        // pipe (whose server would see this process connect), a device, or
        // a UNC path (an SMB connection that authenticates as this user).
        // A named pipe that the path still names (given as \\.\pipe\...,
        // or reached through a reparse point in a parent directory, which
        // is followed) is connected to, and its server learns this
        // process's id. It gets no client context to impersonate after an
        // open for attributes alone (ERROR_CANNOT_IMPERSONATE, measured on
        // Windows 11 26300), and SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS
        // would leave it an anonymous token at most, never one that
        // identifies this user. CreateFile2 takes those in a field of
        // their own: in CreateFileW's flags, SECURITY_SQOS_PRESENT is the
        // bit of FILE_FLAG_OPEN_NO_RECALL (winbase.h). No security
        // attributes: no child process inherits either handle.
        CREATEFILE2_EXTENDED_PARAMETERS examine{};
        examine.dwSize = sizeof examine;
        examine.dwFileFlags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
        examine.dwSecurityQosFlags = SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS;
        handle_ = ::CreateFile2(p.c_str(), FILE_READ_ATTRIBUTES,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, OPEN_EXISTING, &examine);
        if (handle_ == INVALID_HANDLE_VALUE) {
            const DWORD err = ::GetLastError();
            kind_ = err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND ? Kind::Missing
                                                                                : Kind::Failed;
            return;
        }
        if (::GetFileType(handle_) != FILE_TYPE_DISK) {  // a named pipe, a character device, ...
            kind_ = Kind::NotRegular;
            return;
        }
        // A directory, or a reparse point: a symbolic link, a junction, an
        // AF_UNIX socket, ...
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if (!::GetFileInformationByHandleEx(handle_, FileAttributeTagInfo, &tag, sizeof tag)) return;
        if ((tag.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
            kind_ = Kind::NotRegular;
            return;
        }
        BY_HANDLE_FILE_INFORMATION examined{};
        if (!::GetFileInformationByHandle(handle_, &examined)) return;
        // The second reopens that file through the first handle, for
        // reading. Without backup semantics, so that the file's ACL and the
        // sharing modes of other handles decide as for any other reader,
        // also for a caller with SeBackupPrivilege enabled (Cygwin enables
        // it in an elevated administrator's processes), whom backup
        // semantics would let read a file its ACL denies it. Not yet
        // tested: no test has run with that privilege enabled.
        // FILE_SHARE_READ alone: the open fails while another handle may
        // write the file or shares no reading, and while it is open nobody
        // can write, truncate, rename or delete the file, so its size and
        // its bytes agree. FILE_FLAG_OPEN_REPARSE_POINT: a reparse point
        // set on the file meanwhile is not followed either. A local reopen
        // looks no path up; should a network redirector look it up again,
        // the volume and the file index must still be the ones examined.
        const HANDLE reader = ::ReOpenFile(handle_, GENERIC_READ, FILE_SHARE_READ, FILE_FLAG_OPEN_REPARSE_POINT);
        ::CloseHandle(handle_);
        handle_ = reader;
        if (handle_ == INVALID_HANDLE_VALUE) return;  // denied, or held by another handle
        BY_HANDLE_FILE_INFORMATION info{};
        if (!::GetFileInformationByHandle(handle_, &info)) return;
        // Best effort: this compares BY_HANDLE_FILE_INFORMATION's 32-bit
        // volume serial number and 64-bit file index. ReFS file IDs have
        // 128 bits (FILE_ID_INFO, from GetFileInformationByHandleEx with
        // FileIdInfo), and Microsoft documents that the 64-bit index is
        // not guaranteed to be unique on ReFS, so there another file can
        // compare equal. The check matters only for a redirector that
        // reopens by path, and no test exercises it.
        if (info.dwVolumeSerialNumber != examined.dwVolumeSerialNumber ||
            info.nFileIndexHigh != examined.nFileIndexHigh || info.nFileIndexLow != examined.nFileIndexLow) {
            return;
        }
        size_ = (std::uint64_t{info.nFileSizeHigh} << 32) | info.nFileSizeLow;
#else
        // The path's own entry, without following a symbolic link there and
        // without opening anything. Whatever is not a regular file is
        // refused here, so opening it cannot have any effect: a device
        // driver's open routine (a watchdog armed, a tape rewound, a modem
        // line raised), or a writer waiting on a FIFO released.
        struct stat entry{};
        if (::lstat(p.c_str(), &entry) != 0) {
            const int err = errno;
            kind_ = err == ENOENT || err == ENOTDIR ? Kind::Missing : Kind::Failed;
            return;
        }
        if (!S_ISREG(entry.st_mode)) {
            kind_ = Kind::NotRegular;
            return;
        }
        // Then that regular file, which may have been replaced since.
        // O_NOFOLLOW: a symbolic link swapped in is not followed.
        // O_NONBLOCK: a FIFO swapped in opens at once instead of waiting
        // for a writer; reads of a regular file are unaffected. O_NOCTTY: a
        // terminal never becomes the controlling terminal. A device can be
        // swapped in only as a hard link, which needs a device node on the
        // same file system that the writer may link to
        // (fs.protected_hardlinks forbids that for a node the writer does
        // not own). Whatever was swapped in is refused below.
        do {
            fd_ = ::open(p.c_str(), O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK | O_NOFOLLOW);
        } while (fd_ < 0 && errno == EINTR);
        if (fd_ < 0) {
            const int err = errno;
            // ENXIO: a socket, or a device with nothing behind it.
            kind_ = err == ENOENT || err == ENOTDIR          ? Kind::Missing
                  : is_symlink_refusal(err) || err == ENXIO ? Kind::NotRegular
                                                            : Kind::Failed;
            return;
        }
        struct stat st{};
        if (::fstat(fd_, &st) != 0) return;
        if (!S_ISREG(st.st_mode)) {
            kind_ = Kind::NotRegular;
            return;
        }
        // Another regular file swapped in since the lstat() is not examined
        // either.
        if (st.st_dev != entry.st_dev || st.st_ino != entry.st_ino) return;
        if (st.st_size < 0) return;
        size_ = static_cast<std::uint64_t>(st.st_size);
#endif
        kind_ = Kind::Regular;
    }

    ~DrInspectedFile() {
#if defined(_WIN32)
        if (handle_ != INVALID_HANDLE_VALUE) ::CloseHandle(handle_);
#else
        if (fd_ >= 0) ::close(fd_);
#endif
    }

    DrInspectedFile(const DrInspectedFile&) = delete;
    DrInspectedFile& operator=(const DrInspectedFile&) = delete;

    [[nodiscard]] Kind kind() const noexcept { return kind_; }
    /// The size of a Regular file when it was examined.
    [[nodiscard]] std::uint64_t size() const noexcept { return size_; }

    /// Read exactly @p n bytes at @p offset into @p out: those bytes and no
    /// others. False on an error, or when the file ends first (it shrank
    /// after it was examined).
    [[nodiscard]] bool read_at(std::uint64_t offset, std::uint8_t* out, std::size_t n) const noexcept {
        std::size_t got = 0;
        while (got < n) {
            const std::uint64_t at = offset + got;
#if defined(_WIN32)
            // On a synchronous handle the OVERLAPPED only names the offset.
            OVERLAPPED ov{};
            ov.Offset = static_cast<DWORD>(at & 0xFFFFFFFFu);
            ov.OffsetHigh = static_cast<DWORD>(at >> 32);
            DWORD r = 0;
            // n is a few bytes of header, far inside DWORD's range.
            if (!::ReadFile(handle_, out + got, static_cast<DWORD>(n - got), &r, &ov)) return false;
#else
            const ::ssize_t r = ::pread(fd_, out + got, n - got, static_cast<::off_t>(at));
            if (r < 0) {
                if (errno == EINTR) continue;
                return false;
            }
#endif
            if (r == 0) return false;
            got += static_cast<std::size_t>(r);
        }
        return true;
    }

private:
#if defined(_WIN32)
    HANDLE handle_ = INVALID_HANDLE_VALUE;
#else
    int fd_ = -1;
#endif
    Kind kind_ = Kind::Failed;
    std::uint64_t size_ = 0;
};

/// The header fields inspect_session_file() reads, in stack buffers that are
/// wiped when it returns. They hold no key material, but nothing read from
/// a session file is left behind.
struct DrSessionFileHeader {
    std::array<std::uint8_t, 8> head{};        // magic | u32le length
    std::array<std::uint8_t, 5> state_head{};  // DRS2: "NDR2" | flags
    std::array<std::uint8_t, 4> count{};       // DRS2: skipped-key count

    DrSessionFileHeader() = default;
    DrSessionFileHeader(const DrSessionFileHeader&) = delete;
    DrSessionFileHeader& operator=(const DrSessionFileHeader&) = delete;
    ~DrSessionFileHeader() {
        sodium_memzero(head.data(), head.size());
        sodium_memzero(state_head.data(), state_head.size());
        sodium_memzero(count.data(), count.size());
    }
};

constexpr SessionFileRefusal kDrFileMissing{
    SessionFileStatus::Missing, "no session file at this path"};
constexpr SessionFileRefusal kDrFileUnreadable{
    SessionFileStatus::Unreadable,
    "the session file could not be opened or read, or it was replaced while it was examined"};
constexpr SessionFileRefusal kDrFileNotRegular{
    SessionFileStatus::Foreign,
    "not a regular file: a symbolic link (never followed), a directory, FIFO, socket or device, "
    "or on Windows a junction or other reparse point. Nothing was read from it"};
constexpr SessionFileRefusal kDrFileForeign{
    SessionFileStatus::Foreign, "not a Nocturne-KX session file"};
constexpr SessionFileRefusal kDrFileCorrupt{
    SessionFileStatus::Corrupt,
    "damaged or incomplete session file, too short to hold a session-file magic (a torn "
    "write or truncation); re-establish the session"};
constexpr SessionFileRefusal kDrFileCorruptPlaintext{
    SessionFileStatus::Corrupt,
    "damaged or incomplete plaintext session file (a torn write, truncation, trailing data "
    "or a malformed state header; a torn <id>.dr.tmp left by an interrupted save is one): it "
    "may still contain plaintext key material and was left unchanged. Remove it, and "
    "re-establish the session"};
constexpr SessionFileRefusal kDrFilePlaintext{
    SessionFileStatus::PlaintextRefused,
    "plaintext session file refused: plaintext session files are no longer read "
    "(NKX-AUD-010), and the file was left unchanged. An opt-in migration that seals a "
    "DRS2 file and keeps the original is planned with the sealed session store; until "
    "then, re-establish the session. DRS1 files (v1.0.0-alpha) cannot be migrated. An "
    "<id>.dr.tmp is what an interrupted save of an earlier version left behind: remove it"};

}  // namespace

SessionFileRefusal RatchetSessionManager::inspect_session_file(
    const std::filesystem::path& file) noexcept {
    // Classify from the open handle (on POSIX once lstat() has refused
    // anything but a regular file): the type, the size and the bytes all
    // come from the one file opened.
    const DrInspectedFile f{file};
    switch (f.kind()) {
    case DrInspectedFile::Kind::Missing: return kDrFileMissing;
    case DrInspectedFile::Kind::Failed: return kDrFileUnreadable;
    case DrInspectedFile::Kind::NotRegular: return kDrFileNotRegular;
    case DrInspectedFile::Kind::Regular: break;
    }
    const std::uint64_t size = f.size();
    if (size < 4) return kDrFileCorrupt;  // e.g. emptied by a torn write

    // Only the header fields are read, each as an exact byte range: the
    // key material behind them is never read, into any buffer.
    DrSessionFileHeader h;
    // Both formats: magic | u32le length | that many bytes of state.
    if (!f.read_at(0, h.head.data(), 4)) return kDrFileUnreadable;
    const bool drs1 = std::memcmp(h.head.data(), "DRS1", 4) == 0;
    if (!drs1 && std::memcmp(h.head.data(), "DRS2", 4) != 0) return kDrFileForeign;
    // From here on the file carries a session-file magic: damaged, it may
    // still hold plaintext key material (a torn write, or a torn
    // <id>.dr.tmp that an interrupted save of an earlier version left
    // behind; a complete one is a plaintext session file).
    if (size < h.head.size()) return kDrFileCorruptPlaintext;
    if (!f.read_at(4, h.head.data() + 4, 4)) return kDrFileUnreadable;
    const std::uint32_t n = dr::get_u32le(h.head.data() + 4);
    if (size != h.head.size() + std::uint64_t{n} || n == 0) return kDrFileCorruptPlaintext;
    if (drs1) return kDrFilePlaintext;

    // DRS2 holds an NDR2 blob (serialize_state()): "NDR2" | u8 flags | six
    // 32-byte keys | Ns | Nr | PN | u32 count | count x (dh 32 | n 4 | mk 32).
    // Read: "NDR2" | flags (file offsets 8-12) and the count (217-220).
    constexpr std::size_t kFixed = 4 + 1 + 6 * 32 + 4 * 4;
    constexpr std::size_t kEntry = 32 + 4 + 32;
    if (n < kFixed || (n - kFixed) % kEntry != 0 || (n - kFixed) / kEntry > dr::MAX_SKIPPED_KEYS) {
        return kDrFileCorruptPlaintext;
    }
    if (!f.read_at(h.head.size(), h.state_head.data(), h.state_head.size()) ||
        !f.read_at(h.head.size() + kFixed - h.count.size(), h.count.data(), h.count.size())) {
        return kDrFileUnreadable;
    }
    // The flags deserialize_state() accepts: initialized (b0), and either
    // responder-initial (0x01), initiator-initial (0x07, remote and send
    // chain) or past the first DH ratchet (0x0F, both chains). Anything
    // else, unknown bits included, it would reject.
    const std::uint8_t flags = h.state_head[4];
    const bool valid_flags = flags == 0x01 || flags == 0x07 || flags == 0x0F;
    if (std::memcmp(h.state_head.data(), dr::kStateMagic, 4) != 0 || !valid_flags ||
        dr::get_u32le(h.count.data()) != (n - kFixed) / kEntry) {
        return kDrFileCorruptPlaintext;
    }
    return kDrFilePlaintext;
}

}  // namespace nocturne
