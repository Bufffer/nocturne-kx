/// @file file_io.hpp
/// @brief Tiny file I/O helpers shared by the CLI, ReplayDB, and key
///        material loaders.
///
/// These wrap the platform file APIs with the project's exception type so
/// that I/O failures are unambiguous and so call sites don't repeat the
/// open-then-check-then-read pattern.
///
/// The readers use the OS's own calls (`open`/`read`, `CreateFileW`/
/// `ReadFile`), never stdio or iostreams, whose internal buffers would keep
/// a copy of a key file and free it unwiped (NKX-AUD-017).
///
/// @version 1.2.0
/// @par Thread safety
///   Each call is independent of every other; concurrent reads of the
///   same file are safe, concurrent reads/writes follow filesystem
///   semantics. The helpers themselves hold no shared state.
/// @par Exception safety
///   Every helper throws @ref IOError on failure. @ref write_all and
///   @ref write_all_raw truncate the target in place, so a failure part-way
///   through can leave it partly written. @ref write_secret_file and
///   @ref StagedFile are atomic: the target is either left untouched or
///   fully replaced, and @ref write_key_pair writes both files before
///   replacing either.

#pragma once

#include "byte_span.hpp"
#include "types.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>

namespace nocturne {

/// @brief Who may open a file that @ref StagedFile creates.
enum class FileAccess : std::uint8_t {
    /// POSIX mode 0600 (the umask can only narrow it); on Windows a
    /// protected DACL that grants the current user alone, nothing inherited.
    OwnerOnly,
    /// 0666 minus the umask; on Windows the directory's inherited ACL.
    Default,
};

/// @brief A file written in full next to its target and renamed over the
///        target only by @ref commit() (NKX-AUD-017, NC-10).
///
/// The constructor creates a new sibling file, `<target>.tmp-<16 hex
/// digits>` in the same directory, exclusively: `O_CREAT | O_EXCL` on
/// POSIX, which also refuses a symlink of that name, and `CREATE_NEW` on
/// Windows with any reparse point of that name opened as itself. So it
/// never opens, follows or writes through a file or link planted under that
/// name. With @ref FileAccess::OwnerOnly the file is owner-only from the
/// moment it exists. It then writes all of @p data, flushes it to stable
/// storage (`fsync`, `FlushFileBuffers`) and checks the close. Until
/// @ref commit() the target is not touched.
///
/// @ref commit() renames the file over the target: an existing file or
/// symlink there is replaced, never written through, and keeps none of its
/// permissions. On Windows the rename is written through
/// (`MOVEFILE_WRITE_THROUGH`); on POSIX the directory is synced after it,
/// best effort (see @ref write_secret_file).
///
/// A StagedFile destroyed without a successful commit removes its temporary
/// file. That removal is best effort: one that fails is not reported, and a
/// crash leaves the temporary file behind.
///
/// Not copyable or movable; use it as a local.
/// @par Exception safety: The constructor and @ref commit() throw
///      @ref IOError. The target is then unchanged and the temporary file
///      is removed (when the object goes out of scope, for commit()).
class StagedFile {
  public:
    StagedFile(std::filesystem::path target, FileAccess access, BytesView data);
    ~StagedFile();

    StagedFile(const StagedFile&)            = delete;
    StagedFile& operator=(const StagedFile&) = delete;
    StagedFile(StagedFile&&)                 = delete;
    StagedFile& operator=(StagedFile&&)      = delete;

    /// @brief Replace the target with the staged file. Call it once.
    void commit();

  private:
    std::filesystem::path target_;
    std::filesystem::path tmp_;
    bool                  staged_ = false;  ///< tmp_ is ours and not renamed yet.
};

/// The most the one-argument @ref read_all reads (64 MiB). Callers that
/// know their input's size pass their own, tighter cap.
inline constexpr std::size_t kReadAllDefaultMaxBytes = std::size_t{64} * 1024 * 1024;

/// @brief Read the whole of @p p, refusing it when it holds more than
///        @ref kReadAllDefaultMaxBytes (NKX-AUD-031): the same as
///        `read_all(p, kReadAllDefaultMaxBytes)`.
/// @par Exception safety: Throws @ref IOError when @p p cannot be opened or
///                        read, or holds more than the cap.
[[nodiscard]] Bytes read_all(const std::filesystem::path& p);

/// @brief Read the whole of @p p, refusing it before anything is allocated
///        when it holds more than @p max_bytes (NKX-AUD-031).
///
/// A regular file is refused on its size alone. A pipe or a device, whose
/// size is not known up front, is read until it passes the limit, so no
/// more than @p max_bytes + 1 bytes are ever buffered.
///
/// The bytes go straight from the OS into the returned buffer, and every
/// buffer that is not returned (on failure, or the smaller one a growing
/// stream leaves behind) is wiped before it is freed. The result is then
/// the only copy in memory: a caller holding key material in it wipes it
/// once done.
/// @par Exception safety: Throws @ref IOError when @p p cannot be opened or
///                        read, or holds more than @p max_bytes bytes.
[[nodiscard]] Bytes read_all(const std::filesystem::path& p, std::size_t max_bytes);

/// @brief Read the whole of @p p into @p dst, refusing it when it holds
///        more than `dst.size()` bytes.
///
/// For key material that must stay in memory the caller controls, such as
/// a `memory_protection::SecureMemory` block: no other copy is made.
/// @return The number of bytes read, at most `dst.size()`. The rest of
///         @p dst is left as it was.
/// @par Exception safety: Throws @ref IOError when @p p cannot be opened or
///                        read, or holds more than `dst.size()` bytes.
///                        @p dst is then wiped.
[[nodiscard]] std::size_t read_all_into(const std::filesystem::path& p, MutableBytesView dst);

/// @brief Write @p data to @p p, truncating any existing contents.
/// @par Exception safety: Throws @ref IOError on open / write failure.
void write_all(const std::filesystem::path& p, const Bytes& data);

/// @brief Like @ref write_all but takes a raw pointer + length pair —
///        used by call sites that hold a fixed-size buffer
///        (std::array key material) and don't want to construct a
///        Bytes copy.
void write_all_raw(const std::filesystem::path& p,
                   const std::uint8_t*           data,
                   std::size_t                    n);

/// @brief Write secret material (a key file) to @p p so that only the
///        current user can read it (NKX-AUD-017).
///
/// The bytes go into a new sibling file that is owner-only from the moment
/// it is created, are flushed to disk, and the file is then renamed over
/// @p p. So the secret is never readable by anyone else, not even briefly,
/// and @p p is never seen half-written. An existing file or symlink at @p p
/// is replaced, never written through.
///
/// What is enforced:
///   - POSIX: the file is created with `O_CREAT | O_EXCL` and mode 0600.
///     The umask can only narrow that mode.
///   - Windows: the file is created with a protected DACL that grants the
///     current user full control and nobody else. No access control entry
///     is inherited from the directory.
///
/// Durability: the file's data is flushed before the rename. On Windows the
/// rename itself is written through (`MOVEFILE_WRITE_THROUGH`); on POSIX the
/// containing directory is synced after the rename, so the new name survives
/// a crash on file systems that honour fsync() on a directory. That sync is
/// best effort: the file is already in place when it runs, so a file system
/// that refuses it is not reported as an error.
///
/// What is not enforced: file systems without permissions or ACLs (FAT,
/// exFAT, some network shares) ignore both. root, administrators and
/// processes holding the backup privilege can still read the file. The
/// containing directory is used as it is.
/// @par Exception safety: Strong. Throws @ref IOError; on failure @p p is
///                        unchanged and the temporary file is removed.
void write_secret_file(const std::filesystem::path& p, BytesView data);

/// @brief Write a key pair: the secret key as @ref write_secret_file does,
///        the public key with the default permissions.
///
/// Both files are written in full to new sibling files first, and only
/// then renamed over their targets, the secret key first. A failure while
/// writing (a directory that refuses new entries, a full disk) therefore
/// changes nothing on disk, so an old pair is never left half replaced
/// (Review CLI-7). An existing file or symlink at either path is replaced,
/// never written through.
/// @par Exception safety: Throws @ref IOError. When writing fails, neither
///                        target has changed. Only when the second rename
///                        fails, after the secret key was replaced, do the
///                        two files no longer match; the error then says so.
void write_key_pair(const std::filesystem::path& pk_path, BytesView pk,
                    const std::filesystem::path& sk_path, BytesView sk);

/// @brief Whether only the current user can access @p p: the form
///        @ref write_secret_file gives a file.
///
/// POSIX: neither the group nor others hold any permission bit. Windows: a
/// protected DACL (nothing inherited) whose only entry allows the current
/// user. std::filesystem cannot answer this on Windows: it reports the
/// owner's bits for group and others too (Review CLI-9).
/// @par Exception safety: Throws @ref IOError when @p p cannot be inspected.
[[nodiscard]] bool is_owner_only(const std::filesystem::path& p);

}  // namespace nocturne
