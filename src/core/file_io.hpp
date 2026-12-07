/// @file file_io.hpp
/// @brief Tiny file I/O helpers shared by the CLI, ReplayDB, and key
///        material loaders.
///
/// These wrap the platform file APIs with the project's exception type so
/// that I/O failures are unambiguous and so call sites don't repeat the
/// open-then-check-then-read pattern.
///
/// @version 1.1.0
/// @par Thread safety
///   Each call is independent of every other; concurrent reads of the
///   same file are safe, concurrent reads/writes follow filesystem
///   semantics. The helpers themselves hold no shared state.
/// @par Exception safety
///   Every helper throws @ref IOError on failure. @ref write_all and
///   @ref write_all_raw truncate the target in place, so a failure part-way
///   through can leave it partly written. @ref write_secret_file is atomic:
///   the target is either left untouched or fully replaced.

#pragma once

#include "byte_span.hpp"
#include "types.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>

namespace nocturne {

/// @brief Read the whole contents of @p p as a byte vector.
/// @par Pre  @p p refers to a regular file readable by the caller.
/// @par Post Returned vector has @c std::filesystem::file_size(p) bytes.
/// @par Exception safety: Throws @ref IOError when the file cannot be
///                        opened.
[[nodiscard]] Bytes read_all(const std::filesystem::path& p);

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
/// What is not enforced: file systems without permissions or ACLs (FAT,
/// exFAT, some network shares) ignore both. root, administrators and
/// processes holding the backup privilege can still read the file. The
/// containing directory is used as it is.
/// @par Exception safety: Strong. Throws @ref IOError; on failure @p p is
///                        unchanged and the temporary file is removed.
void write_secret_file(const std::filesystem::path& p, BytesView data);

}  // namespace nocturne
