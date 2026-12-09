/// @file file_io_testing.hpp
/// @brief Test-only switches that make @ref nocturne::StagedFile act as it
///        does on file systems the unit tests cannot create.
///
/// The switches exist only where file_io.cpp is compiled with
/// `NOCTURNE_FILE_IO_TESTING`, which only the `cli-secrets-test` target
/// defines. The CLI and the libraries contain neither the switches nor any
/// code that reads them. Not part of the API.

#pragma once

namespace nocturne::testing {

/// @brief What @ref nocturne::StagedFile assumes about the file system it
///        writes to. Everything is off by default.
struct FileSystemQuirks {
    /// Windows: the volume has no POSIX rename semantics, as FAT, exFAT and
    /// SMB shares report, so StagedFile takes the classic rename path. No
    /// effect on POSIX.
    bool no_posix_rename = false;
    /// The file system does not keep the permissions a file is created
    /// with, as FAT does: StagedFile creates its file with the default
    /// permissions even for FileAccess::OwnerOnly.
    bool drops_permissions = false;
};

/// @brief Make StagedFile assume @p quirks from now on. Not thread-safe:
///        call it only while no StagedFile is in use.
void set_file_system_quirks(const FileSystemQuirks& quirks) noexcept;

}  // namespace nocturne::testing
