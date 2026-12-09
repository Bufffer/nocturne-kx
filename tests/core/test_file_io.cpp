/// @file test_file_io.cpp
/// @brief write_secret_file(): owner-only, atomic key files (NKX-AUD-017).
///        read_all() / read_all_into(): inputs refused before they are
///        buffered (NKX-AUD-031), read without a library buffer.

#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "core/file_io.hpp"
#include "core/file_io_testing.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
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

namespace fs = std::filesystem;
using Catch::Matchers::ContainsSubstring;
using nocturne::Bytes;

namespace {

/// A fresh directory under the system temp directory, removed with its
/// contents at the end of the test.
class ScratchDir {
  public:
    ScratchDir() {
        nocturne::check_sodium();
        std::array<std::uint8_t, 8> rnd{};
        randombytes_buf(rnd.data(), rnd.size());
        static constexpr std::string_view kHex = "0123456789abcdef";
        std::string name = "nkx-file-io-";
        for (const std::uint8_t b : rnd) {
            name += kHex[b >> 4];
            name += kHex[b & 0x0F];
        }
        path_ = fs::temp_directory_path() / name;
        fs::create_directories(path_);
    }
    ~ScratchDir() {
        std::error_code ec;
        fs::remove_all(path_, ec);
    }
    ScratchDir(const ScratchDir&)            = delete;
    ScratchDir& operator=(const ScratchDir&) = delete;

    [[nodiscard]] const fs::path& path() const noexcept { return path_; }

  private:
    fs::path path_;
};

void write_plain_file(const fs::path& p, const Bytes& data) {
    std::ofstream f{p, std::ios::binary | std::ios::trunc};
    f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    REQUIRE(f.good());
}

Bytes file_bytes(const fs::path& p) {
    std::ifstream f{p, std::ios::binary};
    return Bytes{std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()};
}

std::vector<std::string> entries_of(const fs::path& dir) {
    std::vector<std::string> names;
    for (const auto& e : fs::directory_iterator(dir)) names.push_back(e.path().filename().string());
    std::sort(names.begin(), names.end());
    return names;
}

/// Makes StagedFile assume @p quirks (file_io_testing.hpp) until the end of
/// the scope: it then acts as on a file system the tests cannot create.
class QuirksScope {
  public:
    explicit QuirksScope(const nocturne::testing::FileSystemQuirks& quirks) noexcept {
        nocturne::testing::set_file_system_quirks(quirks);
    }
    ~QuirksScope() { nocturne::testing::set_file_system_quirks({}); }
    QuirksScope(const QuirksScope&)            = delete;
    QuirksScope& operator=(const QuirksScope&) = delete;
};

#ifdef _WIN32

/// The SID of the user this process runs as.
std::vector<std::byte> current_user() {
    HANDLE token = nullptr;
    REQUIRE(::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token));
    DWORD len = 0;
    ::GetTokenInformation(token, TokenUser, nullptr, 0, &len);
    std::vector<std::byte> buf(len);
    const BOOL ok = ::GetTokenInformation(token, TokenUser, buf.data(), len, &len);
    ::CloseHandle(token);
    REQUIRE(ok);
    return buf;
}

/// Windows' 0600: a protected DACL (nothing inherited) with exactly one
/// entry, which allows the current user.
bool owner_only(const fs::path& p) {
    PACL                 dacl = nullptr;
    PSECURITY_DESCRIPTOR sd   = nullptr;
    if (::GetNamedSecurityInfoW(p.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                nullptr, nullptr, &dacl, nullptr, &sd) != ERROR_SUCCESS) {
        return false;
    }
    struct Freer {
        PSECURITY_DESCRIPTOR sd;
        ~Freer() { ::LocalFree(sd); }
    } const freer{sd};

    SECURITY_DESCRIPTOR_CONTROL control  = 0;
    DWORD                       revision = 0;
    if (!::GetSecurityDescriptorControl(sd, &control, &revision) ||
        (control & SE_DACL_PROTECTED) == 0 || dacl == nullptr || dacl->AceCount != 1) {
        return false;
    }
    void* ace = nullptr;
    if (!::GetAce(dacl, 0, &ace)) return false;
    auto* const allowed = static_cast<ACCESS_ALLOWED_ACE*>(ace);
    if (allowed->Header.AceType != ACCESS_ALLOWED_ACE_TYPE) return false;

    auto user = current_user();
    const PSID user_sid = reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid;
    return ::EqualSid(&allowed->SidStart, user_sid) != FALSE;
}

#else

/// POSIX: exactly mode 0600.
bool owner_only(const fs::path& p) {
    struct stat st{};
    REQUIRE(::lstat(p.c_str(), &st) == 0);
    return (st.st_mode & 07777) == 0600;
}

/// Pins the usual default umask (022) for a scope. The old writer created
/// secret keys 0644 under it.
class Umask022 {
  public:
    Umask022() noexcept : old_{::umask(022)} {}
    ~Umask022() { ::umask(old_); }
    Umask022(const Umask022&)            = delete;
    Umask022& operator=(const Umask022&) = delete;

  private:
    mode_t old_;
};

#endif

}  // namespace

TEST_CASE("write_secret_file creates a key file that only its owner can read",
          "[file_io][secrets]") {
    ScratchDir     dir;
    const fs::path target = dir.path() / "receiver_x25519_sk.bin";
    const Bytes    secret{0x01, 0x02, 0x03, 0xFE, 0xFF};
    {
#ifndef _WIN32
        const Umask022 usual_umask;
#endif
        nocturne::write_secret_file(target, secret);
    }

    CHECK(owner_only(target));
    CHECK(file_bytes(target) == secret);
    // The temporary file it wrote first was renamed, not left behind.
    CHECK(entries_of(dir.path()) == std::vector<std::string>{"receiver_x25519_sk.bin"});
}

TEST_CASE("write_secret_file replaces a readable key file instead of writing into it",
          "[file_io][secrets]") {
    ScratchDir     dir;
    const fs::path target = dir.path() / "sender_ed25519_sk.bin";
    write_plain_file(target, Bytes(64, 0xAA));  // An old key, default permissions.
#ifndef _WIN32
    REQUIRE(::chmod(target.c_str(), 0644) == 0);
#endif
    REQUIRE_FALSE(owner_only(target));

    const Bytes secret(64, 0x5C);
    nocturne::write_secret_file(target, secret);

    CHECK(owner_only(target));
    CHECK(file_bytes(target) == secret);
    CHECK(entries_of(dir.path()) == std::vector<std::string>{"sender_ed25519_sk.bin"});
}

#ifndef _WIN32
TEST_CASE("write_secret_file replaces a symlink and leaves the file it points to alone",
          "[file_io][secrets]") {
    ScratchDir     dir;
    const fs::path victim = dir.path() / "victim.txt";
    const Bytes    original{'k', 'e', 'e', 'p'};
    write_plain_file(victim, original);
    const fs::path link = dir.path() / "sk.bin";
    fs::create_symlink(victim, link);

    nocturne::write_secret_file(link, Bytes(32, 0x11));

    CHECK(file_bytes(victim) == original);
    CHECK_FALSE(fs::is_symlink(link));
    CHECK(owner_only(link));
}
#endif

TEST_CASE("write_key_pair writes the secret key owner-only and the public key normally",
          "[file_io][secrets]") {
    ScratchDir     dir;
    const fs::path pk = dir.path() / "receiver_x25519_pk.bin";
    const fs::path sk = dir.path() / "receiver_x25519_sk.bin";
    write_plain_file(pk, Bytes(32, 0x01));  // An old pair, replaced as a whole.
    write_plain_file(sk, Bytes(32, 0x02));
    {
#ifndef _WIN32
        const Umask022 usual_umask;
#endif
        nocturne::write_key_pair(pk, Bytes(32, 0xAA), sk, Bytes(32, 0xBB));
    }

    CHECK(file_bytes(pk) == Bytes(32, 0xAA));
    CHECK(file_bytes(sk) == Bytes(32, 0xBB));
    CHECK(owner_only(sk));
    CHECK_FALSE(owner_only(pk));
    CHECK(entries_of(dir.path()) ==
          std::vector<std::string>{"receiver_x25519_pk.bin", "receiver_x25519_sk.bin"});
}

TEST_CASE("write_key_pair changes neither file when either cannot be written",
          "[file_io][secrets]") {
    // gen-receiver/gen-signer used to replace the public key in place and
    // only then try the secret key, so a failure there left a new pk next
    // to the old sk (Review CLI-7).
    ScratchDir     dir;
    const fs::path pk      = dir.path() / "pk.bin";
    const fs::path sk      = dir.path() / "sk.bin";
    const fs::path missing = dir.path() / "missing-dir";
    write_plain_file(pk, Bytes(32, 0x01));
    write_plain_file(sk, Bytes(32, 0x02));

    CHECK_THROWS_AS(nocturne::write_key_pair(pk, Bytes(32, 0xAA), missing / "sk.bin", Bytes(32, 0xBB)),
                    nocturne::IOError);
    CHECK(file_bytes(pk) == Bytes(32, 0x01));

    CHECK_THROWS_AS(nocturne::write_key_pair(missing / "pk.bin", Bytes(32, 0xAA), sk, Bytes(32, 0xBB)),
                    nocturne::IOError);
    CHECK(file_bytes(sk) == Bytes(32, 0x02));

    // No staged file is left behind either.
    CHECK(entries_of(dir.path()) == std::vector<std::string>{"pk.bin", "sk.bin"});
}

TEST_CASE("is_owner_only tells an owner-only key file from a readable one",
          "[file_io][secrets]") {
    // security-check judged Windows files by std::filesystem's permission
    // bits, which copy the owner's bits to group and others there, so every
    // key looked world-readable, owner-only ones included (Review CLI-9).
    ScratchDir     dir;
    const fs::path secret = dir.path() / "receiver_x25519_sk.bin";
    const fs::path plain  = dir.path() / "receiver_x25519_pk.bin";
    nocturne::write_secret_file(secret, Bytes(32, 0x11));
    write_plain_file(plain, Bytes(32, 0x22));
#ifndef _WIN32
    REQUIRE(::chmod(plain.c_str(), 0644) == 0);
#endif

    CHECK(nocturne::is_owner_only(secret));
    CHECK_FALSE(nocturne::is_owner_only(plain));
    CHECK_THROWS_AS(nocturne::is_owner_only(dir.path() / "absent.bin"), nocturne::IOError);
}

TEST_CASE("write_secret_file fails without leaving anything behind",
          "[file_io][secrets]") {
    ScratchDir     dir;
    const fs::path target = dir.path() / "missing-dir" / "sk.bin";

    CHECK_THROWS_AS(nocturne::write_secret_file(target, Bytes(32, 0x22)), nocturne::IOError);
    CHECK(fs::is_empty(dir.path()));
}

TEST_CASE("StagedFile leaves the target alone until commit, then replaces it owner-only",
          "[file_io][staged]") {
    // decrypt stages its plaintext this way (NC-10): the replay counter is
    // recorded between the constructor and commit().
    ScratchDir     dir;
    const fs::path target = dir.path() / "plain.txt";
    write_plain_file(target, Bytes{'o', 'l', 'd'});
#ifndef _WIN32
    REQUIRE(::chmod(target.c_str(), 0644) == 0);
#endif
    const Bytes data{'n', 'e', 'w', ' ', 'p', 'l', 'a', 'i', 'n'};
    {
#ifndef _WIN32
        const Umask022 usual_umask;
#endif
        nocturne::StagedFile staged{target, nocturne::FileAccess::OwnerOnly, data};
        // Staged next to the target, complete and owner-only; the target is
        // untouched.
        CHECK(file_bytes(target) == Bytes{'o', 'l', 'd'});
        const auto names = entries_of(dir.path());
        REQUIRE(names.size() == 2);
        CHECK(names[1].starts_with("plain.txt.tmp-"));
        const fs::path tmp = dir.path() / names[1];
        CHECK(file_bytes(tmp) == data);
        CHECK(owner_only(tmp));

        staged.commit();
    }
    CHECK(file_bytes(target) == data);
    CHECK(owner_only(target));
    CHECK(entries_of(dir.path()) == std::vector<std::string>{"plain.txt"});
}

TEST_CASE("StagedFile that is never committed removes itself and changes nothing",
          "[file_io][staged]") {
    ScratchDir     dir;
    const fs::path target = dir.path() / "plain.txt";
    const Bytes    old{'k', 'e', 'e', 'p'};
    write_plain_file(target, old);
    {
        nocturne::StagedFile staged{target, nocturne::FileAccess::OwnerOnly, Bytes(4096, 0x5A)};
        CHECK(entries_of(dir.path()).size() == 2);
    }  // E.g. the replay counter could not be recorded.
    CHECK(file_bytes(target) == old);
    CHECK(entries_of(dir.path()) == std::vector<std::string>{"plain.txt"});

    // A new name stays absent.
    const fs::path fresh = dir.path() / "fresh.txt";
    { nocturne::StagedFile staged{fresh, nocturne::FileAccess::OwnerOnly, Bytes{1}}; }
    CHECK_FALSE(fs::exists(fresh));
    CHECK(entries_of(dir.path()) == std::vector<std::string>{"plain.txt"});
}

TEST_CASE("StagedFile whose rename fails leaves the target as it was and no temporary file",
          "[file_io][staged]") {
    ScratchDir     dir;
    const fs::path target = dir.path() / "out";
    fs::create_directories(target / "inside");  // No rename replaces a non-empty directory.
    {
        nocturne::StagedFile staged{target, nocturne::FileAccess::OwnerOnly, Bytes{1, 2, 3}};
        CHECK_THROWS_AS(staged.commit(), nocturne::IOError);
    }
    CHECK(fs::is_directory(target / "inside"));
    CHECK(entries_of(dir.path()) == std::vector<std::string>{"out"});

    // A directory that does not exist: nothing is created at all.
    CHECK_THROWS_AS((nocturne::StagedFile{dir.path() / "missing" / "out", nocturne::FileAccess::OwnerOnly,
                                          Bytes{1}}),
                    nocturne::IOError);
    CHECK(entries_of(dir.path()) == std::vector<std::string>{"out"});
}

TEST_CASE("StagedFile refuses an owner-only file that its file system does not keep owner-only",
          "[file_io][staged][fs-quirks]") {
    // FAT and exFAT keep no ACL, and a vfat or CIFS mount shows fixed
    // modes: an owner-only file there would be readable by others. It is
    // refused before a byte is written, and nothing is left behind.
#ifndef _WIN32
    const Umask022 usual_umask;  // The default permissions are then 0644.
#endif
    const QuirksScope quirks{nocturne::testing::FileSystemQuirks{.drops_permissions = true}};
    ScratchDir        dir;
    const fs::path    target = dir.path() / "plain.txt";
    const Bytes       old{'o', 'l', 'd'};
    write_plain_file(target, old);

    CHECK_THROWS_WITH((nocturne::StagedFile{target, nocturne::FileAccess::OwnerOnly, Bytes{'n', 'e', 'w'}}),
                      ContainsSubstring("owner-only"));
    CHECK_THROWS_WITH(nocturne::write_secret_file(dir.path() / "sk.bin", Bytes(32, 0x22)),
                      ContainsSubstring("owner-only"));
    CHECK(file_bytes(target) == old);
    CHECK(entries_of(dir.path()) == std::vector<std::string>{"plain.txt"});

    // The default permissions promise nothing, so nothing is refused.
    {
        nocturne::StagedFile staged{dir.path() / "public.bin", nocturne::FileAccess::Default, Bytes{1}};
        staged.commit();
    }
    CHECK(entries_of(dir.path()) == std::vector<std::string>{"plain.txt", "public.bin"});
}

#ifndef _WIN32
TEST_CASE("StagedFile replaces a symlink at the target and leaves the file it points to alone",
          "[file_io][staged]") {
    ScratchDir     dir;
    const fs::path victim = dir.path() / "victim.txt";
    const Bytes    original{'k', 'e', 'e', 'p'};
    write_plain_file(victim, original);
    const fs::path link = dir.path() / "plain.txt";
    fs::create_symlink(victim, link);

    nocturne::StagedFile staged{link, nocturne::FileAccess::OwnerOnly, Bytes{'n', 'e', 'w'}};
    staged.commit();

    CHECK(file_bytes(victim) == original);
    CHECK_FALSE(fs::is_symlink(link));
    CHECK(file_bytes(link) == Bytes{'n', 'e', 'w'});
    CHECK(owner_only(link));
}
#endif

// decrypt records the replay counter between prepare_commit() and commit()
// (NC-10): whatever would make the rename fail must be refused before.
TEST_CASE("check_replaceable_target accepts a file or a new name and refuses a directory",
          "[file_io][staged]") {
    ScratchDir     dir;
    const fs::path file = dir.path() / "plain.txt";
    write_plain_file(file, Bytes{'o', 'l', 'd'});

    CHECK_NOTHROW(nocturne::check_replaceable_target(file));
    CHECK_NOTHROW(nocturne::check_replaceable_target(dir.path() / "new.txt"));
    CHECK_NOTHROW(nocturne::check_replaceable_target(dir.path() / "missing" / "new.txt"));  // Staging reports it.
    CHECK_THROWS_AS(nocturne::check_replaceable_target(dir.path()), nocturne::UnusableTargetError);
    CHECK(entries_of(dir.path()) == std::vector<std::string>{"plain.txt"});
}

TEST_CASE("StagedFile::prepare_commit refuses a target that turned into a directory, changing nothing",
          "[file_io][staged]") {
    ScratchDir     dir;
    const fs::path target = dir.path() / "out";
    {
        nocturne::StagedFile staged{target, nocturne::FileAccess::OwnerOnly, Bytes{1, 2, 3}};
        fs::create_directory(target);  // After staging: the check is made again.
        CHECK_THROWS_AS(staged.prepare_commit(), nocturne::UnusableTargetError);
    }
    CHECK(fs::is_directory(target));
    CHECK(fs::is_empty(target));
    CHECK(entries_of(dir.path()) == std::vector<std::string>{"out"});
}

#ifdef _WIN32
TEST_CASE("check_replaceable_target refuses Windows device names and streams",
          "[file_io][staged]") {
    ScratchDir dir;
    // Win32 resolves these bare names to devices, whether or not the device
    // exists. With a directory in front only NUL stays a device on Windows
    // 11 (all of them did before), so that case follows what Win32 says.
    for (const char* name : {"CON", "con", "NUL", "PRN", "AUX", "COM1", "LPT1"}) {
        INFO(name);
        CHECK_THROWS_AS(nocturne::check_replaceable_target(name), nocturne::UnusableTargetError);
    }
    CHECK_THROWS_AS(nocturne::check_replaceable_target(dir.path() / "NUL"), nocturne::UnusableTargetError);
    // Named in the device namespace: refused for not being a disk file.
    CHECK_THROWS_WITH(nocturne::check_replaceable_target(LR"(\\.\NUL)"), ContainsSubstring("is a device"));
    write_plain_file(dir.path() / "plain.txt", Bytes{1});
    CHECK_THROWS_AS(nocturne::check_replaceable_target(dir.path() / "plain.txt:stream"),
                    nocturne::UnusableTargetError);
    CHECK(entries_of(dir.path()) == std::vector<std::string>{"plain.txt"});
}

namespace {

/// Closes a Win32 handle at the end of the scope.
struct ScopedHandle {
    HANDLE h;
    ~ScopedHandle() {
        if (h != INVALID_HANDLE_VALUE) ::CloseHandle(h);
    }
};

/// Opens @p p for reading with the given sharing; INVALID_HANDLE_VALUE on failure.
HANDLE open_shared(const fs::path& p, DWORD share) {
    return ::CreateFileW(p.c_str(), GENERIC_READ, share, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
}

/// The streams of @p p as NTFS lists them ("::$DATA" is the file's data).
std::vector<std::wstring> stream_names(const fs::path& p) {
    std::vector<std::wstring> names;
    WIN32_FIND_STREAM_DATA    found{};
    const HANDLE              h = ::FindFirstStreamW(p.c_str(), FindStreamInfoStandard, &found, 0);
    if (h == INVALID_HANDLE_VALUE) return names;
    do {
        names.emplace_back(found.cStreamName);
    } while (::FindNextStreamW(h, &found));
    ::FindClose(h);
    return names;
}

}  // namespace

TEST_CASE("check_replaceable_target refuses a stream named through the device namespace",
          "[file_io][staged]") {
    // "\\.\C:\dir\file:stream" names a stream of an ordinary file. Staging
    // used to create "file:stream.tmp-<hex>" there, a stream that has the
    // file's own ACL instead of the owner-only one, so whoever could read
    // the file could read the plaintext until the rename failed.
    ScratchDir     dir;
    const fs::path plain = dir.path() / "plain.txt";
    write_plain_file(plain, Bytes{1});
    const std::wstring device = LR"(\\.\)" + dir.path().wstring();
    for (const std::wstring& name :
         {device + LR"(\plain.txt:stream)", device + LR"(\missing.txt:stream)", device + L":stream"}) {
        INFO(fs::path{name}.string());
        CHECK_THROWS_AS(nocturne::check_replaceable_target(name), nocturne::UnusableTargetError);
    }
    CHECK(entries_of(dir.path()) == std::vector<std::string>{"plain.txt"});
    CHECK(stream_names(plain) == std::vector<std::wstring>{L"::$DATA"});

    // A file or a new name in the device namespace is still fine.
    CHECK_NOTHROW(nocturne::check_replaceable_target(device + LR"(\plain.txt)"));
    CHECK_NOTHROW(nocturne::check_replaceable_target(device + LR"(\new.txt)"));
}

TEST_CASE("StagedFile::prepare_commit refuses a read-only target, changing nothing",
          "[file_io][staged]") {
    ScratchDir     dir;
    const fs::path target = dir.path() / "plain.txt";
    const Bytes    old{'o', 'l', 'd'};
    write_plain_file(target, old);
    REQUIRE(::SetFileAttributesW(target.c_str(), FILE_ATTRIBUTE_READONLY));
    struct Writable {  // Lets ScratchDir remove it again.
        const fs::path& p;
        ~Writable() { ::SetFileAttributesW(p.c_str(), FILE_ATTRIBUTE_NORMAL); }
    } const writable{target};
    {
        nocturne::StagedFile staged{target, nocturne::FileAccess::OwnerOnly, Bytes{'n', 'e', 'w'}};
        try {
            staged.prepare_commit();
            FAIL("prepare_commit accepted a read-only target");
        } catch (const nocturne::UnusableTargetError& e) {
            FAIL(std::string{"a read-only target is refused as unusable: "} + e.what());
        } catch (const nocturne::IOError& e) {
            CHECK_THAT(e.what(), ContainsSubstring("read-only"));
        }
    }
    CHECK(file_bytes(target) == old);
    CHECK(entries_of(dir.path()) == std::vector<std::string>{"plain.txt"});
}

TEST_CASE("StagedFile::prepare_commit refuses a target open without FILE_SHARE_DELETE",
          "[file_io][staged]") {
    ScratchDir     dir;
    const fs::path target = dir.path() / "plain.txt";
    const Bytes    old{'o', 'l', 'd'};
    const Bytes    data{'n', 'e', 'w'};
    write_plain_file(target, old);
    nocturne::StagedFile staged{target, nocturne::FileAccess::OwnerOnly, data};
    {
        // As fopen() opens a file: reading and writing shared, deleting not.
        const ScopedHandle reader{open_shared(target, FILE_SHARE_READ | FILE_SHARE_WRITE)};
        REQUIRE(reader.h != INVALID_HANDLE_VALUE);
        try {
            staged.prepare_commit();
            FAIL("prepare_commit accepted a target that cannot be replaced");
        } catch (const nocturne::UnusableTargetError& e) {
            FAIL(std::string{"a target in use is refused as unusable: "} + e.what());
        } catch (const nocturne::IOError& e) {
            CHECK_THAT(e.what(), ContainsSubstring("open in another program"));
        }
        CHECK(file_bytes(target) == old);
    }
    // Once the other handle is closed, the same staged file goes through.
    staged.prepare_commit();
    staged.commit();
    CHECK(file_bytes(target) == data);
    CHECK(entries_of(dir.path()) == std::vector<std::string>{"plain.txt"});
}

TEST_CASE("StagedFile::prepare_commit holds the target, and commit replaces it although it is open",
          "[file_io][staged]") {
    ScratchDir dir;
    DWORD      fs_flags = 0;
    {
        const ScopedHandle d{::CreateFileW(dir.path().c_str(), FILE_READ_ATTRIBUTES,
                                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                           OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr)};
        REQUIRE(d.h != INVALID_HANDLE_VALUE);
        REQUIRE(::GetVolumeInformationByHandleW(d.h, nullptr, 0, nullptr, nullptr, &fs_flags, nullptr, 0));
    }
    if ((fs_flags & FILE_SUPPORTS_POSIX_UNLINK_RENAME) == 0) {
        SKIP("the temporary directory's file system has no POSIX rename semantics");
    }

    const fs::path target = dir.path() / "plain.txt";
    const Bytes    old{'o', 'l', 'd'};
    const Bytes    data{'n', 'e', 'w'};
    write_plain_file(target, old);
    nocturne::StagedFile staged{target, nocturne::FileAccess::OwnerOnly, data};
    staged.prepare_commit();

    // Held: nothing can open the target without letting it be replaced.
    {
        const ScopedHandle blocked{open_shared(target, FILE_SHARE_READ | FILE_SHARE_WRITE)};
        const DWORD        error = ::GetLastError();
        CHECK(blocked.h == INVALID_HANDLE_VALUE);
        CHECK(error == ERROR_SHARING_VIOLATION);
    }
    // A reader that shares delete may open it, and does not stop the rename.
    const ScopedHandle reader{open_shared(target, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)};
    REQUIRE(reader.h != INVALID_HANDLE_VALUE);
    staged.commit();
    CHECK(file_bytes(target) == data);
    std::array<char, 8> buf{};
    DWORD               got = 0;
    REQUIRE(::ReadFile(reader.h, buf.data(), static_cast<DWORD>(buf.size()), &got, nullptr));
    CHECK(std::string(buf.data(), got) == "old");  // The reader keeps the file it opened.

    // Released after the rename.
    const ScopedHandle after{open_shared(target, FILE_SHARE_READ)};
    CHECK(after.h != INVALID_HANDLE_VALUE);
    CHECK(entries_of(dir.path()) == std::vector<std::string>{"plain.txt"});
}

TEST_CASE("StagedFile without POSIX rename refuses a target that is open at all, then holds it exclusively",
          "[file_io][staged][fs-quirks]") {
    // FAT, exFAT and SMB shares have only the classic rename, which cannot
    // replace a file that is open, whatever the opener shares. A reader
    // that shares delete used to pass prepare_commit() and then stop the
    // rename after decrypt had recorded the replay counter: the message was
    // lost.
    const QuirksScope quirks{nocturne::testing::FileSystemQuirks{.no_posix_rename = true}};
    ScratchDir        dir;
    const fs::path    target = dir.path() / "plain.txt";
    const Bytes       old{'o', 'l', 'd'};
    const Bytes       data{'n', 'e', 'w'};
    write_plain_file(target, old);
    nocturne::StagedFile staged{target, nocturne::FileAccess::OwnerOnly, data};
    {
        const ScopedHandle reader{open_shared(target, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)};
        REQUIRE(reader.h != INVALID_HANDLE_VALUE);
        try {
            staged.prepare_commit();
            FAIL("prepare_commit accepted an open target that a classic rename cannot replace");
        } catch (const nocturne::UnusableTargetError& e) {
            FAIL(std::string{"a target in use is refused as unusable: "} + e.what());
        } catch (const nocturne::IOError& e) {
            CHECK_THAT(e.what(), ContainsSubstring("open in another program"));
        }
        CHECK(file_bytes(target) == old);
    }

    // Once the reader is gone, the target is held exclusively until the
    // rename: no program can open it to read, write or delete it, not even
    // sharing everything.
    staged.prepare_commit();
    {
        const ScopedHandle blocked{open_shared(target, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)};
        const DWORD        error = ::GetLastError();
        CHECK(blocked.h == INVALID_HANDLE_VALUE);
        CHECK(error == ERROR_SHARING_VIOLATION);
    }
    staged.commit();
    CHECK(file_bytes(target) == data);
    CHECK(owner_only(target));
    const ScopedHandle after{open_shared(target, FILE_SHARE_READ)};  // Released.
    CHECK(after.h != INVALID_HANDLE_VALUE);

    // A new name: nothing to hold, and the classic rename creates it.
    const fs::path fresh = dir.path() / "fresh.txt";
    nocturne::StagedFile staged_fresh{fresh, nocturne::FileAccess::OwnerOnly, data};
    staged_fresh.prepare_commit();
    staged_fresh.commit();
    CHECK(file_bytes(fresh) == data);
    CHECK(entries_of(dir.path()) == std::vector<std::string>{"fresh.txt", "plain.txt"});
}
#else
TEST_CASE("check_replaceable_target refuses devices, FIFOs and links to them",
          "[file_io][staged]") {
    ScratchDir dir;
    CHECK_THROWS_AS(nocturne::check_replaceable_target("/dev/null"), nocturne::UnusableTargetError);

    const fs::path fifo = dir.path() / "fifo";
    REQUIRE(::mkfifo(fifo.c_str(), 0600) == 0);
    CHECK_THROWS_AS(nocturne::check_replaceable_target(fifo), nocturne::UnusableTargetError);

    // A link is followed for this check: one to a device is refused, one to
    // a regular file or to nothing is fine (the rename replaces the link).
    fs::create_symlink("/dev/null", dir.path() / "to-null");
    CHECK_THROWS_WITH(nocturne::check_replaceable_target(dir.path() / "to-null"),
                      ContainsSubstring("links to a device"));
    write_plain_file(dir.path() / "plain.txt", Bytes{1});
    fs::create_symlink(dir.path() / "plain.txt", dir.path() / "to-plain");
    CHECK_NOTHROW(nocturne::check_replaceable_target(dir.path() / "to-plain"));
    fs::create_symlink(dir.path() / "nothing", dir.path() / "dangling");
    CHECK_NOTHROW(nocturne::check_replaceable_target(dir.path() / "dangling"));
}

TEST_CASE("StagedFile::prepare_commit refuses a FIFO at the target and leaves it alone",
          "[file_io][staged]") {
    ScratchDir     dir;
    const fs::path fifo = dir.path() / "fifo";
    REQUIRE(::mkfifo(fifo.c_str(), 0600) == 0);
    {
        nocturne::StagedFile staged{fifo, nocturne::FileAccess::OwnerOnly, Bytes{1, 2, 3}};
        CHECK_THROWS_AS(staged.prepare_commit(), nocturne::UnusableTargetError);
    }
    CHECK(fs::is_fifo(fifo));
    CHECK(entries_of(dir.path()) == std::vector<std::string>{"fifo"});
}

TEST_CASE("check_replaceable_target refuses a regular file that is a standard stream",
          "[file_io][staged]") {
    // What /dev/stdout resolves to when standard output is redirected to a
    // file: a rename would replace the name and never reach the stream.
    ScratchDir     dir;
    const fs::path file = dir.path() / "stream.txt";
    write_plain_file(file, Bytes{1});
    CHECK_NOTHROW(nocturne::check_replaceable_target(file));

    struct StdinFrom {  // Standard input reads `file` until the scope ends.
        int saved = ::dup(0);
        explicit StdinFrom(const fs::path& p) {
            const int fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
            REQUIRE(saved >= 0);
            REQUIRE(fd >= 0);
            REQUIRE(::dup2(fd, 0) == 0);
            ::close(fd);
        }
        ~StdinFrom() {
            if (saved >= 0) {
                ::dup2(saved, 0);
                ::close(saved);
            }
        }
        StdinFrom(const StdinFrom&)            = delete;
        StdinFrom& operator=(const StdinFrom&) = delete;
    } const stdin_from{file};
    CHECK_THROWS_WITH(nocturne::check_replaceable_target(file), ContainsSubstring("standard input"));
}
#endif

TEST_CASE("read_all with a cap reads up to the cap and refuses one byte more",
          "[file_io][limits]") {
    ScratchDir     dir;
    const fs::path p = dir.path() / "input.bin";
    write_plain_file(p, Bytes(100, 0x42));

    CHECK(nocturne::read_all(p, 100) == Bytes(100, 0x42));
    CHECK_THROWS_WITH(nocturne::read_all(p, 99), ContainsSubstring("exceeds the 99-byte limit"));
    CHECK_THROWS_AS(nocturne::read_all(p, 99), nocturne::IOError);
    CHECK(nocturne::read_all(p) == Bytes(100, 0x42));  // Within the default cap.

    const fs::path empty = dir.path() / "empty.bin";
    write_plain_file(empty, Bytes{});
    CHECK(nocturne::read_all(empty, 0).empty());

    CHECK_THROWS_AS(nocturne::read_all(dir.path() / "absent.bin", 100), nocturne::IOError);
}

TEST_CASE("the one-argument read_all is capped too", "[file_io][limits]") {
    ScratchDir     dir;
    const fs::path p = dir.path() / "large.bin";
    { std::ofstream create{p, std::ios::binary}; }
    std::error_code ec;
    fs::resize_file(p, nocturne::kReadAllDefaultMaxBytes + 1, ec);
    if (ec) SKIP("cannot create a " << nocturne::kReadAllDefaultMaxBytes + 1 << "-byte file: " << ec.message());

    // It used to read a file of any size, and a stream until it ended or
    // memory ran out (Review CLI-5 / XC-6).
    CHECK_THROWS_WITH(nocturne::read_all(p), ContainsSubstring("exceeds the 67108864-byte limit"));
}

TEST_CASE("read_all_into reads a file into the caller's buffer and refuses one byte more",
          "[file_io][limits][secrets]") {
    ScratchDir     dir;
    const fs::path p = dir.path() / "key.bin";
    write_plain_file(p, Bytes{1, 2, 3, 4});

    std::array<std::uint8_t, 4> exact{};
    CHECK(nocturne::read_all_into(p, exact) == 4);
    CHECK(exact == std::array<std::uint8_t, 4>{1, 2, 3, 4});

    std::array<std::uint8_t, 6> roomy{};
    roomy.fill(0xEE);
    CHECK(nocturne::read_all_into(p, roomy) == 4);
    CHECK(roomy == std::array<std::uint8_t, 6>{1, 2, 3, 4, 0xEE, 0xEE});  // The rest is left alone.

    std::array<std::uint8_t, 3> small{};
    small.fill(0xEE);
    CHECK_THROWS_WITH(nocturne::read_all_into(p, small), ContainsSubstring("exceeds the 3-byte limit"));
    CHECK(small == std::array<std::uint8_t, 3>{});  // Wiped on failure.

    const fs::path empty = dir.path() / "empty.bin";
    write_plain_file(empty, Bytes{});
    CHECK(nocturne::read_all_into(empty, exact) == 0);
    CHECK_THROWS_AS(nocturne::read_all_into(dir.path() / "absent.bin", exact), nocturne::IOError);
}

#ifdef _WIN32
TEST_CASE("read_all reads a pipe to its end and bounds it", "[file_io][limits]") {
    // A named pipe whose server writes `data` and then closes its end: the
    // client sees the end of the input as ERROR_BROKEN_PIPE.
    const auto serve = [](const std::wstring& name, const Bytes& data) {
        HANDLE pipe = ::CreateNamedPipeW(name.c_str(), PIPE_ACCESS_OUTBOUND,
                                         PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1,
                                         64 * 1024, 64 * 1024, 0, nullptr);
        REQUIRE(pipe != INVALID_HANDLE_VALUE);
        return std::thread{[pipe, &data] {
            if (::ConnectNamedPipe(pipe, nullptr) || ::GetLastError() == ERROR_PIPE_CONNECTED) {
                for (std::size_t off = 0; off < data.size();) {
                    DWORD       written = 0;
                    const DWORD chunk   = static_cast<DWORD>(std::min<std::size_t>(data.size() - off, 4096));
                    if (!::WriteFile(pipe, data.data() + off, chunk, &written, nullptr)) break;
                    off += written;
                }
                ::FlushFileBuffers(pipe);
            }
            ::CloseHandle(pipe);
        }};
    };
    std::array<std::uint8_t, 8> rnd{};
    randombytes_buf(rnd.data(), rnd.size());
    std::wstring name = LR"(\\.\pipe\nkx-file-io-)";
    for (const std::uint8_t b : rnd) name += static_cast<wchar_t>(L'a' + (b % 26));

    Bytes data(200 * 1024);  // Several chunks: the buffer has to grow.
    for (std::size_t i = 0; i < data.size(); ++i) data[i] = static_cast<std::uint8_t>(i * 7);

    std::thread server = serve(name, data);
    CHECK(nocturne::read_all(name, data.size()) == data);
    server.join();

    server = serve(name + L"-over", data);
    CHECK_THROWS_WITH(nocturne::read_all(name + L"-over", data.size() - 1),
                      ContainsSubstring("exceeds the 204799-byte limit"));
    server.join();

    CHECK(nocturne::read_all("NUL", 16).empty());
}
#endif

#ifndef _WIN32
TEST_CASE("read_all refuses a huge file before allocating for it", "[file_io][limits]") {
    ScratchDir     dir;
    const fs::path p = dir.path() / "huge.bin";
    { std::ofstream create{p, std::ios::binary}; }
    std::error_code ec;
    fs::resize_file(p, std::uintmax_t{64} << 30, ec);  // 64 GiB, sparse: no disk space used.
    if (ec) SKIP("this file system cannot hold a sparse 64 GiB file: " << ec.message());

    // Reading this whole used to mean a 64 GiB allocation.
    CHECK_THROWS_WITH(nocturne::read_all(p, 1024 * 1024),
                      ContainsSubstring("exceeds the 1048576-byte limit"));
}

TEST_CASE("read_all bounds a stream that reports no size", "[file_io][limits]") {
    // /dev/zero never ends, so only the bounded read stops it.
    CHECK_THROWS_WITH(nocturne::read_all("/dev/zero", 4096),
                      ContainsSubstring("exceeds the 4096-byte limit"));
    CHECK_THROWS_WITH(nocturne::read_all("/dev/zero"), ContainsSubstring("exceeds the 67108864-byte limit"));
    CHECK(nocturne::read_all("/dev/null", 4096).empty());

    std::array<std::uint8_t, 64> key{};
    CHECK_THROWS_WITH(nocturne::read_all_into("/dev/zero", key), ContainsSubstring("exceeds the 64-byte limit"));
    CHECK(nocturne::read_all_into("/dev/null", key) == 0);
}
#endif
