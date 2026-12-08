/// @file test_cli_options.cpp
/// @brief The FileHSM passphrase reaches FileHSM in-process, never through
///        the environment (NKX-AUD-017), and global options work on either
///        side of the subcommand (NKX-AUD-019).

#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "cli/global_options.hpp"
#include "cli/passphrase.hpp"
#include "hsm/inline/file_hsm.hpp"
#include "security/inline/audit_logger.hpp"

#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iterator>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>

#include <sodium.h>

#include <fcntl.h>
#ifdef _WIN32
#  include <io.h>
#else
#  include <sys/stat.h>
#  include <termios.h>
#  include <unistd.h>
#endif

namespace fs = std::filesystem;
using Catch::Matchers::ContainsSubstring;
using nocturne::cli::SecretPassphrase;

namespace {

constexpr const char* kPassEnv = "NOCTURNE_HSM_PASSPHRASE";

/// A fresh directory under the system temp directory, removed with its
/// contents at the end of the test.
class ScratchDir {
  public:
    ScratchDir() {
        nocturne::check_sodium();
        std::array<std::uint8_t, 8> rnd{};
        randombytes_buf(rnd.data(), rnd.size());
        static constexpr std::string_view kHex = "0123456789abcdef";
        std::string name = "nkx-cli-opts-";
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

void write_text(const fs::path& p, std::string_view text) {
    std::ofstream f{p, std::ios::binary | std::ios::trunc};
    f.write(text.data(), static_cast<std::streamsize>(text.size()));
    REQUIRE(f.good());
}

std::string text_of(const fs::path& p) {
    std::ifstream f{p, std::ios::binary};
    return std::string{std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()};
}

/// Sets (or, with nullptr, removes) an environment variable for a scope.
class ScopedEnv {
  public:
    ScopedEnv(const char* name, const char* value) : name_{name} {
        if (const char* old = std::getenv(name)) old_ = old;
        set(value);
    }
    ~ScopedEnv() { set(old_ ? old_->c_str() : nullptr); }
    ScopedEnv(const ScopedEnv&)            = delete;
    ScopedEnv& operator=(const ScopedEnv&) = delete;

  private:
    void set(const char* value) const {
#ifdef _WIN32
        ::_putenv_s(name_, value != nullptr ? value : "");  // "" removes it.
#else
        if (value != nullptr) ::setenv(name_, value, 1);
        else                  ::unsetenv(name_);
#endif
    }

    const char*                name_;
    std::optional<std::string> old_;
};

/// argv the way main() gets it: writable, NUL-terminated strings.
class Argv {
  public:
    Argv(std::initializer_list<std::string_view> args) {
        for (const std::string_view a : args) {
            storage_.emplace_back(a.begin(), a.end());
            storage_.back().push_back('\0');
        }
        for (auto& s : storage_) pointers_.push_back(s.data());
    }
    // A copy's pointers would still point into the original's strings.
    Argv(const Argv&)            = delete;
    Argv& operator=(const Argv&) = delete;
    Argv(Argv&&)                 = default;
    Argv& operator=(Argv&&)      = default;
    ~Argv()                      = default;

    [[nodiscard]] int    argc() const noexcept { return static_cast<int>(pointers_.size()); }
    [[nodiscard]] char** argv() noexcept { return pointers_.data(); }
    /// Every byte the argument held, NUL terminator excluded.
    [[nodiscard]] std::string_view bytes(std::size_t i) const noexcept {
        return {storage_[i].data(), storage_[i].size() - 1};
    }

  private:
    std::vector<std::vector<char>> storage_;
    std::vector<char*>             pointers_;
};

// Descriptor calls under one name on both platforms.
#ifdef _WIN32
int       fd_pipe(int (&fds)[2]) { return ::_pipe(fds, 64 * 1024, _O_BINARY); }
int       fd_open_read(const fs::path& p) { return ::_wopen(p.c_str(), _O_RDONLY | _O_BINARY); }
int       fd_dup(int fd) { return ::_dup(fd); }
int       fd_dup2(int from, int to) { return ::_dup2(from, to) == 0 ? to : -1; }
int       fd_close(int fd) { return ::_close(fd); }
long long fd_write(int fd, std::string_view s) { return ::_write(fd, s.data(), static_cast<unsigned>(s.size())); }
long long fd_read(int fd, char* buf, std::size_t n) { return ::_read(fd, buf, static_cast<unsigned>(n)); }
#else
int       fd_pipe(int (&fds)[2]) { return ::pipe(fds); }
int       fd_open_read(const fs::path& p) { return ::open(p.c_str(), O_RDONLY | O_CLOEXEC); }
int       fd_dup(int fd) { return ::dup(fd); }
int       fd_dup2(int from, int to) { return ::dup2(from, to); }
int       fd_close(int fd) { return ::close(fd); }
long long fd_write(int fd, std::string_view s) { return ::write(fd, s.data(), s.size()); }
long long fd_read(int fd, char* buf, std::size_t n) { return ::read(fd, buf, n); }
#endif

/// Puts @p fd on descriptor @p target for a scope, then restores what was
/// there. The caller may close @p fd once this is built.
class Redirect {
  public:
    Redirect(int target, int fd) : target_{target}, saved_{fd_dup(target)} {
        REQUIRE(saved_ >= 0);
        REQUIRE(fd_dup2(fd, target) == target);
    }
    ~Redirect() {
        fd_dup2(saved_, target_);
        fd_close(saved_);
    }
    Redirect(const Redirect&)            = delete;
    Redirect& operator=(const Redirect&) = delete;

  private:
    int target_;
    int saved_;
};

/// Puts @p fd on standard input (descriptor 0) for a scope.
class StdinFrom : public Redirect {
  public:
    explicit StdinFrom(int fd) : Redirect{0, fd} {}
};

/// Everything left on descriptor @p fd, standard input by default.
std::string rest_of_stdin(int fd = 0) {
    std::string rest;
    char        buf[256];
    for (long long n = 0; (n = fd_read(fd, buf, sizeof buf)) > 0;) rest.append(buf, static_cast<std::size_t>(n));
    return rest;
}

/// An `NCHSM2` envelope, the format filehsm_secure_storage decodes.
std::vector<std::uint8_t> make_nchsm2(const std::array<std::uint8_t, crypto_sign_SECRETKEYBYTES>& sk,
                                      std::string_view pass) {
    namespace ss = filehsm_secure_storage;
    std::array<std::uint8_t, ss::SALT_LEN>                                  salt{};
    std::array<std::uint8_t, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES>  npub{};
    std::array<std::uint8_t, crypto_aead_xchacha20poly1305_ietf_KEYBYTES>   key{};
    randombytes_buf(salt.data(), salt.size());
    randombytes_buf(npub.data(), npub.size());
    REQUIRE(crypto_pwhash(key.data(), key.size(), pass.data(), pass.size(), salt.data(),
                          crypto_pwhash_OPSLIMIT_INTERACTIVE, crypto_pwhash_MEMLIMIT_INTERACTIVE,
                          crypto_pwhash_ALG_DEFAULT) == 0);

    std::vector<std::uint8_t> out(ss::MAGIC, ss::MAGIC + ss::MAGIC_LEN);
    out.insert(out.end(), salt.begin(), salt.end());
    out.insert(out.end(), npub.begin(), npub.end());
    const std::size_t ct_at = out.size();
    out.resize(ct_at + sk.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES);
    unsigned long long ct_len = 0;
    REQUIRE(crypto_aead_xchacha20poly1305_ietf_encrypt(out.data() + ct_at, &ct_len, sk.data(), sk.size(),
                                                       nullptr, 0, nullptr, npub.data(), key.data()) == 0);
    sodium_memzero(key.data(), key.size());
    return out;
}

}  // namespace

TEST_CASE("FileHSM opens an NCHSM2 key with a passphrase passed in-process",
          "[cli][passphrase]") {
    nocturne::check_sodium();
    const ScopedEnv no_env{kPassEnv, nullptr};

    std::array<std::uint8_t, crypto_sign_PUBLICKEYBYTES> pk{};
    std::array<std::uint8_t, crypto_sign_SECRETKEYBYTES> sk{};
    REQUIRE(crypto_sign_keypair(pk.data(), sk.data()) == 0);
    ScratchDir     dir;
    const fs::path key_file = dir.path() / "signer.nchsm2";
    const auto     blob     = make_nchsm2(sk, "correct horse battery");
    sodium_memzero(sk.data(), sk.size());
    write_text(key_file, std::string_view{reinterpret_cast<const char*>(blob.data()), blob.size()});

    // No SECTIONs: each would rerun the Argon2id derivation above.
    {
        INFO("the right passphrase opens it, and the environment stays untouched");
        FileHSM hsm{key_file, std::string_view{"correct horse battery"}};
        CHECK(hsm.get_public_key() == pk);
        CHECK(std::getenv(kPassEnv) == nullptr);
    }
    {
        INFO("a wrong passphrase is refused");
        CHECK_THROWS_AS(FileHSM(key_file, std::string_view{"wrong"}), nocturne::HSMError);
    }
    {
        INFO("with no passphrase at all, the error names the safe sources");
        CHECK_THROWS_WITH(FileHSM(key_file), ContainsSubstring("--hsm-pass-file"));
    }
    {
        INFO("NOCTURNE_HSM_PASSPHRASE set by the operator still works");
        const ScopedEnv env{kPassEnv, "correct horse battery"};
        FileHSM         hsm{key_file};
        CHECK(hsm.get_public_key() == pk);
    }
    {
        INFO("an explicit passphrase wins over the environment");
        const ScopedEnv env{kPassEnv, "wrong"};
        FileHSM         hsm{key_file, std::string_view{"correct horse battery"}};
        CHECK(hsm.get_public_key() == pk);
    }
}

TEST_CASE("an NCHSM2 key is decrypted straight into the caller's buffer",
          "[cli][passphrase][secrets]") {
    namespace ss = filehsm_secure_storage;
    nocturne::check_sodium();
    using Sk = std::array<std::uint8_t, crypto_sign_SECRETKEYBYTES>;
    std::array<std::uint8_t, crypto_sign_PUBLICKEYBYTES> pk{};
    Sk                                                   sk{};
    REQUIRE(crypto_sign_keypair(pk.data(), sk.data()) == 0);
    const auto blob = make_nchsm2(sk, "pw");
    Sk         untouched{};
    untouched.fill(0xEE);

    Sk out = untouched;
    INFO("a raw key is no envelope: nothing is decrypted, and the buffer is left alone");
    CHECK_FALSE(ss::decrypt_sk_with_passphrase(sk, out, std::string_view{"pw"}));
    CHECK(out == untouched);

    CHECK(ss::decrypt_sk_with_passphrase(blob, out, std::string_view{"pw"}));
    CHECK(out == sk);

    out = untouched;
    CHECK_THROWS_WITH(ss::decrypt_sk_with_passphrase(blob, out, std::string_view{"wrong"}),
                      ContainsSubstring("decryption failed"));
    CHECK(out == Sk{});  // No key material is left behind.

    const std::vector<std::uint8_t> truncated(blob.begin(), blob.begin() + 30);
    CHECK_THROWS_WITH(ss::decrypt_sk_with_passphrase(truncated, out, std::string_view{"pw"}),
                      ContainsSubstring("truncated"));
    sodium_memzero(sk.data(), sk.size());
    sodium_memzero(out.data(), out.size());
}

TEST_CASE("FileHSM loads a raw 64-byte key and refuses other sizes", "[cli][secrets]") {
    nocturne::check_sodium();
    std::array<std::uint8_t, crypto_sign_PUBLICKEYBYTES> pk{};
    std::array<std::uint8_t, crypto_sign_SECRETKEYBYTES> sk{};
    REQUIRE(crypto_sign_keypair(pk.data(), sk.data()) == 0);
    ScratchDir     dir;
    const fs::path raw = dir.path() / "sender_ed25519_sk.bin";
    write_text(raw, std::string_view{reinterpret_cast<const char*>(sk.data()), sk.size()});
    sodium_memzero(sk.data(), sk.size());

    FileHSM hsm{raw};
    CHECK(hsm.get_public_key() == pk);

    const fs::path odd = dir.path() / "odd.bin";
    write_text(odd, std::string(crypto_sign_SECRETKEYBYTES + 1, 'k'));
    CHECK_THROWS_WITH(FileHSM(odd), ContainsSubstring("size mismatch"));

    const fs::path big = dir.path() / "big.bin";
    write_text(big, std::string(4097, 'k'));
    CHECK_THROWS_WITH(FileHSM(big), ContainsSubstring("exceeds the 4096-byte limit"));
}

TEST_CASE("the audit log reads its signing key and its anchor with a cap",
          "[cli][audit][limits]") {
    nocturne::check_sodium();
    ScratchDir dir;
    std::array<std::uint8_t, crypto_sign_PUBLICKEYBYTES> pk{};
    std::array<std::uint8_t, crypto_sign_SECRETKEYBYTES> sk{};
    REQUIRE(crypto_sign_keypair(pk.data(), sk.data()) == 0);
    const fs::path key = dir.path() / "audit_sk.bin";
    write_text(key, std::string_view{reinterpret_cast<const char*>(sk.data()), sk.size()});
    sodium_memzero(sk.data(), sk.size());
    const auto log_with = [&](const std::string& name, const std::optional<fs::path>& sign_key,
                              const std::optional<fs::path>& anchor) {
        const fs::path log = dir.path() / name;
        audit_log::AuditLogger{log, sign_key, anchor, std::nullopt}.log(audit_log::Severity::INFO,
                                                                          "CAT", "SUB", "record");
        return log;
    };

    INFO("a 64-byte key signs every record");
    CHECK(audit_log::verify_chain(log_with("signed.jsonl", key, std::nullopt), pk).ok);

    INFO("an anchor up to the cap is recorded; a larger one is not even read");
    const fs::path anchor = dir.path() / "tsa.token";
    write_text(anchor, std::string(audit_log::AuditLogger::kMaxAnchorBytes, 'a'));
    CHECK_THAT(text_of(log_with("anchored.jsonl", std::nullopt, anchor)),
               ContainsSubstring("\"cat\":\"ANCHOR\""));
    write_text(anchor, std::string(audit_log::AuditLogger::kMaxAnchorBytes + 1, 'a'));
    const fs::path big = log_with("big-anchor.jsonl", std::nullopt, anchor);
    CHECK(text_of(big).find("ANCHOR") == std::string::npos);
    CHECK(audit_log::verify_chain(big).ok);

#ifndef _WIN32
    INFO("an endless key or anchor is refused at the cap, not read until memory runs out");
    const fs::path endless = log_with("endless.jsonl", fs::path{"/dev/zero"}, fs::path{"/dev/zero"});
    CHECK(text_of(endless).find("ANCHOR") == std::string::npos);
    CHECK(text_of(endless).find("\"sig\"") == std::string::npos);
#endif
}

TEST_CASE("--hsm-pass-file reads the first line of a file or of standard input",
          "[cli][passphrase]") {
    ScratchDir     dir;
    const fs::path f = dir.path() / "hsm.pass";
    const auto     read = [&](std::string_view content) {
        write_text(f, content);
        return std::string{SecretPassphrase::read_from_file(f).view()};
    };

    CHECK(read("s3cret") == "s3cret");
    CHECK(read("s3cret\n") == "s3cret");
    CHECK(read("s3cret\r\n") == "s3cret");
    CHECK(read("first line\nsecond line\n") == "first line");

    const std::string longest(SecretPassphrase::kMaxBytes, 'p');
    CHECK(read(longest + "\n") == longest);
    CHECK_THROWS_WITH(read(longest + "p"), ContainsSubstring("exceeds the 4096-byte limit"));

    CHECK_THROWS_WITH(read(""), ContainsSubstring("empty passphrase"));
    CHECK_THROWS_WITH(read("\n"), ContainsSubstring("empty passphrase"));
    CHECK_THROWS_WITH(SecretPassphrase::read_from_file(dir.path() / "absent.pass"),
                      ContainsSubstring("cannot open"));
}

TEST_CASE("a passphrase file is taken as UTF-8: a byte order mark is dropped, UTF-16 refused",
          "[cli][passphrase]") {
    // Notepad and `Out-File -Encoding utf8` write a UTF-8 BOM, PowerShell
    // 5.1's `>` writes UTF-16LE. Both used to become part of the passphrase,
    // and the right passphrase was refused as 'decryption failed' (CLI-4).
    ScratchDir     dir;
    const fs::path f    = dir.path() / "hsm.pass";
    const auto     read = [&](std::string_view content) {
        write_text(f, content);
        return std::string{SecretPassphrase::read_from_file(f).view()};
    };
    using namespace std::string_view_literals;

    CHECK(read("\xEF\xBB\xBFs3cret\r\n"sv) == "s3cret");
    CHECK(read("\xEF\xBB\xBF\xC5\x9F" "ifre\n"sv) == "\xC5\x9F" "ifre");  // UTF-8 "şifre"
    CHECK_THROWS_WITH(read("\xEF\xBB\xBF\n"sv), ContainsSubstring("empty passphrase"));
    CHECK_THROWS_WITH(read("\xFF\xFEs\0e\0c\0\r\0\n\0"sv), ContainsSubstring("UTF-16"));
    CHECK_THROWS_WITH(read("\xFE\xFF\0s\0e\0c\0\r\0\n"sv), ContainsSubstring("UTF-16"));
    CHECK_THROWS_WITH(read("s\0e\0c\0\r\0\n\0"sv), ContainsSubstring("NUL byte"));

    // The same rules apply to standard input: PowerShell may put a BOM
    // first when it pipes the passphrase in.
    int fds[2] = {-1, -1};
    REQUIRE(fd_pipe(fds) == 0);
    REQUIRE(fd_write(fds[1], "\xEF\xBB\xBFpass\nrest"sv) == 12);
    fd_close(fds[1]);
    const StdinFrom stdin_from{fds[0]};
    fd_close(fds[0]);
    CHECK(SecretPassphrase::read_from_file("-").view() == "pass");
    CHECK(rest_of_stdin() == "rest");
}

TEST_CASE("--hsm-pass-file - takes one line of standard input and leaves the rest",
          "[cli][passphrase]") {
    // It used to read up to 4097 bytes at once and drop what followed the
    // line: a plaintext piped after the passphrase was lost (Review CLI-2).
    for (const std::string_view input : {std::string_view{"pass\nPAYLOAD"},
                                         std::string_view{"pass\r\nPAYLOAD\nmore\n"}}) {
        CAPTURE(input);
        int fds[2] = {-1, -1};
        REQUIRE(fd_pipe(fds) == 0);
        REQUIRE(fd_write(fds[1], input) == static_cast<long long>(input.size()));
        fd_close(fds[1]);
        const StdinFrom stdin_from{fds[0]};
        fd_close(fds[0]);

        CHECK(SecretPassphrase::read_from_file("-").view() == "pass");
        CHECK(rest_of_stdin() == input.substr(input.find('\n') + 1));
    }
}

TEST_CASE("a file redirected to standard input is recognised by its name",
          "[cli][passphrase]") {
    ScratchDir     dir;
    const fs::path redirected = dir.path() / "pass_and_msg";
    const fs::path other      = dir.path() / "msg.txt";
    write_text(redirected, "pass\nmessage\n");
    write_text(other, "message\n");
    {
        const int fd = fd_open_read(redirected);
        REQUIRE(fd >= 0);
        const StdinFrom stdin_from{fd};
        fd_close(fd);
        CHECK(nocturne::cli::names_redirected_stdin_file(redirected));
        CHECK_FALSE(nocturne::cli::names_redirected_stdin_file(other));
#ifdef __linux__
        CHECK(nocturne::cli::names_redirected_stdin_file("/dev/stdin"));
#endif
    }
    int fds[2] = {-1, -1};
    REQUIRE(fd_pipe(fds) == 0);
    {
        const StdinFrom stdin_from{fds[0]};
        CHECK_FALSE(nocturne::cli::names_redirected_stdin_file(redirected));  // A pipe is no file.
    }
    fd_close(fds[0]);
    fd_close(fds[1]);
}

#ifndef _WIN32
TEST_CASE("--hsm-pass-file - on a terminal prompts and reads with echo off",
          "[cli][passphrase][tty]") {
    // It used to read the terminal as it was: no prompt, and every typed
    // character echoed to the screen (Review CLI-3).
    const int master = ::posix_openpt(O_RDWR | O_NOCTTY);
    if (master < 0) SKIP("no pseudo-terminal: " << std::strerror(errno));
    REQUIRE(::grantpt(master) == 0);
    REQUIRE(::unlockpt(master) == 0);
    const int slave = ::open(::ptsname(master), O_RDWR | O_NOCTTY);
    REQUIRE(slave >= 0);
    termios before{};
    REQUIRE(::tcgetattr(slave, &before) == 0);
    REQUIRE((before.c_lflag & ECHO) != 0);
    int err[2] = {-1, -1};
    REQUIRE(fd_pipe(err) == 0);

    std::string       passphrase;
    std::atomic<bool> echo_was_off{false};
    {
        const StdinFrom stdin_from{slave};
        const Redirect  stderr_to{2, err[1]};
        // Types the line once echo is off (or after 5 s, so a failure ends).
        const std::jthread typist{[&] {
            for (int i = 0; i < 500 && !echo_was_off; ++i) {
                termios t{};
                if (::tcgetattr(slave, &t) == 0 && (t.c_lflag & ECHO) == 0) echo_was_off = true;
                else std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
            (void)fd_write(master, "s3cret\n");
        }};
        passphrase = std::string{SecretPassphrase::read_from_file("-").view()};
    }
    fd_close(err[1]);
    const std::string prompt = rest_of_stdin(err[0]);
    fd_close(err[0]);
    termios after{};
    REQUIRE(::tcgetattr(slave, &after) == 0);
    REQUIRE(::fcntl(master, F_SETFL, O_NONBLOCK) == 0);
    char       echoed[64];
    const auto echoed_len = ::read(master, echoed, sizeof echoed);
    fd_close(slave);
    fd_close(master);

    CHECK(passphrase == "s3cret");
    CHECK(echo_was_off);
    CHECK_THAT(prompt, ContainsSubstring("passphrase: "));
    CHECK(after.c_lflag == before.c_lflag);  // Echo is back on.
    CHECK(echoed_len <= 0);                  // Nothing was echoed.
}
#else
namespace {
/// Types @p text into the console input buffer as key presses.
void type_into_console(HANDLE console, const std::wstring& text) {
    std::vector<INPUT_RECORD> keys;
    for (const wchar_t c : text) {
        for (const BOOL down : {TRUE, FALSE}) {
            INPUT_RECORD r{};
            r.EventType                        = KEY_EVENT;
            r.Event.KeyEvent.bKeyDown          = down;
            r.Event.KeyEvent.wRepeatCount      = 1;
            r.Event.KeyEvent.wVirtualKeyCode   = c == L'\r' ? VK_RETURN : 0;
            r.Event.KeyEvent.uChar.UnicodeChar = c;
            keys.push_back(r);
        }
    }
    DWORD written = 0;
    ::WriteConsoleInputW(console, keys.data(), static_cast<DWORD>(keys.size()), &written);
}
}  // namespace

TEST_CASE("--hsm-pass-file - on a console reads with echo off and returns UTF-8",
          "[cli][passphrase][tty]") {
    // It used to read the console as it was: no prompt, echo on, and the
    // bytes in the console code page instead of UTF-8 (Review CLI-3, CLI-4).
    const auto open_console_input = [] {
        return ::CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             nullptr, OPEN_EXISTING, 0, nullptr);
    };
    // The test's own console (possibly windowless), or a new one.
    HANDLE console   = open_console_input();
    bool   allocated = false;
    if (console == INVALID_HANDLE_VALUE) {
        if (!::AllocConsole()) SKIP("no console");
        allocated = true;
        console   = open_console_input();
    }
    struct ConsoleRelease {
        bool allocated;
        ~ConsoleRelease() {
            if (allocated) ::FreeConsole();
        }
    } const release{allocated};
    if (console == INVALID_HANDLE_VALUE) SKIP("cannot open the console input");
    const int fd = ::_open_osfhandle(reinterpret_cast<intptr_t>(console), _O_RDONLY | _O_BINARY);
    REQUIRE(fd >= 0);  // fd owns the handle from here on.
    DWORD before = 0;
    REQUIRE(::GetConsoleMode(console, &before));
    ::FlushConsoleInputBuffer(console);
    int err[2] = {-1, -1};
    REQUIRE(fd_pipe(err) == 0);

    // U+015F (s with cedilla) is 0x9F in code page 857, C5 9F in UTF-8.
    const std::wstring typed = std::wstring(1, wchar_t{0x015F}) + L"ifre\r";
    std::string        passphrase;
    std::atomic<bool>  echo_was_off{false};
    std::atomic<bool>  done{false};
    {
        const StdinFrom stdin_from{fd};
        const Redirect  stderr_to{2, err[1]};
        const std::jthread typist{[&] {
            for (int i = 0; i < 500 && !echo_was_off; ++i) {
                DWORD mode = 0;
                if (::GetConsoleMode(console, &mode) && (mode & ENABLE_ECHO_INPUT) == 0) echo_was_off = true;
                else std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
            type_into_console(console, typed);
            // Should the read miss that line, an Enter still ends it.
            for (int i = 0; i < 500 && !done; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
            if (!done) type_into_console(console, L"\r");
        }};
        try {
            passphrase = std::string{SecretPassphrase::read_from_file("-").view()};
        } catch (...) {
            done = true;
            throw;
        }
        done = true;
    }
    fd_close(err[1]);
    const std::string prompt = rest_of_stdin(err[0]);
    fd_close(err[0]);
    DWORD after = 0;
    REQUIRE(::GetConsoleMode(console, &after));
    fd_close(fd);

    CHECK(passphrase == "\xC5\x9F" "ifre");
    CHECK(echo_was_off);
    CHECK_THAT(prompt, ContainsSubstring("passphrase: "));
    CHECK(after == before);
}
#endif

TEST_CASE("a passphrase taken from argv is wiped there", "[cli][passphrase]") {
    Argv args{"nocturne-kx", "hunter2"};

    const auto pass = SecretPassphrase::take_from_arg(args.argv()[1]);

    CHECK(pass.view() == "hunter2");
    CHECK(args.bytes(1) == std::string(7, '\0'));

    Argv empty{"nocturne-kx", ""};
    CHECK_THROWS_WITH(SecretPassphrase::take_from_arg(empty.argv()[1]),
                      ContainsSubstring("empty"));
}

TEST_CASE("numeric options take a whole unsigned 32-bit number or nothing", "[cli][options]") {
    using nocturne::cli::parse_u32;
    CHECK(parse_u32("0") == 0U);
    CHECK(parse_u32("7") == 7U);
    CHECK(parse_u32("007") == 7U);
    CHECK(parse_u32("4294967295") == 4294967295U);
    // std::stoul + a cast took these: 4294967301 wrapped to 5 where long is
    // 64-bit, "-1" became ULONG_MAX, "7x" became 7 (Review CLI-8).
    for (const std::string_view bad : {"4294967296", "4294967301", "18446744073709551616", "-1", "-0", "+1",
                                       "7x", " 7", "7 ", "", "abc", "0x10", "1e3"}) {
        CAPTURE(bad);
        CHECK_FALSE(parse_u32(bad));
    }
}

TEST_CASE("global options are accepted before and after the subcommand",
          "[cli][options]") {
    std::ostringstream             warn;
    const std::vector<std::string> subcommand{"encrypt", "--in", "m.txt", "--out", "c.bin"};

    const auto check = [&](Argv argv) {
        const auto g = nocturne::cli::parse_global_options(argv.argc(), argv.argv(), warn);
        CHECK(g.args == subcommand);
        CHECK(g.audit_log == fs::path{"audit.jsonl"});
        CHECK(g.tpm_counter == fs::path{"counter.bin"});
        CHECK_FALSE(g.hsm_passphrase());
    };
    SECTION("before") {
        check({"nocturne-kx", "--audit-log", "audit.jsonl", "--tpm-counter", "counter.bin",
               "encrypt", "--in", "m.txt", "--out", "c.bin"});
    }
    SECTION("after") {
        check({"nocturne-kx", "encrypt", "--in", "m.txt", "--out", "c.bin",
               "--audit-log", "audit.jsonl", "--tpm-counter", "counter.bin"});
    }
    SECTION("on both sides and between the subcommand's own options") {
        check({"nocturne-kx", "--tpm-counter", "counter.bin", "encrypt", "--in", "m.txt",
               "--audit-log", "audit.jsonl", "--out", "c.bin"});
    }
    CHECK(warn.str().empty());

    Argv dangling{"nocturne-kx", "encrypt", "--tpm-counter"};
    CHECK_THROWS_WITH(nocturne::cli::parse_global_options(dangling.argc(), dangling.argv(), warn),
                      ContainsSubstring("missing value for --tpm-counter"));
}

TEST_CASE("--hsm-pass still works, is wiped from argv and never exported",
          "[cli][options][passphrase]") {
    const ScopedEnv    no_env{kPassEnv, nullptr};
    std::ostringstream warn;
    Argv               argv{"nocturne-kx", "--hsm-pass", "hunter2", "encrypt", "--in", "m.txt"};

    const auto g = nocturne::cli::parse_global_options(argv.argc(), argv.argv(), warn);

    REQUIRE(g.hsm_passphrase());
    CHECK(*g.hsm_passphrase() == "hunter2");
    CHECK(argv.bytes(2) == std::string(7, '\0'));
    CHECK(std::getenv(kPassEnv) == nullptr);
    CHECK_THAT(warn.str(), ContainsSubstring("deprecated"));
    CHECK(g.args == std::vector<std::string>{"encrypt", "--in", "m.txt"});
}

TEST_CASE("the HSM passphrase may come from one option only", "[cli][options][passphrase]") {
    ScratchDir     dir;
    const fs::path f = dir.path() / "hsm.pass";
    write_text(f, "from-file\n");
#ifndef _WIN32
    REQUIRE(::chmod(f.c_str(), 0600) == 0);  // Not readable by others: no warning.
#endif
    const std::string  file_arg = f.string();
    std::ostringstream warn;

    Argv from_file{"nocturne-kx", "--hsm-pass-file", file_arg, "memory-stats"};
    const auto g = nocturne::cli::parse_global_options(from_file.argc(), from_file.argv(), warn);
    REQUIRE(g.hsm_passphrase());
    CHECK(*g.hsm_passphrase() == "from-file");
    CHECK(warn.str().empty());

    Argv both{"nocturne-kx", "--hsm-pass-file", file_arg, "--hsm-pass", "x", "memory-stats"};
    CHECK_THROWS_WITH(nocturne::cli::parse_global_options(both.argc(), both.argv(), warn),
                      ContainsSubstring("give the HSM passphrase once"));
}

#ifndef _WIN32
TEST_CASE("a passphrase file that other users can read is used, with a warning",
          "[cli][passphrase]") {
    // It was used silently, while encrypt warns about a readable key file;
    // either one opens the key (Review CLI-11).
    ScratchDir     dir;
    const fs::path f = dir.path() / "hsm.pass";
    write_text(f, "pw\n");
    REQUIRE(::chmod(f.c_str(), 0644) == 0);
    std::ostringstream warn;
    CHECK(SecretPassphrase::read_from_file(f, &warn).view() == "pw");
    CHECK_THAT(warn.str(), ContainsSubstring("can be read by other users (mode 644)"));

    REQUIRE(::chmod(f.c_str(), 0600) == 0);
    std::ostringstream quiet;
    CHECK(SecretPassphrase::read_from_file(f, &quiet).view() == "pw");
    CHECK(quiet.str().empty());

    Argv       argv{"nocturne-kx", "--hsm-pass-file", f.string(), "memory-stats"};
    const auto g = nocturne::cli::parse_global_options(argv.argc(), argv.argv(), quiet);
    REQUIRE(::chmod(f.c_str(), 0640) == 0);
    Argv       group_readable{"nocturne-kx", "--hsm-pass-file", f.string(), "memory-stats"};
    const auto g2 = nocturne::cli::parse_global_options(group_readable.argc(), group_readable.argv(), quiet);
    CHECK(g.hsm_passphrase() == g2.hsm_passphrase());
    CHECK_THAT(quiet.str(), ContainsSubstring("can be read by other users (mode 640)"));
}
#endif

TEST_CASE("--hsm-pass=VALUE and --hsm-pass-file=PATH are taken, and argv is wiped",
          "[cli][options][passphrase]") {
    // Both forms used to fall through to the subcommand, which echoed the
    // whole token in "unknown argument: --hsm-pass=..." and left it in argv
    // (Review CLI-10).
    const ScopedEnv    no_env{kPassEnv, nullptr};
    std::ostringstream warn;
    Argv               inline_pass{"nocturne-kx", "encrypt", "--hsm-pass=hunter2", "--in", "m.txt"};
    const auto g = nocturne::cli::parse_global_options(inline_pass.argc(), inline_pass.argv(), warn);
    REQUIRE(g.hsm_passphrase());
    CHECK(*g.hsm_passphrase() == "hunter2");
    CHECK(inline_pass.bytes(2) == "--hsm-pass=" + std::string(7, '\0'));
    CHECK(g.args == std::vector<std::string>{"encrypt", "--in", "m.txt"});
    CHECK_THAT(warn.str(), ContainsSubstring("deprecated"));

    ScratchDir     dir;
    const fs::path f = dir.path() / "hsm.pass";
    write_text(f, "from-file\n");
    Argv       inline_file{"nocturne-kx", "--hsm-pass-file=" + f.string(), "memory-stats"};
    const auto from_file = nocturne::cli::parse_global_options(inline_file.argc(), inline_file.argv(), warn);
    REQUIRE(from_file.hsm_passphrase());
    CHECK(*from_file.hsm_passphrase() == "from-file");
    CHECK(from_file.args == std::vector<std::string>{"memory-stats"});

    // A second passphrase is refused, but still wiped from argv first.
    Argv twice{"nocturne-kx", "--hsm-pass-file", f.string(), "--hsm-pass=hunter2"};
    CHECK_THROWS_WITH(nocturne::cli::parse_global_options(twice.argc(), twice.argv(), warn),
                      ContainsSubstring("give the HSM passphrase once"));
    CHECK(twice.bytes(3) == "--hsm-pass=" + std::string(7, '\0'));
}

TEST_CASE("every passphrase source opens an NCHSM2 key through the global options",
          "[cli][passphrase]") {
    // The hand-off main() makes, argv -> GlobalOptions -> FileHSM, with a
    // real NCHSM2 envelope. cli_e2e.sh cannot cover it: it has no way to
    // write such an envelope (NKX-AUD-017(b)), so its passphrase cases sign
    // with a raw key that needs no passphrase (Review CLI-6).
    nocturne::check_sodium();
    const ScopedEnv no_env{kPassEnv, nullptr};
    std::array<std::uint8_t, crypto_sign_PUBLICKEYBYTES> pk{};
    std::array<std::uint8_t, crypto_sign_SECRETKEYBYTES> sk{};
    REQUIRE(crypto_sign_keypair(pk.data(), sk.data()) == 0);
    ScratchDir     dir;
    const fs::path key  = dir.path() / "signer.nchsm2";
    const auto     blob = make_nchsm2(sk, "correct horse");
    sodium_memzero(sk.data(), sk.size());
    write_text(key, std::string_view{reinterpret_cast<const char*>(blob.data()), blob.size()});
    const fs::path plain = dir.path() / "plain.pass";
    const fs::path bom   = dir.path() / "bom.pass";
    const fs::path wrong = dir.path() / "wrong.pass";
    write_text(plain, "correct horse\n");
    write_text(bom, "\xEF\xBB\xBF" "correct horse\r\n");
    write_text(wrong, "correct horses\n");

    std::ostringstream warn;
    const auto         signer_key_of = [&](Argv argv) {
        const auto g = nocturne::cli::parse_global_options(argv.argc(), argv.argv(), warn);
        return FileHSM{key, g.hsm_passphrase()}.get_public_key();
    };
    CHECK(signer_key_of({"nocturne-kx", "encrypt", "--hsm-pass-file", plain.string()}) == pk);
    CHECK(signer_key_of({"nocturne-kx", "--hsm-pass-file", bom.string(), "encrypt"}) == pk);
    CHECK(signer_key_of({"nocturne-kx", "encrypt", "--hsm-pass", "correct horse"}) == pk);
    {
        INFO("standard input, with the plaintext after the passphrase line");
        int fds[2] = {-1, -1};
        REQUIRE(fd_pipe(fds) == 0);
        REQUIRE(fd_write(fds[1], "correct horse\nplaintext") == 23);
        fd_close(fds[1]);
        const StdinFrom stdin_from{fds[0]};
        fd_close(fds[0]);
        CHECK(signer_key_of({"nocturne-kx", "encrypt", "--hsm-pass-file", "-"}) == pk);
        CHECK(rest_of_stdin() == "plaintext");
    }
    CHECK_THROWS_WITH(signer_key_of({"nocturne-kx", "encrypt", "--hsm-pass-file", wrong.string()}),
                      ContainsSubstring("decryption failed"));
    CHECK_THROWS_WITH(signer_key_of({"nocturne-kx", "encrypt"}), ContainsSubstring("--hsm-pass-file"));
}
