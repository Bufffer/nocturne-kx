/// @file fuzz_replay_db.cpp
/// @brief libFuzzer harness: opening a ReplayDB from disk
///        (src/security/inline/replay_db.{hpp,cpp}).
///
/// The first input byte selects what the rest of the input is:
///   0  the store file itself, opened ExistingOnly. Opening must succeed or
///      throw std::runtime_error. It can succeed only for a file that
///      authenticates under the harness's MAC key, as some seeds do.
///   1  the counter payload of a store the harness seals in the current
///      layout: [8B version | MSB set][24B nonce][4B ct_len][XChaCha20-Poly1305
///      ciphertext], with the version as associated data;
///   2  the payload of a store sealed in the legacy layout:
///      [8B version][4B len][payload][BLAKE2b MAC].
/// A store the harness sealed must open, unless its payload holds a metadata
/// line (one that starts with '#'): the store refuses metadata it does not
/// know, and a counter-bound store opened without its counter, by design.
/// Every store that opens must then
/// survive a write-back: persist(), reopen, persist() again. Both written
/// files must decrypt under the layout above, the version must grow on each
/// persist(), and the entries must stay the same. The DB must always be able
/// to read back what it wrote.

#include "fuzz_common.hpp"

#include "core/file_io.hpp"
#include "security/inline/replay_db.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <sodium.h>

namespace {

using nocturne::fuzz::check;
using nocturne::fuzz::fail;
using nocturne::fuzz::Input;
using Bytes = std::vector<std::uint8_t>;

constexpr std::uint64_t kEncryptedFlag = 1ULL << 63;
constexpr std::uint64_t kSealedVersion = 3;
constexpr std::size_t   kNonceSize     = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
constexpr std::size_t   kTagSize       = crypto_aead_xchacha20poly1305_ietf_ABYTES;
constexpr std::size_t   kHeaderSize    = 8 + kNonceSize + 4;

enum class Mode : std::uint8_t { StoreFile = 0, SealedPayload = 1, LegacyPayload = 2 };

void put_le(Bytes& out, std::uint64_t v, std::size_t width) {
    for (std::size_t i = 0; i < width; ++i) {
        out.push_back(static_cast<std::uint8_t>(v >> (8 * i)));
    }
}

std::uint64_t get_le(const std::uint8_t* p, std::size_t width) {
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < width; ++i) {
        v |= static_cast<std::uint64_t>(p[i]) << (8 * i);
    }
    return v;
}

/// ReplayDB authenticates the version's in-memory representation, i.e.
/// in host byte order.
std::array<std::uint8_t, sizeof(std::uint64_t)> version_ad(std::uint64_t version) {
    std::array<std::uint8_t, sizeof(std::uint64_t)> ad{};
    std::memcpy(ad.data(), &version, sizeof version);
    return ad;
}

void write_file(const std::filesystem::path& path, std::span<const std::uint8_t> bytes) {
    std::ofstream f{path, std::ios::binary | std::ios::trunc};
    f.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    f.close();
    if (!f) {
        fail("harness: cannot write", path.string().c_str());
    }
}

/// A scratch directory holding the store and its MAC key file. The key is
/// a fixed test value, so seeds can carry valid tags; it guards nothing.
class Scratch {
  public:
    Scratch() {
        if (sodium_init() < 0) {
            fail("sodium_init failed");
        }
        std::array<std::uint8_t, 8> tag{};
        randombytes_buf(tag.data(), tag.size());
        std::string name = "nkx-fuzz-replay-db-";
        for (const std::uint8_t b : tag) {
            static constexpr std::string_view kHex = "0123456789abcdef";
            name += kHex[b >> 4];
            name += kHex[b & 0x0F];
        }
        dir_ = std::filesystem::temp_directory_path() / name;
        std::filesystem::create_directories(dir_);

        mac_key_.fill(0x4B);
        write_file(key_path(), mac_key_);
        // Same derivation as ReplayDB: BLAKE2b keyed with "replaydb-enc".
        static constexpr std::string_view kEncInfo = "replaydb-enc";
        if (crypto_generichash(enc_key_.data(), enc_key_.size(), mac_key_.data(), mac_key_.size(),
                               reinterpret_cast<const unsigned char*>(kEncInfo.data()),
                               kEncInfo.size()) != 0) {
            fail("harness: key derivation failed");
        }
    }

    ~Scratch() {
        std::error_code ec;
        std::filesystem::remove_all(dir_, ec);  // Best effort.
    }

    Scratch(const Scratch&)            = delete;
    Scratch& operator=(const Scratch&) = delete;

    [[nodiscard]] std::filesystem::path db_path() const { return dir_ / "replay.db"; }
    [[nodiscard]] std::filesystem::path key_path() const { return dir_ / "mac.key"; }

    [[nodiscard]] Bytes seal(std::span<const std::uint8_t> payload, std::uint64_t version) const {
        std::array<std::uint8_t, kNonceSize> nonce{};
        randombytes_buf(nonce.data(), nonce.size());
        Bytes file;
        file.reserve(kHeaderSize + payload.size() + kTagSize);
        put_le(file, version | kEncryptedFlag, 8);
        file.insert(file.end(), nonce.begin(), nonce.end());
        put_le(file, payload.size() + kTagSize, 4);
        file.resize(kHeaderSize + payload.size() + kTagSize);
        const auto ad = version_ad(version);
        if (crypto_aead_xchacha20poly1305_ietf_encrypt(file.data() + kHeaderSize, nullptr,
                                                       payload.data(), payload.size(), ad.data(),
                                                       ad.size(), nullptr, nonce.data(),
                                                       enc_key_.data()) != 0) {
            fail("harness: sealing the store failed");
        }
        return file;
    }

    [[nodiscard]] Bytes seal_legacy(std::span<const std::uint8_t> payload, std::uint64_t version) const {
        Bytes file;
        file.reserve(8 + 4 + payload.size() + crypto_generichash_BYTES);
        put_le(file, version, 8);
        put_le(file, payload.size(), 4);
        file.insert(file.end(), payload.begin(), payload.end());
        std::array<std::uint8_t, crypto_generichash_BYTES> mac{};
        if (crypto_generichash(mac.data(), mac.size(), file.data(), file.size(), mac_key_.data(),
                               mac_key_.size()) != 0) {
            fail("harness: computing the legacy MAC failed");
        }
        file.insert(file.end(), mac.begin(), mac.end());
        return file;
    }

    /// Version and payload of a file ReplayDB wrote. Anything but the
    /// current encrypted layout under the right key is an invariant failure.
    [[nodiscard]] std::pair<std::uint64_t, Bytes> open_written(const Bytes& file) const {
        check(file.size() >= kHeaderSize + kTagSize, "persist() wrote a truncated store");
        const std::uint64_t field = get_le(file.data(), 8);
        check((field & kEncryptedFlag) != 0, "persist() must write the encrypted layout");
        const std::size_t ct_len = static_cast<std::size_t>(get_le(file.data() + 8 + kNonceSize, 4));
        check(ct_len == file.size() - kHeaderSize, "persist() wrote a wrong length field");

        const std::uint64_t version = field & ~kEncryptedFlag;
        const auto          ad      = version_ad(version);
        Bytes payload(ct_len - kTagSize);
        check(crypto_aead_xchacha20poly1305_ietf_decrypt(payload.data(), nullptr, nullptr,
                                                         file.data() + kHeaderSize, ct_len, ad.data(),
                                                         ad.size(), file.data() + 8,
                                                         enc_key_.data()) == 0,
              "persist() wrote a store that does not decrypt under its own version");
        return {version, std::move(payload)};
    }

  private:
    std::filesystem::path                                                  dir_;
    std::array<std::uint8_t, crypto_generichash_KEYBYTES>                  mac_key_{};
    std::array<std::uint8_t, crypto_aead_xchacha20poly1305_ietf_KEYBYTES> enc_key_{};
};

const Scratch& scratch() {
    static const Scratch s;
    return s;
}

/// The entries of a payload ReplayDB wrote ("key:counter\n" each), sorted:
/// the store keeps them in an unordered_map, so their order means nothing.
std::vector<std::string> sorted_entries(const Bytes& payload) {
    std::vector<std::string> entries;
    std::string              line;
    for (const std::uint8_t c : payload) {
        if (c == '\n') {
            entries.push_back(std::move(line));
            line.clear();
        } else {
            line.push_back(static_cast<char>(c));
        }
    }
    if (!line.empty()) {
        entries.push_back(std::move(line));
    }
    std::sort(entries.begin(), entries.end());
    return entries;
}

/// persist(), reopen, persist() again: every write must read back unchanged.
void check_write_back(const Scratch& s, std::optional<nocturne::ReplayDB>& db) {
    try {
        db->persist();
    } catch (const std::runtime_error& e) {
        fail("persist() failed on an open store", e.what());
    }
    db.reset();
    const auto [first_version, first] = s.open_written(nocturne::read_all(s.db_path()));

    try {
        nocturne::ReplayDB reopened{s.db_path(), s.key_path()};
        reopened.persist();
    } catch (const std::runtime_error& e) {
        fail("a store must reopen after persist()", e.what());
    }
    const auto [second_version, second] = s.open_written(nocturne::read_all(s.db_path()));

    check(second_version > first_version, "every persist() must advance the store version");
    check(sorted_entries(first) == sorted_entries(second), "a reopened store must keep every entry");
}

/// True when the payload has a line that load() reads as metadata: its key,
/// the part before the last ':', starts with '#'. Such a store may be refused
/// by design (unknown metadata, or a counter binding with no counter given),
/// so a sealed payload with a '#' line is allowed to fail to open.
bool has_metadata_line(std::span<const std::uint8_t> body) {
    bool at_line_start = true;
    for (const std::uint8_t b : body) {
        if (at_line_start && b == '#') {
            return true;
        }
        at_line_start = (b == '\n');
    }
    return false;
}

Input with_mode(Mode mode, std::span<const std::uint8_t> body) {
    Input in(1 + body.size());
    in[0] = static_cast<std::uint8_t>(mode);
    std::copy(body.begin(), body.end(), in.begin() + 1);
    return in;
}

std::span<const std::uint8_t> as_bytes(std::string_view s) {
    return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()};
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size == 0) {
        return 0;
    }
    const Scratch&                      s    = scratch();
    const auto                          mode = static_cast<Mode>(data[0] % 3);
    const std::span<const std::uint8_t> body{data + 1, size - 1};
    switch (mode) {
        case Mode::StoreFile:     write_file(s.db_path(), body); break;
        case Mode::SealedPayload: write_file(s.db_path(), s.seal(body, kSealedVersion)); break;
        case Mode::LegacyPayload: write_file(s.db_path(), s.seal_legacy(body, kSealedVersion)); break;
    }

    std::optional<nocturne::ReplayDB> db;
    try {
        db.emplace(s.db_path(), s.key_path());  // ReplayDbOpen::ExistingOnly
    } catch (const std::runtime_error& e) {
        if (mode != Mode::StoreFile && !has_metadata_line(body)) {
            fail("a store sealed under the right key must open", e.what());
        }
        return 0;  // An unauthenticated or malformed file is refused: expected.
    }
    check_write_back(s, db);
    return 0;
}

std::vector<Input> nocturne::fuzz::seeds() {
    const Scratch& s = scratch();
    std::vector<Input> seeds;

    // Valid stores in both layouts: they open in StoreFile mode.
    constexpr std::string_view kEntries =
        "rx=tx:00ff&snd=-&sid=-:5\nrx=rx-kem:ab&snd=e01&sid=h:6869:42\n";
    seeds.push_back(with_mode(Mode::StoreFile, s.seal(as_bytes(kEntries), kSealedVersion)));
    seeds.push_back(with_mode(Mode::StoreFile, s.seal_legacy(as_bytes(kEntries), kSealedVersion)));

    // Broken store files.
    seeds.push_back(with_mode(Mode::StoreFile, {}));
    seeds.push_back(with_mode(Mode::StoreFile, Bytes(15, 0x00)));  // shorter than any header
    {
        // Legacy length field that wrapped 32-bit arithmetic (NKX-AUD-033).
        Bytes wrap;
        put_le(wrap, 1, 8);
        put_le(wrap, 0xFFFFFFD4, 4);
        wrap.resize(16, 0x00);
        seeds.push_back(with_mode(Mode::StoreFile, wrap));
    }
    for (const std::uint64_t ct_len : {std::uint64_t{0xFFFFFFFF}, std::uint64_t{kTagSize - 1}}) {
        Bytes bad = s.seal(as_bytes(kEntries), kSealedVersion);
        bad.resize(kHeaderSize - 4);
        put_le(bad, ct_len, 4);
        bad.resize(kHeaderSize + kTagSize - 1, 0x00);
        seeds.push_back(with_mode(Mode::StoreFile, bad));
    }

    // Payload edge cases, sealed in both layouts.
    const std::string_view payloads[] = {
        "",           "\n",          "k:1",           "no colon\n",   "k:\n",
        ":5\n",       "a:b:c:7\n",   "neg:-1\n",      "big:99999999999999999999999\n",
        "ws: 12\n",   "dup:1\ndup:2\n", "cr:3\r\n",   "x:12abc\n",
        std::string_view{"nul\0key:4\n", 10},
    };
    for (const std::string_view payload : payloads) {
        seeds.push_back(with_mode(Mode::SealedPayload, as_bytes(payload)));
        seeds.push_back(with_mode(Mode::LegacyPayload, as_bytes(payload)));
    }
    // CI regression (fuzz-replay-db, 2026-12-08): a legacy store whose payload
    // carries an unknown metadata line is refused, and the harness accepts that.
    seeds.push_back(with_mode(Mode::LegacyPayload, as_bytes("\xff\x02\n]:\xa9\n#(,N:2\n")));
    seeds.push_back(with_mode(Mode::SealedPayload, as_bytes("#counter-bound:1\nrx=tx:00:5\n")));
    return seeds;
}
